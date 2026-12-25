import Foundation
import Libbox
import Network
import NetworkExtension
import os.log
import UserNotifications

public final class TunnelPlatformInterface: NSObject, LibboxPlatformInterfaceProtocol, LibboxCommandServerHandlerProtocol, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.xenzvpn.ios.tunnel", category: "TunnelPlatformInterface")
    private unowned let tunnel: PacketTunnelProvider
    private let stateLock = NSLock()
    private let monitorQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.nwmonitor", qos: .utility)
    private var networkSettings: NEPacketTunnelNetworkSettings?
    private var nwMonitor: NWPathMonitor?
    private var lastNetworkPath: String?
    private var lastRouteSignature: String?
    private var lastInterfaceIndex: Int32?
    private var isClearingDNSCache = false
    private var pendingDNSCacheClear = false

    init(_ tunnel: PacketTunnelProvider) {
        self.tunnel = tunnel
    }

    // MARK: - TUN Setup

    public func openTun(_ options: LibboxTunOptionsProtocol?, ret0_: UnsafeMutablePointer<Int32>?) throws {
        guard let options else {
            throw NSError(domain: "TunnelPlatformInterface", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Nil LibboxTunOptions",
            ])
        }
        guard let ret0_ else {
            throw NSError(domain: "TunnelPlatformInterface", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Nil return file descriptor pointer",
            ])
        }

        let settings = try buildNetworkSettings(from: options)
        let settingsBox = UncheckedSendable(settings)
        let tunFd = try runBlocking(timeout: 8.0) { [self] in
            try await openTunAsync(settingsBox)
        }
        ret0_.pointee = tunFd
    }

    private func buildNetworkSettings(from options: LibboxTunOptionsProtocol) throws -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let mtu = options.getMTU()
        if mtu > 0 {
            settings.mtu = NSNumber(value: mtu)
        }

        var ipv4Addresses: [String] = []
        var ipv4Masks: [String] = []
        var ipv4Prefixes: [LibboxRoutePrefix] = []
        if let iter = options.getInet4Address() {
            while iter.hasNext() {
                if let prefix = iter.next() {
                    ipv4Addresses.append(prefix.address())
                    ipv4Masks.append(prefix.mask())
                    ipv4Prefixes.append(prefix)
                }
            }
        }

        var ipv6Addresses: [String] = []
        var ipv6PrefixLengths: [NSNumber] = []
        if let iter = options.getInet6Address() {
            while iter.hasNext() {
                if let prefix = iter.next() {
                    ipv6Addresses.append(prefix.address())
                    ipv6PrefixLengths.append(NSNumber(value: prefix.prefix()))
                }
            }
        }

        if options.getAutoRoute() {
            var dnsSettings: NEDNSSettings?
            if options.getDNSMode()?.value != LibboxDNSModeDisabled {
                let dnsIter = try options.getDNSServerAddress()
                var dnsServers: [String] = []
                while dnsIter.hasNext() {
                    dnsServers.append(dnsIter.next())
                }
                if !dnsServers.isEmpty {
                    dnsSettings = NEDNSSettings(servers: dnsServers)
                }
            }

            var hasDefaultRoute = false
            if !ipv4Addresses.isEmpty {
                let ipv4Settings = NEIPv4Settings(addresses: ipv4Addresses, subnetMasks: ipv4Masks)
                var ipv4Routes: [NEIPv4Route] = []
                var ipv4ExcludeRoutes: [NEIPv4Route] = []

                if let routeIter = options.getInet4RouteAddress(), routeIter.hasNext() {
                    while routeIter.hasNext() {
                        if let prefix = routeIter.next() {
                            ipv4Routes.append(NEIPv4Route(destinationAddress: prefix.address(), subnetMask: prefix.mask()))
                        }
                    }
                } else {
                    ipv4Routes.append(NEIPv4Route.default())
                }

                if let excludeIter = options.getInet4RouteExcludeAddress() {
                    while excludeIter.hasNext() {
                        if let prefix = excludeIter.next() {
                            ipv4ExcludeRoutes.append(NEIPv4Route(destinationAddress: prefix.address(), subnetMask: prefix.mask()))
                        }
                    }
                }

                hasDefaultRoute = ipv4Routes.contains {
                    $0.destinationAddress == "0.0.0.0" && $0.destinationSubnetMask == "0.0.0.0"
                }
                ipv4Settings.includedRoutes = ipv4Routes
                ipv4Settings.excludedRoutes = ipv4ExcludeRoutes
                settings.ipv4Settings = ipv4Settings
            }

            if !ipv6Addresses.isEmpty {
                let ipv6Settings = NEIPv6Settings(addresses: ipv6Addresses, networkPrefixLengths: ipv6PrefixLengths)
                var ipv6Routes: [NEIPv6Route] = []
                var ipv6ExcludeRoutes: [NEIPv6Route] = []

                if let routeIter = options.getInet6RouteAddress(), routeIter.hasNext() {
                    while routeIter.hasNext() {
                        if let prefix = routeIter.next() {
                            ipv6Routes.append(NEIPv6Route(destinationAddress: prefix.address(), networkPrefixLength: NSNumber(value: prefix.prefix())))
                        }
                    }
                } else {
                    ipv6Routes.append(NEIPv6Route.default())
                }

                if let excludeIter = options.getInet6RouteExcludeAddress() {
                    while excludeIter.hasNext() {
                        if let prefix = excludeIter.next() {
                            ipv6ExcludeRoutes.append(NEIPv6Route(destinationAddress: prefix.address(), networkPrefixLength: NSNumber(value: prefix.prefix())))
                        }
                    }
                }

                ipv6Settings.includedRoutes = ipv6Routes
                ipv6Settings.excludedRoutes = ipv6ExcludeRoutes
                settings.ipv6Settings = ipv6Settings
            }

            if let dnsSettings {
                // Only force matchDomains=[""] without a default route; setting it alongside
                // 0.0.0.0/0 causes mDNSResponder to trap sing-box's local server lookups on iOS.
                if !hasDefaultRoute {
                    dnsSettings.matchDomains = [""]
                    dnsSettings.matchDomainsNoSearch = true
                }
                settings.dnsSettings = dnsSettings
            }
        } else {
            if !ipv4Addresses.isEmpty {
                let ipv4Settings = NEIPv4Settings(addresses: ipv4Addresses, subnetMasks: ipv4Masks)
                var ipv4Routes: [NEIPv4Route] = []
                for ipv4Prefix in ipv4Prefixes where ipv4Prefix.prefix() < 32 {
                    var address = in_addr()
                    var mask = in_addr()
                    if inet_pton(AF_INET, ipv4Prefix.address(), &address) == 1,
                       inet_pton(AF_INET, ipv4Prefix.mask(), &mask) == 1
                    {
                        var masked = in_addr(s_addr: address.s_addr & mask.s_addr)
                        withUnsafeTemporaryAllocation(of: CChar.self, capacity: Int(INET_ADDRSTRLEN)) { buf in
                            if let base = buf.baseAddress,
                               inet_ntop(AF_INET, &masked, base, socklen_t(INET_ADDRSTRLEN)) != nil
                            {
                                ipv4Routes.append(NEIPv4Route(destinationAddress: String(cString: base), subnetMask: ipv4Prefix.mask()))
                            }
                        }
                    }
                }
                ipv4Settings.includedRoutes = ipv4Routes
                settings.ipv4Settings = ipv4Settings
            }
            if !ipv6Addresses.isEmpty {
                settings.ipv6Settings = NEIPv6Settings(addresses: ipv6Addresses, networkPrefixLengths: ipv6PrefixLengths)
            }
        }

        if options.isHTTPProxyEnabled() {
            let proxySettings = NEProxySettings()
            let server = NEProxyServer(address: options.getHTTPProxyServer(), port: Int(options.getHTTPProxyServerPort()))
            proxySettings.httpServer = server
            proxySettings.httpsServer = server
            proxySettings.httpEnabled = true
            proxySettings.httpsEnabled = true

            var bypass: [String] = []
            if let iter = options.getHTTPProxyBypassDomain() {
                while iter.hasNext() {
                    bypass.append(iter.next())
                }
            }
            if !bypass.isEmpty {
                proxySettings.exceptionList = bypass
            }

            var match: [String] = []
            if let iter = options.getHTTPProxyMatchDomain() {
                while iter.hasNext() {
                    match.append(iter.next())
                }
            }
            if !match.isEmpty {
                proxySettings.matchDomains = match
            }
            settings.proxySettings = proxySettings
        }

        return settings
    }

    private func openTunAsync(_ settingsBox: UncheckedSendable<NEPacketTunnelNetworkSettings>) async throws -> Int32 {
        let settings = settingsBox.value
        try await tunnel.setTunnelNetworkSettings(settings)
        setNetworkSettings(settings)

        let fdFromLoop = LibboxGetTunnelFileDescriptor()
        if fdFromLoop != -1 {
            return fdFromLoop
        }

        if let tunFd = tunnel.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, tunFd >= 0 {
            return tunFd
        }

        throw NSError(domain: "TunnelPlatformInterface", code: 3, userInfo: [
            NSLocalizedDescriptionKey: "Missing TUN file descriptor",
        ])
    }

    private func setNetworkSettings(_ settings: NEPacketTunnelNetworkSettings?) {
        stateLock.lock()
        networkSettings = settings
        stateLock.unlock()
    }

    // MARK: - Interface Monitoring

    public func usePlatformAutoDetectControl() -> Bool {
        false
    }

    public func autoDetectControl(_: Int32) throws {}

    private final class OnceFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var triggered = false

        func triggerOnce() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if triggered { return false }
            triggered = true
            return true
        }
    }

    public func startDefaultInterfaceMonitor(_ listener: LibboxInterfaceUpdateListenerProtocol?) throws {
        guard let listener else { return }
        let monitor = NWPathMonitor()
        stateLock.lock()
        let previousMonitor = nwMonitor
        nwMonitor = monitor
        stateLock.unlock()
        previousMonitor?.cancel()

        let semaphore = DispatchSemaphore(value: 0)
        let initialSignal = OnceFlag()
        let listenerBox = UncheckedSendable(listener)

        monitor.pathUpdateHandler = { [weak self] path in
            self?.onUpdateDefaultInterface(listenerBox.value, path)
            if initialSignal.triggerOnce() {
                semaphore.signal()
            }
        }
        monitor.start(queue: monitorQueue)
        _ = semaphore.wait(timeout: .now() + .seconds(3))
    }

    private func onUpdateDefaultInterface(_ listener: LibboxInterfaceUpdateListenerProtocol, _ path: Network.NWPath) {
        let description = describeNetworkPath(path)
        listener.updateNetworkPath(description)
        let defaultInterface = (path.status != .unsatisfied) ? path.availableInterfaces.first : nil
        let currentIndex: Int32 = defaultInterface.map { Int32($0.index) } ?? -1
        let interfaces = path.availableInterfaces.map { "\($0.name)#\($0.index)" }.joined(separator: ",")
        let gateways = path.gateways.map { "\($0)" }.sorted().joined(separator: ",")
        let routeSignature = "\(path.status)|\(interfaces)|\(gateways)"

        stateLock.lock()
        if description == lastNetworkPath {
            stateLock.unlock()
            return
        }
        let previousRouteSignature = lastRouteSignature
        let previousInterfaceIndex = lastInterfaceIndex
        lastNetworkPath = description
        lastRouteSignature = routeSignature
        lastInterfaceIndex = currentIndex
        stateLock.unlock()

        guard let defaultInterface else {
            listener.updateDefaultInterface("", interfaceIndex: -1, isExpensive: false, isConstrained: false)
            return
        }
        listener.updateDefaultInterface(
            defaultInterface.name,
            interfaceIndex: currentIndex,
            isExpensive: path.isExpensive,
            isConstrained: path.isConstrained
        )
        // Flush stale sockets on same-index gateway/CGNAT/tower rebinds where sing-box skips reset.
        if path.status == .satisfied,
           let previousRouteSignature,
           routeSignature != previousRouteSignature,
           previousInterfaceIndex == currentIndex,
           currentIndex >= 0
        {
            tunnel.resetNetworkDebounced()
        }
    }

    private func describeNetworkPath(_ path: Network.NWPath) -> String {
        var parts: [String] = []
        switch path.status {
        case .satisfied: parts.append("satisfied")
        case .unsatisfied: parts.append("unsatisfied(\(path.unsatisfiedReason))")
        case .requiresConnection: parts.append("requiresConnection")
        @unknown default: parts.append("unknown")
        }
        if !path.availableInterfaces.isEmpty {
            parts.append("interfaces=" + path.availableInterfaces.map { "\($0.name)#\($0.index)/\($0.type)" }.joined(separator: ","))
        }
        if !path.gateways.isEmpty {
            parts.append("gateways=" + path.gateways.map { "\($0)" }.sorted().joined(separator: ","))
        }
        if path.supportsIPv4 { parts.append("ipv4") }
        if path.supportsIPv6 { parts.append("ipv6") }
        if path.supportsDNS { parts.append("dns") }
        if path.isExpensive { parts.append("expensive") }
        if path.isConstrained { parts.append("constrained") }
        return parts.joined(separator: " ")
    }

    public func closeDefaultInterfaceMonitor(_: LibboxInterfaceUpdateListenerProtocol?) throws {
        stateLock.lock()
        let monitor = nwMonitor
        nwMonitor = nil
        lastNetworkPath = nil
        lastRouteSignature = nil
        lastInterfaceIndex = nil
        stateLock.unlock()
        monitor?.cancel()
    }

    public func getInterfaces() throws -> LibboxNetworkInterfaceIteratorProtocol {
        stateLock.lock()
        let monitor = nwMonitor
        stateLock.unlock()
        guard let monitor else {
            throw NSError(domain: "TunnelPlatformInterface", code: 4, userInfo: [
                NSLocalizedDescriptionKey: "NWPathMonitor not started",
            ])
        }
        let path = monitor.currentPath
        if path.status == .unsatisfied {
            return NetworkInterfaceArrayIterator([])
        }
        let items: [LibboxNetworkInterface] = path.availableInterfaces.map { iface in
            let entry = LibboxNetworkInterface()
            entry.name = iface.name
            entry.index = Int32(iface.index)
            switch iface.type {
            case .wifi: entry.type = LibboxInterfaceTypeWIFI
            case .cellular: entry.type = LibboxInterfaceTypeCellular
            case .wiredEthernet: entry.type = LibboxInterfaceTypeEthernet
            default: entry.type = LibboxInterfaceTypeOther
            }
            return entry
        }
        return NetworkInterfaceArrayIterator(items)
    }

    private final class NetworkInterfaceArrayIterator: NSObject, LibboxNetworkInterfaceIteratorProtocol {
        private var iterator: IndexingIterator<[LibboxNetworkInterface]>
        private var nextValue: LibboxNetworkInterface?

        init(_ items: [LibboxNetworkInterface]) {
            iterator = items.makeIterator()
        }

        func hasNext() -> Bool {
            nextValue = iterator.next()
            return nextValue != nil
        }

        func next() -> LibboxNetworkInterface? {
            nextValue
        }
    }

    // MARK: - Platform Info & DNS

    public func underNetworkExtension() -> Bool {
        true
    }

    public func underAppStore() -> Bool {
        #if APP_STORE
        return true
        #else
        return false
        #endif
    }

    public func includeAllNetworks() -> Bool {
        tunnel.protocolConfiguration.includeAllNetworks
    }

    public func clearDNSCache() {
        stateLock.lock()
        guard networkSettings != nil, !tunnel.isServiceStopped else {
            stateLock.unlock()
            return
        }
        if isClearingDNSCache {
            pendingDNSCacheClear = true
            stateLock.unlock()
            return
        }
        isClearingDNSCache = true
        pendingDNSCacheClear = false
        stateLock.unlock()

        Task(priority: .utility) { [weak self] in
            await self?.drainDNSCacheClearQueue()
        }
    }

    private func withStateLock<T>(_ body: () -> T) -> T {
        stateLock.lock()
        defer { stateLock.unlock() }
        return body()
    }

    private func drainDNSCacheClearQueue() async {
        while true {
            let shouldProceed = withStateLock { () -> Bool in
                guard networkSettings != nil, !tunnel.isServiceStopped else {
                    pendingDNSCacheClear = false
                    isClearingDNSCache = false
                    return false
                }
                return true
            }
            guard shouldProceed else { return }

            await performSingleDNSCacheFlush()

            let shouldContinue = withStateLock { () -> Bool in
                if pendingDNSCacheClear, networkSettings != nil, !tunnel.isServiceStopped {
                    pendingDNSCacheClear = false
                    return true
                }
                pendingDNSCacheClear = false
                isClearingDNSCache = false
                return false
            }
            if !shouldContinue {
                return
            }
        }
    }

    private func performSingleDNSCacheFlush() async {
        tunnel.reasserting = true
        defer { tunnel.reasserting = false }

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            tunnel.setTunnelNetworkSettings(nil) { _ in
                continuation.resume()
            }
        }

        let settingsToRestore = withStateLock { networkSettings }
        guard let settingsToRestore, !tunnel.isServiceStopped else {
            return
        }
        let restoreBox = UncheckedSendable(settingsToRestore)
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            tunnel.setTunnelNetworkSettings(restoreBox.value) { error in
                if let error {
                    Self.logger.error("Failed to restore tunnel network settings after DNS flush: \(error.localizedDescription, privacy: .public)")
                }
                continuation.resume()
            }
        }
    }

    public func readWIFIState() -> LibboxWIFIState? {
        let result: (ssid: String, bssid: String)?? = runBlocking(timeout: 1.5) { () -> (ssid: String, bssid: String)? in
            guard let network = await NEHotspotNetwork.fetchCurrent() else {
                return nil
            }
            return (ssid: network.ssid, bssid: network.bssid)
        }
        guard let wifiInfo = result ?? nil else { return nil }
        return LibboxWIFIState(wifiInfo.ssid, wifiBSSID: wifiInfo.bssid)
    }

    public func localDNSTransport() -> (any LibboxLocalDNSTransportProtocol)? {
        nil
    }

    // MARK: - Notifications

    public func send(_ notification: LibboxNotification?) throws {
        guard let notification else { return }
        let rawIdentifier = notification.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let identifier = rawIdentifier.isEmpty ? UUID().uuidString : rawIdentifier
        let title = notification.title
        let subtitle = notification.subtitle
        let body = notification.body

        Task(priority: .utility) {
            let center = UNUserNotificationCenter.current()
            let settings = await center.notificationSettings()
            let status = settings.authorizationStatus
            guard status == .authorized || status == .provisional || status == .ephemeral else {
                return
            }
            let content = UNMutableNotificationContent()
            content.title = title
            content.subtitle = subtitle
            content.body = body
            content.sound = .default
            content.interruptionLevel = .active
            content.relevanceScore = 1.0
            let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
            do {
                try await center.add(request)
            } catch {
                Self.logger.error("Failed to deliver tunnel notification: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    public func cancelNotification(_ identifier: String?, typeID _: Int32) throws {
        guard let identifier else { return }
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: [identifier])
        center.removeDeliveredNotifications(withIdentifiers: [identifier])
    }

    // MARK: - Command Server Handler

    public func serviceStop() throws {
        tunnel.stopService()
    }

    public func serviceReload() throws {
        try runBlocking(timeout: 10.0) { [self] in
            try await tunnel.reloadService()
        }
    }

    public func getSystemProxyStatus() throws -> LibboxSystemProxyStatus {
        let status = LibboxSystemProxyStatus()
        stateLock.lock()
        let proxySettings = networkSettings?.proxySettings
        stateLock.unlock()
        guard let proxySettings, proxySettings.httpServer != nil else {
            return status
        }
        status.available = true
        status.enabled = proxySettings.httpEnabled
        return status
    }

    public func setSystemProxyEnabled(_ isEnabled: Bool) throws {
        stateLock.lock()
        let currentSettings = networkSettings
        stateLock.unlock()
        guard let currentSettings,
              let proxySettings = currentSettings.proxySettings,
              proxySettings.httpServer != nil,
              proxySettings.httpEnabled != isEnabled
        else {
            return
        }
        proxySettings.httpEnabled = isEnabled
        proxySettings.httpsEnabled = isEnabled
        currentSettings.proxySettings = proxySettings
        let settingsBox = UncheckedSendable(currentSettings)
        try runBlocking(timeout: 8.0) { [self] in
            try await tunnel.setTunnelNetworkSettings(settingsBox.value)
        }
    }

    public func triggerNativeCrash() throws {
        #if DEBUG
        DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(200)) {
            fatalError("Debug native crash triggered")
        }
        #else
        throw unsupported("triggerNativeCrash is disabled in Release builds")
        #endif
    }

    public func writeDebugMessage(_ message: String?) {
        guard let message else { return }
        Self.logger.debug("\(message, privacy: .public)")
    }

    public func connectSSHAgent(_: UnsafeMutablePointer<Int32>?) throws {
        throw unsupported("SSH agent forwarding is not supported on iOS")
    }

    // MARK: - Optional / Desktop / Jailbreak Stubs (Not Used on iOS)

    public func findConnectionOwner(_: Int32, sourceAddress _: String?, sourcePort _: Int32, destinationAddress _: String?, destinationPort _: Int32) throws -> LibboxConnectionOwner {
        throw unsupported("findConnectionOwner is not supported on iOS")
    }

    public func startNeighborMonitor(_: LibboxNeighborUpdateListenerProtocol?) throws {}
    public func closeNeighborMonitor(_: LibboxNeighborUpdateListenerProtocol?) throws {}
    public func registerMyInterface(_: String?) {}

    public func usePlatformShell() -> Bool {
        false
    }

    public func checkPlatformShell() throws {
        throw unsupported("SSH server is not supported on iOS")
    }

    public func openShellSession(_: LibboxPlatformUser?, command _: String?, environ _: (any LibboxStringIteratorProtocol)?, term _: String?, rows _: Int32, cols _: Int32) throws -> any LibboxShellSessionProtocol {
        throw unsupported("SSH server is not supported on iOS")
    }

    public func lookupUser(_: String?) throws -> LibboxPlatformUser {
        throw unsupported("SSH server is not supported on iOS")
    }

    public func lookupSFTPServer(_ error: NSErrorPointer) -> String {
        error?.pointee = unsupported("lookupSFTPServer is not supported on iOS")
        return ""
    }

    public func readSystemSSHHostKey(_ error: NSErrorPointer) -> String {
        error?.pointee = unsupported("readSystemSSHHostKey is not supported on iOS")
        return ""
    }

    public func tailscaleHostname() -> String {
        ProcessInfo.processInfo.hostName
    }

    public func usePlatformBridge() -> Bool {
        false
    }

    public func createBridge(_: LibboxBridgeOptions?) throws -> any LibboxBridgeSessionProtocol {
        throw unsupported("Platform bridge is not supported on iOS")
    }

    func reset() {
        stateLock.lock()
        networkSettings = nil
        pendingDNSCacheClear = false
        let monitor = nwMonitor
        nwMonitor = nil
        lastNetworkPath = nil
        lastRouteSignature = nil
        lastInterfaceIndex = nil
        stateLock.unlock()
        monitor?.cancel()
    }

    private func unsupported(_ message: String) -> NSError {
        NSError(domain: "TunnelPlatformInterface", code: -1, userInfo: [
            NSLocalizedDescriptionKey: message,
        ])
    }
}
