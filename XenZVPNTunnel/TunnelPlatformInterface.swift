import Foundation
import LibXray
import Network
import NetworkExtension
import os.log

public final class TunnelPlatformInterface: NSObject, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.xenzvpn.ios.tunnel", category: "TunnelPlatformInterface")

    private static let tunnelRemoteAddress = "127.0.0.1"
    private static let ipv4Address = "172.19.0.1"
    private static let ipv4SubnetMask = "255.255.255.252"
    private static let ipv4DNSServer = "172.19.0.2"
    private static let ipv6Address = "fdfe:dcba:9876::1"
    private static let ipv6PrefixLength: Int = 126
    private static let ipv6DNSServer = "fdfe:dcba:9876::2"

    private unowned let tunnel: PacketTunnelProvider
    private let stateLock = NSLock()
    private let monitorQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.nwmonitor", qos: .utility)

    private var networkSettings: NEPacketTunnelNetworkSettings?
    private var nwMonitor: NWPathMonitor?
    private var lastNetworkPath: String?
    private var lastPathStatus: Network.NWPath.Status?
    private var lastGatewaySignature: String?
    private var lastInterfaceIndex: Int32?
    private var lastInterfaceType: NWInterface.InterfaceType?
    private var isClearingDNSCache = false
    private var pendingDNSCacheClear = false

    init(_ tunnel: PacketTunnelProvider) {
        self.tunnel = tunnel
    }

    private func withStateLock<T>(_ body: () -> T) -> T {
        stateLock.lock()
        defer { stateLock.unlock() }
        return body()
    }

    // MARK: - TUN Network Settings & File Descriptor

    /// Builds `NEPacketTunnelNetworkSettings` matching Xray-core's native `tun` inbound (`utun0`).
    /// Auto MTU (`0`) resolves to `4064`; explicit values clamp to `1280...9000`.
    public func buildNetworkSettings(mtu: Int, enableIPv6: Bool) -> NEPacketTunnelNetworkSettings {
        let effectiveMTU = mtu == 0 ? 4064 : max(1280, min(9000, mtu))
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: Self.tunnelRemoteAddress)
        settings.mtu = NSNumber(value: effectiveMTU)

        let ipv4Settings = NEIPv4Settings(
            addresses: [Self.ipv4Address],
            subnetMasks: [Self.ipv4SubnetMask]
        )
        ipv4Settings.includedRoutes = [NEIPv4Route.default()]
        ipv4Settings.excludedRoutes = []
        settings.ipv4Settings = ipv4Settings

        if enableIPv6 {
            let ipv6Settings = NEIPv6Settings(
                addresses: [Self.ipv6Address],
                networkPrefixLengths: [NSNumber(value: Self.ipv6PrefixLength)]
            )
            ipv6Settings.includedRoutes = [NEIPv6Route.default()]
            ipv6Settings.excludedRoutes = []
            settings.ipv6Settings = ipv6Settings
        }

        let dnsServers = enableIPv6
            ? [Self.ipv4DNSServer, Self.ipv6DNSServer]
            : [Self.ipv4DNSServer]
        let dnsSettings = NEDNSSettings(servers: dnsServers)
        // Never set `matchDomains = [""]` alongside a default route (`0.0.0.0/0`):
        // doing so causes iOS `mDNSResponder` to trap Xray's direct/local DNS lookups in a routing deadlock.
        settings.dnsSettings = dnsSettings

        return settings
    }

    /// Applies `NEPacketTunnelNetworkSettings` to the tunnel provider and resolves the `utun` file descriptor.
    public func configureTunnelNetworkSettings(mtu: Int, enableIPv6: Bool) async throws -> Int32 {
        let settingsBox = UncheckedSendable(buildNetworkSettings(mtu: mtu, enableIPv6: enableIPv6))
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            tunnel.setTunnelNetworkSettings(settingsBox.value) { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }

        withStateLock {
            networkSettings = settingsBox.value
        }

        let tunFD = resolveTunnelFileDescriptor()
        guard tunFD >= 0 else {
            throw NSError(domain: "TunnelPlatformInterface", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Missing TUN file descriptor after applying tunnel network settings.",
            ])
        }
        return tunFD
    }

    /// Reads the `utun` file descriptor from `NEPacketTunnelFlow` first, falling back to `LibXrayGetTunnelFileDescriptor()`.
    public func resolveTunnelFileDescriptor() -> Int32 {
        if let tunFd = tunnel.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, tunFd >= 0 {
            return tunFd
        }

        let fdFromLoop = LibXrayGetTunnelFileDescriptor()
        if fdFromLoop != -1, fdFromLoop >= 0 {
            return fdFromLoop
        }

        return -1
    }

    // MARK: - Network Path Monitoring

    public func startNetworkPathMonitor() {
        let monitor = NWPathMonitor()
        let previousMonitor: NWPathMonitor? = withStateLock {
            let old = nwMonitor
            nwMonitor = monitor
            lastNetworkPath = nil
            lastPathStatus = nil
            lastGatewaySignature = nil
            lastInterfaceIndex = nil
            lastInterfaceType = nil
            return old
        }
        previousMonitor?.cancel()

        monitor.pathUpdateHandler = { [weak self] path in
            self?.handleNetworkPathUpdate(path)
        }
        monitor.start(queue: monitorQueue)
    }

    public func stopNetworkPathMonitor() {
        let monitor: NWPathMonitor? = withStateLock {
            let existing = nwMonitor
            nwMonitor = nil
            lastNetworkPath = nil
            lastPathStatus = nil
            lastGatewaySignature = nil
            lastInterfaceIndex = nil
            lastInterfaceType = nil
            return existing
        }
        monitor?.cancel()
    }

    private func handleNetworkPathUpdate(_ path: Network.NWPath) {
        guard !tunnel.isServiceStopped else { return }

        let description = describeNetworkPath(path)
        let status = path.status
        let primaryInterface = (status != .unsatisfied) ? path.availableInterfaces.first : nil
        let currentIndex: Int32 = primaryInterface.map { Int32($0.index) } ?? -1
        let currentType = primaryInterface?.type
        let gateways = path.gateways.map { "\($0)" }.sorted().joined(separator: ",")

        let transition = withStateLock { () -> (
            duplicate: Bool,
            previousStatus: Network.NWPath.Status?,
            previousInterfaceIndex: Int32?,
            previousInterfaceType: NWInterface.InterfaceType?,
            previousGatewaySignature: String?
        ) in
            if description == lastNetworkPath {
                return (true, nil, nil, nil, nil)
            }
            let prevStatus = lastPathStatus
            let prevIndex = lastInterfaceIndex
            let prevType = lastInterfaceType
            let prevGateway = lastGatewaySignature
            lastNetworkPath = description
            lastPathStatus = status
            lastInterfaceIndex = currentIndex
            lastInterfaceType = currentType
            lastGatewaySignature = gateways
            return (false, prevStatus, prevIndex, prevType, prevGateway)
        }

        guard !transition.duplicate else { return }
        Self.logger.debug("Network path updated: \(description, privacy: .public)")

        // First callback only establishes the baseline; never reset sockets on monitor startup.
        guard let previousStatus = transition.previousStatus else { return }
        guard status == .satisfied else { return }

        let recoveredFromOffline = (previousStatus == .unsatisfied)
        let primaryTypeChanged = transition.previousInterfaceType != nil
            && currentType != nil
            && transition.previousInterfaceType != currentType
        let gatewayChanged = !(transition.previousGatewaySignature ?? "").isEmpty
            && !gateways.isEmpty
            && gateways != transition.previousGatewaySignature
        let sameIndexGatewayChanged = transition.previousInterfaceIndex == currentIndex
            && currentIndex >= 0
            && gatewayChanged
        let crossIndexGatewayChanged = transition.previousInterfaceIndex != currentIndex
            && (transition.previousInterfaceIndex ?? -1) >= 0
            && currentIndex >= 0
            && gatewayChanged

        // Flush stale sockets on genuine network transitions (Wi-Fi <-> Cellular, offline recovery,
        // or real gateway changes) while ignoring harmless Dual-SIM `availableInterfaces` churn.
        if recoveredFromOffline {
            tunnel.handleNetworkPathChange(reason: "network recovered")
        } else if primaryTypeChanged {
            tunnel.handleNetworkPathChange(reason: "primary interface type changed")
        } else if sameIndexGatewayChanged || crossIndexGatewayChanged {
            tunnel.handleNetworkPathChange(reason: "gateway changed")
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

    // MARK: - Coalesced Async DNS Cache Flush

    public func clearDNSCache() {
        let shouldLaunch = withStateLock { () -> Bool in
            guard networkSettings != nil, !tunnel.isServiceStopped else {
                return false
            }
            if isClearingDNSCache {
                pendingDNSCacheClear = true
                return false
            }
            isClearingDNSCache = true
            pendingDNSCacheClear = false
            return true
        }
        guard shouldLaunch else { return }

        Task(priority: .utility) { [weak self] in
            await self?.drainDNSCacheClearQueue()
        }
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

        let settingsToRestoreBox = withStateLock {
            networkSettings.map(UncheckedSendable.init)
        }
        guard let settingsToRestoreBox, !tunnel.isServiceStopped else {
            return
        }

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            tunnel.setTunnelNetworkSettings(settingsToRestoreBox.value) { error in
                if let error {
                    Self.logger.error("Failed to restore tunnel network settings after DNS flush: \(error.localizedDescription, privacy: .public)")
                }
                continuation.resume()
            }
        }
    }

    // MARK: - Teardown

    func reset() {
        let monitor: NWPathMonitor? = withStateLock {
            networkSettings = nil
            pendingDNSCacheClear = false
            let existing = nwMonitor
            nwMonitor = nil
            lastNetworkPath = nil
            lastPathStatus = nil
            lastGatewaySignature = nil
            lastInterfaceIndex = nil
            lastInterfaceType = nil
            return existing
        }
        monitor?.cancel()
    }
}
