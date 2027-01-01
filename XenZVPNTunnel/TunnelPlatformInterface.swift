import Darwin
import Foundation
@preconcurrency import LibXray
import Network
@preconcurrency import NetworkExtension
import os
import XenZCore

/// Thin abstraction over `LibXray` so `PacketTunnelProvider` and `TunnelPlatformInterface`
/// avoid scattered direct CGo calls and stay cleanly testable.
public protocol ProxyEngineProtocol: Sendable {
    func setup(_ options: LibXraySetupOptions) throws
    func startIPCServer() throws
    func stopIPCServer()
    func checkConfig(_ configJSON: String) throws
    func checkSingBoxConfig(_ configJSON: String) throws
    func start(configJSON: String, tunFD: Int32) throws
    func startWithCore(_ core: String, configJSON: String, tunFD: Int32) throws
    func reload(configJSON: String, tunFD: Int32) throws
    func reloadWithCore(_ core: String, configJSON: String, tunFD: Int32) throws
    func stop() throws
    func isRunning() -> Bool
    func resetNetwork() throws
    func freeMemory()
    func writeLog(level: Int32, message: String)
    func version() -> String
    func singBoxVersion() -> String
    func goVersion() -> String
    func activeCore() -> String
    func startSidecar(configJSON: String) throws -> Data
    func stopSidecar()
    func shedSidecar()
    func sidecarStatus() -> Data?
    func setPhysicalInterface(_ name: String)
    func setSidecarAttribution(bridgeTag: String, nodeName: String)
    func getTunnelFileDescriptor() -> Int32
    func lastError() -> String
}

public struct LibXrayProxyEngine: ProxyEngineProtocol {
    public init() {}

    private static func makeBridgeError(_ message: String) -> NSError {
        NSError(domain: "com.xenzvpn.ios.tunnel.bridge", code: 1, userInfo: [
            NSLocalizedDescriptionKey: message,
        ])
    }

    public func setup(_ options: LibXraySetupOptions) throws {
        var error: NSError?
        let ok = LibXraySetup(options, &error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("unknown setup error")
        }
    }

    public func startIPCServer() throws {
        var error: NSError?
        let ok = LibXrayStartIPCServer(&error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("unknown IPC server start error")
        }
    }

    public func stopIPCServer() {
        LibXrayStopIPCServer()
    }

    public func checkConfig(_ configJSON: String) throws {
        var error: NSError?
        let ok = LibXrayCheckConfig(configJSON, &error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("invalid Xray configuration")
        }
    }

    public func checkSingBoxConfig(_ configJSON: String) throws {
        var error: NSError?
        let ok = LibXrayCheckSingBoxConfig(configJSON, &error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("invalid sing-box configuration")
        }
    }

    public func start(configJSON: String, tunFD: Int32) throws {
        var error: NSError?
        let ok = LibXrayStart(configJSON, tunFD, &error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("unknown start error")
        }
    }

    public func startWithCore(_ core: String, configJSON: String, tunFD: Int32) throws {
        var error: NSError?
        let ok = LibXrayStartWithCore(core, configJSON, tunFD, &error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("unknown start error for core \(core)")
        }
    }

    public func reload(configJSON: String, tunFD: Int32) throws {
        var error: NSError?
        let ok = LibXrayReload(configJSON, tunFD, &error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("unknown reload error")
        }
    }

    public func reloadWithCore(_ core: String, configJSON: String, tunFD: Int32) throws {
        var error: NSError?
        let ok = LibXrayReloadWithCore(core, configJSON, tunFD, &error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("unknown reload error for core \(core)")
        }
    }

    public func stop() throws {
        var error: NSError?
        let ok = LibXrayStop(&error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("unknown stop error")
        }
    }

    public func isRunning() -> Bool {
        LibXrayIsRunning()
    }

    public func resetNetwork() throws {
        var error: NSError?
        let ok = LibXrayResetNetwork(&error)
        if !ok || error != nil {
            throw error ?? Self.makeBridgeError("Failed to reset network sockets.")
        }
    }

    public func freeMemory() {
        LibXrayFreeMemory()
    }

    public func writeLog(level: Int32, message: String) {
        LibXrayWriteLog(level, message)
    }

    public func version() -> String {
        LibXrayVersion()
    }

    public func singBoxVersion() -> String {
        LibXraySingBoxVersion()
    }

    public func goVersion() -> String {
        LibXrayGoVersion()
    }

    public func activeCore() -> String {
        LibXrayActiveCore()
    }

    public func startSidecar(configJSON: String) throws -> Data {
        var error: NSError?
        let data = LibXrayStartSidecar(configJSON, &error)
        if let error {
            throw error
        }
        guard let data else {
            throw Self.makeBridgeError("unknown sidecar start error")
        }
        return data
    }

    public func stopSidecar() {
        LibXrayStopSidecar()
    }

    public func shedSidecar() {
        LibXrayShedSidecar()
    }

    public func sidecarStatus() -> Data? {
        var error: NSError?
        return LibXraySidecarStatus(&error)
    }

    public func setPhysicalInterface(_ name: String) {
        LibXraySetPhysicalInterface(name)
    }

    public func setSidecarAttribution(bridgeTag: String, nodeName: String) {
        LibXraySetSidecarAttribution(bridgeTag, nodeName)
    }

    public func getTunnelFileDescriptor() -> Int32 {
        LibXrayGetTunnelFileDescriptor()
    }

    public func lastError() -> String {
        LibXrayLastError()
    }
}

public final class TunnelPlatformInterface: NSObject, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.xenzvpn.ios.tunnel", category: "TunnelPlatformInterface")

    private static let tunnelRemoteAddress = "127.0.0.1"
    private static let ipv4Address = "172.19.0.1"
    private static let ipv4SubnetMask = "255.255.255.252"
    private static let ipv4DNSServer = "172.19.0.2"
    private static let ipv6Address = "fdfe:dcba:9876::1"
    private static let ipv6PrefixLength: Int = 126
    private static let ipv6DNSServer = "fdfe:dcba:9876::2"

    /// Explicit RFC1918 + link-local/multicast/broadcast IPv4 exclusions that DO NOT overlap
    /// the tunnel subnet `172.19.0.0/30` (splitting `172.16.0.0/12` cleanly around `172.19.0.0/16`).
    private static let localExcludedIPv4CIDRs: [String] = [
        "10.0.0.0/8",
        "172.16.0.0/15",
        "172.18.0.0/16",
        "172.20.0.0/14",
        "172.24.0.0/13",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
    ]

    /// Explicit IPv6 link-local/multicast/unique-local exclusions that DO NOT overlap `fdfe:dcba:9876::/126`
    /// (splitting `fd00::/8` cleanly around `fdfe::/16` while covering the rest of `fc00::/7`).
    private static let localExcludedIPv6CIDRs: [String] = [
        "fe80::/10",
        "ff00::/8",
        "fc00::/8",
        "fd00::/9",
        "fd80::/10",
        "fdc0::/11",
        "fde0::/12",
        "fdf0::/13",
        "fdf8::/14",
        "fdfc::/15",
        "fdff::/16",
    ]

    public static let autoMTUWiFi = 1400
    public static let autoMTUCellular = 1380
    public static let autoMTUWARPMultiHop = 1280

    private struct InterfaceState: Sendable {
        var networkSettings: UncheckedSendable<NEPacketTunnelNetworkSettings>?
        var nwMonitor: UncheckedSendable<NWPathMonitor>?
        var lastNetworkPath: String?
        var lastPathStatus: Network.NWPath.Status?
        var lastGatewaySignature: String?
        var lastInterfaceIndex: Int32?
        var lastInterfaceType: NWInterface.InterfaceType?
        var lastInterfaceName: String?
        var currentNetworkHasIPv4 = true
        var currentInterfaceType: NWInterface.InterfaceType?
        var currentPhysicalInterfaceName: String?
        var hasReceivedInitialPath = false
        var initialPathWaiters: [UUID: CheckedContinuation<Bool?, Never>] = [:]
        var reassertingCount = 0
        var settingsOpInFlight = false
        var settingsOpWaiters: [CheckedContinuation<Void, Never>] = []
        var isClearingDNSCache = false
        var pendingDNSCacheClear = false
        var dnsFlushWaiters: [CheckedContinuation<Bool, Never>] = []
    }

    private struct PathTransition: Sendable {
        let duplicate: Bool
        let previousStatus: Network.NWPath.Status?
        let previousInterfaceIndex: Int32?
        let previousInterfaceType: NWInterface.InterfaceType?
        let previousInterfaceName: String?
        let previousGatewaySignature: String?
        let previousHasIPv4: Bool
        let initialPathWaiters: [CheckedContinuation<Bool?, Never>]
    }

    private struct TeardownSnapshot: Sendable {
        let monitor: UncheckedSendable<NWPathMonitor>?
        let waiters: [CheckedContinuation<Bool, Never>]
        let initialPathWaiters: [CheckedContinuation<Bool?, Never>]
    }

    private weak var tunnel: PacketTunnelProvider?
    private let engine: any ProxyEngineProtocol
    private let state = OSAllocatedUnfairLock(initialState: InterfaceState())
    private let monitorQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.nwmonitor", qos: .utility)

    init(_ tunnel: PacketTunnelProvider, engine: any ProxyEngineProtocol = LibXrayProxyEngine()) {
        self.tunnel = tunnel
        self.engine = engine
    }

    deinit {
        reset()
    }

    public var currentNetworkHasIPv4: Bool {
        state.withLock { $0.currentNetworkHasIPv4 }
    }

    public var currentInterfaceType: NWInterface.InterfaceType? {
        state.withLock { $0.currentInterfaceType }
    }

    public var currentPhysicalInterfaceName: String? {
        state.withLock { $0.currentPhysicalInterfaceName }
    }

    static func isPhysicalInterfaceName(_ name: String) -> Bool {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        return !lower.hasPrefix("utun")
            && !lower.hasPrefix("lo")
            && !lower.hasPrefix("awdl")
            && !lower.hasPrefix("llw")
            && !lower.hasPrefix("bridge")
    }

    public func recommendedAutoMTU(isWARPMultiHop: Bool) -> Int {
        if isWARPMultiHop {
            return Self.autoMTUWARPMultiHop
        }
        let interfaceType = state.withLock { $0.currentInterfaceType }
        switch interfaceType {
        case .cellular:
            return Self.autoMTUCellular
        case .wifi, .wiredEthernet:
            return Self.autoMTUWiFi
        default:
            return Self.autoMTUWiFi
        }
    }

    // MARK: - Ref-counted Reasserting & Serialized Settings Gate

    private func beginReasserting() {
        let shouldEnable = state.withLock { state -> Bool in
            state.reassertingCount += 1
            return state.reassertingCount == 1
        }
        if shouldEnable {
            tunnel?.reasserting = true
        }
    }

    private func endReasserting() {
        let shouldDisable = state.withLock { state -> Bool in
            guard state.reassertingCount > 0 else { return false }
            state.reassertingCount -= 1
            return state.reassertingCount == 0
        }
        if shouldDisable {
            tunnel?.reasserting = false
        }
    }

    private func acquireSettingsGate() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let acquiredImmediately = state.withLock { state -> Bool in
                if !state.settingsOpInFlight {
                    state.settingsOpInFlight = true
                    return true
                }
                state.settingsOpWaiters.append(continuation)
                return false
            }
            if acquiredImmediately {
                continuation.resume()
            }
        }
    }

    private func releaseSettingsGate() {
        let nextWaiter = state.withLock { state -> CheckedContinuation<Void, Never>? in
            if !state.settingsOpWaiters.isEmpty {
                return state.settingsOpWaiters.removeFirst()
            }
            state.settingsOpInFlight = false
            return nil
        }
        nextWaiter?.resume()
    }

    // MARK: - TUN Network Settings & File Descriptor

    /// Builds `NEPacketTunnelNetworkSettings` matching Xray-core's native `tun` inbound (`utun0`).
    /// Auto MTU (`0`) resolves dynamically (`1400` Wi-Fi, `1380` Cellular, `1280` WARP Multi-Hop);
    /// explicit values clamp to `1280...9000`.
    /// Locks down `NEDNSSettings` (`matchDomains = [""]`, `matchDomainsNoSearch = true`) paired with
    /// non-overlapping RFC1918/link-local/APNs `excludedRoutes` and concrete upstream bootstrap DNS
    /// in `XrayConfigGenerator` to eliminate carrier DNS leaks without `mDNSResponder` deadlocks.
    /// When `enableIPv6` is false and `blockIPv6Leaks && networkHasIPv4` is true, still attaches
    /// `NEIPv6Settings` with a default route so Xray drops IPv6 inside `utun0` instead of leaking;
    /// on IPv6-only NAT64/DNS64 networks (`networkHasIPv4 == false`), IPv6 is never sinkholed.
    public func buildNetworkSettings(
        mtu: Int,
        enableIPv6: Bool,
        bypassAPNs: Bool = true,
        blockIPv6Leaks: Bool = true,
        networkHasIPv4: Bool = true
    ) -> NEPacketTunnelNetworkSettings {
        let effectiveMTU = mtu == 0 ? recommendedAutoMTU(isWARPMultiHop: false) : max(1280, min(9000, mtu))
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: Self.tunnelRemoteAddress)
        settings.mtu = NSNumber(value: effectiveMTU)

        let ipv4Settings = NEIPv4Settings(
            addresses: [Self.ipv4Address],
            subnetMasks: [Self.ipv4SubnetMask]
        )
        ipv4Settings.includedRoutes = [NEIPv4Route.default()]
        var excludedV4 = Self.localExcludedIPv4CIDRs.compactMap(Self.makeIPv4Route(fromCIDR:))
        if bypassAPNs {
            excludedV4.append(contentsOf: Self.apnsExcludedIPv4Routes())
        }
        ipv4Settings.excludedRoutes = excludedV4
        settings.ipv4Settings = ipv4Settings

        if enableIPv6 || (blockIPv6Leaks && networkHasIPv4) {
            let ipv6Settings = NEIPv6Settings(
                addresses: [Self.ipv6Address],
                networkPrefixLengths: [NSNumber(value: Self.ipv6PrefixLength)]
            )
            ipv6Settings.includedRoutes = [NEIPv6Route.default()]
            var excludedV6 = Self.localExcludedIPv6CIDRs.compactMap(Self.makeIPv6Route(fromCIDR:))
            if bypassAPNs {
                excludedV6.append(contentsOf: Self.apnsExcludedIPv6Routes())
            }
            ipv6Settings.excludedRoutes = excludedV6
            settings.ipv6Settings = ipv6Settings
        }

        let dnsServers = enableIPv6
            ? [Self.ipv4DNSServer, Self.ipv6DNSServer]
            : [Self.ipv4DNSServer]
        let dnsSettings = NEDNSSettings(servers: dnsServers)
        dnsSettings.matchDomains = [""]
        dnsSettings.matchDomainsNoSearch = true
        settings.dnsSettings = dnsSettings

        return settings
    }

    /// Returns `true` when `fd` is non-negative and refers to an open `utun[0-9]+` control socket.
    static func isValidFileDescriptor(_ fd: Int32) -> Bool {
        guard fd >= 0 else { return false }
        var nameBuffer = [UInt8](repeating: 0, count: 32)
        var nameLength = socklen_t(nameBuffer.count)
        let result = nameBuffer.withUnsafeMutableBytes { rawBuffer -> Int32 in
            guard let baseAddress = rawBuffer.baseAddress else { return -1 }
            return getsockopt(fd, 2 /* SYSPROTO_CONTROL */, 2 /* UTUN_OPT_IFNAME */, baseAddress, &nameLength)
        }
        guard result == 0, nameLength > 0, Int(nameLength) <= nameBuffer.count else { return false }
        let prefixBytes = nameBuffer.prefix(Int(nameLength))
        guard let nulIndex = prefixBytes.firstIndex(of: 0) else { return false }
        let ifNameBytes = prefixBytes[..<nulIndex]
        guard ifNameBytes.count > 4, ifNameBytes.starts(with: "utun".utf8) else {
            return false
        }
        return ifNameBytes.dropFirst(4).allSatisfy { byte in
            byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")
        }
    }

    /// Applies `NEPacketTunnelNetworkSettings` to the tunnel provider and resolves the `utun` file descriptor.
    /// Serialized against DNS cache flushes so timed-out operations can never interleave or clobber newer settings.
    public func configureTunnelNetworkSettings(
        mtu: Int,
        enableIPv6: Bool,
        bypassAPNs: Bool = true,
        blockIPv6Leaks: Bool = true,
        networkHasIPv4: Bool = true,
        markReasserting: Bool = false,
        existingTunFD: Int32 = -1
    ) async throws -> Int32 {
        await acquireSettingsGate()
        defer { releaseSettingsGate() }

        guard !Task.isCancelled else {
            throw CancellationError()
        }
        guard let tunnel, !tunnel.isServiceStopped else {
            throw NSError(domain: "TunnelPlatformInterface", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Tunnel provider is stopped or unavailable.",
            ])
        }

        if markReasserting {
            beginReasserting()
        }
        defer {
            if markReasserting {
                endReasserting()
            }
        }

        let settingsBox = UncheckedSendable(
            buildNetworkSettings(
                mtu: mtu,
                enableIPv6: enableIPv6,
                bypassAPNs: bypassAPNs,
                blockIPv6Leaks: blockIPv6Leaks,
                networkHasIPv4: networkHasIPv4
            )
        )
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            tunnel.setTunnelNetworkSettings(settingsBox.value) { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }

        guard !Task.isCancelled, let activeTunnel = self.tunnel, !activeTunnel.isServiceStopped else {
            throw CancellationError()
        }

        state.withLock { state in
            state.networkSettings = settingsBox
        }

        if existingTunFD >= 0 {
            if Self.isValidFileDescriptor(existingTunFD) {
                return existingTunFD
            }
            // NE closed the original utun descriptor; stop Xray before re-scanning so we never alias its dup.
            if engine.isRunning() {
                try? engine.stop()
            }
        }

        let tunFD = resolveTunnelFileDescriptor()
        guard tunFD >= 0 else {
            throw NSError(domain: "TunnelPlatformInterface", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Missing TUN file descriptor after applying tunnel network settings.",
            ])
        }
        return tunFD
    }

    /// Resolves the `utun` file descriptor using public POSIX socket scanning (`LibXrayGetTunnelFileDescriptor()`) first.
    /// Non-App Store builds keep a fallback to `NEPacketTunnelFlow` KVC if the descriptor scan misses.
    public func resolveTunnelFileDescriptor() -> Int32 {
        let fdFromScan = engine.getTunnelFileDescriptor()
        if fdFromScan >= 0 {
            return fdFromScan
        }

        #if !APP_STORE
        if let tunFd = tunnel?.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, tunFd >= 0 {
            return tunFd
        }
        #endif

        return -1
    }

    private static func apnsExcludedIPv4Routes() -> [NEIPv4Route] {
        XrayConfigGenerator.appleAPNsIPv4CIDRs.compactMap(makeIPv4Route(fromCIDR:))
    }

    private static func apnsExcludedIPv6Routes() -> [NEIPv6Route] {
        XrayConfigGenerator.appleAPNsIPv6CIDRs.compactMap(makeIPv6Route(fromCIDR:))
    }

    private static func makeIPv4Route(fromCIDR cidr: String) -> NEIPv4Route? {
        let parts = cidr.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2,
              let prefix = Int(parts[1]),
              (0...32).contains(prefix)
        else {
            return nil
        }
        let address = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !address.isEmpty else { return nil }
        let maskBits: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << UInt32(32 - prefix))
        let subnetMask = "\((maskBits >> 24) & 0xFF).\((maskBits >> 16) & 0xFF).\((maskBits >> 8) & 0xFF).\(maskBits & 0xFF)"
        return NEIPv4Route(destinationAddress: address, subnetMask: subnetMask)
    }

    private static func makeIPv6Route(fromCIDR cidr: String) -> NEIPv6Route? {
        let parts = cidr.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2,
              let prefix = Int(parts[1]),
              (0...128).contains(prefix)
        else {
            return nil
        }
        let address = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !address.isEmpty else { return nil }
        return NEIPv6Route(destinationAddress: address, networkPrefixLength: NSNumber(value: prefix))
    }

    // MARK: - Network Path Monitoring

    public func startNetworkPathMonitor() {
        if state.withLock({ $0.nwMonitor != nil }) {
            return
        }
        let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.other, .loopback])
        let monitorBox = UncheckedSendable(monitor)
        let shouldStart = state.withLock { state -> Bool in
            guard state.nwMonitor == nil else { return false }
            state.nwMonitor = monitorBox
            state.lastNetworkPath = nil
            state.lastPathStatus = nil
            state.lastGatewaySignature = nil
            state.lastInterfaceIndex = nil
            state.lastInterfaceType = nil
            state.lastInterfaceName = nil
            state.currentPhysicalInterfaceName = nil
            state.hasReceivedInitialPath = false
            return true
        }
        guard shouldStart else { return }

        monitor.pathUpdateHandler = { [weak self] path in
            self?.handleNetworkPathUpdate(path)
        }
        monitor.start(queue: monitorQueue)
    }

    /// Starts the network path monitor (idempotently) and waits up to `timeoutSeconds`
    /// for the initial satisfied `NWPath` snapshot so cold-start routing uses real
    /// IPv4/IPv6 capability and interface type. Falls back to `NetworkInterfaceProbe.hasActiveIPv4()`
    /// if no satisfied path arrives before the deadline or if torn down early.
    public func awaitInitialPathSnapshot(timeoutSeconds: TimeInterval = 0.4) async -> Bool {
        startNetworkPathMonitor()

        if let known = state.withLock({ state -> Bool? in
            state.hasReceivedInitialPath ? state.currentNetworkHasIPv4 : nil
        }) {
            return known
        }

        let waiterID = UUID()
        let resolved: Bool? = await withCheckedContinuation { (continuation: CheckedContinuation<Bool?, Never>) in
            let immediate: Bool? = state.withLock { state in
                if state.hasReceivedInitialPath {
                    return state.currentNetworkHasIPv4
                }
                state.initialPathWaiters[waiterID] = continuation
                return nil
            }
            if let immediate {
                continuation.resume(returning: immediate)
                return
            }
            monitorQueue.asyncAfter(deadline: .now() + max(0, timeoutSeconds)) { [weak self] in
                guard let self else { return }
                let timedOutWaiter = self.state.withLock { state in
                    state.initialPathWaiters.removeValue(forKey: waiterID)
                }
                timedOutWaiter?.resume(returning: nil)
            }
        }

        if let resolved {
            return resolved
        }
        let probed = NetworkInterfaceProbe.hasActiveIPv4()
        state.withLock { state in
            if !state.hasReceivedInitialPath {
                state.currentNetworkHasIPv4 = probed
            }
        }
        return probed
    }

    public func stopNetworkPathMonitor() {
        let snapshot = state.withLock { state -> (UncheckedSendable<NWPathMonitor>?, [CheckedContinuation<Bool?, Never>]) in
            let existing = state.nwMonitor
            state.nwMonitor = nil
            state.lastNetworkPath = nil
            state.lastPathStatus = nil
            state.lastGatewaySignature = nil
            state.lastInterfaceIndex = nil
            state.lastInterfaceType = nil
            state.lastInterfaceName = nil
            state.currentPhysicalInterfaceName = nil
            state.hasReceivedInitialPath = false
            let waiters = Array(state.initialPathWaiters.values)
            state.initialPathWaiters.removeAll()
            return (existing, waiters)
        }
        snapshot.0?.value.cancel()
        for waiter in snapshot.1 {
            waiter.resume(returning: nil)
        }
    }

    private func handleNetworkPathUpdate(_ path: Network.NWPath) {
        guard let tunnel, !tunnel.isServiceStopped else { return }

        let description = describeNetworkPath(path)
        let status = path.status
        let physicalInterfaces = (status != .unsatisfied)
            ? path.availableInterfaces.filter { $0.type != .other && $0.type != .loopback }
            : []
        let primaryInterface = physicalInterfaces.first(where: { path.usesInterfaceType($0.type) })
            ?? physicalInterfaces.first
        if status == .satisfied && primaryInterface == nil {
            return
        }
        let currentIndex: Int32 = primaryInterface.map { Int32($0.index) } ?? -1
        let currentType = primaryInterface?.type
        let currentInterfaceName: String? = primaryInterface.flatMap { iface in
            Self.isPhysicalInterfaceName(iface.name) ? iface.name : nil
        }
        let hasIPv4 = (status == .satisfied) ? path.supportsIPv4 : state.withLock { $0.currentNetworkHasIPv4 }
        let gateways = path.gateways.map { "\($0)" }.sorted().joined(separator: ",")

        let transition = state.withLock { state -> PathTransition in
            let prevHasIPv4 = state.currentNetworkHasIPv4
            var waitersToResume: [CheckedContinuation<Bool?, Never>] = []
            if status == .satisfied {
                state.currentNetworkHasIPv4 = path.supportsIPv4
                state.currentInterfaceType = currentType
                if let currentInterfaceName {
                    state.currentPhysicalInterfaceName = currentInterfaceName
                }
                state.hasReceivedInitialPath = true
                if !state.initialPathWaiters.isEmpty {
                    waitersToResume = Array(state.initialPathWaiters.values)
                    state.initialPathWaiters.removeAll()
                }
            }
            if description == state.lastNetworkPath {
                return PathTransition(
                    duplicate: true,
                    previousStatus: nil,
                    previousInterfaceIndex: nil,
                    previousInterfaceType: nil,
                    previousInterfaceName: nil,
                    previousGatewaySignature: nil,
                    previousHasIPv4: prevHasIPv4,
                    initialPathWaiters: waitersToResume
                )
            }
            let prevStatus = state.lastPathStatus
            let prevIndex = state.lastInterfaceIndex
            let prevType = state.lastInterfaceType
            let prevName = state.lastInterfaceName
            let prevGateway = state.lastGatewaySignature
            state.lastNetworkPath = description
            state.lastPathStatus = status
            state.lastInterfaceIndex = currentIndex
            state.lastInterfaceType = currentType
            if let currentInterfaceName {
                state.lastInterfaceName = currentInterfaceName
            }
            state.lastGatewaySignature = gateways
            return PathTransition(
                duplicate: false,
                previousStatus: prevStatus,
                previousInterfaceIndex: prevIndex,
                previousInterfaceType: prevType,
                previousInterfaceName: prevName,
                previousGatewaySignature: prevGateway,
                previousHasIPv4: prevHasIPv4,
                initialPathWaiters: waitersToResume
            )
        }

        for waiter in transition.initialPathWaiters {
            waiter.resume(returning: path.supportsIPv4)
        }

        guard !transition.duplicate else { return }
        Self.logger.debug("Network path updated: \(description, privacy: .public)")

        if status == .satisfied,
           let ifaceName = currentInterfaceName,
           ifaceName != transition.previousInterfaceName
        {
            engine.setPhysicalInterface(ifaceName)
        }

        // First callback only establishes the baseline; never reset sockets on monitor startup.
        guard let previousStatus = transition.previousStatus else { return }
        guard status == .satisfied else { return }

        let recoveredFromOffline = (previousStatus == .unsatisfied)
        let primaryTypeChanged = transition.previousInterfaceType != nil
            && currentType != nil
            && transition.previousInterfaceType != currentType
        let ipv4AvailabilityChanged = transition.previousHasIPv4 != hasIPv4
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
        // IPv4/NAT64 changes, or real gateway changes) while ignoring harmless Dual-SIM `availableInterfaces` churn.
        if recoveredFromOffline {
            tunnel.handleNetworkPathChange(reason: "network recovered")
        } else if primaryTypeChanged {
            tunnel.handleNetworkPathChange(reason: "primary interface type changed")
        } else if ipv4AvailabilityChanged {
            tunnel.handleNetworkPathChange(reason: "IPv4 availability changed")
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
        let physicalInterfaces = path.availableInterfaces.filter { $0.type != .other && $0.type != .loopback }
        if !physicalInterfaces.isEmpty {
            parts.append("interfaces=" + physicalInterfaces.map { "\($0.name)#\($0.index)/\($0.type)" }.joined(separator: ","))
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

    /// Flushes iOS `mDNSResponder` DNS cache by toggling ref-counted `reasserting`, applying `nil` settings,
    /// and restoring the active `NEPacketTunnelNetworkSettings` inside the serialized settings gate.
    /// Overlapping callers coalesce onto a single follow-up pass and suspend until the flush finishes.
    public func performDNSCacheFlush() async {
        guard let tunnel, !tunnel.isServiceStopped else { return }

        let isLeader = await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let immediateResult: Bool? = state.withLock { state in
                guard state.networkSettings != nil else {
                    return false
                }
                if state.isClearingDNSCache {
                    state.pendingDNSCacheClear = true
                    state.dnsFlushWaiters.append(continuation)
                    return nil
                }
                state.isClearingDNSCache = true
                state.pendingDNSCacheClear = false
                return true
            }
            if let immediateResult {
                continuation.resume(returning: immediateResult)
            }
        }

        guard isLeader else { return }
        await drainDNSCacheClearQueue()
    }

    private func drainDNSCacheClearQueue() async {
        var completedCleanup = false
        defer {
            if !completedCleanup {
                let waiters = state.withLock { state -> [CheckedContinuation<Bool, Never>] in
                    state.pendingDNSCacheClear = false
                    state.isClearingDNSCache = false
                    let pending = state.dnsFlushWaiters
                    state.dnsFlushWaiters.removeAll()
                    return pending
                }
                for waiter in waiters {
                    waiter.resume(returning: false)
                }
            }
        }

        while true {
            let stoppedBefore = (tunnel?.isServiceStopped ?? true) || Task.isCancelled
            let canProceed = state.withLock { $0.networkSettings != nil && !stoppedBefore }
            guard canProceed else { return }

            await performSingleDNSCacheFlush()

            let stoppedAfter = (tunnel?.isServiceStopped ?? true) || Task.isCancelled
            let waitersToResume: [CheckedContinuation<Bool, Never>]? = state.withLock { state in
                if state.pendingDNSCacheClear, state.networkSettings != nil, !stoppedAfter {
                    state.pendingDNSCacheClear = false
                    return nil
                }
                state.pendingDNSCacheClear = false
                state.isClearingDNSCache = false
                let pending = state.dnsFlushWaiters
                state.dnsFlushWaiters.removeAll()
                return pending
            }
            if let waitersToResume {
                completedCleanup = true
                for waiter in waitersToResume {
                    waiter.resume(returning: false)
                }
                return
            }
        }
    }

    private func performSingleDNSCacheFlush() async {
        await acquireSettingsGate()
        defer { releaseSettingsGate() }

        guard !Task.isCancelled, let tunnel, !tunnel.isServiceStopped else { return }
        guard state.withLock({ $0.networkSettings != nil }) else { return }

        beginReasserting()
        defer { endReasserting() }

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            tunnel.setTunnelNetworkSettings(nil) { _ in
                continuation.resume()
            }
        }

        // Always restore active settings if the tunnel is still alive, even if withAsyncTimeout timed out,
        // so iOS is never stranded with nil tunnel network settings.
        guard let activeTunnel = self.tunnel, !activeTunnel.isServiceStopped else { return }
        let settingsToRestoreBox = state.withLock { $0.networkSettings }
        guard let settingsToRestoreBox else { return }

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            activeTunnel.setTunnelNetworkSettings(settingsToRestoreBox.value) { error in
                if let error {
                    Self.logger.error("Failed to restore tunnel network settings after DNS flush: \(error.localizedDescription, privacy: .public)")
                }
                continuation.resume()
            }
        }
    }

    // MARK: - Teardown

    func reset() {
        let teardown = state.withLock { state -> TeardownSnapshot in
            state.networkSettings = nil
            state.pendingDNSCacheClear = false
            let existingMonitor = state.nwMonitor
            state.nwMonitor = nil
            state.lastNetworkPath = nil
            state.lastPathStatus = nil
            state.lastGatewaySignature = nil
            state.lastInterfaceIndex = nil
            state.lastInterfaceType = nil
            state.lastInterfaceName = nil
            state.currentPhysicalInterfaceName = nil
            state.hasReceivedInitialPath = false
            let pendingWaiters = state.dnsFlushWaiters
            state.dnsFlushWaiters.removeAll()
            let pendingPathWaiters = Array(state.initialPathWaiters.values)
            state.initialPathWaiters.removeAll()
            return TeardownSnapshot(
                monitor: existingMonitor,
                waiters: pendingWaiters,
                initialPathWaiters: pendingPathWaiters
            )
        }
        teardown.monitor?.value.cancel()
        for waiter in teardown.waiters {
            waiter.resume(returning: false)
        }
        for waiter in teardown.initialPathWaiters {
            waiter.resume(returning: nil)
        }
    }
}
