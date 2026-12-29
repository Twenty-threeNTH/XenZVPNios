import Foundation
@preconcurrency import LibXray
import Network
@preconcurrency import NetworkExtension
import os
import XenZCore

public final class TunnelPlatformInterface: NSObject, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.xenzvpn.ios.tunnel", category: "TunnelPlatformInterface")

    private static let tunnelRemoteAddress = "127.0.0.1"
    private static let ipv4Address = "172.19.0.1"
    private static let ipv4SubnetMask = "255.255.255.252"
    private static let ipv4DNSServer = "172.19.0.2"
    private static let ipv6Address = "fdfe:dcba:9876::1"
    private static let ipv6PrefixLength: Int = 126
    private static let ipv6DNSServer = "fdfe:dcba:9876::2"

    private struct InterfaceState: Sendable {
        var networkSettings: UncheckedSendable<NEPacketTunnelNetworkSettings>?
        var nwMonitor: UncheckedSendable<NWPathMonitor>?
        var lastNetworkPath: String?
        var lastPathStatus: Network.NWPath.Status?
        var lastGatewaySignature: String?
        var lastInterfaceIndex: Int32?
        var lastInterfaceType: NWInterface.InterfaceType?
        var isClearingDNSCache = false
        var pendingDNSCacheClear = false
        var dnsFlushWaiters: [CheckedContinuation<Bool, Never>] = []
    }

    private struct PathTransition: Sendable {
        let duplicate: Bool
        let previousStatus: Network.NWPath.Status?
        let previousInterfaceIndex: Int32?
        let previousInterfaceType: NWInterface.InterfaceType?
        let previousGatewaySignature: String?
    }

    private struct TeardownSnapshot: Sendable {
        let monitor: UncheckedSendable<NWPathMonitor>?
        let waiters: [CheckedContinuation<Bool, Never>]
    }

    private unowned let tunnel: PacketTunnelProvider
    private let state = OSAllocatedUnfairLock(initialState: InterfaceState())
    private let monitorQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.nwmonitor", qos: .utility)

    init(_ tunnel: PacketTunnelProvider) {
        self.tunnel = tunnel
    }

    // MARK: - TUN Network Settings & File Descriptor

    /// Builds `NEPacketTunnelNetworkSettings` matching Xray-core's native `tun` inbound (`utun0`).
    /// Auto MTU (`0`) resolves to `4064`; explicit values clamp to `1280...9000`.
    /// When `bypassAPNs` is enabled, excludes Apple APNs IPv4 (`17.0.0.0/8`) and IPv6 `/48` ranges
    /// at the kernel routing level so iOS push notifications bypass the tunnel even when idle.
    /// When `enableIPv6` is false and `blockIPv6Leaks` is true, still attaches `NEIPv6Settings`
    /// with a default route (keeping IPv4-only DNS) so iOS routes IPv6 into `utun0` where Xray's
    /// `block-ipv6-leak` (`::/0 -> block`) drops it instead of leaking outside the tunnel.
    public func buildNetworkSettings(
        mtu: Int,
        enableIPv6: Bool,
        bypassAPNs: Bool = true,
        blockIPv6Leaks: Bool = true
    ) -> NEPacketTunnelNetworkSettings {
        let effectiveMTU = mtu == 0 ? 4064 : max(1280, min(9000, mtu))
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: Self.tunnelRemoteAddress)
        settings.mtu = NSNumber(value: effectiveMTU)

        let ipv4Settings = NEIPv4Settings(
            addresses: [Self.ipv4Address],
            subnetMasks: [Self.ipv4SubnetMask]
        )
        ipv4Settings.includedRoutes = [NEIPv4Route.default()]
        ipv4Settings.excludedRoutes = bypassAPNs ? Self.apnsExcludedIPv4Routes() : []
        settings.ipv4Settings = ipv4Settings

        if enableIPv6 || blockIPv6Leaks {
            let ipv6Settings = NEIPv6Settings(
                addresses: [Self.ipv6Address],
                networkPrefixLengths: [NSNumber(value: Self.ipv6PrefixLength)]
            )
            ipv6Settings.includedRoutes = [NEIPv6Route.default()]
            ipv6Settings.excludedRoutes = bypassAPNs ? Self.apnsExcludedIPv6Routes() : []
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
    public func configureTunnelNetworkSettings(
        mtu: Int,
        enableIPv6: Bool,
        bypassAPNs: Bool = true,
        blockIPv6Leaks: Bool = true
    ) async throws -> Int32 {
        let settingsBox = UncheckedSendable(
            buildNetworkSettings(
                mtu: mtu,
                enableIPv6: enableIPv6,
                bypassAPNs: bypassAPNs,
                blockIPv6Leaks: blockIPv6Leaks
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

        state.withLock { state in
            state.networkSettings = settingsBox
        }

        let tunFD = resolveTunnelFileDescriptor()
        guard tunFD >= 0 else {
            throw NSError(domain: "TunnelPlatformInterface", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Missing TUN file descriptor after applying tunnel network settings.",
            ])
        }
        return tunFD
    }

    /// Resolves the `utun` file descriptor using public BSD socket scanning (`LibXrayGetTunnelFileDescriptor()`) first.
    /// Non-App Store builds keep a fallback to `NEPacketTunnelFlow` KVC if the descriptor scan misses.
    public func resolveTunnelFileDescriptor() -> Int32 {
        let fdFromScan = LibXrayGetTunnelFileDescriptor()
        if fdFromScan >= 0 {
            return fdFromScan
        }

        #if !APP_STORE
        if let tunFd = tunnel.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, tunFd >= 0 {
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
        let monitor = NWPathMonitor()
        let monitorBox = UncheckedSendable(monitor)
        let previousMonitor = state.withLock { state -> UncheckedSendable<NWPathMonitor>? in
            let old = state.nwMonitor
            state.nwMonitor = monitorBox
            state.lastNetworkPath = nil
            state.lastPathStatus = nil
            state.lastGatewaySignature = nil
            state.lastInterfaceIndex = nil
            state.lastInterfaceType = nil
            return old
        }
        previousMonitor?.value.cancel()

        monitor.pathUpdateHandler = { [weak self] path in
            self?.handleNetworkPathUpdate(path)
        }
        monitor.start(queue: monitorQueue)
    }

    public func stopNetworkPathMonitor() {
        let monitor = state.withLock { state -> UncheckedSendable<NWPathMonitor>? in
            let existing = state.nwMonitor
            state.nwMonitor = nil
            state.lastNetworkPath = nil
            state.lastPathStatus = nil
            state.lastGatewaySignature = nil
            state.lastInterfaceIndex = nil
            state.lastInterfaceType = nil
            return existing
        }
        monitor?.value.cancel()
    }

    private func handleNetworkPathUpdate(_ path: Network.NWPath) {
        guard !tunnel.isServiceStopped else { return }

        let description = describeNetworkPath(path)
        let status = path.status
        let primaryInterface = (status != .unsatisfied) ? path.availableInterfaces.first : nil
        let currentIndex: Int32 = primaryInterface.map { Int32($0.index) } ?? -1
        let currentType = primaryInterface?.type
        let gateways = path.gateways.map { "\($0)" }.sorted().joined(separator: ",")

        let transition = state.withLock { state -> PathTransition in
            if description == state.lastNetworkPath {
                return PathTransition(
                    duplicate: true,
                    previousStatus: nil,
                    previousInterfaceIndex: nil,
                    previousInterfaceType: nil,
                    previousGatewaySignature: nil
                )
            }
            let prevStatus = state.lastPathStatus
            let prevIndex = state.lastInterfaceIndex
            let prevType = state.lastInterfaceType
            let prevGateway = state.lastGatewaySignature
            state.lastNetworkPath = description
            state.lastPathStatus = status
            state.lastInterfaceIndex = currentIndex
            state.lastInterfaceType = currentType
            state.lastGatewaySignature = gateways
            return PathTransition(
                duplicate: false,
                previousStatus: prevStatus,
                previousInterfaceIndex: prevIndex,
                previousInterfaceType: prevType,
                previousGatewaySignature: prevGateway
            )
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

    /// Flushes iOS `mDNSResponder` DNS cache by toggling `reasserting`, applying `nil` settings,
    /// and restoring the active `NEPacketTunnelNetworkSettings`. Overlapping callers coalesce onto
    /// a single follow-up pass and suspend until the flush finishes.
    public func performDNSCacheFlush() async {
        guard !tunnel.isServiceStopped else { return }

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
            let stoppedBefore = tunnel.isServiceStopped
            let canProceed = state.withLock { $0.networkSettings != nil && !stoppedBefore }
            guard canProceed else { return }

            await performSingleDNSCacheFlush()

            let stoppedAfter = tunnel.isServiceStopped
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
        tunnel.reasserting = true
        defer { tunnel.reasserting = false }

        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            tunnel.setTunnelNetworkSettings(nil) { _ in
                continuation.resume()
            }
        }

        guard !tunnel.isServiceStopped else { return }
        let settingsToRestoreBox = state.withLock { $0.networkSettings }
        guard let settingsToRestoreBox else {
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
            let pendingWaiters = state.dnsFlushWaiters
            state.dnsFlushWaiters.removeAll()
            return TeardownSnapshot(monitor: existingMonitor, waiters: pendingWaiters)
        }
        teardown.monitor?.value.cancel()
        for waiter in teardown.waiters {
            waiter.resume(returning: false)
        }
    }
}
