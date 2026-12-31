import Foundation
@preconcurrency import LibXray
import Network
import os
import XenZCore

enum LatencyTester {
    private static let sharedQueue = DispatchQueue(
        label: "com.xenzvpn.ios.ping.shared",
        qos: .utility,
        attributes: .concurrent
    )
    private static let dnsQueue = DispatchQueue(
        label: "com.xenzvpn.ios.ping.dns",
        qos: .utility,
        attributes: .concurrent
    )
    private static let dnsSemaphore = DispatchSemaphore(value: 4)
    private static let xrayTestQueue = DispatchQueue(
        label: "com.xenzvpn.ios.ping.xraytest",
        qos: .utility
    )

    private struct NodeTestResultDTO: Decodable, Sendable {
        let latencyMs: Int?
        let statusCode: Int?
        let warpStatus: String?
        let error: String?
    }

    private final class TCPProbeBox: Sendable {
        private struct State {
            var connection: NWConnection?
            var startTime: CFAbsoluteTime
            var continuation: CheckedContinuation<Int?, Never>?
            var timeoutWorkItem: DispatchWorkItem?
            var finished = false
            var cancelledBeforeAttach = false
        }

        private let rejectVPNPath: Bool
        private let state: OSAllocatedUnfairLock<State>

        init(connection: NWConnection, rejectVPNPath: Bool) {
            self.rejectVPNPath = rejectVPNPath
            self.state = OSAllocatedUnfairLock(uncheckedState: State(
                connection: connection,
                startTime: CFAbsoluteTimeGetCurrent()
            ))
        }

        func attach(continuation: CheckedContinuation<Int?, Never>, timeout: TimeInterval, queue: DispatchQueue) {
            let workItem = DispatchWorkItem { [weak self] in
                self?.finish(nil)
            }

            let connectionToStart: NWConnection? = state.withLockUnchecked { s in
                if s.finished || s.cancelledBeforeAttach || Task.isCancelled {
                    s.finished = true
                    let conn = s.connection
                    s.connection = nil
                    conn?.stateUpdateHandler = nil
                    conn?.cancel()
                    return nil
                }
                s.continuation = continuation
                s.timeoutWorkItem = workItem
                s.startTime = CFAbsoluteTimeGetCurrent()
                return s.connection
            }

            guard let connectionToStart else {
                continuation.resume(returning: nil)
                return
            }

            let rejectVPN = rejectVPNPath
            connectionToStart.stateUpdateHandler = { [weak self] connState in
                guard let self else { return }
                switch connState {
                case .ready:
                    if rejectVPN && connectionToStart.currentPath?.usesInterfaceType(.other) == true {
                        self.finish(nil)
                        return
                    }
                    let started: CFAbsoluteTime = self.state.withLockUnchecked { $0.startTime }
                    let elapsedMs = max(1, Int((CFAbsoluteTimeGetCurrent() - started) * 1000))
                    self.finish(elapsedMs)
                case .waiting(let error):
                    if LatencyTester.isTerminalWaitingError(error) {
                        self.finish(nil)
                    }
                case .failed, .cancelled:
                    self.finish(nil)
                default:
                    break
                }
            }
            connectionToStart.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout, execute: workItem)
        }

        func cancel() {
            let pending: (NWConnection?, CheckedContinuation<Int?, Never>?, DispatchWorkItem?) = state.withLockUnchecked { s in
                s.cancelledBeforeAttach = true
                let conn = s.connection
                s.connection = nil
                let timeoutItem = s.timeoutWorkItem
                s.timeoutWorkItem = nil
                if !s.finished, let existing = s.continuation {
                    s.finished = true
                    s.continuation = nil
                    return (conn, existing, timeoutItem)
                }
                return (conn, nil, timeoutItem)
            }

            pending.2?.cancel()
            pending.0?.stateUpdateHandler = nil
            pending.0?.cancel()
            pending.1?.resume(returning: nil)
        }

        func finish(_ value: Int?) {
            let pending: (NWConnection?, CheckedContinuation<Int?, Never>?, DispatchWorkItem?)? = state.withLockUnchecked { s in
                guard !s.finished else { return nil }
                s.finished = true
                let conn = s.connection
                s.connection = nil
                let cont = s.continuation
                s.continuation = nil
                let timeoutItem = s.timeoutWorkItem
                s.timeoutWorkItem = nil
                return (conn, cont, timeoutItem)
            }
            guard let (conn, cont, timeoutItem) = pending else { return }
            timeoutItem?.cancel()
            conn?.stateUpdateHandler = nil
            conn?.cancel()
            cont?.resume(returning: value)
        }
    }

    enum OfflineProbeKind: Sendable {
        case tcp
        case quic
        case silentUDP
    }

    static func offlineProbeKind(for node: VPNNode) -> OfflineProbeKind {
        switch node.protocol {
        case .wireguard:
            return .silentUDP
        case .hysteria2:
            return (node.obfsType?.isEmpty == false) ? .silentUDP : .quic
        case .tuic:
            return .quic
        default:
            if node.transport?.type == .kcp {
                return .silentUDP
            }
            return .tcp
        }
    }

    private static func ipLiteralFamily(_ value: String) -> NWProtocolIP.Options.Version? {
        let normalized = VPNNode.normalizeHost(value)
        guard !normalized.isEmpty else { return nil }
        var ipv4 = in_addr()
        if inet_pton(AF_INET, normalized, &ipv4) == 1 { return .v4 }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, normalized, &ipv6) == 1 { return .v6 }
        return nil
    }

    private static func resolveIPForProbe(_ host: String, ipv4Only: Bool, timeout: TimeInterval) async -> String? {
        if Task.isCancelled { return nil }
        let trimmed = VPNNode.normalizeHost(host)
        guard !trimmed.isEmpty else { return nil }
        if ipLiteralFamily(trimmed) != nil {
            return trimmed
        }
        if let embedded = XrayConfigGenerator.extractEmbeddedIP(from: trimmed) {
            return embedded
        }
        let resolved = await resolveHost(trimmed, ipv4Only: ipv4Only, timeout: min(1.5, timeout))
        return resolved.first
    }

    private static func isTerminalWaitingError(_ error: NWError) -> Bool {
        guard case .posix(let code) = error else { return false }
        switch code {
        case .ECONNREFUSED, .ENETUNREACH, .EHOSTUNREACH, .EHOSTDOWN,
             .EACCES, .EPERM, .EADDRNOTAVAIL, .ENETDOWN:
            return true
        default:
            return false
        }
    }

    actor ProbeHostLimiter {
        static let shared = ProbeHostLimiter(maxPerHost: 2)

        private struct Waiter: Sendable {
            let id: UUID
            let keys: [String]
            let continuation: CheckedContinuation<Bool, Never>
        }

        private let maxPerHost: Int
        private var activeCounts: [String: Int] = [:]
        private var waiters: [Waiter] = []

        init(maxPerHost: Int = 2) {
            self.maxPerHost = max(1, maxPerHost)
        }

        func withPermit<T: Sendable>(
            keys rawKeys: [String],
            operation: @Sendable () async -> T?
        ) async -> T? {
            var uniqueKeys = Set<String>()
            for raw in rawKeys {
                if let normalized = LatencyTester.normalizedHostKey(raw) {
                    uniqueKeys.insert(normalized)
                }
            }
            let keys = Array(uniqueKeys).sorted()
            guard !keys.isEmpty else {
                return await operation()
            }
            guard await acquire(keys: keys) else {
                return nil
            }
            defer { release(keys: keys) }
            guard !Task.isCancelled else { return nil }
            return await operation()
        }

        private func canAcquire(_ keys: [String]) -> Bool {
            keys.allSatisfy { (activeCounts[$0] ?? 0) < maxPerHost }
        }

        private func markAcquired(_ keys: [String]) {
            for key in keys {
                activeCounts[key, default: 0] += 1
            }
        }

        private func acquire(keys: [String]) async -> Bool {
            if Task.isCancelled { return false }
            if canAcquire(keys) {
                markAcquired(keys)
                return true
            }
            let id = UUID()
            return await withTaskCancellationHandler {
                await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                    if Task.isCancelled {
                        continuation.resume(returning: false)
                        return
                    }
                    if canAcquire(keys) {
                        markAcquired(keys)
                        continuation.resume(returning: true)
                        return
                    }
                    waiters.append(Waiter(id: id, keys: keys, continuation: continuation))
                }
            } onCancel: {
                Task { await self.cancelWaiter(id: id) }
            }
        }

        private func cancelWaiter(id: UUID) {
            guard let idx = waiters.firstIndex(where: { $0.id == id }) else { return }
            let waiter = waiters.remove(at: idx)
            waiter.continuation.resume(returning: false)
        }

        private func release(keys: [String]) {
            for key in keys {
                let next = (activeCounts[key] ?? 0) - 1
                if next <= 0 {
                    activeCounts.removeValue(forKey: key)
                } else {
                    activeCounts[key] = next
                }
            }
            drainWaiters()
        }

        private func drainWaiters() {
            var idx = 0
            while idx < waiters.count {
                let candidate = waiters[idx]
                if canAcquire(candidate.keys) {
                    waiters.remove(at: idx)
                    markAcquired(candidate.keys)
                    candidate.continuation.resume(returning: true)
                } else {
                    idx += 1
                }
            }
        }
    }

    static func normalizedHostKey(_ raw: String?) -> String? {
        guard let raw else { return nil }
        var candidate = VPNNode.normalizeHost(raw).lowercased()
        guard !candidate.isEmpty else { return nil }
        if candidate.hasPrefix("["),
           let closeIdx = candidate.firstIndex(of: "]")
        {
            let inner = String(candidate[candidate.index(after: candidate.startIndex)..<closeIdx])
            candidate = VPNNode.normalizeHost(inner).lowercased()
        } else if let colonIdx = candidate.lastIndex(of: ":"),
                  candidate.firstIndex(of: ":") == colonIdx
        {
            let portPart = candidate[candidate.index(after: colonIdx)...]
            if !portPart.isEmpty && portPart.allSatisfy(\.isNumber) {
                candidate = String(candidate[..<colonIdx])
            }
        }
        while candidate.hasSuffix(".") {
            candidate.removeLast()
        }
        candidate = VPNNode.normalizeHost(candidate).lowercased()
        return candidate.isEmpty ? nil : candidate
    }

    static func hostLimiterKeys(for node: VPNNode, resolvedIP: String? = nil) -> [String] {
        var keys = Set<String>()
        for candidate in [node.transport?.host, node.tls?.serverName, node.server, resolvedIP] {
            if let key = normalizedHostKey(candidate) {
                keys.insert(key)
            }
        }
        return Array(keys).sorted()
    }

    static func measureTCP(host: String, port: Int, ipv4Only: Bool = true, bypassVPN: Bool = true, timeout: TimeInterval = 2.5) async -> Int? {
        let normalizedHost = VPNNode.normalizeHost(host)
        guard (1...65535).contains(port),
              let resolvedIP = await resolveIPForProbe(normalizedHost, ipv4Only: ipv4Only, timeout: timeout)
        else {
            return nil
        }
        return await ProbeHostLimiter.shared.withPermit(keys: [normalizedHost, resolvedIP]) {
            await measureTCPResolved(ip: resolvedIP, port: port, bypassVPN: bypassVPN, timeout: timeout)
        }
    }

    private static func measureTCPResolved(ip resolvedIP: String, port: Int, bypassVPN: Bool, timeout: TimeInterval) async -> Int? {
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(port))
        else {
            return nil
        }

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.connectionTimeout = max(1, Int(ceil(timeout)))
        let parameters = NWParameters(tls: nil, tcp: tcpOptions)
        if bypassVPN {
            parameters.prohibitedInterfaceTypes = [.other]
        }
        if let family = ipLiteralFamily(resolvedIP),
           let ipOptions = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options
        {
            ipOptions.version = family
        }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(resolvedIP), port: nwPort)
        let connection = NWConnection(to: endpoint, using: parameters)
        let box = TCPProbeBox(connection: connection, rejectVPNPath: bypassVPN)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                box.attach(continuation: continuation, timeout: timeout, queue: sharedQueue)
            }
        } onCancel: {
            box.cancel()
        }
    }

    private final class DNSProbeBox: Sendable {
        private struct State {
            var continuation: CheckedContinuation<[String], Never>?
            var timeoutWorkItem: DispatchWorkItem?
            var finished = false
            var cancelledBeforeAttach = false
        }

        private let state = OSAllocatedUnfairLock(uncheckedState: State())

        func attach(
            host: String,
            ipv4Only: Bool,
            timeout: TimeInterval,
            continuation: CheckedContinuation<[String], Never>,
            timeoutQueue: DispatchQueue,
            dnsQueue: DispatchQueue
        ) {
            let clampedTimeout = max(0.2, timeout)
            let workItem = DispatchWorkItem { [weak self] in
                self?.finish([])
            }
            let attached: Bool = state.withLockUnchecked { s in
                if s.finished || s.cancelledBeforeAttach || Task.isCancelled {
                    s.finished = true
                    return false
                }
                s.continuation = continuation
                s.timeoutWorkItem = workItem
                return true
            }
            guard attached else {
                continuation.resume(returning: [])
                return
            }

            timeoutQueue.asyncAfter(deadline: .now() + clampedTimeout, execute: workItem)
            dnsQueue.async { [weak self] in
                guard let self else { return }
                let acquireTimeout = DispatchTime.now() + clampedTimeout
                guard LatencyTester.dnsSemaphore.wait(timeout: acquireTimeout) == .success else {
                    self.finish([])
                    return
                }
                defer { LatencyTester.dnsSemaphore.signal() }
                let alreadyDone: Bool = self.state.withLockUnchecked { $0.finished || $0.cancelledBeforeAttach }
                guard !alreadyDone else { return }
                let addresses = LatencyTester.resolveHostBlocking(host, ipv4Only: ipv4Only)
                self.finish(addresses)
            }
        }

        func cancel() {
            finish([])
        }

        private func finish(_ addresses: [String]) {
            let pending: (CheckedContinuation<[String], Never>?, DispatchWorkItem?) = state.withLockUnchecked { s in
                s.cancelledBeforeAttach = true
                let timeoutItem = s.timeoutWorkItem
                s.timeoutWorkItem = nil
                if !s.finished, let existing = s.continuation {
                    s.finished = true
                    s.continuation = nil
                    return (existing, timeoutItem)
                }
                return (nil, timeoutItem)
            }
            pending.1?.cancel()
            pending.0?.resume(returning: addresses)
        }
    }

    static func resolveHost(_ host: String, ipv4Only: Bool = false, timeout: TimeInterval = 2.0) async -> [String] {
        let trimmed = VPNNode.normalizeHost(host)
        guard !trimmed.isEmpty else { return [] }

        var ipv4 = in_addr()
        if inet_pton(AF_INET, trimmed, &ipv4) == 1 {
            return [trimmed]
        }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, trimmed, &ipv6) == 1 {
            return ipv4Only ? [] : [trimmed]
        }
        if let embedded = XrayConfigGenerator.extractEmbeddedIP(from: trimmed) {
            return [embedded]
        }

        let box = DNSProbeBox()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                box.attach(
                    host: trimmed,
                    ipv4Only: ipv4Only,
                    timeout: timeout,
                    continuation: continuation,
                    timeoutQueue: sharedQueue,
                    dnsQueue: dnsQueue
                )
            }
        } onCancel: {
            box.cancel()
        }
    }

    private static func resolveHostBlocking(_ host: String, ipv4Only: Bool) -> [String] {
        var hints = addrinfo()
        hints.ai_family = ipv4Only ? AF_INET : AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM

        var resultPointer: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, nil, &hints, &resultPointer)
        guard status == 0, let first = resultPointer else { return [] }
        defer { freeaddrinfo(first) }

        var addresses: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let current = cursor {
            let family = current.pointee.ai_family
            if family == AF_INET, let sa = current.pointee.ai_addr {
                var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                withUnsafeTemporaryAllocation(of: CChar.self, capacity: Int(INET_ADDRSTRLEN)) { buf in
                    if let base = buf.baseAddress,
                       inet_ntop(AF_INET, &sin, base, socklen_t(INET_ADDRSTRLEN)) != nil
                    {
                        let ip = String(cString: base)
                        if !addresses.contains(ip) {
                            addresses.append(ip)
                        }
                    }
                }
            } else if !ipv4Only, family == AF_INET6, let sa = current.pointee.ai_addr {
                var sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                withUnsafeTemporaryAllocation(of: CChar.self, capacity: Int(INET6_ADDRSTRLEN)) { buf in
                    if let base = buf.baseAddress,
                       inet_ntop(AF_INET6, &sin6, base, socklen_t(INET6_ADDRSTRLEN)) != nil
                    {
                        let ip = String(cString: base)
                        if !addresses.contains(ip) {
                            addresses.append(ip)
                        }
                    }
                }
            }
            cursor = current.pointee.ai_next
        }
        return addresses
    }

    private final class QUICProbeBox: Sendable {
        private struct State {
            var connection: NWConnection?
            var startTime: CFAbsoluteTime?
            var continuation: CheckedContinuation<Int?, Never>?
            var timeoutWorkItem: DispatchWorkItem?
            var finished = false
            var cancelledBeforeAttach = false
        }

        private let rejectVPNPath: Bool
        private let packet: Data
        private let state: OSAllocatedUnfairLock<State>

        init(connection: NWConnection, packet: Data, rejectVPNPath: Bool) {
            self.packet = packet
            self.rejectVPNPath = rejectVPNPath
            self.state = OSAllocatedUnfairLock(uncheckedState: State(connection: connection))
        }

        func attach(continuation: CheckedContinuation<Int?, Never>, timeout: TimeInterval, queue: DispatchQueue) {
            let workItem = DispatchWorkItem { [weak self] in
                self?.finish(nil)
            }
            let connectionToStart: NWConnection? = state.withLockUnchecked { s in
                if s.finished || s.cancelledBeforeAttach || Task.isCancelled {
                    s.finished = true
                    let conn = s.connection
                    s.connection = nil
                    conn?.stateUpdateHandler = nil
                    conn?.cancel()
                    return nil
                }
                s.continuation = continuation
                s.timeoutWorkItem = workItem
                return s.connection
            }
            guard let connectionToStart else {
                continuation.resume(returning: nil)
                return
            }

            let rejectVPN = rejectVPNPath
            let probePacket = packet
            connectionToStart.stateUpdateHandler = { [weak self] connState in
                guard let self else { return }
                switch connState {
                case .ready:
                    if rejectVPN && connectionToStart.currentPath?.usesInterfaceType(.other) == true {
                        self.finish(nil)
                        return
                    }
                    let shouldSend: Bool = self.state.withLockUnchecked { s in
                        if !s.finished && s.startTime == nil {
                            s.startTime = CFAbsoluteTimeGetCurrent()
                            return true
                        }
                        return false
                    }
                    guard shouldSend else { return }
                    connectionToStart.receiveMessage { [weak self] content, _, _, error in
                        guard let self else { return }
                        if error != nil {
                            self.finish(nil)
                            return
                        }
                        guard let content, !content.isEmpty else {
                            self.finish(nil)
                            return
                        }
                        let started: CFAbsoluteTime? = self.state.withLockUnchecked { $0.startTime }
                        let elapsed = started.map { max(1, Int((CFAbsoluteTimeGetCurrent() - $0) * 1000)) }
                        self.finish(elapsed)
                    }
                    connectionToStart.send(content: probePacket, completion: .contentProcessed { [weak self] sendError in
                        if sendError != nil {
                            self?.finish(nil)
                        }
                    })
                case .waiting(let error):
                    if LatencyTester.isTerminalWaitingError(error) {
                        self.finish(nil)
                    }
                case .failed, .cancelled:
                    self.finish(nil)
                default:
                    break
                }
            }
            connectionToStart.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout, execute: workItem)
        }

        func cancel() {
            let pending: (NWConnection?, CheckedContinuation<Int?, Never>?, DispatchWorkItem?) = state.withLockUnchecked { s in
                s.cancelledBeforeAttach = true
                let conn = s.connection
                s.connection = nil
                let timeoutItem = s.timeoutWorkItem
                s.timeoutWorkItem = nil
                if !s.finished, let existing = s.continuation {
                    s.finished = true
                    s.continuation = nil
                    return (conn, existing, timeoutItem)
                }
                return (conn, nil, timeoutItem)
            }
            pending.2?.cancel()
            pending.0?.stateUpdateHandler = nil
            pending.0?.cancel()
            pending.1?.resume(returning: nil)
        }

        private func finish(_ value: Int?) {
            let pending: (NWConnection?, CheckedContinuation<Int?, Never>?, DispatchWorkItem?)? = state.withLockUnchecked { s in
                guard !s.finished else { return nil }
                s.finished = true
                let conn = s.connection
                s.connection = nil
                let cont = s.continuation
                s.continuation = nil
                let timeoutItem = s.timeoutWorkItem
                s.timeoutWorkItem = nil
                return (conn, cont, timeoutItem)
            }
            guard let (conn, cont, timeoutItem) = pending else { return }
            timeoutItem?.cancel()
            conn?.stateUpdateHandler = nil
            conn?.cancel()
            cont?.resume(returning: value)
        }
    }

    private static func makeQUICVersionNegotiationProbe() -> Data {
        var packet = Data(count: 1200)
        packet[0] = 0xC0 // RFC 9000 Long Header
        packet[1] = 0x0A
        packet[2] = 0x0A
        packet[3] = 0x0A
        packet[4] = 0x0A // Reserved/greased version triggers Version Negotiation reply
        packet[5] = 0x08 // DCID length = 8
        for i in 6..<14 { packet[i] = UInt8.random(in: 0...255) }
        packet[14] = 0x08 // SCID length = 8
        for i in 15..<23 { packet[i] = UInt8.random(in: 0...255) }
        return packet
    }

    static func measureQUICProbe(host: String, port: Int, ipv4Only: Bool = true, bypassVPN: Bool = true, timeout: TimeInterval = 2.0) async -> Int? {
        let normalizedHost = VPNNode.normalizeHost(host)
        guard (1...65535).contains(port),
              let resolvedIP = await resolveIPForProbe(normalizedHost, ipv4Only: ipv4Only, timeout: timeout)
        else {
            return nil
        }
        return await ProbeHostLimiter.shared.withPermit(keys: [normalizedHost, resolvedIP]) {
            await measureQUICProbeResolved(ip: resolvedIP, port: port, bypassVPN: bypassVPN, timeout: timeout)
        }
    }

    private static func measureQUICProbeResolved(ip resolvedIP: String, port: Int, bypassVPN: Bool, timeout: TimeInterval) async -> Int? {
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(port))
        else {
            return nil
        }

        let parameters = NWParameters.udp
        if bypassVPN {
            parameters.prohibitedInterfaceTypes = [.other]
        }
        if let family = ipLiteralFamily(resolvedIP),
           let ipOptions = parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options
        {
            ipOptions.version = family
        }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(resolvedIP), port: nwPort)
        let connection = NWConnection(to: endpoint, using: parameters)
        let box = QUICProbeBox(connection: connection, packet: makeQUICVersionNegotiationProbe(), rejectVPNPath: bypassVPN)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                box.attach(continuation: continuation, timeout: timeout, queue: sharedQueue)
            }
        } onCancel: {
            box.cancel()
        }
    }

    // MARK: - Ephemeral Zero-TUN Xray Probe for Silent UDP (WARP+ / WireGuard / Obfs HY2 / mKCP)

    private struct SilentUDPProbeOutcome: Sendable {
        let latencyMs: Int?
        let warpStatus: String?
        let error: String?
    }

    /// Probes a node end-to-end through an ephemeral zero-TUN Xray-core instance (`LibXrayTestNode`).
    /// Works offline and across inactive profiles for WireGuard/WARP+, obfs Hysteria2, mKCP, and chained detours.
    static func measureSilentUDP(
        node: VPNNode,
        allNodes: [VPNNode] = [],
        settings: VPNSettings = VPNSettings(),
        testURL: String? = nil,
        timeoutMs: Int = 5500
    ) async -> (latencyMs: Int?, warpStatus: String?, error: String?) {
        guard node.isXraySupported else {
            return (nil, nil, node.xrayCompatibilityWarning ?? "Protocol is not supported by Xray-core.")
        }

        let limiterKeys = hostLimiterKeys(for: node)
        let outcome = await ProbeHostLimiter.shared.withPermit(keys: limiterKeys) {
            await measureSilentUDPWithoutPermit(
                node: node,
                allNodes: allNodes,
                settings: settings,
                testURL: testURL,
                timeoutMs: timeoutMs
            )
        }
        if let outcome {
            return (outcome.latencyMs, outcome.warpStatus, outcome.error)
        }
        return (nil, nil, "Cancelled")
    }

    private static func measureSilentUDPWithoutPermit(
        node: VPNNode,
        allNodes: [VPNNode] = [],
        settings: VPNSettings = VPNSettings(),
        testURL: String? = nil,
        timeoutMs: Int = 5500
    ) async -> SilentUDPProbeOutcome {
        guard node.isXraySupported else {
            return SilentUDPProbeOutcome(
                latencyMs: nil,
                warpStatus: nil,
                error: node.xrayCompatibilityWarning ?? "Protocol is not supported by Xray-core."
            )
        }

        let clampedTimeout = max(500, min(15_000, timeoutMs))
        let networkHasIPv4 = NetworkInterfaceProbe.hasActiveIPv4()
        let ipv4Only = !settings.enableIPv6 && networkHasIPv4

        // Pre-resolve the node and any detour chain hops so Xray doesn't stall on DNS inside the test.
        var preResolved: [String: [String]] = [:]
        var chainNodes: [VPNNode] = [node]
        let nodesByID = Dictionary(allNodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var visited: Set<UUID> = [node.id]
        var cursorDetour = node.detourNodeID
        while let detourID = cursorDetour, visited.insert(detourID).inserted, let hop = nodesByID[detourID] {
            chainNodes.append(hop)
            cursorDetour = hop.detourNodeID
        }

        for hop in chainNodes {
            if Task.isCancelled {
                return SilentUDPProbeOutcome(latencyMs: nil, warpStatus: nil, error: "Cancelled")
            }
            let host = VPNNode.normalizeHost(hop.server)
            let key = host.lowercased()
            guard !key.isEmpty, preResolved[key] == nil else { continue }
            if ipLiteralFamily(host) == nil {
                if let embedded = XrayConfigGenerator.extractEmbeddedIP(from: key) {
                    preResolved[key] = [embedded]
                } else {
                    let resolved = await resolveHost(host, ipv4Only: ipv4Only, timeout: 1.5)
                    if !resolved.isEmpty {
                        preResolved[key] = resolved
                    }
                }
            }
        }

        if Task.isCancelled {
            return SilentUDPProbeOutcome(latencyMs: nil, warpStatus: nil, error: "Cancelled")
        }

        let configJSON: String
        do {
            configJSON = try XrayConfigGenerator.generateSingleNodeTestConfig(
                node: node,
                allNodes: allNodes,
                settings: settings,
                preResolvedHosts: preResolved,
                timeoutSeconds: max(2, min(15, Int(ceil(Double(clampedTimeout) / 1000.0)))),
                networkHasIPv4: networkHasIPv4
            )
        } catch {
            return SilentUDPProbeOutcome(latencyMs: nil, warpStatus: nil, error: error.localizedDescription)
        }

        let targetURL = testURL?.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveURL: String
        if let targetURL, !targetURL.isEmpty {
            effectiveURL = XrayConfigGenerator.validatedHTTPURL(targetURL)
        } else {
            effectiveURL = XrayConfigGenerator.validatedHTTPURL(settings.urlTestURL)
        }

        let cancelledFlag = OSAllocatedUnfairLock(initialState: false)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                xrayTestQueue.async {
                    if cancelledFlag.withLock({ $0 }) {
                        continuation.resume(returning: SilentUDPProbeOutcome(latencyMs: nil, warpStatus: nil, error: "Cancelled"))
                        return
                    }
                    var err: NSError?
                    let data = LibXrayTestNode(configJSON, effectiveURL, Int32(clampedTimeout), &err)
                    if let err {
                        continuation.resume(returning: SilentUDPProbeOutcome(latencyMs: nil, warpStatus: nil, error: err.localizedDescription))
                        return
                    }
                    guard let data, !data.isEmpty,
                          let dto = try? JSONDecoder().decode(NodeTestResultDTO.self, from: data)
                    else {
                        continuation.resume(returning: SilentUDPProbeOutcome(latencyMs: nil, warpStatus: nil, error: "Unreadable probe response from Xray-core."))
                        return
                    }
                    let warp = dto.warpStatus?.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanWarp = (warp?.isEmpty == false) ? warp : nil
                    let errText = dto.error?.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanErr = (errText?.isEmpty == false) ? errText : nil

                    if let code = dto.statusCode, !(200...399).contains(code) {
                        continuation.resume(returning: SilentUDPProbeOutcome(latencyMs: nil, warpStatus: cleanWarp, error: cleanErr ?? "HTTP \(code)"))
                        return
                    }
                    let ms = (dto.latencyMs ?? -1) > 0 ? dto.latencyMs : nil
                    continuation.resume(returning: SilentUDPProbeOutcome(latencyMs: ms, warpStatus: cleanWarp, error: cleanErr))
                }
            }
        } onCancel: {
            cancelledFlag.withLock { $0 = true }
        }
    }

    // MARK: - Multi-Probe Node Quality Score (Section 3.7)

    /// Computes composite jitter/loss-weighted latency cost (lower is better):
    /// `Median RTT + 2 * Jitter + 5 * PacketLoss%`.
    static func weightedLatencyCost(medianLatencyMs: Int, jitterMs: Int, lossPercent: Double) -> Double {
        Double(max(0, medianLatencyMs)) + 2.0 * Double(max(0, jitterMs)) + 5.0 * max(0.0, lossPercent)
    }

    /// Runs 4 quick probes (2 for heavy silent-UDP Xray probes) against a node to compute median latency,
    /// jitter (ms), packet/probe loss percentage, and a 0-100 composite quality score.
    static func measureQuality(
        for node: VPNNode,
        allNodes: [VPNNode] = [],
        settings: VPNSettings = VPNSettings(),
        probes: Int = 4,
        ipv4Only: Bool = true,
        bypassVPN: Bool = true
    ) async -> NodeQualityMetrics {
        guard node.isXraySupported else {
            return NodeQualityMetrics(medianLatencyMs: nil, jitterMs: nil, lossPercent: 100.0, qualityScore: 0.0)
        }

        let kind = offlineProbeKind(for: node)
        let probeCount = kind == .silentUDP ? max(2, min(2, probes)) : max(2, min(4, probes))
        let resolvedHost: String? = (kind == .silentUDP)
            ? VPNNode.normalizeHost(node.server)
            : await resolveIPForProbe(node.server, ipv4Only: ipv4Only, timeout: 1.5)
        if kind != .silentUDP && resolvedHost == nil {
            return computeQualityMetrics(samples: [], totalProbes: probeCount)
        }
        let hostKeys = hostLimiterKeys(for: node, resolvedIP: kind == .silentUDP ? nil : resolvedHost)

        return await ProbeHostLimiter.shared.withPermit(keys: hostKeys) {
            var samples: [Int] = []
            samples.reserveCapacity(probeCount)

            for idx in 0..<probeCount {
                if Task.isCancelled { break }
                let ms: Int?
                switch kind {
                case .tcp:
                    if let ip = resolvedHost {
                        ms = await measureTCPResolved(ip: ip, port: node.port, bypassVPN: bypassVPN, timeout: 2.0)
                    } else {
                        ms = nil
                    }
                case .quic:
                    if let ip = resolvedHost {
                        ms = await measureQUICProbeResolved(ip: ip, port: node.port, bypassVPN: bypassVPN, timeout: 2.0)
                    } else {
                        ms = nil
                    }
                case .silentUDP:
                    let res = await measureSilentUDPWithoutPermit(
                        node: node,
                        allNodes: allNodes,
                        settings: settings,
                        timeoutMs: 4500
                    )
                    ms = res.latencyMs
                }

                if let ms, ms > 0 {
                    samples.append(ms)
                }
                if idx + 1 < probeCount && !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 60 * NSEC_PER_MSEC)
                }
            }

            return computeQualityMetrics(samples: samples, totalProbes: probeCount)
        } ?? computeQualityMetrics(samples: [], totalProbes: probeCount)
    }

    static func computeQualityMetrics(samples: [Int], totalProbes: Int) -> NodeQualityMetrics {
        let safeTotal = max(1, totalProbes)
        let valid = samples.filter { $0 > 0 }
        let lossPercent = (Double(max(0, safeTotal - valid.count)) / Double(safeTotal)) * 100.0

        guard !valid.isEmpty else {
            return NodeQualityMetrics(
                medianLatencyMs: nil,
                jitterMs: nil,
                lossPercent: min(100.0, lossPercent),
                qualityScore: 0.0
            )
        }

        let sorted = valid.sorted()
        let median: Int
        if sorted.count % 2 == 1 {
            median = sorted[sorted.count / 2]
        } else {
            median = (sorted[sorted.count / 2 - 1] + sorted[sorted.count / 2]) / 2
        }

        let jitter: Int
        if valid.count >= 2 {
            var totalDiff = 0
            for i in 1..<valid.count {
                totalDiff += abs(valid[i] - valid[i - 1])
            }
            jitter = Int((Double(totalDiff) / Double(valid.count - 1)).rounded())
        } else {
            jitter = 0
        }

        let cost = weightedLatencyCost(medianLatencyMs: median, jitterMs: jitter, lossPercent: lossPercent)
        let score = max(0.0, min(100.0, (100.0 - cost / 10.0).rounded()))

        return NodeQualityMetrics(
            medianLatencyMs: median,
            jitterMs: jitter,
            lossPercent: (lossPercent * 10.0).rounded() / 10.0,
            qualityScore: score
        )
    }

    /// Pre-resolves hostnames, probes TCP/QUIC (deduplicated by kind:ip:port, max 2 concurrent per host)
    /// AND silent UDP protocols (WARP+/WireGuard/obfs Hysteria2/mKCP via serialized `LibXrayTestNode`).
    static func measureAll(
        nodes: [VPNNode],
        allNodes: [VPNNode] = [],
        settings: VPNSettings = VPNSettings(),
        ipv4Only: Bool = true,
        bypassVPN: Bool = true,
        maxConcurrency: Int = 6
    ) async -> (latencies: [UUID: Int], probedIDs: Set<UUID>) {
        var probedIDs = Set<UUID>()
        var hostnamesToResolve: [String] = []
        var hostnameSet = Set<String>()
        var silentUDPNodes: [VPNNode] = []

        for node in nodes {
            guard node.isXraySupported else { continue }
            let kind = offlineProbeKind(for: node)
            probedIDs.insert(node.id)
            if kind == .silentUDP {
                silentUDPNodes.append(node)
                continue
            }
            let trimmed = VPNNode.normalizeHost(node.server)
            let key = trimmed.lowercased()
            guard !key.isEmpty,
                  ipLiteralFamily(trimmed) == nil,
                  XrayConfigGenerator.extractEmbeddedIP(from: key) == nil,
                  hostnameSet.insert(key).inserted
            else {
                continue
            }
            hostnamesToResolve.append(key)
        }

        var resolvedHosts: [String: String] = [:]
        if !hostnamesToResolve.isEmpty {
            var dnsIterator = hostnamesToResolve.makeIterator()
            let dnsConcurrency = min(4, hostnamesToResolve.count)
            await withTaskGroup(of: (String, String?).self) { group in
                for _ in 0..<dnsConcurrency {
                    if let host = dnsIterator.next() {
                        group.addTask {
                            let ips = await resolveHost(host, ipv4Only: ipv4Only, timeout: 1.5)
                            return (host, ips.first)
                        }
                    }
                }
                while let (host, ip) = await group.next() {
                    if let ip {
                        resolvedHosts[host] = ip
                    }
                    if Task.isCancelled {
                        group.cancelAll()
                        break
                    }
                    if let nextHost = dnsIterator.next() {
                        group.addTask {
                            let ips = await resolveHost(nextHost, ipv4Only: ipv4Only, timeout: 1.5)
                            return (nextHost, ips.first)
                        }
                    }
                }
            }
        }

        var groups: [String: (ip: String, port: Int, kind: OfflineProbeKind, nodeIDs: [UUID], hostKeys: Set<String>)] = [:]
        for node in nodes {
            guard node.isXraySupported else { continue }
            let kind = offlineProbeKind(for: node)
            guard kind != .silentUDP else { continue }
            let trimmed = VPNNode.normalizeHost(node.server)
            let key = trimmed.lowercased()
            let resolvedIP: String?
            if ipLiteralFamily(trimmed) != nil {
                resolvedIP = trimmed
            } else if let embedded = XrayConfigGenerator.extractEmbeddedIP(from: key) {
                resolvedIP = embedded
            } else {
                resolvedIP = resolvedHosts[key]
            }
            guard let resolvedIP, !resolvedIP.isEmpty else { continue }

            let nodeHostKeys = Set(hostLimiterKeys(for: node, resolvedIP: resolvedIP))
            let kindPrefix = (kind == .quic) ? "quic" : "tcp"
            let groupKey = "\(kindPrefix):\(VPNNode.formatHostForEndpoint(resolvedIP)):\(node.port)"
            if var existing = groups[groupKey] {
                existing.nodeIDs.append(node.id)
                existing.hostKeys.formUnion(nodeHostKeys)
                groups[groupKey] = existing
            } else {
                groups[groupKey] = (ip: resolvedIP, port: node.port, kind: kind, nodeIDs: [node.id], hostKeys: nodeHostKeys)
            }
        }

        var results: [UUID: Int] = [:]
        var pendingTargets = Array(groups.values)

        if !pendingTargets.isEmpty {
            let concurrency = min(8, max(1, maxConcurrency))
            let maxPerHost = 2
            var activePerHost: [String: Int] = [:]
            var inFlight = 0

            await withTaskGroup(of: (Set<String>, [UUID], Int?).self) { group in
                func scheduleAvailable() {
                    while inFlight < concurrency && !Task.isCancelled {
                        guard let idx = pendingTargets.firstIndex(where: { target in
                            target.hostKeys.allSatisfy { (activePerHost[$0] ?? 0) < maxPerHost }
                        }) else {
                            break
                        }
                        let target = pendingTargets.remove(at: idx)
                        for hostKey in target.hostKeys {
                            activePerHost[hostKey, default: 0] += 1
                        }
                        inFlight += 1
                        let hostKeysList = Array(target.hostKeys).sorted()
                        group.addTask {
                            let ms = await ProbeHostLimiter.shared.withPermit(keys: hostKeysList) {
                                if target.kind == .quic {
                                    return await measureQUICProbeResolved(ip: target.ip, port: target.port, bypassVPN: bypassVPN, timeout: 2.0)
                                } else {
                                    return await measureTCPResolved(ip: target.ip, port: target.port, bypassVPN: bypassVPN, timeout: 2.5)
                                }
                            }
                            return (target.hostKeys, target.nodeIDs, ms)
                        }
                    }
                }

                scheduleAvailable()
                while let (completedHostKeys, ids, ms) = await group.next() {
                    inFlight -= 1
                    for hostKey in completedHostKeys {
                        let next = (activePerHost[hostKey] ?? 1) - 1
                        if next <= 0 {
                            activePerHost.removeValue(forKey: hostKey)
                        } else {
                            activePerHost[hostKey] = next
                        }
                    }
                    if Task.isCancelled {
                        group.cancelAll()
                        break
                    }
                    if let ms {
                        for id in ids {
                            results[id] = ms
                        }
                    }
                    scheduleAvailable()
                }
            }
        }

        // Probe silent UDP nodes sequentially because Go's ephemeralTestMu serializes LibXrayTestNode.
        if !silentUDPNodes.isEmpty && !Task.isCancelled {
            let referenceNodes = allNodes.isEmpty ? nodes : allNodes
            for node in silentUDPNodes {
                if Task.isCancelled { break }
                let probe = await measureSilentUDP(
                    node: node,
                    allNodes: referenceNodes,
                    settings: settings,
                    timeoutMs: 5500
                )
                if let ms = probe.latencyMs, ms > 0 {
                    results[node.id] = ms
                }
            }
        }

        return (results, probedIDs)
    }
}
