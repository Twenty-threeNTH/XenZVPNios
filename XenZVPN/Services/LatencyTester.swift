import Foundation
import Network
import XenZCore

enum LatencyTester {
    private static let sharedQueue = DispatchQueue(
        label: "com.xenzvpn.ios.ping.shared",
        qos: .utility,
        attributes: .concurrent
    )

    private final class TCPProbeBox: @unchecked Sendable {
        private let lock = NSLock()
        private let connection: NWConnection
        private let rejectVPNPath: Bool
        private var startTime: CFAbsoluteTime
        private var continuation: CheckedContinuation<Int?, Never>?
        private var timeoutWorkItem: DispatchWorkItem?
        private var finished = false
        private var cancelledBeforeAttach = false

        init(connection: NWConnection, rejectVPNPath: Bool) {
            self.connection = connection
            self.rejectVPNPath = rejectVPNPath
            self.startTime = CFAbsoluteTimeGetCurrent()
        }

        func attach(continuation: CheckedContinuation<Int?, Never>, timeout: TimeInterval, queue: DispatchQueue) {
            let workItem = DispatchWorkItem { [weak self] in
                self?.finish(nil)
            }
            lock.lock()
            if finished || cancelledBeforeAttach || Task.isCancelled {
                finished = true
                lock.unlock()
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: nil)
                return
            }

            self.continuation = continuation
            timeoutWorkItem = workItem
            connection.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    if self.rejectVPNPath && self.connection.currentPath?.usesInterfaceType(.other) == true {
                        self.finish(nil)
                        return
                    }
                    self.lock.lock()
                    let started = self.startTime
                    self.lock.unlock()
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
            self.startTime = CFAbsoluteTimeGetCurrent()
            lock.unlock()
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout, execute: workItem)
        }

        func cancel() {
            let pendingContinuation: CheckedContinuation<Int?, Never>?
            let pendingTimeout: DispatchWorkItem?

            lock.lock()
            cancelledBeforeAttach = true
            if !finished, let existing = continuation {
                finished = true
                continuation = nil
                pendingContinuation = existing
                pendingTimeout = timeoutWorkItem
                timeoutWorkItem = nil
            } else {
                pendingContinuation = nil
                pendingTimeout = timeoutWorkItem
                timeoutWorkItem = nil
            }
            lock.unlock()

            pendingTimeout?.cancel()
            connection.stateUpdateHandler = nil
            connection.cancel()
            pendingContinuation?.resume(returning: nil)
        }

        func finish(_ value: Int?) {
            let pendingContinuation: CheckedContinuation<Int?, Never>?
            let pendingTimeout: DispatchWorkItem?

            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            pendingContinuation = continuation
            continuation = nil
            pendingTimeout = timeoutWorkItem
            timeoutWorkItem = nil
            lock.unlock()

            pendingTimeout?.cancel()
            connection.stateUpdateHandler = nil
            connection.cancel()
            pendingContinuation?.resume(returning: value)
        }
    }

    enum OfflineProbeKind {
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
        var ipv4 = in_addr()
        if inet_pton(AF_INET, value, &ipv4) == 1 { return .v4 }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, value, &ipv6) == 1 { return .v6 }
        return nil
    }

    private static func resolveIPForProbe(_ host: String, ipv4Only: Bool, timeout: TimeInterval) async -> String? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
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

    static func measureTCP(host: String, port: Int, ipv4Only: Bool = true, bypassVPN: Bool = true, timeout: TimeInterval = 2.5) async -> Int? {
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(port)),
              let resolvedIP = await resolveIPForProbe(host, ipv4Only: ipv4Only, timeout: timeout)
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

    private final class DNSProbeBox: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<[String], Never>?
        private var timeoutWorkItem: DispatchWorkItem?
        private var finished = false
        private var cancelledBeforeAttach = false

        func attach(
            host: String,
            ipv4Only: Bool,
            timeout: TimeInterval,
            continuation: CheckedContinuation<[String], Never>,
            queue: DispatchQueue
        ) {
            let workItem = DispatchWorkItem { [weak self] in
                self?.finish([])
            }
            lock.lock()
            if finished || cancelledBeforeAttach || Task.isCancelled {
                finished = true
                lock.unlock()
                continuation.resume(returning: [])
                return
            }
            self.continuation = continuation
            timeoutWorkItem = workItem
            lock.unlock()

            queue.asyncAfter(deadline: .now() + max(0.2, timeout), execute: workItem)
            queue.async { [weak self] in
                let addresses = LatencyTester.resolveHostBlocking(host, ipv4Only: ipv4Only)
                self?.finish(addresses)
            }
        }

        func cancel() {
            finish([])
        }

        private func finish(_ addresses: [String]) {
            let pendingContinuation: CheckedContinuation<[String], Never>?
            let pendingTimeout: DispatchWorkItem?

            lock.lock()
            cancelledBeforeAttach = true
            if !finished, let existing = continuation {
                finished = true
                continuation = nil
                pendingContinuation = existing
                pendingTimeout = timeoutWorkItem
                timeoutWorkItem = nil
            } else {
                pendingContinuation = nil
                pendingTimeout = timeoutWorkItem
                timeoutWorkItem = nil
            }
            lock.unlock()

            pendingTimeout?.cancel()
            pendingContinuation?.resume(returning: addresses)
        }
    }

    static func resolveHost(_ host: String, ipv4Only: Bool = false, timeout: TimeInterval = 2.0) async -> [String] {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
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
                    queue: sharedQueue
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

    private final class QUICProbeBox: @unchecked Sendable {
        private let lock = NSLock()
        private let connection: NWConnection
        private let rejectVPNPath: Bool
        private let packet: Data
        private var startTime: CFAbsoluteTime?
        private var continuation: CheckedContinuation<Int?, Never>?
        private var timeoutWorkItem: DispatchWorkItem?
        private var finished = false
        private var cancelledBeforeAttach = false

        init(connection: NWConnection, packet: Data, rejectVPNPath: Bool) {
            self.connection = connection
            self.packet = packet
            self.rejectVPNPath = rejectVPNPath
        }

        func attach(continuation: CheckedContinuation<Int?, Never>, timeout: TimeInterval, queue: DispatchQueue) {
            let workItem = DispatchWorkItem { [weak self] in
                self?.finish(nil)
            }
            lock.lock()
            if finished || cancelledBeforeAttach || Task.isCancelled {
                finished = true
                lock.unlock()
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: nil)
                return
            }
            self.continuation = continuation
            timeoutWorkItem = workItem
            connection.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    if self.rejectVPNPath && self.connection.currentPath?.usesInterfaceType(.other) == true {
                        self.finish(nil)
                        return
                    }
                    var shouldSend = false
                    self.lock.lock()
                    if !self.finished && self.startTime == nil {
                        self.startTime = CFAbsoluteTimeGetCurrent()
                        shouldSend = true
                    }
                    self.lock.unlock()
                    guard shouldSend else { return }
                    self.connection.receiveMessage { [weak self] content, _, _, error in
                        guard let self else { return }
                        if error != nil {
                            self.finish(nil)
                            return
                        }
                        guard let content, !content.isEmpty else {
                            self.finish(nil)
                            return
                        }
                        self.lock.lock()
                        let started = self.startTime
                        self.lock.unlock()
                        let elapsed = started.map { max(1, Int((CFAbsoluteTimeGetCurrent() - $0) * 1000)) }
                        self.finish(elapsed)
                    }
                    self.connection.send(content: self.packet, completion: .contentProcessed { [weak self] sendError in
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
            lock.unlock()
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout, execute: workItem)
        }

        func cancel() {
            let pendingContinuation: CheckedContinuation<Int?, Never>?
            let pendingTimeout: DispatchWorkItem?

            lock.lock()
            cancelledBeforeAttach = true
            if !finished, let existing = continuation {
                finished = true
                continuation = nil
                pendingContinuation = existing
                pendingTimeout = timeoutWorkItem
                timeoutWorkItem = nil
            } else {
                pendingContinuation = nil
                pendingTimeout = timeoutWorkItem
                timeoutWorkItem = nil
            }
            lock.unlock()

            pendingTimeout?.cancel()
            connection.stateUpdateHandler = nil
            connection.cancel()
            pendingContinuation?.resume(returning: nil)
        }

        private func finish(_ value: Int?) {
            let pendingContinuation: CheckedContinuation<Int?, Never>?
            let pendingTimeout: DispatchWorkItem?

            lock.lock()
            guard !finished else {
                lock.unlock()
                return
            }
            finished = true
            pendingContinuation = continuation
            continuation = nil
            pendingTimeout = timeoutWorkItem
            timeoutWorkItem = nil
            lock.unlock()

            pendingTimeout?.cancel()
            connection.stateUpdateHandler = nil
            connection.cancel()
            pendingContinuation?.resume(returning: value)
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
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(port)),
              let resolvedIP = await resolveIPForProbe(host, ipv4Only: ipv4Only, timeout: timeout)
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

    /// Pre-resolves hostnames, skips unsupported legacy nodes and silent UDP protocols (WG / obfs Hysteria2 / mKCP),
    /// deduplicates by probe:ip:port, and fans out real RTT results to matching nodes.
    static func measureAll(
        nodes: [VPNNode],
        ipv4Only: Bool = true,
        bypassVPN: Bool = true,
        maxConcurrency: Int = 6
    ) async -> (latencies: [UUID: Int], probedIDs: Set<UUID>) {
        var probedIDs = Set<UUID>()
        var hostnamesToResolve: [String] = []
        var hostnameSet = Set<String>()

        for node in nodes {
            guard node.isXraySupported else { continue }
            let kind = offlineProbeKind(for: node)
            guard kind != .silentUDP else { continue }
            probedIDs.insert(node.id)
            let trimmed = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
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
            let dnsConcurrency = min(8, hostnamesToResolve.count)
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

        var groups: [String: (ip: String, port: Int, kind: OfflineProbeKind, nodeIDs: [UUID])] = [:]
        for node in nodes {
            guard node.isXraySupported else { continue }
            let kind = offlineProbeKind(for: node)
            guard kind != .silentUDP else { continue }
            let trimmed = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
            let key = trimmed.lowercased()
            let resolvedIP: String?
            if ipLiteralFamily(trimmed) != nil {
                resolvedIP = trimmed
            } else if let embedded = XrayConfigGenerator.extractEmbeddedIP(from: key) {
                resolvedIP = embedded
            } else {
                resolvedIP = resolvedHosts[key]
            }
            guard let resolvedIP else { continue }

            let kindPrefix = (kind == .quic) ? "quic" : "tcp"
            let groupKey = "\(kindPrefix):\(resolvedIP):\(node.port)"
            if var existing = groups[groupKey] {
                existing.nodeIDs.append(node.id)
                groups[groupKey] = existing
            } else {
                groups[groupKey] = (ip: resolvedIP, port: node.port, kind: kind, nodeIDs: [node.id])
            }
        }

        let uniqueTargets = Array(groups.values)
        guard !uniqueTargets.isEmpty else { return ([:], probedIDs) }

        var results: [UUID: Int] = [:]
        var iterator = uniqueTargets.makeIterator()
        let concurrency = min(8, max(1, maxConcurrency))

        await withTaskGroup(of: ([UUID], Int?).self) { group in
            for _ in 0..<min(concurrency, uniqueTargets.count) {
                if let target = iterator.next() {
                    group.addTask {
                        let ms: Int?
                        if target.kind == .quic {
                            ms = await measureQUICProbe(host: target.ip, port: target.port, ipv4Only: ipv4Only, bypassVPN: bypassVPN)
                        } else {
                            ms = await measureTCP(host: target.ip, port: target.port, ipv4Only: ipv4Only, bypassVPN: bypassVPN)
                        }
                        return (target.nodeIDs, ms)
                    }
                }
            }
            while let (ids, ms) = await group.next() {
                if Task.isCancelled {
                    group.cancelAll()
                    break
                }
                if let ms {
                    for id in ids {
                        results[id] = ms
                    }
                }
                if let nextTarget = iterator.next() {
                    group.addTask {
                        let ms: Int?
                        if nextTarget.kind == .quic {
                            ms = await measureQUICProbe(host: nextTarget.ip, port: nextTarget.port, ipv4Only: ipv4Only, bypassVPN: bypassVPN)
                        } else {
                            ms = await measureTCP(host: nextTarget.ip, port: nextTarget.port, ipv4Only: ipv4Only, bypassVPN: bypassVPN)
                        }
                        return (nextTarget.nodeIDs, ms)
                    }
                }
            }
        }
        return (results, probedIDs)
    }
}
