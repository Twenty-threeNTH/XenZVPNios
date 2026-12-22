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
        private let startTime: CFAbsoluteTime
        private var continuation: CheckedContinuation<Int?, Never>?
        private var timeoutWorkItem: DispatchWorkItem?
        private var finished = false
        private var cancelledBeforeAttach = false

        init(connection: NWConnection) {
            self.connection = connection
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
                    let elapsedMs = max(1, Int((CFAbsoluteTimeGetCurrent() - self.startTime) * 1000))
                    self.finish(elapsedMs)
                case .failed, .cancelled:
                    self.finish(nil)
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout, execute: workItem)
            lock.unlock()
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

    static func measureTCP(host: String, port: Int, timeout: TimeInterval = 2.5) async -> Int? {
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(port))
        else {
            return nil
        }

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.connectionTimeout = max(1, Int(ceil(timeout)))
        let parameters = NWParameters(tls: nil, tcp: tcpOptions)
        let probeHost = SingBoxConfigGenerator.extractEmbeddedIP(from: host) ?? host
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(probeHost), port: nwPort)
        let connection = NWConnection(to: endpoint, using: parameters)
        let box = TCPProbeBox(connection: connection)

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
        if let embedded = SingBoxConfigGenerator.extractEmbeddedIP(from: trimmed) {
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

    static func measureUDPProbe(host: String, port: Int, timeout: TimeInterval = 2.0) async -> Int? {
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(port))
        else {
            return nil
        }

        let probeHost = SingBoxConfigGenerator.extractEmbeddedIP(from: host) ?? host
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(probeHost), port: nwPort)
        let connection = NWConnection(to: endpoint, using: .udp)
        let box = TCPProbeBox(connection: connection)

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                box.attach(continuation: continuation, timeout: timeout, queue: sharedQueue)
            }
        } onCancel: {
            box.cancel()
        }
    }

    private static func isUDPProtocol(_ proto: VPNProtocol) -> Bool {
        proto == .wireguard || proto == .hysteria2 || proto == .tuic
    }

    /// Probes each unique transport:host:port endpoint once and fans out results to all matching nodes.
    static func measureAll(nodes: [VPNNode], maxConcurrency: Int = 8) async -> [UUID: Int] {
        var groups: [String: (host: String, port: Int, isUDP: Bool, nodeIDs: [UUID])] = [:]
        for node in nodes {
            let udp = isUDPProtocol(node.protocol)
            let key = "\(udp ? "udp" : "tcp"):\(node.server.lowercased()):\(node.port)"
            if var existing = groups[key] {
                existing.nodeIDs.append(node.id)
                groups[key] = existing
            } else {
                groups[key] = (host: node.server, port: node.port, isUDP: udp, nodeIDs: [node.id])
            }
        }

        let uniqueTargets = Array(groups.values)
        guard !uniqueTargets.isEmpty else { return [:] }

        var results: [UUID: Int] = [:]
        var iterator = uniqueTargets.makeIterator()

        await withTaskGroup(of: ([UUID], Int?).self) { group in
            for _ in 0..<min(maxConcurrency, uniqueTargets.count) {
                if let target = iterator.next() {
                    group.addTask {
                        let ms = target.isUDP
                            ? await measureUDPProbe(host: target.host, port: target.port)
                            : await measureTCP(host: target.host, port: target.port)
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
                        let ms = nextTarget.isUDP
                            ? await measureUDPProbe(host: nextTarget.host, port: nextTarget.port)
                            : await measureTCP(host: nextTarget.host, port: nextTarget.port)
                        return (nextTarget.nodeIDs, ms)
                    }
                }
            }
        }
        return results
    }
}
