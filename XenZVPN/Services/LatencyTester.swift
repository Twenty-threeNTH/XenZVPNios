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
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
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

    /// Probes each unique host:port endpoint once and fans out results to all matching nodes.
    static func measureAll(nodes: [VPNNode], maxConcurrency: Int = 8) async -> [UUID: Int] {
        var groups: [String: (host: String, port: Int, nodeIDs: [UUID])] = [:]
        for node in nodes {
            let key = "\(node.server.lowercased()):\(node.port)"
            if var existing = groups[key] {
                existing.nodeIDs.append(node.id)
                groups[key] = existing
            } else {
                groups[key] = (host: node.server, port: node.port, nodeIDs: [node.id])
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
                        let ms = await measureTCP(host: target.host, port: target.port)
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
                        let ms = await measureTCP(host: nextTarget.host, port: nextTarget.port)
                        return (nextTarget.nodeIDs, ms)
                    }
                }
            }
        }
        return results
    }
}
