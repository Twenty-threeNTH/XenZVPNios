import Foundation
import Network
import XenZCore

enum LatencyTester {
    private static let sharedQueue = DispatchQueue(
        label: "com.xenzvpn.ios.ping.shared",
        qos: .utility,
        attributes: .concurrent
    )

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

        let stateLock = NSLock()
        var finished = false
        let start = CFAbsoluteTimeGetCurrent()

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                func finish(_ value: Int?) {
                    stateLock.lock()
                    guard !finished else {
                        stateLock.unlock()
                        return
                    }
                    finished = true
                    stateLock.unlock()
                    connection.stateUpdateHandler = nil
                    connection.cancel()
                    continuation.resume(returning: value)
                }

                if Task.isCancelled {
                    finish(nil)
                    return
                }

                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        let elapsedMs = max(1, Int((CFAbsoluteTimeGetCurrent() - start) * 1000))
                        finish(elapsedMs)
                    case .failed, .cancelled:
                        finish(nil)
                    default:
                        break
                    }
                }
                connection.start(queue: sharedQueue)
                sharedQueue.asyncAfter(deadline: .now() + timeout) {
                    finish(nil)
                }
            }
        } onCancel: {
            stateLock.lock()
            let alreadyFinished = finished
            stateLock.unlock()
            if !alreadyFinished {
                connection.cancel()
            }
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
