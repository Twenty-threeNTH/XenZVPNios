import Foundation
import Network
import XenZCore

enum LatencyTester {
    static func measureTCP(host: String, port: Int, timeout: TimeInterval = 2.5) async -> Int? {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else {
            return nil
        }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
        let parameters = NWParameters.tcp
        let connection = NWConnection(to: endpoint, using: parameters)

        let start = CFAbsoluteTimeGetCurrent()
        return await withCheckedContinuation { continuation in
            let stateLock = NSLock()
            var finished = false

            func finish(_ value: Int?) {
                stateLock.lock()
                guard !finished else {
                    stateLock.unlock()
                    return
                }
                finished = true
                stateLock.unlock()
                connection.cancel()
                continuation.resume(returning: value)
            }

            let queue = DispatchQueue(label: "com.xenzvpn.ios.ping.\(UUID().uuidString)")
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
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                finish(nil)
            }
        }
    }

    static func measureAll(nodes: [VPNNode], maxConcurrency: Int = 8) async -> [UUID: Int] {
        var results: [UUID: Int] = [:]
        var iterator = nodes.makeIterator()

        await withTaskGroup(of: (UUID, Int?).self) { group in
            for _ in 0..<min(maxConcurrency, nodes.count) {
                if let node = iterator.next() {
                    group.addTask {
                        let ms = await measureTCP(host: node.server, port: node.port)
                        return (node.id, ms)
                    }
                }
            }
            while let (id, ms) = await group.next() {
                if let ms {
                    results[id] = ms
                }
                if let nextNode = iterator.next() {
                    group.addTask {
                        let ms = await measureTCP(host: nextNode.server, port: nextNode.port)
                        return (nextNode.id, ms)
                    }
                }
            }
        }
        return results
    }
}
