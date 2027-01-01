import Foundation

/// Isolated ObservableObject store for live outbound/node latency measurements so views
/// observing ping results avoid unnecessary whole-service SwiftUI redraws.
@MainActor
final class LatencyStore: ObservableObject {
    @Published private(set) var delaysByTag: [String: Int] = [:]
    @Published private(set) var delaysByNodeID: [UUID: Int] = [:]
    @Published private(set) var lastUpdatedAt: Date?
    @Published private(set) var isTesting = false

    static let maxValidDelayMs = 65_534

    func latency(forTag tag: String) -> Int? {
        delaysByTag[tag]
    }

    func latency(forNodeID nodeID: UUID) -> Int? {
        delaysByNodeID[nodeID]
    }

    @discardableResult
    func mergeTagDelays(_ delays: [String: Int], maxValidMs: Int = maxValidDelayMs) -> Bool {
        guard !delays.isEmpty else { return false }
        var updated = delaysByTag
        var changed = false
        for (tag, ms) in delays {
            let normalized = (ms > 0 && ms <= maxValidMs) ? ms : -1
            if updated[tag] != normalized {
                updated[tag] = normalized
                changed = true
            }
        }
        if changed {
            delaysByTag = updated
            lastUpdatedAt = Date()
        }
        return changed
    }

    func recordNodeLatency(nodeID: UUID, latencyMs: Int?, maxValidMs: Int = maxValidDelayMs) {
        let normalized = latencyMs.map { ($0 > 0 && $0 <= maxValidMs) ? $0 : -1 }
        if delaysByNodeID[nodeID] != normalized {
            delaysByNodeID[nodeID] = normalized
            lastUpdatedAt = Date()
        }
    }

    func replaceNodeDelays(_ map: [UUID: Int]) {
        if delaysByNodeID != map {
            delaysByNodeID = map
            lastUpdatedAt = Date()
        }
    }

    func setTesting(_ testing: Bool) {
        if isTesting != testing {
            isTesting = testing
        }
    }

    func clear() {
        if !delaysByTag.isEmpty {
            delaysByTag.removeAll()
        }
        if !delaysByNodeID.isEmpty {
            delaysByNodeID.removeAll()
        }
        if lastUpdatedAt != nil {
            lastUpdatedAt = nil
        }
        if isTesting {
            isTesting = false
        }
    }
}
