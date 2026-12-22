import Foundation

/// Pure decision logic for automatic node failover (testable without Libbox/UIKit).
public enum FailoverPolicy {
    public struct Pick: Equatable, Sendable {
        public let id: UUID
        public let tag: String
        public let delayMs: Int
    }

    /// Returns the lowest-latency healthy replacement for `activeID`.
    /// Ties are broken by candidate order so the result is deterministic.
    public static func bestReplacement(
        candidateIDs: [UUID],
        activeID: UUID,
        tagMap: [UUID: String],
        delays: [String: Int],
        maxValidDelayMs: Int
    ) -> Pick? {
        var best: Pick?
        var seen = Set<UUID>()
        for id in candidateIDs where id != activeID && seen.insert(id).inserted {
            guard let tag = tagMap[id],
                  let ms = delays[tag],
                  ms > 0, ms <= maxValidDelayMs
            else { continue }
            if best == nil || ms < best!.delayMs {
                best = Pick(id: id, tag: tag, delayMs: ms)
            }
        }
        return best
    }
}
