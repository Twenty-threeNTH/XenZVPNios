import XCTest
@testable import XenZCore

final class FailoverPolicyTests: XCTestCase {
    private let a = UUID(), b = UUID(), c = UUID(), d = UUID()

    func testPicksLowestValidDelayExcludingActive() {
        let pick = FailoverPolicy.bestReplacement(
            candidateIDs: [a, b, c, d],
            activeID: a,
            tagMap: [a: "ta", b: "tb", c: "tc", d: "td"],
            delays: ["ta": 5, "tb": 300, "tc": 120, "td": 0],
            maxValidDelayMs: 65_534
        )
        XCTAssertEqual(pick, .init(id: c, tag: "tc", delayMs: 120))
    }

    func testRejectsTimeoutSentinelAndMissingTags() {
        let pick = FailoverPolicy.bestReplacement(
            candidateIDs: [a, b, c],
            activeID: a,
            tagMap: [a: "ta", b: "tb"],
            delays: ["tb": 65_535, "tc": 10],
            maxValidDelayMs: 65_534
        )
        XCTAssertNil(pick)
    }

    func testTieBreaksByCandidateOrder() {
        let pick = FailoverPolicy.bestReplacement(
            candidateIDs: [a, c, b],
            activeID: a,
            tagMap: [b: "tb", c: "tc"],
            delays: ["tb": 50, "tc": 50],
            maxValidDelayMs: 65_534
        )
        XCTAssertEqual(pick?.id, c)
    }
}
