import Foundation

/// Isolated ObservableObject store for verified Exit IP state so views displaying Exit IP
/// can re-render without subscribing to the entire `NetworkDiagnosticsService`.
@MainActor
final class ExitIPStore: ObservableObject {
    @Published var exitIPState: ExitIPState = .idle
    @Published private(set) var isChecking = false
    @Published private(set) var lastVerifiedNodeID: UUID?
    @Published private(set) var cooldownUntil: Date = .distantPast

    var verifiedResult: ExitIPResult? {
        if case .verified(let result) = exitIPState {
            return result
        }
        return nil
    }

    func isWithinCooldown(for nodeID: UUID?, now: Date = Date()) -> Bool {
        guard lastVerifiedNodeID == nodeID, now < cooldownUntil, case .verified = exitIPState else {
            return false
        }
        return true
    }

    func syncState(_ state: ExitIPState) {
        if exitIPState != state {
            exitIPState = state
        }
        let checking = (state == .verifying)
        if isChecking != checking {
            isChecking = checking
        }
    }

    func syncLastVerifiedNodeID(_ nodeID: UUID?) {
        if lastVerifiedNodeID != nodeID {
            lastVerifiedNodeID = nodeID
        }
    }

    func syncCooldownUntil(_ date: Date) {
        if cooldownUntil != date {
            cooldownUntil = date
        }
    }

    func markVerified(_ result: ExitIPResult, nodeID: UUID?, cooldownSeconds: TimeInterval) {
        syncState(.verified(result))
        syncLastVerifiedNodeID(nodeID)
        syncCooldownUntil(Date().addingTimeInterval(cooldownSeconds))
    }

    func resetCooldown() {
        syncCooldownUntil(.distantPast)
        syncLastVerifiedNodeID(nil)
    }

    func reset() {
        syncCooldownUntil(.distantPast)
        syncLastVerifiedNodeID(nil)
        syncState(.idle)
    }
}
