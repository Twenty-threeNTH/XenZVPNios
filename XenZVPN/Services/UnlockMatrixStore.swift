import Foundation

/// Isolated ObservableObject store for media/AI unlock checks and multi-node unlock matrix
/// results, preventing whole-service redraws while probes complete.
@MainActor
final class UnlockMatrixStore: ObservableObject {
    @Published private(set) var isChecking = false
    @Published private(set) var results: [UnlockCheckItem] = []
    @Published private(set) var matrixResults: [UUID: NodeUnlockMatrixResult] = [:]
    @Published private(set) var lastCheckedAt: Date?

    func syncIsChecking(_ checking: Bool) {
        if isChecking != checking {
            isChecking = checking
        }
    }

    func syncResults(_ items: [UnlockCheckItem]) {
        if results != items {
            results = items
            if !items.isEmpty {
                lastCheckedAt = Date()
            }
        }
    }

    func updateMatrixResult(_ result: NodeUnlockMatrixResult) {
        if matrixResults[result.nodeID] != result {
            matrixResults[result.nodeID] = result
            lastCheckedAt = result.checkedAt
        }
    }

    func replaceMatrixResults(_ map: [UUID: NodeUnlockMatrixResult]) {
        if matrixResults != map {
            matrixResults = map
            if !map.isEmpty {
                lastCheckedAt = Date()
            }
        }
    }

    func clearMatrixResults() {
        if !matrixResults.isEmpty {
            matrixResults.removeAll()
        }
    }

    func clear() {
        syncIsChecking(false)
        if !results.isEmpty {
            results.removeAll()
        }
        clearMatrixResults()
        if lastCheckedAt != nil {
            lastCheckedAt = nil
        }
    }
}
