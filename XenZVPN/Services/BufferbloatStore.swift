import Foundation

/// Isolated ObservableObject store for loaded Bufferbloat test progress and results,
/// keeping high-frequency progress ticks from redrawing unrelated diagnostics views.
@MainActor
final class BufferbloatStore: ObservableObject {
    static let defaultPhaseLabel = "Measures latency jump under a 5-second loaded download burst."

    @Published private(set) var isRunning = false
    @Published private(set) var progress: Double = 0
    @Published private(set) var phaseLabel: String = BufferbloatStore.defaultPhaseLabel
    @Published private(set) var result: BufferbloatResult?
    @Published private(set) var error: String?

    func syncIsRunning(_ running: Bool) {
        if isRunning != running {
            isRunning = running
        }
    }

    func syncProgress(_ value: Double) {
        if progress != value {
            progress = value
        }
    }

    func syncPhaseLabel(_ label: String) {
        if phaseLabel != label {
            phaseLabel = label
        }
    }

    func syncResult(_ newResult: BufferbloatResult?) {
        if result != newResult {
            result = newResult
        }
    }

    func syncError(_ newError: String?) {
        if error != newError {
            error = newError
        }
    }

    func reset() {
        syncIsRunning(false)
        syncProgress(0)
        syncPhaseLabel(Self.defaultPhaseLabel)
        syncResult(nil)
        syncError(nil)
    }
}
