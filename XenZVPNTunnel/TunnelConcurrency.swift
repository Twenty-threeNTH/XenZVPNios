import Foundation

struct TunnelTimeoutError: LocalizedError, Sendable {
    let timeout: TimeInterval

    var errorDescription: String? {
        String(format: "Async tunnel operation timed out after %.1fs", timeout)
    }
}

struct UncheckedSendable<Value>: @unchecked Sendable {
    let value: Value

    init(_ value: Value) {
        self.value = value
    }
}

/// FIFO async gate for serializing tunnel lifecycle, settings, and reload operations
/// without blocking cooperative executor threads.
///
/// Not re-entrant: callers must never call `withLock` or `run` on the same
/// `AsyncSerialGate` from inside an operation already holding the gate.
actor AsyncSerialGate {
    private var isLocked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    private func acquire() async {
        if !isLocked {
            isLocked = true
            return
        }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            waiters.append(continuation)
        }
    }

    private func release() {
        if waiters.isEmpty {
            isLocked = false
        } else {
            // Transfer ownership directly to the next FIFO waiter so newcomers cannot barge in.
            waiters.removeFirst().resume()
        }
    }

    func withLock<T: Sendable>(
        _ operation: @Sendable () async throws -> T
    ) async throws -> T {
        await acquire()
        defer { release() }
        return try await operation()
    }

    func run<T: Sendable>(
        _ operation: @Sendable () async -> T
    ) async -> T {
        await acquire()
        defer { release() }
        return await operation()
    }
}

/// Runs `operation` with a bounded cooperative timeout, cancelling the losing task
/// and throwing `TunnelTimeoutError` if the deadline elapses first.
func withAsyncTimeout<T: Sendable>(
    seconds: TimeInterval,
    operation: @escaping @Sendable () async throws -> T
) async throws -> T {
    let clampedTimeout = max(0.05, seconds.isFinite ? seconds : 8.0)
    let maxNanoseconds = Double(Int64.max / 2)
    let rawNanoseconds = (clampedTimeout * 1_000_000_000.0).rounded(.up)
    let nanoseconds = UInt64(min(rawNanoseconds, maxNanoseconds))

    return try await withThrowingTaskGroup(of: T.self) { group in
        group.addTask {
            try await operation()
        }
        group.addTask {
            try await Task.sleep(nanoseconds: nanoseconds)
            throw TunnelTimeoutError(timeout: clampedTimeout)
        }
        defer { group.cancelAll() }
        guard let first = try await group.next() else {
            throw TunnelTimeoutError(timeout: clampedTimeout)
        }
        return first
    }
}
