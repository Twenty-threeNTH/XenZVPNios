import Foundation
import os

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

private struct TimeoutRaceState<T: Sendable>: Sendable {
    var resumed = false
    var cancelledBeforeAttach = false
    var continuation: CheckedContinuation<T, Error>?
    var opTask: Task<Void, Never>?
    var timerTask: Task<Void, Never>?
}

/// Runs `operation` with a bounded cooperative timeout, cancelling the losing task
/// and immediately resuming the caller with `TunnelTimeoutError` if the deadline elapses first
/// (even when `operation` is blocked in an uncancellable OS callback).
func withAsyncTimeout<T: Sendable>(
    seconds: TimeInterval,
    operation: @escaping @Sendable () async throws -> T
) async throws -> T {
    let clampedTimeout = max(0.05, seconds.isFinite ? seconds : 8.0)
    let maxNanoseconds = Double(Int64.max / 2)
    let rawNanoseconds = (clampedTimeout * 1_000_000_000.0).rounded(.up)
    let nanoseconds = UInt64(min(rawNanoseconds, maxNanoseconds))

    let lock = OSAllocatedUnfairLock(initialState: TimeoutRaceState<T>())
    let finish: @Sendable (Result<T, Error>) -> Void = { result in
        let snapshot: (
            continuation: CheckedContinuation<T, Error>?,
            opTask: Task<Void, Never>?,
            timerTask: Task<Void, Never>?
        ) = lock.withLock { state in
            guard !state.resumed else {
                return (nil, nil, nil)
            }
            state.resumed = true
            let cont = state.continuation
            state.continuation = nil
            let op = state.opTask
            state.opTask = nil
            let timer = state.timerTask
            state.timerTask = nil
            return (cont, op, timer)
        }
        snapshot.opTask?.cancel()
        snapshot.timerTask?.cancel()
        snapshot.continuation?.resume(with: result)
    }

    return try await withTaskCancellationHandler {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<T, Error>) in
            let alreadyCancelled = lock.withLock { state -> Bool in
                if state.resumed || state.cancelledBeforeAttach {
                    state.resumed = true
                    state.cancelledBeforeAttach = true
                    return true
                }
                state.continuation = continuation
                return false
            }
            if alreadyCancelled {
                continuation.resume(throwing: CancellationError())
                return
            }

            let opTask = Task {
                do {
                    let value = try await operation()
                    finish(.success(value))
                } catch {
                    finish(.failure(error))
                }
            }

            let timerTask = Task {
                do {
                    try await Task.sleep(nanoseconds: nanoseconds)
                } catch {
                    return
                }
                finish(.failure(TunnelTimeoutError(timeout: clampedTimeout)))
            }

            let shouldCancelImmediately = lock.withLock { state -> Bool in
                if state.resumed || state.cancelledBeforeAttach {
                    return true
                }
                state.opTask = opTask
                state.timerTask = timerTask
                return false
            }
            if shouldCancelImmediately {
                opTask.cancel()
                timerTask.cancel()
            }
        }
    } onCancel: {
        let shouldFinish = lock.withLock { state -> Bool in
            if state.resumed {
                return false
            }
            if state.continuation == nil {
                state.cancelledBeforeAttach = true
                return false
            }
            return true
        }
        if shouldFinish {
            finish(.failure(CancellationError()))
        }
    }
}
