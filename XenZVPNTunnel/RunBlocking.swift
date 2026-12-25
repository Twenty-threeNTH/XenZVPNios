import Foundation

struct RunBlockingTimeoutError: LocalizedError, Sendable {
    let timeout: TimeInterval

    var errorDescription: String? {
        String(format: "Async bridge operation timed out after %.1fs", timeout)
    }
}

struct UncheckedSendable<Value>: @unchecked Sendable {
    let value: Value

    init(_ value: Value) {
        self.value = value
    }
}

private final class ResultBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var storedResult: Result<T, Error>?

    func store(_ result: Result<T, Error>) {
        lock.lock()
        storedResult = result
        lock.unlock()
    }

    func load() -> Result<T, Error>? {
        lock.lock()
        defer { lock.unlock() }
        return storedResult
    }
}

/// Bridges a non-throwing async closure onto a synchronous thread with a bounded timeout.
/// Returns `nil` if the operation does not complete within `timeout` seconds.
func runBlocking<T: Sendable>(
    timeout: TimeInterval = 8.0,
    _ block: @escaping @Sendable () async -> T
) -> T? {
    let clampedTimeout = max(0.05, timeout)
    let semaphore = DispatchSemaphore(value: 0)
    let box = ResultBox<T>()
    let task = Task.detached(priority: .userInitiated) {
        let value = await block()
        box.store(.success(value))
        semaphore.signal()
    }
    let waitResult = semaphore.wait(timeout: .now() + clampedTimeout)
    if waitResult == .timedOut {
        task.cancel()
        if case let .success(value) = box.load() {
            return value
        }
        return nil
    }
    guard case let .success(value) = box.load() else {
        return nil
    }
    return value
}

/// Bridges a throwing async closure onto a synchronous thread with a bounded timeout.
/// Throws `RunBlockingTimeoutError` if the operation does not complete within `timeout` seconds.
func runBlocking<T: Sendable>(
    timeout: TimeInterval = 8.0,
    _ block: @escaping @Sendable () async throws -> T
) throws -> T {
    let clampedTimeout = max(0.05, timeout)
    let semaphore = DispatchSemaphore(value: 0)
    let box = ResultBox<T>()
    let task = Task.detached(priority: .userInitiated) {
        do {
            let value = try await block()
            box.store(.success(value))
        } catch {
            box.store(.failure(error))
        }
        semaphore.signal()
    }
    let waitResult = semaphore.wait(timeout: .now() + clampedTimeout)
    if waitResult == .timedOut {
        task.cancel()
        if let result = box.load() {
            return try result.get()
        }
        throw RunBlockingTimeoutError(timeout: clampedTimeout)
    }
    guard let result = box.load() else {
        throw RunBlockingTimeoutError(timeout: clampedTimeout)
    }
    return try result.get()
}
