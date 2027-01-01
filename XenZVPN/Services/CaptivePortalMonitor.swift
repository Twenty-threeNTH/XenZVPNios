import Foundation
@preconcurrency import NetworkExtension
import os
import XenZCore

private final class CaptivePortalDataDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, Sendable {
    private struct State {
        var buffer = Data()
        var redirected = false
        var task: URLSessionDataTask?
        var continuation: CheckedContinuation<(Data, URLResponse), Error>?
        var finished = false
    }

    private let maxBytes: Int
    private let state = OSAllocatedUnfairLock(uncheckedState: State())

    init(maxBytes: Int = 8192) {
        self.maxBytes = maxBytes
    }

    var didObserveRedirect: Bool {
        state.withLockUnchecked { $0.redirected }
    }

    func fetch(session: URLSession, request: URLRequest) async throws -> (Data, URLResponse) {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let taskToResume: URLSessionDataTask? = state.withLockUnchecked { s in
                    if s.finished || Task.isCancelled {
                        s.finished = true
                        return nil
                    }
                    s.continuation = continuation
                    let task = session.dataTask(with: request)
                    s.task = task
                    return task
                }
                if let taskToResume {
                    taskToResume.resume()
                } else {
                    continuation.resume(throwing: CancellationError())
                }
            }
        } onCancel: {
            let task: URLSessionDataTask? = self.state.withLockUnchecked { $0.task }
            task?.cancel()
            self.finish(.failure(CancellationError()))
        }
    }

    private func finish(_ result: Result<(Data, URLResponse), Error>) {
        let cont: CheckedContinuation<(Data, URLResponse), Error>? = state.withLockUnchecked { s in
            guard !s.finished, let existing = s.continuation else { return nil }
            s.finished = true
            s.continuation = nil
            s.task = nil
            return existing
        }
        cont?.resume(with: result)
    }

    func urlSession(
        _: URLSession,
        task _: URLSessionTask,
        willPerformHTTPRedirection _: HTTPURLResponse,
        newRequest _: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        state.withLockUnchecked { $0.redirected = true }
        completionHandler(nil)
    }

    func urlSession(_: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let shouldCancel: Bool = state.withLockUnchecked { s in
            let remaining = maxBytes - s.buffer.count
            if remaining > 0 {
                s.buffer.append(data.prefix(remaining))
            }
            return s.buffer.count >= maxBytes
        }
        if shouldCancel {
            dataTask.cancel()
        }
    }

    func urlSession(_: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let snap: (data: Data, redirected: Bool) = state.withLockUnchecked { s in
            let out = s.buffer
            s.buffer = Data()
            return (out, s.redirected)
        }
        if let response = task.response, !snap.data.isEmpty || snap.redirected {
            finish(.success((snap.data, response)))
            return
        }
        if let error {
            finish(.failure(error))
            return
        }
        if let response = task.response {
            finish(.success((snap.data, response)))
        } else {
            finish(.failure(URLError(.badServerResponse)))
        }
    }
}

/// Manages captive portal detection, temporary VPN auto-pause countdowns, and On-Demand restoration.
@MainActor
final class CaptivePortalMonitor: ObservableObject {
    struct ReconnectContext {
        let nodes: [VPNNode]
        let activeNodeID: UUID?
        let activeSubscription: SubscriptionProfile?
        let settings: VPNSettings
    }

    @Published var captivePortalDetected = false
    @Published private(set) var captivePauseEndDate: Date?

    nonisolated(unsafe) private var pauseTask: Task<Void, Never>?
    nonisolated(unsafe) private var onDemandTask: Task<Void, Never>?
    private var reconnectContext: ReconnectContext?
    private var restoreOnDemandAfterPause = false

    deinit {
        pauseTask?.cancel()
        onDemandTask?.cancel()
    }

    /// Probes Apple's captive portal canary (`http://captive.apple.com/hotspot-detect.html`).
    @discardableResult
    func checkCaptivePortal() async -> Bool {
        let detected = await Task.detached(priority: .utility) {
            await Self.probeCaptivePortalNow()
        }.value
        captivePortalDetected = detected
        return detected
    }

    func dismissBanner() {
        cancelPause(clearBanner: true)
    }

    func beginPause(
        seconds: Int = 120,
        context: ReconnectContext,
        manager: NETunnelProviderManager?,
        isTunnelActive: @MainActor @escaping () -> Bool,
        disconnect: @MainActor @escaping () -> Void,
        onResume: @MainActor @escaping () async -> Void
    ) {
        let clamped = max(15, min(600, seconds))
        let endDate = Date().addingTimeInterval(TimeInterval(clamped))
        captivePauseEndDate = endDate
        reconnectContext = context
        captivePortalDetected = true

        let previousOnDemand = manager?.isOnDemandEnabled == true
        if previousOnDemand {
            restoreOnDemandAfterPause = true
        }

        if previousOnDemand, let mgr = manager {
            onDemandTask?.cancel()
            onDemandTask = Task { @MainActor [weak self] in
                defer {
                    if let self, self.captivePauseEndDate == endDate {
                        self.onDemandTask = nil
                    }
                }
                guard let self, self.captivePauseEndDate == endDate, !Task.isCancelled else { return }
                var didMutate = false
                do {
                    try await mgr.loadFromPreferences()
                    guard self.captivePauseEndDate == endDate, !Task.isCancelled else { return }
                    if mgr.isOnDemandEnabled {
                        mgr.isOnDemandEnabled = false
                        didMutate = true
                        try await mgr.saveToPreferences()
                    }
                } catch {
                    if didMutate {
                        mgr.isOnDemandEnabled = true
                    }
                }
                guard self.captivePauseEndDate == endDate, !Task.isCancelled else { return }
                if isTunnelActive() {
                    disconnect()
                }
            }
        } else if isTunnelActive() {
            disconnect()
        }

        scheduleTimer(until: endDate, onResume: onResume)
    }

    func refreshCountdownOnForeground(onResume: @MainActor @escaping () async -> Void) {
        guard let targetEnd = captivePauseEndDate else { return }
        if targetEnd.timeIntervalSinceNow <= 0 {
            Task { @MainActor in
                await onResume()
            }
        } else {
            // Re-arm the single one-shot sleep in case the device clock paused while suspended.
            scheduleTimer(until: targetEnd, onResume: onResume)
        }
    }

    func consumeForResume() -> (context: ReconnectContext?, restoreOnDemand: Bool, pendingOnDemandTask: Task<Void, Never>?) {
        let context = reconnectContext
        let shouldRestore = restoreOnDemandAfterPause
        let pending = onDemandTask
        cancelPause(clearBanner: true)
        return (context, shouldRestore, pending)
    }

    func cancelPause(clearBanner: Bool) {
        pauseTask?.cancel()
        pauseTask = nil
        onDemandTask?.cancel()
        onDemandTask = nil
        captivePauseEndDate = nil
        reconnectContext = nil
        restoreOnDemandAfterPause = false
        if clearBanner {
            captivePortalDetected = false
        }
    }

    private func scheduleTimer(until targetEnd: Date, onResume: @MainActor @escaping () async -> Void) {
        pauseTask?.cancel()
        pauseTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                let remaining = targetEnd.timeIntervalSinceNow
                if remaining <= 0 {
                    break
                }
                let sleepNs = UInt64(min(remaining, 3600) * 1_000_000_000)
                try? await Task.sleep(nanoseconds: max(1, sleepNs))
            }
            guard let self, !Task.isCancelled, self.captivePauseEndDate == targetEnd else { return }
            await onResume()
        }
    }

    nonisolated static func probeCaptivePortalNow() async -> Bool {
        guard let url = URL(string: "http://captive.apple.com/hotspot-detect.html") else { return false }
        let config = URLSessionConfiguration.ephemeral
        config.waitsForConnectivity = false
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 5
        let delegate = CaptivePortalDataDelegate(maxBytes: 8192)
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        var request = URLRequest(url: url, timeoutInterval: 4)
        request.assumesHTTP3Capable = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("CaptiveNetworkSupport-450 wispr", forHTTPHeaderField: "User-Agent")

        do {
            let (data, response) = try await delegate.fetch(session: session, request: request)
            if delegate.didObserveRedirect {
                return true
            }
            guard let http = response as? HTTPURLResponse else { return false }
            if (300...399).contains(http.statusCode) {
                return true
            }
            if http.statusCode == 200 {
                let body = String(data: data.prefix(2048), encoding: .utf8) ?? ""
                return !body.localizedCaseInsensitiveContains("success")
            }
            return false
        } catch {
            return delegate.didObserveRedirect
        }
    }
}
