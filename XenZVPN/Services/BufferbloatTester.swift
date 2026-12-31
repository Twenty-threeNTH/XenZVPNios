import Foundation
import os

enum BufferbloatGrade: String, Sendable, Equatable {
    case aPlus = "A+"
    case a = "A"
    case b = "B"
    case c = "C"
    case d = "D"
    case f = "F"

    var summary: String {
        switch self {
        case .aPlus: return "Minimal latency under load"
        case .a: return "Very low bufferbloat"
        case .b: return "Mild latency increase under load"
        case .c: return "Moderate bufferbloat"
        case .d: return "Heavy bufferbloat"
        case .f: return "Severe bufferbloat"
        }
    }

    var advice: String {
        switch self {
        case .aPlus:
            return "Queueing delay is negligible. Current node and MTU are ideal for gaming and calls."
        case .a:
            return "Strong responsiveness under heavy downloads. Keep your current node and MTU."
        case .b:
            return "Good for calls and streaming. Enable Gaming Mode if you notice spikes during downloads."
        case .c:
            return "Downloads add noticeable lag. Try Gaming Mode, run the MTU probe, or test a closer mirror."
        case .d:
            return "Heavy queueing delay under load. Lower MTU (1280/1420), enable Gaming Mode, or switch nodes."
        case .f:
            return "Interactive traffic stalls under load. Switch to a lower-latency node or mirror and set MTU to 1280."
        }
    }
}

struct BufferbloatResult: Sendable, Equatable {
    let grade: BufferbloatGrade
    let unloadedLatencyMs: Int
    let loadedLatencyMs: Int
    let addedLatencyMs: Int
    let unloadedJitterMs: Int
    let loadedJitterMs: Int
    let jitterDeltaMs: Int
    let loadedDownloadMbps: Double
    let sampleCount: Int
    let mirrorHost: String
    let testedAt: Date
}

private final class BufferbloatLoadState: Sendable {
    private struct State: Sendable {
        var totalBytes: Int64 = 0
        var bytesByHost: [String: Int64] = [:]
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    func recordBytes(_ count: Int64, host: String?) {
        guard count > 0 else { return }
        state.withLock { s in
            s.totalBytes += count
            if let host, !host.isEmpty {
                s.bytesByHost[host, default: 0] += count
            }
        }
    }

    func snapshot() -> (totalBytes: Int64, mirrorHost: String?) {
        state.withLock { s in
            let primaryHost: String? = s.bytesByHost.max { lhs, rhs in
                if lhs.value == rhs.value {
                    return lhs.key > rhs.key
                }
                return lhs.value < rhs.value
            }?.key
            return (s.totalBytes, primaryHost)
        }
    }
}

private final class BufferbloatStreamDelegate: NSObject, URLSessionDataDelegate, Sendable {
    private struct State {
        var bytesThisAttempt: Int64 = 0
        var activeHost: String?
        var task: URLSessionDataTask?
        var continuation: CheckedContinuation<Int64, Never>?
        var finished = false
        var cancelledByClient = false
    }

    private let deadline: CFAbsoluteTime
    private let loadState: BufferbloatLoadState
    private let state = OSAllocatedUnfairLock(uncheckedState: State())

    init(deadline: CFAbsoluteTime, loadState: BufferbloatLoadState) {
        self.deadline = deadline
        self.loadState = loadState
    }

    func stream(session: URLSession, request: URLRequest, host: String?) async -> Int64 {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let taskToResume: URLSessionDataTask? = state.withLockUnchecked { s in
                    if s.finished || s.cancelledByClient || Task.isCancelled || CFAbsoluteTimeGetCurrent() >= deadline {
                        s.finished = true
                        return nil
                    }
                    s.activeHost = host
                    s.continuation = continuation
                    let task = session.dataTask(with: request)
                    s.task = task
                    return task
                }
                if let taskToResume {
                    taskToResume.resume()
                } else {
                    continuation.resume(returning: 0)
                }
            }
        } onCancel: {
            self.cancelActive()
        }
    }

    private func cancelActive() {
        let taskToCancel: URLSessionDataTask? = state.withLockUnchecked { s in
            s.cancelledByClient = true
            return s.task
        }
        taskToCancel?.cancel()
        finish()
    }

    private func finish() {
        let pending: (CheckedContinuation<Int64, Never>, Int64)? = state.withLockUnchecked { s in
            guard !s.finished, let cont = s.continuation else { return nil }
            s.finished = true
            s.continuation = nil
            s.task = nil
            return (cont, s.bytesThisAttempt)
        }
        if let pending {
            pending.0.resume(returning: pending.1)
        }
    }

    func urlSession(
        _: URLSession,
        dataTask _: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        guard let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode)
        else {
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let count = Int64(data.count)
        let action: (host: String?, record: Bool, shouldCancel: Bool) = state.withLockUnchecked { s in
            if s.finished || s.cancelledByClient {
                return (nil, false, true)
            }
            if count > 0 {
                s.bytesThisAttempt += count
            }
            let expired = CFAbsoluteTimeGetCurrent() >= deadline
            return (s.activeHost, count > 0, expired)
        }
        if action.record {
            loadState.recordBytes(count, host: action.host)
        }
        if action.shouldCancel {
            dataTask.cancel()
        }
    }

    func urlSession(_: URLSession, task _: URLSessionTask, didCompleteWithError _: Error?) {
        finish()
    }
}

extension NetworkDiagnosticsService {
    // MARK: - Loaded Bufferbloat Grade (A+ to F)

    nonisolated static func gradeBufferbloat(unloadedMs: Int, loadedMs: Int) -> BufferbloatGrade {
        let delta = max(0, loadedMs - unloadedMs)
        if delta < 5 { return .aPlus }
        if delta < 30 { return .a }
        if delta < 60 { return .b }
        if delta < 200 { return .c }
        if delta < 400 { return .d }
        return .f
    }

    func startBufferbloatTest() {
        cancelBufferbloatTest()
        bufferbloatGeneration &+= 1
        let generation = bufferbloatGeneration
        isRunningBufferbloat = true
        bufferbloatProgress = 0
        bufferbloatPhaseLabel = "Measuring unloaded baseline latency…"
        bufferbloatResult = nil
        bufferbloatError = nil

        let baselineCandidates: [String] = [
            "https://captive.apple.com/hotspot-detect.html",
            "https://www.gstatic.com/generate_204",
            "https://1.1.1.1/cdn-cgi/trace",
        ]
        let downloadMirrors: [String] = [
            "https://mensura.cdn-apple.com/api/v1/gm/large",
            "https://proof.ovh.net/files/10Mb.dat",
            "https://speed.cloudflare.com/__down?bytes=10000000",
            "https://cachefly.cachefly.net/10mb.test",
        ]
        let burstDuration: TimeInterval = 5.0

        bufferbloatTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let session = Self.makeBufferbloatSession()
            defer {
                session.invalidateAndCancel()
                if self.bufferbloatGeneration == generation {
                    self.isRunningBufferbloat = false
                    self.bufferbloatTask = nil
                }
            }

            // Phase 1: Unloaded baseline (~1.5s, progress 0.0 -> 0.30)
            var lockedBaselineURL: URL?
            var baselineSamples: [Int] = []

            for candidateString in baselineCandidates {
                if Task.isCancelled || self.bufferbloatGeneration != generation { return }
                guard let url = URL(string: candidateString) else { continue }
                if let rtt = await Self.probeBufferbloatLatencyMs(url: url, session: session) {
                    lockedBaselineURL = url
                    baselineSamples.append(rtt)
                    self.bufferbloatProgress = 0.06
                    break
                }
            }

            guard let baselineURL = lockedBaselineURL else {
                if !Task.isCancelled && self.bufferbloatGeneration == generation {
                    self.bufferbloatError = "Could not measure baseline latency — check network or active VPN node."
                    self.bufferbloatPhaseLabel = "Baseline measurement failed."
                    self.bufferbloatProgress = 0
                }
                return
            }

            for probeIndex in 1..<5 {
                try? await Task.sleep(nanoseconds: 150 * NSEC_PER_MSEC)
                if Task.isCancelled || self.bufferbloatGeneration != generation { return }
                if let rtt = await Self.probeBufferbloatLatencyMs(url: baselineURL, session: session) {
                    baselineSamples.append(rtt)
                }
                if Task.isCancelled || self.bufferbloatGeneration != generation { return }
                self.bufferbloatProgress = Double(probeIndex + 1) / 5.0 * 0.30
            }

            guard !baselineSamples.isEmpty else {
                if !Task.isCancelled && self.bufferbloatGeneration == generation {
                    self.bufferbloatError = "Could not measure baseline latency — check network or active VPN node."
                    self.bufferbloatPhaseLabel = "Baseline measurement failed."
                    self.bufferbloatProgress = 0
                }
                return
            }

            let unloadedLatencyMs = Self.medianLatencyMs(baselineSamples)

            // Phase 2: 5-second loaded download burst (progress 0.30 -> 0.95)
            self.bufferbloatPhaseLabel = "Running 5-second loaded download burst…"
            self.bufferbloatProgress = 0.30

            let loadState = BufferbloatLoadState()
            let burstStart = CFAbsoluteTimeGetCurrent()
            let deadline = burstStart + burstDuration

            let loadTask = Task.detached(priority: .utility) {
                await Self.runBufferbloatDownloadBurst(
                    mirrors: downloadMirrors,
                    deadline: deadline,
                    loadState: loadState
                )
            }
            defer {
                loadTask.cancel()
            }

            // Brief head start so TCP slow-start builds load before the first loaded probe.
            try? await Task.sleep(nanoseconds: 250 * NSEC_PER_MSEC)
            if Task.isCancelled || self.bufferbloatGeneration != generation {
                loadTask.cancel()
                session.invalidateAndCancel()
                await loadTask.value
                return
            }

            var loadedSamples: [Int] = []
            for probeIndex in 0..<10 {
                if Task.isCancelled || self.bufferbloatGeneration != generation {
                    loadTask.cancel()
                    session.invalidateAndCancel()
                    await loadTask.value
                    return
                }
                if CFAbsoluteTimeGetCurrent() >= deadline {
                    break
                }
                if let rtt = await Self.probeBufferbloatLatencyMs(url: baselineURL, session: session) {
                    loadedSamples.append(rtt)
                }
                if Task.isCancelled || self.bufferbloatGeneration != generation {
                    loadTask.cancel()
                    session.invalidateAndCancel()
                    await loadTask.value
                    return
                }
                let elapsedFraction = min(1.0, max(0.0, (CFAbsoluteTimeGetCurrent() - burstStart) / burstDuration))
                let probeFraction = Double(probeIndex + 1) / 10.0
                let phaseProgress = 0.30 + max(elapsedFraction, probeFraction) * 0.65
                self.bufferbloatProgress = max(self.bufferbloatProgress, min(0.95, phaseProgress))

                let remaining = deadline - CFAbsoluteTimeGetCurrent()
                if probeIndex < 9 && remaining > 0.05 {
                    let sleepSeconds = min(0.40, remaining)
                    try? await Task.sleep(nanoseconds: UInt64(sleepSeconds * Double(NSEC_PER_SEC)))
                }
            }

            let burstElapsed = max(0.1, CFAbsoluteTimeGetCurrent() - burstStart)
            loadTask.cancel()
            session.invalidateAndCancel()
            await loadTask.value

            guard !Task.isCancelled && self.bufferbloatGeneration == generation else { return }

            // Phase 3: Grade calculation (progress 1.0)
            let loadSnapshot = loadState.snapshot()
            guard !loadedSamples.isEmpty else {
                self.bufferbloatError = "Loaded latency probes timed out under burst load."
                self.bufferbloatPhaseLabel = "Loaded probes timed out."
                return
            }
            guard loadSnapshot.totalBytes > 0 else {
                self.bufferbloatError = "Download load burst failed across all mirrors — check connectivity or node routing."
                self.bufferbloatPhaseLabel = "Download burst unavailable."
                return
            }

            let loadedLatencyMs = Self.medianLatencyMs(loadedSamples)
            let addedLatencyMs = max(0, loadedLatencyMs - unloadedLatencyMs)
            let unloadedJitterMs = Self.jitterMs(of: baselineSamples)
            let loadedJitterMs = Self.jitterMs(of: loadedSamples)
            let jitterDeltaMs = max(0, loadedJitterMs - unloadedJitterMs)
            let loadedDownloadMbps = (Double(loadSnapshot.totalBytes) * 8.0) / burstElapsed / 1_000_000.0
            let grade = Self.gradeBufferbloat(unloadedMs: unloadedLatencyMs, loadedMs: loadedLatencyMs)

            self.bufferbloatResult = BufferbloatResult(
                grade: grade,
                unloadedLatencyMs: unloadedLatencyMs,
                loadedLatencyMs: loadedLatencyMs,
                addedLatencyMs: addedLatencyMs,
                unloadedJitterMs: unloadedJitterMs,
                loadedJitterMs: loadedJitterMs,
                jitterDeltaMs: jitterDeltaMs,
                loadedDownloadMbps: loadedDownloadMbps,
                sampleCount: loadedSamples.count,
                mirrorHost: loadSnapshot.mirrorHost ?? "Unknown",
                testedAt: Date()
            )
            self.bufferbloatProgress = 1.0
            self.bufferbloatPhaseLabel = "Complete — Grade \(grade.rawValue)"
        }
    }

    func cancelBufferbloatTest() {
        let wasRunning = isRunningBufferbloat
        bufferbloatGeneration &+= 1
        bufferbloatTask?.cancel()
        bufferbloatTask = nil
        isRunningBufferbloat = false
        if wasRunning {
            bufferbloatProgress = 0
            bufferbloatPhaseLabel = "Measures latency jump under a 5-second loaded download burst."
        }
    }

    nonisolated private static func makeBufferbloatSessionConfig() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.waitsForConnectivity = false
        config.timeoutIntervalForRequest = 4.0
        config.timeoutIntervalForResource = 7.0
        return config
    }

    nonisolated private static func makeBufferbloatSession() -> URLSession {
        URLSession(configuration: makeBufferbloatSessionConfig())
    }

    nonisolated private static func probeBufferbloatLatencyMs(url: URL, session: URLSession) async -> Int? {
        var request = URLRequest(url: url, timeoutInterval: 4.0)
        request.httpMethod = "HEAD"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.assumesHTTP3Capable = false
        let start = CFAbsoluteTimeGetCurrent()
        do {
            let (_, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse,
                  (200...399).contains(http.statusCode)
            else {
                return nil
            }
            return max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000.0).rounded()))
        } catch {
            return nil
        }
    }

    nonisolated private static func runBufferbloatDownloadBurst(
        mirrors: [String],
        deadline: CFAbsoluteTime,
        loadState: BufferbloatLoadState
    ) async {
        guard !mirrors.isEmpty else { return }
        var mirrorIndex = 0
        var consecutiveFailures = 0

        while !Task.isCancelled && CFAbsoluteTimeGetCurrent() < deadline {
            let urlString = mirrors[mirrorIndex % mirrors.count]
            guard let url = URL(string: urlString) else {
                mirrorIndex += 1
                consecutiveFailures += 1
                if consecutiveFailures >= mirrors.count {
                    break
                }
                continue
            }

            var request = URLRequest(url: url, timeoutInterval: 4.0)
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            request.assumesHTTP3Capable = false

            let bytesThisAttempt = await streamDownloadAttempt(
                request: request,
                host: url.host,
                deadline: deadline,
                loadState: loadState
            )

            if Task.isCancelled || CFAbsoluteTimeGetCurrent() >= deadline {
                break
            }
            if bytesThisAttempt < 32 * 1024 {
                mirrorIndex += 1
                consecutiveFailures += 1
                if consecutiveFailures >= mirrors.count {
                    try? await Task.sleep(nanoseconds: 150 * NSEC_PER_MSEC)
                    consecutiveFailures = 0
                }
            } else {
                consecutiveFailures = 0
            }
        }
    }

    nonisolated private static func streamDownloadAttempt(
        request: URLRequest,
        host: String?,
        deadline: CFAbsoluteTime,
        loadState: BufferbloatLoadState
    ) async -> Int64 {
        let delegateQueue = OperationQueue()
        delegateQueue.maxConcurrentOperationCount = 1
        delegateQueue.qualityOfService = .utility

        let delegate = BufferbloatStreamDelegate(deadline: deadline, loadState: loadState)
        let streamSession = URLSession(
            configuration: makeBufferbloatSessionConfig(),
            delegate: delegate,
            delegateQueue: delegateQueue
        )
        defer { streamSession.invalidateAndCancel() }
        return await delegate.stream(session: streamSession, request: request, host: host)
    }

    nonisolated private static func medianLatencyMs(_ samples: [Int]) -> Int {
        guard !samples.isEmpty else { return 0 }
        let sorted = samples.sorted()
        let mid = sorted.count / 2
        if sorted.count.isMultiple(of: 2) {
            return Int(((Double(sorted[mid - 1]) + Double(sorted[mid])) / 2.0).rounded())
        }
        return sorted[mid]
    }

    nonisolated private static func jitterMs(of samples: [Int]) -> Int {
        guard samples.count >= 2 else { return 0 }
        var totalDiff = 0
        for idx in 1..<samples.count {
            totalDiff += abs(samples[idx] - samples[idx - 1])
        }
        return Int((Double(totalDiff) / Double(samples.count - 1)).rounded())
    }
}
