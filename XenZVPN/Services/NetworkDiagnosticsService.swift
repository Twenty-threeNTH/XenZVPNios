import Darwin
import Foundation
@preconcurrency import LibXray
import Network
import os
import XenZCore

private final class BoundedExitIPDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, Sendable {
    private struct State {
        var buffer = Data()
        var response: HTTPURLResponse?
        var effectiveMaxBytes: Int
        var sizeExceeded = false
        var reachedLimit = false
        var cancelledByClient = false
        var task: URLSessionDataTask?
        var continuation: CheckedContinuation<(Data, HTTPURLResponse?), Error>?
        var finished = false
    }

    private let maxBytes: Int
    private let state: OSAllocatedUnfairLock<State>

    init(maxBytes: Int) {
        self.maxBytes = maxBytes
        self.state = OSAllocatedUnfairLock(uncheckedState: State(effectiveMaxBytes: maxBytes))
    }

    func fetch(session: URLSession, request: URLRequest) async throws -> (Data, HTTPURLResponse?) {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let taskToResume: URLSessionDataTask? = state.withLockUnchecked { s in
                    if s.finished || s.cancelledByClient || Task.isCancelled {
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
            let task: URLSessionDataTask? = self.state.withLockUnchecked { s in
                s.cancelledByClient = true
                return s.task
            }
            task?.cancel()
            self.finish(.failure(CancellationError()))
        }
    }

    private func finish(_ result: Result<(Data, HTTPURLResponse?), Error>) {
        let cont: CheckedContinuation<(Data, HTTPURLResponse?), Error>? = state.withLockUnchecked { s in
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
        dataTask _: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        guard let http = response as? HTTPURLResponse else {
            completionHandler(.cancel)
            return
        }
        if http.statusCode == 403 || http.statusCode == 429 {
            state.withLockUnchecked { s in
                s.response = http
            }
            completionHandler(.cancel)
            return
        }
        if !(200...299).contains(http.statusCode) {
            state.withLockUnchecked { s in
                s.response = http
                s.effectiveMaxBytes = min(maxBytes, 4096)
            }
            completionHandler(.allow)
            return
        }
        if response.expectedContentLength > Int64(maxBytes) {
            state.withLockUnchecked { s in
                s.response = http
                s.sizeExceeded = true
            }
            completionHandler(.cancel)
            return
        }
        state.withLockUnchecked { s in
            s.response = http
            s.buffer.reserveCapacity(min(maxBytes, 8192))
        }
        completionHandler(.allow)
    }

    func urlSession(_: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let shouldCancel: Bool = state.withLockUnchecked { s in
            let remaining = s.effectiveMaxBytes - s.buffer.count
            if remaining > 0 {
                s.buffer.append(data.prefix(remaining))
            }
            if s.buffer.count >= s.effectiveMaxBytes {
                s.reachedLimit = true
                return true
            }
            return false
        }
        if shouldCancel {
            dataTask.cancel()
        }
    }

    func urlSession(_: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let snap: (data: Data, resp: HTTPURLResponse?, sizeExceeded: Bool, reachedLimit: Bool, cancelledByClient: Bool) = state.withLockUnchecked { s in
            let out = (s.buffer, s.response, s.sizeExceeded, s.reachedLimit, s.cancelledByClient)
            s.buffer = Data()
            return out
        }
        if snap.cancelledByClient {
            finish(.failure(CancellationError()))
            return
        }
        if snap.sizeExceeded {
            finish(.failure(NSError(domain: "NetworkDiagnostics", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Response exceeded size limit.",
            ])))
            return
        }
        if let resp = snap.resp, (resp.statusCode == 403 || resp.statusCode == 429) {
            finish(.success((Data(), resp)))
            return
        }
        if let resp = snap.resp, snap.reachedLimit {
            finish(.success((snap.data, resp)))
            return
        }
        if let error {
            finish(.failure(error))
            return
        }
        finish(.success((snap.data, snap.resp ?? (task.response as? HTTPURLResponse))))
    }
}

struct ExitIPResult: Equatable, Sendable {
    let ip: String
    let country: String?
    let countryCode: String?
    let city: String?
    let isp: String?
    let latitude: Double?
    let longitude: Double?
    let isWARPExit: Bool
    let checkedAt: Date
}

enum ExitIPState: Equatable, Sendable {
    case idle
    case verifying
    case verified(ExitIPResult)
    case failed(String)
}

enum LeakVerdict: String, Sendable {
    case safe
    case warning
    case leak

    var title: String {
        switch self {
        case .safe: return "Protected"
        case .warning: return "Review Recommended"
        case .leak: return "Potential Leak Detected"
        }
    }
}

struct LeakTestResult: Sendable {
    let ipv4: String?
    let ipv6: String?
    let country: String?
    let isp: String?
    let asn: String?
    let dnsIP: String?
    let dnsGeo: String?
    let dnsProtocol: String
    let localIPv6Active: Bool
    let verdict: LeakVerdict
    let explanation: String
    let checkedAt: Date
}

struct ReachabilityCheckItem: Identifiable, Sendable {
    let id = UUID()
    let name: String
    let urlString: String
    let statusCode: Int?
    let latencyMs: Int?
    let isReachable: Bool
}

enum UnlockStatus: String, Codable, Hashable, Sendable {
    case unlocked = "Unlocked"
    case regionLocked = "Region-Locked"
    case blocked = "Blocked"
    case unknown = "Unavailable"
}

struct UnlockCheckItem: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let category: String
    let status: UnlockStatus
    let region: String?
    let detail: String
    let latencyMs: Int?
}

struct WARPEndpointScanResult: Identifiable, Hashable, Sendable {
    let id: String
    let host: String
    let port: Int
    let latencyMs: Int?
    let isReachable: Bool

    var endpointString: String {
        "\(host):\(port)"
    }
}

enum WARPChainHealthStatus: String, Sendable {
    case healthy = "Healthy"
    case degraded = "Degraded"
    case failed = "Unavailable"
}

struct WARPChainHealth: Equatable, Sendable {
    let status: WARPChainHealthStatus
    let latencyMs: Int?
    let warpStatus: String?
    let entryNodeName: String?
    let exitLabel: String
    let detail: String
    let checkedAt: Date
}

@MainActor
final class NetworkDiagnosticsService: ObservableObject {
    // MARK: - Constants

    nonisolated static let defaultNQConfigURL = "https://mensura.cdn-apple.com/api/v1/gm/config"
    nonisolated static let defaultSTUNServer = "stun.l.google.com:19302"
    nonisolated static let exitIPSettleDelayNs: UInt64 = 1_500_000_000
    nonisolated static let exitIPCooldownSeconds: TimeInterval = 15.0

    private static let nqPhaseIdle: Int32 = 0
    private static let nqPhaseDownload: Int32 = 1
    private static let nqPhaseUpload: Int32 = 2
    private static let nqPhaseDone: Int32 = 3

    private static let nqAccuracyLow: Int32 = 0
    private static let nqAccuracyMedium: Int32 = 1
    private static let nqAccuracyHigh: Int32 = 2

    private static let stunPhaseBinding: Int32 = 0
    private static let stunPhaseNATMapping: Int32 = 1
    private static let stunPhaseNATFiltering: Int32 = 2
    private static let stunPhaseDone: Int32 = 3

    // MARK: - Exit IP Verification State
    @Published private(set) var exitIPState: ExitIPState = .idle
    nonisolated(unsafe) private var activeExitIPTask: Task<Void, Never>?
    private var exitIPGeneration: UInt64 = 0
    private var exitIPCooldownUntil: Date = .distantPast
    private var lastVerifiedNodeID: UUID?

    // MARK: - Leak Test, Reachability, Unlock Checker, MTU Probe & WARP Diagnostics State
    @Published private(set) var isRunningLeakTest = false
    @Published private(set) var leakResult: LeakTestResult?
    @Published private(set) var isCheckingReachability = false
    @Published private(set) var reachabilityResults: [ReachabilityCheckItem] = []
    @Published private(set) var isCheckingUnlocks = false
    @Published private(set) var unlockResults: [UnlockCheckItem] = []
    @Published private(set) var isProbingMTU = false
    @Published private(set) var lastRecommendedMTU: Int?
    @Published private(set) var lastMTUProbeSummary: String?
    @Published private(set) var warpChainHealth: WARPChainHealth?
    @Published private(set) var isScanningWARPEndpoints = false
    @Published private(set) var warpScanResults: [WARPEndpointScanResult] = []
    @Published private(set) var warpScanError: String?

    nonisolated(unsafe) private var warpScanTask: Task<Void, Never>?
    private var warpScanToken: UInt64 = 0
    nonisolated(unsafe) private var leakTask: Task<Void, Never>?
    nonisolated(unsafe) private var reachabilityTask: Task<Void, Never>?
    nonisolated(unsafe) private var unlockTask: Task<Void, Never>?
    nonisolated(unsafe) private var mtuTask: Task<(Int, String), Never>?

    // MARK: - Pure Swift Apple-style Network Quality Test (RPM)
    @Published var nqConfigURL: String = NetworkDiagnosticsService.defaultNQConfigURL
    @Published var nqSerial: Bool = false
    @Published var nqHTTP3: Bool = false
    @Published var nqMaxRuntimeSeconds: Int32 = 20

    @Published private(set) var isRunningNQ = false
    @Published private(set) var nqPhase: Int32 = -1
    @Published private(set) var nqDownloadMbps: Double = 0
    @Published private(set) var nqUploadMbps: Double = 0
    @Published private(set) var nqDownloadRPM: Int32 = 0
    @Published private(set) var nqUploadRPM: Int32 = 0
    @Published private(set) var nqIdleLatencyMs: Int32 = 0
    @Published private(set) var nqDownloadAccuracy: Int32 = 0
    @Published private(set) var nqUploadAccuracy: Int32 = 0
    @Published private(set) var nqError: String?

    nonisolated(unsafe) private var nqTask: Task<Void, Never>?
    nonisolated(unsafe) private var nqSessionRegistry: NQSessionRegistry?
    private var nqRunToken: UInt64 = 0

    // MARK: - LibXray STUN / NAT Type Test
    @Published var stunServer: String = NetworkDiagnosticsService.defaultSTUNServer
    @Published private(set) var isRunningSTUN = false
    @Published private(set) var stunPhase: Int32 = -1
    @Published private(set) var stunExternalAddr: String?
    @Published private(set) var stunLatencyMs: Int32 = 0
    @Published private(set) var stunNATMapping: String?
    @Published private(set) var stunNATFiltering: String?
    @Published private(set) var stunNATTypeSupported = false
    @Published private(set) var stunError: String?

    nonisolated(unsafe) private var stunTask: Task<Void, Never>?
    private var stunRunToken: UInt64 = 0

    // MARK: - Quick Multi-Mirror Throughput Test
    @Published private(set) var isRunningQuickSpeed = false
    @Published private(set) var quickDownloadMbps: Double = 0
    @Published private(set) var quickPeakMbps: Double = 0
    @Published private(set) var quickUploadMbps: Double = 0
    @Published private(set) var quickTTFBMs: Int?
    @Published private(set) var quickProgress: Double = 0
    @Published private(set) var quickError: String?
    @Published private(set) var quickMirrorHost: String?
    nonisolated(unsafe) private var quickSpeedTask: Task<Void, Never>?
    private var quickSpeedToken: UInt64 = 0

    deinit {
        activeExitIPTask?.cancel()
        nqSessionRegistry?.cancelAll()
        nqTask?.cancel()
        stunTask?.cancel()
        quickSpeedTask?.cancel()
        warpScanTask?.cancel()
        leakTask?.cancel()
        reachabilityTask?.cancel()
        unlockTask?.cancel()
        mtuTask?.cancel()
    }

    func cancelAllDiagnostics() {
        cancelAndReset()
        cancelNetworkQualityTest()
        cancelSTUNTest()
        cancelQuickSpeedTest()
        cancelWARPEndpointScan()
        leakTask?.cancel()
        leakTask = nil
        isRunningLeakTest = false
        reachabilityTask?.cancel()
        reachabilityTask = nil
        isCheckingReachability = false
        unlockTask?.cancel()
        unlockTask = nil
        isCheckingUnlocks = false
        mtuTask?.cancel()
        mtuTask = nil
        isProbingMTU = false
    }

    func cancelWARPEndpointScan() {
        warpScanToken &+= 1
        warpScanTask?.cancel()
        warpScanTask = nil
        isScanningWARPEndpoints = false
    }

    /// Scans representative Cloudflare WARP Anycast IPs (`162.159.192.x–198.x`) across supported ports
    /// using real ephemeral WireGuard handshakes (`LibXrayTestNode`) when WARP credentials exist.
    func scanWARPEndpoints(ports: [Int] = WARPRegistrationService.supportedPorts) async {
        cancelWARPEndpointScan()
        warpScanError = nil
        guard let creds = WARPRegistrationService.shared.loadSavedCredentials() else {
            warpScanResults = []
            warpScanError = "Register a Cloudflare WARP account first to scan live WireGuard endpoints."
            return
        }
        let safePorts = ports.filter { (1...65535).contains($0) }
        guard !safePorts.isEmpty else { return }

        warpScanToken &+= 1
        let token = warpScanToken
        isScanningWARPEndpoints = true
        warpScanResults = []

        // Cover each subnet `162.159.192.x–198.x` across requested ports with a bounded cap so scanning finishes briskly.
        let subnetPrimaryHosts = [
            "162.159.192.1", "162.159.193.1", "162.159.194.1",
            "162.159.195.1", "162.159.196.1", "162.159.197.1", "162.159.198.1",
        ]
        var targets: [(host: String, port: Int)] = []
        for port in safePorts {
            for host in subnetPrimaryHosts {
                targets.append((host, port))
                if targets.count >= 14 { break }
            }
            if targets.count >= 14 { break }
        }

        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.warpScanToken == token {
                    self.isScanningWARPEndpoints = false
                    self.warpScanTask = nil
                }
            }

            var collected: [WARPEndpointScanResult] = []
            for target in targets {
                if Task.isCancelled || self.warpScanToken != token { break }
                let node = WARPRegistrationService.shared.makeNode(
                    from: creds,
                    endpoint: target.host,
                    port: target.port,
                    name: "WARP Scan \(target.host):\(target.port)"
                )
                let probe = await WARPRegistrationService.shared.testWARPNode(
                    node,
                    allNodes: [node],
                    settings: VPNSettings(),
                    timeoutMs: 2500
                )
                if Task.isCancelled || self.warpScanToken != token { break }
                let result = WARPEndpointScanResult(
                    id: "\(target.host):\(target.port)",
                    host: target.host,
                    port: target.port,
                    latencyMs: probe.latencyMs,
                    isReachable: probe.isSuccess
                )
                collected.append(result)
                self.warpScanResults = collected.sorted { lhs, rhs in
                    if lhs.isReachable != rhs.isReachable { return lhs.isReachable }
                    let lVal = lhs.latencyMs ?? Int.max
                    let rVal = rhs.latencyMs ?? Int.max
                    if lVal != rVal { return lVal < rVal }
                    return lhs.id < rhs.id
                }
            }
        }
        warpScanTask = task
        await task.value
    }

    @discardableResult
    func checkWARPChainHealth(
        node: VPNNode,
        allNodes: [VPNNode],
        settings: VPNSettings
    ) async -> WARPChainHealth {
        let entryNodeName = node.detourNodeID.flatMap { id in
            allNodes.first(where: { $0.id == id })?.name
        }
        let res = await WARPRegistrationService.shared.testWARPNode(
            node,
            allNodes: allNodes,
            settings: settings,
            timeoutMs: 6500
        )
        let exitLabel = res.isWarpPlus ? "Cloudflare WARP+" : (res.isWarpActive ? "Cloudflare WARP" : node.name)
        let health: WARPChainHealth
        if let ms = res.latencyMs, ms > 0, res.isWarpActive {
            health = WARPChainHealth(
                status: ms > 800 ? .degraded : .healthy,
                latencyMs: ms,
                warpStatus: res.warpStatus,
                entryNodeName: entryNodeName,
                exitLabel: exitLabel,
                detail: entryNodeName.map { "Entry \($0) → \(exitLabel) (\(ms) ms)" } ?? "\(exitLabel) active (\(ms) ms)",
                checkedAt: Date()
            )
        } else if let ms = res.latencyMs, ms > 0 {
            health = WARPChainHealth(
                status: .degraded,
                latencyMs: ms,
                warpStatus: res.warpStatus,
                entryNodeName: entryNodeName,
                exitLabel: exitLabel,
                detail: "Reachable (\(ms) ms) but Cloudflare trace reported warp=\(res.warpStatus ?? "off").",
                checkedAt: Date()
            )
        } else {
            health = WARPChainHealth(
                status: .failed,
                latencyMs: nil,
                warpStatus: res.warpStatus,
                entryNodeName: entryNodeName,
                exitLabel: exitLabel,
                detail: res.error ?? "WARP chain probe failed.",
                checkedAt: Date()
            )
        }
        warpChainHealth = health
        return health
    }

    var nqPhaseLabel: String {
        switch nqPhase {
        case Self.nqPhaseIdle: return "Measuring idle latency…"
        case Self.nqPhaseDownload: return "Testing download capacity & RPM…"
        case Self.nqPhaseUpload: return "Testing upload capacity & RPM…"
        case Self.nqPhaseDone: return "Complete"
        default: return "Ready"
        }
    }

    var stunPhaseLabel: String {
        switch stunPhase {
        case Self.stunPhaseBinding: return "Checking external UDP address…"
        case Self.stunPhaseNATMapping: return "Detecting NAT mapping behavior…"
        case Self.stunPhaseNATFiltering: return "Detecting NAT filtering behavior…"
        case Self.stunPhaseDone: return "Complete"
        default: return "Ready"
        }
    }

    static func accuracyLabel(_ value: Int32) -> String {
        switch value {
        case nqAccuracyHigh: return "High"
        case nqAccuracyMedium: return "Medium"
        default: return "Low"
        }
    }

    // MARK: - Sequential Auto-Verify Exit IP Engine ([0.1])

    /// Verifies the active tunnel's public Exit IP through a single-flight state machine.
    /// Guarantees `exitIPState` can never remain stuck on `.verifying` across cancellations,
    /// generation changes, or tunnel status bounces.
    func verifyExitIP(
        force: Bool = false,
        waitForTunnelSettle: Bool = true,
        nodeID: UUID? = nil,
        isWARPExit: Bool = false,
        isTunnelConnected: @MainActor @escaping () -> Bool
    ) async {
        guard isTunnelConnected() else {
            cancelAndReset()
            return
        }

        if let existing = activeExitIPTask {
            if !force {
                await existing.value
                return
            }
            existing.cancel()
            activeExitIPTask = nil
        }

        if !force,
           lastVerifiedNodeID == nodeID,
           Date() < exitIPCooldownUntil,
           case .verified = exitIPState
        {
            return
        }

        exitIPGeneration &+= 1
        let expectedGeneration = exitIPGeneration
        exitIPState = .verifying

        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.exitIPGeneration == expectedGeneration {
                    self.activeExitIPTask = nil
                    if self.exitIPState == .verifying {
                        self.exitIPState = .idle
                    }
                }
            }

            if waitForTunnelSettle {
                try? await Task.sleep(nanoseconds: Self.exitIPSettleDelayNs)
            }
            guard !Task.isCancelled, self.exitIPGeneration == expectedGeneration, isTunnelConnected() else {
                return
            }

            let result = await Self.probeExitIPSequential(isWARPExit: isWARPExit)

            guard !Task.isCancelled, self.exitIPGeneration == expectedGeneration, isTunnelConnected() else {
                return
            }

            if let result {
                self.exitIPState = .verified(result)
                self.lastVerifiedNodeID = nodeID
                self.exitIPCooldownUntil = Date().addingTimeInterval(Self.exitIPCooldownSeconds)
            } else {
                self.exitIPState = .failed("Could not reach IP verification servers. Tap Retry.")
            }
        }
        activeExitIPTask = task
        await task.value
    }

    func cancelAndReset() {
        exitIPGeneration &+= 1
        activeExitIPTask?.cancel()
        activeExitIPTask = nil
        exitIPCooldownUntil = .distantPast
        lastVerifiedNodeID = nil
        exitIPState = .idle
    }

    func resetExitIPCooldown() {
        exitIPCooldownUntil = .distantPast
        lastVerifiedNodeID = nil
    }

    nonisolated private static func makeExitIPRequest(
        url: URL,
        timeout: TimeInterval,
        accept: String = "application/json"
    ) -> URLRequest {
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.assumesHTTP3Capable = false
        request.timeoutInterval = timeout
        request.setValue(accept, forHTTPHeaderField: "Accept")
        request.setValue("XenZVPN/2.1 (iOS)", forHTTPHeaderField: "User-Agent")
        return request
    }

    nonisolated private static func makeExitIPSessionConfig(requestTimeout: TimeInterval, resourceTimeout: TimeInterval) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.httpMaximumConnectionsPerHost = 1
        config.waitsForConnectivity = false
        config.timeoutIntervalForRequest = requestTimeout
        config.timeoutIntervalForResource = resourceTimeout
        return config
    }

    /// Strictly sequential multi-cloud Exit IP probe:
    /// `ipinfo.io` (GCP) -> `api.ipapi.is` (Hetzner/Akamai SG) -> `ipwho.is` (Cloudflare) ->
    /// `api.ip.sb` (Cloudflare) -> `checkip.amazonaws.com` (AWS) -> `ifconfig.me` (GCP) ->
    /// `api4.ipify.org` (Cloudflare).
    /// Uses fresh ephemeral delegate-backed URLSessions (`TLS 1.2+`, HTTP/3 off, `waitsForConnectivity = false`),
    /// always invalidating sessions in `defer`, under a hard monotonic budget so Cloudflare Worker nodes
    /// succeed immediately on non-Cloudflare endpoints and dead nodes fail cleanly.
    nonisolated static func probeExitIPSequential(
        isWARPExit: Bool = false,
        totalBudgetSeconds: TimeInterval = 19.5
    ) async -> ExitIPResult? {
        let deadline = ProcessInfo.processInfo.systemUptime + max(3.0, totalBudgetSeconds)
        let providers: [(url: String, kind: ExitIPProviderKind, accept: String)] = [
            ("https://ipinfo.io/json", .ipInfo, "application/json"),
            ("https://api.ipapi.is/", .ipApiIs, "application/json"),
            ("https://ipwho.is/", .ipWhois, "application/json"),
            ("https://api.ip.sb/geoip", .ipSB, "application/json"),
            ("https://checkip.amazonaws.com/", .plainTextIP, "text/plain, */*;q=0.8"),
            ("https://ifconfig.me/all.json", .ifconfigMe, "application/json"),
            ("https://api4.ipify.org?format=json", .ipify, "application/json"),
        ]

        for (index, provider) in providers.enumerated() {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            if Task.isCancelled || remaining < 0.8 { return nil }
            guard let url = URL(string: provider.url) else { continue }

            let reqTimeout = min(index == 0 ? 4.0 : 3.0, remaining)
            let resTimeout = min(index == 0 ? 4.5 : 3.5, remaining)
            let request = makeExitIPRequest(url: url, timeout: reqTimeout, accept: provider.accept)

            do {
                let (data, http) = try await fetchExitIPResponse(
                    request: request,
                    requestTimeout: reqTimeout,
                    resourceTimeout: resTimeout,
                    maxBytes: 64 * 1024
                )
                guard let http else {
                    if index + 1 < providers.count {
                        await sleepIfBudgetAllows(exitIPErrorBackoffSeconds(attemptIndex: index), deadline: deadline)
                    }
                    continue
                }
                if http.statusCode == 403 || http.statusCode == 429 {
                    if index + 1 < providers.count {
                        let delaySeconds: TimeInterval
                        if let retryDelay = parseRetryAfterSeconds(from: http, bodyData: data) {
                            delaySeconds = min(1.5, max(0.1, retryDelay))
                        } else {
                            delaySeconds = 0.25
                        }
                        await sleepIfBudgetAllows(delaySeconds, deadline: deadline)
                    }
                    continue
                }
                if !(200...299).contains(http.statusCode) {
                    if index + 1 < providers.count {
                        let delaySeconds: TimeInterval
                        if let retryDelay = parseRetryAfterSeconds(from: http, bodyData: data) {
                            delaySeconds = min(1.5, max(0.3, retryDelay))
                        } else {
                            delaySeconds = exitIPErrorBackoffSeconds(attemptIndex: index)
                        }
                        await sleepIfBudgetAllows(delaySeconds, deadline: deadline)
                    }
                    continue
                }
                if let parsed = parseExitIPResponse(kind: provider.kind, data: data, isWARPExit: isWARPExit) {
                    return parsed
                }
                if index + 1 < providers.count {
                    await sleepIfBudgetAllows(0.15, deadline: deadline)
                }
            } catch is CancellationError {
                return nil
            } catch {
                if Task.isCancelled {
                    return nil
                }
                if index + 1 < providers.count {
                    await sleepIfBudgetAllows(exitIPErrorBackoffSeconds(attemptIndex: index), deadline: deadline)
                }
            }
        }
        return nil
    }

    private enum ExitIPProviderKind: Sendable {
        case ipInfo
        case ipApiIs
        case ipWhois
        case ipSB
        case plainTextIP
        case ifconfigMe
        case ipify
    }

    nonisolated private static func sleepIfBudgetAllows(_ delaySeconds: TimeInterval, deadline: TimeInterval) async {
        guard !Task.isCancelled else { return }
        let budgetLeft = deadline - ProcessInfo.processInfo.systemUptime
        guard budgetLeft > 1.2 else { return }
        let clamped = min(delaySeconds, budgetLeft - 1.0)
        guard clamped > 0 else { return }
        try? await Task.sleep(nanoseconds: UInt64((clamped * Double(NSEC_PER_SEC)).rounded()))
    }

    nonisolated private static func exitIPErrorBackoffSeconds(attemptIndex: Int) -> TimeInterval {
        let raw = 0.30 * pow(1.25, Double(attemptIndex)) + Double.random(in: -0.05...0.08)
        return min(0.75, max(0.25, raw))
    }

    nonisolated private static func parseRetryAfterSeconds(from response: HTTPURLResponse, bodyData: Data) -> Double? {
        if let header = response.value(forHTTPHeaderField: "Retry-After")?.trimmingCharacters(in: .whitespacesAndNewlines),
           !header.isEmpty
        {
            if let secs = Double(header), secs.isFinite, secs > 0 {
                return secs
            }
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
            if let retryDate = formatter.date(from: header) {
                let delta = retryDate.timeIntervalSinceNow
                if delta.isFinite, delta > 0 {
                    return delta
                }
            }
        }
        if let text = String(data: bodyData.prefix(2048), encoding: .utf8),
           text.contains("1013") || text.localizedCaseInsensitiveContains("retry in"),
           let match = firstRegexCapture(pattern: #"(?i)retry\s+in\s+(\d+(?:\.\d+)?)\s*s"#, in: text),
           let secs = Double(match), secs.isFinite, secs > 0
        {
            return secs
        }
        return nil
    }

    nonisolated private static func isValidExitIP(_ candidate: String) -> Bool {
        let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        var ipv4 = in_addr()
        if inet_pton(AF_INET, trimmed, &ipv4) == 1 { return true }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, trimmed, &ipv6) == 1 { return true }
        return false
    }

    nonisolated private static func numericDouble(_ value: Any?) -> Double? {
        if value is Bool { return nil }
        if let d = value as? Double { return d.isFinite ? d : nil }
        if let n = value as? NSNumber {
            let d = n.doubleValue
            return d.isFinite ? d : nil
        }
        if let s = value as? String, let d = Double(s), d.isFinite { return d }
        return nil
    }

    nonisolated private static func validLatitude(_ value: Double?) -> Double? {
        guard let value, value.isFinite, (-90.0...90.0).contains(value) else { return nil }
        return value
    }

    nonisolated private static func validLongitude(_ value: Double?) -> Double? {
        guard let value, value.isFinite, (-180.0...180.0).contains(value) else { return nil }
        return value
    }

    nonisolated private static func trimmedNonEmpty(_ value: Any?) -> String? {
        guard let str = value as? String else { return nil }
        let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    nonisolated private static func resolvedCountry(rawCountry: String?, countryCode: String?) -> String {
        if let rawCountry, rawCountry.count > 2 {
            return rawCountry
        }
        if let countryCode,
           let localized = Locale.current.localizedString(forRegionCode: countryCode)
        {
            return localized
        }
        return rawCountry ?? countryCode ?? ""
    }

    nonisolated private static func parseCloudflareTraceFields(from data: Data) -> [String: String] {
        guard let text = String(data: data, encoding: .utf8) else { return [:] }
        var fields: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { continue }
            let key = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let val = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            if !key.isEmpty && !val.isEmpty {
                fields[key] = val
            }
        }
        return fields
    }

    nonisolated private static func parseCloudflareTraceGeo(from data: Data) -> (ip: String, country: String?, isp: String?)? {
        let fields = parseCloudflareTraceFields(from: data)
        guard let ip = fields["ip"], isValidExitIP(ip) else { return nil }
        let rawLoc = fields["loc"]?.uppercased()
        let countryCode: String? = rawLoc.flatMap { code in
            (code.count == 2 && code != "XX" && code != "T1") ? code : nil
        }
        let country = countryCode.flatMap { Locale.current.localizedString(forRegionCode: $0) } ?? countryCode
        let warp = fields["warp"]?.lowercased() ?? ""
        let isp: String?
        switch warp {
        case "plus": isp = "Cloudflare WARP+"
        case "on": isp = "Cloudflare WARP"
        default: isp = nil
        }
        return (ip, country, isp)
    }

    nonisolated private static func parseExitIPResponse(
        kind: ExitIPProviderKind,
        data: Data,
        isWARPExit: Bool
    ) -> ExitIPResult? {
        if kind == .plainTextIP {
            guard let text = String(data: data, encoding: .utf8) else { return nil }
            let firstLine = text.split(whereSeparator: \.isNewline).first.map(String.init) ?? text
            let ip = firstLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard isValidExitIP(ip) else { return nil }
            return ExitIPResult(
                ip: ip,
                country: nil,
                countryCode: nil,
                city: nil,
                isp: nil,
                latitude: nil,
                longitude: nil,
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )
        }

        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }

        if kind == .ifconfigMe {
            guard let ip = trimmedNonEmpty(json["ip_addr"]) ?? trimmedNonEmpty(json["ip"]),
                  isValidExitIP(ip)
            else {
                return nil
            }
            return ExitIPResult(
                ip: ip,
                country: nil,
                countryCode: nil,
                city: nil,
                isp: nil,
                latitude: nil,
                longitude: nil,
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )
        }

        guard let ip = trimmedNonEmpty(json["ip"]),
              isValidExitIP(ip)
        else {
            return nil
        }

        switch kind {
        case .ipInfo:
            let rawCountry = trimmedNonEmpty(json["country"])
            let countryCode: String? = rawCountry.flatMap { code in
                code.count == 2 ? code.uppercased() : nil
            }
            let resolved = resolvedCountry(rawCountry: rawCountry, countryCode: countryCode)
            let country: String? = resolved.isEmpty ? nil : resolved
            let city = trimmedNonEmpty(json["city"])
            let isp = trimmedNonEmpty(json["org"])
            var latitude: Double?
            var longitude: Double?
            if let loc = trimmedNonEmpty(json["loc"]) {
                let coords = loc.split(separator: ",", maxSplits: 1)
                if coords.count == 2 {
                    let latStr = coords[0].trimmingCharacters(in: .whitespacesAndNewlines)
                    let lonStr = coords[1].trimmingCharacters(in: .whitespacesAndNewlines)
                    latitude = validLatitude(Double(latStr))
                    longitude = validLongitude(Double(lonStr))
                }
            }
            return ExitIPResult(
                ip: ip,
                country: country,
                countryCode: countryCode,
                city: city,
                isp: isp,
                latitude: latitude,
                longitude: longitude,
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .ipApiIs:
            guard (json["is_bogon"] as? Bool) != true else { return nil }
            let locDict = json["location"] as? [String: Any]
            let rawCountry = trimmedNonEmpty(locDict?["country"]) ?? trimmedNonEmpty(json["country"])
            let rawCodeCandidate = trimmedNonEmpty(locDict?["country_code"])
                ?? rawCountry.flatMap { $0.count == 2 ? $0 : nil }
            let countryCode = rawCodeCandidate?.uppercased()
            let resolved = resolvedCountry(rawCountry: rawCountry, countryCode: countryCode)
            let country: String? = resolved.isEmpty ? nil : resolved
            let city = trimmedNonEmpty(locDict?["city"]) ?? trimmedNonEmpty(json["city"])
            let companyDict = json["company"] as? [String: Any]
            let asnDict = json["asn"] as? [String: Any]
            let isp = trimmedNonEmpty(companyDict?["name"])
                ?? trimmedNonEmpty(json["company"])
                ?? trimmedNonEmpty(asnDict?["org"])
                ?? trimmedNonEmpty(json["asn"])
            let latitude = validLatitude(numericDouble(locDict?["latitude"]) ?? numericDouble(json["lat"]))
            let longitude = validLongitude(numericDouble(locDict?["longitude"]) ?? numericDouble(json["lon"]))
            return ExitIPResult(
                ip: ip,
                country: country,
                countryCode: countryCode,
                city: city,
                isp: isp,
                latitude: latitude,
                longitude: longitude,
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .ipWhois:
            guard (json["success"] as? Bool) != false else { return nil }
            let rawCode = trimmedNonEmpty(json["country_code"])
            let countryCode = rawCode?.uppercased()
            let rawCountry = trimmedNonEmpty(json["country"])
            let resolved = resolvedCountry(rawCountry: rawCountry, countryCode: countryCode)
            let country: String? = resolved.isEmpty ? nil : resolved
            let conn = json["connection"] as? [String: Any]
            let isp = trimmedNonEmpty(conn?["isp"])
                ?? trimmedNonEmpty(conn?["org"])
                ?? trimmedNonEmpty(json["isp"])
            let city = trimmedNonEmpty(json["city"])
            return ExitIPResult(
                ip: ip,
                country: country,
                countryCode: countryCode,
                city: city,
                isp: isp,
                latitude: validLatitude(numericDouble(json["latitude"])),
                longitude: validLongitude(numericDouble(json["longitude"])),
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .ipSB:
            let rawCode = trimmedNonEmpty(json["country_code"])
            let countryCode = rawCode?.uppercased()
            let rawCountry = trimmedNonEmpty(json["country"])
            let resolved = resolvedCountry(rawCountry: rawCountry, countryCode: countryCode)
            let country: String? = resolved.isEmpty ? nil : resolved
            let isp = trimmedNonEmpty(json["isp"])
                ?? trimmedNonEmpty(json["organization"])
                ?? trimmedNonEmpty(json["asn_organization"])
            let city = trimmedNonEmpty(json["city"])
            return ExitIPResult(
                ip: ip,
                country: country,
                countryCode: countryCode,
                city: city,
                isp: isp,
                latitude: validLatitude(numericDouble(json["latitude"])),
                longitude: validLongitude(numericDouble(json["longitude"])),
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .ipify:
            // Explicitly clear location & ISP metadata so stale fields from a previous node never remain.
            return ExitIPResult(
                ip: ip,
                country: nil,
                countryCode: nil,
                city: nil,
                isp: nil,
                latitude: nil,
                longitude: nil,
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .plainTextIP, .ifconfigMe:
            return nil
        }
    }

    nonisolated private static func fetchExitIPResponse(
        request: URLRequest,
        requestTimeout: TimeInterval,
        resourceTimeout: TimeInterval,
        maxBytes: Int
    ) async throws -> (Data, HTTPURLResponse?) {
        let config = makeExitIPSessionConfig(requestTimeout: requestTimeout, resourceTimeout: resourceTimeout)
        let delegate = BoundedExitIPDelegate(maxBytes: maxBytes)
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        return try await delegate.fetch(session: session, request: request)
    }

    nonisolated private static func fetchBoundedBytes(
        session: URLSession,
        request: URLRequest,
        maxBytes: Int
    ) async throws -> (Data, URLResponse) {
        let (asyncBytes, response) = try await session.bytes(for: request)
        if response.expectedContentLength > Int64(maxBytes) {
            throw NSError(domain: "NetworkDiagnostics", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Response exceeded size limit.",
            ])
        }
        var data = Data()
        data.reserveCapacity(min(maxBytes, 8192))
        for try await byte in asyncBytes {
            if Task.isCancelled { throw CancellationError() }
            data.append(byte)
            if data.count >= maxBytes {
                break
            }
        }
        return (data, response)
    }

    // MARK: - DNS / IP / ASN / WebRTC-style Leak Check

    func runLeakTest(vpnConnected: Bool, remoteDNS: String, ipv6Enabled: Bool) async {
        guard !isRunningLeakTest else { return }
        isRunningLeakTest = true
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.isRunningLeakTest = false
                self.leakTask = nil
            }

            async let ipv4Fetch = self.fetchIPv4WithFallback()
            async let ipv6Fetch = self.fetchSimpleIP("https://api6.ipify.org?format=json", timeout: ipv6Enabled ? 5.0 : 2.5)
            async let geoFetch = self.fetchGeoASN()
            async let dnsFetch = self.fetchDNSResolver()
            async let localIPv6 = Self.detectPathSupportsIPv6()

            let (ipv4, ipv6, geo, dns, pathIPv6) = await (ipv4Fetch, ipv6Fetch, geoFetch, dnsFetch, localIPv6)
            guard !Task.isCancelled else { return }
            let protocolLabel = self.describeDNSProtocol(remoteDNS)

            let verdict: LeakVerdict
            let explanation: String
            if !vpnConnected {
                verdict = .warning
                explanation = "VPN is disconnected. Connect to verify your exit IP, ASN, and encrypted DNS routing."
            } else if ipv4 == nil && ipv6 == nil && geo.ip == nil {
                verdict = .warning
                explanation = "Could not reach IP/DNS verification endpoints through the active tunnel."
            } else if ipv6 != nil && !ipv6Enabled {
                verdict = .leak
                explanation = "IPv6 address was detected while IPv6 tunnel is disabled. Enable IPv6 tunnel or review routing rules."
            } else if let dnsGeo = dns.geo, let exitCountry = geo.country,
                      !dnsGeo.isEmpty, !exitCountry.isEmpty,
                      !dnsGeo.localizedCaseInsensitiveContains(exitCountry) &&
                      !exitCountry.localizedCaseInsensitiveContains(dnsGeo)
            {
                verdict = .warning
                explanation = "DNS resolver region (\(dnsGeo)) differs from exit IP country (\(exitCountry)). This can occur with anycast resolvers or indicates a DNS split."
            } else if dns.ip == nil {
                verdict = .warning
                explanation = "Exit IP verified, but the DNS resolver probe timed out. Your resolver may block EDNS probes."
            } else {
                verdict = .safe
                explanation = "Exit IP, ASN, and DNS resolver (\(protocolLabel)) passed leak checks."
            }

            let resolvedIPv4 = ipv4 ?? (geo.ip?.contains(":") == false ? geo.ip : nil)
            let resolvedIPv6 = ipv6 ?? (geo.ip?.contains(":") == true ? geo.ip : nil)

            self.leakResult = LeakTestResult(
                ipv4: resolvedIPv4,
                ipv6: resolvedIPv6,
                country: geo.country,
                isp: geo.isp,
                asn: geo.asn,
                dnsIP: dns.ip,
                dnsGeo: dns.geo,
                dnsProtocol: protocolLabel,
                localIPv6Active: pathIPv6,
                verdict: verdict,
                explanation: explanation,
                checkedAt: Date()
            )
        }
        leakTask = task
        await task.value
    }

    private func describeDNSProtocol(_ remoteDNS: String) -> String {
        let lower = remoteDNS.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.hasPrefix("https://") || lower.hasPrefix("https+local://") || lower.hasPrefix("doh://") {
            return "DoH (HTTPS)"
        }
        if lower.hasPrefix("h3://") { return "DoH (normalized from H3)" }
        if lower.hasPrefix("tls://") || lower.hasPrefix("dot://") { return "DoH (normalized from DoT)" }
        if lower.hasPrefix("quic://") || lower.hasPrefix("quic+local://") || lower.hasPrefix("doq://") {
            return "DoQ (QUIC)"
        }
        if lower.hasPrefix("tcp://") || lower.hasPrefix("tcp+local://") { return "DNS over TCP" }
        if lower.hasPrefix("udp://") || lower.hasPrefix("udp+local://") { return "DNS over UDP" }
        if lower == "local" || lower == "localhost" { return "System DNS" }
        return "UDP / DoH Default"
    }

    private nonisolated func makeEphemeralSession(timeout: TimeInterval = 7) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout + 3
        return URLSession(configuration: config)
    }

    nonisolated private func fetchIPv4WithFallback(timeout: TimeInterval = 5) async -> String? {
        if let url = URL(string: "https://checkip.amazonaws.com/") {
            let request = Self.makeExitIPRequest(url: url, timeout: timeout, accept: "text/plain, */*;q=0.8")
            if let (data, http) = try? await Self.fetchExitIPResponse(
                   request: request,
                   requestTimeout: timeout,
                   resourceTimeout: timeout + 2,
                   maxBytes: 4 * 1024
               ),
               let http,
               (200...299).contains(http.statusCode),
               let text = String(data: data, encoding: .utf8)
            {
                let firstLine = text.split(whereSeparator: \.isNewline).first.map(String.init) ?? text
                let ip = firstLine.trimmingCharacters(in: .whitespacesAndNewlines)
                if Self.isValidExitIP(ip), !ip.contains(":") {
                    return ip
                }
            }
        }
        return await fetchSimpleIP("https://api4.ipify.org?format=json", timeout: timeout)
    }

    nonisolated private func fetchSimpleIP(_ urlString: String, timeout: TimeInterval = 5) async -> String? {
        guard let url = URL(string: urlString) else { return nil }
        let request = Self.makeExitIPRequest(url: url, timeout: timeout)
        guard let (data, http) = try? await Self.fetchExitIPResponse(
                  request: request,
                  requestTimeout: timeout,
                  resourceTimeout: timeout + 2,
                  maxBytes: 16 * 1024
              ),
              let http,
              (200...299).contains(http.statusCode),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let ip = Self.trimmedNonEmpty(json["ip"]),
              Self.isValidExitIP(ip)
        else {
            return nil
        }
        return ip
    }

    nonisolated private func fetchGeoASN() async -> (ip: String?, country: String?, isp: String?, asn: String?) {
        if let url = URL(string: "https://ipinfo.io/json") {
            let request = Self.makeExitIPRequest(url: url, timeout: 5.5)
            if let (data, http) = try? await Self.fetchExitIPResponse(
                   request: request,
                   requestTimeout: 5.5,
                   resourceTimeout: 7.5,
                   maxBytes: 32 * 1024
               ),
               let http,
               (200...299).contains(http.statusCode),
               let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let ip = Self.trimmedNonEmpty(json["ip"]),
               Self.isValidExitIP(ip)
            {
                let rawCountry = Self.trimmedNonEmpty(json["country"])
                let countryCode: String? = rawCountry.flatMap { code in
                    code.count == 2 ? code.uppercased() : nil
                }
                let country = Self.resolvedCountry(rawCountry: rawCountry, countryCode: countryCode)
                let org = Self.trimmedNonEmpty(json["org"])
                let asn: String? = (org?.hasPrefix("AS") == true) ? org : nil
                return (ip, country.isEmpty ? nil : country, org, asn)
            }
        }

        if let url = URL(string: "https://api.ipapi.is/") {
            let request = Self.makeExitIPRequest(url: url, timeout: 5.5)
            if let (data, http) = try? await Self.fetchExitIPResponse(
                   request: request,
                   requestTimeout: 5.5,
                   resourceTimeout: 7.5,
                   maxBytes: 32 * 1024
               ),
               let http,
               (200...299).contains(http.statusCode),
               let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               (json["is_bogon"] as? Bool) != true,
               let ip = Self.trimmedNonEmpty(json["ip"]),
               Self.isValidExitIP(ip)
            {
                let locDict = json["location"] as? [String: Any]
                let rawCountry = Self.trimmedNonEmpty(locDict?["country"]) ?? Self.trimmedNonEmpty(json["country"])
                let rawCodeCandidate = Self.trimmedNonEmpty(locDict?["country_code"])
                    ?? rawCountry.flatMap { $0.count == 2 ? $0 : nil }
                let country = Self.resolvedCountry(rawCountry: rawCountry, countryCode: rawCodeCandidate?.uppercased())
                let companyDict = json["company"] as? [String: Any]
                let isp = Self.trimmedNonEmpty(companyDict?["name"]) ?? Self.trimmedNonEmpty(json["company"])
                let asnText: String? = {
                    if let flatASN = Self.trimmedNonEmpty(json["asn"]) {
                        return flatASN
                    }
                    if let asnDict = json["asn"] as? [String: Any] {
                        let num = (asnDict["asn"] as? Int).map { "AS\($0)" }
                        let org = Self.trimmedNonEmpty(asnDict["org"])
                        let joined = [num, org].compactMap { $0 }.joined(separator: " ")
                        return joined.isEmpty ? nil : joined
                    }
                    return nil
                }()
                return (ip, country.isEmpty ? nil : country, isp, asnText)
            }
        }

        if let url = URL(string: "https://ipwho.is/") {
            let request = Self.makeExitIPRequest(url: url, timeout: 5.5)
            if let (data, http) = try? await Self.fetchExitIPResponse(
                   request: request,
                   requestTimeout: 5.5,
                   resourceTimeout: 7.5,
                   maxBytes: 32 * 1024
               ),
               let http,
               (200...299).contains(http.statusCode),
               let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               (json["success"] as? Bool) != false,
               let ip = Self.trimmedNonEmpty(json["ip"]),
               Self.isValidExitIP(ip)
            {
                let rawCode = Self.trimmedNonEmpty(json["country_code"])
                let country = Self.resolvedCountry(rawCountry: Self.trimmedNonEmpty(json["country"]), countryCode: rawCode?.uppercased())
                let conn = json["connection"] as? [String: Any]
                let isp = Self.trimmedNonEmpty(conn?["isp"])
                let asnNum: String? = {
                    if let n = conn?["asn"] as? Int { return "AS\(n)" }
                    return nil
                }()
                let org = Self.trimmedNonEmpty(conn?["org"])
                let asnText = [asnNum, org].compactMap { $0 }.joined(separator: " ")
                return (ip, country.isEmpty ? nil : country, isp, asnText.isEmpty ? nil : asnText)
            }
        }

        if let url = URL(string: "https://api.ip.sb/geoip") {
            let request = Self.makeExitIPRequest(url: url, timeout: 5.5)
            if let (data, http) = try? await Self.fetchExitIPResponse(
                   request: request,
                   requestTimeout: 5.5,
                   resourceTimeout: 7.5,
                   maxBytes: 32 * 1024
               ),
               let http,
               (200...299).contains(http.statusCode),
               let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let ip = Self.trimmedNonEmpty(json["ip"]),
               Self.isValidExitIP(ip)
            {
                let rawCode = Self.trimmedNonEmpty(json["country_code"])
                let country = Self.resolvedCountry(rawCountry: Self.trimmedNonEmpty(json["country"]), countryCode: rawCode?.uppercased())
                let isp = Self.trimmedNonEmpty(json["isp"]) ?? Self.trimmedNonEmpty(json["organization"])
                let asnNum: String? = {
                    if let n = json["asn"] as? Int { return "AS\(n)" }
                    if let s = Self.trimmedNonEmpty(json["asn"]) { return s.hasPrefix("AS") ? s : "AS\(s)" }
                    return nil
                }()
                let asnOrg = Self.trimmedNonEmpty(json["asn_organization"])
                let asnText = [asnNum, asnOrg].compactMap { $0 }.joined(separator: " ")
                return (ip, country.isEmpty ? nil : country, isp, asnText.isEmpty ? nil : asnText)
            }
        }

        if let url = URL(string: "https://1.1.1.1/cdn-cgi/trace") {
            var request = Self.makeExitIPRequest(url: url, timeout: 5.5)
            request.setValue("text/plain", forHTTPHeaderField: "Accept")
            if let (data, http) = try? await Self.fetchExitIPResponse(
                   request: request,
                   requestTimeout: 5.5,
                   resourceTimeout: 7.5,
                   maxBytes: 16 * 1024
               ),
               let http,
               (200...299).contains(http.statusCode),
               let parsed = Self.parseCloudflareTraceGeo(from: data)
            {
                return (parsed.ip, parsed.country, parsed.isp, nil)
            }
        }

        return (nil, nil, nil, nil)
    }

    nonisolated private func fetchDNSResolver() async -> (ip: String?, geo: String?) {
        guard let url = URL(string: "https://edns.ip-api.com/json") else { return (nil, nil) }
        let request = Self.makeExitIPRequest(url: url, timeout: 6)
        guard let (data, http) = try? await Self.fetchExitIPResponse(
                  request: request,
                  requestTimeout: 6,
                  resourceTimeout: 8,
                  maxBytes: 16 * 1024
              ),
              let http,
              (200...299).contains(http.statusCode),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let dns = json["dns"] as? [String: Any]
        else {
            return (nil, nil)
        }
        return (dns["ip"] as? String, dns["geo"] as? String)
    }

    private final class PathProbeState: Sendable {
        private struct State {
            var resumed = false
            var cancelledBeforeAttach = false
            var monitor: NWPathMonitor?
            var continuation: CheckedContinuation<Bool, Never>?
            var timeoutWorkItem: DispatchWorkItem?
        }

        private let state: OSAllocatedUnfairLock<State>

        init(monitor: NWPathMonitor) {
            self.state = OSAllocatedUnfairLock(uncheckedState: State(monitor: monitor))
        }

        func attach(continuation: CheckedContinuation<Bool, Never>, timeout: TimeInterval, queue: DispatchQueue) {
            let workItem = DispatchWorkItem { [weak self] in
                self?.finish(false)
            }
            let monitorToStart: NWPathMonitor? = state.withLockUnchecked { s in
                if s.resumed || s.cancelledBeforeAttach || Task.isCancelled {
                    s.resumed = true
                    let mon = s.monitor
                    s.monitor = nil
                    mon?.pathUpdateHandler = nil
                    mon?.cancel()
                    return nil
                }
                s.continuation = continuation
                s.timeoutWorkItem = workItem
                return s.monitor
            }
            guard let monitorToStart else {
                continuation.resume(returning: false)
                return
            }
            monitorToStart.pathUpdateHandler = { [weak self] path in
                self?.finish(path.supportsIPv6)
            }
            monitorToStart.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout, execute: workItem)
        }

        func cancel() {
            state.withLockUnchecked { $0.cancelledBeforeAttach = true }
            finish(false)
        }

        func finish(_ supportsIPv6: Bool) {
            let pending: (NWPathMonitor?, CheckedContinuation<Bool, Never>?, DispatchWorkItem?)? = state.withLockUnchecked { s in
                guard !s.resumed else { return nil }
                s.resumed = true
                let cont = s.continuation
                s.continuation = nil
                let mon = s.monitor
                s.monitor = nil
                let work = s.timeoutWorkItem
                s.timeoutWorkItem = nil
                return (mon, cont, work)
            }
            guard let (monitor, cont, workItem) = pending else { return }
            workItem?.cancel()
            monitor?.pathUpdateHandler = nil
            monitor?.cancel()
            cont?.resume(returning: supportsIPv6)
        }
    }

    nonisolated private static func detectPathSupportsIPv6() async -> Bool {
        let monitor = NWPathMonitor()
        let queue = DispatchQueue(label: "com.xenzvpn.ios.ipv6probe", qos: .utility)
        let state = PathProbeState(monitor: monitor)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                state.attach(continuation: continuation, timeout: 3.0, queue: queue)
            }
        } onCancel: {
            state.cancel()
        }
    }

    // MARK: - Service Reachability

    func runReachabilityChecks() async {
        guard !isCheckingReachability else { return }
        isCheckingReachability = true
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.isCheckingReachability = false
                self.reachabilityTask = nil
            }

            let targets: [(String, String)] = [
                ("Cloudflare", "https://1.1.1.1/cdn-cgi/trace"),
                ("Google 204", "https://www.gstatic.com/generate_204"),
                ("GitHub", "https://github.com"),
                ("YouTube", "https://www.youtube.com"),
                ("OpenAI", "https://api.openai.com"),
                ("Ookla Speedtest", "https://www.speedtest.net"),
                ("Apple Mensura", "https://mensura.cdn-apple.com/api/v1/gm/config"),
            ]

            let items = await withTaskGroup(of: ReachabilityCheckItem.self) { group in
                for (name, urlString) in targets {
                    group.addTask {
                        await Self.probeService(name: name, urlString: urlString)
                    }
                }
                var results: [ReachabilityCheckItem] = []
                for await item in group {
                    results.append(item)
                }
                return results.sorted { $0.name < $1.name }
            }
            guard !Task.isCancelled else { return }
            self.reachabilityResults = items
        }
        reachabilityTask = task
        await task.value
    }

    nonisolated private static func probeService(name: String, urlString: String) async -> ReachabilityCheckItem {
        guard let url = URL(string: urlString) else {
            return ReachabilityCheckItem(name: name, urlString: urlString, statusCode: nil, latencyMs: nil, isReachable: false)
        }
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 6
        config.timeoutIntervalForResource = 7
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 6)
        request.httpMethod = "HEAD"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData

        let start = CFAbsoluteTimeGetCurrent()
        do {
            let (_, response) = try await session.data(for: request)
            let ms = max(1, Int((CFAbsoluteTimeGetCurrent() - start) * 1000))
            let code = (response as? HTTPURLResponse)?.statusCode
            let ok = code.map { (200...499).contains($0) } ?? false
            return ReachabilityCheckItem(name: name, urlString: urlString, statusCode: code, latencyMs: ms, isReachable: ok)
        } catch {
            return ReachabilityCheckItem(name: name, urlString: urlString, statusCode: nil, latencyMs: nil, isReachable: false)
        }
    }

    // MARK: - Pure Swift Apple-style Network Quality Test (RPM)

    private struct NQConfigPayload: Decodable, Sendable {
        struct Endpoints: Decodable, Sendable {
            let smallHTTPSDownloadURL: String?
            let largeHTTPSDownloadURL: String?
            let httpsUploadURL: String?

            enum CodingKeys: String, CodingKey {
                case smallHTTPSDownloadURL = "small_https_download_url"
                case largeHTTPSDownloadURL = "large_https_download_url"
                case httpsUploadURL = "https_upload_url"
            }
        }

        let version: Int?
        let urls: Endpoints?
    }

    private struct NQResolvedEndpoints: Sendable {
        let smallURL: URL
        let largeURL: URL
        let uploadURL: URL
    }

    private final class NQSessionRegistry: Sendable {
        private struct State {
            var sessions: [URLSession] = []
            var cancelled = false
        }

        private let state = OSAllocatedUnfairLock(uncheckedState: State())

        func register(_ session: URLSession) {
            let shouldCancelNow: Bool = state.withLockUnchecked { s in
                if s.cancelled {
                    return true
                }
                s.sessions.append(session)
                return false
            }
            if shouldCancelNow {
                session.invalidateAndCancel()
            }
        }

        func remove(_ session: URLSession) {
            state.withLockUnchecked { s in
                s.sessions.removeAll { $0 === session }
            }
        }

        func cancelAll() {
            let list: [URLSession] = state.withLockUnchecked { s in
                s.cancelled = true
                let existing = s.sessions
                s.sessions.removeAll()
                return existing
            }
            for session in list {
                session.invalidateAndCancel()
            }
        }
    }

    private final class NQLoadStreamDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, Sendable {
        private struct State {
            var nextOpID: Int = 1
            var downloadBytes: Int64 = 0
            var committedUploadBytes: Int64 = 0
            var pendingUploadBytesByTaskID: [Int: Int64] = [:]
            var uploadAcceptedByTaskID: Set<Int> = []
            var activeTasks: [Int: URLSessionTask] = [:]
            var activeContinuations: [Int: CheckedContinuation<Void, Never>] = [:]
            var taskIDToOpID: [Int: Int] = [:]
            var cancelledOpIDs: Set<Int> = []
            var cancelled = false
        }

        private let state = OSAllocatedUnfairLock(uncheckedState: State())

        func snapshotBytes() -> (download: Int64, upload: Int64) {
            state.withLockUnchecked { s in
                let inFlight = s.pendingUploadBytesByTaskID.values.reduce(0, +)
                return (s.downloadBytes, s.committedUploadBytes + inFlight)
            }
        }

        func finalBytes() -> (download: Int64, upload: Int64) {
            state.withLockUnchecked { s in
                (s.downloadBytes, s.committedUploadBytes)
            }
        }

        private func allocateOperationID() -> Int {
            state.withLockUnchecked { s in
                let id = s.nextOpID
                s.nextOpID &+= 1
                return id
            }
        }

        func runDataTask(session: URLSession, request: URLRequest) async {
            let opID = allocateOperationID()
            await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in
                    self.startTask(opID: opID, continuation: continuation) {
                        session.dataTask(with: request)
                    }
                }
            } onCancel: {
                self.cancelOperation(opID)
            }
        }

        func runUploadTask(session: URLSession, request: URLRequest, body: Data) async {
            let opID = allocateOperationID()
            await withTaskCancellationHandler {
                await withCheckedContinuation { continuation in
                    self.startTask(opID: opID, continuation: continuation) {
                        session.uploadTask(with: request, from: body)
                    }
                }
            } onCancel: {
                self.cancelOperation(opID)
            }
        }

        private func startTask(
            opID: Int,
            continuation: CheckedContinuation<Void, Never>,
            makeTask: () -> URLSessionTask
        ) {
            let taskToResume: URLSessionTask? = state.withLockUnchecked { s in
                if s.cancelled || s.cancelledOpIDs.remove(opID) != nil || Task.isCancelled {
                    return nil
                }
                let task = makeTask()
                s.activeTasks[opID] = task
                s.activeContinuations[opID] = continuation
                s.taskIDToOpID[task.taskIdentifier] = opID
                return task
            }
            if let taskToResume {
                taskToResume.resume()
            } else {
                continuation.resume()
            }
        }

        private func cancelOperation(_ opID: Int) {
            let (task, cont): (URLSessionTask?, CheckedContinuation<Void, Never>?) = state.withLockUnchecked { s in
                let removedTask = s.activeTasks.removeValue(forKey: opID)
                let removedCont = s.activeContinuations.removeValue(forKey: opID)
                if let removedTask {
                    s.taskIDToOpID.removeValue(forKey: removedTask.taskIdentifier)
                    s.pendingUploadBytesByTaskID.removeValue(forKey: removedTask.taskIdentifier)
                    s.uploadAcceptedByTaskID.remove(removedTask.taskIdentifier)
                } else if removedCont == nil && !s.cancelled {
                    s.cancelledOpIDs.insert(opID)
                }
                return (removedTask, removedCont)
            }
            task?.cancel()
            cont?.resume()
        }

        func cancelAll() {
            let (tasks, pending): ([URLSessionTask], [CheckedContinuation<Void, Never>]) = state.withLockUnchecked { s in
                s.cancelled = true
                let t = Array(s.activeTasks.values)
                let c = Array(s.activeContinuations.values)
                s.activeTasks.removeAll()
                s.activeContinuations.removeAll()
                s.taskIDToOpID.removeAll()
                s.cancelledOpIDs.removeAll()
                s.pendingUploadBytesByTaskID.removeAll()
                s.uploadAcceptedByTaskID.removeAll()
                return (t, c)
            }
            for task in tasks {
                task.cancel()
            }
            for cont in pending {
                cont.resume()
            }
        }

        func urlSession(
            _: URLSession,
            dataTask: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            if let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) {
                state.withLockUnchecked { s in
                    s.uploadAcceptedByTaskID.insert(dataTask.taskIdentifier)
                    if let sent = s.pendingUploadBytesByTaskID.removeValue(forKey: dataTask.taskIdentifier) {
                        s.committedUploadBytes += sent
                    }
                }
                completionHandler(.allow)
            } else {
                state.withLockUnchecked { s in
                    s.pendingUploadBytesByTaskID.removeValue(forKey: dataTask.taskIdentifier)
                    s.uploadAcceptedByTaskID.remove(dataTask.taskIdentifier)
                }
                completionHandler(.cancel)
            }
        }

        func urlSession(_: URLSession, dataTask _: URLSessionDataTask, didReceive data: Data) {
            let count = Int64(data.count)
            state.withLockUnchecked { s in
                s.downloadBytes += count
            }
        }

        func urlSession(
            _: URLSession,
            task: URLSessionTask,
            didSendBodyData bytesSent: Int64,
            totalBytesSent _: Int64,
            totalBytesExpectedToSend _: Int64
        ) {
            guard bytesSent > 0 else { return }
            state.withLockUnchecked { s in
                if s.uploadAcceptedByTaskID.contains(task.taskIdentifier) {
                    s.committedUploadBytes += bytesSent
                } else {
                    s.pendingUploadBytesByTaskID[task.taskIdentifier, default: 0] += bytesSent
                }
            }
        }

        func urlSession(_: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            let taskID = task.taskIdentifier
            let cont: CheckedContinuation<Void, Never>? = state.withLockUnchecked { s in
                if error != nil {
                    s.pendingUploadBytesByTaskID.removeValue(forKey: taskID)
                } else if let pending = s.pendingUploadBytesByTaskID.removeValue(forKey: taskID),
                          let http = task.response as? HTTPURLResponse,
                          (200...299).contains(http.statusCode)
                {
                    s.committedUploadBytes += pending
                }
                s.uploadAcceptedByTaskID.remove(taskID)
                guard let opID = s.taskIDToOpID.removeValue(forKey: taskID) else { return nil }
                s.activeTasks.removeValue(forKey: opID)
                return s.activeContinuations.removeValue(forKey: opID)
            }
            cont?.resume()
        }
    }

    private final class NQProbeBox: Sendable {
        private let samples = OSAllocatedUnfairLock(initialState: [Double]())

        func append(_ rttMs: Double) {
            samples.withLock { list in
                list.append(rttMs)
            }
        }

        func computeMetrics() -> (rpm: Int32, accuracy: Int32, count: Int) {
            let copy = samples.withLock { $0 }
            guard !copy.isEmpty else { return (0, 0, 0) }
            let sorted = copy.sorted()
            let trimCount = sorted.count >= 10 ? max(1, sorted.count / 20) : 0
            let trimmed = sorted.dropLast(trimCount)
            let meanMs = trimmed.reduce(0.0, +) / Double(max(1, trimmed.count))
            let rpmVal = Int32(max(1, min(99_999, (60_000.0 / max(1.0, meanMs)).rounded())))
            let accuracy: Int32
            if copy.count >= 8 {
                accuracy = 2
            } else if copy.count >= 4 {
                accuracy = 1
            } else {
                accuracy = 0
            }
            return (rpmVal, accuracy, copy.count)
        }
    }

    func startNetworkQualityTest(vpnConnected _: Bool, outboundTag _: String = "proxy") {
        cancelNetworkQualityTest()
        nqRunToken &+= 1
        let token = nqRunToken
        isRunningNQ = true
        nqPhase = Self.nqPhaseIdle
        nqDownloadMbps = 0
        nqUploadMbps = 0
        nqDownloadRPM = 0
        nqUploadRPM = 0
        nqIdleLatencyMs = 0
        nqDownloadAccuracy = 0
        nqUploadAccuracy = 0
        nqError = nil

        let configURLString = XrayConfigGenerator.validatedHTTPURL(nqConfigURL, fallback: Self.defaultNQConfigURL)
        let serial = nqSerial
        let http3 = nqHTTP3
        let maxRuntime = max(10, min(60, nqMaxRuntimeSeconds))

        let registry = NQSessionRegistry()
        nqSessionRegistry = registry

        nqTask = Task { [weak self] in
            guard let self else { return }
            defer {
                registry.cancelAll()
                if self.nqRunToken == token {
                    self.isRunningNQ = false
                    self.nqTask = nil
                    self.nqSessionRegistry = nil
                }
            }

            do {
                let endpoints = try await Self.fetchNQEndpoints(
                    configURLString: configURLString,
                    http3: http3,
                    registry: registry
                )
                guard !Task.isCancelled, self.nqRunToken == token else { return }

                // Phase 0: Idle Latency
                let idleMs = await Self.measureIdleLatencyMs(
                    smallURL: endpoints.smallURL,
                    http3: http3,
                    registry: registry
                )
                guard !Task.isCancelled, self.nqRunToken == token else { return }
                guard let idleMs else {
                    let hint = http3 ? " (HTTP/3 requires QUIC — try turning HTTP/3 off or disabling Block QUIC)" : ""
                    self.nqError = "Could not reach responsiveness server\(hint)."
                    return
                }
                self.nqIdleLatencyMs = idleMs

                if serial {
                    let phaseDuration = min(8.0, max(4.0, Double(maxRuntime) * 0.45))

                    // Phase 1: Download Capacity + Download RPM
                    self.nqPhase = Self.nqPhaseDownload
                    let dlResult = await Self.runLoadPhase(
                        mode: .downloadOnly,
                        endpoints: endpoints,
                        duration: phaseDuration,
                        http3: http3,
                        registry: registry
                    ) { [weak self] dlMbps, _, dlRPM, _, dlAcc, _ in
                        Task { @MainActor [weak self] in
                            guard let self, self.nqRunToken == token, self.isRunningNQ else { return }
                            self.nqDownloadMbps = dlMbps
                            self.nqDownloadRPM = dlRPM
                            self.nqDownloadAccuracy = dlAcc
                        }
                    }
                    guard !Task.isCancelled, self.nqRunToken == token else { return }
                    self.nqDownloadMbps = dlResult.downloadMbps
                    self.nqDownloadRPM = dlResult.downloadRPM
                    self.nqDownloadAccuracy = dlResult.downloadAccuracy

                    // Phase 2: Upload Capacity + Upload RPM
                    self.nqPhase = Self.nqPhaseUpload
                    let ulResult = await Self.runLoadPhase(
                        mode: .uploadOnly,
                        endpoints: endpoints,
                        duration: phaseDuration,
                        http3: http3,
                        registry: registry
                    ) { [weak self] _, ulMbps, _, ulRPM, _, ulAcc in
                        Task { @MainActor [weak self] in
                            guard let self, self.nqRunToken == token, self.isRunningNQ else { return }
                            self.nqUploadMbps = ulMbps
                            self.nqUploadRPM = ulRPM
                            self.nqUploadAccuracy = ulAcc
                        }
                    }
                    guard !Task.isCancelled, self.nqRunToken == token else { return }
                    self.nqUploadMbps = ulResult.uploadMbps
                    self.nqUploadRPM = ulResult.uploadRPM
                    self.nqUploadAccuracy = ulResult.uploadAccuracy
                } else {
                    let totalDuration = min(12.0, max(6.0, Double(maxRuntime) * 0.65))
                    self.nqPhase = Self.nqPhaseDownload

                    let biResult = await Self.runLoadPhase(
                        mode: .bidirectional,
                        endpoints: endpoints,
                        duration: totalDuration,
                        http3: http3,
                        registry: registry
                    ) { [weak self] dlMbps, ulMbps, dlRPM, ulRPM, dlAcc, ulAcc in
                        Task { @MainActor [weak self] in
                            guard let self, self.nqRunToken == token, self.isRunningNQ else { return }
                            self.nqDownloadMbps = dlMbps
                            self.nqUploadMbps = ulMbps
                            self.nqDownloadRPM = dlRPM
                            self.nqUploadRPM = ulRPM
                            self.nqDownloadAccuracy = dlAcc
                            self.nqUploadAccuracy = ulAcc
                        }
                    }
                    guard !Task.isCancelled, self.nqRunToken == token else { return }
                    self.nqDownloadMbps = biResult.downloadMbps
                    self.nqUploadMbps = biResult.uploadMbps
                    self.nqDownloadRPM = biResult.downloadRPM
                    self.nqUploadRPM = biResult.uploadRPM
                    self.nqDownloadAccuracy = biResult.downloadAccuracy
                    self.nqUploadAccuracy = biResult.uploadAccuracy
                }

                guard !Task.isCancelled, self.nqRunToken == token else { return }
                if self.nqDownloadMbps <= 0 && self.nqUploadMbps <= 0 {
                    self.nqError = "No throughput data measured. Verify tunnel connectivity and try again."
                    return
                }
                self.nqPhase = Self.nqPhaseDone
            } catch {
                if !Task.isCancelled && self.nqRunToken == token {
                    self.nqError = error.localizedDescription
                }
            }
        }
    }

    func cancelNetworkQualityTest() {
        nqRunToken &+= 1
        nqSessionRegistry?.cancelAll()
        nqSessionRegistry = nil
        nqTask?.cancel()
        nqTask = nil
        isRunningNQ = false
    }

    private enum NQLoadMode: Sendable {
        case downloadOnly
        case uploadOnly
        case bidirectional
    }

    private struct NQPhaseResult: Sendable {
        let downloadMbps: Double
        let uploadMbps: Double
        let downloadRPM: Int32
        let uploadRPM: Int32
        let downloadAccuracy: Int32
        let uploadAccuracy: Int32
    }

    nonisolated private static func validatedNQEndpointURL(_ raw: String?, fallback: URL) -> URL {
        guard let raw, let url = URL(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty,
              !UniversalLinkResolver.isBlockedLocalHost(url)
        else {
            return fallback
        }
        return url
    }

    nonisolated private static func fetchNQEndpoints(
        configURLString: String,
        http3: Bool,
        registry: NQSessionRegistry
    ) async throws -> NQResolvedEndpoints {
        let fallbackSmall = URL(string: "https://mensura.cdn-apple.com/api/v1/gm/small")!
        let fallbackLarge = URL(string: "https://mensura.cdn-apple.com/api/v1/gm/large")!
        let fallbackUpload = URL(string: "https://mensura.cdn-apple.com/api/v1/gm/slurp")!

        guard let configURL = URL(string: configURLString),
              configURL.scheme?.lowercased() == "https",
              let configHost = configURL.host, !configHost.isEmpty,
              !UniversalLinkResolver.isBlockedLocalHost(configURL)
        else {
            if configURLString == defaultNQConfigURL {
                return NQResolvedEndpoints(smallURL: fallbackSmall, largeURL: fallbackLarge, uploadURL: fallbackUpload)
            }
            throw NSError(domain: "NetworkQuality", code: 400, userInfo: [
                NSLocalizedDescriptionKey: "Custom Network Quality config URL must use https:// and a public host.",
            ])
        }

        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 6
        config.timeoutIntervalForResource = 8
        let session = URLSession(configuration: config)
        registry.register(session)
        defer {
            session.finishTasksAndInvalidate()
            registry.remove(session)
        }

        var request = URLRequest(url: configURL, timeoutInterval: 6)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.assumesHTTP3Capable = http3

        do {
            let (data, response) = try await fetchBoundedBytes(session: session, request: request, maxBytes: 64 * 1024)
            guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
                if configURLString == defaultNQConfigURL {
                    return NQResolvedEndpoints(smallURL: fallbackSmall, largeURL: fallbackLarge, uploadURL: fallbackUpload)
                }
                throw NSError(domain: "NetworkQuality", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "Network Quality config server returned HTTP \((response as? HTTPURLResponse)?.statusCode ?? -1).",
                ])
            }
            let decoded = try JSONDecoder().decode(NQConfigPayload.self, from: data)
            let small = validatedNQEndpointURL(decoded.urls?.smallHTTPSDownloadURL, fallback: fallbackSmall)
            let large = validatedNQEndpointURL(decoded.urls?.largeHTTPSDownloadURL, fallback: fallbackLarge)
            let upload = validatedNQEndpointURL(decoded.urls?.httpsUploadURL, fallback: fallbackUpload)
            return NQResolvedEndpoints(smallURL: small, largeURL: large, uploadURL: upload)
        } catch {
            if Task.isCancelled { throw error }
            if configURLString == defaultNQConfigURL {
                return NQResolvedEndpoints(smallURL: fallbackSmall, largeURL: fallbackLarge, uploadURL: fallbackUpload)
            }
            throw error
        }
    }

    nonisolated private static func measureIdleLatencyMs(
        smallURL: URL,
        http3: Bool,
        registry: NQSessionRegistry
    ) async -> Int32? {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 5
        let session = URLSession(configuration: config)
        registry.register(session)
        defer {
            session.finishTasksAndInvalidate()
            registry.remove(session)
        }

        var samples: [Double] = []
        for _ in 0..<4 {
            if Task.isCancelled { return nil }
            var request = URLRequest(url: smallURL, timeoutInterval: 4)
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            request.assumesHTTP3Capable = http3
            let started = CFAbsoluteTimeGetCurrent()
            if let (_, response) = try? await session.data(for: request),
               let http = response as? HTTPURLResponse,
               (200...299).contains(http.statusCode)
            {
                let ms = max(1.0, (CFAbsoluteTimeGetCurrent() - started) * 1000.0)
                samples.append(ms)
            }
        }
        guard !samples.isEmpty else { return nil }
        // Discard initial connection handshake warm-up if we have multiple samples.
        let steady = samples.count >= 2 ? Array(samples.dropFirst()) : samples
        let sorted = steady.sorted()
        let median = sorted[sorted.count / 2]
        return Int32(max(1, median.rounded()))
    }

    nonisolated private static func runLoadPhase(
        mode: NQLoadMode,
        endpoints: NQResolvedEndpoints,
        duration: TimeInterval,
        http3: Bool,
        registry: NQSessionRegistry,
        onTick: @escaping @Sendable (Double, Double, Int32, Int32, Int32, Int32) -> Void
    ) async -> NQPhaseResult {
        let loadQueue = OperationQueue()
        loadQueue.maxConcurrentOperationCount = 4
        loadQueue.qualityOfService = .userInitiated

        let loadConfig = URLSessionConfiguration.ephemeral
        loadConfig.urlCache = nil
        loadConfig.httpCookieStorage = nil
        loadConfig.httpShouldSetCookies = false
        loadConfig.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        loadConfig.tlsMinimumSupportedProtocolVersion = .TLSv12
        loadConfig.httpMaximumConnectionsPerHost = 8
        loadConfig.timeoutIntervalForRequest = max(8, duration + 2)
        loadConfig.timeoutIntervalForResource = max(10, duration + 4)

        let loadDelegate = NQLoadStreamDelegate()
        let loadSession = URLSession(configuration: loadConfig, delegate: loadDelegate, delegateQueue: loadQueue)
        registry.register(loadSession)

        let probeConfig = URLSessionConfiguration.ephemeral
        probeConfig.urlCache = nil
        probeConfig.httpCookieStorage = nil
        probeConfig.httpShouldSetCookies = false
        probeConfig.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        probeConfig.tlsMinimumSupportedProtocolVersion = .TLSv12
        probeConfig.httpMaximumConnectionsPerHost = 2
        probeConfig.timeoutIntervalForRequest = 3
        probeConfig.timeoutIntervalForResource = 3.5
        let probeSession = URLSession(configuration: probeConfig)
        registry.register(probeSession)
        defer {
            registry.remove(loadSession)
            registry.remove(probeSession)
        }

        let probeBox = NQProbeBox()
        let startTime = CFAbsoluteTimeGetCurrent()
        let deadline = startTime + duration
        let uploadPayload: Data = (mode == .downloadOnly) ? Data() : Data(repeating: 0x58, count: 2 * 1024 * 1024)

        let downloadWorkers: Int
        let uploadWorkers: Int
        switch mode {
        case .downloadOnly:
            downloadWorkers = 4
            uploadWorkers = 0
        case .uploadOnly:
            downloadWorkers = 0
            uploadWorkers = 4
        case .bidirectional:
            downloadWorkers = 3
            uploadWorkers = 3
        }

        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<downloadWorkers {
                group.addTask {
                    while !Task.isCancelled && CFAbsoluteTimeGetCurrent() < deadline {
                        var request = URLRequest(url: endpoints.largeURL, timeoutInterval: max(5, duration))
                        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                        request.assumesHTTP3Capable = http3
                        await loadDelegate.runDataTask(session: loadSession, request: request)
                        if CFAbsoluteTimeGetCurrent() >= deadline { break }
                        try? await Task.sleep(nanoseconds: 25 * NSEC_PER_MSEC)
                    }
                }
            }

            for _ in 0..<uploadWorkers {
                group.addTask {
                    while !Task.isCancelled && CFAbsoluteTimeGetCurrent() < deadline {
                        var request = URLRequest(url: endpoints.uploadURL, timeoutInterval: max(5, duration))
                        request.httpMethod = "PUT"
                        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
                        request.assumesHTTP3Capable = http3
                        await loadDelegate.runUploadTask(session: loadSession, request: request, body: uploadPayload)
                        if CFAbsoluteTimeGetCurrent() >= deadline { break }
                        try? await Task.sleep(nanoseconds: 25 * NSEC_PER_MSEC)
                    }
                }
            }

            // Concurrent responsiveness probes under active load
            group.addTask {
                try? await Task.sleep(nanoseconds: 200 * NSEC_PER_MSEC)
                while !Task.isCancelled && CFAbsoluteTimeGetCurrent() < deadline {
                    var req = URLRequest(url: endpoints.smallURL, timeoutInterval: 3)
                    req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                    req.assumesHTTP3Capable = http3
                    let t0 = CFAbsoluteTimeGetCurrent()
                    if let (_, response) = try? await probeSession.data(for: req),
                       let http = response as? HTTPURLResponse,
                       (200...299).contains(http.statusCode)
                    {
                        let rttMs = max(1.0, (CFAbsoluteTimeGetCurrent() - t0) * 1000.0)
                        probeBox.append(rttMs)
                    }
                    if CFAbsoluteTimeGetCurrent() >= deadline { break }
                    try? await Task.sleep(nanoseconds: 120 * NSEC_PER_MSEC)
                }
            }

            // Timer & periodic UI tick driver; aborts all workers crisply at deadline
            group.addTask {
                while !Task.isCancelled {
                    let now = CFAbsoluteTimeGetCurrent()
                    let elapsed = max(0.1, now - startTime)
                    let bytes = loadDelegate.snapshotBytes()
                    let dlMbps = (Double(bytes.download) * 8.0) / elapsed / 1_000_000.0
                    let ulMbps = (Double(bytes.upload) * 8.0) / elapsed / 1_000_000.0
                    let rpmMetrics = probeBox.computeMetrics()
                    onTick(
                        dlMbps,
                        ulMbps,
                        mode == .uploadOnly ? 0 : rpmMetrics.rpm,
                        mode == .downloadOnly ? 0 : rpmMetrics.rpm,
                        mode == .uploadOnly ? 0 : rpmMetrics.accuracy,
                        mode == .downloadOnly ? 0 : rpmMetrics.accuracy
                    )
                    if now >= deadline {
                        break
                    }
                    let remaining = deadline - now
                    let step = min(0.25, max(0.05, remaining))
                    try? await Task.sleep(nanoseconds: UInt64(step * Double(NSEC_PER_SEC)))
                }
                loadDelegate.cancelAll()
                loadSession.invalidateAndCancel()
                probeSession.invalidateAndCancel()
            }

            await group.waitForAll()
        }

        let finalBytesSnapshot = loadDelegate.finalBytes()
        loadDelegate.cancelAll()
        loadSession.invalidateAndCancel()
        probeSession.invalidateAndCancel()

        let finalElapsed = max(0.2, CFAbsoluteTimeGetCurrent() - startTime)
        let finalDownloadMbps = (Double(finalBytesSnapshot.download) * 8.0) / finalElapsed / 1_000_000.0
        let finalUploadMbps = (Double(finalBytesSnapshot.upload) * 8.0) / finalElapsed / 1_000_000.0
        let finalRPM = probeBox.computeMetrics()
        return NQPhaseResult(
            downloadMbps: finalDownloadMbps,
            uploadMbps: finalUploadMbps,
            downloadRPM: mode == .uploadOnly ? 0 : finalRPM.rpm,
            uploadRPM: mode == .downloadOnly ? 0 : finalRPM.rpm,
            downloadAccuracy: mode == .uploadOnly ? 0 : finalRPM.accuracy,
            uploadAccuracy: mode == .downloadOnly ? 0 : finalRPM.accuracy
        )
    }

    // MARK: - LibXray STUN / NAT Type Test

    private struct STUNResultDTO: Decodable, Sendable {
        let externalAddr: String?
        let latencyMs: Int64?
        let natMapping: String?
        let natFiltering: String?
        let natTypeSupported: Bool?
        let error: String?
    }

    func startSTUNTest(vpnConnected: Bool, outboundTag: String = "proxy") {
        cancelSTUNTest()
        stunRunToken &+= 1
        let token = stunRunToken
        isRunningSTUN = true
        stunPhase = Self.stunPhaseBinding
        stunExternalAddr = nil
        stunLatencyMs = 0
        stunNATMapping = nil
        stunNATFiltering = nil
        stunNATTypeSupported = false
        stunError = nil

        let trimmed = stunServer.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetServer = trimmed.isEmpty ? Self.defaultSTUNServer : trimmed

        stunTask = Task { [weak self] in
            guard let self else { return }
            let outcome: Result<STUNResultDTO, Error> = await Task.detached(priority: .userInitiated) {
                Self.executeSTUNSync(
                    server: targetServer,
                    vpnConnected: vpnConnected,
                    outboundTag: outboundTag
                )
            }.value

            guard !Task.isCancelled, self.stunRunToken == token else { return }
            switch outcome {
            case .success(let dto):
                if let errMsg = dto.error, !errMsg.isEmpty, (dto.externalAddr ?? "").isEmpty {
                    self.finishSTUNError(errMsg, token: token)
                    return
                }
                self.stunPhase = Self.stunPhaseDone
                self.stunExternalAddr = (dto.externalAddr?.isEmpty == false) ? dto.externalAddr : nil
                self.stunLatencyMs = Int32(clamping: max(0, dto.latencyMs ?? 0))
                let supported = dto.natTypeSupported ?? false
                self.stunNATTypeSupported = supported
                if supported {
                    self.stunNATMapping = (dto.natMapping?.isEmpty == false) ? dto.natMapping : nil
                    self.stunNATFiltering = (dto.natFiltering?.isEmpty == false) ? dto.natFiltering : nil
                } else {
                    self.stunNATMapping = nil
                    self.stunNATFiltering = nil
                }
                if let errMsg = dto.error, !errMsg.isEmpty {
                    self.stunError = errMsg
                }
                self.isRunningSTUN = false
                self.stunTask = nil

            case .failure(let error):
                self.finishSTUNError(error.localizedDescription, token: token)
            }
        }
    }

    func cancelSTUNTest() {
        stunRunToken &+= 1
        stunTask?.cancel()
        stunTask = nil
        isRunningSTUN = false
    }

    private func finishSTUNError(_ message: String, token: UInt64) {
        guard stunRunToken == token else { return }
        stunError = message
        isRunningSTUN = false
        stunTask = nil
    }

    nonisolated private static func executeSTUNSync(
        server: String,
        vpnConnected: Bool,
        outboundTag: String
    ) -> Result<STUNResultDTO, Error> {
        let decoder = JSONDecoder()

        if vpnConnected {
            let bodyDict: [String: Any] = [
                "server": server,
                "outboundTag": outboundTag,
            ]
            let bodyJSON: String = {
                guard let data = try? JSONSerialization.data(withJSONObject: bodyDict),
                      let str = String(data: data, encoding: .utf8)
                else {
                    return "{}"
                }
                return str
            }()
            var ipcErr: NSError?
            if let data = LibXrayIPCRequest("POST", "/v1/stun", bodyJSON, &ipcErr),
               ipcErr == nil,
               !data.isEmpty,
               let decoded = try? decoder.decode(STUNResultDTO.self, from: data)
            {
                return .success(decoded)
            }
            // Never silently fall back to an un-tunneled direct STUN UDP probe while VPN is connected.
            return .failure(NSError(domain: "XenZVPNSTUN", code: 503, userInfo: [
                NSLocalizedDescriptionKey: ipcErr?.localizedDescription
                    ?? "Tunnel IPC unavailable for in-tunnel STUN probe. Direct probe blocked to prevent IP leak.",
            ]))
        }

        var stunErr: NSError?
        let rawData = LibXrayRunSTUNTest(server, &stunErr)
        if let stunErr {
            return .failure(stunErr)
        }
        guard let rawData,
              !rawData.isEmpty,
              let decoded = try? decoder.decode(STUNResultDTO.self, from: rawData)
        else {
            return .failure(NSError(domain: "XenZVPNSTUN", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "STUN test returned an unreadable response.",
            ]))
        }
        return .success(decoded)
    }

    // MARK: - Quick Multi-Mirror Throughput Test (Chunked Delegate)

    private struct DownloadOutcome: Sendable {
        let receivedBytes: Int64
        let elapsedSeconds: Double
        let ttfbMs: Int?
    }

    private final class SpeedDownloadDelegate: NSObject, URLSessionDataDelegate, Sendable {
        private struct State {
            var firstByteAt: CFAbsoluteTime?
            var lastUIUpdate: CFAbsoluteTime
            var receivedBytes: Int64 = 0
            var stoppedByCap = false
            var finished = false
            var continuation: CheckedContinuation<DownloadOutcome, Error>?
            var task: URLSessionDataTask?
        }

        private let requestStart: CFAbsoluteTime
        private let maxDuration: TimeInterval
        private let adaptiveMinBytes: Int64
        private let adaptiveMinDuration: TimeInterval
        private let onProgress: @Sendable (Int?, Double, Double) -> Void
        private let state: OSAllocatedUnfairLock<State>

        init(
            maxDuration: TimeInterval = 8.0,
            adaptiveMinBytes: Int64 = 5 * 1024 * 1024,
            adaptiveMinDuration: TimeInterval = 3.0,
            onProgress: @escaping @Sendable (Int?, Double, Double) -> Void
        ) {
            let now = CFAbsoluteTimeGetCurrent()
            self.requestStart = now
            self.maxDuration = maxDuration
            self.adaptiveMinBytes = adaptiveMinBytes
            self.adaptiveMinDuration = adaptiveMinDuration
            self.onProgress = onProgress
            self.state = OSAllocatedUnfairLock(uncheckedState: State(lastUIUpdate: now))
        }

        func start(session: URLSession, url: URL) async throws -> DownloadOutcome {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { cont in
                    self.attach(session: session, url: url, continuation: cont)
                }
            } onCancel: {
                self.cancel()
            }
        }

        private func attach(session: URLSession, url: URL, continuation cont: CheckedContinuation<DownloadOutcome, Error>) {
            let dataTask: URLSessionDataTask? = state.withLockUnchecked { s in
                if s.finished || Task.isCancelled {
                    s.finished = true
                    return nil
                }
                s.continuation = cont
                var request = URLRequest(url: url, timeoutInterval: 10)
                request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                let created = session.dataTask(with: request)
                s.task = created
                return created
            }
            if let dataTask {
                dataTask.resume()
            } else {
                cont.resume(throwing: CancellationError())
            }
        }

        func cancel() {
            let t: URLSessionDataTask? = state.withLockUnchecked { $0.task }
            t?.cancel()
            finish(.failure(CancellationError()))
        }

        func urlSession(
            _: URLSession,
            dataTask _: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
                let code = (response as? HTTPURLResponse)?.statusCode ?? -1
                completionHandler(.cancel)
                finish(.failure(NSError(domain: "QuickSpeedTest", code: code, userInfo: [
                    NSLocalizedDescriptionKey: "Speed test mirror returned HTTP \(code).",
                ])))
                return
            }
            completionHandler(.allow)
        }

        func urlSession(_: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            let now = CFAbsoluteTimeGetCurrent()
            let byteCount = Int64(data.count)
            let step: (
                emitTTFB: Int?,
                emitMbps: Double?,
                emitProgress: Double?,
                shouldStop: Bool,
                outcome: DownloadOutcome?
            ) = state.withLockUnchecked { s in
                if s.finished {
                    return (nil, nil, nil, false, nil)
                }
                var emitTTFB: Int?
                var emitMbps: Double?
                var emitProgress: Double?
                var shouldStop = false
                var outcome: DownloadOutcome?

                if s.firstByteAt == nil {
                    s.firstByteAt = now
                    emitTTFB = max(1, Int((now - requestStart) * 1000))
                }
                s.receivedBytes += byteCount
                let start = s.firstByteAt ?? requestStart
                let elapsed = now - start
                let reachedAdaptiveTarget = s.receivedBytes >= adaptiveMinBytes && elapsed >= adaptiveMinDuration
                if elapsed >= maxDuration || reachedAdaptiveTarget {
                    s.stoppedByCap = true
                    shouldStop = true
                    let ttfbSnapshot = s.firstByteAt.map { max(1, Int(($0 - requestStart) * 1000)) }
                    outcome = DownloadOutcome(
                        receivedBytes: s.receivedBytes,
                        elapsedSeconds: max(0.05, elapsed),
                        ttfbMs: ttfbSnapshot
                    )
                } else if now - s.lastUIUpdate >= 0.2, elapsed > 0.05 {
                    s.lastUIUpdate = now
                    emitMbps = (Double(s.receivedBytes) * 8.0) / elapsed / 1_000_000.0
                    let bytesFraction = Double(s.receivedBytes) / Double(10 * 1024 * 1024)
                    let timeFraction = elapsed / maxDuration
                    emitProgress = min(0.75, max(bytesFraction, timeFraction) * 0.75)
                }
                return (emitTTFB, emitMbps, emitProgress, shouldStop, outcome)
            }

            if let mbps = step.emitMbps, let progress = step.emitProgress {
                onProgress(step.emitTTFB, mbps, progress)
            } else if let ttfb = step.emitTTFB {
                onProgress(ttfb, 0, 0.02)
            }
            if step.shouldStop, let outcome = step.outcome {
                dataTask.cancel()
                finish(.success(outcome))
            }
        }

        func urlSession(_: URLSession, task _: URLSessionTask, didCompleteWithError error: Error?) {
            let snapshot: (wasStoppedByCap: Bool, bytes: Int64, start: CFAbsoluteTime, ttfb: Int?) = state.withLockUnchecked { s in
                let ttfb = s.firstByteAt.map { max(1, Int(($0 - requestStart) * 1000)) }
                return (s.stoppedByCap, s.receivedBytes, s.firstByteAt ?? requestStart, ttfb)
            }

            if let error {
                if snapshot.wasStoppedByCap {
                    let elapsed = max(0.05, CFAbsoluteTimeGetCurrent() - snapshot.start)
                    finish(.success(DownloadOutcome(receivedBytes: snapshot.bytes, elapsedSeconds: elapsed, ttfbMs: snapshot.ttfb)))
                } else {
                    finish(.failure(error))
                }
                return
            }
            let elapsed = max(0.05, CFAbsoluteTimeGetCurrent() - snapshot.start)
            finish(.success(DownloadOutcome(receivedBytes: snapshot.bytes, elapsedSeconds: elapsed, ttfbMs: snapshot.ttfb)))
        }

        private func finish(_ result: Result<DownloadOutcome, Error>) {
            let cont: CheckedContinuation<DownloadOutcome, Error>? = state.withLockUnchecked { s in
                guard !s.finished, let existing = s.continuation else { return nil }
                s.finished = true
                s.continuation = nil
                s.task = nil
                return existing
            }
            cont?.resume(with: result)
        }
    }

    func startQuickSpeedTest() {
        cancelQuickSpeedTest()
        quickSpeedToken &+= 1
        let token = quickSpeedToken
        isRunningQuickSpeed = true
        quickDownloadMbps = 0
        quickPeakMbps = 0
        quickUploadMbps = 0
        quickTTFBMs = nil
        quickProgress = 0
        quickError = nil
        quickMirrorHost = nil

        let downloadMirrors: [String] = [
            "https://mensura.cdn-apple.com/api/v1/gm/large",
            "https://cachefly.cachefly.net/10mb.test",
            "https://proof.ovh.net/files/10Mb.dat",
            "https://speed.cloudflare.com/__down?bytes=10000000",
        ]
        let uploadEndpoints: [(url: String, method: String, byteCount: Int)] = [
            ("https://mensura.cdn-apple.com/api/v1/gm/slurp", "PUT", 2 * 1024 * 1024),
            ("https://speed.cloudflare.com/__up", "POST", 2 * 1024 * 1024),
            ("https://httpbin.org/post", "POST", 512 * 1024),
        ]

        quickSpeedTask = Task { [weak self] in
            guard let self else { return }
            defer {
                if self.quickSpeedToken == token {
                    self.isRunningQuickSpeed = false
                    self.quickSpeedTask = nil
                }
            }

            var downloadOutcome: DownloadOutcome?
            var lastDownloadError: String?

            for mirrorURLString in downloadMirrors {
                if Task.isCancelled || self.quickSpeedToken != token { return }
                guard let downURL = URL(string: mirrorURLString) else { continue }

                self.quickMirrorHost = downURL.host

                let delegateQueue = OperationQueue()
                delegateQueue.maxConcurrentOperationCount = 1
                delegateQueue.qualityOfService = .utility

                let downConfig = URLSessionConfiguration.ephemeral
                downConfig.urlCache = nil
                downConfig.httpCookieStorage = nil
                downConfig.httpShouldSetCookies = false
                downConfig.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                downConfig.tlsMinimumSupportedProtocolVersion = .TLSv12
                downConfig.timeoutIntervalForRequest = 10
                downConfig.timeoutIntervalForResource = 14

                let delegate = SpeedDownloadDelegate(
                    maxDuration: 8.0,
                    adaptiveMinBytes: 5 * 1024 * 1024,
                    adaptiveMinDuration: 3.0
                ) { [weak self] ttfb, mbps, progress in
                    Task { @MainActor [weak self] in
                        guard let self, self.quickSpeedToken == token, self.isRunningQuickSpeed else { return }
                        if let ttfb, self.quickTTFBMs == nil {
                            self.quickTTFBMs = ttfb
                        }
                        if mbps > 0 {
                            self.quickDownloadMbps = mbps
                            self.quickPeakMbps = max(self.quickPeakMbps, mbps)
                        }
                        self.quickProgress = max(self.quickProgress, progress)
                    }
                }
                let downSession = URLSession(configuration: downConfig, delegate: delegate, delegateQueue: delegateQueue)

                do {
                    let outcome = try await delegate.start(session: downSession, url: downURL)
                    downSession.finishTasksAndInvalidate()
                    guard self.quickSpeedToken == token, !Task.isCancelled else { return }

                    if outcome.receivedBytes >= 32 * 1024 {
                        downloadOutcome = outcome
                        break
                    }
                    lastDownloadError = "\(downURL.host ?? "Mirror") returned incomplete payload."
                } catch {
                    downSession.invalidateAndCancel()
                    if Task.isCancelled || self.quickSpeedToken != token { return }
                    lastDownloadError = "\(downURL.host ?? "Mirror"): \(error.localizedDescription)"
                    self.quickDownloadMbps = 0
                    self.quickPeakMbps = 0
                    self.quickTTFBMs = nil
                    self.quickProgress = 0
                }
            }

            guard let outcome = downloadOutcome else {
                if self.quickSpeedToken == token, !Task.isCancelled {
                    self.quickError = "Download failed across all mirrors. \(lastDownloadError ?? "")"
                        .trimmingCharacters(in: .whitespaces)
                }
                return
            }

            if let ttfb = outcome.ttfbMs, self.quickTTFBMs == nil {
                self.quickTTFBMs = ttfb
            }
            let finalDownMbps = (Double(outcome.receivedBytes) * 8.0) / max(0.05, outcome.elapsedSeconds) / 1_000_000.0
            self.quickDownloadMbps = finalDownMbps
            self.quickPeakMbps = max(self.quickPeakMbps, finalDownMbps)
            self.quickProgress = 0.78

            if Task.isCancelled || self.quickSpeedToken != token { return }

            var uploadSucceeded = false
            var lastUploadError: String?

            for endpoint in uploadEndpoints {
                if Task.isCancelled || self.quickSpeedToken != token { return }
                guard let upURL = URL(string: endpoint.url) else { continue }
                let payload = Data(repeating: 0x58, count: endpoint.byteCount)
                let delegateQueue = OperationQueue()
                delegateQueue.maxConcurrentOperationCount = 1
                delegateQueue.qualityOfService = .utility

                let upConfig = URLSessionConfiguration.ephemeral
                upConfig.urlCache = nil
                upConfig.httpCookieStorage = nil
                upConfig.httpShouldSetCookies = false
                upConfig.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                upConfig.tlsMinimumSupportedProtocolVersion = .TLSv12
                upConfig.timeoutIntervalForRequest = 12
                upConfig.timeoutIntervalForResource = 15

                let upDelegate = UploadTimingDelegate()
                let upSession = URLSession(configuration: upConfig, delegate: upDelegate, delegateQueue: delegateQueue)
                defer { upSession.finishTasksAndInvalidate() }

                var upReq = URLRequest(url: upURL, timeoutInterval: 12)
                upReq.httpMethod = endpoint.method
                upReq.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                upReq.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")

                do {
                    let result = try await upDelegate.run(session: upSession, request: upReq, body: payload)
                    guard self.quickSpeedToken == token, !Task.isCancelled else { return }
                    guard let statusCode = result.statusCode else {
                        lastUploadError = "\(upURL.host ?? "Upload server") returned an invalid response."
                        continue
                    }
                    guard (200...299).contains(statusCode) else {
                        lastUploadError = "\(upURL.host ?? "Upload server") returned HTTP \(statusCode)."
                        continue
                    }
                    let measuredBytes = result.sentBytes > 0 ? result.sentBytes : Int64(payload.count)
                    self.quickUploadMbps = (Double(measuredBytes) * 8.0) / max(0.05, result.elapsed) / 1_000_000.0
                    uploadSucceeded = true
                    break
                } catch {
                    if Task.isCancelled || self.quickSpeedToken != token { return }
                    lastUploadError = "\(upURL.host ?? "Upload server"): \(error.localizedDescription)"
                }
            }

            guard self.quickSpeedToken == token, !Task.isCancelled else { return }
            if !uploadSucceeded {
                self.quickError = "Upload test failed: \(lastUploadError ?? "all upload endpoints unreachable")"
            }
            self.quickProgress = 1.0
        }
    }

    private final class UploadTimingDelegate: NSObject, URLSessionTaskDelegate, Sendable {
        private struct State {
            var startAt: CFAbsoluteTime = 0
            var lastSentAt: CFAbsoluteTime = 0
            var totalSent: Int64 = 0
            var statusCode: Int?
            var task: URLSessionUploadTask?
            var continuation: CheckedContinuation<Void, Error>?
            var finished = false
        }

        private let state = OSAllocatedUnfairLock(uncheckedState: State())

        func run(session: URLSession, request: URLRequest, body: Data) async throws -> (sentBytes: Int64, elapsed: TimeInterval, statusCode: Int?) {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                    let taskToResume: URLSessionUploadTask? = state.withLockUnchecked { s in
                        if s.finished || Task.isCancelled {
                            s.finished = true
                            return nil
                        }
                        let now = CFAbsoluteTimeGetCurrent()
                        s.startAt = now
                        s.lastSentAt = now
                        s.continuation = cont
                        let task = session.uploadTask(with: request, from: body)
                        s.task = task
                        return task
                    }
                    if let taskToResume {
                        taskToResume.resume()
                    } else {
                        cont.resume(throwing: CancellationError())
                    }
                }
            } onCancel: {
                let t: URLSessionUploadTask? = self.state.withLockUnchecked { $0.task }
                t?.cancel()
                self.finish(.failure(CancellationError()))
            }
            return state.withLockUnchecked { s in
                (s.totalSent, max(0.05, s.lastSentAt - s.startAt), s.statusCode)
            }
        }

        private func finish(_ result: Result<Void, Error>) {
            let cont: CheckedContinuation<Void, Error>? = state.withLockUnchecked { s in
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
            didSendBodyData _: Int64,
            totalBytesSent: Int64,
            totalBytesExpectedToSend _: Int64
        ) {
            let now = CFAbsoluteTimeGetCurrent()
            state.withLockUnchecked { s in
                s.totalSent = totalBytesSent
                s.lastSentAt = now
            }
        }

        func urlSession(_: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            let code = (task.response as? HTTPURLResponse)?.statusCode
            state.withLockUnchecked { s in
                s.statusCode = code
            }
            if let error {
                finish(.failure(error))
            } else {
                finish(.success(()))
            }
        }
    }

    func cancelQuickSpeedTest() {
        quickSpeedToken &+= 1
        quickSpeedTask?.cancel()
        quickSpeedTask = nil
        isRunningQuickSpeed = false
    }

    // MARK: - Media & AI Unlock Checker (Section 6.6)

    func runUnlockChecks() async {
        guard !isCheckingUnlocks else { return }
        isCheckingUnlocks = true
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.isCheckingUnlocks = false
                self.unlockTask = nil
            }

            let order = ["chatgpt", "gemini", "netflix", "youtube", "tiktok", "disneyplus"]
            let results = await withTaskGroup(of: UnlockCheckItem.self) { group in
                group.addTask { await Self.probeChatGPTUnlock() }
                group.addTask { await Self.probeGeminiUnlock() }
                group.addTask { await Self.probeNetflixUnlock() }
                group.addTask { await Self.probeYouTubeUnlock() }
                group.addTask { await Self.probeTikTokUnlock() }
                group.addTask { await Self.probeDisneyPlusUnlock() }

                var items: [UnlockCheckItem] = []
                for await item in group {
                    items.append(item)
                }
                return items.sorted { lhs, rhs in
                    (order.firstIndex(of: lhs.id) ?? 99) < (order.firstIndex(of: rhs.id) ?? 99)
                }
            }
            guard !Task.isCancelled else { return }
            self.unlockResults = results
        }
        unlockTask = task
        await task.value
    }

    nonisolated private static func makeUnlockSession(timeout: TimeInterval = 7) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout + 2
        return URLSession(configuration: config)
    }

    nonisolated private static func fetchUnlockProbe(
        urlString: String,
        timeout: TimeInterval = 7
    ) async -> (statusCode: Int, finalURL: URL?, body: String, headers: [String: String], latencyMs: Int)? {
        guard let url = URL(string: urlString) else { return nil }
        let session = makeUnlockSession(timeout: timeout)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
            forHTTPHeaderField: "User-Agent"
        )
        request.setValue("en-US,en;q=0.9", forHTTPHeaderField: "Accept-Language")

        let start = CFAbsoluteTimeGetCurrent()
        guard let (data, response) = try? await fetchBoundedBytes(session: session, request: request, maxBytes: 48_000),
              let http = response as? HTTPURLResponse
        else {
            return nil
        }
        let ms = max(1, Int((CFAbsoluteTimeGetCurrent() - start) * 1000))
        let body = String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
        var normalizedHeaders: [String: String] = [:]
        for (key, value) in http.allHeaderFields {
            normalizedHeaders[String(describing: key).lowercased()] = String(describing: value)
        }
        return (http.statusCode, http.url, body, normalizedHeaders, ms)
    }

    nonisolated private static func parseTraceField(_ key: String, in body: String) -> String? {
        for line in body.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            if parts[0].trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == key {
                let value = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
                return value.isEmpty ? nil : value
            }
        }
        return nil
    }

    nonisolated private static func probeChatGPTUnlock() async -> UnlockCheckItem {
        let blockedRegions: Set<String> = ["CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU", "VE", "AF"]
        var detectedRegion: String?

        if let trace = await fetchUnlockProbe(urlString: "https://chatgpt.com/cdn-cgi/trace", timeout: 6) {
            detectedRegion = parseTraceField("loc", in: trace.body)?.uppercased()
        }

        var fetchedResp = await fetchUnlockProbe(urlString: "https://api.openai.com/v1/models", timeout: 7)
        if fetchedResp == nil {
            fetchedResp = await fetchUnlockProbe(urlString: "https://chatgpt.com/", timeout: 7)
        }
        guard let resp = fetchedResp else {
            return UnlockCheckItem(
                id: "chatgpt",
                name: "ChatGPT",
                category: "AI",
                status: .unknown,
                region: detectedRegion,
                detail: "Connection timed out",
                latencyMs: nil
            )
        }

        let lower = resp.body.lowercased()
        if lower.contains("unsupported_country") || lower.contains("not available in your country") {
            return UnlockCheckItem(
                id: "chatgpt",
                name: "ChatGPT",
                category: "AI",
                status: .regionLocked,
                region: detectedRegion,
                detail: "Region unsupported by OpenAI",
                latencyMs: resp.latencyMs
            )
        }
        if let region = detectedRegion, blockedRegions.contains(region) {
            return UnlockCheckItem(
                id: "chatgpt",
                name: "ChatGPT",
                category: "AI",
                status: .regionLocked,
                region: region,
                detail: "Exit region (\(region)) restricted",
                latencyMs: resp.latencyMs
            )
        }
        if resp.statusCode == 403 {
            return UnlockCheckItem(
                id: "chatgpt",
                name: "ChatGPT",
                category: "AI",
                status: .blocked,
                region: detectedRegion,
                detail: "HTTP 403 (IP/WAF blocked)",
                latencyMs: resp.latencyMs
            )
        }
        // api.openai.com/v1/models returns 401 when reachable without an API key; chatgpt.com returns 200.
        if (200...399).contains(resp.statusCode) || resp.statusCode == 401 {
            let regionLabel = detectedRegion.map { "Region \($0)" } ?? "API & Web reachable"
            return UnlockCheckItem(
                id: "chatgpt",
                name: "ChatGPT",
                category: "AI",
                status: .unlocked,
                region: detectedRegion,
                detail: regionLabel,
                latencyMs: resp.latencyMs
            )
        }
        return UnlockCheckItem(
            id: "chatgpt",
            name: "ChatGPT",
            category: "AI",
            status: .blocked,
            region: detectedRegion,
            detail: "HTTP \(resp.statusCode)",
            latencyMs: resp.latencyMs
        )
    }

    nonisolated private static func probeGeminiUnlock() async -> UnlockCheckItem {
        guard let resp = await fetchUnlockProbe(urlString: "https://gemini.google.com/app", timeout: 7) else {
            return UnlockCheckItem(
                id: "gemini",
                name: "Gemini",
                category: "AI",
                status: .unknown,
                region: nil,
                detail: "Connection timed out",
                latencyMs: nil
            )
        }

        let lower = resp.body.lowercased()
        let finalPath = resp.finalURL?.path.lowercased() ?? ""
        if finalPath.contains("faq") || lower.contains("not available in your country") || lower.contains("isn’t supported in your country") || lower.contains("isn't supported in your country") {
            return UnlockCheckItem(
                id: "gemini",
                name: "Gemini",
                category: "AI",
                status: .regionLocked,
                region: nil,
                detail: "Region not supported",
                latencyMs: resp.latencyMs
            )
        }
        if resp.statusCode == 403 || resp.statusCode == 451 {
            return UnlockCheckItem(
                id: "gemini",
                name: "Gemini",
                category: "AI",
                status: .blocked,
                region: nil,
                detail: "HTTP \(resp.statusCode)",
                latencyMs: resp.latencyMs
            )
        }
        if (200...399).contains(resp.statusCode) {
            return UnlockCheckItem(
                id: "gemini",
                name: "Gemini",
                category: "AI",
                status: .unlocked,
                region: nil,
                detail: "Available (HTTP \(resp.statusCode))",
                latencyMs: resp.latencyMs
            )
        }
        return UnlockCheckItem(
            id: "gemini",
            name: "Gemini",
            category: "AI",
            status: .unknown,
            region: nil,
            detail: "HTTP \(resp.statusCode)",
            latencyMs: resp.latencyMs
        )
    }

    nonisolated private static func probeNetflixUnlock() async -> UnlockCheckItem {
        guard let resp = await fetchUnlockProbe(urlString: "https://www.netflix.com/title/81280792", timeout: 7) else {
            return UnlockCheckItem(
                id: "netflix",
                name: "Netflix",
                category: "Streaming",
                status: .unknown,
                region: nil,
                detail: "Connection timed out",
                latencyMs: nil
            )
        }

        let region = extractNetflixRegion(from: resp.headers, finalURL: resp.finalURL)
        if resp.statusCode == 200 {
            let detail = region.map { "Full Catalog (\($0))" } ?? "Full Catalog"
            return UnlockCheckItem(
                id: "netflix",
                name: "Netflix",
                category: "Streaming",
                status: .unlocked,
                region: region,
                detail: detail,
                latencyMs: resp.latencyMs
            )
        }
        if resp.statusCode == 404 {
            return UnlockCheckItem(
                id: "netflix",
                name: "Netflix",
                category: "Streaming",
                status: .regionLocked,
                region: region,
                detail: "Originals Only (Proxy/VPN catalog)",
                latencyMs: resp.latencyMs
            )
        }
        if resp.statusCode == 403 {
            return UnlockCheckItem(
                id: "netflix",
                name: "Netflix",
                category: "Streaming",
                status: .blocked,
                region: region,
                detail: "Blocked (HTTP 403)",
                latencyMs: resp.latencyMs
            )
        }
        return UnlockCheckItem(
            id: "netflix",
            name: "Netflix",
            category: "Streaming",
            status: .unknown,
            region: region,
            detail: "HTTP \(resp.statusCode)",
            latencyMs: resp.latencyMs
        )
    }

    nonisolated private static func extractNetflixRegion(from headers: [String: String], finalURL: URL?) -> String? {
        if let str = headers["x-originating-url"],
           let parsed = URL(string: str)
        {
            let comps = parsed.pathComponents.filter { $0 != "/" }
            if let first = comps.first, first.contains("-") {
                let parts = first.split(separator: "-")
                if let region = parts.first, region.count == 2 {
                    return region.uppercased()
                }
            }
        }
        if let path = finalURL?.pathComponents.filter({ $0 != "/" }).first, path.contains("-") {
            let parts = path.split(separator: "-")
            if let region = parts.first, region.count == 2 {
                return region.uppercased()
            }
        }
        return nil
    }

    nonisolated private static func probeYouTubeUnlock() async -> UnlockCheckItem {
        guard let resp = await fetchUnlockProbe(urlString: "https://www.youtube.com/premium", timeout: 7) else {
            return UnlockCheckItem(
                id: "youtube",
                name: "YouTube",
                category: "Streaming",
                status: .unknown,
                region: nil,
                detail: "Connection timed out",
                latencyMs: nil
            )
        }

        let region = firstRegexCapture(pattern: #""INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})""#, in: resp.body)
            ?? firstRegexCapture(pattern: #""gl"\s*:\s*"([A-Z]{2})""#, in: resp.body)
        let lower = resp.body.lowercased()
        if resp.statusCode == 403 || resp.statusCode == 451 {
            return UnlockCheckItem(
                id: "youtube",
                name: "YouTube",
                category: "Streaming",
                status: .blocked,
                region: region,
                detail: "HTTP \(resp.statusCode)",
                latencyMs: resp.latencyMs
            )
        }
        if lower.contains("youtube premium is not available in your country") {
            return UnlockCheckItem(
                id: "youtube",
                name: "YouTube",
                category: "Streaming",
                status: .regionLocked,
                region: region,
                detail: region.map { "Video OK • Premium unavailable (\($0))" } ?? "Premium unavailable in region",
                latencyMs: resp.latencyMs
            )
        }
        if (200...399).contains(resp.statusCode) {
            return UnlockCheckItem(
                id: "youtube",
                name: "YouTube",
                category: "Streaming",
                status: .unlocked,
                region: region,
                detail: region.map { "Unlocked (\($0))" } ?? "Unlocked",
                latencyMs: resp.latencyMs
            )
        }
        return UnlockCheckItem(
            id: "youtube",
            name: "YouTube",
            category: "Streaming",
            status: .unknown,
            region: region,
            detail: "HTTP \(resp.statusCode)",
            latencyMs: resp.latencyMs
        )
    }

    nonisolated private static func probeTikTokUnlock() async -> UnlockCheckItem {
        guard let resp = await fetchUnlockProbe(urlString: "https://www.tiktok.com/", timeout: 7) else {
            return UnlockCheckItem(
                id: "tiktok",
                name: "TikTok",
                category: "Social",
                status: .unknown,
                region: nil,
                detail: "Connection timed out",
                latencyMs: nil
            )
        }

        let region = firstRegexCapture(pattern: #""region"\s*:\s*"([A-Z]{2})""#, in: resp.body)
        if resp.statusCode == 403 || resp.statusCode == 451 {
            return UnlockCheckItem(
                id: "tiktok",
                name: "TikTok",
                category: "Social",
                status: .blocked,
                region: region,
                detail: "Blocked (HTTP \(resp.statusCode))",
                latencyMs: resp.latencyMs
            )
        }
        if (200...399).contains(resp.statusCode) {
            return UnlockCheckItem(
                id: "tiktok",
                name: "TikTok",
                category: "Social",
                status: .unlocked,
                region: region,
                detail: region.map { "Unlocked (\($0))" } ?? "Accessible",
                latencyMs: resp.latencyMs
            )
        }
        return UnlockCheckItem(
            id: "tiktok",
            name: "TikTok",
            category: "Social",
            status: .unknown,
            region: region,
            detail: "HTTP \(resp.statusCode)",
            latencyMs: resp.latencyMs
        )
    }

    nonisolated private static func probeDisneyPlusUnlock() async -> UnlockCheckItem {
        guard let resp = await fetchUnlockProbe(urlString: "https://www.disneyplus.com/", timeout: 7) else {
            return UnlockCheckItem(
                id: "disneyplus",
                name: "Disney+",
                category: "Streaming",
                status: .unknown,
                region: nil,
                detail: "Connection timed out",
                latencyMs: nil
            )
        }

        let finalStr = resp.finalURL?.absoluteString.lowercased() ?? ""
        let lower = resp.body.lowercased()
        let region = firstRegexCapture(pattern: #"/([a-z]{2}-[a-z]{2})/"#, in: finalStr)?.split(separator: "-").last.map { String($0).uppercased() }

        if finalStr.contains("unavailable") || lower.contains("not available in your region") || lower.contains("sorry, disney+ is not available") {
            return UnlockCheckItem(
                id: "disneyplus",
                name: "Disney+",
                category: "Streaming",
                status: .regionLocked,
                region: region,
                detail: "Unavailable in exit region",
                latencyMs: resp.latencyMs
            )
        }
        if resp.statusCode == 403 || resp.statusCode == 451 {
            return UnlockCheckItem(
                id: "disneyplus",
                name: "Disney+",
                category: "Streaming",
                status: .blocked,
                region: region,
                detail: "Blocked (HTTP \(resp.statusCode))",
                latencyMs: resp.latencyMs
            )
        }
        if (200...399).contains(resp.statusCode) {
            return UnlockCheckItem(
                id: "disneyplus",
                name: "Disney+",
                category: "Streaming",
                status: .unlocked,
                region: region,
                detail: region.map { "Unlocked (\($0))" } ?? "Accessible",
                latencyMs: resp.latencyMs
            )
        }
        return UnlockCheckItem(
            id: "disneyplus",
            name: "Disney+",
            category: "Streaming",
            status: .unknown,
            region: region,
            detail: "HTTP \(resp.statusCode)",
            latencyMs: resp.latencyMs
        )
    }

    nonisolated private static func firstRegexCapture(pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return nil }
        let range = NSRange(text.startIndex..., in: text)
        guard let match = regex.firstMatch(in: text, options: [], range: range),
              match.numberOfRanges >= 2,
              let swiftRange = Range(match.range(at: 1), in: text)
        else {
            return nil
        }
        return String(text[swiftRange])
    }

    // MARK: - Quick MTU Path Probe (Section 3.6)

    /// Probes path fragmentation tolerance & TLS payload responsiveness, recommending
    /// `1280` (Mobile Safe), `1420` (Standard), or `4064` (High-Throughput).
    @discardableResult
    func runMTUProbe() async -> (recommendedMTU: Int, summary: String) {
        guard !isProbingMTU else {
            return (lastRecommendedMTU ?? 1420, lastMTUProbeSummary ?? "MTU probe already running…")
        }
        isProbingMTU = true
        let task = Task { @MainActor [weak self] () -> (Int, String) in
            guard let self else { return (1420, "Cancelled.") }
            defer {
                self.isProbingMTU = false
                self.mtuTask = nil
            }
            let isCellular = await DeviceHardwareInfo.detectIsCellular()
            if Task.isCancelled { return (self.lastRecommendedMTU ?? 1420, "Cancelled.") }
            let probeResult = await Task.detached(priority: .userInitiated) {
                await Self.executeMTUPathProbe(isCellular: isCellular)
            }.value
            if !Task.isCancelled {
                self.lastRecommendedMTU = probeResult.recommendedMTU
                self.lastMTUProbeSummary = probeResult.summary
            }
            return probeResult
        }
        mtuTask = task
        return await task.value
    }

    nonisolated private static func executeMTUPathProbe(isCellular: Bool) async -> (recommendedMTU: Int, summary: String) {
        let dfMaxMTU = probeIPv4DontFragmentCeiling()

        let smallRTT = await measurePayloadProbeMs(urlString: "https://www.gstatic.com/generate_204", timeout: 4)
        var mediumRTT = await measurePayloadProbeMs(urlString: "https://mensura.cdn-apple.com/api/v1/gm/small", timeout: 5)
        if mediumRTT == nil {
            mediumRTT = await measurePayloadProbeMs(urlString: "https://1.1.1.1/cdn-cgi/trace", timeout: 5)
        }

        let ratio: Double = {
            guard let s = smallRTT, let m = mediumRTT, s > 0 else { return 1.0 }
            return Double(m) / Double(s)
        }()

        if dfMaxMTU < 1420 || smallRTT == nil || mediumRTT == nil || ratio > 3.2 {
            let reason = dfMaxMTU < 1420
                ? "Path fragmented below 1420B (DF ceiling \(dfMaxMTU)B)"
                : (isCellular ? "Cellular path showed elevated large-packet latency" : "Elevated payload latency / possible PMTU blackhole")
            return (
                1280,
                "Recommended: 1280 (Mobile Safe) — \(reason). Prevents UDP/WireGuard & cellular fragmentation."
            )
        }

        if isCellular || (mediumRTT ?? 999) > 220 {
            let rttText = mediumRTT.map { "\($0) ms" } ?? "n/a"
            return (
                1420,
                "Recommended: 1420 (Standard) — Clean path up to \(dfMaxMTU)B (\(isCellular ? "Cellular" : "Wi-Fi"), RTT \(rttText)). Balanced for WireGuard/TLS."
            )
        }

        let rttText = mediumRTT.map { "\($0) ms" } ?? "n/a"
        return (
            4064,
            "Recommended: 4064 (High-Throughput) — Fast unfragmented Wi-Fi path (DF ceiling \(dfMaxMTU)B, RTT \(rttText)) optimal for Xray kqueue utun."
        )
    }

    nonisolated private static func probeIPv4DontFragmentCeiling() -> Int {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return 1500 }
        defer { Darwin.close(fd) }

        var dontFrag: Int32 = 1
        let ipDontFragOption: Int32 = 28 // Darwin IP_DONTFRAG (bsd/netinet/in.h)
        guard Darwin.setsockopt(fd, IPPROTO_IP, ipDontFragOption, &dontFrag, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            return 1420
        }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(53).bigEndian
        guard inet_pton(AF_INET, "1.1.1.1", &addr.sin_addr) == 1 else { return 1500 }

        let candidates = [1500, 1460, 1420, 1360, 1280]
        for mtu in candidates {
            let payloadSize = max(64, mtu - 28)
            var payload = [UInt8](repeating: 0, count: payloadSize)
            payload[0] = 0x12
            payload[1] = 0x34
            payload[2] = 0x01
            let sent: ssize_t = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                    Darwin.sendto(fd, payload, payload.count, 0, saPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if sent == payload.count {
                return mtu
            }
            if errno == EMSGSIZE {
                continue
            }
            return 1420
        }
        return 1280
    }

    nonisolated private static func measurePayloadProbeMs(urlString: String, timeout: TimeInterval) async -> Int? {
        guard let url = URL(string: urlString) else { return nil }
        let session = makeUnlockSession(timeout: timeout)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let start = CFAbsoluteTimeGetCurrent()
        guard let (_, response) = try? await fetchBoundedBytes(session: session, request: request, maxBytes: 1024),
              let http = response as? HTTPURLResponse,
              (200...399).contains(http.statusCode)
        else {
            return nil
        }
        return max(1, Int((CFAbsoluteTimeGetCurrent() - start) * 1000))
    }

    // MARK: - Redacted Diagnostic Bundle Export (Section 6.11)

    /// Builds a redacted, secret-free diagnostic bundle file in `temporaryDirectory` ready for `ShareLink`.
    func buildRedactedDiagnosticBundle(
        activeConfigJSON: String = "",
        logs: [TunnelLogItem] = [],
        vpnStatus: String = "Unknown",
        activeServer: String? = nil,
        routingMode: String = "rule",
        additionalNotes: String? = nil
    ) -> URL? {
        let store = SharedContainerStore.shared
        let profile = store.provisioningProfile
        let hw = DeviceHardwareInfo.current()
        let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "2.1.1"
        let buildNumber = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "21"
        let iso = ISO8601DateFormatter()
        let now = Date()

        var sections: [String] = []
        sections.append("""
        ========================================
        XenZVPN Diagnostic Bundle (Redacted)
        ========================================
        Generated: \(iso.string(from: now))
        App Version: \(appVersion) (Build \(buildNumber))
        Xray-core: \(LibXrayVersion())
        Go Runtime: \(LibXrayGoVersion())
        VPN Status: \(vpnStatus)
        Routing Mode: \(routingMode)
        Active Server: \(Self.redactFreeformSecrets(activeServer ?? "None"))
        """)

        sections.append("""
        [Device & Hardware]
        Device: \(hw.marketingName) (\(hw.machineIdentifier))
        Chip: \(hw.chipName) (\(hw.architecture))
        CPU: \(hw.cpuSummary)
        RAM: \(hw.physicalMemoryBytes / (1024 * 1024)) MB
        Crypto: \(hw.cryptoSummary)
        Thermal: \(hw.thermalLabel) | Low Power: \(hw.isLowPowerMode)
        Display: \(hw.displaySummary)
        """)

        sections.append("""
        [App Group & Signing]
        Bundle ID: \(store.baseBundleIdentifier)
        Tunnel ID: \(store.tunnelBundleIdentifier)
        Tunnel Bundled: \(store.isTunnelExtensionBundled)
        Using App Group: \(store.isUsingAppGroup) | Loopback IPC: \(store.usesLoopbackIPC)
        Provisioning Present: \(profile.isPresent)
        Packet Tunnel Entitlement: \(profile.hasPacketTunnelEntitlement)
        iCloud KVS Entitlement: \(profile.hasICloudKVSEntitlement)
        """)

        if let leak = leakResult {
            sections.append("""
            [Leak Test]
            Verdict: \(leak.verdict.title)
            IPv4: \(leak.ipv4 ?? "-") | IPv6: \(leak.ipv6 ?? "-")
            Country: \(leak.country ?? "-") | ISP: \(leak.isp ?? "-") | ASN: \(leak.asn ?? "-")
            DNS Resolver: \(leak.dnsIP ?? "-") (\(leak.dnsGeo ?? "-")) | Protocol: \(leak.dnsProtocol)
            Summary: \(leak.explanation)
            """)
        }

        if !unlockResults.isEmpty {
            let lines = unlockResults.map { item in
                let regionPart = item.region.map { " [\($0)]" } ?? ""
                let msPart = item.latencyMs.map { " (\($0) ms)" } ?? ""
                return "- \(item.name): \(item.status.rawValue)\(regionPart)\(msPart) — \(item.detail)"
            }
            sections.append("[Media & AI Unlock Checks]\n" + lines.joined(separator: "\n"))
        }

        if let mtu = lastRecommendedMTU, let mtuSummary = lastMTUProbeSummary {
            sections.append("[MTU Path Probe]\nRecommended MTU: \(mtu)\n\(mtuSummary)")
        }

        if let warp = warpChainHealth {
            sections.append("""
            [WARP Chain Health]
            Status: \(warp.status.rawValue)
            Exit: \(warp.exitLabel) | Entry: \(warp.entryNodeName ?? "Direct")
            Detail: \(Self.redactFreeformSecrets(warp.detail))
            """)
        }

        if nqDownloadMbps > 0 || nqUploadMbps > 0 || nqIdleLatencyMs > 0 {
            sections.append("""
            [Network Quality (RPM)]
            Download: \(String(format: "%.2f", nqDownloadMbps)) Mbps (RPM \(nqDownloadRPM))
            Upload: \(String(format: "%.2f", nqUploadMbps)) Mbps (RPM \(nqUploadRPM))
            Idle Latency: \(nqIdleLatencyMs) ms
            """)
        }

        if let stunAddr = stunExternalAddr {
            sections.append("""
            [STUN / NAT]
            External: \(stunAddr) (\(stunLatencyMs) ms)
            Mapping: \(stunNATMapping ?? "-") | Filtering: \(stunNATFiltering ?? "-")
            """)
        }

        if let notes = additionalNotes?.trimmingCharacters(in: .whitespacesAndNewlines), !notes.isEmpty {
            sections.append("[Additional Diagnostics]\n" + Self.redactFreeformSecrets(notes))
        }

        if let lastTunnelErr = store.loadLastTunnelError(), !lastTunnelErr.isEmpty {
            sections.append("[Last Tunnel Error]\n" + Self.redactFreeformSecrets(lastTunnelErr))
        }

        if let crashTail = store.loadCrashReportTail(), !crashTail.isEmpty {
            sections.append("[Tunnel Crash Log Tail]\n" + Self.redactFreeformSecrets(crashTail))
        }

        if !logs.isEmpty {
            let recentLines = logs.suffix(200).map { entry in
                "[\(iso.string(from: entry.timestamp))] [\(entry.levelLabel)] \(Self.redactFreeformSecrets(entry.message))"
            }
            sections.append("[Recent Tunnel Logs (\(recentLines.count))]\n" + recentLines.joined(separator: "\n"))
        }

        let trimmedConfig = activeConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedConfig.isEmpty {
            let redactedConfig = XrayConfigGenerator.redactSecrets(in: trimmedConfig)
            sections.append("[Active Xray Config (Redacted)]\n" + redactedConfig)
        }

        let reportText = sections.joined(separator: "\n\n") + "\n"
        let tmpDir = FileManager.default.temporaryDirectory
        // Prune previous diagnostic bundles so tmp/ does not accumulate exports.
        if let existing = try? FileManager.default.contentsOfDirectory(at: tmpDir, includingPropertiesForKeys: nil) {
            for item in existing where item.lastPathComponent.hasPrefix("XenZVPN-Diagnostics-") && item.pathExtension == "txt" {
                try? FileManager.default.removeItem(at: item)
            }
        }
        let stamp = Int(now.timeIntervalSince1970)
        let fileURL = tmpDir.appendingPathComponent("XenZVPN-Diagnostics-\(stamp).txt")
        do {
            try Data(reportText.utf8).write(to: fileURL, options: [.atomic])
            return fileURL
        } catch {
            return nil
        }
    }

    nonisolated private static func redactFreeformSecrets(_ input: String) -> String {
        var output = XrayConfigGenerator.redactSecrets(in: input)
        let patterns: [(String, String)] = [
            (#"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"#, "$1<REDACTED>"),
            (#"(?i)((?:vless|vmess|trojan|ss|hy2|hysteria2|hysteria|tuic|wg|wireguard|anytls|shadowtls|socks|socks5|ssh)://)[^\s\"']+"#, "$1<REDACTED>"),
            (#"(?i)(https?://)[^@\s/]+:[^@\s/]+@"#, "$1<CRED-REDACTED>@"),
            (#"(?i)([?&](?:token|key|secret|auth|password|pass|uuid)=)[^&\s\"']+"#, "$1<REDACTED>"),
            (#"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"#, "<UUID-REDACTED>"),
        ]
        for (pattern, replacement) in patterns {
            if let regex = try? NSRegularExpression(pattern: pattern, options: []) {
                let range = NSRange(output.startIndex..., in: output)
                output = regex.stringByReplacingMatches(in: output, options: [], range: range, withTemplate: replacement)
            }
        }
        return output
    }
}
