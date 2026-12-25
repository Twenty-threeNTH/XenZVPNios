import Foundation
import LibXray
import Network
import XenZCore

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

@MainActor
final class NetworkDiagnosticsService: ObservableObject {
    // MARK: - Constants

    nonisolated static let defaultNQConfigURL = "https://mensura.cdn-apple.com/api/v1/gm/config"
    nonisolated static let defaultSTUNServer = "stun.l.google.com:19302"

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

    // MARK: - Leak Test & Reachability State
    @Published private(set) var isRunningLeakTest = false
    @Published private(set) var leakResult: LeakTestResult?
    @Published private(set) var isCheckingReachability = false
    @Published private(set) var reachabilityResults: [ReachabilityCheckItem] = []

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

    private var nqTask: Task<Void, Never>?
    private var nqSessionRegistry: NQSessionRegistry?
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

    private var stunTask: Task<Void, Never>?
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
    private var quickSpeedTask: Task<Void, Never>?
    private var quickSpeedToken: UInt64 = 0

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

    // MARK: - DNS / IP / ASN / WebRTC-style Leak Check

    func runLeakTest(vpnConnected: Bool, remoteDNS: String, ipv6Enabled: Bool) async {
        guard !isRunningLeakTest else { return }
        isRunningLeakTest = true
        defer { isRunningLeakTest = false }

        async let ipv4Fetch = fetchSimpleIP("https://api4.ipify.org?format=json")
        async let ipv6Fetch = fetchSimpleIP("https://api6.ipify.org?format=json", timeout: ipv6Enabled ? 5.0 : 2.5)
        async let geoFetch = fetchGeoASN()
        async let dnsFetch = fetchDNSResolver()
        async let localIPv6 = detectPathSupportsIPv6()

        let (ipv4, ipv6, geo, dns, pathIPv6) = await (ipv4Fetch, ipv6Fetch, geoFetch, dnsFetch, localIPv6)
        let protocolLabel = describeDNSProtocol(remoteDNS)

        let verdict: LeakVerdict
        let explanation: String
        if !vpnConnected {
            verdict = .warning
            explanation = "VPN is disconnected. Connect to verify your exit IP, ASN, and encrypted DNS routing."
        } else if ipv4 == nil && geo.ip == nil {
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

        leakResult = LeakTestResult(
            ipv4: ipv4 ?? geo.ip,
            ipv6: ipv6,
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

    private func fetchSimpleIP(_ urlString: String, timeout: TimeInterval = 5) async -> String? {
        guard let url = URL(string: urlString) else { return nil }
        let session = makeEphemeralSession(timeout: timeout)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        guard let (data, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let ip = json["ip"] as? String, !ip.isEmpty
        else {
            return nil
        }
        return ip
    }

    private func fetchGeoASN() async -> (ip: String?, country: String?, isp: String?, asn: String?) {
        if let url = URL(string: "https://api.ip.sb/geoip") {
            let session = makeEphemeralSession(timeout: 6)
            defer { session.finishTasksAndInvalidate() }
            if let (data, response) = try? await session.data(from: url),
               let http = response as? HTTPURLResponse,
               (200...299).contains(http.statusCode),
               let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            {
                let ip = json["ip"] as? String
                let country = (json["country"] as? String) ?? (json["country_code"] as? String)
                let isp = (json["isp"] as? String) ?? (json["organization"] as? String)
                let asnNum: String? = {
                    if let n = json["asn"] as? Int { return "AS\(n)" }
                    if let s = json["asn"] as? String, !s.isEmpty { return s.hasPrefix("AS") ? s : "AS\(s)" }
                    return nil
                }()
                let asnOrg = json["asn_organization"] as? String
                let asnText = [asnNum, asnOrg].compactMap { $0 }.joined(separator: " ")
                return (ip, country, isp, asnText.isEmpty ? nil : asnText)
            }
        }

        if let url = URL(string: "https://ipwho.is/") {
            let session = makeEphemeralSession(timeout: 6)
            defer { session.finishTasksAndInvalidate() }
            if let (data, response) = try? await session.data(from: url),
               let http = response as? HTTPURLResponse,
               (200...299).contains(http.statusCode),
               let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               (json["success"] as? Bool) != false,
               let ip = json["ip"] as? String, !ip.isEmpty
            {
                let country = (json["country"] as? String) ?? (json["country_code"] as? String)
                let conn = json["connection"] as? [String: Any]
                let isp = conn?["isp"] as? String
                let asnNum: String? = {
                    if let n = conn?["asn"] as? Int { return "AS\(n)" }
                    return nil
                }()
                let org = conn?["org"] as? String
                let asnText = [asnNum, org].compactMap { $0 }.joined(separator: " ")
                return (ip, country, isp, asnText.isEmpty ? nil : asnText)
            }
        }

        if let url = URL(string: "https://ipinfo.io/json") {
            let session = makeEphemeralSession(timeout: 6)
            defer { session.finishTasksAndInvalidate() }
            if let (data, response) = try? await session.data(from: url),
               let http = response as? HTTPURLResponse,
               (200...299).contains(http.statusCode),
               let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let ip = json["ip"] as? String, !ip.isEmpty
            {
                let country = json["country"] as? String
                let org = json["org"] as? String
                let asn: String? = (org?.hasPrefix("AS") == true) ? org : nil
                return (ip, country, org, asn)
            }
        }
        return (nil, nil, nil, nil)
    }

    private func fetchDNSResolver() async -> (ip: String?, geo: String?) {
        guard let url = URL(string: "https://edns.ip-api.com/json") else { return (nil, nil) }
        let session = makeEphemeralSession(timeout: 6)
        defer { session.finishTasksAndInvalidate() }
        guard let (data, response) = try? await session.data(from: url),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let dns = json["dns"] as? [String: Any]
        else {
            return (nil, nil)
        }
        return (dns["ip"] as? String, dns["geo"] as? String)
    }

    private final class PathProbeState: @unchecked Sendable {
        private let lock = NSLock()
        private var resumed = false
        private let monitor: NWPathMonitor
        private var continuation: CheckedContinuation<Bool, Never>?

        init(monitor: NWPathMonitor, continuation: CheckedContinuation<Bool, Never>) {
            self.monitor = monitor
            self.continuation = continuation
        }

        func finish(_ supportsIPv6: Bool) {
            lock.lock()
            guard !resumed, let cont = continuation else {
                lock.unlock()
                return
            }
            resumed = true
            continuation = nil
            lock.unlock()
            monitor.pathUpdateHandler = nil
            monitor.cancel()
            cont.resume(returning: supportsIPv6)
        }
    }

    private func detectPathSupportsIPv6() async -> Bool {
        await withCheckedContinuation { continuation in
            let monitor = NWPathMonitor()
            let queue = DispatchQueue(label: "com.xenzvpn.ios.ipv6probe", qos: .utility)
            let state = PathProbeState(monitor: monitor, continuation: continuation)

            monitor.pathUpdateHandler = { path in
                state.finish(path.supportsIPv6)
            }
            monitor.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 3.0) {
                state.finish(false)
            }
        }
    }

    // MARK: - Service Reachability

    func runReachabilityChecks() async {
        guard !isCheckingReachability else { return }
        isCheckingReachability = true
        defer { isCheckingReachability = false }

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
                    await self.probeService(name: name, urlString: urlString)
                }
            }
            var results: [ReachabilityCheckItem] = []
            for await item in group {
                results.append(item)
            }
            return results.sorted { $0.name < $1.name }
        }
        reachabilityResults = items
    }

    private nonisolated func probeService(name: String, urlString: String) async -> ReachabilityCheckItem {
        guard let url = URL(string: urlString) else {
            return ReachabilityCheckItem(name: name, urlString: urlString, statusCode: nil, latencyMs: nil, isReachable: false)
        }
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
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

    private final class NQSessionRegistry: @unchecked Sendable {
        private let lock = NSLock()
        private var sessions: [URLSession] = []
        private var cancelled = false

        func register(_ session: URLSession) {
            var shouldCancelNow = false
            lock.lock()
            if cancelled {
                shouldCancelNow = true
            } else {
                sessions.append(session)
            }
            lock.unlock()
            if shouldCancelNow {
                session.invalidateAndCancel()
            }
        }

        func cancelAll() {
            lock.lock()
            cancelled = true
            let list = sessions
            sessions.removeAll()
            lock.unlock()
            for session in list {
                session.invalidateAndCancel()
            }
        }
    }

    private final class NQLoadStreamDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, @unchecked Sendable {
        private let lock = NSLock()
        private var nextOpID: Int = 1
        private var downloadBytes: Int64 = 0
        private var uploadBytes: Int64 = 0
        private var activeTasks: [Int: URLSessionTask] = [:]
        private var activeContinuations: [Int: CheckedContinuation<Void, Never>] = [:]
        private var taskIDToOpID: [Int: Int] = [:]
        private var cancelledOpIDs: Set<Int> = []
        private var cancelled = false

        func snapshotBytes() -> (download: Int64, upload: Int64) {
            lock.lock()
            let result = (downloadBytes, uploadBytes)
            lock.unlock()
            return result
        }

        private func allocateOperationID() -> Int {
            lock.lock()
            let id = nextOpID
            nextOpID &+= 1
            lock.unlock()
            return id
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
            lock.lock()
            if cancelled || cancelledOpIDs.remove(opID) != nil || Task.isCancelled {
                lock.unlock()
                continuation.resume()
                return
            }
            let task = makeTask()
            activeTasks[opID] = task
            activeContinuations[opID] = continuation
            taskIDToOpID[task.taskIdentifier] = opID
            lock.unlock()
            task.resume()
        }

        private func cancelOperation(_ opID: Int) {
            lock.lock()
            let task = activeTasks.removeValue(forKey: opID)
            let cont = activeContinuations.removeValue(forKey: opID)
            if let task {
                taskIDToOpID.removeValue(forKey: task.taskIdentifier)
            } else if cont == nil && !cancelled {
                cancelledOpIDs.insert(opID)
            }
            lock.unlock()
            task?.cancel()
            cont?.resume()
        }

        func cancelAll() {
            lock.lock()
            cancelled = true
            let tasks = Array(activeTasks.values)
            let pending = Array(activeContinuations.values)
            activeTasks.removeAll()
            activeContinuations.removeAll()
            taskIDToOpID.removeAll()
            cancelledOpIDs.removeAll()
            lock.unlock()
            for task in tasks {
                task.cancel()
            }
            for cont in pending {
                cont.resume()
            }
        }

        func urlSession(
            _: URLSession,
            dataTask _: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            if let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) {
                completionHandler(.allow)
            } else {
                completionHandler(.cancel)
            }
        }

        func urlSession(_: URLSession, dataTask _: URLSessionDataTask, didReceive data: Data) {
            lock.lock()
            downloadBytes += Int64(data.count)
            lock.unlock()
        }

        func urlSession(
            _: URLSession,
            task _: URLSessionTask,
            didSendBodyData bytesSent: Int64,
            totalBytesSent _: Int64,
            totalBytesExpectedToSend _: Int64
        ) {
            guard bytesSent > 0 else { return }
            lock.lock()
            uploadBytes += bytesSent
            lock.unlock()
        }

        func urlSession(_: URLSession, task: URLSessionTask, didCompleteWithError _: Error?) {
            lock.lock()
            let cont: CheckedContinuation<Void, Never>?
            if let opID = taskIDToOpID.removeValue(forKey: task.taskIdentifier) {
                activeTasks.removeValue(forKey: opID)
                cont = activeContinuations.removeValue(forKey: opID)
            } else {
                cont = nil
            }
            lock.unlock()
            cont?.resume()
        }
    }

    private final class NQProbeBox: @unchecked Sendable {
        private let lock = NSLock()
        private var samplesMs: [Double] = []

        func append(_ rttMs: Double) {
            lock.lock()
            samplesMs.append(rttMs)
            lock.unlock()
        }

        func computeMetrics() -> (rpm: Int32, accuracy: Int32, count: Int) {
            lock.lock()
            let copy = samplesMs
            lock.unlock()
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

    nonisolated private static func fetchNQEndpoints(
        configURLString: String,
        http3: Bool,
        registry: NQSessionRegistry
    ) async throws -> NQResolvedEndpoints {
        let fallbackSmall = URL(string: "https://mensura.cdn-apple.com/api/v1/gm/small")!
        let fallbackLarge = URL(string: "https://mensura.cdn-apple.com/api/v1/gm/large")!
        let fallbackUpload = URL(string: "https://mensura.cdn-apple.com/api/v1/gm/slurp")!

        guard let configURL = URL(string: configURLString) else {
            return NQResolvedEndpoints(smallURL: fallbackSmall, largeURL: fallbackLarge, uploadURL: fallbackUpload)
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
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: configURL, timeoutInterval: 6)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.assumesHTTP3Capable = http3

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
                if configURLString == defaultNQConfigURL {
                    return NQResolvedEndpoints(smallURL: fallbackSmall, largeURL: fallbackLarge, uploadURL: fallbackUpload)
                }
                throw NSError(domain: "NetworkQuality", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "Network Quality config server returned HTTP \((response as? HTTPURLResponse)?.statusCode ?? -1).",
                ])
            }
            let decoded = try JSONDecoder().decode(NQConfigPayload.self, from: data)
            let small = decoded.urls?.smallHTTPSDownloadURL.flatMap(URL.init(string:)) ?? fallbackSmall
            let large = decoded.urls?.largeHTTPSDownloadURL.flatMap(URL.init(string:)) ?? fallbackLarge
            let upload = decoded.urls?.httpsUploadURL.flatMap(URL.init(string:)) ?? fallbackUpload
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
        defer { session.finishTasksAndInvalidate() }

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
                // Brief 200ms ramp-up so load streams engage before sampling loaded RTT.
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

        loadDelegate.cancelAll()
        loadSession.invalidateAndCancel()
        probeSession.invalidateAndCancel()

        let finalElapsed = max(0.2, CFAbsoluteTimeGetCurrent() - startTime)
        let finalBytes = loadDelegate.snapshotBytes()
        let finalDownloadMbps = (Double(finalBytes.download) * 8.0) / finalElapsed / 1_000_000.0
        let finalUploadMbps = (Double(finalBytes.upload) * 8.0) / finalElapsed / 1_000_000.0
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
            // Fall through to standalone LibXrayRunSTUNTest if IPC is unavailable.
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

    private final class SpeedDownloadDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let lock = NSLock()
        private let requestStart: CFAbsoluteTime
        private let maxDuration: TimeInterval
        private let adaptiveMinBytes: Int64
        private let adaptiveMinDuration: TimeInterval
        private let onProgress: @Sendable (Int?, Double, Double) -> Void
        private var firstByteAt: CFAbsoluteTime?
        private var lastUIUpdate: CFAbsoluteTime
        private var receivedBytes: Int64 = 0
        private var stoppedByCap = false
        private var finished = false
        private var continuation: CheckedContinuation<DownloadOutcome, Error>?
        private var task: URLSessionDataTask?

        init(
            maxDuration: TimeInterval = 8.0,
            adaptiveMinBytes: Int64 = 5 * 1024 * 1024,
            adaptiveMinDuration: TimeInterval = 3.0,
            onProgress: @escaping @Sendable (Int?, Double, Double) -> Void
        ) {
            let now = CFAbsoluteTimeGetCurrent()
            self.requestStart = now
            self.lastUIUpdate = now
            self.maxDuration = maxDuration
            self.adaptiveMinBytes = adaptiveMinBytes
            self.adaptiveMinDuration = adaptiveMinDuration
            self.onProgress = onProgress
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
            lock.lock()
            if finished || Task.isCancelled {
                finished = true
                lock.unlock()
                cont.resume(throwing: CancellationError())
                return
            }
            self.continuation = cont
            var request = URLRequest(url: url, timeoutInterval: 10)
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            let dataTask = session.dataTask(with: request)
            self.task = dataTask
            lock.unlock()
            dataTask.resume()
        }

        func cancel() {
            lock.lock()
            let t = task
            lock.unlock()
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
            var emitTTFB: Int?
            var emitMbps: Double?
            var emitProgress: Double?
            var shouldStop = false
            var outcome: DownloadOutcome?

            lock.lock()
            if finished {
                lock.unlock()
                return
            }
            if firstByteAt == nil {
                firstByteAt = now
                emitTTFB = max(1, Int((now - requestStart) * 1000))
            }
            receivedBytes += Int64(data.count)
            let start = firstByteAt ?? requestStart
            let elapsed = now - start
            let reachedAdaptiveTarget = receivedBytes >= adaptiveMinBytes && elapsed >= adaptiveMinDuration
            if elapsed >= maxDuration || reachedAdaptiveTarget {
                stoppedByCap = true
                shouldStop = true
                let ttfbSnapshot = firstByteAt.map { max(1, Int(($0 - requestStart) * 1000)) }
                outcome = DownloadOutcome(
                    receivedBytes: receivedBytes,
                    elapsedSeconds: max(0.05, elapsed),
                    ttfbMs: ttfbSnapshot
                )
            } else if now - lastUIUpdate >= 0.2, elapsed > 0.05 {
                lastUIUpdate = now
                emitMbps = (Double(receivedBytes) * 8.0) / elapsed / 1_000_000.0
                let bytesFraction = Double(receivedBytes) / Double(10 * 1024 * 1024)
                let timeFraction = elapsed / maxDuration
                emitProgress = min(0.75, max(bytesFraction, timeFraction) * 0.75)
            }
            lock.unlock()

            if let mbps = emitMbps, let progress = emitProgress {
                onProgress(emitTTFB, mbps, progress)
            } else if let ttfb = emitTTFB {
                onProgress(ttfb, 0, 0.02)
            }
            if shouldStop, let outcome {
                dataTask.cancel()
                finish(.success(outcome))
            }
        }

        func urlSession(_: URLSession, task _: URLSessionTask, didCompleteWithError error: Error?) {
            lock.lock()
            let wasStoppedByCap = stoppedByCap
            let bytes = receivedBytes
            let start = firstByteAt ?? requestStart
            let ttfb = firstByteAt.map { max(1, Int(($0 - requestStart) * 1000)) }
            lock.unlock()

            if let error {
                if wasStoppedByCap {
                    let elapsed = max(0.05, CFAbsoluteTimeGetCurrent() - start)
                    finish(.success(DownloadOutcome(receivedBytes: bytes, elapsedSeconds: elapsed, ttfbMs: ttfb)))
                } else {
                    finish(.failure(error))
                }
                return
            }
            let elapsed = max(0.05, CFAbsoluteTimeGetCurrent() - start)
            finish(.success(DownloadOutcome(receivedBytes: bytes, elapsedSeconds: elapsed, ttfbMs: ttfb)))
        }

        private func finish(_ result: Result<DownloadOutcome, Error>) {
            lock.lock()
            guard !finished, let cont = continuation else {
                lock.unlock()
                return
            }
            finished = true
            continuation = nil
            task = nil
            lock.unlock()
            cont.resume(with: result)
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
                let upSession = self.makeEphemeralSession(timeout: 12)
                defer { upSession.finishTasksAndInvalidate() }

                var upReq = URLRequest(url: upURL, timeoutInterval: 12)
                upReq.httpMethod = endpoint.method
                upReq.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                upReq.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
                upReq.httpBody = payload

                let upStart = CFAbsoluteTimeGetCurrent()
                do {
                    let (_, upResp) = try await upSession.data(for: upReq)
                    guard self.quickSpeedToken == token, !Task.isCancelled else { return }
                    guard let upHTTP = upResp as? HTTPURLResponse else {
                        lastUploadError = "\(upURL.host ?? "Upload server") returned an invalid response."
                        continue
                    }
                    guard (200...299).contains(upHTTP.statusCode) else {
                        lastUploadError = "\(upURL.host ?? "Upload server") returned HTTP \(upHTTP.statusCode)."
                        continue
                    }
                    let upElapsed = max(0.05, CFAbsoluteTimeGetCurrent() - upStart)
                    self.quickUploadMbps = (Double(payload.count) * 8.0) / upElapsed / 1_000_000.0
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

    func cancelQuickSpeedTest() {
        quickSpeedToken &+= 1
        quickSpeedTask?.cancel()
        quickSpeedTask = nil
        isRunningQuickSpeed = false
    }
}
