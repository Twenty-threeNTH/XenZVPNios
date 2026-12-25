import Foundation
import Libbox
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
    // MARK: - Leak Test & Reachability State
    @Published private(set) var isRunningLeakTest = false
    @Published private(set) var leakResult: LeakTestResult?
    @Published private(set) var isCheckingReachability = false
    @Published private(set) var reachabilityResults: [ReachabilityCheckItem] = []

    // MARK: - Libbox Apple-style Network Quality Test (RPM)
    static let defaultNQConfigURL = LibboxNetworkQualityDefaultConfigURL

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

    private var nqStandaloneTest: LibboxNetworkQualityTest?
    private var nqSession: LibboxNetworkQualityTestSession?
    private var nqRunToken: UInt64 = 0
    private var nqFallbackAttempted = false
    private var activeNQConfigURL: String = NetworkDiagnosticsService.defaultNQConfigURL
    private var activeNQSerial = false
    private var activeNQHTTP3 = false
    private var activeNQMaxRuntime: Int32 = 20

    // MARK: - Libbox STUN / NAT Type Test
    @Published var stunServer: String = LibboxSTUNDefaultServer
    @Published private(set) var isRunningSTUN = false
    @Published private(set) var stunPhase: Int32 = -1
    @Published private(set) var stunExternalAddr: String?
    @Published private(set) var stunLatencyMs: Int32 = 0
    @Published private(set) var stunNATMapping: String?
    @Published private(set) var stunNATFiltering: String?
    @Published private(set) var stunNATTypeSupported = false
    @Published private(set) var stunError: String?

    private var stunStandaloneTest: LibboxSTUNTest?
    private var stunSession: LibboxSTUNTestSession?
    private var stunRunToken: UInt64 = 0

    // MARK: - Quick Cloudflare Fallback Speed Test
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
        case LibboxNetworkQualityPhaseIdle: return "Measuring idle latency…"
        case LibboxNetworkQualityPhaseDownload: return "Testing download capacity & RPM…"
        case LibboxNetworkQualityPhaseUpload: return "Testing upload capacity & RPM…"
        case LibboxNetworkQualityPhaseDone: return "Complete"
        default: return "Ready"
        }
    }

    var stunPhaseLabel: String {
        switch stunPhase {
        case LibboxSTUNPhaseBinding: return "Checking external UDP address…"
        case LibboxSTUNPhaseNATMapping: return "Detecting NAT mapping behavior…"
        case LibboxSTUNPhaseNATFiltering: return "Detecting NAT filtering behavior…"
        case LibboxSTUNPhaseDone: return "Complete"
        default: return "Ready"
        }
    }

    static func accuracyLabel(_ value: Int32) -> String {
        switch value {
        case LibboxNetworkQualityAccuracyHigh: return "High"
        case LibboxNetworkQualityAccuracyMedium: return "Medium"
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
        if lower.hasPrefix("https://") || lower.hasPrefix("doh://") { return "DoH (HTTPS)" }
        if lower.hasPrefix("h3://") { return "DoH3 (HTTP/3)" }
        if lower.hasPrefix("tls://") || lower.hasPrefix("dot://") { return "DoT (TLS)" }
        if lower.hasPrefix("quic://") || lower.hasPrefix("doq://") { return "DoQ (QUIC)" }
        if lower.hasPrefix("tcp://") { return "DNS over TCP" }
        if lower.hasPrefix("udp://") { return "DNS over UDP" }
        if lower == "local" { return "System DNS" }
        return "UDP / DoH Default"
    }

    private func makeEphemeralSession(timeout: TimeInterval = 7) -> URLSession {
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

    // MARK: - Libbox Apple-style Network Quality Test (RPM)

    private struct UncheckedBox<T>: @unchecked Sendable {
        let value: T
    }

    func startNetworkQualityTest(vpnConnected: Bool, outboundTag: String = "proxy") {
        cancelNetworkQualityTest()
        nqRunToken &+= 1
        let token = nqRunToken
        isRunningNQ = true
        nqPhase = 0
        nqDownloadMbps = 0
        nqUploadMbps = 0
        nqDownloadRPM = 0
        nqUploadRPM = 0
        nqIdleLatencyMs = 0
        nqDownloadAccuracy = 0
        nqUploadAccuracy = 0
        nqError = nil

        let configURL = SingBoxConfigGenerator.validatedHTTPURL(nqConfigURL, fallback: Self.defaultNQConfigURL)
        let serial = nqSerial
        let http3 = nqHTTP3
        let maxRuntime = max(10, min(60, nqMaxRuntimeSeconds))
        nqFallbackAttempted = !vpnConnected
        activeNQConfigURL = configURL
        activeNQSerial = serial
        activeNQHTTP3 = http3
        activeNQMaxRuntime = maxRuntime
        let handler = NQHandler(owner: self, token: token)

        if vpnConnected {
            Task.detached(priority: .userInitiated) { [weak self] in
                guard let standalone = LibboxNewStandaloneCommandClient() else {
                    await self?.handleNQStartupFailure("Failed to create tunnel command client.", token: token)
                    return
                }
                do {
                    let session = try standalone.startNetworkQualityTest(
                        configURL,
                        outboundTag: outboundTag,
                        serial: serial,
                        maxRuntimeSeconds: maxRuntime,
                        http3: http3,
                        handler: handler
                    )
                    let boxed = UncheckedBox<LibboxNetworkQualityTestSession?>(value: session)
                    await self?.storeNQSession(boxed, token: token)
                } catch {
                    try? standalone.disconnect()
                    await self?.handleNQStartupFailure(error.localizedDescription, token: token)
                }
            }
        } else {
            startStandaloneNQTest(
                configURL: configURL,
                serial: serial,
                maxRuntime: maxRuntime,
                http3: http3,
                token: token
            )
        }
    }

    private func startStandaloneNQTest(
        configURL: String,
        serial: Bool,
        maxRuntime: Int32,
        http3: Bool,
        token: UInt64
    ) {
        guard let test = LibboxNewNetworkQualityTest() else {
            finishNQError("Network quality test is unavailable.", token: token)
            return
        }
        let handler = NQHandler(owner: self, token: token)
        nqStandaloneTest = test
        test.start(configURL, serial: serial, maxRuntimeSeconds: maxRuntime, http3: http3, handler: handler)
    }

    private func handleNQStartupFailure(_ message: String, token: UInt64) {
        guard nqRunToken == token else { return }
        if nqPhase <= 0 && !nqFallbackAttempted {
            nqFallbackAttempted = true
            nqSession = nil
            startStandaloneNQTest(
                configURL: activeNQConfigURL,
                serial: activeNQSerial,
                maxRuntime: activeNQMaxRuntime,
                http3: activeNQHTTP3,
                token: token
            )
            return
        }
        finishNQError(message, token: token)
    }

    func cancelNetworkQualityTest() {
        nqRunToken &+= 1
        let test = nqStandaloneTest
        nqStandaloneTest = nil
        let session = nqSession
        nqSession = nil
        isRunningNQ = false
        test?.cancel()
        if let session {
            let boxed = UncheckedBox(value: session)
            Task.detached(priority: .utility) {
                try? boxed.value.close()
            }
        }
    }

    private func storeNQSession(_ boxed: UncheckedBox<LibboxNetworkQualityTestSession?>, token: UInt64) {
        guard nqRunToken == token, isRunningNQ else {
            if boxed.value != nil {
                Task.detached(priority: .utility) {
                    try? boxed.value?.close()
                }
            }
            return
        }
        nqSession = boxed.value
    }

    private func finishNQError(_ message: String, token: UInt64) {
        guard nqRunToken == token else { return }
        nqError = message
        isRunningNQ = false
        nqStandaloneTest = nil
        nqSession = nil
    }

    private final class NQHandler: NSObject, LibboxNetworkQualityTestHandlerProtocol, @unchecked Sendable {
        weak var owner: NetworkDiagnosticsService?
        let token: UInt64

        init(owner: NetworkDiagnosticsService, token: UInt64) {
            self.owner = owner
            self.token = token
        }

        func onProgress(_ progress: LibboxNetworkQualityProgress?) {
            guard let progress else { return }
            let phase = progress.phase
            let down = progress.downloadCapacity
            let up = progress.uploadCapacity
            let downRPM = progress.downloadRPM
            let upRPM = progress.uploadRPM
            let idle = progress.idleLatencyMs
            let downAcc = progress.downloadCapacityAccuracy
            let upAcc = progress.uploadCapacityAccuracy
            Task { @MainActor [weak owner, token] in
                guard let owner, owner.nqRunToken == token else { return }
                owner.nqPhase = phase
                owner.nqDownloadMbps = Double(max(0, down)) / 1_000_000.0
                owner.nqUploadMbps = Double(max(0, up)) / 1_000_000.0
                owner.nqDownloadRPM = downRPM
                owner.nqUploadRPM = upRPM
                owner.nqIdleLatencyMs = idle
                owner.nqDownloadAccuracy = downAcc
                owner.nqUploadAccuracy = upAcc
            }
        }

        func onResult(_ result: LibboxNetworkQualityResult?) {
            guard let result else { return }
            let down = result.downloadCapacity
            let up = result.uploadCapacity
            let downRPM = result.downloadRPM
            let upRPM = result.uploadRPM
            let idle = result.idleLatencyMs
            let downAcc = result.downloadCapacityAccuracy
            let upAcc = result.uploadCapacityAccuracy
            Task { @MainActor [weak owner, token] in
                guard let owner, owner.nqRunToken == token else { return }
                owner.nqPhase = 3
                owner.nqDownloadMbps = Double(max(0, down)) / 1_000_000.0
                owner.nqUploadMbps = Double(max(0, up)) / 1_000_000.0
                owner.nqDownloadRPM = downRPM
                owner.nqUploadRPM = upRPM
                owner.nqIdleLatencyMs = idle
                owner.nqDownloadAccuracy = downAcc
                owner.nqUploadAccuracy = upAcc
                owner.isRunningNQ = false
                owner.nqStandaloneTest = nil
                owner.nqSession = nil
            }
        }

        func onError(_ message: String?) {
            let text = message ?? "Network quality test failed."
            Task { @MainActor [weak owner, token] in
                owner?.handleNQStartupFailure(text, token: token)
            }
        }
    }

    // MARK: - Libbox STUN / NAT Type Test

    func startSTUNTest(vpnConnected: Bool, outboundTag: String = "proxy") {
        cancelSTUNTest()
        stunRunToken &+= 1
        let token = stunRunToken
        isRunningSTUN = true
        stunPhase = LibboxSTUNPhaseBinding
        stunExternalAddr = nil
        stunLatencyMs = 0
        stunNATMapping = nil
        stunNATFiltering = nil
        stunNATTypeSupported = false
        stunError = nil

        let trimmed = stunServer.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetServer = trimmed.isEmpty ? LibboxSTUNDefaultServer : trimmed
        let handler = STUNHandler(owner: self, token: token)

        if vpnConnected {
            Task.detached(priority: .userInitiated) { [weak self] in
                guard let standalone = LibboxNewStandaloneCommandClient() else {
                    await self?.finishSTUNError("Failed to create tunnel command client.", token: token)
                    return
                }
                do {
                    let session = try standalone.startSTUNTest(targetServer, outboundTag: outboundTag, handler: handler)
                    let boxed = UncheckedBox<LibboxSTUNTestSession?>(value: session)
                    await self?.storeSTUNSession(boxed, token: token)
                } catch {
                    try? standalone.disconnect()
                    await self?.finishSTUNError(error.localizedDescription, token: token)
                }
            }
        } else {
            guard let test = LibboxNewSTUNTest() else {
                finishSTUNError("STUN test is unavailable.", token: token)
                return
            }
            stunStandaloneTest = test
            test.start(targetServer, handler: handler)
        }
    }

    func cancelSTUNTest() {
        stunRunToken &+= 1
        let test = stunStandaloneTest
        stunStandaloneTest = nil
        let session = stunSession
        stunSession = nil
        isRunningSTUN = false
        test?.cancel()
        if let session {
            let boxed = UncheckedBox(value: session)
            Task.detached(priority: .utility) {
                try? boxed.value.close()
            }
        }
    }

    private func storeSTUNSession(_ boxed: UncheckedBox<LibboxSTUNTestSession?>, token: UInt64) {
        guard stunRunToken == token, isRunningSTUN else {
            if boxed.value != nil {
                Task.detached(priority: .utility) {
                    try? boxed.value?.close()
                }
            }
            return
        }
        stunSession = boxed.value
    }

    private func finishSTUNError(_ message: String, token: UInt64) {
        guard stunRunToken == token else { return }
        stunError = message
        isRunningSTUN = false
        stunStandaloneTest = nil
        stunSession = nil
    }

    private final class STUNHandler: NSObject, LibboxSTUNTestHandlerProtocol, @unchecked Sendable {
        weak var owner: NetworkDiagnosticsService?
        let token: UInt64

        init(owner: NetworkDiagnosticsService, token: UInt64) {
            self.owner = owner
            self.token = token
        }

        func onProgress(_ progress: LibboxSTUNTestProgress?) {
            guard let progress else { return }
            let phase = progress.phase
            let addr = progress.externalAddr
            let latency = progress.latencyMs
            let mapping = progress.natMapping
            let filtering = progress.natFiltering
            Task { @MainActor [weak owner, token] in
                guard let owner, owner.stunRunToken == token else { return }
                owner.stunPhase = phase
                if !addr.isEmpty { owner.stunExternalAddr = addr }
                if latency > 0 { owner.stunLatencyMs = latency }
                if mapping > 0 { owner.stunNATMapping = LibboxFormatNATMapping(mapping) }
                if filtering > 0 { owner.stunNATFiltering = LibboxFormatNATFiltering(filtering) }
            }
        }

        func onResult(_ result: LibboxSTUNTestResult?) {
            guard let result else { return }
            let addr = result.externalAddr
            let latency = result.latencyMs
            let mapping = result.natMapping
            let filtering = result.natFiltering
            let supported = result.natTypeSupported
            Task { @MainActor [weak owner, token] in
                guard let owner, owner.stunRunToken == token else { return }
                owner.stunPhase = LibboxSTUNPhaseDone
                owner.stunExternalAddr = addr.isEmpty ? nil : addr
                owner.stunLatencyMs = latency
                owner.stunNATTypeSupported = supported
                if supported {
                    owner.stunNATMapping = LibboxFormatNATMapping(mapping)
                    owner.stunNATFiltering = LibboxFormatNATFiltering(filtering)
                }
                owner.isRunningSTUN = false
                owner.stunStandaloneTest = nil
                owner.stunSession = nil
            }
        }

        func onError(_ message: String?) {
            let text = message ?? "STUN test failed."
            Task { @MainActor [weak owner, token] in
                owner?.finishSTUNError(text, token: token)
            }
        }
    }

    // MARK: - Quick Cloudflare Speed Test Fallback (Chunked Delegate)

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
            } onCancel: {
                self.cancel()
            }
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
                    // Reset partial display metrics before trying next mirror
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
