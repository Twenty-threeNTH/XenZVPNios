import Foundation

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

extension NetworkDiagnosticsService {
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

            let order = ["chatgpt", "claude", "gemini", "netflix", "youtube", "tiktok", "disneyplus", "iptype"]
            let results = await withTaskGroup(of: UnlockCheckItem.self) { group in
                group.addTask { await Self.probeChatGPTUnlock() }
                group.addTask { await Self.probeClaudeUnlock() }
                group.addTask { await Self.probeGeminiUnlock() }
                group.addTask { await Self.probeNetflixUnlock() }
                group.addTask { await Self.probeYouTubeUnlock() }
                group.addTask { await Self.probeTikTokUnlock() }
                group.addTask { await Self.probeDisneyPlusUnlock() }
                group.addTask { await Self.probeIPClassification() }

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
        await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
    }

    nonisolated private static func fetchUnlockProbe(
        urlString: String,
        timeout: TimeInterval = 7
    ) async -> (statusCode: Int, finalURL: URL?, body: String, headers: [String: String], latencyMs: Int)? {
        guard let url = URL(string: urlString) else { return nil }
        let session = makeUnlockSession(timeout: timeout)
        defer { session.invalidateAndCancel() }

        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.assumesHTTP3Capable = false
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

    nonisolated static func probeChatGPTUnlock() async -> UnlockCheckItem {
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

    nonisolated static func probeClaudeUnlock() async -> UnlockCheckItem {
        guard let resp = await fetchUnlockProbe(urlString: "https://claude.ai/login", timeout: 7) else {
            return UnlockCheckItem(
                id: "claude",
                name: "Claude",
                category: "AI",
                status: .unknown,
                region: nil,
                detail: "Connection timed out",
                latencyMs: nil
            )
        }

        let lower = resp.body.lowercased()
        let finalPath = resp.finalURL?.path.lowercased() ?? ""
        if finalPath.contains("app-unavailable")
            || lower.contains("app unavailable")
            || lower.contains("not available in your country")
        {
            return UnlockCheckItem(
                id: "claude",
                name: "Claude",
                category: "AI",
                status: .regionLocked,
                region: nil,
                detail: "Region not supported",
                latencyMs: resp.latencyMs
            )
        }
        if resp.statusCode == 403 || resp.statusCode == 451 {
            return UnlockCheckItem(
                id: "claude",
                name: "Claude",
                category: "AI",
                status: .blocked,
                region: nil,
                detail: "Blocked (HTTP \(resp.statusCode))",
                latencyMs: resp.latencyMs
            )
        }
        if (200...299).contains(resp.statusCode) {
            return UnlockCheckItem(
                id: "claude",
                name: "Claude",
                category: "AI",
                status: .unlocked,
                region: nil,
                detail: "Available (HTTP \(resp.statusCode))",
                latencyMs: resp.latencyMs
            )
        }
        return UnlockCheckItem(
            id: "claude",
            name: "Claude",
            category: "AI",
            status: .unknown,
            region: nil,
            detail: "HTTP \(resp.statusCode)",
            latencyMs: resp.latencyMs
        )
    }

    nonisolated static func probeGeminiUnlock() async -> UnlockCheckItem {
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

    nonisolated static func probeNetflixUnlock() async -> UnlockCheckItem {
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

    nonisolated static func probeDisneyPlusUnlock() async -> UnlockCheckItem {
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

    nonisolated static func probeIPClassification() async -> UnlockCheckItem {
        if let resp = await fetchUnlockProbe(urlString: "https://api.ipapi.is/", timeout: 6),
           (200...299).contains(resp.statusCode),
           let data = resp.body.data(using: .utf8),
           let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
           (json["is_bogon"] as? Bool) != true,
           let ip = Self.trimmedNonEmpty(json["ip"]),
           Self.isValidExitIP(ip)
        {
            let rawIsDatacenter = json["is_datacenter"] as? Bool
            let rawIsHosting = json["is_hosting"] as? Bool
            let isDatacenterFlag = rawIsDatacenter == true
            let isHostingFlag = rawIsHosting == true
            let asnDict = json["asn"] as? [String: Any]
            let asnType = Self.trimmedNonEmpty(asnDict?["type"])?.lowercased()
            let asnOrg = Self.trimmedNonEmpty(asnDict?["org"]) ?? Self.trimmedNonEmpty(json["asn"])
            let companyDict = json["company"] as? [String: Any]
            let companyType = Self.trimmedNonEmpty(companyDict?["type"])?.lowercased()
            let companyName = Self.trimmedNonEmpty(companyDict?["name"])
            let combined = [asnOrg, companyName].compactMap { $0 }.joined(separator: " ")

            let hasExplicitType = (rawIsDatacenter != nil)
                || (rawIsHosting != nil)
                || asnType != nil
                || companyType != nil
                || !combined.isEmpty
            if hasExplicitType {
                let isResidential: Bool
                if isDatacenterFlag || isHostingFlag || asnType == "hosting" || companyType == "hosting" {
                    isResidential = false
                } else if asnType == "isp" || asnType == "residential" || companyType == "isp" || companyType == "residential" {
                    isResidential = true
                } else {
                    isResidential = !isDatacenterKeywordMatch(combined)
                }
                let providerLabel = asnOrg ?? companyName ?? ip
                return UnlockCheckItem(
                    id: "iptype",
                    name: "IP Type",
                    category: "IP",
                    status: .unlocked,
                    region: isResidential ? "Res" : "DC",
                    detail: isResidential ? "Residential • \(providerLabel)" : "Datacenter • \(providerLabel)",
                    latencyMs: resp.latencyMs
                )
            }
        }

        if Task.isCancelled {
            return UnlockCheckItem(
                id: "iptype",
                name: "IP Type",
                category: "IP",
                status: .unknown,
                region: nil,
                detail: "Cancelled",
                latencyMs: nil
            )
        }

        if let resp = await fetchUnlockProbe(urlString: "https://ipinfo.io/json", timeout: 6),
           (200...299).contains(resp.statusCode),
           let data = resp.body.data(using: .utf8),
           let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
           let ip = Self.trimmedNonEmpty(json["ip"]),
           Self.isValidExitIP(ip),
           let org = Self.trimmedNonEmpty(json["org"])
        {
            let isResidential = !isDatacenterKeywordMatch(org)
            return UnlockCheckItem(
                id: "iptype",
                name: "IP Type",
                category: "IP",
                status: .unlocked,
                region: isResidential ? "Res" : "DC",
                detail: isResidential ? "Residential • \(org)" : "Datacenter • \(org)",
                latencyMs: resp.latencyMs
            )
        }

        if Task.isCancelled {
            return UnlockCheckItem(
                id: "iptype",
                name: "IP Type",
                category: "IP",
                status: .unknown,
                region: nil,
                detail: "Cancelled",
                latencyMs: nil
            )
        }

        if let resp = await fetchUnlockProbe(urlString: "https://ipwho.is/", timeout: 6),
           (200...299).contains(resp.statusCode),
           let data = resp.body.data(using: .utf8),
           let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
           (json["success"] as? Bool) != false,
           let ip = Self.trimmedNonEmpty(json["ip"]),
           Self.isValidExitIP(ip)
        {
            let conn = json["connection"] as? [String: Any]
            let isp = Self.trimmedNonEmpty(conn?["isp"])
            let org = Self.trimmedNonEmpty(conn?["org"])
            let domain = Self.trimmedNonEmpty(conn?["domain"])
            let combined = [isp, org, domain].compactMap { $0 }.joined(separator: " ")
            if !combined.isEmpty {
                let providerLabel = isp ?? org ?? domain ?? ip
                let isResidential = !isDatacenterKeywordMatch(combined)
                return UnlockCheckItem(
                    id: "iptype",
                    name: "IP Type",
                    category: "IP",
                    status: .unlocked,
                    region: isResidential ? "Res" : "DC",
                    detail: isResidential ? "Residential • \(providerLabel)" : "Datacenter • \(providerLabel)",
                    latencyMs: resp.latencyMs
                )
            }
        }

        return UnlockCheckItem(
            id: "iptype",
            name: "IP Type",
            category: "IP",
            status: .unknown,
            region: nil,
            detail: "IP classification unavailable",
            latencyMs: nil
        )
    }

    nonisolated private static func isDatacenterKeywordMatch(_ text: String) -> Bool {
        let lower = text.lowercased()
        let exactSubstrings = [
            "cloudflare", "amazon", "google", "microsoft", "digitalocean",
            "linode", "vultr", "hetzner", "ovhcloud", "oracle", "datacamp",
            "choopa", "hosting", "datacenter", "data center",
        ]
        if exactSubstrings.contains(where: { lower.contains($0) }) {
            return true
        }
        return firstRegexCapture(pattern: #"\b(aws|ovh|vps|server)\b"#, in: lower) != nil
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
}
