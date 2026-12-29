import Foundation

public enum SubscriptionHeaderParser {
    public static func parse(headers: [AnyHashable: Any]) -> SubscriptionHeaderMetadata {
        var normalized: [String: String] = [:]
        for (key, value) in headers {
            let k = String(describing: key).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let v = String(describing: value).trimmingCharacters(in: .whitespacesAndNewlines)
            normalized[k] = v
        }

        let title = parseProfileTitle(normalized["profile-title"])
            ?? parseContentDispositionFilename(normalized["content-disposition"])
        let userInfo = parseUserInfo(normalized["subscription-userinfo"])
        let updateInterval = parseUpdateInterval(normalized["profile-update-interval"])
        let webPage = nonEmpty(normalized["profile-web-page-url"])
        let support = nonEmpty(normalized["support-url"])
        let fallback = nonEmpty(normalized["fallback-url"]) ?? nonEmpty(normalized["profile-fallback-url"])

        return SubscriptionHeaderMetadata(
            title: title,
            userInfo: userInfo,
            updateIntervalHours: updateInterval,
            webPageURL: webPage,
            supportURL: support,
            fallbackURL: fallback
        )
    }

    public static func parse(headers: [AnyHashable: Any], bodyPayload: String) -> SubscriptionHeaderMetadata {
        parse(headers: headers).merging(body: parseBodyMetadata(from: bodyPayload))
    }

    public static func parseBodyMetadata(from payload: String) -> SubscriptionHeaderMetadata {
        var text = stripBOM(payload).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return SubscriptionHeaderMetadata() }

        // If the subscription body is Base64-encoded, decode it so inline #header lines inside are parsed
        if !text.hasPrefix("#"),
           !text.hasPrefix("{"),
           !text.hasPrefix("["),
           !text.contains("://"),
           !text.contains("proxies:"),
           Base64Helper.looksLikeBase64Payload(text),
           let decoded = Base64Helper.decodeString(text)
        {
            text = stripBOM(decoded)
        }

        var normalized: [String: String] = [:]
        for rawLine in text.components(separatedBy: .newlines) {
            let trimmed = stripBOM(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            guard trimmed.hasPrefix("#") else { continue }

            let withoutHash = trimmed.dropFirst().trimmingCharacters(in: .whitespaces)
            let parts = withoutHash.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { continue }

            let key = parts[0].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard Self.supportedBodyHeaderKeys.contains(key) else { continue }

            if let value = nonEmpty(String(parts[1])), normalized[key] == nil {
                normalized[key] = value
            }
        }

        return SubscriptionHeaderMetadata(
            title: parseProfileTitle(normalized["profile-title"]),
            userInfo: parseUserInfo(normalized["subscription-userinfo"]),
            updateIntervalHours: parseUpdateInterval(normalized["profile-update-interval"]),
            webPageURL: nonEmpty(normalized["profile-web-page-url"]),
            supportURL: nonEmpty(normalized["support-url"]),
            fallbackURL: nonEmpty(normalized["fallback-url"]) ?? nonEmpty(normalized["profile-fallback-url"])
        )
    }

    private static let supportedBodyHeaderKeys: Set<String> = [
        "profile-title",
        "profile-update-interval",
        "subscription-userinfo",
        "support-url",
        "profile-web-page-url",
        "fallback-url",
        "profile-fallback-url",
    ]

    public static func parseUserInfo(_ header: String?) -> SubscriptionUserInfo? {
        guard let header = nonEmpty(header) else { return nil }
        var upload: Int64 = 0
        var download: Int64 = 0
        var total: Int64 = 0
        var expire: Date?
        var foundAny = false

        let parts = header.split(separator: ";")
        for rawPart in parts {
            let pair = rawPart.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { continue }
            let key = pair[0].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let valueStr = pair[1].trimmingCharacters(in: .whitespacesAndNewlines)

            switch key {
            case "upload":
                if let val = Int64(valueStr) {
                    upload = val
                    foundAny = true
                }
            case "download":
                if let val = Int64(valueStr) {
                    download = val
                    foundAny = true
                }
            case "total":
                if let val = Int64(valueStr) {
                    total = val
                    foundAny = true
                }
            case "expire":
                if let val = Double(valueStr), val.isFinite, val > 0 {
                    // Handle millisecond timestamps gracefully and reject absurd overflow dates.
                    let seconds = val > 10_000_000_000 ? val / 1000.0 : val
                    if seconds.isFinite && seconds < 4_102_444_800 { // < year 2100
                        expire = Date(timeIntervalSince1970: seconds)
                        foundAny = true
                    }
                }
            default:
                break
            }
        }

        return foundAny ? SubscriptionUserInfo(upload: upload, download: download, total: total, expire: expire) : nil
    }

    public static func parseProfileTitle(_ header: String?) -> String? {
        guard let header = nonEmpty(header) else { return nil }
        if header.lowercased().hasPrefix("base64:") {
            let encoded = String(header.dropFirst("base64:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            if let decoded = Base64Helper.decodeString(encoded) {
                return nonEmpty(decoded)
            }
        }
        return header.removingPercentEncoding.flatMap(nonEmpty) ?? header
    }

    public static func parseContentDispositionFilename(_ header: String?) -> String? {
        guard let header = nonEmpty(header) else { return nil }
        let parts = header.split(separator: ";")

        // Prefer RFC 5987 filename*=UTF-8''...
        for part in parts {
            let trimmed = part.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().hasPrefix("filename*=") {
                let rawValue = String(trimmed.dropFirst("filename*=".count))
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
                let segments = rawValue.components(separatedBy: "''")
                let encoded = segments.count >= 2 ? segments.dropFirst().joined(separator: "''") : rawValue
                if let decoded = encoded.removingPercentEncoding, let clean = nonEmpty(decoded) {
                    return stripConfigExtension(clean)
                }
            }
        }

        for part in parts {
            let trimmed = part.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().hasPrefix("filename=") {
                let rawValue = String(trimmed.dropFirst("filename=".count))
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\"' "))
                if let clean = nonEmpty(rawValue.removingPercentEncoding ?? rawValue) {
                    return stripConfigExtension(clean)
                }
            }
        }
        return nil
    }

    public static func parseUpdateInterval(_ header: String?) -> Int? {
        guard let header = nonEmpty(header),
              let hours = Int(header),
              hours > 0
        else {
            return nil
        }
        return hours
    }

    private static func stripConfigExtension(_ filename: String) -> String {
        let lower = filename.lowercased()
        for ext in [".yaml", ".yml", ".json", ".conf", ".txt"] {
            if lower.hasSuffix(ext) {
                let stripped = String(filename.dropLast(ext.count))
                return nonEmpty(stripped) ?? filename
            }
        }
        return filename
    }

    private static func stripBOM(_ text: String) -> String {
        var result = text
        while result.hasPrefix("\u{FEFF}") {
            result.removeFirst()
        }
        return result
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}

public extension SubscriptionHeaderMetadata {
    func merging(body: SubscriptionHeaderMetadata) -> SubscriptionHeaderMetadata {
        SubscriptionHeaderMetadata(
            title: title ?? body.title,
            userInfo: userInfo ?? body.userInfo,
            updateIntervalHours: updateIntervalHours ?? body.updateIntervalHours,
            webPageURL: webPageURL ?? body.webPageURL,
            supportURL: supportURL ?? body.supportURL,
            fallbackURL: fallbackURL ?? body.fallbackURL
        )
    }
}
