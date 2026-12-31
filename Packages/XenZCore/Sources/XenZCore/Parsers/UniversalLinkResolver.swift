import Foundation

public enum UniversalLinkTarget: Equatable, Sendable {
    case remoteSubscription(url: String, name: String?)
    case directPayload(payload: String, name: String?)
    case warpImport(endpoint: String?, name: String?, detourTag: String?)
    case unsupported(message: String)
}

public enum UniversalLinkResolver {
    private static let maxUnwrapDepth = 6
    private static let ssrfBlockedMessage = "Blocked unsafe local/loopback subscription link."

    private static let protocolSchemes: [String] = [
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "hy2://",
        "hysteria2://",
        "tuic://",
        "wg://",
        "wireguard://",
        "anytls://",
        "shadowtls://",
        "socks://",
        "socks5://",
        "socks4://",
        "socks4a://",
        "socks5h://",
        "ssh://",
    ]

    private static let clientWrapperSchemes: [String] = [
        "xenzvpn://",
        "xray://",
        "sing-box://",
        "happ://",
        "v2box://",
        "ajk://",
        "hiddify://",
        "v2ray://",
        "v2rayn://",
        "v2rayng://",
        "v2raytun://",
        "clash://",
        "clashmeta://",
        "streisand://",
        "karing://",
        "nekobox://",
        "shadowrocket://",
        "sub://",
    ]

    private static let wrapperTargetKeys: [String] = [
        "url", "sub", "config", "link", "uri", "data", "payload", "node",
    ]

    private static let wrapperNameKeys: [String] = [
        "name", "remark", "remarks", "title", "profile", "label",
    ]

    private static let allWrapperQueryKeys: Set<String> = Set(
        wrapperTargetKeys + wrapperNameKeys + ["detour", "proxy", "chain"]
    )

    private static let lineWrapSchemes: [String] = [
        "http://", "https://", "sub://", "clash://", "v2rayng://",
        "shadowrocket://", "v2box://", "sing-box://", "streisand://",
        "hiddify://", "happ://", "xray://", "vless://", "vmess://",
        "trojan://", "ss://", "hy2://", "hysteria2://", "tuic://",
        "wireguard://", "wg://", "warp://",
    ]

    // MARK: - Public API

    /// Sanitizes pasted or deep-linked input by removing invisible/BOM/bidi scalars everywhere,
    /// normalizing CRLF/CR newlines, unwrapping markdown code fences / standalone markdown links /
    /// matching surrounding quotes & angle brackets, and repairing line-wrapped single URLs.
    public static func sanitizeInput(_ raw: String) -> String {
        var scalars = String.UnicodeScalarView()
        scalars.reserveCapacity(raw.unicodeScalars.count)
        var prevCR = false
        for scalar in raw.unicodeScalars {
            if isInvisibleScalar(scalar) { continue }
            if scalar.value == 0x0D { // \r
                scalars.append("\n")
                prevCR = true
            } else if scalar.value == 0x0A { // \n
                if !prevCR {
                    scalars.append(scalar)
                }
                prevCR = false
            } else {
                scalars.append(scalar)
                prevCR = false
            }
        }
        var current = String(scalars).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !current.isEmpty else { return "" }

        // Unwrap markdown code fence (```[lang]\n...\n```) if the entire payload is fenced
        current = unwrapMarkdownCodeFence(current)

        // Iteratively unwrap matching surrounding quotes/backticks/angle-brackets and standalone markdown link
        for _ in 0..<4 {
            let trimmed = current.trimmingCharacters(in: .whitespacesAndNewlines)
            var next = unwrapStandaloneMarkdownLink(trimmed)
            if next == trimmed {
                next = unwrapSurroundingDelimiter(trimmed)
            }
            next = next.trimmingCharacters(in: .whitespacesAndNewlines)
            if next == current { break }
            current = next
        }

        // Single-URL line-wrap repair
        let nonEmptyLines = current
            .components(separatedBy: "\n")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if nonEmptyLines.count > 1 {
            let firstLower = nonEmptyLines[0].lowercased()
            let startsWithKnownScheme = lineWrapSchemes.contains { firstLower.hasPrefix($0) }
            if startsWithKnownScheme {
                let allContinuationsSafe = nonEmptyLines.dropFirst().allSatisfy { line in
                    if line.contains(" ") || line.contains("\t") { return false }
                    if line.hasPrefix("#") || line.hasPrefix("{") || line.hasPrefix("[") { return false }
                    if hasAnyRecognizedSchemePrefix(line.lowercased()) { return false }
                    if looksLikeYAMLKeyPrefix(line) { return false }
                    return true
                }
                if allContinuationsSafe {
                    current = nonEmptyLines.joined()
                }
            }
        }

        return current.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    internal static func stripInvisibleCharacters(_ text: String) -> String {
        guard text.unicodeScalars.contains(where: isInvisibleScalar) else {
            return text
        }
        var output = String.UnicodeScalarView()
        output.reserveCapacity(text.unicodeScalars.count)
        for scalar in text.unicodeScalars where !isInvisibleScalar(scalar) {
            output.append(scalar)
        }
        return String(output)
    }

    private static func isInvisibleScalar(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0xFEFF, 0x200B, 0x200C, 0x200D, 0x2060,
             0x200E, 0x200F, 0x202A...0x202E, 0x2066...0x2069, 0x00AD:
            return true
        default:
            return false
        }
    }

    private static func unwrapMarkdownCodeFence(_ text: String) -> String {
        guard text.hasPrefix("```"), text.hasSuffix("```"), text.count >= 6 else {
            return text
        }
        let afterOpen = text.dropFirst(3)
        if let firstNewline = afterOpen.firstIndex(of: "\n") {
            let langTag = afterOpen[..<firstNewline].trimmingCharacters(in: .whitespaces)
            let bodyAndClose = afterOpen[afterOpen.index(after: firstNewline)...]
            let withoutClosing = bodyAndClose.dropLast(3)
            let langValid = !langTag.contains("`") && !langTag.contains("://")
            if langValid && !withoutClosing.contains("```") {
                let inner = String(withoutClosing).trimmingCharacters(in: .whitespacesAndNewlines)
                if !inner.isEmpty {
                    return inner
                }
            }
            return text
        }
        let innerRange = afterOpen.dropLast(3)
        if !innerRange.contains("```") {
            let inner = String(innerRange).trimmingCharacters(in: .whitespacesAndNewlines)
            if !inner.isEmpty {
                return inner
            }
        }
        return text
    }

    private static func unwrapStandaloneMarkdownLink(_ text: String) -> String {
        guard text.hasPrefix("["), text.hasSuffix(")") else { return text }
        var bracketDepth = 0
        var closeBracketIdx: String.Index?
        var idx = text.startIndex
        while idx < text.endIndex {
            let ch = text[idx]
            if ch == "[" {
                bracketDepth += 1
            } else if ch == "]" {
                bracketDepth -= 1
                if bracketDepth == 0 {
                    closeBracketIdx = idx
                    break
                }
            }
            idx = text.index(after: idx)
        }
        guard let closeBracketIdx else { return text }
        let openParenIdx = text.index(after: closeBracketIdx)
        guard openParenIdx < text.endIndex, text[openParenIdx] == "(" else { return text }

        var parenDepth = 0
        var closeParenIdx: String.Index?
        var pIdx = openParenIdx
        while pIdx < text.endIndex {
            let ch = text[pIdx]
            if ch == "(" {
                parenDepth += 1
            } else if ch == ")" {
                parenDepth -= 1
                if parenDepth == 0 {
                    closeParenIdx = pIdx
                    break
                }
            }
            pIdx = text.index(after: pIdx)
        }
        guard let closeParenIdx, text.index(after: closeParenIdx) == text.endIndex else {
            return text
        }
        let target = String(text[text.index(after: openParenIdx)..<closeParenIdx])
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty, !target.contains("\n"), target.contains("://") else {
            return text
        }
        return target
    }

    private static func unwrapSurroundingDelimiter(_ text: String) -> String {
        guard text.count >= 2, let first = text.first, let last = text.last else { return text }

        let symmetricPairs: [Character] = ["\"", "'", "`"]
        if symmetricPairs.contains(first) && last == first {
            let inner = text.dropFirst().dropLast()
            if !inner.isEmpty && !inner.contains(first) {
                return String(inner)
            }
            return text
        }

        let asymmetricPairs: [(open: Character, close: Character)] = [
            ("“", "”"),
            ("‘", "’"),
            ("«", "»"),
            ("「", "」"),
            ("『", "』"),
            ("<", ">"),
        ]
        for pair in asymmetricPairs where first == pair.open && last == pair.close {
            if pair.open == "<" {
                let lower = text.lowercased()
                if lower.hasPrefix("<!doctype") || lower.hasPrefix("<html") || lower.hasPrefix("<?xml") {
                    return text
                }
            }
            var depth = 0
            var matchedAtEnd = false
            var idx = text.startIndex
            while idx < text.endIndex {
                let ch = text[idx]
                if ch == pair.open {
                    depth += 1
                } else if ch == pair.close {
                    depth -= 1
                    if depth == 0 {
                        matchedAtEnd = (text.index(after: idx) == text.endIndex)
                        break
                    }
                }
                idx = text.index(after: idx)
            }
            if matchedAtEnd {
                let inner = String(text.dropFirst().dropLast())
                if !inner.isEmpty {
                    return inner
                }
            }
            return text
        }

        return text
    }

    private static func looksLikeYAMLKeyPrefix(_ line: String) -> Bool {
        guard let colonIdx = line.firstIndex(of: ":"), colonIdx > line.startIndex else {
            return false
        }
        let prefix = line[..<colonIdx]
        return prefix.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 0x41 && scalar.value <= 0x5A)
                || (scalar.value >= 0x61 && scalar.value <= 0x7A)
                || (scalar.value >= 0x30 && scalar.value <= 0x39)
                || scalar.value == 0x5F // _
                || scalar.value == 0x2D // -
        }
    }

    public static func resolve(_ raw: String, enforceSSRFGuard: Bool = false) -> UniversalLinkTarget {
        let sanitized = sanitizeInput(raw)
        return resolveInternal(sanitized, explicitName: nil, enforceSSRFGuard: enforceSSRFGuard, depth: 0)
    }

    public static func isBlockedLocalHost(_ url: URL) -> Bool {
        guard var host = url.host?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !host.isEmpty
        else {
            return true
        }

        if host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        if let percentIdx = host.firstIndex(of: "%") {
            host = String(host[..<percentIdx])
        }
        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty else { return true }

        if host == "localhost" || host.hasSuffix(".localhost") {
            return true
        }
        if host == "127.0.0.1" || host.hasPrefix("127.") || host == "0.0.0.0" || host.hasPrefix("169.254.") {
            return true
        }
        if host == "::1" || host == "::" || host.hasPrefix("fe80:") {
            return true
        }

        var ipv4 = in_addr()
        if inet_pton(AF_INET, host, &ipv4) == 1 || inet_aton(host, &ipv4) == 1 {
            let bytes = withUnsafeBytes(of: &ipv4.s_addr) { Array($0) }
            if bytes.count == 4 {
                // 127.0.0.0/8 (loopback), 0.0.0.0/8 (unspecified), 169.254.0.0/16 (link-local)
                if bytes[0] == 127 || bytes[0] == 0 || (bytes[0] == 169 && bytes[1] == 254) {
                    return true
                }
            }
        }
        // Pure-Swift POSIX inet_aton parser: Darwin libc may reject leading-zero octal forms like 0177.0.0.1.
        if let (b0, b1, _, _) = parseLegacyIPv4Bytes(host) {
            if b0 == 127 || b0 == 0 || (b0 == 169 && b1 == 254) {
                return true
            }
        }

        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, host, &ipv6) == 1 {
            let bytes = withUnsafeBytes(of: &ipv6) { Array($0) }
            if bytes.count == 16 {
                let isAllZero = bytes.allSatisfy { $0 == 0 }
                let isLoopback = bytes[0..<15].allSatisfy { $0 == 0 } && bytes[15] == 1
                let isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 // fe80::/10
                if isAllZero || isLoopback || isLinkLocal {
                    return true
                }
                let isV4Mapped = bytes[0..<10].allSatisfy { $0 == 0 }
                    && bytes[10] == 0xFF
                    && bytes[11] == 0xFF
                let isV4Compatible = bytes[0..<12].allSatisfy { $0 == 0 }
                if isV4Mapped || isV4Compatible {
                    if bytes[12] == 127 || bytes[12] == 0 || (bytes[12] == 169 && bytes[13] == 254) {
                        return true
                    }
                }
            }
        }

        return false
    }

    private static func parseLegacyIPv4Bytes(_ host: String) -> (UInt8, UInt8, UInt8, UInt8)? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...4).contains(parts.count) else { return nil }

        var values: [UInt64] = []
        values.reserveCapacity(parts.count)
        for rawPart in parts {
            guard !rawPart.isEmpty else { return nil }
            let part = rawPart.lowercased()
            let parsed: UInt64?
            if part.hasPrefix("0x") {
                let hex = part.dropFirst(2)
                guard !hex.isEmpty, hex.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
                parsed = UInt64(hex, radix: 16)
            } else if part.count > 1 && part.hasPrefix("0") {
                guard part.allSatisfy({ $0 >= "0" && $0 <= "7" }) else { return nil }
                parsed = UInt64(part, radix: 8)
            } else {
                guard part.allSatisfy({ $0.isASCII && $0.isNumber }) else { return nil }
                parsed = UInt64(part, radix: 10)
            }
            guard let val = parsed else { return nil }
            values.append(val)
        }

        switch values.count {
        case 1:
            let a = values[0]
            guard a <= 0xFFFF_FFFF else { return nil }
            return (UInt8((a >> 24) & 0xFF), UInt8((a >> 16) & 0xFF), UInt8((a >> 8) & 0xFF), UInt8(a & 0xFF))
        case 2:
            guard values[0] <= 0xFF, values[1] <= 0x00FF_FFFF else { return nil }
            let b = values[1]
            return (UInt8(values[0]), UInt8((b >> 16) & 0xFF), UInt8((b >> 8) & 0xFF), UInt8(b & 0xFF))
        case 3:
            guard values[0] <= 0xFF, values[1] <= 0xFF, values[2] <= 0xFFFF else { return nil }
            let c = values[2]
            return (UInt8(values[0]), UInt8(values[1]), UInt8((c >> 8) & 0xFF), UInt8(c & 0xFF))
        case 4:
            guard values.allSatisfy({ $0 <= 0xFF }) else { return nil }
            return (UInt8(values[0]), UInt8(values[1]), UInt8(values[2]), UInt8(values[3]))
        default:
            return nil
        }
    }

    public static func decodeWARPReserved(fromClientID base64: String) -> [Int]? {
        let stripped = stripBOM(base64)
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        guard !stripped.isEmpty else { return nil }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
        guard stripped.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            return nil
        }
        guard let data = Base64Helper.decodeData(stripped), data.count == 3 else {
            return nil
        }
        return data.map { Int($0) }
    }

    public static func isEncryptedV2BoxFile(url: URL? = nil, data: Data) -> Bool {
        guard !data.isEmpty else { return false }
        if let url {
            let ext = url.pathExtension.lowercased()
            guard ext == "v2box" else { return false }
        } else {
            // Without a .v2box filename, do not classify arbitrary files as encrypted V2Box exports
            return false
        }

        // Binary data or NUL bytes indicate an encrypted/proprietary .v2box archive
        if data.contains(0) {
            return true
        }
        guard let rawText = String(data: data, encoding: .utf8) else {
            return true
        }
        let cleaned = stripBOM(rawText).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return false }

        if looksLikeSupportedConfigPayload(cleaned) {
            return false
        }
        if let decoded = decodeBase64ConfigCandidate(cleaned),
           looksLikeSupportedConfigPayload(decoded)
        {
            return false
        }
        return true
    }

    // MARK: - Recursive Resolution

    private static func resolveInternal(
        _ raw: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int
    ) -> UniversalLinkTarget {
        guard depth <= maxUnwrapDepth else {
            return .unsupported(message: "Link wrapper nesting exceeded the safety limit.")
        }

        let trimmed = sanitizeInput(raw)
        guard !trimmed.isEmpty else {
            return .unsupported(message: "Input is empty.")
        }

        // OpenVPN config text detection (multi-line or single-line)
        if looksLikeOpenVPNConfig(trimmed) {
            return .unsupported(message: "OpenVPN (.ovpn) configs are not supported by Xray-core. Please import a VLESS, VMess, Trojan, Shadowsocks, Hysteria2, or WireGuard config instead.")
        }

        // Multi-line inputs: JSON, Clash YAML, WireGuard .conf, or mixed URI pastes
        let nonEmptyLines = trimmed
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        if nonEmptyLines.count > 1 {
            return resolveMultiLinePayload(trimmed, explicitName: explicitName, enforceSSRFGuard: enforceSSRFGuard, depth: depth)
        }

        let singleLine = nonEmptyLines.first ?? trimmed
        let lower = singleLine.lowercased()

        // Single-line JSON object or JSON array (Xray JSON, V2Box/Happ JSON array, legacy JSON)
        if singleLine.hasPrefix("{") || singleLine.hasPrefix("[") {
            if isJSONConfigPayload(singleLine) {
                return .directPayload(payload: singleLine, name: explicitName)
            }
        }

        // 1. WARP deep links
        if lower.hasPrefix("warp://") {
            return resolveWARPLink(singleLine, explicitName: explicitName)
        }

        // 2. Happ deep links
        if lower.hasPrefix("happ://") {
            return resolveHappLink(singleLine, explicitName: explicitName, enforceSSRFGuard: enforceSSRFGuard, depth: depth)
        }

        // 3. V2Box deep links
        if lower.hasPrefix("v2box://") {
            return resolveV2BoxLink(singleLine, explicitName: explicitName, enforceSSRFGuard: enforceSSRFGuard, depth: depth)
        }

        // 4. AJK deep links
        if lower.hasPrefix("ajk://") {
            return resolveAJKLink(singleLine, explicitName: explicitName, enforceSSRFGuard: enforceSSRFGuard, depth: depth)
        }

        // 5. Shadowrocket deep links
        if lower.hasPrefix("shadowrocket://") {
            return resolveShadowrocketLink(singleLine, explicitName: explicitName, enforceSSRFGuard: enforceSSRFGuard, depth: depth)
        }

        // 6. sub:// Base64-encoded subscription links
        if lower.hasPrefix("sub://") {
            return resolveSubLink(singleLine, explicitName: explicitName, enforceSSRFGuard: enforceSSRFGuard, depth: depth)
        }

        // 7. All other client wrapper deep links
        for scheme in [
            "xenzvpn://",
            "xray://",
            "sing-box://",
            "hiddify://",
            "v2ray://",
            "v2rayn://",
            "v2rayng://",
            "v2raytun://",
            "clash://",
            "clashmeta://",
            "streisand://",
            "karing://",
            "nekobox://",
        ] {
            if lower.hasPrefix(scheme) {
                return resolveGenericClientWrapper(
                    singleLine,
                    scheme: scheme,
                    explicitName: explicitName,
                    enforceSSRFGuard: enforceSSRFGuard,
                    depth: depth
                )
            }
        }

        // 8. Smart http:// and https://
        if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            return resolveHTTPOrHTTPS(singleLine, explicitName: explicitName, enforceSSRFGuard: enforceSSRFGuard)
        }

        // 9. Direct VPN protocol URIs (including XHTTP/SplitHTTP and mKCP natively supported by Xray-core)
        if hasProtocolSchemePrefix(lower) {
            let (_, fragment) = splitFragment(singleLine)
            let name = explicitName ?? decodeName(fragment)
            return .directPayload(payload: singleLine, name: name)
        }

        // 10. Single-line Base64-wrapped subscription URL or config payload
        if let decoded = decodeBase64ConfigCandidate(singleLine) {
            let decodedTrimmed = stripBOM(decoded).trimmingCharacters(in: .whitespacesAndNewlines)
            if !decodedTrimmed.isEmpty && decodedTrimmed != singleLine {
                let decodedLower = decodedTrimmed.lowercased()
                if !decodedTrimmed.contains("\n") && !decodedTrimmed.contains("\r") {
                    if decodedLower.hasPrefix("http://") || decodedLower.hasPrefix("https://")
                        || decodedLower.hasPrefix("warp://")
                        || hasClientWrapperSchemePrefix(decodedLower)
                    {
                        return resolveInternal(
                            decodedTrimmed,
                            explicitName: explicitName,
                            enforceSSRFGuard: enforceSSRFGuard,
                            depth: depth + 1
                        )
                    }
                }
                if looksLikeOpenVPNConfig(decodedTrimmed) {
                    return .unsupported(message: "OpenVPN (.ovpn) configs are not supported by Xray-core. Please import a VLESS, VMess, Trojan, Shadowsocks, Hysteria2, or WireGuard config instead.")
                }
                if looksLikeSupportedConfigPayload(decodedTrimmed) {
                    return .directPayload(payload: decodedTrimmed, name: explicitName)
                }
            }
        }

        // 11. Messy single-line paste containing an embedded protocol URI or client/http link
        let extractedURIs = URIProtocolParsers.extractCandidateURIs(from: singleLine)
        if !extractedURIs.isEmpty {
            let firstFragment = extractedURIs.count == 1 ? decodeName(splitFragment(extractedURIs[0]).1) : nil
            return .directPayload(payload: singleLine, name: explicitName ?? firstFragment)
        }

        if let embeddedWrapper = extractEmbeddedLink(from: singleLine) {
            if embeddedWrapper != singleLine {
                return resolveInternal(
                    embeddedWrapper,
                    explicitName: explicitName,
                    enforceSSRFGuard: enforceSSRFGuard,
                    depth: depth + 1
                )
            }
        }

        return .unsupported(message: "Unsupported or unrecognized VPN link or configuration format.")
    }

    private static func resolveMultiLinePayload(
        _ payload: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int
    ) -> UniversalLinkTarget {
        let lower = payload.lowercased()
        let bodyTitle = SubscriptionHeaderParser.parseBodyMetadata(from: payload).title
        let resolvedName = explicitName ?? bodyTitle

        // Xray JSON / V2Box/Happ JSON array / legacy JSON
        if (payload.hasPrefix("{") || payload.hasPrefix("[")) && isJSONConfigPayload(payload) {
            return .directPayload(payload: payload, name: resolvedName)
        }

        // Clash / Mihomo YAML
        if payload.contains("proxies:") {
            return .directPayload(payload: payload, name: resolvedName)
        }

        // WireGuard .conf INI
        if lower.contains("[interface]") && lower.contains("[peer]") {
            return .directPayload(payload: payload, name: resolvedName)
        }

        // Multi-line Base64 (line-wrapped PEM/Base64 subscription)
        if let decoded = decodeBase64ConfigCandidate(payload) {
            let decodedTrimmed = stripBOM(decoded).trimmingCharacters(in: .whitespacesAndNewlines)
            if !decodedTrimmed.isEmpty && decodedTrimmed != payload {
                if looksLikeOpenVPNConfig(decodedTrimmed) {
                    return .unsupported(message: "OpenVPN (.ovpn) configs are not supported by Xray-core. Please import a VLESS, VMess, Trojan, Shadowsocks, Hysteria2, or WireGuard config instead.")
                }
                if !decodedTrimmed.contains("\n") && !decodedTrimmed.contains("\r") {
                    let decLower = decodedTrimmed.lowercased()
                    if decLower.hasPrefix("http://") || decLower.hasPrefix("https://")
                        || decLower.hasPrefix("warp://")
                        || hasClientWrapperSchemePrefix(decLower)
                    {
                        return resolveInternal(
                            decodedTrimmed,
                            explicitName: resolvedName,
                            enforceSSRFGuard: enforceSSRFGuard,
                            depth: depth + 1
                        )
                    }
                }
                if looksLikeSupportedConfigPayload(decodedTrimmed) {
                    let decodedTitle = SubscriptionHeaderParser.parseBodyMetadata(from: decodedTrimmed).title
                    return .directPayload(payload: decodedTrimmed, name: resolvedName ?? decodedTitle)
                }
            }
        }

        // Messy multi-line Telegram/chat pastes or URI lists
        let extractedURIs = URIProtocolParsers.extractCandidateURIs(from: payload)
        if !extractedURIs.isEmpty {
            return .directPayload(payload: payload, name: resolvedName)
        }

        // Multi-line message containing a single wrapper or http(s) link
        if let embedded = extractEmbeddedLink(from: payload), embedded != payload {
            return resolveInternal(
                embedded,
                explicitName: resolvedName,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        return .unsupported(message: "No supported VPN links or configuration format found in the input.")
    }

    // MARK: - Scheme-Specific Unwrappers

    private static func resolveWARPLink(_ raw: String, explicitName: String?) -> UniversalLinkTarget {
        let rest = String(raw.dropFirst("warp://".count))
        let (beforeHash, rawFragment) = splitFragment(rest)
        let (endpointRaw, rawQuery) = splitQuery(beforeHash)
        let params = parseSimpleQuery(rawQuery)

        let detourTag = nonEmpty(params["detour"] ?? params["proxy"] ?? params["chain"])
        let queryName = decodeName(params["name"] ?? params["remark"] ?? params["remarks"])
        let fragmentName = decodeName(rawFragment)
        let name = explicitName ?? queryName ?? fragmentName

        let cleanedEndpoint = endpointRaw
            .trimmingCharacters(in: CharacterSet(charactersIn: "/ \t\r\n"))
        let lowerEndpoint = cleanedEndpoint.lowercased()
        let endpoint: String?
        if cleanedEndpoint.isEmpty || lowerEndpoint == "auto" || lowerEndpoint == "default" {
            endpoint = nonEmpty(params["endpoint"])
        } else {
            endpoint = cleanedEndpoint
        }

        return .warpImport(endpoint: endpoint, name: name, detourTag: detourTag)
    }

    private static func resolveHappLink(
        _ raw: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int
    ) -> UniversalLinkTarget {
        let afterScheme = String(raw.dropFirst("happ://".count))
        let lowerAfter = afterScheme.lowercased()

        // Detect happ://crypt/... through happ://crypt5/... (and any happ://crypt<digits>/...)
        if isHappEncryptedPath(lowerAfter) {
            return .unsupported(
                message: "Encrypted Happ links (happ://crypt...) can only be decrypted by the Happ app. Please ask your provider for a standard https:// subscription URL or an unencrypted happ://add/ link."
            )
        }

        if lowerAfter.hasPrefix("routing/") || lowerAfter == "routing" {
            return .unsupported(
                message: "Happ routing links (happ://routing/...) are routing rule sets, not VPN server profiles."
            )
        }

        // Path-based wrappers: happ://add/<target>, happ://import/<target>, happ://sub/<target>
        for prefix in ["add/", "import/", "sub/"] {
            if lowerAfter.hasPrefix(prefix) {
                let targetRaw = String(afterScheme.dropFirst(prefix.count))
                let decoded = decodePercentEncodedTarget(targetRaw)
                if !decoded.isEmpty {
                    return resolveInternal(
                        decoded,
                        explicitName: explicitName,
                        enforceSSRFGuard: enforceSSRFGuard,
                        depth: depth + 1
                    )
                }
            }
        }

        // Query-based wrappers: happ://sub?url=<target>, happ://add?url=<target>, happ://import?url=<target>
        if let extracted = extractWrapperQueryTarget(from: afterScheme) {
            let decoded = decodePercentEncodedTarget(extracted.target)
            let name = explicitName ?? extracted.name
            return resolveInternal(
                decoded,
                explicitName: name,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        // Inline scheme: happ://https://... or happ://vless://...
        let decodedInline = decodePercentEncodedTarget(afterScheme)
        if hasAnyRecognizedSchemePrefix(decodedInline.lowercased()) {
            return resolveInternal(
                decodedInline,
                explicitName: explicitName,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        return .unsupported(
            message: "Unsupported Happ link format. Please ask your provider for a standard https:// subscription URL or happ://add/ link."
        )
    }

    private static func resolveV2BoxLink(
        _ raw: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int
    ) -> UniversalLinkTarget {
        let afterScheme = String(raw.dropFirst("v2box://".count))
        let lowerAfter = afterScheme.lowercased()

        // Path-based wrappers: v2box://import/<target>, v2box://add/<target>, v2box://sub/<target>
        for prefix in ["import/", "add/", "sub/", "install-sub/", "install-config/"] {
            if lowerAfter.hasPrefix(prefix) {
                let targetRaw = String(afterScheme.dropFirst(prefix.count))
                let decoded = decodePercentEncodedTarget(targetRaw)
                if !decoded.isEmpty {
                    return resolveInternal(
                        decoded,
                        explicitName: explicitName,
                        enforceSSRFGuard: enforceSSRFGuard,
                        depth: depth + 1
                    )
                }
            }
        }

        // Query-based wrappers: v2box://install-sub?url=...&name=..., v2box://install-config?url=...
        if let extracted = extractWrapperQueryTarget(from: afterScheme) {
            let decoded = decodePercentEncodedTarget(extracted.target)
            let name = explicitName ?? extracted.name
            return resolveInternal(
                decoded,
                explicitName: name,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        // Inline scheme
        let decodedInline = decodePercentEncodedTarget(afterScheme)
        if hasAnyRecognizedSchemePrefix(decodedInline.lowercased()) {
            return resolveInternal(
                decodedInline,
                explicitName: explicitName,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        return .unsupported(
            message: "Unsupported V2Box link format. Please use a standard https:// subscription URL, v2box://install-sub link, or protocol URI."
        )
    }

    private static func resolveAJKLink(
        _ raw: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int
    ) -> UniversalLinkTarget {
        let afterScheme = String(raw.dropFirst("ajk://".count))
        let lowerAfter = afterScheme.lowercased()

        // 1. Path-based actions: ajk://add/<target>, ajk://import/<target>, ajk://sub/<target>, ajk://config/<target>, etc.
        for prefix in [
            "add/",
            "import/",
            "sub/",
            "config/",
            "v2ray/",
            "share/",
            "install-sub/",
            "install-config/",
            "install-proxy/",
            "import-remote-profile/",
        ] {
            if lowerAfter.hasPrefix(prefix) {
                let targetRaw = String(afterScheme.dropFirst(prefix.count))
                return resolveAJKTarget(
                    targetRaw,
                    explicitName: explicitName,
                    enforceSSRFGuard: enforceSSRFGuard,
                    depth: depth + 1
                )
            }
        }

        // 2. Inline scheme: ajk://<https-or-uri>
        let decodedInline = decodePercentEncodedTarget(afterScheme)
        if hasAnyRecognizedSchemePrefix(decodedInline.lowercased()) {
            return resolveInternal(
                decodedInline,
                explicitName: explicitName,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        // 3. Query-based: ajk://import?url=...&name=...#fragment (also ?sub=, ?config=, ?link=, ?data=, ?node=)
        if let extracted = extractWrapperQueryTarget(from: afterScheme) {
            return resolveAJKTarget(
                extracted.target,
                explicitName: explicitName ?? extracted.name,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        // 4. Base64-wrapped payload: ajk://<base64> (standard, URL-safe, percent-encoded, or Base64 VMess JSON)
        if let resolved = resolveBase64PayloadToken(
            decodedInline,
            explicitName: explicitName,
            enforceSSRFGuard: enforceSSRFGuard,
            depth: depth + 1,
            allowVMessJSON: true
        ) {
            return resolved
        }

        // 5. Opaque / encrypted / unrecognized fallback
        return .unsupported(
            message: "Unrecognized or encrypted AJK link (ajk://). Please ask your provider for a standard https:// subscription URL, unencrypted ajk://import?url= link, or protocol URI."
        )
    }

    private static func resolveAJKTarget(
        _ rawTarget: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int
    ) -> UniversalLinkTarget {
        let trimmedTarget = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTarget.isEmpty else {
            return .unsupported(
                message: "Unrecognized or encrypted AJK link (ajk://). Please ask your provider for a standard https:// subscription URL, unencrypted ajk://import?url= link, or protocol URI."
            )
        }

        let decoded = decodePercentEncodedTarget(trimmedTarget)
        if hasAnyRecognizedSchemePrefix(decoded.lowercased()) {
            return resolveInternal(
                decoded,
                explicitName: explicitName,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth
            )
        }

        if let resolvedB64 = resolveBase64PayloadToken(
            decoded,
            explicitName: explicitName,
            enforceSSRFGuard: enforceSSRFGuard,
            depth: depth,
            allowVMessJSON: true
        ) {
            return resolvedB64
        }

        return .unsupported(
            message: "Unrecognized or encrypted AJK link (ajk://). Please ask your provider for a standard https:// subscription URL, unencrypted ajk://import?url= link, or protocol URI."
        )
    }

    private static func resolveShadowrocketLink(
        _ raw: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int
    ) -> UniversalLinkTarget {
        let afterScheme = String(raw.dropFirst("shadowrocket://".count))
        let lowerAfter = afterScheme.lowercased()

        // shadowrocket://add/sub://<base64>?remark=..., shadowrocket://sub/..., shadowrocket://add/<protocol-uri>, shadowrocket://config/add/<url>
        for prefix in ["add/", "import/", "sub/", "config/add/"] {
            if lowerAfter.hasPrefix(prefix) {
                let targetRaw = String(afterScheme.dropFirst(prefix.count))
                let decoded = decodePercentEncodedTarget(targetRaw)
                if !decoded.isEmpty {
                    return resolveInternal(
                        decoded,
                        explicitName: explicitName,
                        enforceSSRFGuard: enforceSSRFGuard,
                        depth: depth + 1
                    )
                }
            }
        }

        if let extracted = extractWrapperQueryTarget(from: afterScheme) {
            let decoded = decodePercentEncodedTarget(extracted.target)
            return resolveInternal(
                decoded,
                explicitName: explicitName ?? extracted.name,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        let decodedInline = decodePercentEncodedTarget(afterScheme)
        if hasAnyRecognizedSchemePrefix(decodedInline.lowercased()) {
            return resolveInternal(
                decodedInline,
                explicitName: explicitName,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        return .unsupported(message: "Unsupported Shadowrocket link format.")
    }

    private static func resolveSubLink(
        _ raw: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int
    ) -> UniversalLinkTarget {
        let afterScheme = String(raw.dropFirst("sub://".count))
        let lowerAfter = afterScheme.lowercased()

        // 1. Query-based wrappers: sub://import?url=..., sub://subscribe?url=..., sub://add?url=..., sub://?url=...
        if lowerAfter.hasPrefix("?")
            || lowerAfter.hasPrefix("import?")
            || lowerAfter.hasPrefix("subscribe?")
            || lowerAfter.hasPrefix("add?")
        {
            if let extracted = extractWrapperQueryTarget(from: afterScheme) {
                let decoded = decodePercentEncodedTarget(extracted.target)
                return resolveInternal(
                    decoded,
                    explicitName: explicitName ?? extracted.name,
                    enforceSSRFGuard: enforceSSRFGuard,
                    depth: depth + 1
                )
            }
        }

        let (beforeHash, rawFragment) = splitFragment(afterScheme)
        let fragmentName = decodeName(rawFragment)

        // 2. Unencoded inner http(s):// URL (preserve inner query parameters like ?token=abc)
        let lowerBeforeHash = beforeHash.lowercased()
        if lowerBeforeHash.hasPrefix("http://") || lowerBeforeHash.hasPrefix("https://") {
            return resolveInternal(
                beforeHash,
                explicitName: explicitName ?? fragmentName,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        let (bodyPart, rawQuery) = splitQuery(beforeHash)
        let params = parseSimpleQuery(rawQuery)

        let queryName = decodeName(params["remark"] ?? params["remarks"] ?? params["name"] ?? params["title"])
        let resolvedName = explicitName ?? queryName ?? fragmentName

        let decodedBody = decodePercentEncodedTarget(bodyPart)
        if hasAnyRecognizedSchemePrefix(decodedBody.lowercased()) {
            return resolveInternal(
                decodedBody,
                explicitName: resolvedName,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        var base64Candidate = decodedBody.trimmingCharacters(in: .whitespacesAndNewlines)
        while base64Candidate.hasSuffix("/") {
            base64Candidate.removeLast()
        }
        if let b64Decoded = Base64Helper.decodeString(base64Candidate) {
            let cleaned = stripBOM(b64Decoded).trimmingCharacters(in: .whitespacesAndNewlines)
            if !cleaned.isEmpty {
                return resolveInternal(
                    cleaned,
                    explicitName: resolvedName,
                    enforceSSRFGuard: enforceSSRFGuard,
                    depth: depth + 1
                )
            }
        }

        return .unsupported(message: "Invalid or unreadable Base64 payload in sub:// link.")
    }

    private static func resolveGenericClientWrapper(
        _ raw: String,
        scheme: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int
    ) -> UniversalLinkTarget {
        let afterScheme = String(raw.dropFirst(scheme.count))
        let lowerAfter = afterScheme.lowercased()

        // 1. Path-based wrappers: import/, add/, sub/, auto/ (hiddify), install-sub/, install-config/, install-proxy/, import-remote-profile/
        let pathPrefixes: [String] = [
            "import/",
            "add/",
            "sub/",
            "install-sub/",
            "install-config/",
            "install-proxy/",
            "import-remote-profile/",
        ] + (scheme == "hiddify://" ? ["auto/"] : [])
        for prefix in pathPrefixes {
            if lowerAfter.hasPrefix(prefix) {
                let targetRaw = String(afterScheme.dropFirst(prefix.count))
                let decoded = decodePercentEncodedTarget(targetRaw)
                if !decoded.isEmpty {
                    if hasAnyRecognizedSchemePrefix(decoded.lowercased()) {
                        return resolveInternal(
                            decoded,
                            explicitName: explicitName,
                            enforceSSRFGuard: enforceSSRFGuard,
                            depth: depth + 1
                        )
                    }
                    let trimmedDecoded = decoded.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmedDecoded.hasPrefix("{") || trimmedDecoded.hasPrefix("[") {
                        return resolveInternal(
                            trimmedDecoded,
                            explicitName: explicitName,
                            enforceSSRFGuard: enforceSSRFGuard,
                            depth: depth + 1
                        )
                    }
                    if let b64Resolved = resolveBase64PayloadToken(
                        decoded,
                        explicitName: explicitName,
                        enforceSSRFGuard: enforceSSRFGuard,
                        depth: depth + 1
                    ) {
                        return b64Resolved
                    }
                }
            }
        }

        // 2. Inline scheme: e.g. v2rayn://vless://..., v2ray://https://...
        let decodedInline = decodePercentEncodedTarget(afterScheme)
        if hasAnyRecognizedSchemePrefix(decodedInline.lowercased()) {
            return resolveInternal(
                decodedInline,
                explicitName: explicitName,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        // 3. Query-based wrappers: ?url=..., ?sub=..., ?config=...
        if let extracted = extractWrapperQueryTarget(from: afterScheme) {
            let decoded = decodePercentEncodedTarget(extracted.target)
            let name = explicitName ?? extracted.name
            if hasAnyRecognizedSchemePrefix(decoded.lowercased()) {
                return resolveInternal(
                    decoded,
                    explicitName: name,
                    enforceSSRFGuard: enforceSSRFGuard,
                    depth: depth + 1
                )
            }
            if let b64Resolved = resolveBase64PayloadToken(
                decoded,
                explicitName: name,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            ) {
                return b64Resolved
            }
            return resolveInternal(
                decoded,
                explicitName: name,
                enforceSSRFGuard: enforceSSRFGuard,
                depth: depth + 1
            )
        }

        // 4. v2rayn:// or v2ray:// Base64 VMess JSON or Base64 subscription/URI payload
        if let b64Resolved = resolveBase64PayloadToken(
            decodedInline,
            explicitName: explicitName,
            enforceSSRFGuard: enforceSSRFGuard,
            depth: depth + 1,
            allowVMessJSON: scheme == "v2rayn://" || scheme == "v2ray://" || scheme == "v2rayng://"
        ) {
            return b64Resolved
        }

        return .unsupported(message: "Unsupported or incomplete \(scheme) link.")
    }

    private static func resolveHTTPOrHTTPS(
        _ raw: String,
        explicitName: String?,
        enforceSSRFGuard: Bool
    ) -> UniversalLinkTarget {
        let (withoutFragment, rawFragment) = splitFragment(raw)
        let fragmentName = decodeName(rawFragment)

        let cleanURLString = withoutFragment.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: cleanURLString)
            ?? URLComponents(string: cleanURLString.replacingOccurrences(of: " ", with: "%20")),
            let host = nonEmpty(components.host),
            let parsedURL = components.url ?? URL(string: cleanURLString)
        else {
            return .unsupported(message: "Invalid HTTP/HTTPS subscription URL.")
        }

        // Detect OpenVPN .ovpn URL
        if components.path.lowercased().hasSuffix(".ovpn") {
            return .unsupported(message: "OpenVPN (.ovpn) files are not supported by Xray-core. Please use an Xray, Clash, WireGuard, or V2Ray subscription link.")
        }

        // Smart http(s):// — with user credentials -> HTTP/HTTPS proxy node; without credentials -> remote subscription
        let hasCredentials = nonEmpty(components.user) != nil
        if hasCredentials {
            return .directPayload(payload: raw, name: explicitName ?? fragmentName ?? "HTTP \(host)")
        }

        if enforceSSRFGuard && isBlockedLocalHost(parsedURL) {
            return .unsupported(message: ssrfBlockedMessage)
        }

        return .remoteSubscription(url: parsedURL.absoluteString, name: explicitName ?? fragmentName)
    }

    // MARK: - Base64 & Payload Helpers

    private static func resolveBase64PayloadToken(
        _ token: String,
        explicitName: String?,
        enforceSSRFGuard: Bool,
        depth: Int,
        allowVMessJSON: Bool = false
    ) -> UniversalLinkTarget? {
        let (beforeHash, rawFragment) = splitFragment(token)
        let (b64CandidateRaw, rawQuery) = splitQuery(beforeHash)
        let params = parseSimpleQuery(rawQuery)
        let queryName = decodeName(params["name"] ?? params["remark"] ?? params["remarks"] ?? params["title"])
        let fragmentName = decodeName(rawFragment)
        let resolvedName = explicitName ?? queryName ?? fragmentName

        let candidate = b64CandidateRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let decoded = decodeBase64ConfigCandidate(candidate) else {
            return nil
        }

        let cleaned = stripBOM(decoded).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return nil }

        if looksLikeOpenVPNConfig(cleaned) {
            return .unsupported(message: "OpenVPN (.ovpn) configs are not supported by Xray-core. Please import a VLESS, VMess, Trojan, Shadowsocks, Hysteria2, or WireGuard config instead.")
        }

        // Single-line decoded URL or wrapper link
        if !cleaned.contains("\n") && !cleaned.contains("\r") {
            let lower = cleaned.lowercased()
            if lower.hasPrefix("http://") || lower.hasPrefix("https://")
                || lower.hasPrefix("warp://")
                || hasClientWrapperSchemePrefix(lower)
            {
                return resolveInternal(
                    cleaned,
                    explicitName: resolvedName,
                    enforceSSRFGuard: enforceSSRFGuard,
                    depth: depth
                )
            }
            if hasProtocolSchemePrefix(lower) {
                let innerFrag = decodeName(splitFragment(cleaned).1)
                return .directPayload(payload: cleaned, name: resolvedName ?? innerFrag)
            }
        }

        // V2RayN Base64 VMess JSON inside v2rayn://
        if allowVMessJSON,
           cleaned.hasPrefix("{"),
           let data = cleaned.data(using: .utf8),
           let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
           dict["add"] != nil,
           dict["id"] != nil
        {
            let psName = nonEmpty(dict["ps"] as? String)
            return .directPayload(payload: "vmess://\(candidate)", name: resolvedName ?? psName)
        }

        // Supported config payload (protocol URIs, Xray JSON, JSON array, Clash YAML, WireGuard conf)
        if looksLikeSupportedConfigPayload(cleaned) {
            let bodyTitle = SubscriptionHeaderParser.parseBodyMetadata(from: cleaned).title
            return .directPayload(payload: cleaned, name: resolvedName ?? bodyTitle)
        }

        return nil
    }

    private static func decodeBase64ConfigCandidate(_ input: String) -> String? {
        let cleaned = stripBOM(input)
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        guard cleaned.count >= 8 else { return nil }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
        guard cleaned.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            return nil
        }
        guard let decoded = Base64Helper.decodeString(cleaned), !decoded.isEmpty else {
            return nil
        }
        // Reject decoded data containing NUL bytes (binary ciphertext)
        if decoded.unicodeScalars.contains(where: { $0.value == 0 }) {
            return nil
        }
        return decoded
    }

    private static func looksLikeSupportedConfigPayload(_ text: String) -> Bool {
        let trimmed = stripBOM(text).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }

        if (trimmed.hasPrefix("{") || trimmed.hasPrefix("[")) && isJSONConfigPayload(trimmed) {
            return true
        }
        if trimmed.contains("proxies:") {
            return true
        }
        let lower = trimmed.lowercased()
        if lower.contains("[interface]") && lower.contains("[peer]") {
            return true
        }
        if !URIProtocolParsers.extractCandidateURIs(from: trimmed).isEmpty {
            return true
        }
        return false
    }

    private static func isJSONConfigPayload(_ text: String) -> Bool {
        guard let data = text.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data)
        else {
            return false
        }
        if let dict = obj as? [String: Any] {
            return dict["outbounds"] != nil || dict["endpoints"] != nil || dict["protocol"] != nil
        }
        if let arr = obj as? [[String: Any]] {
            return arr.contains { item in
                item["outbounds"] != nil || item["endpoints"] != nil || item["protocol"] != nil || item["type"] != nil
            }
        }
        return false
    }

    // MARK: - Unsupported Format Detection

    private static func looksLikeOpenVPNConfig(_ text: String) -> Bool {
        let lower = text.lowercased()
        // Never misclassify JSON, Clash YAML, or WireGuard .conf as OpenVPN
        if text.hasPrefix("{") || text.hasPrefix("[") || lower.contains("[interface]") || text.contains("proxies:") {
            return false
        }
        let hasClient = lower.contains("\nclient\n") || lower.hasPrefix("client\n") || lower.hasPrefix("client\r\n")
        let hasRemote = lower.contains("\nremote ") || lower.hasPrefix("remote ")
        let hasDevTun = lower.contains("dev tun") || lower.contains("dev tap")
        let hasProto = lower.contains("proto udp") || lower.contains("proto tcp")
        let hasInlineCert = lower.contains("<ca>") || lower.contains("<tls-auth>") || lower.contains("<tls-crypt>")
        return (hasRemote && (hasClient || hasDevTun || hasProto || hasInlineCert))
            || (hasDevTun && hasInlineCert)
    }

    private static func isHappEncryptedPath(_ lowerAfterScheme: String) -> Bool {
        guard lowerAfterScheme.hasPrefix("crypt") else { return false }
        let suffix = lowerAfterScheme.dropFirst("crypt".count)
        guard let first = suffix.first else { return true }
        if first == "/" || first == "?" || first == "#" {
            return true
        }
        var idx = suffix.startIndex
        while idx < suffix.endIndex && suffix[idx].isASCII && suffix[idx].isNumber {
            idx = suffix.index(after: idx)
        }
        if idx == suffix.startIndex {
            return false
        }
        if idx == suffix.endIndex {
            return true
        }
        let boundary = suffix[idx]
        return boundary == "/" || boundary == "?" || boundary == "#"
    }

    // MARK: - Query & Encoding Helpers

    private static func extractWrapperQueryTarget(from afterScheme: String) -> (target: String, name: String?)? {
        guard let qIdx = afterScheme.firstIndex(of: "?") else { return nil }
        let rawAfterQ = String(afterScheme[afterScheme.index(after: qIdx)...])
        guard !rawAfterQ.isEmpty else { return nil }

        // Separate outer #fragment ONLY when it does not belong to an unencoded inner protocol URI
        let queryString: String
        let outerFragment: String?
        if let hashIdx = rawAfterQ.firstIndex(of: "#") {
            let beforeHash = String(rawAfterQ[..<hashIdx])
            let afterHash = String(rawAfterQ[rawAfterQ.index(after: hashIdx)...])
            let containsUnencodedInnerProtocol = protocolSchemes.contains { beforeHash.lowercased().contains($0) }
            if containsUnencodedInnerProtocol {
                queryString = rawAfterQ
                outerFragment = nil
            } else {
                queryString = beforeHash
                outerFragment = afterHash.isEmpty ? nil : afterHash
            }
        } else {
            queryString = rawAfterQ
            outerFragment = nil
        }

        let params = parseSmartWrapperQuery(queryString)
        var target: String?
        for key in wrapperTargetKeys {
            if let val = nonEmpty(params[key]) {
                target = val
                break
            }
        }
        guard let target else { return nil }

        var rawName: String?
        for key in wrapperNameKeys {
            if let val = nonEmpty(params[key]) {
                rawName = val
                break
            }
        }
        let name = decodeName(rawName) ?? decodeName(outerFragment)
        return (target, name)
    }

    /// Parses wrapper query strings while preserving `=` inside parameter values AND
    /// keeping inner unencoded URL query parameters (`&sni=...&type=...`) attached to `url=`.
    private static func parseSmartWrapperQuery(_ rawQuery: String) -> [String: String] {
        var result: [String: String] = [:]
        let tokens = rawQuery.split(separator: "&", omittingEmptySubsequences: false).map(String.init)
        var activeTargetKey: String?
        var activeTargetHasFragment = false

        for token in tokens {
            let parts = token.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let candidateKey = parts.count == 2
                ? (String(parts[0]).removingPercentEncoding ?? String(parts[0])).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                : nil

            if let activeKey = activeTargetKey {
                // Once `#` appeared inside an unencoded target URI, everything after stays in the fragment
                if activeTargetHasFragment {
                    result[activeKey, default: ""] += "&" + token
                    continue
                }
                if let key = candidateKey, allWrapperQueryKeys.contains(key) {
                    activeTargetKey = nil
                } else {
                    result[activeKey, default: ""] += "&" + token
                    if token.contains("#") {
                        activeTargetHasFragment = true
                    }
                    continue
                }
            }

            guard parts.count == 2, let key = candidateKey, !key.isEmpty else {
                continue
            }
            let value = String(parts[1])
            result[key] = value
            if wrapperTargetKeys.contains(key) && hasAnyRecognizedSchemePrefix(value.lowercased()) {
                activeTargetKey = key
                activeTargetHasFragment = value.contains("#")
            }
        }

        return result
    }

    private static func parseSimpleQuery(_ rawQuery: String) -> [String: String] {
        guard !rawQuery.isEmpty else { return [:] }
        var result: [String: String] = [:]
        for pair in rawQuery.split(separator: "&", omittingEmptySubsequences: true) {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let rawKey = String(parts[0])
            let rawVal = parts.count > 1 ? String(parts[1]) : ""
            let key = (rawKey.removingPercentEncoding ?? rawKey).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let val = rawVal.removingPercentEncoding ?? rawVal
            if !key.isEmpty {
                result[key] = val
            }
        }
        return result
    }

    /// Decodes single- or double-percent-encoded wrapper targets while stopping as soon as
    /// a recognized scheme (`https://`, `vless://`, etc.) is exposed so inner query encodings stay intact.
    private static func decodePercentEncodedTarget(_ raw: String) -> String {
        var current = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !current.isEmpty else { return current }

        for _ in 0..<3 {
            let lower = current.lowercased()
            if hasAnyRecognizedSchemePrefix(lower) {
                break
            }
            let shouldDecode = lower.contains("%3a%2f%2f")
                || lower.contains("%253a%252f%252f")
                || lower.hasPrefix("%7b")
                || lower.hasPrefix("%5b")
                || lower.contains("%25")
                || lower.contains("%3f")
                || lower.contains("%23")
                || lower.contains("%2b")
                || lower.contains("%2f")
                || lower.contains("%3d")
            guard shouldDecode, let decoded = current.removingPercentEncoding, decoded != current else {
                break
            }
            current = decoded.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return current
    }

    private static func decodeName(_ raw: String?) -> String? {
        guard let raw = nonEmpty(raw) else { return nil }
        let plusReplaced = raw.replacingOccurrences(of: "+", with: " ")
        var decoded = plusReplaced.removingPercentEncoding ?? plusReplaced
        if raw.lowercased().contains("%25"), let second = decoded.removingPercentEncoding {
            decoded = second
        }
        return nonEmpty(decoded)
    }

    private static func splitFragment(_ input: String) -> (String, String?) {
        guard let hashIdx = input.firstIndex(of: "#") else {
            return (input, nil)
        }
        let before = String(input[..<hashIdx])
        let after = String(input[input.index(after: hashIdx)...])
        return (before, after.isEmpty ? nil : after)
    }

    private static func splitQuery(_ input: String) -> (String, String) {
        guard let qIdx = input.firstIndex(of: "?") else {
            return (input, "")
        }
        return (String(input[..<qIdx]), String(input[input.index(after: qIdx)...]))
    }

    private static func hasProtocolSchemePrefix(_ lower: String) -> Bool {
        protocolSchemes.contains { lower.hasPrefix($0) }
    }

    private static func hasClientWrapperSchemePrefix(_ lower: String) -> Bool {
        clientWrapperSchemes.contains { lower.hasPrefix($0) }
    }

    private static func hasAnyRecognizedSchemePrefix(_ lower: String) -> Bool {
        lower.hasPrefix("http://")
            || lower.hasPrefix("https://")
            || lower.hasPrefix("warp://")
            || hasProtocolSchemePrefix(lower)
            || hasClientWrapperSchemePrefix(lower)
    }

    private static func extractEmbeddedLink(from text: String) -> String? {
        let prefixes = clientWrapperSchemes + ["warp://", "https://", "http://"]
        var bestStart: String.Index?
        for prefix in prefixes {
            var searchStart = text.startIndex
            while searchStart < text.endIndex,
                  let range = text.range(of: prefix, options: [.caseInsensitive], range: searchStart..<text.endIndex)
            {
                searchStart = range.upperBound
                if range.lowerBound > text.startIndex {
                    let prev = text[text.index(before: range.lowerBound)]
                    if prev.isASCII && (prev.isLetter || prev.isNumber || prev == "+" || prev == "-" || prev == ".") {
                        continue
                    }
                }
                if let currentBest = bestStart {
                    if range.lowerBound < currentBest {
                        bestStart = range.lowerBound
                    }
                } else {
                    bestStart = range.lowerBound
                }
                break
            }
        }
        guard let start = bestStart else { return nil }
        var end = text.endIndex
        var idx = start
        while idx < text.endIndex {
            let ch = text[idx]
            if ch.isWhitespace || ch.isNewline
                || ch == "`" || ch == "\"" || ch == "'" || ch == "<" || ch == ">"
                || ch == "“" || ch == "”" || ch == "‘" || ch == "’"
                || ch == "«" || ch == "»" || ch == "「" || ch == "」"
                || ch == "『" || ch == "』"
            {
                end = idx
                break
            }
            idx = text.index(after: idx)
        }
        var candidate = String(text[start..<end])
        while let last = candidate.last {
            if last == "," || last == ";" || last == "."
                || last == "`" || last == "\"" || last == "'" || last == "<" || last == ">"
                || last == "“" || last == "”" || last == "‘" || last == "’"
                || last == "«" || last == "»" || last == "「" || last == "」"
                || last == "『" || last == "』"
            {
                candidate.removeLast()
            } else if last == ")" {
                let openCount = candidate.filter { $0 == "(" }.count
                let closeCount = candidate.filter { $0 == ")" }.count
                if closeCount > openCount {
                    candidate.removeLast()
                } else {
                    break
                }
            } else {
                break
            }
        }
        return nonEmpty(candidate)
    }

    private static func stripBOM(_ text: String) -> String {
        stripInvisibleCharacters(text)
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}
