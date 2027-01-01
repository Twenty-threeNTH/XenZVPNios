import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Sendable parser for remote routing/adblock rule-sets supporting plain domains/CIDRs,
/// Clash rule-provider YAML (`payload:`), Surge CSV (`DOMAIN-SUFFIX,...`, `IP-CIDR,...`),
/// AdBlock/AdGuard (`||example.com^`), hosts entries (`0.0.0.0 example.com`),
/// and Xray-prefixed rules (`domain:`, `full:`, `keyword:`, `geosite:`).
public enum RuleSetParser {
    public static let maxRuleSetBytes = 5 * 1024 * 1024 // 5 MB hard safety cap
    public static let maxTotalRules = 25_000
    public static let maxDomainLength = 255

    public struct ParsedRuleSet: Equatable, Hashable, Sendable {
        public let domains: [String]
        public let cidrs: [String]

        public var totalCount: Int {
            domains.count + cidrs.count
        }

        public var isEmpty: Bool {
            domains.isEmpty && cidrs.isEmpty
        }

        public init(domains: [String], cidrs: [String]) {
            self.domains = domains
            self.cidrs = cidrs
        }
    }

    public static func parse(_ text: String, maxRules: Int = maxTotalRules) -> ParsedRuleSet {
        let cap = max(0, min(maxRules, maxTotalRules))
        guard cap > 0, !text.isEmpty else {
            return ParsedRuleSet(domains: [], cidrs: [])
        }

        var domains: [String] = []
        var cidrs: [String] = []
        var seenDomains = Set<String>()
        var seenCIDRs = Set<String>()

        func addDomain(_ value: String) {
            guard domains.count + cidrs.count < cap else { return }
            let clean = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !clean.isEmpty,
                  clean.count <= maxDomainLength,
                  !clean.contains(where: \.isWhitespace)
            else {
                return
            }
            if seenDomains.insert(clean).inserted {
                domains.append(clean)
            }
        }

        func addCIDR(_ value: String) {
            guard domains.count + cidrs.count < cap else { return }
            let clean = value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !clean.isEmpty, isValidIPOrCIDR(clean) else { return }
            if seenCIDRs.insert(clean).inserted {
                cidrs.append(clean)
            }
        }

        for rawLine in text.split(whereSeparator: \.isNewline) {
            if domains.count + cidrs.count >= cap {
                break
            }
            var line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || isCommentLine(line) {
                continue
            }
            if line.lowercased() == "payload:" {
                continue
            }

            // Strip Clash YAML list bullet + quotes: `- 'DOMAIN-SUFFIX,example.com'` or `- '+.example.com'`
            if line.hasPrefix("- ") {
                line = String(line.dropFirst(2)).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            line = stripInlineComment(from: line)
            if (line.hasPrefix("'") && line.hasSuffix("'")) || (line.hasPrefix("\"") && line.hasSuffix("\"")),
               line.count >= 2
            {
                line = String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if line.isEmpty || isCommentLine(line) {
                continue
            }

            // AdGuard / AdBlock syntax: `||example.com^` (skip exception rules `@@...`)
            if line.hasPrefix("@@") {
                continue
            }
            if line.hasPrefix("||") {
                var host = String(line.dropFirst(2))
                if let caret = host.firstIndex(of: "^") {
                    host = String(host[..<caret])
                }
                if let dollar = host.firstIndex(of: "$") {
                    host = String(host[..<dollar])
                }
                if host.contains(".") && !host.contains("/") && !host.contains("*") {
                    addDomain("domain:\(host)")
                }
                continue
            }

            // Surge / Clash rule-provider CSV syntax: `TYPE,VALUE[,no-resolve]`
            if line.contains(",") {
                let parts = line.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
                guard parts.count >= 2 else { continue }
                let ruleType = parts[0].uppercased()
                let value = parts[1]
                switch ruleType {
                case "DOMAIN":
                    if !value.isEmpty { addDomain("full:\(value)") }
                case "DOMAIN-SUFFIX":
                    if !value.isEmpty { addDomain("domain:\(value)") }
                case "DOMAIN-KEYWORD":
                    if !value.isEmpty { addDomain("keyword:\(value)") }
                case "IP-CIDR", "IP-CIDR6":
                    addCIDR(value)
                default:
                    break
                }
                continue
            }

            // Clash domain-behavior wildcard prefixes: `+.example.com`, `.example.com`
            if line.hasPrefix("+.") {
                let suffix = String(line.dropFirst(2))
                if suffix.contains(".") { addDomain("domain:\(suffix)") }
                continue
            }
            if line.hasPrefix(".") {
                let suffix = String(line.dropFirst())
                if suffix.contains(".") { addDomain("domain:\(suffix)") }
                continue
            }

            // Already Xray-prefixed rules
            let lowerLine = line.lowercased()
            if lowerLine.hasPrefix("domain:")
                || lowerLine.hasPrefix("full:")
                || lowerLine.hasPrefix("keyword:")
                || lowerLine.hasPrefix("geosite:")
            {
                if let colon = line.firstIndex(of: ":") {
                    let payload = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespacesAndNewlines)
                    if !payload.isEmpty {
                        addDomain(line)
                    }
                }
                continue
            }

            // Plain IP / CIDR or plain domain / hosts line (`0.0.0.0 ad.example.com`)
            if isValidIPOrCIDR(line) {
                addCIDR(line)
                continue
            }

            let tokens = line.split(whereSeparator: \.isWhitespace)
            if tokens.count >= 2 && (tokens[0] == "0.0.0.0" || tokens[0] == "127.0.0.1") {
                let host = String(tokens[1])
                if host.contains(".") && host.lowercased() != "localhost" {
                    addDomain("domain:\(host)")
                }
            } else if tokens.count == 1 && line.contains(".") && !line.contains("/") && !line.contains(":") {
                addDomain("domain:\(line)")
            }
        }

        return ParsedRuleSet(domains: domains, cidrs: cidrs)
    }

    public static func parseTuple(_ text: String, maxRules: Int = maxTotalRules) -> (domains: [String], cidrs: [String]) {
        let parsed = parse(text, maxRules: maxRules)
        return (parsed.domains, parsed.cidrs)
    }

    public static func isValidIPOrCIDR(_ candidate: String) -> Bool {
        let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let parts = trimmed.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let ipPart = String(parts[0])
        guard !ipPart.isEmpty else { return false }

        var v4 = in_addr()
        if inet_pton(AF_INET, ipPart, &v4) == 1 {
            if parts.count == 2 {
                let prefixStr = String(parts[1])
                guard !prefixStr.isEmpty,
                      prefixStr.allSatisfy({ $0.isASCII && $0.isNumber }),
                      let prefix = Int(prefixStr),
                      (0...32).contains(prefix)
                else {
                    return false
                }
            }
            return true
        }

        var v6 = in6_addr()
        if inet_pton(AF_INET6, ipPart, &v6) == 1 {
            if parts.count == 2 {
                let prefixStr = String(parts[1])
                guard !prefixStr.isEmpty,
                      prefixStr.allSatisfy({ $0.isASCII && $0.isNumber }),
                      let prefix = Int(prefixStr),
                      (0...128).contains(prefix)
                else {
                    return false
                }
            }
            return true
        }

        return false
    }

    private static func isCommentLine(_ line: String) -> Bool {
        line.hasPrefix("#") || line.hasPrefix("//") || line.hasPrefix("!") || line.hasPrefix(";")
    }

    private static func stripInlineComment(from line: String) -> String {
        var inSingleQuote = false
        var inDoubleQuote = false
        let chars = Array(line)
        var idx = 0
        while idx < chars.count {
            let ch = chars[idx]
            if ch == "'" && !inDoubleQuote {
                inSingleQuote.toggle()
            } else if ch == "\"" && !inSingleQuote {
                inDoubleQuote.toggle()
            } else if !inSingleQuote && !inDoubleQuote {
                let precededByWhitespace = idx > 0 && chars[idx - 1].isWhitespace
                if precededByWhitespace {
                    if ch == "#" || ch == ";" {
                        return String(chars[..<idx]).trimmingCharacters(in: .whitespacesAndNewlines)
                    }
                    if ch == "/" && idx + 1 < chars.count && chars[idx + 1] == "/" {
                        return String(chars[..<idx]).trimmingCharacters(in: .whitespacesAndNewlines)
                    }
                }
            }
            idx += 1
        }
        return line
    }
}
