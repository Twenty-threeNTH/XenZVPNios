import Foundation

/// Resolves a VPN node into a deterministic country/provider group for UI grouping and display.
public enum NodeCountryResolver {
    public struct CountryGroup: Hashable, Identifiable, Sendable {
        public let code: String
        public let flag: String
        public let name: String

        public var id: String { code }

        public init(code: String, flag: String, name: String) {
            self.code = code
            self.flag = flag
            self.name = name
        }
    }

    public static let warpGroup = CountryGroup(code: "WARP", flag: "☁️", name: "Cloudflare WARP")
    public static let otherGroup = CountryGroup(code: "OTHER", flag: "🌐", name: "Other")

    private static let regionalIndicatorBase: UInt32 = 0x1F1E6
    private static let regionalIndicatorEnd: UInt32 = 0x1F1FF

    private static let canonicalCountryNames: [String: String] = [
        "SG": "Singapore",
        "US": "United States",
        "JP": "Japan",
        "KH": "Cambodia",
        "HK": "Hong Kong",
        "TW": "Taiwan",
        "DE": "Germany",
        "NL": "Netherlands",
        "GB": "United Kingdom",
        "KR": "South Korea",
        "VN": "Vietnam",
        "TH": "Thailand",
        "MY": "Malaysia",
        "ID": "Indonesia",
        "PH": "Philippines",
        "IN": "India",
        "AU": "Australia",
        "CA": "Canada",
        "FR": "France",
        "CH": "Switzerland",
        "SE": "Sweden",
        "FI": "Finland",
        "TR": "Turkey",
        "AE": "United Arab Emirates",
        "RU": "Russia",
        "BR": "Brazil",
        "CN": "China",
        "MO": "Macao",
        "IT": "Italy",
        "ES": "Spain",
        "PL": "Poland",
        "IE": "Ireland",
        "AT": "Austria",
        "NO": "Norway",
        "DK": "Denmark",
        "BE": "Belgium",
        "UA": "Ukraine",
        "IL": "Israel",
        "MX": "Mexico",
        "AR": "Argentina",
        "CL": "Chile",
        "ZA": "South Africa",
        "NZ": "New Zealand",
    ]

    /// Strict uppercase ISO-2 allowlist for delimiter-bounded code matching.
    private static let iso2TokenMap: [String: String] = [
        "SG": "SG",
        "US": "US",
        "JP": "JP",
        "KH": "KH",
        "HK": "HK",
        "TW": "TW",
        "DE": "DE",
        "NL": "NL",
        "GB": "GB",
        "UK": "GB",
        "KR": "KR",
        "VN": "VN",
        "TH": "TH",
        "MY": "MY",
        "ID": "ID",
        "PH": "PH",
        "IN": "IN",
        "AU": "AU",
        "CA": "CA",
        "FR": "FR",
        "CH": "CH",
        "SE": "SE",
        "FI": "FI",
        "TR": "TR",
        "AE": "AE",
        "RU": "RU",
        "BR": "BR",
        "CN": "CN",
        "MO": "MO",
        "IT": "IT",
        "ES": "ES",
        "PL": "PL",
        "IE": "IE",
        "NZ": "NZ",
    ]

    /// Ordered ASCII country & major city keywords (multi-word phrases before single words).
    private static let asciiKeywords: [(keyword: String, code: String)] = [
        ("united states", "US"),
        ("united kingdom", "GB"),
        ("united arab emirates", "AE"),
        ("hong kong", "HK"),
        ("phnom penh", "KH"),
        ("siem reap", "KH"),
        ("ho chi minh", "VN"),
        ("south korea", "KR"),
        ("los angeles", "US"),
        ("san jose", "US"),
        ("new york", "US"),
        ("silicon valley", "US"),
        ("santa clara", "US"),
        ("kuala lumpur", "MY"),
        ("sao paulo", "BR"),
        ("são paulo", "BR"),
        ("abu dhabi", "AE"),
        ("tel aviv", "IL"),
        ("buenos aires", "AR"),
        ("south africa", "ZA"),
        ("new zealand", "NZ"),
        ("singapore", "SG"),
        ("tokyo", "JP"),
        ("osaka", "JP"),
        ("fukuoka", "JP"),
        ("japan", "JP"),
        ("hongkong", "HK"),
        ("cambodia", "KH"),
        ("bangkok", "TH"),
        ("thailand", "TH"),
        ("saigon", "VN"),
        ("hanoi", "VN"),
        ("vietnam", "VN"),
        ("seoul", "KR"),
        ("busan", "KR"),
        ("korea", "KR"),
        ("taipei", "TW"),
        ("kaohsiung", "TW"),
        ("taiwan", "TW"),
        ("seattle", "US"),
        ("ashburn", "US"),
        ("dallas", "US"),
        ("miami", "US"),
        ("chicago", "US"),
        ("phoenix", "US"),
        ("atlanta", "US"),
        ("fremont", "US"),
        ("america", "US"),
        ("usa", "US"),
        ("frankfurt", "DE"),
        ("berlin", "DE"),
        ("munich", "DE"),
        ("nuremberg", "DE"),
        ("germany", "DE"),
        ("london", "GB"),
        ("manchester", "GB"),
        ("britain", "GB"),
        ("england", "GB"),
        ("amsterdam", "NL"),
        ("rotterdam", "NL"),
        ("netherlands", "NL"),
        ("holland", "NL"),
        ("paris", "FR"),
        ("marseille", "FR"),
        ("france", "FR"),
        ("sydney", "AU"),
        ("melbourne", "AU"),
        ("perth", "AU"),
        ("australia", "AU"),
        ("mumbai", "IN"),
        ("bangalore", "IN"),
        ("bengaluru", "IN"),
        ("chennai", "IN"),
        ("delhi", "IN"),
        ("india", "IN"),
        ("malaysia", "MY"),
        ("jakarta", "ID"),
        ("indonesia", "ID"),
        ("manila", "PH"),
        ("philippines", "PH"),
        ("toronto", "CA"),
        ("vancouver", "CA"),
        ("montreal", "CA"),
        ("canada", "CA"),
        ("zurich", "CH"),
        ("geneva", "CH"),
        ("switzerland", "CH"),
        ("stockholm", "SE"),
        ("sweden", "SE"),
        ("helsinki", "FI"),
        ("finland", "FI"),
        ("istanbul", "TR"),
        ("ankara", "TR"),
        ("turkey", "TR"),
        ("turkiye", "TR"),
        ("dubai", "AE"),
        ("emirates", "AE"),
        ("uae", "AE"),
        ("moscow", "RU"),
        ("russia", "RU"),
        ("brazil", "BR"),
        ("china", "CN"),
        ("shanghai", "CN"),
        ("beijing", "CN"),
        ("shenzhen", "CN"),
        ("guangzhou", "CN"),
        ("macau", "MO"),
        ("macao", "MO"),
        ("milan", "IT"),
        ("rome", "IT"),
        ("italy", "IT"),
        ("madrid", "ES"),
        ("spain", "ES"),
        ("warsaw", "PL"),
        ("poland", "PL"),
        ("dublin", "IE"),
        ("ireland", "IE"),
        ("vienna", "AT"),
        ("austria", "AT"),
        ("oslo", "NO"),
        ("norway", "NO"),
        ("copenhagen", "DK"),
        ("denmark", "DK"),
        ("brussels", "BE"),
        ("belgium", "BE"),
        ("kyiv", "UA"),
        ("ukraine", "UA"),
        ("israel", "IL"),
        ("mexico", "MX"),
        ("argentina", "AR"),
        ("chile", "CL"),
        ("santiago", "CL"),
        ("johannesburg", "ZA"),
        ("auckland", "NZ"),
    ]

    /// CJK / Khmer region keywords commonly found in VPN subscription node names.
    private static let nonASCIIKeywords: [(keyword: String, code: String)] = [
        ("新加坡", "SG"),
        ("狮城", "SG"),
        ("香港", "HK"),
        ("日本", "JP"),
        ("东京", "JP"),
        ("東京", "JP"),
        ("大阪", "JP"),
        ("台湾", "TW"),
        ("台灣", "TW"),
        ("台北", "TW"),
        ("美國", "US"),
        ("美国", "US"),
        ("洛杉矶", "US"),
        ("圣何塞", "US"),
        ("西雅图", "US"),
        ("纽约", "US"),
        ("韩国", "KR"),
        ("韓國", "KR"),
        ("首尔", "KR"),
        ("柬埔寨", "KH"),
        ("金边", "KH"),
        ("កម្ពុជា", "KH"),
        ("ភ្នំពេញ", "KH"),
        ("泰国", "TH"),
        ("泰國", "TH"),
        ("曼谷", "TH"),
        ("越南", "VN"),
        ("胡志明", "VN"),
        ("英国", "GB"),
        ("英國", "GB"),
        ("伦敦", "GB"),
        ("德国", "DE"),
        ("德國", "DE"),
        ("法兰克福", "DE"),
        ("法国", "FR"),
        ("法國", "FR"),
        ("巴黎", "FR"),
        ("荷兰", "NL"),
        ("荷蘭", "NL"),
        ("阿姆斯特丹", "NL"),
        ("澳大利亚", "AU"),
        ("澳洲", "AU"),
        ("悉尼", "AU"),
        ("加拿大", "CA"),
        ("印度", "IN"),
        ("孟买", "IN"),
        ("马来西亚", "MY"),
        ("馬來西亞", "MY"),
        ("印尼", "ID"),
        ("印度尼西亚", "ID"),
        ("菲律宾", "PH"),
        ("俄罗斯", "RU"),
        ("俄羅斯", "RU"),
        ("土耳其", "TR"),
        ("迪拜", "AE"),
        ("巴西", "BR"),
        ("瑞士", "CH"),
        ("瑞典", "SE"),
        ("芬兰", "FI"),
    ]

    private static let enUSLocale = Locale(identifier: "en_US_POSIX")
    private static let asciiSingleWordKeywords: [String: String] = {
        var map: [String: String] = [:]
        for entry in asciiKeywords where !entry.keyword.contains(" ") {
            map[entry.keyword] = entry.code
        }
        return map
    }()
    private static let asciiMultiWordKeywords: [(keyword: String, code: String)] = {
        asciiKeywords.filter { $0.keyword.contains(" ") }
    }()

    public static func resolve(for node: VPNNode) -> CountryGroup {
        let trimmedCustom = node.customDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        // 1. Cloudflare WARP detection
        if node.protocol == .wireguard {
            let lowerName = node.name.lowercased()
            let lowerCustom = trimmedCustom.lowercased()
            let lowerServer = node.server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if lowerName.contains("warp")
                || lowerCustom.contains("warp")
                || lowerServer.contains("warp")
                || lowerServer.contains("cloudflareclient.com")
                || lowerServer.hasPrefix("162.159.192.")
                || lowerServer.hasPrefix("162.159.193.")
                || lowerServer.hasPrefix("162.159.194.")
                || lowerServer.hasPrefix("162.159.195.")
                || lowerServer.hasPrefix("162.159.196.")
                || lowerServer.hasPrefix("162.159.197.")
                || lowerServer.hasPrefix("162.159.198.")
            {
                return warpGroup
            }
        }

        if !trimmedCustom.isEmpty {
            let customResolved = resolveFromName(trimmedCustom)
            if customResolved != otherGroup {
                return customResolved
            }
        }

        return resolveFromName(node.name)
    }

    private static func resolveFromName(_ name: String) -> CountryGroup {
        // 2. Unicode Regional Indicator flag pairs (U+1F1E6...U+1F1FF)
        if let flagCode = extractFlagRegionCode(from: name) {
            return makeGroup(forRegionCode: flagCode)
        }

        // 3. Country & major city keywords (non-ASCII + boundary-checked ASCII)
        if let keywordCode = matchKeywordRegionCode(in: name) {
            return makeGroup(forRegionCode: keywordCode)
        }

        // 4. Delimiter-bounded uppercase ISO-2 codes
        if let isoCode = matchUppercaseISO2Code(in: name) {
            return makeGroup(forRegionCode: isoCode)
        }

        // 5. Fallback
        return otherGroup
    }

    public static func flagEmoji(forRegionCode code: String) -> String {
        let normalized = normalizeRegionCode(code)
        let scalars = normalized.unicodeScalars
        var iter = scalars.makeIterator()
        guard let first = iter.next(),
              let second = iter.next(),
              iter.next() == nil,
              first.value >= 0x41 && first.value <= 0x5A,
              second.value >= 0x41 && second.value <= 0x5A,
              let ind1 = UnicodeScalar(regionalIndicatorBase + (first.value - 0x41)),
              let ind2 = UnicodeScalar(regionalIndicatorBase + (second.value - 0x41))
        else {
            return "🌐"
        }
        var output = String.UnicodeScalarView()
        output.append(ind1)
        output.append(ind2)
        return String(output)
    }

    // MARK: - Internal Helpers

    private static func makeGroup(forRegionCode rawCode: String) -> CountryGroup {
        let code = normalizeRegionCode(rawCode)
        let name = canonicalCountryNames[code]
            ?? enUSLocale.localizedString(forRegionCode: code)
            ?? code
        return CountryGroup(
            code: code,
            flag: flagEmoji(forRegionCode: code),
            name: name
        )
    }

    private static func normalizeRegionCode(_ raw: String) -> String {
        let upper = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        return upper == "UK" ? "GB" : upper
    }

    private static func extractFlagRegionCode(from text: String) -> String? {
        var prev: UInt32 = 0
        for scalar in text.unicodeScalars {
            let v = scalar.value
            if (regionalIndicatorBase...regionalIndicatorEnd).contains(v) {
                if (regionalIndicatorBase...regionalIndicatorEnd).contains(prev),
                   let first = UnicodeScalar(0x41 + (prev - regionalIndicatorBase)),
                   let second = UnicodeScalar(0x41 + (v - regionalIndicatorBase))
                {
                    var out = String.UnicodeScalarView()
                    out.append(first)
                    out.append(second)
                    return normalizeRegionCode(String(out))
                }
                prev = v
            } else {
                prev = 0
            }
        }
        return nil
    }

    private static func matchKeywordRegionCode(in text: String) -> String? {
        if text.utf8.contains(where: { $0 >= 0x80 }) {
            for entry in nonASCIIKeywords {
                if text.contains(entry.keyword) {
                    return entry.code
                }
            }
        }

        let lower = text.lowercased()
        // Check multi-word phrases first (small list)
        for entry in asciiMultiWordKeywords {
            if containsWordBoundaryMatch(entry.keyword, in: lower) {
                return entry.code
            }
        }

        // Single-pass ASCII word token lookup
        var idx = lower.startIndex
        while idx < lower.endIndex {
            if isASCIILetter(lower[idx]) {
                let start = idx
                while idx < lower.endIndex && isASCIILetter(lower[idx]) {
                    idx = lower.index(after: idx)
                }
                let word = String(lower[start..<idx])
                if let mapped = asciiSingleWordKeywords[word] {
                    return mapped
                }
            } else {
                idx = lower.index(after: idx)
            }
        }
        return nil
    }

    private static func containsWordBoundaryMatch(_ needle: String, in haystack: String) -> Bool {
        var searchStart = haystack.startIndex
        while searchStart < haystack.endIndex,
              let range = haystack.range(of: needle, range: searchStart..<haystack.endIndex)
        {
            let beforeOK: Bool
            if range.lowerBound == haystack.startIndex {
                beforeOK = true
            } else {
                let prev = haystack[haystack.index(before: range.lowerBound)]
                beforeOK = !isASCIILetter(prev)
            }

            let afterOK: Bool
            if range.upperBound == haystack.endIndex {
                afterOK = true
            } else {
                let next = haystack[range.upperBound]
                afterOK = !isASCIILetter(next)
            }

            if beforeOK && afterOK {
                return true
            }
            searchStart = range.upperBound
        }
        return false
    }

    private static func matchUppercaseISO2Code(in text: String) -> String? {
        let utf8 = text.utf8
        var idx = utf8.startIndex
        while idx < utf8.endIndex {
            let b = utf8[idx]
            if isASCIIAlphaByte(b) {
                let start = idx
                var len = 0
                while idx < utf8.endIndex && isASCIIAlphaByte(utf8[idx]) {
                    idx = utf8.index(after: idx)
                    len += 1
                }
                if len == 2 {
                    let b0 = utf8[start]
                    let b1 = utf8[utf8.index(after: start)]
                    if b0 >= 0x41 && b0 <= 0x5A && b1 >= 0x41 && b1 <= 0x5A {
                        let token = String(decoding: [b0, b1], as: UTF8.self)
                        if let mapped = iso2TokenMap[token] {
                            return mapped
                        }
                    }
                }
            } else {
                idx = utf8.index(after: idx)
            }
        }
        return nil
    }

    private static func isASCIILetter(_ ch: Character) -> Bool {
        guard let ascii = ch.asciiValue else { return false }
        return isASCIIAlphaByte(ascii)
    }

    private static func isASCIIAlphaByte(_ ascii: UInt8) -> Bool {
        (ascii >= 0x41 && ascii <= 0x5A) || (ascii >= 0x61 && ascii <= 0x7A)
    }
}
