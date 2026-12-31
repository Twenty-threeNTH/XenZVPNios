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

    /// Explicit ISO-3166-1 alpha-2 country/territory codes allowed for flag pair matching (excludes UN/EU/non-standard pairs).
    private static let validISO2FlagCodes: Set<String> = Set(canonicalCountryNames.keys).union([
        "AD", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AS", "AW", "AX", "AZ",
        "BA", "BB", "BD", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO",
        "BQ", "BS", "BT", "BV", "BW", "BY", "BZ", "CC", "CD", "CF", "CG", "CI",
        "CK", "CM", "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DJ", "DM",
        "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ET", "FJ", "FK", "FM", "FO",
        "GA", "GD", "GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ",
        "GR", "GS", "GT", "GU", "GW", "GY", "HM", "HN", "HR", "HT", "HU", "IM",
        "IO", "IQ", "IR", "IS", "JE", "JM", "JO", "KE", "KG", "KI", "KM", "KN",
        "KP", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT",
        "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK", "ML",
        "MM", "MN", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MZ", "NA",
        "NC", "NE", "NF", "NG", "NI", "NP", "NR", "NU", "OM", "PA", "PE", "PF",
        "PG", "PK", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO",
        "RS", "RW", "SA", "SB", "SC", "SD", "SH", "SI", "SJ", "SK", "SL", "SM",
        "SN", "SO", "SR", "SS", "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF",
        "TG", "TJ", "TK", "TL", "TM", "TN", "TO", "TT", "TV", "TZ", "UG", "UM",
        "UY", "UZ", "VA", "VC", "VE", "VG", "VI", "VU", "WF", "WS", "YE", "YT",
        "ZM", "ZW",
    ])

    /// Unambiguous ISO-2 codes safe for case-insensitive Unicode-scalar word-boundary matching.
    private static let unambiguousISO2Map: [String: String] = [
        "HK": "HK",
        "SG": "SG",
        "JP": "JP",
        "KH": "KH",
        "TW": "TW",
        "DE": "DE",
        "NL": "NL",
        "GB": "GB",
        "UK": "GB",
        "KR": "KR",
        "VN": "VN",
        "TH": "TH",
        "PH": "PH",
        "AU": "AU",
        "FR": "FR",
        "CH": "CH",
        "SE": "SE",
        "FI": "FI",
        "AE": "AE",
        "RU": "RU",
        "BR": "BR",
        "CN": "CN",
        "MO": "MO",
        "ES": "ES",
        "PL": "PL",
        "NZ": "NZ",
        "DK": "DK",
        "UA": "UA",
        "IL": "IL",
        "MX": "MX",
        "AR": "AR",
        "CL": "CL",
        "ZA": "ZA",
    ]

    /// Ambiguous ISO-2 codes that MUST be uppercase and pass English/VPN context rejection checks.
    private static let ambiguousISO2Codes: Set<String> = [
        "US", "MY", "ID", "IN", "IT", "TR", "CA", "IE",
    ]

    private static let contextGuardedAmbiguousPrecedingWords: Set<String> = [
        "node", "server", "system", "custom", "built", "all",
    ]

    private static let contextGuardedAmbiguousFollowingWords: Set<String> = [
        "server", "vpn", "node", "home", "office", "support", "flat", "one", "proxy", "config",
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
        ("san francisco", "US"),
        ("las vegas", "US"),
        ("new york", "US"),
        ("new delhi", "IN"),
        ("silicon valley", "US"),
        ("santa clara", "US"),
        ("kuala lumpur", "MY"),
        ("sao paulo", "BR"),
        ("abu dhabi", "AE"),
        ("tel aviv", "IL"),
        ("buenos aires", "AR"),
        ("south africa", "ZA"),
        ("new zealand", "NZ"),
        ("phnompenh", "KH"),
        ("siemreap", "KH"),
        ("losangeles", "US"),
        ("sanjose", "US"),
        ("sanfrancisco", "US"),
        ("lasvegas", "US"),
        ("newyork", "US"),
        ("newdelhi", "IN"),
        ("kualalumpur", "MY"),
        ("hochiminh", "VN"),
        ("saopaulo", "BR"),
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
        // 2. Unicode Regional Indicator flag pairs (U+1F1E6...U+1F1FF), exact contiguous run length 2
        if let flagCode = extractFlagRegionCode(from: name) {
            return makeGroup(forRegionCode: flagCode)
        }

        // 3. Country & major city keywords (non-ASCII + diacritic-folded boundary-checked ASCII)
        if let keywordCode = matchKeywordRegionCode(in: name) {
            return makeGroup(forRegionCode: keywordCode)
        }

        // 4. Unicode-scalar word-boundary ISO-2 codes (unambiguous case-insensitive; ambiguous uppercase + context check)
        if let isoCode = matchISO2Code(in: name) {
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
        var currentRun: [UInt32] = []

        func evaluateRun(_ run: [UInt32]) -> String? {
            guard run.count == 2,
                  let first = UnicodeScalar(0x41 + (run[0] - regionalIndicatorBase)),
                  let second = UnicodeScalar(0x41 + (run[1] - regionalIndicatorBase))
            else {
                return nil
            }
            var out = String.UnicodeScalarView()
            out.append(first)
            out.append(second)
            let code = normalizeRegionCode(String(out))
            return validISO2FlagCodes.contains(code) ? code : nil
        }

        for scalar in text.unicodeScalars {
            let v = scalar.value
            if (regionalIndicatorBase...regionalIndicatorEnd).contains(v) {
                currentRun.append(v)
            } else if !currentRun.isEmpty {
                if let matched = evaluateRun(currentRun) {
                    return matched
                }
                currentRun.removeAll(keepingCapacity: true)
            }
        }
        if !currentRun.isEmpty {
            return evaluateRun(currentRun)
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

        let folded = text
            .folding(options: [.diacriticInsensitive, .caseInsensitive], locale: enUSLocale)
            .replacingOccurrences(of: "ı", with: "i")

        // Check multi-word phrases first (small list) with Unicode-scalar alphabetic boundaries
        for entry in asciiMultiWordKeywords {
            if containsWordBoundaryMatch(entry.keyword, in: folded) {
                return entry.code
            }
        }

        // Single-pass Unicode-scalar alphabetic word token lookup
        let scalars = Array(folded.unicodeScalars)
        var idx = 0
        while idx < scalars.count {
            if isAlphabeticScalar(scalars[idx]) {
                let start = idx
                while idx < scalars.count && isAlphabeticScalar(scalars[idx]) {
                    idx += 1
                }
                var wordView = String.UnicodeScalarView()
                wordView.reserveCapacity(idx - start)
                for j in start..<idx {
                    wordView.append(scalars[j])
                }
                let word = String(wordView)
                if let mapped = asciiSingleWordKeywords[word] {
                    return mapped
                }
            } else {
                idx += 1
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
                let prevScalar = haystack.unicodeScalars[haystack.unicodeScalars.index(before: range.lowerBound)]
                beforeOK = !isAlphabeticScalar(prevScalar)
            }

            let afterOK: Bool
            if range.upperBound == haystack.endIndex {
                afterOK = true
            } else {
                let nextScalar = haystack.unicodeScalars[range.upperBound]
                afterOK = !isAlphabeticScalar(nextScalar)
            }

            if beforeOK && afterOK {
                return true
            }
            searchStart = range.upperBound
        }
        return false
    }

    private static func matchISO2Code(in text: String) -> String? {
        let scalars = Array(text.unicodeScalars)
        var idx = 0
        while idx < scalars.count {
            if isAlphabeticScalar(scalars[idx]) {
                let start = idx
                while idx < scalars.count && isAlphabeticScalar(scalars[idx]) {
                    idx += 1
                }
                let end = idx
                if end - start == 2,
                   isASCIIAlphaScalar(scalars[start]),
                   isASCIIAlphaScalar(scalars[start + 1])
                {
                    let s0 = scalars[start]
                    let s1 = scalars[start + 1]
                    let isUpper = isASCIIUpperScalar(s0) && isASCIIUpperScalar(s1)
                    var tokenView = String.UnicodeScalarView()
                    tokenView.append(s0)
                    tokenView.append(s1)
                    let token = String(tokenView).uppercased()

                    if let mapped = unambiguousISO2Map[token] {
                        return mapped
                    }
                    if isUpper && ambiguousISO2Codes.contains(token) {
                        if token == "US" {
                            return "US"
                        }
                        if isAllowedAmbiguousISO2Context(token: token, scalars: scalars, start: start, end: end) {
                            return token
                        }
                    }
                }
            } else {
                idx += 1
            }
        }
        return nil
    }

    private static func isAllowedAmbiguousISO2Context(
        token: String,
        scalars: [Unicode.Scalar],
        start: Int,
        end: Int
    ) -> Bool {
        let prevScalar: Unicode.Scalar? = start > 0 ? scalars[start - 1] : nil
        let nextScalar: Unicode.Scalar? = end < scalars.count ? scalars[end] : nil

        let isBracketed: Bool = {
            guard let p = prevScalar, let n = nextScalar else { return false }
            return (p == "[" && n == "]")
                || (p == "(" && n == ")")
                || (p == "{" && n == "}")
                || (p == "【" && n == "】")
        }()
        if isBracketed {
            return true
        }

        let prevWord = previousAlphabeticWord(in: scalars, before: start)?.lowercased()
        if let prevWord, contextGuardedAmbiguousPrecedingWords.contains(prevWord) {
            return false
        }

        let nextWord = nextAlphabeticWord(in: scalars, from: end)?.lowercased()
        if let nextWord, contextGuardedAmbiguousFollowingWords.contains(nextWord) {
            return false
        }

        if token == "TR" {
            let hasAdjacentPipe = hasImmediatePipeDelimiter(in: scalars, before: start, after: end)
            if !hasAdjacentPipe && nextTokenIsDigitsOnly(in: scalars, from: end) {
                return false
            }
        }

        return true
    }

    private static func previousAlphabeticWord(in scalars: [Unicode.Scalar], before start: Int) -> String? {
        var i = start - 1
        while i >= 0 && !isAlphabeticScalar(scalars[i]) {
            if isASCIIDigitScalar(scalars[i]) { return nil }
            i -= 1
        }
        guard i >= 0 else { return nil }
        let wordEnd = i + 1
        while i >= 0 && isAlphabeticScalar(scalars[i]) {
            i -= 1
        }
        let wordStart = i + 1
        var view = String.UnicodeScalarView()
        for j in wordStart..<wordEnd {
            view.append(scalars[j])
        }
        return String(view)
    }

    private static func nextAlphabeticWord(in scalars: [Unicode.Scalar], from end: Int) -> String? {
        var i = end
        while i < scalars.count && !isAlphabeticScalar(scalars[i]) {
            if isASCIIDigitScalar(scalars[i]) { return nil }
            i += 1
        }
        guard i < scalars.count else { return nil }
        let wordStart = i
        while i < scalars.count && isAlphabeticScalar(scalars[i]) {
            i += 1
        }
        var view = String.UnicodeScalarView()
        for j in wordStart..<i {
            view.append(scalars[j])
        }
        return String(view)
    }

    private static func nextTokenIsDigitsOnly(in scalars: [Unicode.Scalar], from end: Int) -> Bool {
        var i = end
        while i < scalars.count && !isAlphabeticScalar(scalars[i]) && !isASCIIDigitScalar(scalars[i]) {
            i += 1
        }
        guard i < scalars.count && isASCIIDigitScalar(scalars[i]) else {
            return false
        }
        while i < scalars.count && isASCIIDigitScalar(scalars[i]) {
            i += 1
        }
        return i >= scalars.count || !isAlphabeticScalar(scalars[i])
    }

    private static func hasImmediatePipeDelimiter(in scalars: [Unicode.Scalar], before start: Int, after end: Int) -> Bool {
        var i = start - 1
        while i >= 0 && (scalars[i] == " " || scalars[i] == "\t") {
            i -= 1
        }
        if i >= 0 && scalars[i] == "|" {
            return true
        }
        var j = end
        while j < scalars.count && (scalars[j] == " " || scalars[j] == "\t") {
            j += 1
        }
        return j < scalars.count && scalars[j] == "|"
    }

    private static func isAlphabeticScalar(_ scalar: Unicode.Scalar) -> Bool {
        scalar.properties.isAlphabetic
    }

    private static func isASCIIAlphaScalar(_ scalar: Unicode.Scalar) -> Bool {
        (scalar.value >= 0x41 && scalar.value <= 0x5A) || (scalar.value >= 0x61 && scalar.value <= 0x7A)
    }

    private static func isASCIIUpperScalar(_ scalar: Unicode.Scalar) -> Bool {
        scalar.value >= 0x41 && scalar.value <= 0x5A
    }

    private static func isASCIIDigitScalar(_ scalar: Unicode.Scalar) -> Bool {
        scalar.value >= 0x30 && scalar.value <= 0x39
    }
}
