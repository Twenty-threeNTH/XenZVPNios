import Foundation

/// Generates strict XTLS/Xray-core v26.12.22 JSON configurations for iOS.
/// Emits flat outbound settings, native TUN inbound (without macOS auto-route keys),
/// freedom-firewall block outbound, rule-based DNS outbound, and zero deprecated/removed fields.
public enum XrayConfigGenerator {
    public struct GeoAssetAvailability: Equatable, Hashable, Sendable {
        public var hasGeoIP: Bool
        public var hasGeoSite: Bool
        /// Optional lowercase country code allowlist scanned from `geoip.dat`.
        /// When `nil`, any country code is assumed present when `hasGeoIP == true`.
        public var geoIPCountryCodes: Set<String>?

        public init(
            hasGeoIP: Bool = false,
            hasGeoSite: Bool = false,
            geoIPCountryCodes: Set<String>? = nil
        ) {
            self.hasGeoIP = hasGeoIP
            self.hasGeoSite = hasGeoSite
            self.geoIPCountryCodes = geoIPCountryCodes
        }

        public func supportsGeoIP(countryCode: String) -> Bool {
            guard hasGeoIP else { return false }
            let lower = countryCode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !lower.isEmpty else { return false }
            guard let codes = geoIPCountryCodes else { return true }
            return codes.contains(lower)
        }

        public static let none = GeoAssetAvailability(hasGeoIP: false, hasGeoSite: false)
        public static let both = GeoAssetAvailability(hasGeoIP: true, hasGeoSite: true)
    }

    public enum GeneratorError: LocalizedError, Equatable, Sendable {
        case noNodes
        case noSupportedNodes(String)
        case serializationFailed

        public var errorDescription: String? {
            switch self {
            case .noNodes:
                return "Add at least one VPN server node before connecting."
            case .noSupportedNodes(let detail):
                return detail
            case .serializationFailed:
                return "Failed to serialize Xray configuration to JSON."
            }
        }
    }

    internal static let builtInOutboundTags: [String] = [
        "direct", "block", "dns-out",
    ]

    internal static let reservedTags: Set<String> = [
        "direct", "block", "dns-out", "proxy", "auto", "tun-in", "lan-in",
        "dns-remote", "dns-remote-fallback", "dns-speedtest", "dns-allowlist", "dns-allowlist-direct", "dns-direct", "dns-direct-fallback", "dns-bootstrap", "dns-internal",
    ]

    internal static let validUTLSFingerprints: Set<String> = [
        "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized",
    ]

    /// Apple Software Update, System Services, OCSP, Captive Portal, and APNs domains
    /// that must bypass the VPN tunnel and resolve via direct DNS to keep iOS OTA updates and push notifications reliable.
    public static let appleSystemBypassDomains: [String] = [
        "mesu.apple.com",
        "gdmf.apple.com",
        "updates.cdn-apple.com",
        "updates-http.cdn-apple.com",
        "appldnld.apple.com",
        "swscan.apple.com",
        "swcdn.apple.com",
        "swdist.apple.com",
        "gs.apple.com",
        "gsa.apple.com",
        "gs-loc.apple.com",
        "ocsp.apple.com",
        "ocsp2.apple.com",
        "xp.apple.com",
        "configuration.apple.com",
        "captive.apple.com",
        "push.apple.com",
        "courier.push.apple.com",
        "push-apple.com.akadns.net",
        "ess.apple.com",
        "init.ess.apple.com",
        "identity.ess.apple.com",
        "tether.edge.apple",
        "time.apple.com",
        "time.cloudflare.com",
        "icloud.com",
        "apple-dns.net",
    ]

    /// Domains that must never be assigned FakeDNS bogons (`198.18.x.x` / `fc00::/18`).
    public static let fakeDNSBypassDomains: [String] = [
        "push.apple.com",
        "courier.push.apple.com",
        "captive.apple.com",
        "connectivitycheck.gstatic.com",
        "time.apple.com",
        "time.cloudflare.com",
        "ntp.org",
        "icloud.com",
        "apple-dns.net",
        "ess.apple.com",
        "gs-loc.apple.com",
        "tether.edge.apple",
        "localhost",
        "local",
        "lan",
        "home.arpa",
        "router.local",
        "stun.l.google.com",
        "stun.cloudflare.com",
        "stun.services.mozilla.com",
        "turn.cloudflare.com",
        "discord.gg",
        "discord.media",
        "discordapp.com",
    ]

    /// AI services and Cloudflare CAPTCHA domains routed via WARP when `warpSelectiveMode` is enabled.
    public static let selectiveWARPDomains: [String] = [
        "openai.com",
        "chatgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "anthropic.com",
        "claude.ai",
        "gemini.google.com",
        "generativelanguage.googleapis.com",
        "aistudio.google.com",
        "perplexity.ai",
        "grok.com",
        "x.ai",
        "challenges.cloudflare.com",
        "turnstile.cloudflare.com",
    ]

    /// Apple APNs IPv4 CIDR block (AS714, Apple HT203609) for kernel and Xray Push Fast-Lane bypass.
    public static let appleAPNsIPv4CIDRs: [String] = [
        "17.0.0.0/8",
    ]

    /// Apple APNs IPv6 CIDR prefixes for kernel and Xray Push Fast-Lane bypass.
    public static let appleAPNsIPv6CIDRs: [String] = [
        "2620:149:a44::/48",
        "2403:300:a42::/48",
        "2403:300:a51::/48",
        "2a01:b740:a42::/48",
    ]

    /// Speedtest and Apple Mensura domains protected from AdBlock false positives and FakeDNS bogons.
    public static let speedtestAllowDomains: [String] = [
        "speedtest.net",
        "ooklaserver.net",
        "speedtestcustom.com",
        "mensura.cdn-apple.com",
    ]

    /// Explicit private/LAN CIDRs for 100% offline LAN bypass without requiring `geoip.dat`.
    public static let privateNetworkCIDRs: [String] = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "224.0.0.0/4",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
        "ff00::/8",
    ]

    /// Deterministic IPv4 bootstrap IPs for well-known DoH/DoQ hostnames to prevent DNS chicken-and-egg stalls.
    internal static let wellKnownDNSBootstrapHosts: [String: [String]] = [
        "dns.google": ["8.8.8.8", "8.8.4.4"],
        "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
        "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
        "security.cloudflare-dns.com": ["1.1.1.2", "1.0.0.2"],
        "dns.quad9.net": ["9.9.9.9", "149.112.112.112"],
        "dns.adguard-dns.com": ["94.140.14.14", "94.140.15.15"],
        "family.adguard-dns.com": ["94.140.14.15", "94.140.15.16"],
        "unfiltered.adguard-dns.com": ["94.140.140.140", "94.140.140.141"],
        "d.adguard-dns.com": ["94.140.14.14", "94.140.15.15"],
        "dns.nextdns.io": ["45.90.28.0", "45.90.30.0"],
        "freedns.controld.com": ["76.76.2.2", "76.76.10.2"],
        "dns.adguard.com": ["94.140.14.14", "94.140.15.15"],
        "family.cloudflare-dns.com": ["1.1.1.3", "1.0.0.3"],
        "mozilla.cloudflare-dns.com": ["104.16.248.249", "104.16.249.249"],
        "doh.dns.sb": ["185.222.222.222", "45.11.45.11"],
        "dns.mullvad.net": ["194.242.2.2"],
        "doh.opendns.com": ["208.67.222.222", "208.67.220.220"],
        "dns.alidns.com": ["223.5.5.5", "223.6.6.6"],
        "doh.pub": ["1.12.12.12", "120.53.53.53"],
        "doh.cleanbrowsing.org": ["185.228.168.9", "185.228.169.9"],
    ]

    internal static let wellKnownDNSBootstrapIPv6Hosts: [String: [String]] = [
        "dns.google": ["2001:4860:4860::8888", "2001:4860:4860::8844"],
        "cloudflare-dns.com": ["2606:4700:4700::1111", "2606:4700:4700::1001"],
        "one.one.one.one": ["2606:4700:4700::1111", "2606:4700:4700::1001"],
        "security.cloudflare-dns.com": ["2606:4700:4700::1112", "2606:4700:4700::1002"],
        "dns.quad9.net": ["2620:fe::fe", "2620:fe::9"],
        "dns.adguard-dns.com": ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        "family.adguard-dns.com": ["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
        "unfiltered.adguard-dns.com": ["2a10:50c0::1:ff", "2a10:50c0::2:ff"],
        "d.adguard-dns.com": ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        "dns.nextdns.io": ["2a07:a8c0::", "2a07:a8c1::"],
        "freedns.controld.com": ["2606:1a40::", "2606:1a40:1::"],
        "dns.adguard.com": ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
        "family.cloudflare-dns.com": ["2606:4700:4700::1113", "2606:4700:4700::1003"],
        "mozilla.cloudflare-dns.com": ["2606:4700::6810:f8f9", "2606:4700::6810:f9f9"],
        "doh.dns.sb": ["2a09::", "2a11::"],
        "dns.mullvad.net": ["2a07:e340::2"],
        "doh.opendns.com": ["2620:119:35::35", "2620:119:53::53"],
        "dns.alidns.com": ["2400:3200::1", "2400:3200:baba::1"],
        "doh.cleanbrowsing.org": ["2a0d:2a00:1::2", "2a0d:2a00:2::2"],
    ]

    internal static func wellKnownDNSBootstrapHostsForNetwork(
        _ host: String,
        includeIPv6: Bool,
        networkHasIPv4: Bool = true
    ) -> [String]? {
        let lower = host.lowercased()
        let v4 = wellKnownDNSBootstrapHosts[lower] ?? []
        if !networkHasIPv4 {
            let v6 = wellKnownDNSBootstrapIPv6Hosts[lower] ?? []
            if !v6.isEmpty {
                return v6
            }
            return v4.isEmpty ? nil : v4
        }
        let v6 = includeIPv6 ? (wellKnownDNSBootstrapIPv6Hosts[lower] ?? []) : []
        let combined = v4 + v6
        return combined.isEmpty ? nil : combined
    }

    public struct RouteMatchResult: Equatable, Sendable {
        public let input: String
        public let ruleTag: String
        public let outboundTarget: String // "direct", "proxy", "warp", "block"
        public let dnsLayer: String
        public let isAllowlisted: Bool
        public let reason: String

        public init(
            input: String,
            ruleTag: String,
            outboundTarget: String,
            dnsLayer: String,
            isAllowlisted: Bool,
            reason: String
        ) {
            self.input = input
            self.ruleTag = ruleTag
            self.outboundTarget = outboundTarget
            self.dnsLayer = dnsLayer
            self.isAllowlisted = isAllowlisted
            self.reason = reason
        }
    }

    /// Simulates top-to-bottom Xray routing and DNS selection for a domain or IP input.
    public static func simulateRouteMatch(
        input rawInput: String,
        settings: VPNSettings,
        activeNodeTag: String = "proxy",
        warpNodeTag: String? = nil,
        geoAssets: GeoAssetAvailability = .none,
        networkHasIPv4: Bool = true,
        serviceNodeTags: [String: String] = [:]
    ) -> RouteMatchResult {
        let trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return RouteMatchResult(input: rawInput, ruleTag: "none", outboundTarget: "direct", dnsLayer: "none", isAllowlisted: false, reason: "Empty input.")
        }

        // Normalize URL paste to host if user entered https://example.com/path
        let candidate: String
        if trimmed.contains("://"), let url = URL(string: trimmed), let host = url.host, !host.isEmpty {
            candidate = cleanHost(host).lowercased()
        } else {
            candidate = cleanHost(trimmed).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        }

        if settings.routingMode == .direct {
            return RouteMatchResult(input: candidate, ruleTag: "direct-all", outboundTarget: "direct", dnsLayer: "dns-direct", isAllowlisted: false, reason: "Direct mode routes all traffic directly.")
        }

        let isIP = isIPAddress(candidate)
        let isAllowlisted = !isIP && AdBlockRules.isDomainAllowlisted(candidate, allowlist: settings.adBlockAllowlist)
        let enabledCustomRules = settings.customRules.filter {
            $0.enabled && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }

        if isIP {
            if settings.bypassLAN && isIPInCIDRs(candidate, cidrs: privateNetworkCIDRs) {
                return RouteMatchResult(input: candidate, ruleTag: "lan-bypass", outboundTarget: "direct", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Matches RFC1918 / link-local / LAN CIDR bypass.")
            }
            if settings.bypassAPNs {
                let apnsCIDRs = (settings.enableIPv6 || !networkHasIPv4)
                    ? (appleAPNsIPv4CIDRs + appleAPNsIPv6CIDRs)
                    : appleAPNsIPv4CIDRs
                if isIPInCIDRs(candidate, cidrs: apnsCIDRs) {
                    return RouteMatchResult(input: candidate, ruleTag: "apns-ip", outboundTarget: "direct", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Matches Apple APNs Push Fast-Lane CIDR.")
                }
            }
            if settings.routingMode == .rule {
                for (index, rule) in enabledCustomRules.enumerated() where rule.action == .direct && rule.matchType == .ipCIDR {
                    if let cidr = validatedCIDR(rule.value), isIPInCIDRs(candidate, cidrs: [cidr]) {
                        return RouteMatchResult(input: candidate, ruleTag: "custom-direct-\(index)", outboundTarget: "direct", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Matches custom CIDR rule \(cidr).")
                    }
                }
            }
            for (index, rule) in enabledCustomRules.enumerated() where rule.action == .block && rule.matchType == .ipCIDR {
                if let cidr = validatedCIDR(rule.value), isIPInCIDRs(candidate, cidrs: [cidr]) {
                    return RouteMatchResult(input: candidate, ruleTag: "custom-block-\(index)", outboundTarget: "block", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Matches custom CIDR rule \(cidr).")
                }
            }
            for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled && ruleSet.action == .block {
                if let matchedTag = ruleSetMatchingCIDRTag(ruleSet, index: index, ip: candidate, geoAssets: geoAssets) {
                    return RouteMatchResult(input: candidate, ruleTag: matchedTag, outboundTarget: "block", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Blocked by rule-set '\(ruleSet.name)' CIDR.")
                }
            }
            if settings.routingMode == .rule {
                for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled && ruleSet.action == .direct {
                    if let matchedTag = ruleSetMatchingCIDRTag(ruleSet, index: index, ip: candidate, geoAssets: geoAssets) {
                        return RouteMatchResult(input: candidate, ruleTag: matchedTag, outboundTarget: "direct", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Matches rule-set '\(ruleSet.name)' CIDR.")
                    }
                }
                for (index, rule) in enabledCustomRules.enumerated() where rule.action == .proxy && rule.matchType == .ipCIDR {
                    if let cidr = validatedCIDR(rule.value), isIPInCIDRs(candidate, cidrs: [cidr]) {
                        return RouteMatchResult(input: candidate, ruleTag: "custom-proxy-\(index)", outboundTarget: "proxy", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Matches custom CIDR rule \(cidr).")
                    }
                }
                for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled && ruleSet.action == .proxy {
                    if let matchedTag = ruleSetMatchingCIDRTag(ruleSet, index: index, ip: candidate, geoAssets: geoAssets) {
                        return RouteMatchResult(input: candidate, ruleTag: matchedTag, outboundTarget: "proxy", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Matches rule-set '\(ruleSet.name)' CIDR.")
                    }
                }
                if settings.regionalBypass != .none {
                    let staticCIDRs = settings.regionalBypass.staticRegionalIPv4CIDRs
                    if !staticCIDRs.isEmpty && isIPInCIDRs(candidate, cidrs: staticCIDRs) {
                        return RouteMatchResult(input: candidate, ruleTag: "regional-\(settings.regionalBypass.rawValue)-geoip", outboundTarget: "direct", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Matches static \(settings.regionalBypass.rawValue.uppercased()) IPv4 CIDR block.")
                    }
                }
            }
            if !settings.enableIPv6 && settings.blockIPv6Leaks && networkHasIPv4 && candidate.contains(":") {
                return RouteMatchResult(input: candidate, ruleTag: "block-ipv6-leak", outboundTarget: "block", dnsLayer: "direct-ip", isAllowlisted: false, reason: "IPv6 traffic blocked by IPv6 Leak Guard.")
            }
            let catchAll = settings.routingMode == .global ? "global-proxy" : "default-proxy"
            return RouteMatchResult(input: candidate, ruleTag: catchAll, outboundTarget: "proxy", dnsLayer: "direct-ip", isAllowlisted: false, reason: "Falls through to active proxy outbound (\(activeNodeTag)).")
        }

        // Domain evaluation matching buildRoutingConfig order
        let remoteDNS = normalizeDNSAddress(settings.effectiveRemoteDNS, isDirect: false, fallback: VPNSettings.defaultRemoteDNS, networkHasIPv4: networkHasIPv4)
        let filteringRemote = isRemoteDNSFiltering(settings: settings, resolvedRemoteHost: remoteDNS.host)

        if settings.bypassAPNs && AdBlockRules.isDomainAllowlisted(candidate, allowlist: appleSystemBypassDomains) {
            return RouteMatchResult(input: candidate, ruleTag: "apple-ota-apns", outboundTarget: "direct", dnsLayer: "dns-direct", isAllowlisted: isAllowlisted, reason: "Matches Apple System/OTA/APNs Push Fast-Lane bypass.")
        }

        let bypassDomains = settings.customBypassDomains.compactMap { AdBlockRules.normalizeDomain($0) }
        if isAllowlisted {
            if settings.routingMode == .rule && shouldRouteDomainDirect(
                candidate,
                settings: settings,
                bypassDomains: bypassDomains,
                enabledCustomRules: enabledCustomRules,
                geoAssets: geoAssets
            ) {
                return RouteMatchResult(input: candidate, ruleTag: "allowlist-bypass-direct", outboundTarget: "direct", dnsLayer: "dns-allowlist-direct", isAllowlisted: true, reason: "Allowlisted by user; bypasses AdBlock & AdGuard DoH and routes direct.")
            }
            return RouteMatchResult(input: candidate, ruleTag: "allowlist-bypass", outboundTarget: "proxy", dnsLayer: "dns-allowlist", isAllowlisted: true, reason: "Allowlisted by user; bypasses AdBlock & AdGuard DoH and routes via proxy.")
        }

        let speedtestDomains = effectiveSpeedtestAllowDomains(bypassDomains: bypassDomains, enabledCustomRules: enabledCustomRules, serviceOverrides: settings.serviceRoutingOverrides)
        let includeSpeedtest = settings.adBlockEnabled
            || (!settings.enableIPv6 && settings.blockIPv6Leaks)
            || settings.enableFakeIP
        let protectedDomains = includeSpeedtest
            ? deduplicated(speedtestDomains + AdBlockRules.exitIPProbeDomains)
            : AdBlockRules.exitIPProbeDomains
        if AdBlockRules.isDomainAllowlisted(candidate, allowlist: protectedDomains) {
            return RouteMatchResult(input: candidate, ruleTag: "speedtest-allow", outboundTarget: "proxy", dnsLayer: "dns-speedtest", isAllowlisted: false, reason: "Protected speedtest or exit-IP verification endpoint.")
        }

        if settings.routingMode == .rule {
            for (index, rule) in enabledCustomRules.enumerated() where rule.action == .direct && rule.matchType != .ipCIDR {
                if customRuleMatchesDomain(rule, domain: candidate) {
                    return RouteMatchResult(input: candidate, ruleTag: "custom-direct-\(index)", outboundTarget: "direct", dnsLayer: "dns-direct", isAllowlisted: false, reason: "Matches custom \(rule.matchType.rawValue) rule '\(rule.value)'.")
                }
            }
        }

        for (index, rule) in enabledCustomRules.enumerated() where rule.action == .block && rule.matchType != .ipCIDR {
            if customRuleMatchesDomain(rule, domain: candidate) {
                return RouteMatchResult(input: candidate, ruleTag: "custom-block-\(index)", outboundTarget: "block", dnsLayer: "dns-out (NXDOMAIN)", isAllowlisted: false, reason: "Matches custom \(rule.matchType.rawValue) rule '\(rule.value)'.")
            }
        }

        for group in ServiceRoutingGroup.allCases where settings.serviceRoutingOverrides[group.rawValue] == .block {
            if AdBlockRules.isDomainAllowlisted(candidate, allowlist: group.domains) {
                return RouteMatchResult(input: candidate, ruleTag: "service-\(group.rawValue)-block", outboundTarget: "block", dnsLayer: "dns-out (NXDOMAIN)", isAllowlisted: false, reason: "Blocked by \(group.displayName) service override.")
            }
        }

        for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled && ruleSet.action == .block {
            if ruleSetMatchesDomain(ruleSet, domain: candidate, geoAssets: geoAssets) {
                return RouteMatchResult(input: candidate, ruleTag: "ruleset-\(index)-block", outboundTarget: "block", dnsLayer: "dns-out (NXDOMAIN)", isAllowlisted: false, reason: "Blocked by rule-set '\(ruleSet.name)'.")
            }
        }

        if settings.adBlockEnabled && AdBlockRules.isDomainAllowlisted(candidate, allowlist: AdBlockRules.effectiveDomainSuffixes(excluding: settings.adBlockAllowlist)) {
            return RouteMatchResult(input: candidate, ruleTag: "adblock", outboundTarget: "block", dnsLayer: "dns-out (NXDOMAIN)", isAllowlisted: false, reason: "Blocked by local compact AdBlock list.")
        }

        if settings.routingMode == .rule {
            for group in ServiceRoutingGroup.allCases where settings.serviceRoutingOverrides[group.rawValue] == .direct {
                if AdBlockRules.isDomainAllowlisted(candidate, allowlist: group.domains) {
                    return RouteMatchResult(input: candidate, ruleTag: "service-\(group.rawValue)-direct", outboundTarget: "direct", dnsLayer: "dns-direct", isAllowlisted: false, reason: "Matches \(group.displayName) service override.")
                }
            }
            for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled && ruleSet.action == .direct {
                if ruleSetMatchesDomain(ruleSet, domain: candidate, geoAssets: geoAssets) {
                    return RouteMatchResult(input: candidate, ruleTag: "ruleset-\(index)-direct", outboundTarget: "direct", dnsLayer: "dns-direct", isAllowlisted: false, reason: "Matches rule-set '\(ruleSet.name)'.")
                }
            }
            if AdBlockRules.isDomainAllowlisted(candidate, allowlist: bypassDomains) {
                return RouteMatchResult(input: candidate, ruleTag: "custom-bypass", outboundTarget: "direct", dnsLayer: "dns-direct", isAllowlisted: false, reason: "Matches user custom bypass domain.")
            }
            // Explicit per-service node pins take precedence over selective WARP so user-selected exits are honored.
            for group in ServiceRoutingGroup.allCases {
                let overrideAction = settings.serviceRoutingOverrides[group.rawValue]
                guard overrideAction != .block,
                      overrideAction != .direct,
                      let pinnedTag = serviceNodeTags[group.rawValue],
                      !pinnedTag.isEmpty
                else {
                    continue
                }
                if AdBlockRules.isDomainAllowlisted(candidate, allowlist: group.domains) {
                    return RouteMatchResult(input: candidate, ruleTag: "service-\(group.rawValue)-node", outboundTarget: pinnedTag, dnsLayer: "dns-remote", isAllowlisted: false, reason: "Pinned \(group.displayName) service to node '\(pinnedTag)'.")
                }
            }
        }

        if settings.warpSelectiveMode, let warpNodeTag, !warpNodeTag.isEmpty,
           AdBlockRules.isDomainAllowlisted(candidate, allowlist: selectiveWARPDomains)
        {
            return RouteMatchResult(input: candidate, ruleTag: "selective-warp", outboundTarget: "warp", dnsLayer: "dns-remote", isAllowlisted: false, reason: "Matches Selective WARP AI/CAPTCHA rule (via \(warpNodeTag)).")
        }

        if settings.routingMode == .rule {
            for (index, rule) in enabledCustomRules.enumerated() where rule.action == .proxy && rule.matchType != .ipCIDR {
                if customRuleMatchesDomain(rule, domain: candidate) {
                    return RouteMatchResult(input: candidate, ruleTag: "custom-proxy-\(index)", outboundTarget: "proxy", dnsLayer: "dns-remote", isAllowlisted: false, reason: "Matches custom \(rule.matchType.rawValue) rule '\(rule.value)'.")
                }
            }
            for group in ServiceRoutingGroup.allCases where settings.serviceRoutingOverrides[group.rawValue] == .proxy {
                if let pinnedTag = serviceNodeTags[group.rawValue], !pinnedTag.isEmpty {
                    continue
                }
                if AdBlockRules.isDomainAllowlisted(candidate, allowlist: group.domains) {
                    return RouteMatchResult(input: candidate, ruleTag: "service-\(group.rawValue)-proxy", outboundTarget: "proxy", dnsLayer: "dns-remote", isAllowlisted: false, reason: "Matches \(group.displayName) service override.")
                }
            }
            for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled && ruleSet.action == .proxy {
                if ruleSetMatchesDomain(ruleSet, domain: candidate, geoAssets: geoAssets) {
                    return RouteMatchResult(input: candidate, ruleTag: "ruleset-\(index)-proxy", outboundTarget: "proxy", dnsLayer: "dns-remote", isAllowlisted: false, reason: "Matches rule-set '\(ruleSet.name)'.")
                }
            }
            if settings.regionalBypass != .none {
                let regional = settings.regionalBypass.curatedBypassDomains + (settings.regionalBypass.countryTLDSuffix.map { [$0] } ?? [])
                if AdBlockRules.isDomainAllowlisted(candidate, allowlist: regional) {
                    return RouteMatchResult(input: candidate, ruleTag: "regional-\(settings.regionalBypass.rawValue)-domain", outboundTarget: "direct", dnsLayer: "dns-direct", isAllowlisted: false, reason: "Matches \(settings.regionalBypass.rawValue.uppercased()) regional direct bypass.")
                }
            }
        }

        let catchAll = settings.routingMode == .global ? "global-proxy" : "default-proxy"
        let dnsLabel = settings.enableFakeIP ? "fakedns -> dns-remote" : (filteringRemote ? "dns-remote (filtering)" : "dns-remote")
        return RouteMatchResult(input: candidate, ruleTag: catchAll, outboundTarget: "proxy", dnsLayer: dnsLabel, isAllowlisted: false, reason: "Routes through active proxy outbound (\(activeNodeTag)).")
    }

    private static func ruleSetMatchingCIDRTag(
        _ ruleSet: RemoteRuleSet,
        index: Int,
        ip: String,
        geoAssets: GeoAssetAvailability
    ) -> String? {
        let cidrs = deduplicated(ruleSet.cachedCIDRs.compactMap { validatedCIDR($0) })
        guard !cidrs.isEmpty, isIPInCIDRs(ip, cidrs: cidrs) else { return nil }
        let domains = deduplicated(ruleSet.cachedDomains.compactMap {
            formatCachedRuleDomain($0, geoAssets: geoAssets)
        })
        let baseTag = "ruleset-\(index)-\(ruleSet.action.rawValue)"
        return domains.isEmpty ? baseTag : "\(baseTag)-ip"
    }

    private static func customRuleMatchesDomain(_ rule: CustomRoutingRule, domain: String) -> Bool {
        let val = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !val.isEmpty else { return false }
        switch rule.matchType {
        case .domain:
            return domain == val
        case .domainSuffix:
            return domain == val || domain.hasSuffix("." + val)
        case .domainKeyword:
            return domain.contains(val)
        case .ipCIDR:
            return false
        }
    }

    internal static func ruleSetMatchesDomain(_ ruleSet: RemoteRuleSet, domain: String, geoAssets: GeoAssetAvailability) -> Bool {
        for raw in ruleSet.cachedDomains {
            guard let formatted = formatCachedRuleDomain(raw, geoAssets: geoAssets) else { continue }
            if formatted.hasPrefix("full:") {
                if domain == formatted.dropFirst(5) { return true }
            } else if formatted.hasPrefix("domain:") {
                let suffix = String(formatted.dropFirst(7))
                if domain == suffix || domain.hasSuffix("." + suffix) { return true }
            } else if formatted.hasPrefix("keyword:") {
                if domain.contains(String(formatted.dropFirst(8))) { return true }
            }
        }
        return false
    }

    internal static func isIPInCIDRs(_ rawIP: String, cidrs: [String]) -> Bool {
        var ip4 = in_addr()
        if inet_pton(AF_INET, rawIP, &ip4) == 1 {
            let ipValue = UInt32(bigEndian: ip4.s_addr)
            for cidr in cidrs {
                let parts = cidr.split(separator: "/", maxSplits: 1)
                guard parts.count == 2, let prefix = Int(parts[1]), (0...32).contains(prefix) else { continue }
                var net4 = in_addr()
                guard inet_pton(AF_INET, String(parts[0]), &net4) == 1 else { continue }
                let netValue = UInt32(bigEndian: net4.s_addr)
                let mask: UInt32 = prefix == 0 ? 0 : (UInt32.max << (32 - prefix))
                if (ipValue & mask) == (netValue & mask) {
                    return true
                }
            }
            return false
        }
        var ip6 = in6_addr()
        if inet_pton(AF_INET6, rawIP, &ip6) == 1 {
            let ipBytes = withUnsafeBytes(of: &ip6) { Array($0) }
            for cidr in cidrs {
                let parts = cidr.split(separator: "/", maxSplits: 1)
                guard parts.count == 2, let prefix = Int(parts[1]), (0...128).contains(prefix) else { continue }
                var net6 = in6_addr()
                guard inet_pton(AF_INET6, String(parts[0]), &net6) == 1 else { continue }
                let netBytes = withUnsafeBytes(of: &net6) { Array($0) }
                let fullBytes = prefix / 8
                let remBits = prefix % 8
                var matched = true
                if fullBytes > 0 {
                    for i in 0..<fullBytes where ipBytes[i] != netBytes[i] {
                        matched = false
                        break
                    }
                }
                if matched && remBits > 0 {
                    let mask: UInt8 = 0xFF << (8 - remBits)
                    if (ipBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask) {
                        matched = false
                    }
                }
                if matched { return true }
            }
        }
        return false
    }

    internal static func effectiveSpeedtestAllowDomains(
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule],
        serviceOverrides: [String: ServiceRoutingAction] = [:]
    ) -> [String] {
        var extraOverrides = bypassDomains + enabledCustomRules.map(\.value)
        for group in ServiceRoutingGroup.allCases {
            if let action = serviceOverrides[group.rawValue], action == .direct || action == .block {
                extraOverrides.append(contentsOf: group.domains)
            }
        }
        let overrides = extraOverrides
            .map {
                $0.trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased()
                    .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            }
            .filter { !$0.isEmpty }
        guard !overrides.isEmpty else { return speedtestAllowDomains }
        return speedtestAllowDomains.filter { domain in
            let lower = domain.lowercased()
            return !overrides.contains { override in
                override == lower
                    || override.hasSuffix("." + lower)
                    || lower.hasSuffix("." + override)
            }
        }
    }

    private static let ansiRegex = try? NSRegularExpression(pattern: "(?:\\x1B\\[[0-9;]*[A-Za-z]|\\[[0-9;]+m)")
    private static let goDurationRegex = try? NSRegularExpression(pattern: "^(?:[0-9]+(?:\\.[0-9]+)?(?:ns|us|µs|ms|s|m|h))+$")

    /// Computes deterministic Xray outbound tags matching `generate(...)` 1:1.
    /// Avoids built-in reserved tags and prefixes of `direct`/`block`/`dns-out` so Xray's prefix-based
    /// balancer/observatory selectors never match built-in outbounds.
    public static func outboundTagMap(for nodes: [VPNNode]) -> [UUID: String] {
        var usedTags: Set<String> = reservedTags
        var map: [UUID: String] = [:]
        for node in nodes {
            map[node.id] = makeUniqueTag(from: node.name, fallback: node.protocol.shortTag, used: &usedTags)
        }
        return map
    }

    /// Returns a user-facing warning when `settings.strictTLSVerification` is enabled on a node
    /// whose `tls.insecure` flag is set without REALITY or a pinned certificate SHA-256.
    /// Generated and normalized Xray configs never emit `allowInsecure: true`.
    public static func tlsSecurityWarning(for node: VPNNode, settings: VPNSettings) -> String? {
        guard settings.strictTLSVerification,
              let tls = node.tls,
              tls.enabled,
              tls.insecure
        else {
            return nil
        }
        let hasReality = !(tls.realityPublicKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasPin = !(tls.pinnedPeerCertSha256?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        guard !hasReality && !hasPin else {
            return nil
        }
        return "Strict TLS verification is enabled for '\(node.displayName)'. Insecure TLS bypass is blocked; add a SHA-256 certificate pin (pcs) or Verify Cert Name (vcn) to connect securely."
    }

    /// Generates an Xray-core v26.12.22 configuration with all geoip/geosite references disabled
    /// so missing or corrupt geo assets never prevent startup.
    public static func generateNonGeoFallbackConfig(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        settings: VPNSettings,
        preResolvedHosts: [String: [String]] = [:],
        networkHasIPv4: Bool = true,
        highMemoryProfile: Bool = false,
        quarantinedNodeIDs: Set<UUID> = [],
        lanBindAddress: String? = nil,
        sidecarBridgeOutbounds: [[String: Any]] = [],
        enableLoopbackDirectRule: Bool = false
    ) throws -> String {
        try generate(
            nodes: nodes,
            activeNodeID: activeNodeID,
            settings: settings,
            preResolvedHosts: preResolvedHosts,
            geoAssets: .none,
            networkHasIPv4: networkHasIPv4,
            highMemoryProfile: highMemoryProfile,
            quarantinedNodeIDs: quarantinedNodeIDs,
            lanBindAddress: lanBindAddress,
            sidecarBridgeOutbounds: sidecarBridgeOutbounds,
            enableLoopbackDirectRule: enableLoopbackDirectRule
        )
    }

    public static func generate(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        settings: VPNSettings,
        preResolvedHosts: [String: [String]] = [:],
        geoAssets: GeoAssetAvailability = .none,
        networkHasIPv4: Bool = true,
        highMemoryProfile: Bool = false,
        quarantinedNodeIDs: Set<UUID> = [],
        lanBindAddress: String? = nil,
        sidecarBridgeOutbounds: [[String: Any]] = [],
        enableLoopbackDirectRule: Bool = false
    ) throws -> String {
        guard !nodes.isEmpty else {
            throw GeneratorError.noNodes
        }

        let allNodesByID = Dictionary(nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let supportedNodes = nodes.filter(\.isXraySupported)
        guard !supportedNodes.isEmpty else {
            let reason = nodes.compactMap(\.xrayCompatibilityWarning).first
                ?? "None of the configured nodes are supported by Xray-core v26."
            throw GeneratorError.noSupportedNodes(reason)
        }

        if !settings.autoSelectFastest,
           let activeNodeID,
           let requestedActive = allNodesByID[activeNodeID],
           !requestedActive.isXraySupported
        {
            let reason = requestedActive.xrayCompatibilityWarning
                ?? "The selected node '\(requestedActive.name)' is not supported by Xray-core v26."
            throw GeneratorError.noSupportedNodes(reason)
        }

        let normalizedPreResolved = Dictionary(
            preResolvedHosts.map { (cleanHost($0.key).lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )

        // Build deterministic bootstrap hosts for sslip.io/nip.io/xip.io and pre-resolved servers
        var bootstrapHosts: [String: [String]] = [:]
        var proxyServerHostnames: [String] = []
        for node in supportedNodes {
            let key = cleanHost(node.server).lowercased()
            guard !key.isEmpty, !isIPAddress(key) else { continue }
            if !proxyServerHostnames.contains(key) {
                proxyServerHostnames.append(key)
            }
            guard bootstrapHosts[key] == nil else { continue }
            if let embeddedIP = extractEmbeddedIP(from: key) {
                bootstrapHosts[key] = [embeddedIP]
            } else if let resolved = normalizedPreResolved[key] {
                let filtered = filterPreResolvedIPs(resolved, includeIPv6: settings.enableIPv6 || !networkHasIPv4)
                if !filtered.isEmpty {
                    bootstrapHosts[key] = filtered
                }
            }
        }
        var dnsBootstrapHostCandidates = [
            normalizeDNSAddress(settings.effectiveRemoteDNS, isDirect: false, fallback: VPNSettings.defaultRemoteDNS, networkHasIPv4: networkHasIPv4).host,
            normalizeDNSAddress(settings.directDNS, isDirect: true, fallback: "local", networkHasIPv4: networkHasIPv4).host,
        ].compactMap { $0 }
        dnsBootstrapHostCandidates.append(contentsOf: resolvedSplitDNSEntries(
            settings: settings,
            networkHasIPv4: networkHasIPv4,
            forceDirect: settings.routingMode == .direct
        ).compactMap(\.host))
        for rawDNSHost in dnsBootstrapHostCandidates {
            let key = cleanHost(rawDNSHost).lowercased()
            guard !key.isEmpty, !isIPAddress(key), bootstrapHosts[key] == nil else { continue }
            if let resolved = normalizedPreResolved[key] {
                let filtered = filterPreResolvedIPs(resolved, includeIPv6: settings.enableIPv6 || !networkHasIPv4)
                if !filtered.isEmpty {
                    bootstrapHosts[key] = filtered
                }
            }
        }

        let nodeTagsByID = outboundTagMap(for: nodes)
        let supportedNodesByID = Dictionary(supportedNodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let wgDetourHops = wireGuardDetourHopIDs(in: supportedNodesByID)
        var supportedNodeTags: [String] = []
        var nonQuarantinedNodeTags: [String] = []
        var outbounds: [[String: Any]] = []
        var warpNodeTag: String?
        var warpEndpointIPs: [String] = []
        var warpEndpointPorts: [Int] = []

        for node in supportedNodes {
            guard let tag = nodeTagsByID[node.id] else { continue }
            supportedNodeTags.append(tag)
            if !quarantinedNodeIDs.contains(node.id) {
                nonQuarantinedNodeTags.append(tag)
            }
            if warpNodeTag == nil && NodeCountryResolver.resolve(for: node) == NodeCountryResolver.warpGroup {
                warpNodeTag = tag
            }
            let detourTag = resolveDetourTag(for: node, nodesByID: supportedNodesByID, tagsByID: nodeTagsByID)
            if node.isCloudflareWARPNode && detourTag == nil {
                let serverHost = cleanHost(node.server)
                if isIPAddress(serverHost) {
                    warpEndpointIPs.append(serverHost)
                } else if let resolved = bootstrapHosts[serverHost.lowercased()] {
                    warpEndpointIPs.append(contentsOf: resolved)
                }
                if (1...65535).contains(node.port) {
                    warpEndpointPorts.append(node.port)
                }
            }
            outbounds.append(buildOutbound(
                node: node,
                tag: tag,
                detour: detourTag,
                settings: settings,
                networkHasIPv4: networkHasIPv4,
                disableMultiplex: wgDetourHops.contains(node.id)
            ))
        }

        let activeNodeTag: String
        if let activeNodeID, supportedNodesByID[activeNodeID] != nil, let tag = nodeTagsByID[activeNodeID] {
            activeNodeTag = tag
        } else {
            activeNodeTag = supportedNodeTags[0]
        }

        let hasWireGuard = supportedNodes.contains { $0.protocol == .wireguard }
        let useFakeIP = settings.enableFakeIP && !hasWireGuard && settings.routingMode != .direct
        let useBalancer = settings.autoSelectFastest && settings.routingMode != .direct && supportedNodeTags.count > 1

        let balancerNodeTags = nonQuarantinedNodeTags.isEmpty ? supportedNodeTags : nonQuarantinedNodeTags
        let balancerFallbackTag = balancerNodeTags.contains(activeNodeTag) ? activeNodeTag : balancerNodeTags[0]

        let supportedNodeTagSet = Set(supportedNodeTags)
        var serviceNodeTags: [String: String] = [:]
        for group in ServiceRoutingGroup.allCases {
            let overrideAction = settings.serviceRoutingOverrides[group.rawValue]
            guard overrideAction != .direct && overrideAction != .block else { continue }
            if let targetNodeID = settings.serviceRoutingNodeIDs[group.rawValue],
               let targetTag = nodeTagsByID[targetNodeID],
               supportedNodeTagSet.contains(targetTag)
            {
                serviceNodeTags[group.rawValue] = targetTag
            }
        }

        let bypassDomains = settings.customBypassDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let enabledCustomRules = settings.customRules.filter {
            $0.enabled && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        let speedtestDomains = effectiveSpeedtestAllowDomains(
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            serviceOverrides: settings.serviceRoutingOverrides
        )

        outbounds.append(buildDirectOutbound(settings: settings, networkHasIPv4: networkHasIPv4))
        outbounds.append(buildBlockOutbound())
        outbounds.append(buildDNSOutbound(
            settings: settings,
            speedtestDomains: speedtestDomains,
            enabledCustomRules: enabledCustomRules,
            useFakeIP: useFakeIP,
            geoAssets: geoAssets,
            networkHasIPv4: networkHasIPv4
        ))

        var usedOutboundTags = Set(outbounds.compactMap { ($0["tag"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
        var appendedSidecarCount = 0
        for rawSidecar in sidecarBridgeOutbounds {
            guard let tag = (rawSidecar["tag"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !tag.isEmpty,
                  let proto = (rawSidecar["protocol"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !proto.isEmpty
            else {
                continue
            }
            let lowerTag = tag.lowercased()
            guard !builtInOutboundTags.contains(lowerTag), usedOutboundTags.insert(lowerTag).inserted else {
                continue
            }
            outbounds.append(sanitizeTLSAndTransportDict(rawSidecar, parentKeyLower: nil))
            appendedSidecarCount += 1
        }

        let dnsConfig = buildDNSConfig(
            settings: settings,
            bootstrapHosts: bootstrapHosts,
            proxyServerHostnames: proxyServerHostnames,
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            speedtestDomains: speedtestDomains,
            useFakeIP: useFakeIP,
            geoAssets: geoAssets,
            networkHasIPv4: networkHasIPv4
        )

        let tunInbound = buildTUNInbound(settings: settings, useFakeIP: useFakeIP)
        var inbounds: [[String: Any]] = [tunInbound]
        if settings.lanSharingEnabled, let lanInbound = buildLANInbound(settings: settings, bindAddress: lanBindAddress) {
            inbounds.append(lanInbound)
        }

        let routingConfig = buildRoutingConfig(
            settings: settings,
            activeNodeTag: activeNodeTag,
            supportedNodeTags: useBalancer ? balancerNodeTags : supportedNodeTags,
            useBalancer: useBalancer,
            useFakeIP: useFakeIP,
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            speedtestDomains: speedtestDomains,
            geoAssets: geoAssets,
            networkHasIPv4: networkHasIPv4,
            warpNodeTag: warpNodeTag,
            balancerFallbackTag: balancerFallbackTag,
            serviceNodeTags: serviceNodeTags,
            warpEndpointIPs: warpEndpointIPs,
            warpEndpointPorts: warpEndpointPorts,
            enableLoopbackDirectRule: enableLoopbackDirectRule || appendedSidecarCount > 0
        )

        let logLevel = normalizeXrayLogLevel(settings.logLevel)
        let bufferSize = highMemoryProfile ? 256 : 64

        var root: [String: Any] = [
            "log": [
                "loglevel": logLevel,
                "access": "none",
            ],
            "stats": [:] as [String: Any],
            "policy": [
                "levels": [
                    "0": [
                        "handshake": 4,
                        "connIdle": 90,
                        "uplinkOnly": 2,
                        "downlinkOnly": 5,
                        "bufferSize": bufferSize,
                    ] as [String: Any],
                    "1": [
                        "handshake": 4,
                        "connIdle": 180,
                        "uplinkOnly": 2,
                        "downlinkOnly": 5,
                        "bufferSize": bufferSize,
                    ] as [String: Any],
                ],
                "system": [
                    "statsInboundUplink": false,
                    "statsInboundDownlink": false,
                    "statsOutboundUplink": true,
                    "statsOutboundDownlink": true,
                ],
            ] as [String: Any],
            "dns": dnsConfig,
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": routingConfig,
        ]

        if let fakeDNS = buildFakeDNS(settings: settings, useFakeIP: useFakeIP) {
            root["fakeDns"] = fakeDNS
        }

        if useBalancer {
            let clampedInterval = max(60, min(3600, settings.urlTestIntervalSeconds))
            root["burstObservatory"] = [
                "subjectSelector": balancerNodeTags,
                "pingConfig": [
                    "destination": validatedHTTPURL(settings.urlTestURL),
                    "interval": "\(clampedInterval)s",
                    "sampling": 2,
                    "timeout": "5s",
                    "httpMethod": "HEAD",
                ] as [String: Any],
            ] as [String: Any]
        }

        return try serialize(root)
    }

    /// Generates a minimal zero-TUN, zero-log Xray-core v26.12.22 configuration containing only
    /// the target node outbound (tag `"test-proxy"`), any cycle-free detour chain hops, and the
    /// `"direct"` freedom outbound for ephemeral `LibXrayTestNode` latency and WARP+ verification.
    public static func generateSingleNodeTestConfig(
        node: VPNNode,
        allNodes: [VPNNode] = [],
        settings: VPNSettings = VPNSettings(),
        preResolvedHosts: [String: [String]] = [:],
        timeoutSeconds: Int = 6,
        networkHasIPv4: Bool = true
    ) throws -> String {
        guard node.isXraySupported else {
            let reason = node.xrayCompatibilityWarning
                ?? "The selected node '\(node.name)' is not supported by Xray-core v26."
            throw GeneratorError.noSupportedNodes(reason)
        }

        var supportedByID: [UUID: VPNNode] = [:]
        var supportedList: [VPNNode] = []
        for candidate in [node] + allNodes where candidate.isXraySupported {
            if supportedByID[candidate.id] == nil {
                supportedByID[candidate.id] = candidate
                supportedList.append(candidate)
            }
        }

        var chain: [VPNNode] = [node]
        var visited: Set<UUID> = [node.id]
        var current = node
        while let nextID = current.detourNodeID,
              !visited.contains(nextID),
              let nextNode = supportedByID[nextID],
              !wouldCreateDetourCycle(nodeID: current.id, proposedDetourID: nextID, in: supportedList)
        {
            chain.append(nextNode)
            visited.insert(nextID)
            current = nextNode
        }

        let normalizedPreResolved = Dictionary(
            preResolvedHosts.map { (cleanHost($0.key).lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )

        var bootstrapHosts: [String: [String]] = [:]
        for chainNode in chain {
            let key = cleanHost(chainNode.server).lowercased()
            guard !key.isEmpty, !isIPAddress(key), bootstrapHosts[key] == nil else { continue }
            if let embeddedIP = extractEmbeddedIP(from: key) {
                bootstrapHosts[key] = [embeddedIP]
            } else if let resolved = normalizedPreResolved[key] {
                let filtered = resolved.filter { addr in
                    let trimmed = addr.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard isIPAddress(trimmed) else { return false }
                    return (settings.enableIPv6 || !networkHasIPv4) || !trimmed.contains(":")
                }
                if !filtered.isEmpty {
                    bootstrapHosts[key] = deduplicated(filtered)
                }
            }
        }

        var outbounds: [[String: Any]] = []
        for idx in chain.indices {
            let tag = idx == 0 ? "test-proxy" : "test-detour-\(idx)"
            let detourTag: String? = (idx + 1 < chain.count) ? "test-detour-\(idx + 1)" : nil
            let isUpstreamOfWireGuard = chain[..<idx].contains(where: { $0.protocol == .wireguard })
            outbounds.append(buildOutbound(
                node: chain[idx],
                tag: tag,
                detour: detourTag,
                settings: settings,
                networkHasIPv4: networkHasIPv4,
                disableMultiplex: isUpstreamOfWireGuard
            ))
        }
        outbounds.append(buildDirectOutbound(settings: settings, networkHasIPv4: networkHasIPv4))

        let testDirectDNS = networkHasIPv4 ? "udp+local://1.1.1.1:53" : defaultDirectIPv6UDPAddress
        var dns: [String: Any] = [
            "servers": [
                [
                    "address": testDirectDNS,
                    "tag": "dns-direct",
                ] as [String: Any],
            ],
            "queryStrategy": (!settings.enableIPv6 && networkHasIPv4) ? "UseIPv4" : "UseIP",
        ]
        if !bootstrapHosts.isEmpty {
            dns["hosts"] = bootstrapHosts
        }

        let handshakeTimeout = max(4, timeoutSeconds)
        let levelPolicy: [String: Any] = [
            "handshake": handshakeTimeout,
            "connIdle": 30,
            "uplinkOnly": 2,
            "downlinkOnly": 5,
        ]
        let root: [String: Any] = [
            "policy": [
                "levels": [
                    "0": levelPolicy,
                    "1": levelPolicy,
                ],
            ] as [String: Any],
            "dns": dns,
            "outbounds": outbounds,
            "routing": [
                "domainStrategy": "AsIs",
                "rules": [] as [[String: Any]],
            ] as [String: Any],
        ]

        return try serialize(root)
    }

    /// Collects all upstream entry hop UUIDs along cycle-free detour chains used by WireGuard nodes.
    internal static func wireGuardDetourHopIDs(in nodesByID: [UUID: VPNNode]) -> Set<UUID> {
        var result: Set<UUID> = []
        for node in nodesByID.values where node.protocol == .wireguard {
            guard let firstHopID = node.detourNodeID,
                  firstHopID != node.id,
                  nodesByID[firstHopID] != nil
            else {
                continue
            }
            var visited: Set<UUID> = [node.id]
            var chainHops: [UUID] = []
            var cursor: UUID? = firstHopID
            var hasCycle = false
            while let currentID = cursor {
                if visited.contains(currentID) {
                    hasCycle = true
                    break
                }
                guard let currentNode = nodesByID[currentID] else {
                    break
                }
                visited.insert(currentID)
                chainHops.append(currentID)
                cursor = currentNode.detourNodeID
            }
            if !hasCycle {
                result.formUnion(chainHops)
            }
        }
        return result
    }

    /// Returns true if pointing `nodeID` through `proposedDetourID` would form a self-loop or multi-hop cycle.
    public static func wouldCreateDetourCycle(nodeID: UUID, proposedDetourID: UUID, in nodes: [VPNNode]) -> Bool {
        if proposedDetourID == nodeID { return true }
        let nodesByID = Dictionary(nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var visited: Set<UUID> = [nodeID]
        var cursor: UUID? = proposedDetourID
        while let currentID = cursor {
            if visited.contains(currentID) {
                return true
            }
            visited.insert(currentID)
            cursor = nodesByID[currentID]?.detourNodeID
        }
        return false
    }

    /// Normalizes a raw Xray JSON payload for iOS `NEPacketTunnelProvider` and Xray-core v26.12.22 compatibility:
    /// ensures `tun-in` (without macOS auto-route keys), tunes stats/policy telemetry, upgrades legacy
    /// `vnext`/`servers`/`blackhole`/`blockDelay`/`proxySettings`/`allowInsecure`/`nonIPQuery`/`blockTypes`/
    /// `wsSettings.headers.Host`, replaces `geoip:private`/`geoip:kh`, strips `geosite:category-ads-all`,
    /// and ensures DNS servers avoid `"localhost"`.
    public static func normalizeRawXrayConfig(
        _ rawJSON: String,
        settings: VPNSettings,
        preResolvedHosts: [String: [String]] = [:],
        geoAssets: GeoAssetAvailability = .none,
        networkHasIPv4: Bool = true,
        highMemoryProfile: Bool = false
    ) throws -> String {
        guard let data = rawJSON.data(using: .utf8),
              var root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            throw GeneratorError.serializationFailed
        }

        // 1. Log & stats/policy telemetry
        var logDict = (root["log"] as? [String: Any]) ?? [:]
        let existingLevel = (logDict["loglevel"] as? String) ?? settings.logLevel
        logDict["loglevel"] = normalizeXrayLogLevel(existingLevel)
        if logDict["access"] == nil {
            logDict["access"] = "none"
        }
        root["log"] = logDict

        if root["stats"] == nil {
            root["stats"] = [:] as [String: Any]
        }

        let activeLevel = settings.gamingModeEnabled ? 1 : 0
        let maxBufferSize = highMemoryProfile ? 256 : 64
        func normalizePolicyLevel(
            _ existing: [String: Any]?,
            defaultConnIdle: Int,
            defaultUplinkOnly: Int,
            defaultDownlinkOnly: Int
        ) -> [String: Any] {
            var level = existing ?? [
                "handshake": 4,
                "connIdle": defaultConnIdle,
                "uplinkOnly": defaultUplinkOnly,
                "downlinkOnly": defaultDownlinkOnly,
                "bufferSize": maxBufferSize,
            ]
            if let raw = level["bufferSize"], !(raw is Bool) {
                if let intVal = raw as? Int {
                    if intVal <= 0 || intVal > maxBufferSize {
                        level["bufferSize"] = maxBufferSize
                    }
                } else if let doubleVal = raw as? Double {
                    if !doubleVal.isFinite || doubleVal <= 0 || doubleVal > Double(maxBufferSize) {
                        level["bufferSize"] = maxBufferSize
                    }
                } else {
                    level["bufferSize"] = maxBufferSize
                }
            } else {
                level["bufferSize"] = maxBufferSize
            }
            return level
        }

        var policy = (root["policy"] as? [String: Any]) ?? [:]
        var levels = (policy["levels"] as? [String: Any]) ?? [:]
        levels["0"] = normalizePolicyLevel(
            levels["0"] as? [String: Any],
            defaultConnIdle: 90,
            defaultUplinkOnly: 2,
            defaultDownlinkOnly: 5
        )
        levels["1"] = normalizePolicyLevel(
            levels["1"] as? [String: Any],
            defaultConnIdle: 180,
            defaultUplinkOnly: 2,
            defaultDownlinkOnly: 5
        )
        policy["levels"] = levels
        var systemPolicy = (policy["system"] as? [String: Any]) ?? [:]
        systemPolicy["statsInboundUplink"] = false
        systemPolicy["statsInboundDownlink"] = false
        systemPolicy["statsOutboundUplink"] = true
        systemPolicy["statsOutboundDownlink"] = true
        policy["system"] = systemPolicy
        root["policy"] = policy

        // 2. Detect explicit (case-insensitive) or implicit DNS-server FakeDNS, then normalize TUN inbound for iOS
        let existingFakeDNSKeys = root.keys.filter { $0.caseInsensitiveCompare("fakeDns") == .orderedSame }
        let dnsUsesFakeDNS: Bool = {
            guard let dns = root["dns"] as? [String: Any],
                  let rawServers = dns["servers"] as? [Any]
            else {
                return false
            }
            return rawServers.contains { entry in
                if let str = entry as? String {
                    return str.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "fakedns"
                }
                if let dict = entry as? [String: Any], let addr = dict["address"] as? String {
                    return addr.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "fakedns"
                }
                return false
            }
        }()
        let hasFakeDNS = !existingFakeDNSKeys.isEmpty || dnsUsesFakeDNS
        var inbounds = (root["inbounds"] as? [[String: Any]]) ?? []
        if let tunIndex = inbounds.firstIndex(where: { ($0["protocol"] as? String)?.lowercased() == "tun" }) {
            var tun = inbounds[tunIndex]
            if (tun["tag"] as? String)?.isEmpty ?? true {
                tun["tag"] = "tun-in"
            }
            var tunSettings = (tun["settings"] as? [String: Any]) ?? [:]
            tunSettings["name"] = "utun0"
            tunSettings["mtu"] = effectiveTUNMTU(for: settings)
            tunSettings["userLevel"] = activeLevel
            tunSettings.removeValue(forKey: "autoOutboundsInterface")
            tunSettings.removeValue(forKey: "autoSystemRoutingTable")
            tun["settings"] = tunSettings
            inbounds[tunIndex] = tun
        } else {
            inbounds.insert(buildTUNInbound(settings: settings, useFakeIP: hasFakeDNS), at: 0)
        }
        for idx in inbounds.indices {
            var inbound = inbounds[idx]
            let inboundTag = (inbound["tag"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let inboundProto = (inbound["protocol"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            if inboundTag == "lan-in" || inboundProto == "mixed" {
                var lanSettings = (inbound["settings"] as? [String: Any]) ?? [:]
                lanSettings["userLevel"] = activeLevel
                inbound["settings"] = lanSettings
                inbounds[idx] = inbound
            }
        }
        if settings.lanSharingEnabled,
           !inbounds.contains(where: { ($0["tag"] as? String) == "lan-in" }),
           let lan = buildLANInbound(settings: settings)
        {
            inbounds.append(lan)
        }
        root["inbounds"] = inbounds.map { sanitizeTLSAndTransportDict($0, parentKeyLower: nil) }

        // 3. Synthesize fakeDns when implied by dns.servers, or clamp existing fakeDns poolSize to 1...4096
        if existingFakeDNSKeys.isEmpty,
           dnsUsesFakeDNS,
           let synthesized = buildFakeDNS(settings: settings, useFakeIP: true)
        {
            root["fakeDns"] = synthesized
        } else {
            for fakeKey in existingFakeDNSKeys {
                if var pools = root[fakeKey] as? [[String: Any]] {
                    for idx in pools.indices {
                        clampFakeDNSPoolSize(&pools[idx])
                    }
                    root[fakeKey] = pools
                } else if var singlePool = root[fakeKey] as? [String: Any] {
                    clampFakeDNSPoolSize(&singlePool)
                    root[fakeKey] = singlePool
                }
            }
        }

        // Strip removed top-level transport and reverse sections (case-insensitive)
        for key in Array(root.keys) {
            let lower = key.lowercased()
            if lower == "transport" || lower == "reverse" {
                root.removeValue(forKey: key)
            }
        }

        // 4. Upgrade legacy Xray outbounds to v26.12.22 schema and drop removed QUIC transport outbounds
        let builtInProtocols: Set<String> = ["freedom", "blackhole", "dns", "loopback"]
        var droppedQUICTags: Set<String> = []
        var dnsOutboundTags: Set<String> = ["dns-out"]
        var proxyServerHostnames: [String] = []
        var hasRemainingProxyOutbound = false

        if let rawOutbounds = root["outbounds"] as? [[String: Any]] {
            var normalizedOutbounds: [[String: Any]] = []
            normalizedOutbounds.reserveCapacity(rawOutbounds.count)
            for rawOutbound in rawOutbounds {
                let rawProto = (rawOutbound["protocol"] as? String)?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased() ?? ""
                let rawTag = (rawOutbound["tag"] as? String)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let rawStream = lookupCaseInsensitive(forKey: "streamsettings", in: rawOutbound) as? [String: Any]
                let rawNetwork = (rawStream.flatMap { lookupCaseInsensitive(forKey: "network", in: $0) } as? String)?
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased() ?? ""

                if !builtInProtocols.contains(rawProto) && rawNetwork == "quic" {
                    if !rawTag.isEmpty {
                        droppedQUICTags.insert(rawTag.lowercased())
                    }
                    continue
                }

                if rawProto == "dns" && !rawTag.isEmpty {
                    dnsOutboundTags.insert(rawTag.lowercased())
                }

                let normalized = normalizeRawOutbound(
                    rawOutbound,
                    geoAssets: geoAssets,
                    networkHasIPv4: networkHasIPv4,
                    activeLevel: activeLevel
                )
                normalizedOutbounds.append(normalized)

                if !builtInProtocols.contains(rawProto) {
                    hasRemainingProxyOutbound = true
                    let normSettings = (normalized["settings"] as? [String: Any]) ?? [:]
                    if rawProto == "wireguard" {
                        if let peers = lookupCaseInsensitive(forKey: "peers", in: normSettings) as? [[String: Any]] {
                            for peer in peers {
                                if let endpoint = lookupCaseInsensitive(forKey: "endpoint", in: peer) as? String,
                                   let host = extractHostFromEndpoint(endpoint)
                                {
                                    let key = cleanHost(host).lowercased()
                                    if !key.isEmpty && !isIPAddress(key) && !proxyServerHostnames.contains(key) {
                                        proxyServerHostnames.append(key)
                                    }
                                }
                            }
                        }
                    } else if let rawAddr = lookupCaseInsensitive(forKey: "address", in: normSettings) as? String {
                        let key = cleanHost(rawAddr).lowercased()
                        if !key.isEmpty && !isIPAddress(key) && !proxyServerHostnames.contains(key) {
                            proxyServerHostnames.append(key)
                        }
                    }
                }
            }
            if !droppedQUICTags.isEmpty && !hasRemainingProxyOutbound {
                throw GeneratorError.noSupportedNodes("Legacy QUIC transport was removed in Xray-core 26.12.22. Switch to XHTTP (stream-one H3), VLESS REALITY, or Hysteria2.")
            }
            root["outbounds"] = normalizedOutbounds
        }

        // 5. Normalize DNS config (relax UseIPv4 when !networkHasIPv4, strip localhost & unavailable geo references, deduplicate tags, pin DoH & pre-resolved hosts)
        let normalizedPreResolved = Dictionary(
            preResolvedHosts.map { (cleanHost($0.key).lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )
        if var dns = root["dns"] as? [String: Any] {
            if !networkHasIPv4,
               let qs = dns["queryStrategy"] as? String,
               qs.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare("UseIPv4") == .orderedSame
            {
                dns["queryStrategy"] = "UseIP"
            }
            if let rawServers = dns["servers"] as? [Any] {
                var cleanedServers: [Any] = []
                var seenTags: Set<String> = []
                var pinnedDNSNames: [String] = []
                for entry in rawServers {
                    if let str = entry as? String {
                        let lower = str.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                        if lower == "fakedns" {
                            cleanedServers.append(str)
                            continue
                        }
                        let normalized = normalizeDNSAddress(str, isDirect: lower == "local" || lower == "localhost", fallback: VPNSettings.defaultRemoteDNS, networkHasIPv4: networkHasIPv4)
                        cleanedServers.append(normalized.address)
                        if let host = normalized.host {
                            pinnedDNSNames.append(host)
                        }
                    } else if var serverDict = entry as? [String: Any] {
                        if let domains = serverDict["domains"] as? [String] {
                            let filteredDomains = domains.filter { entry in
                                let lower = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                                if lower == "geosite:category-ads-all" { return false }
                                if lower.hasPrefix("geosite:") && !geoAssets.hasGeoSite { return false }
                                return true
                            }
                            if !domains.isEmpty && filteredDomains.isEmpty {
                                continue
                            }
                            serverDict["domains"] = filteredDomains
                        }
                        if !geoAssets.hasGeoIP {
                            for ipKey in ["expectIPs", "expectedIPs", "unexpectedIPs"] {
                                if let ips = serverDict[ipKey] as? [String] {
                                    let filteredIPs = ips.filter {
                                        !$0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("geoip:")
                                    }
                                    if !ips.isEmpty && filteredIPs.isEmpty {
                                        serverDict.removeValue(forKey: ipKey)
                                    } else {
                                        serverDict[ipKey] = filteredIPs
                                    }
                                }
                            }
                        }
                        if let addr = serverDict["address"] as? String {
                            let lower = addr.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if lower != "fakedns" {
                                let isDirect = (serverDict["tag"] as? String)?.lowercased().contains("direct") == true
                                    || (serverDict["tag"] as? String)?.lowercased().contains("bootstrap") == true
                                    || lower == "local" || lower == "localhost"
                                let normalized = normalizeDNSAddress(addr, isDirect: isDirect, fallback: isDirect ? "local" : VPNSettings.defaultRemoteDNS, networkHasIPv4: networkHasIPv4)
                                serverDict["address"] = normalized.address
                                if let host = normalized.host {
                                    pinnedDNSNames.append(host)
                                }
                            }
                        }
                        if let tag = serverDict["tag"] as? String, !tag.isEmpty {
                            var uniqueTag = tag
                            var n = 2
                            while seenTags.contains(uniqueTag) {
                                uniqueTag = "\(tag)-\(n)"
                                n += 1
                            }
                            seenTags.insert(uniqueTag)
                            serverDict["tag"] = uniqueTag
                        }
                        cleanedServers.append(serverDict)
                    } else {
                        cleanedServers.append(entry)
                    }
                }

                let includeIPv6 = settings.enableIPv6 || !networkHasIPv4
                let uniquePinnedDNSNames = deduplicated(
                    pinnedDNSNames.map { cleanHost($0).lowercased() }.filter { !$0.isEmpty && !isIPAddress($0) }
                )
                let uniqueProxyHosts = deduplicated(
                    proxyServerHostnames.map { cleanHost($0).lowercased() }.filter { !$0.isEmpty && !isIPAddress($0) }
                )
                let pinnedDNSSet = Set(uniquePinnedDNSNames)
                let hostCandidates = deduplicated(uniquePinnedDNSNames + uniqueProxyHosts)

                if !hostCandidates.isEmpty {
                    var hosts = (dns["hosts"] as? [String: Any]) ?? [:]
                    for host in hostCandidates {
                        if let existing = lookupCaseInsensitive(forKey: host, in: hosts), !(existing is NSNull) {
                            continue
                        }
                        if let resolved = normalizedPreResolved[host] {
                            let filtered = filterPreResolvedIPs(resolved, includeIPv6: includeIPv6)
                            if !filtered.isEmpty {
                                hosts[host] = filtered
                                continue
                            }
                        }
                        if pinnedDNSSet.contains(host),
                           let knownIPs = wellKnownDNSBootstrapHostsForNetwork(
                               host,
                               includeIPv6: includeIPv6,
                               networkHasIPv4: networkHasIPv4
                           )
                        {
                            hosts[host] = knownIPs
                        }
                    }
                    if !hosts.isEmpty {
                        dns["hosts"] = hosts
                    }

                    let finalHosts = (dns["hosts"] as? [String: Any]) ?? [:]
                    var coveredFullHosts: Set<String> = []
                    for server in cleanedServers {
                        guard let dict = server as? [String: Any] else { continue }
                        let tagLower = (dict["tag"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
                        let addr = (dict["address"] as? String) ?? ""
                        let isDirectBootstrapServer = tagLower == "dns-bootstrap"
                            || tagLower.hasPrefix("dns-bootstrap-")
                            || isDirectIPDNSAddress(addr)
                        guard isDirectBootstrapServer, let domains = dict["domains"] as? [String] else { continue }
                        for domain in domains {
                            let dl = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if dl.hasPrefix("full:") {
                                coveredFullHosts.insert(String(dl.dropFirst(5)))
                            }
                        }
                    }

                    let unpinnedHosts = uniquePinnedDNSNames.filter { host in
                        if let existing = lookupCaseInsensitive(forKey: host, in: finalHosts), !(existing is NSNull) {
                            return false
                        }
                        return !coveredFullHosts.contains(host)
                    }
                    if !unpinnedHosts.isEmpty {
                        var bootstrapTag = "dns-bootstrap"
                        var idx = 2
                        while seenTags.contains(bootstrapTag) {
                            bootstrapTag = "dns-bootstrap-\(idx)"
                            idx += 1
                        }
                        seenTags.insert(bootstrapTag)
                        let bootstrapServer: [String: Any] = [
                            "address": networkHasIPv4 ? "udp+local://1.1.1.1:53" : defaultDirectIPv6UDPAddress,
                            "tag": bootstrapTag,
                            "domains": unpinnedHosts.map { "full:\($0)" },
                            "skipFallback": true,
                        ]
                        cleanedServers.insert(bootstrapServer, at: 0)
                    }
                }
                dns["servers"] = cleanedServers
            }
            root["dns"] = dns
        }

        // 6. Enforce UDP-only dns-hijack, drop references to removed QUIC tags, relax block-ipv6-leak when !networkHasIPv4, replace geoip:private/geoip:kh, drop geosite:category-ads-all
        if var routing = root["routing"] as? [String: Any] {
            if !droppedQUICTags.isEmpty,
               let balancers = routing["balancers"] as? [[String: Any]]
            {
                var cleanedBalancers: [[String: Any]] = []
                for var balancer in balancers {
                    if let selector = balancer["selector"] as? [String] {
                        balancer["selector"] = selector.filter {
                            !droppedQUICTags.contains($0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
                        }
                    }
                    if let fallback = balancer["fallbackTag"] as? String,
                       droppedQUICTags.contains(fallback.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
                    {
                        balancer.removeValue(forKey: "fallbackTag")
                    }
                    cleanedBalancers.append(balancer)
                }
                routing["balancers"] = cleanedBalancers
            }
            if let rules = routing["rules"] as? [[String: Any]] {
                var cleanedRules: [[String: Any]] = []
                for var rule in rules {
                    let ruleTag = (rule["ruleTag"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
                    let outboundTag = (rule["outboundTag"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
                    if !droppedQUICTags.isEmpty && droppedQUICTags.contains(outboundTag) {
                        continue
                    }
                    let portStr: String? = {
                        if let p = rule["port"] as? String {
                            return p.trimmingCharacters(in: .whitespacesAndNewlines)
                        } else if !(rule["port"] is Bool), let pInt = rule["port"] as? Int {
                            return String(pInt)
                        }
                        return nil
                    }()

                    if !networkHasIPv4 && outboundTag == "block" {
                        if let rawIPs = rule["ip"] as? [String] {
                            let remainingIPs = rawIPs.filter { entry in
                                let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
                                return trimmed != "::/0" && trimmed != "0::/0"
                            }
                            if !rawIPs.isEmpty && remainingIPs.isEmpty {
                                continue
                            }
                            if remainingIPs.count != rawIPs.count {
                                rule["ip"] = remainingIPs
                            }
                        } else if ruleTag == "block-ipv6-leak" {
                            continue
                        }
                    }

                    if dnsOutboundTags.contains(outboundTag) && (ruleTag == "dns-hijack" || portStr == "53" || portStr == "53-53") {
                        rule["network"] = "udp"
                    }

                    if let ipList = rule["ip"] as? [String] {
                        var expanded: [String] = []
                        for entry in ipList {
                            let lower = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if lower == "geoip:private" && !geoAssets.hasGeoIP {
                                expanded.append(contentsOf: privateNetworkCIDRs)
                            } else if lower == "geoip:kh" {
                                expanded.append(contentsOf: RegionalBypassCountry.cambodiaIPv4CIDRs)
                            } else if lower.hasPrefix("geoip:") && !geoAssets.hasGeoIP {
                                continue
                            } else {
                                expanded.append(entry)
                            }
                        }
                        if !ipList.isEmpty && expanded.isEmpty { continue }
                        rule["ip"] = deduplicated(expanded)
                    }
                    if let domainList = rule["domain"] as? [String] {
                        let filtered = domainList.filter { entry in
                            let lower = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if lower == "geosite:category-ads-all" { return false }
                            if lower.hasPrefix("geosite:") && !geoAssets.hasGeoSite { return false }
                            return true
                        }
                        if !domainList.isEmpty && filtered.isEmpty { continue }
                        rule["domain"] = filtered
                    }
                    cleanedRules.append(rule)
                }
                routing["rules"] = cleanedRules
            }
            root["routing"] = routing
        }

        return try serialize(root)
    }

    private static func clampFakeDNSPoolSize(_ pool: inout [String: Any]) {
        guard let raw = pool["poolSize"], !(raw is Bool) else {
            pool["poolSize"] = 4096
            return
        }
        if let size = raw as? Int {
            if size <= 0 || size > 4096 {
                pool["poolSize"] = 4096
            }
        } else if let size = raw as? Double {
            if !size.isFinite || size <= 0 || size > 4096 {
                pool["poolSize"] = 4096
            }
        } else {
            pool["poolSize"] = 4096
        }
    }

    private static func coerceFirewallDelayRange(_ raw: Any?) -> String {
        guard let raw, !(raw is Bool) else { return "0" }
        if let intVal = raw as? Int {
            return (0...Int(Int32.max)).contains(intVal) ? String(intVal) : "0"
        }
        guard let str = raw as? String else { return "0" }
        let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "0" }
        let parts = trimmed.split(separator: "-", omittingEmptySubsequences: false)
        if parts.count == 1 {
            guard parts[0].allSatisfy({ $0.isASCII && $0.isNumber }),
                  let val = Int32(parts[0]),
                  val >= 0
            else {
                return "0"
            }
            return String(val)
        }
        if parts.count == 2 {
            guard parts[0].allSatisfy({ $0.isASCII && $0.isNumber }),
                  parts[1].allSatisfy({ $0.isASCII && $0.isNumber }),
                  let lo = Int32(parts[0]),
                  let hi = Int32(parts[1]),
                  lo >= 0,
                  hi >= lo
            else {
                return "0"
            }
            return "\(lo)-\(hi)"
        }
        return "0"
    }

    private static func stripQType28(from raw: Any?) -> (value: Any?, isEmpty: Bool) {
        guard let raw, !(raw is Bool) else { return (raw, false) }
        if let num = raw as? Int {
            return num == 28 ? (nil, true) : (num, false)
        }
        if let str = raw as? String {
            let parts = str.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard !parts.isEmpty else { return (str, false) }
            let filtered = parts.filter { $0 != "28" && !$0.isEmpty }
            if filtered.isEmpty {
                return (nil, true)
            }
            if filtered.count == parts.count {
                return (str, false)
            }
            return (filtered.joined(separator: ","), false)
        }
        return (raw, false)
    }

    private static func filterPreResolvedIPs(_ resolved: [String], includeIPv6: Bool) -> [String] {
        let filtered = resolved.compactMap { addr -> String? in
            let trimmed = addr.trimmingCharacters(in: .whitespacesAndNewlines)
            guard isIPAddress(trimmed) else { return nil }
            return (includeIPv6 || !trimmed.contains(":")) ? trimmed : nil
        }
        return deduplicated(filtered)
    }

    private static func isDirectIPDNSAddress(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              let host = url.host,
              !host.isEmpty
        else {
            return false
        }
        return scheme.hasSuffix("+local") && isIPAddress(cleanHost(host))
    }

    private static func extractHostFromEndpoint(_ endpoint: String) -> String? {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasPrefix("["), let closeIdx = trimmed.firstIndex(of: "]") {
            return String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeIdx])
        }
        if let colonIdx = trimmed.lastIndex(of: ":") {
            let hostPart = String(trimmed[..<colonIdx])
            if !hostPart.contains(":") {
                return hostPart
            }
        }
        return trimmed
    }

    private static func sortedCaseInsensitiveKeys(_ targetLower: String, in dict: [String: Any]) -> [String] {
        dict.keys.filter { $0.lowercased() == targetLower }.sorted { lhs, rhs in
            let lhsExact = (lhs == targetLower)
            let rhsExact = (rhs == targetLower)
            if lhsExact != rhsExact { return lhsExact }
            return lhs < rhs
        }
    }

    private static func lookupCaseInsensitive(forKey targetLower: String, in dict: [String: Any]) -> Any? {
        let keys = sortedCaseInsensitiveKeys(targetLower, in: dict)
        for key in keys {
            if let value = dict[key], !(value is NSNull) {
                return value
            }
        }
        return keys.first.flatMap { dict[$0] }
    }

    private static func extractCaseInsensitive(forKey targetLower: String, from dict: inout [String: Any]) -> Any? {
        let keys = sortedCaseInsensitiveKeys(targetLower, in: dict)
        var result: Any?
        for key in keys {
            let value = dict.removeValue(forKey: key)
            if result == nil || result is NSNull {
                result = value
            }
        }
        return result
    }

    private static func isEmptySettingValue(_ value: Any?) -> Bool {
        guard let value, !(value is NSNull) else { return true }
        if let str = value as? String {
            return str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return false
    }

    private static func setIfAbsentOrEmpty(_ key: String, value: Any?, in dict: inout [String: Any]) {
        guard let value, !(value is NSNull) else { return }
        let existingKeys = sortedCaseInsensitiveKeys(key.lowercased(), in: dict)
        if let existingKey = existingKeys.first, !isEmptySettingValue(dict[existingKey]) {
            return
        }
        for existingKey in existingKeys {
            dict.removeValue(forKey: existingKey)
        }
        dict[key] = value
    }

    private static func normalizeRawOutbound(
        _ outbound: [String: Any],
        geoAssets: GeoAssetAvailability = .none,
        networkHasIPv4: Bool = true,
        activeLevel: Int = 0
    ) -> [String: Any] {
        var copy = outbound
        let proto = (copy["protocol"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""

        if proto == "blackhole" {
            copy["protocol"] = "freedom"
            copy["settings"] = [
                "firewall": [
                    ["action": "block", "delay": "0", "logLevel": "none"] as [String: Any],
                ],
            ]
            _ = extractCaseInsensitive(forKey: "streamsettings", from: &copy)
            _ = extractCaseInsensitive(forKey: "proxysettings", from: &copy)
            _ = extractCaseInsensitive(forKey: "mux", from: &copy)
            return copy
        }

        var settings = (extractCaseInsensitive(forKey: "settings", from: &copy) as? [String: Any]) ?? [:]
        var stream = (extractCaseInsensitive(forKey: "streamsettings", from: &copy) as? [String: Any]) ?? [:]
        var sockopt = (extractCaseInsensitive(forKey: "sockopt", from: &stream) as? [String: Any]) ?? [:]

        // Migrate removed proxySettings.tag -> streamSettings.sockopt.dialerProxy (case-insensitive)
        if let proxySettings = extractCaseInsensitive(forKey: "proxysettings", from: &copy) as? [String: Any],
           let detourTag = (lookupCaseInsensitive(forKey: "tag", in: proxySettings) as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !detourTag.isEmpty
        {
            if lookupCaseInsensitive(forKey: "dialerproxy", in: sockopt) == nil {
                sockopt["dialerProxy"] = detourTag
            }
        }
        // Remove ALL case-insensitive legacy mux keys
        _ = extractCaseInsensitive(forKey: "mux", from: &copy)

        // Flatten removed vnext / servers arrays (preserving existing flat keys) and strip deprecated fields
        switch proto {
        case "vless", "vmess":
            let rawVnext = extractCaseInsensitive(forKey: "vnext", from: &settings)
            _ = extractCaseInsensitive(forKey: "servers", from: &settings)
            if let vnext = (rawVnext as? [[String: Any]])?.first {
                setIfAbsentOrEmpty("address", value: lookupCaseInsensitive(forKey: "address", in: vnext), in: &settings)
                setIfAbsentOrEmpty("port", value: lookupCaseInsensitive(forKey: "port", in: vnext), in: &settings)
                setIfAbsentOrEmpty("multiplex", value: lookupCaseInsensitive(forKey: "multiplex", in: vnext), in: &settings)
                if proto == "vmess" {
                    setIfAbsentOrEmpty("experiments", value: lookupCaseInsensitive(forKey: "experiments", in: vnext), in: &settings)
                }
                if let user = (lookupCaseInsensitive(forKey: "users", in: vnext) as? [[String: Any]])?.first {
                    setIfAbsentOrEmpty("id", value: lookupCaseInsensitive(forKey: "id", in: user), in: &settings)
                    if proto == "vless" {
                        let enc = (lookupCaseInsensitive(forKey: "encryption", in: user) as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "none"
                        setIfAbsentOrEmpty("encryption", value: enc, in: &settings)
                        if let flow = lookupCaseInsensitive(forKey: "flow", in: user) as? String, !flow.isEmpty {
                            setIfAbsentOrEmpty("flow", value: flow, in: &settings)
                        }
                    } else {
                        let sec = (lookupCaseInsensitive(forKey: "security", in: user) as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "auto"
                        setIfAbsentOrEmpty("security", value: sec, in: &settings)
                    }
                }
            }
            if proto == "vless" {
                let flowKeys = sortedCaseInsensitiveKeys("flow", in: settings)
                if let fk = flowKeys.first {
                    let rawFlow = (settings[fk] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    if rawFlow.isEmpty || !VPNNode.supportedVLESSFlows.contains(rawFlow) {
                        for k in flowKeys { settings.removeValue(forKey: k) }
                    } else if fk != "flow" {
                        for k in flowKeys { settings.removeValue(forKey: k) }
                        settings["flow"] = rawFlow
                    }
                }
            }
        case "trojan":
            _ = extractCaseInsensitive(forKey: "vnext", from: &settings)
            let rawServers = extractCaseInsensitive(forKey: "servers", from: &settings)
            if let srv = (rawServers as? [[String: Any]])?.first {
                setIfAbsentOrEmpty("address", value: lookupCaseInsensitive(forKey: "address", in: srv), in: &settings)
                setIfAbsentOrEmpty("port", value: lookupCaseInsensitive(forKey: "port", in: srv), in: &settings)
                setIfAbsentOrEmpty("password", value: lookupCaseInsensitive(forKey: "password", in: srv), in: &settings)
            }
        case "shadowsocks":
            _ = extractCaseInsensitive(forKey: "vnext", from: &settings)
            let rawServers = extractCaseInsensitive(forKey: "servers", from: &settings)
            if let srv = (rawServers as? [[String: Any]])?.first {
                setIfAbsentOrEmpty("address", value: lookupCaseInsensitive(forKey: "address", in: srv), in: &settings)
                setIfAbsentOrEmpty("port", value: lookupCaseInsensitive(forKey: "port", in: srv), in: &settings)
                setIfAbsentOrEmpty("method", value: lookupCaseInsensitive(forKey: "method", in: srv), in: &settings)
                setIfAbsentOrEmpty("password", value: lookupCaseInsensitive(forKey: "password", in: srv), in: &settings)
                setIfAbsentOrEmpty("uot", value: lookupCaseInsensitive(forKey: "uot", in: srv), in: &settings)
                setIfAbsentOrEmpty("ivCheck", value: lookupCaseInsensitive(forKey: "ivcheck", in: srv), in: &settings)
            }
        case "socks", "http":
            _ = extractCaseInsensitive(forKey: "vnext", from: &settings)
            let rawServers = extractCaseInsensitive(forKey: "servers", from: &settings)
            if let srv = (rawServers as? [[String: Any]])?.first {
                setIfAbsentOrEmpty("address", value: lookupCaseInsensitive(forKey: "address", in: srv), in: &settings)
                setIfAbsentOrEmpty("port", value: lookupCaseInsensitive(forKey: "port", in: srv), in: &settings)
                if let user = (lookupCaseInsensitive(forKey: "users", in: srv) as? [[String: Any]])?.first {
                    if let u = lookupCaseInsensitive(forKey: "user", in: user) as? String, !u.isEmpty {
                        setIfAbsentOrEmpty("user", value: u, in: &settings)
                    }
                    if let p = lookupCaseInsensitive(forKey: "pass", in: user) as? String, !p.isEmpty {
                        setIfAbsentOrEmpty("pass", value: p, in: &settings)
                    }
                }
            }
        case "wireguard":
            settings["noKernelTun"] = true
            if let ds = extractCaseInsensitive(forKey: "domainstrategy", from: &settings) as? String {
                let trimmed = ds.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty, lookupCaseInsensitive(forKey: "domainstrategy", in: sockopt) == nil {
                    sockopt["domainStrategy"] = trimmed
                }
            }
        case "dns":
            let hadLegacy = settings["nonIPQuery"] != nil || settings["blockTypes"] != nil
            let legacyNonIP = (settings["nonIPQuery"] as? String)?.lowercased()
            let legacyBlockTypes = settings["blockTypes"] as? [Int]
            settings.removeValue(forKey: "nonIPQuery")
            settings.removeValue(forKey: "blockTypes")
            if hadLegacy && settings["rules"] == nil {
                var migratedRules: [[String: Any]] = []
                if let bt = legacyBlockTypes, !bt.isEmpty {
                    let qType = bt.map(String.init).joined(separator: ",")
                    if legacyNonIP == "drop" {
                        migratedRules.append(["action": "drop", "qType": qType])
                    } else {
                        migratedRules.append(["action": "return", "qType": qType, "rCode": 5])
                    }
                }
                migratedRules.append(["action": "hijack", "qType": "1,28"])
                if legacyNonIP == "drop" {
                    migratedRules.append(["action": "drop"])
                } else if legacyNonIP == "skip" {
                    migratedRules.append(["action": "direct"])
                } else {
                    migratedRules.append(["action": "return", "rCode": 5])
                }
                settings["rules"] = migratedRules
            }
            if let dnsRules = settings["rules"] as? [[String: Any]] {
                var cleanedDNSRules: [[String: Any]] = []
                for var dnsRule in dnsRules {
                    let action = (dnsRule["action"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
                    if !networkHasIPv4 && (action == "return" || action == "drop") {
                        let stripped = stripQType28(from: dnsRule["qType"])
                        if stripped.isEmpty {
                            continue
                        }
                        if let updated = stripped.value {
                            dnsRule["qType"] = updated
                        }
                    }
                    if let domains = dnsRule["domain"] as? [String] {
                        let filtered = domains.filter { entry in
                            let lower = entry.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if lower == "geosite:category-ads-all" { return false }
                            if lower.hasPrefix("geosite:") && !geoAssets.hasGeoSite { return false }
                            return true
                        }
                        if !domains.isEmpty && filtered.isEmpty {
                            continue
                        }
                        dnsRule["domain"] = filtered
                    }
                    cleanedDNSRules.append(dnsRule)
                }
                settings["rules"] = cleanedDNSRules
            }
        case "freedom":
            for legacyKey in ["blockdelay", "noise", "noises", "fragment", "ipsblocked", "proxyprotocol"] {
                _ = extractCaseInsensitive(forKey: legacyKey, from: &settings)
            }
            if let migratedFinalRules = extractCaseInsensitive(forKey: "finalrules", from: &settings),
               !(migratedFinalRules is NSNull)
            {
                let existingFW = lookupCaseInsensitive(forKey: "firewall", in: settings)
                if existingFW == nil || existingFW is NSNull {
                    for k in sortedCaseInsensitiveKeys("firewall", in: settings) {
                        settings.removeValue(forKey: k)
                    }
                    settings["firewall"] = migratedFinalRules
                }
            }
            if let ds = extractCaseInsensitive(forKey: "domainstrategy", from: &settings) as? String, !ds.isEmpty {
                if lookupCaseInsensitive(forKey: "domainstrategy", in: sockopt) == nil {
                    sockopt["domainStrategy"] = ds
                }
            }
            if let fwKey = sortedCaseInsensitiveKeys("firewall", in: settings).first,
               var firewall = settings[fwKey] as? [[String: Any]]
            {
                for idx in firewall.indices {
                    var rule = firewall[idx]
                    let legacyBlockDelay = extractCaseInsensitive(forKey: "blockdelay", from: &rule)
                    let existingDelay = extractCaseInsensitive(forKey: "delay", from: &rule)
                    let rawDelay = (existingDelay is NSNull ? nil : existingDelay) ?? legacyBlockDelay
                    let action = (lookupCaseInsensitive(forKey: "action", in: rule) as? String)?.lowercased() ?? ""
                    if action == "block" {
                        rule["delay"] = coerceFirewallDelayRange(rawDelay)
                        if lookupCaseInsensitive(forKey: "loglevel", in: rule) == nil {
                            rule["logLevel"] = "none"
                        }
                    } else {
                        _ = extractCaseInsensitive(forKey: "loglevel", from: &rule)
                        _ = extractCaseInsensitive(forKey: "reply", from: &rule)
                    }
                    firewall[idx] = rule
                }
                for k in sortedCaseInsensitiveKeys("firewall", in: settings) {
                    settings.removeValue(forKey: k)
                }
                settings["firewall"] = firewall
            }
        default:
            break
        }
        _ = extractCaseInsensitive(forKey: "blockdelay", from: &settings)
        settings.removeValue(forKey: "nonIPQuery")
        settings.removeValue(forKey: "blockTypes")
        switch proto {
        case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
            settings["level"] = activeLevel
        case "freedom":
            let tag = (copy["tag"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let isBlockFirewall = (settings["firewall"] as? [[String: Any]])?.contains {
                (($0["action"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()) == "block"
            } ?? false
            if tag != "block" && !isBlockFirewall {
                settings["userLevel"] = activeLevel
            }
        default:
            break
        }
        copy["settings"] = settings

        // Strip removed allowInsecure/allowInsecureIfPinnedPeerCertificate, nested extra JSON flags,
        // unsupported iOS tcpMptcp, upgrade xtls/h2/h3/http, and hoist wsSettings/httpupgradeSettings headers.Host recursively.
        let dsKeys = sortedCaseInsensitiveKeys("domainstrategy", in: sockopt)
        if !networkHasIPv4,
           let dsKey = dsKeys.first,
           let ds = sockopt[dsKey] as? String,
           ds.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare("UseIPv4") == .orderedSame
        {
            for k in dsKeys { sockopt.removeValue(forKey: k) }
            sockopt["domainStrategy"] = "UseIP"
        }

        if !sockopt.isEmpty {
            stream["sockopt"] = sockopt
        }
        stream = sanitizeTLSAndTransportDict(stream, parentKeyLower: "streamsettings")
        if let sanitizedSockopt = stream["sockopt"] as? [String: Any], sanitizedSockopt.isEmpty {
            stream.removeValue(forKey: "sockopt")
        }
        if !stream.isEmpty {
            copy["streamSettings"] = stream
        }

        return copy
    }

    // MARK: - Recursive TLS & Transport Sanitization

    private static let strippedInsecureTLSKeys: Set<String> = [
        "allowinsecure",
        "allowinsecureifpinnedpeercertificate",
    ]

    /// Recursively strips removed Xray-core v26 TLS keys (`allowInsecure`, `allowInsecureIfPinnedPeerCertificate`)
    /// and `sockopt.tcpMptcp`, upgrades legacy `xtls` -> `tls` and `h2`/`h3`/`http` -> `xhttp` (`stream-one`),
    /// sanitizes JSON-object strings under any `extra` key, and promotes `wsSettings`/`httpupgradeSettings` `headers.Host`.
    internal static func sanitizeTLSAndTransportTree(_ value: Any) -> Any {
        if let dict = value as? [String: Any] {
            return sanitizeTLSAndTransportDict(dict, parentKeyLower: nil)
        }
        if let arr = value as? [Any] {
            return arr.map { sanitizeTLSAndTransportTree($0) }
        }
        return value
    }

    private static func sanitizeTLSAndTransportDict(_ dict: [String: Any], parentKeyLower: String?) -> [String: Any] {
        var result: [String: Any] = [:]
        result.reserveCapacity(dict.count)

        let isSockopt = parentKeyLower == "sockopt"
        for (rawKey, rawVal) in dict {
            let lowerKey = rawKey.lowercased()
            if strippedInsecureTLSKeys.contains(lowerKey) {
                continue
            }
            if isSockopt && lowerKey == "tcpmptcp" {
                continue
            }
            if lowerKey == "extra", let strVal = rawVal as? String {
                if let sanitizedJSON = sanitizeXHTTPExtraJSON(strVal) {
                    result[rawKey] = sanitizedJSON
                }
                continue
            }
            if let subDict = rawVal as? [String: Any] {
                result[rawKey] = sanitizeTLSAndTransportDict(subDict, parentKeyLower: lowerKey)
            } else if let subArr = rawVal as? [Any] {
                result[rawKey] = subArr.map { elem -> Any in
                    if let elemDict = elem as? [String: Any] {
                        return sanitizeTLSAndTransportDict(elemDict, parentKeyLower: lowerKey)
                    }
                    return sanitizeTLSAndTransportTree(elem)
                }
            } else {
                result[rawKey] = rawVal
            }
        }

        if parentKeyLower == "streamsettings" || parentKeyLower == "downloadsettings" {
            let secKeys = sortedCaseInsensitiveKeys("security", in: result)
            if let secKey = secKeys.first,
               let secVal = result[secKey] as? String,
               secVal.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "xtls"
            {
                for k in secKeys { result.removeValue(forKey: k) }
                result["security"] = "tls"
            }
            if let xtlsSettings = extractCaseInsensitive(forKey: "xtlssettings", from: &result),
               !(xtlsSettings is NSNull)
            {
                let existingTLS = lookupCaseInsensitive(forKey: "tlssettings", in: result)
                if existingTLS == nil || existingTLS is NSNull {
                    for k in sortedCaseInsensitiveKeys("tlssettings", in: result) {
                        result.removeValue(forKey: k)
                    }
                    result["tlsSettings"] = xtlsSettings
                }
            }

            let netKeys = sortedCaseInsensitiveKeys("network", in: result)
            if let netKey = netKeys.first,
               let netVal = (result[netKey] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
               netVal == "h2" || netVal == "h3" || netVal == "http"
            {
                for k in netKeys { result.removeValue(forKey: k) }
                result["network"] = "xhttp"
                let httpSettingsRaw = extractCaseInsensitive(forKey: "httpsettings", from: &result)
                let xhttpKeys = sortedCaseInsensitiveKeys("xhttpsettings", in: result)
                var xhttpSettings = (xhttpKeys.first.flatMap { result[$0] as? [String: Any] }) ?? [:]
                for k in xhttpKeys { result.removeValue(forKey: k) }
                for k in sortedCaseInsensitiveKeys("mode", in: xhttpSettings) {
                    xhttpSettings.removeValue(forKey: k)
                }
                xhttpSettings["mode"] = "stream-one"

                if let httpDict = httpSettingsRaw as? [String: Any] {
                    if let rawPath = lookupCaseInsensitive(forKey: "path", in: httpDict) {
                        let pathStr: String?
                        if let arr = rawPath as? [Any] {
                            pathStr = (arr.first as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                        } else {
                            pathStr = (rawPath as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                        }
                        if let pathStr, !pathStr.isEmpty {
                            setIfAbsentOrEmpty("path", value: pathStr, in: &xhttpSettings)
                        }
                    }
                    if let rawHost = lookupCaseInsensitive(forKey: "host", in: httpDict) {
                        let hostStr: String?
                        if let arr = rawHost as? [Any] {
                            hostStr = (arr.first as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                        } else {
                            hostStr = (rawHost as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                        }
                        if let hostStr, !hostStr.isEmpty {
                            setIfAbsentOrEmpty("host", value: hostStr, in: &xhttpSettings)
                        }
                    }
                }
                result["xhttpSettings"] = xhttpSettings
            }
        }

        if parentKeyLower == "wssettings" || parentKeyLower == "httpupgradesettings" {
            if let headersKey = result.keys.first(where: { $0.lowercased() == "headers" }),
               var headers = result[headersKey] as? [String: Any],
               let hostHeaderKey = headers.keys.first(where: { $0.lowercased() == "host" })
            {
                let existingHostKey = result.keys.first(where: { $0.lowercased() == "host" })
                let existingHostEmpty = existingHostKey
                    .flatMap { (result[$0] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .map(\.isEmpty) ?? true
                if existingHostEmpty,
                   let promoted = (headers[hostHeaderKey] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !promoted.isEmpty
                {
                    result["host"] = promoted
                }
                headers.removeValue(forKey: hostHeaderKey)
                if headers.isEmpty {
                    result.removeValue(forKey: headersKey)
                } else {
                    result[headersKey] = headers
                }
            }
        }

        return result
    }

    public static func sanitizeXHTTPExtraJSON(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        guard let data = trimmed.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data)
        else {
            return trimmed
        }
        if let dict = obj as? [String: Any] {
            let sanitized = sanitizeTLSAndTransportDict(dict, parentKeyLower: "extra")
            guard !sanitized.isEmpty,
                  JSONSerialization.isValidJSONObject(sanitized),
                  let outData = try? JSONSerialization.data(withJSONObject: sanitized, options: [.sortedKeys, .withoutEscapingSlashes]),
                  let outStr = String(data: outData, encoding: .utf8)
            else {
                return nil
            }
            return outStr
        }
        if let arr = obj as? [Any] {
            let sanitized = sanitizeTLSAndTransportTree(arr)
            guard JSONSerialization.isValidJSONObject(sanitized),
                  let outData = try? JSONSerialization.data(withJSONObject: sanitized, options: [.sortedKeys, .withoutEscapingSlashes]),
                  let outStr = String(data: outData, encoding: .utf8)
            else {
                return nil
            }
            return outStr
        }
        return trimmed
    }

    internal static func mergeAndSanitizeXHTTPExtra(extra: Any?, downloadSettings: Any?) -> String? {
        var merged: [String: Any] = [:]
        if let extraStr = extra as? String {
            let trimmed = extraStr.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                if let data = trimmed.data(using: .utf8),
                   let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                {
                    merged = obj
                } else if downloadSettings == nil {
                    return trimmed
                }
            }
        } else if let extraDict = extra as? [String: Any] {
            merged = extraDict
        }

        if let downloadSettings {
            let hasDownloadSettings = merged.keys.contains {
                let lk = $0.lowercased()
                return lk == "downloadsettings" || lk == "download-settings"
            }
            if !hasDownloadSettings {
                if let dlStr = downloadSettings as? String,
                   let dlData = dlStr.data(using: .utf8),
                   let dlObj = (try? JSONSerialization.jsonObject(with: dlData)) as? [String: Any]
                {
                    merged["downloadSettings"] = dlObj
                } else if JSONSerialization.isValidJSONObject(downloadSettings) {
                    merged["downloadSettings"] = downloadSettings
                }
            }
        }

        guard !merged.isEmpty else { return nil }
        let sanitized = sanitizeTLSAndTransportDict(merged, parentKeyLower: "extra")
        guard !sanitized.isEmpty,
              JSONSerialization.isValidJSONObject(sanitized),
              let outData = try? JSONSerialization.data(withJSONObject: sanitized, options: [.sortedKeys, .withoutEscapingSlashes]),
              let outStr = String(data: outData, encoding: .utf8)
        else {
            return nil
        }
        return outStr
    }

    // MARK: - Validation & Normalization Helpers

    /// Validates an IPv4/IPv6 address or CIDR block using `inet_pton` and normalizes bare IPs to `/32` or `/128`.
    public static func validatedCIDR(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.contains("/") {
            let parts = trimmed.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { return nil }
            let ipPart = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
            let prefixPart = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !ipPart.isEmpty,
                  !prefixPart.isEmpty,
                  prefixPart.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let prefix = Int(prefixPart)
            else {
                return nil
            }
            var ipv4 = in_addr()
            if inet_pton(AF_INET, ipPart, &ipv4) == 1 {
                return (0...32).contains(prefix) ? "\(ipPart)/\(prefix)" : nil
            }
            var ipv6 = in6_addr()
            if inet_pton(AF_INET6, ipPart, &ipv6) == 1 {
                return (0...128).contains(prefix) ? "\(ipPart)/\(prefix)" : nil
            }
            return nil
        }

        var ipv4 = in_addr()
        if inet_pton(AF_INET, trimmed, &ipv4) == 1 {
            return "\(trimmed)/32"
        }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, trimmed, &ipv6) == 1 {
            return "\(trimmed)/128"
        }
        return nil
    }

    /// Returns `raw` if it is a valid http/https URL with a non-empty host; otherwise returns `fallback`.
    public static func validatedHTTPURL(_ raw: String, fallback: String = "https://www.gstatic.com/generate_204") -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host,
              !host.isEmpty
        else {
            return fallback
        }
        return trimmed
    }

    /// Validates Go duration syntax (e.g. `10s`, `1m30s`, `500ms`) and converts bare positive integers to seconds.
    public static func normalizeGoDuration(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        if trimmed.allSatisfy({ $0.isASCII && $0.isNumber }), let seconds = Int(trimmed), seconds > 0 {
            return "\(seconds)s"
        }
        guard let regex = goDurationRegex else { return nil }
        let range = NSRange(trimmed.startIndex..., in: trimmed)
        guard regex.firstMatch(in: trimmed, options: [], range: range) != nil else {
            return nil
        }
        return trimmed
    }

    /// Extracts deterministic IPv4 addresses embedded in sslip.io, nip.io, or xip.io hostnames.
    public static func extractEmbeddedIP(from host: String) -> String? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let suffixes = [".sslip.io", ".nip.io", ".xip.io"]
        guard let suffix = suffixes.first(where: { trimmed.hasSuffix($0) }) else { return nil }
        let prefix = String(trimmed.dropLast(suffix.count))
        guard !prefix.isEmpty else { return nil }

        // Dot-separated suffix (e.g. 172.64.151.167.sslip.io or sub.172.64.151.167.nip.io)
        let dotParts = prefix.split(separator: ".", omittingEmptySubsequences: false)
        if dotParts.count >= 4, let ip = validatedIPv4(dotParts.suffix(4).map(String.init)) {
            return ip
        }

        // Dash-separated label (e.g. 172-64-151-167.sslip.io or proxy-104-16-132-229.nip.io)
        if let lastLabel = dotParts.last {
            let dashParts = lastLabel.split(separator: "-", omittingEmptySubsequences: false)
            if dashParts.count >= 4, let ip = validatedIPv4(dashParts.suffix(4).map(String.init)) {
                return ip
            }
        }
        return nil
    }

    private static func validatedIPv4(_ octets: [String]) -> String? {
        guard octets.count == 4 else { return nil }
        for part in octets {
            guard !part.isEmpty,
                  part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let val = Int(part),
                  (0...255).contains(val)
            else {
                return nil
            }
        }
        let candidate = octets.joined(separator: ".")
        var addr = in_addr()
        return inet_pton(AF_INET, candidate, &addr) == 1 ? candidate : nil
    }

    /// Removes ANSI CSI escape sequences and ESC-stripped SGR codes (e.g. `[36m`, `[0m`).
    public static func stripANSICodes(_ text: String) -> String {
        guard let regex = ansiRegex else { return text }
        let range = NSRange(text.startIndex..., in: text)
        let stripped = regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: "")
        return stripped.trimmingCharacters(in: .whitespaces)
    }

    public static func isIPAddress(_ raw: String) -> Bool {
        let cleaned = cleanHost(raw)
        guard !cleaned.isEmpty else { return false }
        var ipv4 = in_addr()
        if inet_pton(AF_INET, cleaned, &ipv4) == 1 { return true }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, cleaned, &ipv6) == 1 { return true }
        return false
    }

    internal static func cleanHost(_ value: String) -> String {
        VPNNode.normalizeHost(value)
    }

    internal static func deduplicated(_ items: [String]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        for item in items where !item.isEmpty && seen.insert(item).inserted {
            result.append(item)
        }
        return result
    }

    internal static func normalizeXrayLogLevel(_ raw: String) -> String {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "trace", "debug":
            return "debug"
        case "info":
            return "info"
        case "warn", "warning":
            return "warning"
        case "error", "fatal", "panic":
            return "error"
        case "none", "off":
            return "none"
        default:
            return "warning"
        }
    }

    private static func isBuiltInTagPrefix(_ candidate: String) -> Bool {
        builtInOutboundTags.contains { $0.hasPrefix(candidate) }
    }

    private static func makeUniqueTag(from name: String, fallback: String, used: inout Set<String>) -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = trimmed.isEmpty ? fallback : trimmed
        var candidate = base
        var counter = 2
        while used.contains(candidate) || isBuiltInTagPrefix(candidate) {
            candidate = "\(base) (\(counter))"
            counter += 1
        }
        used.insert(candidate)
        return candidate
    }

    private static func serialize(_ object: [String: Any]) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        guard let string = String(data: data, encoding: .utf8) else {
            throw GeneratorError.serializationFailed
        }
        return string
    }

    private static func setComponentHost(_ host: String, on comps: inout URLComponents) {
        let clean = cleanHost(host)
        if clean.contains(":") {
            comps.percentEncodedHost = "[\(clean)]"
        } else {
            comps.host = clean
        }
    }

    // MARK: - URI Export

    private static func nonEmptyTrimmed(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }

    private static func trimmedALPN(_ values: [String]?) -> [String] {
        (values ?? [])
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    /// Builds a shareable URI for any VPNNode (falling back to reconstructing from node fields).
    public static func buildURI(for node: VPNNode) -> String {
        if let original = nonEmptyTrimmed(node.originalURI),
           original.contains("://")
        {
            return original
        }

        let cleanServer = cleanHost(node.server)
        let fragment = node.name.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed) ?? node.name
        let host = cleanServer.contains(":") ? "[\(cleanServer)]" : cleanServer

        switch node.protocol {
        case .vless:
            var comps = URLComponents()
            comps.scheme = "vless"
            comps.user = node.uuid ?? ""
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            let encryptionVal = nonEmptyTrimmed(node.vlessEncryption) ?? "none"
            var items: [URLQueryItem] = [URLQueryItem(name: "encryption", value: encryptionVal)]
            if let flow = nonEmptyTrimmed(node.flow) {
                items.append(URLQueryItem(name: "flow", value: flow))
            }
            if let tls = node.tls, tls.enabled {
                let pbk = nonEmptyTrimmed(tls.realityPublicKey)
                let pcs = nonEmptyTrimmed(tls.pinnedPeerCertSha256)
                let hasReality = pbk != nil
                let hasPin = pcs != nil
                if let pbk {
                    items.append(URLQueryItem(name: "security", value: "reality"))
                    items.append(URLQueryItem(name: "pbk", value: pbk))
                    if let sid = nonEmptyTrimmed(tls.realityShortId) {
                        items.append(URLQueryItem(name: "sid", value: sid))
                    }
                    if let spx = nonEmptyTrimmed(tls.realitySpiderX) {
                        items.append(URLQueryItem(name: "spx", value: spx))
                    }
                    if let pqv = nonEmptyTrimmed(tls.realityMldsa65Verify) {
                        items.append(URLQueryItem(name: "pqv", value: pqv))
                    }
                } else {
                    items.append(URLQueryItem(name: "security", value: "tls"))
                    if let pcs {
                        items.append(URLQueryItem(name: "pcs", value: pcs))
                    }
                    if let vcn = nonEmptyTrimmed(tls.verifyPeerCertByName) {
                        items.append(URLQueryItem(name: "vcn", value: vcn))
                    }
                    if let ech = nonEmptyTrimmed(tls.echConfigList) {
                        items.append(URLQueryItem(name: "ech", value: ech))
                    }
                    if let echForce = nonEmptyTrimmed(tls.echForceQuery) {
                        items.append(URLQueryItem(name: "echForceQuery", value: echForce))
                    }
                }
                if let sni = nonEmptyTrimmed(tls.serverName) {
                    items.append(URLQueryItem(name: "sni", value: sni))
                }
                if let fp = nonEmptyTrimmed(tls.fingerprint) {
                    items.append(URLQueryItem(name: "fp", value: fp))
                }
                let alpn = trimmedALPN(tls.alpn)
                if !alpn.isEmpty {
                    items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
                }
                if node.useSystemCA == true && !hasReality {
                    items.append(URLQueryItem(name: "useSystemCA", value: "1"))
                }
                if tls.insecure && !hasReality && !hasPin {
                    items.append(URLQueryItem(name: "allowInsecure", value: "1"))
                }
            }
            if node.xhttpDisableChromeParrot == true && node.transport?.type == .xhttp {
                items.append(URLQueryItem(name: "disableChromeParrot", value: "1"))
            }
            appendTransportItems(node.transport, wsEarlyDataOverride: node.wsEarlyData, into: &items)
            comps.queryItems = items
            comps.fragment = node.name
            return comps.string ?? "vless://\(node.uuid ?? "")@\(host):\(node.port)#\(fragment)"

        case .vmess:
            var dict: [String: Any] = [
                "v": "2",
                "ps": node.name,
                "add": cleanServer,
                "port": String(node.port),
                "id": node.uuid ?? "",
                "aid": String(node.alterId ?? 0),
                "scy": nonEmptyTrimmed(node.security) ?? "auto",
                "net": node.transport?.type.rawValue ?? "tcp",
                "tls": (node.tls?.enabled == true) ? "tls" : "",
            ]
            if let sni = nonEmptyTrimmed(node.tls?.serverName) { dict["sni"] = sni }
            if let fp = nonEmptyTrimmed(node.tls?.fingerprint) { dict["fp"] = fp }
            let alpn = trimmedALPN(node.tls?.alpn)
            if !alpn.isEmpty { dict["alpn"] = alpn.joined(separator: ",") }
            if let pcs = nonEmptyTrimmed(node.tls?.pinnedPeerCertSha256) { dict["pcs"] = pcs }
            if let vcn = nonEmptyTrimmed(node.tls?.verifyPeerCertByName) { dict["vcn"] = vcn }
            if let ech = nonEmptyTrimmed(node.tls?.echConfigList) { dict["ech"] = ech }
            if let echForce = nonEmptyTrimmed(node.tls?.echForceQuery) { dict["echForceQuery"] = echForce }
            if node.useSystemCA == true { dict["useSystemCA"] = "1" }
            if let hostHeader = nonEmptyTrimmed(node.transport?.host) { dict["host"] = hostHeader }
            if let path = nonEmptyTrimmed(node.transport?.path) ?? nonEmptyTrimmed(node.transport?.serviceName) {
                if node.transport?.type == .ws, let ed = node.effectiveWSEarlyData, ed > 0, !path.contains("ed=") {
                    dict["path"] = path + (path.contains("?") ? "&" : "?") + "ed=\(ed)"
                } else {
                    dict["path"] = path
                }
            }
            if node.transport?.type == .xhttp {
                if let mode = nonEmptyTrimmed(node.transport?.xhttpMode) {
                    dict["mode"] = mode
                }
                if let extra = sanitizeXHTTPExtraJSON(node.transport?.xhttpExtra) {
                    dict["extra"] = extra
                }
            }
            if node.transport?.type == .kcp {
                if let seed = nonEmptyTrimmed(node.transport?.kcpSeed) {
                    dict["seed"] = seed
                }
            }
            if let headerType = nonEmptyTrimmed(node.transport?.kcpHeaderType) ?? nonEmptyTrimmed(node.transport?.tcpHeaderType) {
                dict["type"] = headerType
            }
            if let data = try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys]) {
                return "vmess://\(data.base64EncodedString())"
            }
            return "vmess://\(node.uuid ?? "")@\(host):\(node.port)#\(fragment)"

        case .trojan:
            var comps = URLComponents()
            comps.scheme = "trojan"
            comps.user = node.password ?? ""
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            var items: [URLQueryItem] = []
            if let tls = node.tls, tls.enabled {
                let pbk = nonEmptyTrimmed(tls.realityPublicKey)
                let pcs = nonEmptyTrimmed(tls.pinnedPeerCertSha256)
                let hasReality = pbk != nil
                let hasPin = pcs != nil
                if let pbk {
                    items.append(URLQueryItem(name: "security", value: "reality"))
                    items.append(URLQueryItem(name: "pbk", value: pbk))
                    if let sid = nonEmptyTrimmed(tls.realityShortId) {
                        items.append(URLQueryItem(name: "sid", value: sid))
                    }
                    if let spx = nonEmptyTrimmed(tls.realitySpiderX) {
                        items.append(URLQueryItem(name: "spx", value: spx))
                    }
                    if let pqv = nonEmptyTrimmed(tls.realityMldsa65Verify) {
                        items.append(URLQueryItem(name: "pqv", value: pqv))
                    }
                } else {
                    items.append(URLQueryItem(name: "security", value: "tls"))
                    if let pcs {
                        items.append(URLQueryItem(name: "pcs", value: pcs))
                    }
                    if let vcn = nonEmptyTrimmed(tls.verifyPeerCertByName) {
                        items.append(URLQueryItem(name: "vcn", value: vcn))
                    }
                    if let ech = nonEmptyTrimmed(tls.echConfigList) {
                        items.append(URLQueryItem(name: "ech", value: ech))
                    }
                    if let echForce = nonEmptyTrimmed(tls.echForceQuery) {
                        items.append(URLQueryItem(name: "echForceQuery", value: echForce))
                    }
                }
                if let sni = nonEmptyTrimmed(tls.serverName) {
                    items.append(URLQueryItem(name: "sni", value: sni))
                }
                let alpn = trimmedALPN(tls.alpn)
                if !alpn.isEmpty {
                    items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
                }
                if node.useSystemCA == true && !hasReality {
                    items.append(URLQueryItem(name: "useSystemCA", value: "1"))
                }
                if tls.insecure && !hasReality && !hasPin {
                    items.append(URLQueryItem(name: "allowInsecure", value: "1"))
                }
                if let fp = nonEmptyTrimmed(tls.fingerprint) {
                    items.append(URLQueryItem(name: "fp", value: fp))
                }
            }
            if node.xhttpDisableChromeParrot == true && node.transport?.type == .xhttp {
                items.append(URLQueryItem(name: "disableChromeParrot", value: "1"))
            }
            appendTransportItems(node.transport, wsEarlyDataOverride: node.wsEarlyData, into: &items)
            if !items.isEmpty { comps.queryItems = items }
            comps.fragment = node.name
            return comps.string ?? "trojan://\(node.password ?? "")@\(host):\(node.port)#\(fragment)"

        case .shadowsocks:
            let userInfo = "\(node.method ?? "aes-256-gcm"):\(node.password ?? "")"
            let encoded = Data(userInfo.utf8)
                .base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
            return "ss://\(encoded)@\(host):\(node.port)#\(fragment)"

        case .hysteria2:
            var comps = URLComponents()
            comps.scheme = "hysteria2"
            comps.user = node.password ?? ""
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            var items: [URLQueryItem] = []
            let pcs = nonEmptyTrimmed(node.tls?.pinnedPeerCertSha256)
            let hasPin = pcs != nil
            if let sni = nonEmptyTrimmed(node.tls?.serverName) {
                items.append(URLQueryItem(name: "sni", value: sni))
            }
            if let fp = nonEmptyTrimmed(node.tls?.fingerprint) {
                items.append(URLQueryItem(name: "fp", value: fp))
            }
            let alpn = trimmedALPN(node.tls?.alpn)
            if !alpn.isEmpty {
                items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
            }
            if let pcs {
                items.append(URLQueryItem(name: "pcs", value: pcs))
            }
            if let vcn = nonEmptyTrimmed(node.tls?.verifyPeerCertByName) {
                items.append(URLQueryItem(name: "vcn", value: vcn))
            }
            if let ech = nonEmptyTrimmed(node.tls?.echConfigList) {
                items.append(URLQueryItem(name: "ech", value: ech))
            }
            if let echForce = nonEmptyTrimmed(node.tls?.echForceQuery) {
                items.append(URLQueryItem(name: "echForceQuery", value: echForce))
            }
            if node.useSystemCA == true {
                items.append(URLQueryItem(name: "useSystemCA", value: "1"))
            }
            if node.tls?.insecure == true && !hasPin {
                items.append(URLQueryItem(name: "insecure", value: "1"))
            }
            if let obfsType = nonEmptyTrimmed(node.obfsType) {
                items.append(URLQueryItem(name: "obfs", value: obfsType))
                if let obfsPass = nonEmptyTrimmed(node.obfsPassword) {
                    items.append(URLQueryItem(name: "obfs-password", value: obfsPass))
                }
            }
            if let up = node.upMbps, up > 0 {
                items.append(URLQueryItem(name: "upmbps", value: String(up)))
            }
            if let down = node.downMbps, down > 0 {
                items.append(URLQueryItem(name: "downmbps", value: String(down)))
            }
            if !items.isEmpty { comps.queryItems = items }
            comps.fragment = node.name
            return comps.string ?? "hysteria2://\(node.password ?? "")@\(host):\(node.port)#\(fragment)"

        case .wireguard:
            var comps = URLComponents()
            comps.scheme = "wireguard"
            comps.user = node.privateKey ?? ""
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            var items: [URLQueryItem] = []
            if let pub = nonEmptyTrimmed(node.publicKey) {
                items.append(URLQueryItem(name: "publickey", value: pub))
            }
            if let psk = nonEmptyTrimmed(node.preSharedKey) {
                items.append(URLQueryItem(name: "presharedkey", value: psk))
            }
            if let addrs = node.localAddresses, !addrs.isEmpty {
                items.append(URLQueryItem(name: "address", value: addrs.joined(separator: ",")))
            }
            if let mtu = node.mtu, mtu > 0 {
                items.append(URLQueryItem(name: "mtu", value: String(mtu)))
            }
            if let reserved = node.reserved, reserved.count == 3 {
                items.append(URLQueryItem(name: "reserved", value: reserved.map(String.init).joined(separator: ",")))
            }
            comps.queryItems = items
            comps.fragment = node.name
            return comps.string ?? "wireguard://\(host):\(node.port)#\(fragment)"

        case .tuic:
            var comps = URLComponents()
            comps.scheme = "tuic"
            comps.user = node.uuid ?? ""
            comps.password = node.password ?? ""
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            var items: [URLQueryItem] = [
                URLQueryItem(name: "congestion_control", value: nonEmptyTrimmed(node.congestionControl) ?? "bbr"),
                URLQueryItem(name: "udp_relay_mode", value: nonEmptyTrimmed(node.udpRelayMode) ?? "native"),
            ]
            if let sni = nonEmptyTrimmed(node.tls?.serverName) {
                items.append(URLQueryItem(name: "sni", value: sni))
            }
            if let fp = nonEmptyTrimmed(node.tls?.fingerprint) {
                items.append(URLQueryItem(name: "fp", value: fp))
            }
            let alpn = trimmedALPN(node.tls?.alpn)
            if !alpn.isEmpty {
                items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
            } else {
                items.append(URLQueryItem(name: "alpn", value: "h3"))
            }
            let pcs = nonEmptyTrimmed(node.tls?.pinnedPeerCertSha256)
            if let pcs {
                items.append(URLQueryItem(name: "pcs", value: pcs))
            }
            if let vcn = nonEmptyTrimmed(node.tls?.verifyPeerCertByName) {
                items.append(URLQueryItem(name: "vcn", value: vcn))
            }
            if node.tls?.insecure == true && pcs == nil {
                items.append(URLQueryItem(name: "allow_insecure", value: "1"))
            }
            if node.zeroRTTHandshake == true {
                items.append(URLQueryItem(name: "zero_rtt_handshake", value: "1"))
            }
            if let hb = nonEmptyTrimmed(node.heartbeat) {
                items.append(URLQueryItem(name: "heartbeat", value: hb))
            }
            comps.queryItems = items
            comps.fragment = node.name
            return comps.string ?? "tuic://\(node.uuid ?? ""):\(node.password ?? "")@\(host):\(node.port)#\(fragment)"

        case .anytls:
            var comps = URLComponents()
            comps.scheme = "anytls"
            comps.user = node.password ?? ""
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            var items: [URLQueryItem] = []
            if let sni = nonEmptyTrimmed(node.tls?.serverName) {
                items.append(URLQueryItem(name: "sni", value: sni))
            }
            if let fp = nonEmptyTrimmed(node.tls?.fingerprint) {
                items.append(URLQueryItem(name: "fp", value: fp))
            }
            let alpn = trimmedALPN(node.tls?.alpn)
            if !alpn.isEmpty {
                items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
            }
            let anyTLSHasPin = nonEmptyTrimmed(node.tls?.pinnedPeerCertSha256) != nil
            let anyTLSHasReality = nonEmptyTrimmed(node.tls?.realityPublicKey) != nil
            if node.tls?.insecure == true && !anyTLSHasPin && !anyTLSHasReality {
                items.append(URLQueryItem(name: "insecure", value: "1"))
            }
            if let ci = nonEmptyTrimmed(node.idleSessionCheckInterval) {
                items.append(URLQueryItem(name: "idle_session_check_interval", value: ci))
            }
            if let to = nonEmptyTrimmed(node.idleSessionTimeout) {
                items.append(URLQueryItem(name: "idle_session_timeout", value: to))
            }
            if let minIdle = node.minIdleSession, minIdle > 0 {
                items.append(URLQueryItem(name: "min_idle_session", value: String(minIdle)))
            }
            if !items.isEmpty { comps.queryItems = items }
            comps.fragment = node.name
            return comps.string ?? "anytls://\(node.password ?? "")@\(host):\(node.port)#\(fragment)"

        case .shadowtls:
            var comps = URLComponents()
            comps.scheme = "shadowtls"
            comps.user = node.password ?? ""
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            var items: [URLQueryItem] = [
                URLQueryItem(name: "version", value: String(max(1, min(3, node.shadowTLSVersion ?? 3)))),
            ]
            if let sni = nonEmptyTrimmed(node.tls?.serverName) {
                items.append(URLQueryItem(name: "sni", value: sni))
            }
            if let fp = nonEmptyTrimmed(node.tls?.fingerprint) {
                items.append(URLQueryItem(name: "fp", value: fp))
            }
            let alpn = trimmedALPN(node.tls?.alpn)
            if !alpn.isEmpty {
                items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
            }
            let shadowTLSHasPin = nonEmptyTrimmed(node.tls?.pinnedPeerCertSha256) != nil
            let shadowTLSHasReality = nonEmptyTrimmed(node.tls?.realityPublicKey) != nil
            if node.tls?.insecure == true && !shadowTLSHasPin && !shadowTLSHasReality {
                items.append(URLQueryItem(name: "insecure", value: "1"))
            }
            comps.queryItems = items
            comps.fragment = node.name
            return comps.string ?? "shadowtls://\(node.password ?? "")@\(host):\(node.port)?version=\(node.shadowTLSVersion ?? 3)#\(fragment)"

        case .socks:
            var comps = URLComponents()
            let rawVersion = node.method?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let scheme = (rawVersion == "4" || rawVersion == "4a") ? "socks\(rawVersion!)" : "socks5"
            comps.scheme = scheme
            if let user = node.username, !user.isEmpty {
                comps.user = user
                if let pass = node.password, !pass.isEmpty {
                    comps.password = pass
                }
            }
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            comps.fragment = node.name
            return comps.string ?? "\(scheme)://\(host):\(node.port)#\(fragment)"

        case .http:
            var comps = URLComponents()
            let isTLS = node.tls?.enabled == true
            comps.scheme = isTLS ? "https" : "http"
            if let user = node.username, !user.isEmpty {
                comps.user = user
                if let pass = node.password, !pass.isEmpty {
                    comps.password = pass
                }
            }
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            if isTLS, let tls = node.tls {
                var items: [URLQueryItem] = []
                if let sni = nonEmptyTrimmed(tls.serverName) {
                    items.append(URLQueryItem(name: "sni", value: sni))
                }
                if let pcs = nonEmptyTrimmed(tls.pinnedPeerCertSha256) {
                    items.append(URLQueryItem(name: "pcs", value: pcs))
                }
                if let vcn = nonEmptyTrimmed(tls.verifyPeerCertByName) {
                    items.append(URLQueryItem(name: "vcn", value: vcn))
                }
                if let fp = nonEmptyTrimmed(tls.fingerprint) {
                    items.append(URLQueryItem(name: "fp", value: fp))
                }
                let alpn = trimmedALPN(tls.alpn)
                if !alpn.isEmpty {
                    items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
                }
                if node.useSystemCA == true {
                    items.append(URLQueryItem(name: "useSystemCA", value: "1"))
                }
                if !items.isEmpty { comps.queryItems = items }
            }
            comps.fragment = node.name
            return comps.string ?? "\(comps.scheme ?? "http")://\(host):\(node.port)#\(fragment)"

        case .ssh:
            var comps = URLComponents()
            comps.scheme = "ssh"
            if let user = node.username, !user.isEmpty {
                comps.user = user
                if let pass = node.password, !pass.isEmpty {
                    comps.password = pass
                }
            }
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            comps.fragment = node.name
            return comps.string ?? "ssh://\(host):\(node.port)#\(fragment)"

        case .naive:
            var comps = URLComponents()
            comps.scheme = "naive+https"
            if let user = node.username, !user.isEmpty {
                comps.user = user
                if let pass = node.password, !pass.isEmpty {
                    comps.password = pass
                }
            }
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            var items: [URLQueryItem] = []
            if let sni = nonEmptyTrimmed(node.tls?.serverName) {
                items.append(URLQueryItem(name: "sni", value: sni))
            }
            if !items.isEmpty { comps.queryItems = items }
            comps.fragment = node.name
            return comps.string ?? "naive+https://\(host):\(node.port)#\(fragment)"

        case .tailscale:
            var comps = URLComponents()
            comps.scheme = "tailscale"
            if let user = node.username, !user.isEmpty {
                comps.user = user
            }
            setComponentHost(cleanServer, on: &comps)
            comps.port = node.port
            var items: [URLQueryItem] = []
            if let authKey = nonEmptyTrimmed(node.password) {
                items.append(URLQueryItem(name: "authkey", value: authKey))
            }
            if !items.isEmpty { comps.queryItems = items }
            comps.fragment = node.name
            return comps.string ?? "tailscale://\(host):\(node.port)#\(fragment)"
        }
    }

    private static func appendTransportItems(_ transport: VPNTransportConfig?, wsEarlyDataOverride: Int? = nil, into items: inout [URLQueryItem]) {
        guard let transport else {
            items.append(URLQueryItem(name: "type", value: "tcp"))
            return
        }
        if transport.type == .tcp {
            items.append(URLQueryItem(name: "type", value: "tcp"))
            if let hdr = nonEmptyTrimmed(transport.tcpHeaderType), hdr.lowercased() != "none" {
                items.append(URLQueryItem(name: "headerType", value: hdr))
                if let host = nonEmptyTrimmed(transport.host) {
                    items.append(URLQueryItem(name: "host", value: host))
                }
                if let path = nonEmptyTrimmed(transport.path) {
                    items.append(URLQueryItem(name: "path", value: path))
                }
            }
            return
        }

        items.append(URLQueryItem(name: "type", value: transport.type.rawValue))
        if let host = nonEmptyTrimmed(transport.host) {
            items.append(URLQueryItem(name: "host", value: host))
        }
        if var path = nonEmptyTrimmed(transport.path) {
            let effectiveED = (wsEarlyDataOverride ?? 0) > 0 ? wsEarlyDataOverride : transport.maxEarlyData
            if transport.type == .ws, let ed = effectiveED, ed > 0, !path.contains("ed=") {
                path += (path.contains("?") ? "&" : "?") + "ed=\(ed)"
            }
            items.append(URLQueryItem(name: "path", value: path))
        }
        if let svc = nonEmptyTrimmed(transport.serviceName) {
            items.append(URLQueryItem(name: "serviceName", value: svc))
        }
        if transport.type == .xhttp {
            if let mode = nonEmptyTrimmed(transport.xhttpMode) {
                items.append(URLQueryItem(name: "mode", value: mode))
            }
            if let extra = sanitizeXHTTPExtraJSON(transport.xhttpExtra) {
                items.append(URLQueryItem(name: "extra", value: extra))
            }
        }
        if transport.type == .kcp {
            if let seed = nonEmptyTrimmed(transport.kcpSeed) {
                items.append(URLQueryItem(name: "seed", value: seed))
            }
            if let hdr = nonEmptyTrimmed(transport.kcpHeaderType), hdr.lowercased() != "none" {
                items.append(URLQueryItem(name: "headerType", value: hdr))
            }
        }
    }

    // MARK: - Secret Redaction

    private static let sensitiveJSONKeys: Set<String> = [
        "id",
        "uuid",
        "user",
        "username",
        "password",
        "pass",
        "passphrase",
        "auth",
        "secretkey",
        "secret_key",
        "privatekey",
        "private_key",
        "private-key",
        "publickey",
        "public_key",
        "presharedkey",
        "pre_shared_key",
        "pre-shared-key",
        "shortid",
        "short_id",
        "token",
        "access_token",
        "apikey",
        "api_key",
        "license",
        "license_key",
        "client_id",
        "seed",
        "mldsa65verify",
        "nextdnsprofileid",
        "next_dns_profile_id",
        "adguardprofileid",
        "ad_guard_profile_id",
        "lansharingusername",
        "lansharingpassword",
    ]

    /// Replaces sensitive credential fields with bullet masks for safe UI preview or sharing.
    public static func redactSecrets(in configJSON: String) -> String {
        guard let data = configJSON.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data)
        else {
            return configJSON
        }
        let redacted = redactValue(object)
        guard let outData = try? JSONSerialization.data(withJSONObject: redacted, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]),
              let outString = String(data: outData, encoding: .utf8)
        else {
            return configJSON
        }
        return outString
    }

    private static func redactValue(_ value: Any) -> Any {
        if let dict = value as? [String: Any] {
            let isMKCPLegacy = (dict["type"] as? String)?.lowercased() == "mkcp-legacy"
            var copy: [String: Any] = [:]
            for (k, v) in dict {
                let lowerKey = k.lowercased()
                if isMKCPLegacy, lowerKey == "settings", var maskSettings = v as? [String: Any] {
                    if let seedVal = maskSettings["value"] as? String, !seedVal.isEmpty {
                        maskSettings["value"] = "••••••••"
                    }
                    copy[k] = redactValue(maskSettings)
                } else if lowerKey == "encryption", let str = v as? String {
                    let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmed.isEmpty && trimmed.lowercased() != "none" {
                        copy[k] = "••••••••"
                    } else {
                        copy[k] = v
                    }
                } else if lowerKey == "address", let str = v as? String, let masked = redactPrivateDNSAddressIfNeeded(str) {
                    copy[k] = masked
                } else if sensitiveJSONKeys.contains(lowerKey), let str = v as? String, !str.isEmpty {
                    copy[k] = "••••••••"
                } else {
                    copy[k] = redactValue(v)
                }
            }
            return copy
        } else if let arr = value as? [Any] {
            return arr.map { redactValue($0) }
        }
        return value
    }

    private static func redactPrivateDNSAddressIfNeeded(_ address: String) -> String? {
        for marker in ["dns.nextdns.io/", "d.adguard-dns.com/dns-query/"] {
            if let range = address.range(of: marker, options: [.caseInsensitive]) {
                let pathStart = range.upperBound
                let profilePart = String(address[pathStart...]).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                guard !profilePart.isEmpty, profilePart.lowercased() != "dns-query" else {
                    return nil
                }
                let prefix = String(address[..<pathStart])
                return "\(prefix)••••••••"
            }
        }
        return nil
    }
}
