import Foundation

extension XrayConfigGenerator {
    internal static func buildRoutingConfig(
        settings: VPNSettings,
        activeNodeTag: String,
        supportedNodeTags: [String],
        useBalancer: Bool,
        useFakeIP: Bool,
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule],
        speedtestDomains: [String],
        geoAssets: GeoAssetAvailability,
        networkHasIPv4: Bool = true,
        warpNodeTag: String? = nil,
        balancerFallbackTag: String? = nil,
        serviceNodeTags: [String: String] = [:],
        warpEndpointIPs: [String] = [],
        warpEndpointPorts: [Int] = [],
        enableLoopbackDirectRule: Bool = false
    ) -> [String: Any] {
        func applyProxyTarget(to rule: inout [String: Any]) {
            if useBalancer {
                rule["balancerTag"] = "proxy"
            } else {
                rule["outboundTag"] = activeNodeTag
            }
        }

        // (1) Port 53 UDP-only DNS hijack from tun-in -> dns-out
        var rules: [[String: Any]] = [
            [
                "ruleTag": "dns-hijack",
                "inboundTag": ["tun-in"],
                "network": "udp",
                "port": "53",
                "outboundTag": "dns-out",
            ],
        ]

        // Direct mode short-circuit: route all traffic directly after DNS hijack
        if settings.routingMode == .direct {
            rules.append([
                "ruleTag": "direct-all",
                "network": "tcp,udp",
                "outboundTag": "direct",
            ])
            return [
                "domainStrategy": "AsIs",
                "rules": rules,
            ]
        }

        // (2) Route remote DNS queries (including speedtest, allowlist, and non-direct split DNS) through the active proxy / balancer
        var dnsInboundTags = ["dns-remote"]
        let remoteDNS = normalizeDNSAddress(
            settings.effectiveRemoteDNS,
            isDirect: false,
            fallback: VPNSettings.defaultRemoteDNS,
            networkHasIPv4: networkHasIPv4
        )
        let backupRemote = remoteDNS.address.contains("1.1.1.1")
            ? "https://8.8.8.8/dns-query"
            : "https://1.1.1.1/dns-query"
        if remoteDNS.address != backupRemote {
            dnsInboundTags.append("dns-remote-fallback")
        }
        let includeSpeedtest = settings.adBlockEnabled
            || (!settings.enableIPv6 && settings.blockIPv6Leaks)
            || useFakeIP
        let protectedRemoteDomains = deduplicated(
            (includeSpeedtest ? speedtestDomains : [])
                + AdBlockRules.exitIPProbeDomains
        )
        if !protectedRemoteDomains.isEmpty {
            dnsInboundTags.append("dns-speedtest")
        }
        let allowlistDomains = deduplicated(settings.adBlockAllowlist.compactMap { AdBlockRules.normalizeDomain($0) })
        var directAllowlist: [String] = []
        var proxyAllowlist: [String] = []
        for domain in allowlistDomains {
            if settings.routingMode == .rule && shouldRouteDomainDirect(
                domain,
                settings: settings,
                bypassDomains: bypassDomains,
                enabledCustomRules: enabledCustomRules,
                geoAssets: geoAssets
            ) {
                directAllowlist.append("domain:\(domain)")
            } else {
                proxyAllowlist.append("domain:\(domain)")
            }
        }
        if !proxyAllowlist.isEmpty {
            dnsInboundTags.append("dns-allowlist")
        }
        let splitRemoteTags = resolvedSplitDNSEntries(
            settings: settings,
            networkHasIPv4: networkHasIPv4
        )
            .filter { !$0.isDirect }
            .map(\.tag)
        if !splitRemoteTags.isEmpty {
            dnsInboundTags.append(contentsOf: splitRemoteTags)
        }
        var dnsRemoteRule: [String: Any] = [
            "ruleTag": "dns-remote-proxy",
            "inboundTag": dnsInboundTags,
        ]
        applyProxyTarget(to: &dnsRemoteRule)
        rules.append(dnsRemoteRule)

        // (2.5) Explicit loopback direct rule for sidecar bridges (active even when bypassLAN is false)
        if enableLoopbackDirectRule {
            rules.append([
                "ruleTag": "loopback-direct",
                "ip": ["127.0.0.0/8", "::1/128"],
                "outboundTag": "direct",
            ])
        }

        // (3) LAN bypass (RFC1918 + IPv6 ULA/link-local/loopback/multicast) so AirDrop/AirPlay/mDNS keep working
        if settings.bypassLAN {
            rules.append([
                "ruleTag": "lan-bypass",
                "ip": privateNetworkCIDRs,
                "outboundTag": "direct",
            ])
        }

        // (4) NTP direct bypass so clock sync never stalls TLS handshakes
        rules.append([
            "ruleTag": "ntp-direct",
            "port": "123",
            "outboundTag": "direct",
        ])

        // (5)-(7) Apple Software Update, System Services, and APNs Push Fast-Lane bypass (active in both Rule and Global modes)
        if settings.bypassAPNs {
            rules.append([
                "ruleTag": "apple-ota-apns",
                "domain": appleSystemBypassDomains.map { "domain:\($0)" },
                "outboundTag": "direct",
            ])
            rules.append([
                "ruleTag": "apns-ports",
                "network": "tcp",
                "port": "2197,5223",
                "outboundTag": "direct",
            ])
            var apnsIPs = appleAPNsIPv4CIDRs
            if settings.enableIPv6 || !networkHasIPv4 {
                apnsIPs.append(contentsOf: appleAPNsIPv6CIDRs)
            }
            rules.append([
                "ruleTag": "apns-ip",
                "ip": apnsIPs,
                "outboundTag": "direct",
            ])
        }

        // (8) Unified user AdBlock allowlist bypass (routes allowlisted domains to intended outbound above AdBlock)
        if !directAllowlist.isEmpty {
            rules.append([
                "ruleTag": "allowlist-bypass-direct",
                "domain": directAllowlist,
                "outboundTag": "direct",
            ])
        }
        if !proxyAllowlist.isEmpty {
            var proxyRule: [String: Any] = [
                "ruleTag": "allowlist-bypass",
                "domain": proxyAllowlist,
            ]
            applyProxyTarget(to: &proxyRule)
            rules.append(proxyRule)
        }

        // (9) Speedtest / Apple Mensura / Exit-IP probes allowlist (above AdBlock, regional bypass, and block-ipv6-leak)
        var protectedProxyDomains = AdBlockRules.exitIPProbeDomains
        if includeSpeedtest && !speedtestDomains.isEmpty {
            protectedProxyDomains = deduplicated(speedtestDomains + protectedProxyDomains)
        }
        if !protectedProxyDomains.isEmpty {
            var speedtestRule: [String: Any] = [
                "ruleTag": "speedtest-allow",
                "domain": protectedProxyDomains.map { "domain:\($0)" },
            ]
            applyProxyTarget(to: &speedtestRule)
            rules.append(speedtestRule)
        }

        // Cloudflare WARP API allowlist (active in both Rule and Global modes, above AdBlock)
        var warpAPIRule: [String: Any] = [
            "ruleTag": "warp-api-allow",
            "domain": ["domain:api.cloudflareclient.com"],
        ]
        applyProxyTarget(to: &warpAPIRule)
        rules.append(warpAPIRule)

        // (10) Custom direct rules, block rules, selective WARP, custom proxy rules, service overrides, remote rule-sets, custom bypass
        if settings.routingMode == .rule {
            for (index, rule) in enabledCustomRules.enumerated() where rule.action == .direct {
                if let built = buildCustomRoutingRule(
                    rule,
                    ruleTag: "custom-direct-\(index)",
                    activeNodeTag: activeNodeTag,
                    useBalancer: useBalancer
                ) {
                    rules.append(built)
                }
            }
        }

        for (index, rule) in enabledCustomRules.enumerated() where rule.action == .block {
            if let built = buildCustomRoutingRule(
                rule,
                ruleTag: "custom-block-\(index)",
                activeNodeTag: activeNodeTag,
                useBalancer: useBalancer
            ) {
                rules.append(built)
            }
        }

        for group in ServiceRoutingGroup.allCases {
            guard settings.serviceRoutingOverrides[group.rawValue] == .block else { continue }
            let domains = deduplicated(group.domains.compactMap { formatXrayDomainSuffix($0) })
            if !domains.isEmpty {
                rules.append([
                    "ruleTag": "service-\(group.rawValue)-block",
                    "domain": domains,
                    "outboundTag": "block",
                ])
            }
        }

        for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled && ruleSet.action == .block {
            rules.append(contentsOf: buildRemoteRuleSetRules(
                ruleSet,
                index: index,
                activeNodeTag: activeNodeTag,
                useBalancer: useBalancer,
                geoAssets: geoAssets
            ))
        }

        if settings.adBlockEnabled {
            let effectiveAds = AdBlockRules.effectiveDomainSuffixes(excluding: settings.adBlockAllowlist)
            if !effectiveAds.isEmpty {
                rules.append([
                    "ruleTag": "adblock",
                    "domain": effectiveAds.map { "domain:\($0)" },
                    "outboundTag": "block",
                ])
            }
        }

        // (11) Rule-mode explicit direct overrides (`service-*-direct`, `ruleset-*-direct`, `custom-bypass`)
        // sit above `selective-warp` to eliminate DNS-vs-routing splits when a user forces direct routing.
        if settings.routingMode == .rule {
            for group in ServiceRoutingGroup.allCases {
                guard settings.serviceRoutingOverrides[group.rawValue] == .direct else { continue }
                let domains = deduplicated(group.domains.compactMap { formatXrayDomainSuffix($0) })
                guard !domains.isEmpty else { continue }
                rules.append([
                    "ruleTag": "service-\(group.rawValue)-direct",
                    "domain": domains,
                    "outboundTag": "direct",
                ])
            }

            for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled && ruleSet.action == .direct {
                rules.append(contentsOf: buildRemoteRuleSetRules(
                    ruleSet,
                    index: index,
                    activeNodeTag: activeNodeTag,
                    useBalancer: useBalancer,
                    geoAssets: geoAssets
                ))
            }

            let formattedBypass = deduplicated(bypassDomains.compactMap { formatXrayDomainSuffix($0) })
            if !formattedBypass.isEmpty {
                rules.append([
                    "ruleTag": "custom-bypass",
                    "domain": formattedBypass,
                    "outboundTag": "direct",
                ])
            }
        }

        // Explicit per-service node pins sit below direct/block rules and above selective-warp so user-pinned exits
        // (including AI services) are honored even when `warpSelectiveMode` is enabled.
        if settings.routingMode == .rule {
            for group in ServiceRoutingGroup.allCases {
                let overrideAction = settings.serviceRoutingOverrides[group.rawValue]
                guard overrideAction != .block,
                      overrideAction != .direct,
                      let pinnedTag = serviceNodeTags[group.rawValue],
                      !pinnedTag.isEmpty
                else {
                    continue
                }
                let domains = deduplicated(group.domains.compactMap { formatXrayDomainSuffix($0) })
                guard !domains.isEmpty else { continue }
                rules.append([
                    "ruleTag": "service-\(group.rawValue)-node",
                    "domain": domains,
                    "outboundTag": pinnedTag,
                ])
            }
        }

        // (12) Selective WARP routing (AI + Cloudflare CAPTCHA domains -> WARP outbound when enabled).
        // Positioned below direct/block rules and explicit service-*-node pins, and strictly above
        // custom-proxy-*, service-ai-proxy, and ruleset-*-proxy.
        if settings.warpSelectiveMode, let warpNodeTag, !warpNodeTag.isEmpty {
            rules.append([
                "ruleTag": "selective-warp",
                "domain": selectiveWARPDomains.map { "domain:\($0)" },
                "outboundTag": warpNodeTag,
            ])
        }

        if settings.routingMode == .rule {
            for (index, rule) in enabledCustomRules.enumerated() where rule.action == .proxy {
                if let built = buildCustomRoutingRule(
                    rule,
                    ruleTag: "custom-proxy-\(index)",
                    activeNodeTag: activeNodeTag,
                    useBalancer: useBalancer
                ) {
                    rules.append(built)
                }
            }

            for group in ServiceRoutingGroup.allCases {
                guard settings.serviceRoutingOverrides[group.rawValue] == .proxy else { continue }
                if let pinnedTag = serviceNodeTags[group.rawValue], !pinnedTag.isEmpty {
                    continue
                }
                let domains = deduplicated(group.domains.compactMap { formatXrayDomainSuffix($0) })
                guard !domains.isEmpty else { continue }
                var entry: [String: Any] = [
                    "ruleTag": "service-\(group.rawValue)-proxy",
                    "domain": domains,
                ]
                applyProxyTarget(to: &entry)
                rules.append(entry)
            }

            for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled && ruleSet.action == .proxy {
                rules.append(contentsOf: buildRemoteRuleSetRules(
                    ruleSet,
                    index: index,
                    activeNodeTag: activeNodeTag,
                    useBalancer: useBalancer,
                    geoAssets: geoAssets
                ))
            }

            // (13) Regional domain & static CIDR / geoip bypass (above block-ipv6-leak so dual-stack .kh works)
            if settings.regionalBypass != .none {
                let code = settings.regionalBypass.rawValue
                var regionalDomains: [String] = []
                if let tld = settings.regionalBypass.countryTLDSuffix,
                   let formattedTLD = formatXrayDomainSuffix(tld)
                {
                    regionalDomains.append(formattedTLD)
                }
                for curated in settings.regionalBypass.curatedBypassDomains {
                    if let formatted = formatXrayDomainSuffix(curated) {
                        regionalDomains.append(formatted)
                    }
                }
                if settings.regionalBypass == .cn && geoAssets.hasGeoSite {
                    regionalDomains.append("geosite:cn")
                }
                let uniqueRegionalDomains = deduplicated(regionalDomains)
                if !uniqueRegionalDomains.isEmpty {
                    rules.append([
                        "ruleTag": "regional-\(code)-domain",
                        "domain": uniqueRegionalDomains,
                        "outboundTag": "direct",
                    ])
                }
                let staticCIDRs = settings.regionalBypass.staticRegionalIPv4CIDRs
                if !staticCIDRs.isEmpty {
                    rules.append([
                        "ruleTag": "regional-\(code)-geoip",
                        "ip": staticCIDRs,
                        "outboundTag": "direct",
                    ])
                } else if geoAssets.supportsGeoIP(countryCode: code) {
                    rules.append([
                        "ruleTag": "regional-\(code)-geoip",
                        "ip": ["geoip:\(code)"],
                        "outboundTag": "direct",
                    ])
                }
            }
        }

        // Cloudflare WARP endpoint UDP direct bypass (above block-ipv6-leak and block-quic)
        if !warpEndpointIPs.isEmpty {
            var normalizedWARPIPs: [String] = []
            var includeWARPSubnet = false
            for raw in warpEndpointIPs {
                let trimmed = cleanHost(raw)
                guard !trimmed.isEmpty else { continue }
                if trimmed.contains("/") {
                    if let cidr = validatedCIDR(trimmed) {
                        normalizedWARPIPs.append(cidr)
                        let ipPart = String(cidr.split(separator: "/", maxSplits: 1)[0])
                        if isIPInCIDRs(ipPart, cidrs: ["162.159.192.0/21"]) {
                            includeWARPSubnet = true
                        }
                    }
                } else if let cidr = validatedCIDR(trimmed), !cidr.contains(":") {
                    normalizedWARPIPs.append(cidr)
                    if isIPInCIDRs(trimmed, cidrs: ["162.159.192.0/21"]) {
                        includeWARPSubnet = true
                    }
                }
            }
            if includeWARPSubnet {
                normalizedWARPIPs.append("162.159.192.0/21")
            }
            let uniqueWARPIPs = deduplicated(normalizedWARPIPs)
            if !uniqueWARPIPs.isEmpty {
                let ports = Set([500, 1701, 2408, 4500] + warpEndpointPorts.filter { (1...65535).contains($0) })
                    .sorted()
                    .map(String.init)
                    .joined(separator: ",")
                rules.append([
                    "ruleTag": "warp-endpoint-direct",
                    "network": "udp",
                    "ip": uniqueWARPIPs,
                    "port": ports,
                    "outboundTag": "direct",
                ])
            }
        }

        // (14) IPv6 leak block when IPv6 tunnel is disabled AND the active network has IPv4
        if !settings.enableIPv6 && settings.blockIPv6Leaks && networkHasIPv4 {
            rules.append([
                "ruleTag": "block-ipv6-leak",
                "ip": ["::/0"],
                "outboundTag": "block",
            ])
        }

        // (15) Optional QUIC block (placed AFTER LAN & Apple bypasses)
        if settings.blockQUIC {
            rules.append([
                "ruleTag": "block-quic",
                "protocol": ["quic"],
                "outboundTag": "block",
            ])
        }

        // (16) Default proxy rule ("global-proxy" in Global mode so GoXrayBridge detects initialMode == "global")
        var defaultRule: [String: Any] = [
            "ruleTag": settings.routingMode == .global ? "global-proxy" : "default-proxy",
            "network": "tcp,udp",
        ]
        applyProxyTarget(to: &defaultRule)
        rules.append(defaultRule)

        var routing: [String: Any] = [
            "domainStrategy": "IPIfNonMatch",
            "rules": rules,
        ]

        if useBalancer {
            routing["balancers"] = [
                [
                    "tag": "proxy",
                    "selector": supportedNodeTags,
                    "strategy": [
                        "type": "leastPing",
                    ],
                    "fallbackTag": balancerFallbackTag ?? activeNodeTag,
                ] as [String: Any],
            ]
        }

        return routing
    }

    internal static func shouldRouteDomainDirect(
        _ domain: String,
        settings: VPNSettings,
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule] = [],
        geoAssets: GeoAssetAvailability = .none
    ) -> Bool {
        if AdBlockRules.isDomainAllowlisted(domain, allowlist: bypassDomains) {
            return true
        }
        let normalizedDomain = domain
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if enabledCustomRules.contains(where: { rule in
            guard rule.action == .direct, rule.matchType != .ipCIDR else { return false }
            let val = rule.value
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
                .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            guard !val.isEmpty else { return false }
            switch rule.matchType {
            case .domain:
                return normalizedDomain == val
            case .domainSuffix:
                return normalizedDomain == val || normalizedDomain.hasSuffix("." + val)
            case .domainKeyword:
                return normalizedDomain.contains(val)
            case .ipCIDR:
                return false
            }
        }) {
            return true
        }
        for ruleSet in settings.remoteRuleSets where ruleSet.enabled && ruleSet.action == .direct {
            if ruleSetMatchesDomain(ruleSet, domain: normalizedDomain, geoAssets: geoAssets) {
                return true
            }
        }
        if settings.regionalBypass != .none {
            if let tld = settings.regionalBypass.countryTLDSuffix,
               AdBlockRules.isDomainAllowlisted(domain, allowlist: [tld])
            {
                return true
            }
            if AdBlockRules.isDomainAllowlisted(domain, allowlist: settings.regionalBypass.curatedBypassDomains) {
                return true
            }
        }
        for group in ServiceRoutingGroup.allCases where settings.serviceRoutingOverrides[group.rawValue] == .direct {
            if AdBlockRules.isDomainAllowlisted(domain, allowlist: group.domains) {
                return true
            }
        }
        return false
    }

    private static func buildRemoteRuleSetRules(
        _ ruleSet: RemoteRuleSet,
        index: Int,
        activeNodeTag: String,
        useBalancer: Bool,
        geoAssets: GeoAssetAvailability
    ) -> [[String: Any]] {
        let domains = deduplicated(ruleSet.cachedDomains.compactMap {
            formatCachedRuleDomain($0, geoAssets: geoAssets)
        })
        let cidrs = deduplicated(ruleSet.cachedCIDRs.compactMap { validatedCIDR($0) })
        let baseTag = "ruleset-\(index)-\(ruleSet.action.rawValue)"

        func attachAction(to entry: inout [String: Any]) {
            switch ruleSet.action {
            case .block:
                entry["outboundTag"] = "block"
            case .direct:
                entry["outboundTag"] = "direct"
            case .proxy:
                if useBalancer {
                    entry["balancerTag"] = "proxy"
                } else {
                    entry["outboundTag"] = activeNodeTag
                }
            }
        }

        // Emit separate domain and IP rules because combining domain + ip in one Xray rule acts as logical AND.
        var emitted: [[String: Any]] = []
        if !domains.isEmpty {
            var domainRule: [String: Any] = [
                "ruleTag": baseTag,
                "domain": domains,
            ]
            attachAction(to: &domainRule)
            emitted.append(domainRule)
        }
        if !cidrs.isEmpty {
            var ipRule: [String: Any] = [
                "ruleTag": domains.isEmpty ? baseTag : "\(baseTag)-ip",
                "ip": cidrs,
            ]
            attachAction(to: &ipRule)
            emitted.append(ipRule)
        }
        return emitted
    }

    private static func buildCustomRoutingRule(
        _ rule: CustomRoutingRule,
        ruleTag: String,
        activeNodeTag: String,
        useBalancer: Bool
    ) -> [String: Any]? {
        var entry: [String: Any] = ["ruleTag": ruleTag]

        switch rule.matchType {
        case .ipCIDR:
            guard let cidr = validatedCIDR(rule.value) else { return nil }
            entry["ip"] = [cidr]
        case .domain, .domainSuffix, .domainKeyword:
            guard let formatted = formatXrayDomainRule(matchType: rule.matchType, value: rule.value) else {
                return nil
            }
            entry["domain"] = [formatted]
        }

        switch rule.action {
        case .block:
            entry["outboundTag"] = "block"
        case .direct:
            entry["outboundTag"] = "direct"
        case .proxy:
            if useBalancer {
                entry["balancerTag"] = "proxy"
            } else {
                entry["outboundTag"] = activeNodeTag
            }
        }
        return entry
    }

    internal static func formatXrayDomainSuffix(_ raw: String) -> String? {
        guard let cleaned = AdBlockRules.normalizeDomain(raw) else { return nil }
        return "domain:\(cleaned)"
    }

    internal static func formatCachedRuleDomain(_ raw: String, geoAssets: GeoAssetAvailability) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return nil }
        if trimmed.hasPrefix("geosite:") {
            let payload = String(trimmed.dropFirst("geosite:".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            if payload == "category-ads-all" { return nil }
            return (geoAssets.hasGeoSite && !payload.isEmpty) ? "geosite:\(payload)" : nil
        }
        for prefix in ["full:", "domain:", "keyword:", "regexp:"] {
            if trimmed.hasPrefix(prefix) {
                let payload = String(trimmed.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                return payload.isEmpty ? nil : "\(prefix)\(payload)"
            }
        }
        return formatXrayDomainSuffix(trimmed)
    }

    internal static func formatXrayDomainRule(matchType: CustomRuleMatchType, value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return nil }
        switch matchType {
        case .domain:
            guard let cleaned = AdBlockRules.normalizeDomain(trimmed) else { return nil }
            return "full:\(cleaned)"
        case .domainSuffix:
            return formatXrayDomainSuffix(trimmed)
        case .domainKeyword:
            guard !trimmed.contains(where: { $0.isWhitespace }) else { return nil }
            return "keyword:\(trimmed)"
        case .ipCIDR:
            return nil
        }
    }
}
