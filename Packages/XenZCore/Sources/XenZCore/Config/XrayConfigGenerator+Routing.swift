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
        geoAssets: GeoAssetAvailability
    ) -> [String: Any] {
        func applyProxyTarget(to rule: inout [String: Any]) {
            if useBalancer {
                rule["balancerTag"] = "proxy"
            } else {
                rule["outboundTag"] = activeNodeTag
            }
        }

        // 1. Port 53 DNS hijack from tun-in -> dns-out
        var rules: [[String: Any]] = [
            [
                "ruleTag": "dns-hijack",
                "inboundTag": ["tun-in"],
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

        // 2. Route remote DNS queries through the active proxy / balancer
        var dnsRemoteRule: [String: Any] = [
            "ruleTag": "dns-remote-proxy",
            "inboundTag": ["dns-remote"],
        ]
        applyProxyTarget(to: &dnsRemoteRule)
        rules.append(dnsRemoteRule)

        // 3. NTP direct bypass so clock sync never stalls TLS handshakes
        rules.append([
            "ruleTag": "ntp-direct",
            "port": "123",
            "outboundTag": "direct",
        ])

        // 4. Optional QUIC block (forces HTTP/2 / TLS over TCP for stability & lower battery drain)
        if settings.blockQUIC {
            rules.append([
                "ruleTag": "block-quic",
                "protocol": ["quic"],
                "outboundTag": "block",
            ])
        }

        // 5. Custom block rules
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

        // 6. Speedtest / Apple Mensura allowlist (before AdBlock)
        if settings.adBlockEnabled && !speedtestDomains.isEmpty {
            var speedtestRule: [String: Any] = [
                "ruleTag": "speedtest-allow",
                "domain": speedtestDomains.map { "domain:\($0)" },
            ]
            applyProxyTarget(to: &speedtestRule)
            rules.append(speedtestRule)
        }

        // 7. AdBlock (conditional geosite:category-ads-all + always-on curated offline suffixes)
        if settings.adBlockEnabled {
            var adDomains: [String] = []
            if geoAssets.hasGeoSite {
                adDomains.append("geosite:category-ads-all")
            }
            adDomains.append(contentsOf: AdBlockRules.domainSuffixes.map { "domain:\($0)" })
            rules.append([
                "ruleTag": "adblock",
                "domain": deduplicated(adDomains),
                "outboundTag": "block",
            ])
        }

        // 8. Apple Software Update, System Services, and APNs bypass (active in both Rule and Global modes)
        if settings.bypassAPNs {
            rules.append([
                "ruleTag": "apple-ota-apns",
                "domain": appleSystemBypassDomains.map { "domain:\($0)" },
                "outboundTag": "direct",
            ])
            rules.append([
                "ruleTag": "apns-5223",
                "network": "tcp",
                "port": "5223",
                "outboundTag": "direct",
            ])
        }

        // 9. Rule-mode split tunneling (custom direct/proxy rules, offline LAN CIDRs, custom bypass, regional bypass)
        if settings.routingMode == .rule {
            for (index, rule) in enabledCustomRules.enumerated() where rule.action != .block {
                let prefix = rule.action == .direct ? "custom-direct" : "custom-proxy"
                if let built = buildCustomRoutingRule(
                    rule,
                    ruleTag: "\(prefix)-\(index)",
                    activeNodeTag: activeNodeTag,
                    useBalancer: useBalancer
                ) {
                    rules.append(built)
                }
            }

            if settings.bypassLAN {
                rules.append([
                    "ruleTag": "lan-bypass",
                    "ip": privateNetworkCIDRs,
                    "outboundTag": "direct",
                ])
            }

            let formattedBypass = deduplicated(bypassDomains.compactMap { formatXrayDomainSuffix($0) })
            if !formattedBypass.isEmpty {
                rules.append([
                    "ruleTag": "custom-bypass",
                    "domain": formattedBypass,
                    "outboundTag": "direct",
                ])
            }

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
                if geoAssets.supportsGeoIP(countryCode: code) {
                    rules.append([
                        "ruleTag": "regional-\(code)-geoip",
                        "ip": ["geoip:\(code)"],
                        "outboundTag": "direct",
                    ])
                }
            }
        }

        // 10. Default proxy rule ("global-proxy" in Global mode so GoXrayBridge detects initialMode == "global")
        var defaultRule: [String: Any] = [
            "ruleTag": settings.routingMode == .global ? "global-proxy" : "default-proxy",
            "network": "tcp,udp",
        ]
        applyProxyTarget(to: &defaultRule)
        rules.append(defaultRule)

        let domainStrategy = (settings.routingMode == .rule && !useFakeIP) ? "IPIfNonMatch" : "AsIs"
        var routing: [String: Any] = [
            "domainStrategy": domainStrategy,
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
                    "fallbackTag": activeNodeTag,
                ] as [String: Any],
            ]
        }

        return routing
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
        let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !cleaned.isEmpty else { return nil }
        return "domain:\(cleaned)"
    }

    internal static func formatXrayDomainRule(matchType: CustomRuleMatchType, value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return nil }
        switch matchType {
        case .domain:
            let cleaned = trimmed.trimmingCharacters(in: CharacterSet(charactersIn: "."))
            return cleaned.isEmpty ? nil : "full:\(cleaned)"
        case .domainSuffix:
            return formatXrayDomainSuffix(trimmed)
        case .domainKeyword:
            return "keyword:\(trimmed)"
        case .ipCIDR:
            return nil
        }
    }
}
