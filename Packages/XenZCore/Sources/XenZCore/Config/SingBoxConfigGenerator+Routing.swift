import Foundation

extension SingBoxConfigGenerator {
    internal static func buildRuleSets(
        settings: VPNSettings
    ) -> (ruleSets: [[String: Any]], regionalRuleSetTags: [String], regionalDNSSiteTags: [String]) {
        var ruleSets: [[String: Any]] = []
        var regionalRuleSetTags: [String] = []
        var regionalDNSSiteTags: [String] = []

        if settings.adBlockEnabled {
            ruleSets.append([
                "tag": "geosite-ads",
                "type": "remote",
                "format": "binary",
                "url": "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ads-all.srs",
                "download_detour": "proxy",
                "update_interval": "7d",
            ])
        }

        if settings.regionalBypass != .none {
            let code = settings.regionalBypass.rawValue
            if let geoIPURL = settings.regionalBypass.geoIPRuleSetURL {
                let tag = "geoip-\(code)"
                ruleSets.append([
                    "tag": tag,
                    "type": "remote",
                    "format": "binary",
                    "url": geoIPURL,
                    "download_detour": "proxy",
                    "update_interval": "7d",
                ])
                regionalRuleSetTags.append(tag)
            }
            if let geoSiteURL = settings.regionalBypass.geoSiteRuleSetURL {
                let tag = "geosite-\(code)"
                ruleSets.append([
                    "tag": tag,
                    "type": "remote",
                    "format": "binary",
                    "url": geoSiteURL,
                    "download_detour": "proxy",
                    "update_interval": "7d",
                ])
                regionalRuleSetTags.append(tag)
                regionalDNSSiteTags.append(tag)
            }
        }

        return (ruleSets, regionalRuleSetTags, regionalDNSSiteTags)
    }

    internal static func buildRouteConfig(
        settings: VPNSettings,
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule],
        ruleSets: [[String: Any]],
        regionalRuleSetTags: [String]
    ) -> [String: Any] {
        // Build routing rules using sing-box v1.14 rule actions.
        // Port 53 is hijacked BEFORE sniff so DNS queries never wait on the 100ms sniff timeout.
        var routeRules: [[String: Any]] = [
            ["port": [53], "action": "hijack-dns"],
            ["action": "sniff", "timeout": "100ms"],
            ["protocol": "dns", "action": "hijack-dns"],
            ["clash_mode": "direct", "outbound": "direct"],
            ["port": [123], "outbound": "direct"],
        ]

        if settings.blockQUIC {
            routeRules.append(["protocol": "quic", "action": "reject"])
        }

        for rule in enabledCustomRules where rule.action == .block {
            let rawValue = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            let formattedValue: String
            if rule.matchType == .ipCIDR {
                guard let validCIDR = validatedCIDR(rawValue) else { continue }
                formattedValue = validCIDR
            } else {
                formattedValue = rawValue
            }
            routeRules.append([dnsOrRouteMatchKey(rule.matchType): [formattedValue], "action": "reject"])
        }

        let speedtestDomains = effectiveSpeedtestAllowDomains(
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules
        )
        if settings.adBlockEnabled && !speedtestDomains.isEmpty {
            routeRules.append(["domain_suffix": speedtestDomains, "outbound": "proxy"])
        }

        if settings.adBlockEnabled {
            routeRules.append(["rule_set": ["geosite-ads"], "action": "reject"])
            routeRules.append(["domain_suffix": AdBlockRules.domainSuffixes, "action": "reject"])
        }

        // Apple Software Update, System Services, and APNs bypass BEFORE clash_mode: "global"
        if settings.bypassAPNs {
            routeRules.append(["domain_suffix": appleSystemBypassDomains, "outbound": "direct"])
            routeRules.append(["network": ["tcp"], "port": [5223], "outbound": "direct"])
        }

        routeRules.append(["clash_mode": "global", "outbound": "proxy"])

        for rule in enabledCustomRules where rule.action != .block {
            let rawValue = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            let formattedValue: String
            if rule.matchType == .ipCIDR {
                guard let validCIDR = validatedCIDR(rawValue) else { continue }
                formattedValue = validCIDR
            } else {
                formattedValue = rawValue
            }
            var entry: [String: Any] = [dnsOrRouteMatchKey(rule.matchType): [formattedValue]]
            switch rule.action {
            case .direct:
                entry["outbound"] = "direct"
            case .proxy:
                entry["outbound"] = "proxy"
            case .block:
                break
            }
            routeRules.append(entry)
        }

        if settings.bypassLAN {
            routeRules.append(["ip_is_private": true, "outbound": "direct"])
        }

        if !bypassDomains.isEmpty {
            routeRules.append(["domain_suffix": bypassDomains, "outbound": "direct"])
        }

        if settings.regionalBypass != .none {
            if let tld = settings.regionalBypass.countryTLDSuffix {
                routeRules.append(["domain_suffix": [tld], "outbound": "direct"])
            }
            let curated = settings.regionalBypass.curatedBypassDomains
            if !curated.isEmpty {
                routeRules.append(["domain_suffix": curated, "outbound": "direct"])
            }
            if !regionalRuleSetTags.isEmpty {
                routeRules.append(["rule_set": regionalRuleSetTags, "outbound": "direct"])
            }
        }

        var routeConfig: [String: Any] = [
            "default_domain_resolver": "local",
            "auto_detect_interface": true,
            "final": "proxy",
            "rules": routeRules,
        ]
        if !ruleSets.isEmpty {
            routeConfig["rule_set"] = ruleSets
        }
        return routeConfig
    }

    internal static func dnsOrRouteMatchKey(_ type: CustomRuleMatchType) -> String {
        switch type {
        case .domain: return "domain"
        case .domainSuffix: return "domain_suffix"
        case .domainKeyword: return "domain_keyword"
        case .ipCIDR: return "ip_cidr"
        }
    }
}
