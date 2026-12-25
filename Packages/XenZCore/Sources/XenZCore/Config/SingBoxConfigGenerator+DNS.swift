import Foundation

extension SingBoxConfigGenerator {
    internal static func buildDNSConfig(
        settings: VPNSettings,
        bootstrapHosts: [String: [String]],
        regionalDNSSiteTags: [String],
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule],
        useFakeIP: Bool
    ) -> [String: Any] {
        // Build DNS servers using sing-box v1.14 typed server format
        var effectiveBootstrapHosts = bootstrapHosts
        let localDNSResult = buildDNSServer(
            tag: "local",
            input: settings.directDNS,
            defaultType: "udp",
            fallback: "local",
            detour: nil
        )
        let remoteDNSResult = buildDNSServer(
            tag: "remote",
            input: settings.remoteDNS,
            defaultType: "https",
            fallback: "https://dns.google/dns-query",
            detour: "proxy",
            wellKnownHostIPs: wellKnownDNSBootstrapHosts
        )
        if let entry = remoteDNSResult.bootstrapHostEntry, effectiveBootstrapHosts[entry.host] == nil {
            effectiveBootstrapHosts[entry.host] = entry.ips
        }
        var dnsServers: [[String: Any]] = [remoteDNSResult.server, localDNSResult.server]
        if localDNSResult.needsSystemBootstrap {
            dnsServers.append([
                "tag": "system-bootstrap",
                "type": "local",
            ])
        }
        if !effectiveBootstrapHosts.isEmpty {
            dnsServers.append([
                "tag": "bootstrap-hosts",
                "type": "hosts",
                "predefined": effectiveBootstrapHosts,
            ])
        }

        let fakeIPQueryTypes = settings.enableIPv6 ? ["A", "AAAA"] : ["A"]
        if useFakeIP {
            var fakeIPServer: [String: Any] = [
                "tag": "fakeip",
                "type": "fakeip",
                "inet4_range": "198.18.0.0/15",
            ]
            if settings.enableIPv6 {
                fakeIPServer["inet6_range"] = "fc00::/18"
            }
            dnsServers.append(fakeIPServer)
        }

        // Build DNS rules (never emit ip_cidr in dns.rules):
        // (1) clash_mode direct -> local
        var dnsRules: [[String: Any]] = [
            ["clash_mode": "direct", "server": "local"],
        ]

        // Protect Speedtest / Apple Mensura from AdBlock false positives and FakeIP bogons (respecting user overrides)
        let speedtestDomains = effectiveSpeedtestAllowDomains(
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules
        )
        if (settings.adBlockEnabled || useFakeIP) && !speedtestDomains.isEmpty {
            dnsRules.append(["domain_suffix": speedtestDomains, "server": "remote"])
        }

        // (2) adBlock / custom .block -> reject
        if settings.adBlockEnabled {
            dnsRules.append(["rule_set": ["geosite-ads"], "action": "reject"])
            dnsRules.append(["domain_suffix": AdBlockRules.domainSuffixes, "action": "reject"])
        }
        for rule in enabledCustomRules where rule.matchType != .ipCIDR && rule.action == .block {
            let cleanValue = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            dnsRules.append([dnsOrRouteMatchKey(rule.matchType): [cleanValue], "action": "reject"])
        }

        // (3) Apple Software Update, System Services, and APNs -> local
        if settings.bypassAPNs {
            dnsRules.append(["domain_suffix": appleSystemBypassDomains, "server": "local"])
        }

        // (4) custom .direct + customBypassDomains + regionalBypass (TLD + curatedBypassDomains + geosite) -> local
        for rule in enabledCustomRules where rule.matchType != .ipCIDR && rule.action == .direct {
            let cleanValue = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            dnsRules.append([dnsOrRouteMatchKey(rule.matchType): [cleanValue], "server": "local"])
        }
        if !bypassDomains.isEmpty {
            dnsRules.append(["domain_suffix": bypassDomains, "server": "local"])
        }
        if settings.regionalBypass != .none {
            if let tld = settings.regionalBypass.countryTLDSuffix {
                dnsRules.append(["domain_suffix": [tld], "server": "local"])
            }
            let curated = settings.regionalBypass.curatedBypassDomains
            if !curated.isEmpty {
                dnsRules.append(["domain_suffix": curated, "server": "local"])
            }
            if !regionalDNSSiteTags.isEmpty {
                dnsRules.append(["rule_set": regionalDNSSiteTags, "server": "local"])
            }
        }

        // (5) !enableIPv6 AAAA NOERROR & (blockQUIC || useFakeIP) HTTPS/SVCB NOERROR (AFTER direct/bypass rules)
        if !settings.enableIPv6 {
            dnsRules.append(["query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"])
        }
        if settings.blockQUIC || useFakeIP {
            dnsRules.append(["query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR"])
        }

        // (6) clash_mode global -> fakeip/remote
        if useFakeIP {
            dnsRules.append(["clash_mode": "global", "query_type": fakeIPQueryTypes, "server": "fakeip"])
        }
        dnsRules.append(["clash_mode": "global", "server": "remote"])

        // (7) custom .proxy -> remote
        for rule in enabledCustomRules where rule.matchType != .ipCIDR && rule.action == .proxy {
            let cleanValue = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            dnsRules.append([dnsOrRouteMatchKey(rule.matchType): [cleanValue], "server": "remote"])
        }

        // (8) fallback fakeip -> final remote
        if useFakeIP {
            dnsRules.append(["query_type": fakeIPQueryTypes, "server": "fakeip"])
        }

        return [
            "servers": dnsServers,
            "rules": dnsRules,
            "final": "remote",
            "strategy": settings.enableIPv6 ? "prefer_ipv4" : "ipv4_only",
            "cache_capacity": 4096,
            "independent_cache": true,
            "optimistic": ["enabled": true],
        ]
    }

    internal static func buildDNSServer(
        tag: String,
        input: String,
        defaultType: String,
        fallback: String,
        detour: String?,
        wellKnownHostIPs: [String: [String]] = [:]
    ) -> (server: [String: Any], needsSystemBootstrap: Bool, bootstrapHostEntry: (host: String, ips: [String])?) {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let effective = trimmed.isEmpty ? fallback : trimmed

        var obj: [String: Any] = ["tag": tag]

        if effective.lowercased() == "local" {
            obj["type"] = "local"
            return (obj, false, nil)
        }

        if let url = URL(string: effective), let scheme = url.scheme?.lowercased(), let host = url.host, !host.isEmpty {
            let cleanedHost = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            switch scheme {
            case "https", "doh":
                obj["type"] = "https"
                obj["server"] = cleanedHost
                if let port = url.port { obj["server_port"] = port }
                if !url.path.isEmpty && url.path != "/" {
                    obj["path"] = url.path
                }
            case "h3":
                obj["type"] = "h3"
                obj["server"] = cleanedHost
                if let port = url.port { obj["server_port"] = port }
                if !url.path.isEmpty && url.path != "/" {
                    obj["path"] = url.path
                }
            case "tls", "dot":
                obj["type"] = "tls"
                obj["server"] = cleanedHost
                if let port = url.port { obj["server_port"] = port }
            case "quic", "doq":
                obj["type"] = "quic"
                obj["server"] = cleanedHost
                if let port = url.port { obj["server_port"] = port }
            case "tcp":
                obj["type"] = "tcp"
                obj["server"] = cleanedHost
                if let port = url.port { obj["server_port"] = port }
            default:
                obj["type"] = "udp"
                obj["server"] = cleanedHost
                if let port = url.port { obj["server_port"] = port }
            }
            if let detour, !detour.isEmpty {
                obj["detour"] = detour
            }
            var needsSystemBootstrap = false
            var bootstrapHostEntry: (host: String, ips: [String])?
            if !isIPAddress(cleanedHost) {
                let lowerHost = cleanedHost.lowercased()
                if tag == "local" {
                    obj["domain_resolver"] = "system-bootstrap"
                    needsSystemBootstrap = true
                } else if tag == "remote", let knownIPs = wellKnownHostIPs[lowerHost] {
                    obj["domain_resolver"] = "bootstrap-hosts"
                    bootstrapHostEntry = (lowerHost, knownIPs)
                } else {
                    obj["domain_resolver"] = "local"
                }
            }
            return (obj, needsSystemBootstrap, bootstrapHostEntry)
        }

        var serverHost = effective
        var serverPort: Int?
        if !isIPAddress(effective) {
            if effective.hasPrefix("["), let closeIdx = effective.firstIndex(of: "]") {
                let inside = String(effective[effective.index(after: effective.startIndex)..<closeIdx])
                let remainder = effective[effective.index(after: closeIdx)...]
                if remainder.isEmpty, isIPAddress(inside) {
                    serverHost = inside
                } else if remainder.hasPrefix(":"),
                          let port = Int(remainder.dropFirst()),
                          (1...65535).contains(port)
                {
                    serverHost = inside
                    serverPort = port
                }
            } else if let colonIdx = effective.lastIndex(of: ":"),
                      effective.firstIndex(of: ":") == colonIdx,
                      let port = Int(effective[effective.index(after: colonIdx)...]),
                      (1...65535).contains(port)
            {
                let candidateHost = String(effective[..<colonIdx])
                if !candidateHost.isEmpty {
                    serverHost = candidateHost
                    serverPort = port
                }
            }
        }
        let cleanedHost = serverHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))

        obj["type"] = defaultType
        obj["server"] = cleanedHost
        if let serverPort {
            obj["server_port"] = serverPort
        }
        if let detour, !detour.isEmpty {
            obj["detour"] = detour
        }
        var needsSystemBootstrap = false
        var bootstrapHostEntry: (host: String, ips: [String])?
        if !isIPAddress(cleanedHost) {
            let lowerHost = cleanedHost.lowercased()
            if tag == "local" {
                obj["domain_resolver"] = "system-bootstrap"
                needsSystemBootstrap = true
            } else if tag == "remote", let knownIPs = wellKnownHostIPs[lowerHost] {
                obj["domain_resolver"] = "bootstrap-hosts"
                bootstrapHostEntry = (lowerHost, knownIPs)
            } else {
                obj["domain_resolver"] = "local"
            }
        }
        return (obj, needsSystemBootstrap, bootstrapHostEntry)
    }
}
