import Foundation

extension XrayConfigGenerator {
    /// Normalizes a user-configured DNS address to an Xray-core v26.12.22 supported nameserver scheme.
    /// Unsupported `tls://` (DoT) and `h3://` (DoH3) schemes are normalized cleanly to `https://` (`https+local://` for direct).
    public static func normalizeDNSAddress(
        _ raw: String,
        isDirect: Bool,
        fallback: String
    ) -> (address: String, host: String?) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let effective = trimmed.isEmpty ? fallback : trimmed
        let lowerEffective = effective.lowercased()

        if lowerEffective == "local" || lowerEffective == "localhost" {
            return ("localhost", nil)
        }

        if effective.contains("://"),
           let url = URL(string: effective),
           let scheme = url.scheme?.lowercased(),
           let rawHost = url.host,
           !rawHost.isEmpty
        {
            let cleanedHost = cleanHost(rawHost)
            let isIP = isIPAddress(cleanedHost)
            let hostForURL = cleanedHost.contains(":") ? "[\(cleanedHost)]" : cleanedHost
            let hostResult: String? = isIP ? nil : cleanedHost.lowercased()
            let dohPath = (!url.path.isEmpty && url.path != "/") ? url.path : "/dns-query"

            switch scheme {
            case "https", "doh", "h3":
                let prefix = isDirect ? "https+local://" : "https://"
                let portPart = url.port.map { ":\($0)" } ?? ""
                return ("\(prefix)\(hostForURL)\(portPart)\(dohPath)", hostResult)
            case "https+local":
                let portPart = url.port.map { ":\($0)" } ?? ""
                return ("https+local://\(hostForURL)\(portPart)\(dohPath)", hostResult)
            case "tls", "dot":
                // Xray v26 nameserver.go does not support tls:// (DoT); normalize to DoH and strip DoT port 853.
                let prefix = isDirect ? "https+local://" : "https://"
                let portPart: String
                if let port = url.port, port != 853 {
                    portPart = ":\(port)"
                } else {
                    portPart = ""
                }
                return ("\(prefix)\(hostForURL)\(portPart)/dns-query", hostResult)
            case "quic", "doq", "quic+local":
                if isDirect || scheme == "quic+local" {
                    let portPart = url.port.map { ":\($0)" } ?? ""
                    return ("quic+local://\(hostForURL)\(portPart)", hostResult)
                }
                // Remote quic:// without +local is not supported in Xray nameserver.go; normalize to https://.
                let portPart: String
                if let port = url.port, port != 853 {
                    portPart = ":\(port)"
                } else {
                    portPart = ""
                }
                return ("https://\(hostForURL)\(portPart)/dns-query", hostResult)
            case "h2c", "h2c+local":
                let prefix = (isDirect || scheme == "h2c+local") ? "h2c+local://" : "h2c://"
                let portPart = url.port.map { ":\($0)" } ?? ""
                return ("\(prefix)\(hostForURL)\(portPart)\(dohPath)", hostResult)
            case "tcp", "tcp+local":
                let prefix = (isDirect || scheme == "tcp+local") ? "tcp+local://" : "tcp://"
                let port = url.port ?? 53
                return ("\(prefix)\(hostForURL):\(port)", hostResult)
            default:
                let prefix = (isDirect || scheme == "udp+local") ? "udp+local://" : "udp://"
                let port = url.port ?? 53
                return ("\(prefix)\(hostForURL):\(port)", hostResult)
            }
        }

        // Bare IP, IP:port, [IPv6]:port, or bare hostname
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

        let cleanedHost = cleanHost(serverHost)
        if isIPAddress(cleanedHost) {
            let prefix = isDirect ? "udp+local://" : "udp://"
            let hostForURL = cleanedHost.contains(":") ? "[\(cleanedHost)]" : cleanedHost
            let port = serverPort ?? 53
            return ("\(prefix)\(hostForURL):\(port)", nil)
        }

        let prefix = isDirect ? "https+local://" : "https://"
        let portPart = serverPort.map { ":\($0)" } ?? ""
        return ("\(prefix)\(cleanedHost)\(portPart)/dns-query", cleanedHost.lowercased())
    }

    internal static func buildFakeDNS(settings: VPNSettings, useFakeIP: Bool) -> [[String: Any]]? {
        guard useFakeIP else { return nil }
        var pools: [[String: Any]] = [
            [
                "ipPool": "198.18.0.0/15",
                "poolSize": 16384,
            ],
        ]
        if settings.enableIPv6 {
            pools.append([
                "ipPool": "fc00::/18",
                "poolSize": 16384,
            ])
        }
        return pools
    }

    internal static func buildDNSConfig(
        settings: VPNSettings,
        bootstrapHosts: [String: [String]],
        proxyServerHostnames: [String],
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule],
        speedtestDomains: [String],
        useFakeIP: Bool,
        geoAssets: GeoAssetAvailability
    ) -> [String: Any] {
        let directDNS = normalizeDNSAddress(settings.directDNS, isDirect: true, fallback: "local")
        let remoteDNS = normalizeDNSAddress(settings.effectiveRemoteDNS, isDirect: false, fallback: VPNSettings.defaultRemoteDNS)

        var hosts = bootstrapHosts
        for dnsHost in [remoteDNS.host, directDNS.host].compactMap({ $0 }) {
            if hosts[dnsHost] == nil, let knownIPs = wellKnownDNSBootstrapHosts[dnsHost] {
                hosts[dnsHost] = knownIPs
            }
        }

        let queryStrategy = settings.enableIPv6 ? "UseIP" : "UseIPv4"

        if settings.routingMode == .direct {
            var servers: [Any] = []
            if let directHost = directDNS.host {
                servers.append([
                    "address": "localhost",
                    "tag": "dns-bootstrap",
                    "domains": ["full:\(directHost)"],
                    "skipFallback": true,
                ] as [String: Any])
            }
            servers.append([
                "address": directDNS.address,
                "tag": "dns-direct",
            ] as [String: Any])

            var dns: [String: Any] = [
                "servers": servers,
                "queryStrategy": queryStrategy,
                "serveStale": true,
                "serveExpiredTTL": 86400,
                "disableFallbackIfMatch": true,
            ]
            if !hosts.isEmpty {
                dns["hosts"] = hosts
            }
            return dns
        }

        var servers: [Any] = []

        // 1. Protect Speedtest & Apple Mensura from FakeDNS bogons and AdBlock false positives
        if (settings.adBlockEnabled || useFakeIP) && !speedtestDomains.isEmpty {
            servers.append([
                "address": remoteDNS.address,
                "tag": "dns-remote",
                "domains": speedtestDomains.map { "domain:\($0)" },
                "skipFallback": false,
            ] as [String: Any])
        }

        // 2. Bootstrap proxy server hostnames + DoH hostnames directly so DNS chicken-and-egg loops are impossible
        var bootstrapDomains: [String] = proxyServerHostnames.map { "full:\($0)" }
        if let remoteHost = remoteDNS.host {
            bootstrapDomains.append("full:\(remoteHost)")
        }
        if let directHost = directDNS.host {
            bootstrapDomains.append("full:\(directHost)")
        }
        let uniqueBootstrapDomains = deduplicated(bootstrapDomains)
        if !uniqueBootstrapDomains.isEmpty {
            let bootstrapAddress = directDNS.host == nil ? directDNS.address : "localhost"
            servers.append([
                "address": bootstrapAddress,
                "tag": "dns-bootstrap",
                "domains": uniqueBootstrapDomains,
                "skipFallback": true,
            ] as [String: Any])
        }

        // 3. Direct-routed domains (Apple OTA/APNs, custom direct, service direct, remote rule-set direct, custom bypass, regional bypass)
        var directDomains: [String] = []
        if settings.bypassAPNs {
            directDomains.append(contentsOf: appleSystemBypassDomains.map { "domain:\($0)" })
        }
        if settings.routingMode == .rule {
            for rule in enabledCustomRules where rule.action == .direct && rule.matchType != .ipCIDR {
                if let formatted = formatXrayDomainRule(matchType: rule.matchType, value: rule.value) {
                    directDomains.append(formatted)
                }
            }
            for group in ServiceRoutingGroup.allCases {
                if settings.serviceRoutingOverrides[group.rawValue] == .direct {
                    directDomains.append(contentsOf: group.domains.compactMap { formatXrayDomainSuffix($0) })
                }
            }
            for ruleSet in settings.remoteRuleSets where ruleSet.enabled && ruleSet.action == .direct {
                directDomains.append(contentsOf: ruleSet.cachedDomains.compactMap {
                    formatCachedRuleDomain($0, geoAssets: geoAssets)
                })
            }
            for domain in bypassDomains {
                if let formatted = formatXrayDomainSuffix(domain) {
                    directDomains.append(formatted)
                }
            }
            if settings.regionalBypass != .none {
                if let tld = settings.regionalBypass.countryTLDSuffix,
                   let formattedTLD = formatXrayDomainSuffix(tld)
                {
                    directDomains.append(formattedTLD)
                }
                for curated in settings.regionalBypass.curatedBypassDomains {
                    if let formatted = formatXrayDomainSuffix(curated) {
                        directDomains.append(formatted)
                    }
                }
                if settings.regionalBypass == .cn && geoAssets.hasGeoSite {
                    directDomains.append("geosite:cn")
                }
            }
        }
        let uniqueDirectDomains = deduplicated(directDomains)
        if !uniqueDirectDomains.isEmpty {
            servers.append([
                "address": directDNS.address,
                "tag": "dns-direct",
                "domains": uniqueDirectDomains,
                "skipFallback": true,
            ] as [String: Any])
        }

        // 4. Optional FakeDNS for non-direct proxied domains
        if useFakeIP {
            servers.append("fakedns")
        }

        // 5. Default fallback remote DNS (routed via proxy through dns-remote-proxy rule)
        servers.append([
            "address": remoteDNS.address,
            "tag": "dns-remote",
        ] as [String: Any])

        var dns: [String: Any] = [
            "tag": "dns-internal",
            "servers": servers,
            "queryStrategy": queryStrategy,
            "serveStale": true,
            "serveExpiredTTL": 86400,
            "disableFallbackIfMatch": true,
        ]
        if !hosts.isEmpty {
            dns["hosts"] = hosts
        }
        return dns
    }

    /// Builds the Xray-core v26.12.22 rule-based `dns` outbound (avoiding deprecated `nonIPQuery`/`blockTypes`).
    internal static func buildDNSOutbound(
        settings: VPNSettings,
        speedtestDomains: [String],
        enabledCustomRules: [CustomRoutingRule],
        useFakeIP: Bool,
        geoAssets: GeoAssetAvailability
    ) -> [String: Any] {
        var rules: [[String: Any]] = []

        if !settings.enableIPv6 {
            rules.append([
                "action": "return",
                "qType": "28",
                "rCode": 0,
            ])
        }

        if settings.routingMode != .direct {
            if settings.blockQUIC || useFakeIP {
                rules.append([
                    "action": "return",
                    "qType": "64-65",
                    "rCode": 0,
                ])
            }

            if (settings.adBlockEnabled || useFakeIP) && !speedtestDomains.isEmpty {
                rules.append([
                    "action": "hijack",
                    "domain": speedtestDomains.map { "domain:\($0)" },
                ])
            }

            var blockedDNSDomains: [String] = []
            if settings.adBlockEnabled {
                if geoAssets.hasGeoSite {
                    blockedDNSDomains.append("geosite:category-ads-all")
                }
                blockedDNSDomains.append(contentsOf: AdBlockRules.domainSuffixes.map { "domain:\($0)" })
            }
            for rule in enabledCustomRules where rule.action == .block && rule.matchType != .ipCIDR {
                if let formatted = formatXrayDomainRule(matchType: rule.matchType, value: rule.value) {
                    blockedDNSDomains.append(formatted)
                }
            }
            for group in ServiceRoutingGroup.allCases {
                if settings.serviceRoutingOverrides[group.rawValue] == .block {
                    blockedDNSDomains.append(contentsOf: group.domains.compactMap { formatXrayDomainSuffix($0) })
                }
            }
            for ruleSet in settings.remoteRuleSets where ruleSet.enabled && ruleSet.action == .block {
                blockedDNSDomains.append(contentsOf: ruleSet.cachedDomains.compactMap {
                    formatCachedRuleDomain($0, geoAssets: geoAssets)
                })
            }
            let uniqueBlocked = deduplicated(blockedDNSDomains)
            if !uniqueBlocked.isEmpty {
                rules.append([
                    "action": "return",
                    "domain": uniqueBlocked,
                    "rCode": 3,
                ])
            }
        }

        rules.append([
            "action": "hijack",
            "qType": "1,28",
        ])
        rules.append([
            "action": "direct",
        ])

        return [
            "tag": "dns-out",
            "protocol": "dns",
            "settings": [
                "rules": rules,
            ],
        ]
    }
}
