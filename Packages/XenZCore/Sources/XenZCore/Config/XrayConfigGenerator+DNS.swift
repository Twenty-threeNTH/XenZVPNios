import Foundation

extension XrayConfigGenerator {
    /// Default direct DNS upstream replacing `"local"`/`"localhost"` so `NEDNSSettings.matchDomains = [""]`
    /// never loops back through `mDNSResponder` into `tun-in`.
    public static let defaultDirectDoHAddress = "https+local://1.1.1.1/dns-query"
    public static let defaultDirectDoHHost = "1.1.1.1"
    public static let defaultDirectFallbackAddress = "udp+local://8.8.8.8:53"
    public static let defaultDirectIPv6UDPAddress = "udp+local://[2606:4700:4700::1111]:53"

    /// Normalizes a user-configured DNS address to an Xray-core v26.12.22 supported nameserver scheme.
    /// Unsupported `tls://` (DoT) and `h3://` (DoH3) schemes are normalized cleanly to `https://` (`https+local://` for direct).
    /// When `isDirect == true`, `"local"`/`"localhost"` map to a concrete pinned upstream (never `"localhost"`).
    public static func normalizeDNSAddress(
        _ raw: String,
        isDirect: Bool,
        fallback: String,
        networkHasIPv4: Bool = true
    ) -> (address: String, host: String?) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let effective = trimmed.isEmpty ? fallback : trimmed
        let lowerEffective = effective.lowercased()

        if lowerEffective == "local" || lowerEffective == "localhost" {
            if isDirect {
                return networkHasIPv4
                    ? (defaultDirectDoHAddress, isIPAddress(defaultDirectDoHHost) ? nil : defaultDirectDoHHost)
                    : (defaultDirectIPv6UDPAddress, nil)
            }
            let lowerFallback = fallback.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if lowerFallback != "local" && lowerFallback != "localhost" && !lowerFallback.isEmpty {
                return normalizeDNSAddress(fallback, isDirect: false, fallback: VPNSettings.defaultRemoteDNS, networkHasIPv4: networkHasIPv4)
            }
            return (VPNSettings.defaultRemoteDNS, "dns.google")
        }

        if effective.contains("://") {
            guard let url = URL(string: effective),
                  let scheme = url.scheme?.lowercased(),
                  let rawHost = url.host,
                  !rawHost.isEmpty
            else {
                let lowerFallback = fallback.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if lowerFallback != lowerEffective {
                    return normalizeDNSAddress(fallback, isDirect: isDirect, fallback: isDirect ? "local" : VPNSettings.defaultRemoteDNS, networkHasIPv4: networkHasIPv4)
                }
                return isDirect
                    ? (networkHasIPv4 ? (defaultDirectDoHAddress, isIPAddress(defaultDirectDoHHost) ? nil : defaultDirectDoHHost) : (defaultDirectIPv6UDPAddress, nil))
                    : (VPNSettings.defaultRemoteDNS, "dns.google")
            }

            let cleanedHost = cleanHost(rawHost)
            let isIP = isIPAddress(cleanedHost)
            let hostForURL = cleanedHost.contains(":") ? "[\(cleanedHost)]" : cleanedHost
            let hostResult: String? = isIP ? nil : cleanedHost.lowercased()
            let basePath = (!url.path.isEmpty && url.path != "/") ? url.path : "/dns-query"
            let querySuffix = url.query.flatMap { $0.isEmpty ? nil : "?\($0)" } ?? ""
            let dohPath = basePath + querySuffix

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
                let portPart = (url.port != nil && url.port != 853) ? ":\(url.port!)" : ""
                return ("\(prefix)\(hostForURL)\(portPart)/dns-query", hostResult)
            case "quic", "doq", "quic+local":
                if isDirect || scheme == "quic+local" {
                    let portPart = url.port.map { ":\($0)" } ?? ""
                    return ("quic+local://\(hostForURL)\(portPart)", hostResult)
                }
                let portPart = (url.port != nil && url.port != 853) ? ":\(url.port!)" : ""
                return ("https://\(hostForURL)\(portPart)/dns-query", hostResult)
            case "h2c", "h2c+local", "http":
                let prefix = (isDirect || scheme == "h2c+local") ? "h2c+local://" : "h2c://"
                let portPart = url.port.map { ":\($0)" } ?? ""
                return ("\(prefix)\(hostForURL)\(portPart)\(dohPath)", hostResult)
            case "tcp", "tcp+local":
                let prefix = (isDirect || scheme == "tcp+local") ? "tcp+local://" : "tcp://"
                let port = url.port ?? 53
                return ("\(prefix)\(hostForURL):\(port)", hostResult)
            case "udp", "udp+local":
                let prefix = (isDirect || scheme == "udp+local") ? "udp+local://" : "udp://"
                let port = url.port ?? 53
                return ("\(prefix)\(hostForURL):\(port)", hostResult)
            default:
                let lowerFallback = fallback.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if lowerFallback != lowerEffective {
                    return normalizeDNSAddress(fallback, isDirect: isDirect, fallback: isDirect ? "local" : VPNSettings.defaultRemoteDNS, networkHasIPv4: networkHasIPv4)
                }
                return isDirect
                    ? (networkHasIPv4 ? (defaultDirectDoHAddress, isIPAddress(defaultDirectDoHHost) ? nil : defaultDirectDoHHost) : (defaultDirectIPv6UDPAddress, nil))
                    : (VPNSettings.defaultRemoteDNS, "dns.google")
            }
        }

        // Reject whitespace or malformed bare strings before building hostname URL.
        if effective.contains(where: { $0.isWhitespace || $0 == "/" || $0 == "?" || $0 == "#" }) {
            return isDirect
                ? (networkHasIPv4 ? (defaultDirectDoHAddress, isIPAddress(defaultDirectDoHHost) ? nil : defaultDirectDoHHost) : (defaultDirectIPv6UDPAddress, nil))
                : (VPNSettings.defaultRemoteDNS, "dns.google")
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
                          isIPAddress(inside),
                          let port = Int(remainder.dropFirst()),
                          (1...65535).contains(port)
                {
                    serverHost = inside
                    serverPort = port
                } else {
                    return isDirect
                        ? (networkHasIPv4 ? (defaultDirectDoHAddress, isIPAddress(defaultDirectDoHHost) ? nil : defaultDirectDoHHost) : (defaultDirectIPv6UDPAddress, nil))
                        : (VPNSettings.defaultRemoteDNS, "dns.google")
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
                "poolSize": 4096,
            ],
        ]
        if settings.enableIPv6 {
            pools.append([
                "ipPool": "fc00::/18",
                "poolSize": 4096,
            ])
        }
        return pools
    }

    internal struct SplitDNSEntry: Sendable {
        let tag: String
        let address: String
        let host: String?
        let domains: [String]
        let isDirect: Bool
    }

    internal static func resolvedSplitDNSEntries(
        settings: VPNSettings,
        networkHasIPv4: Bool = true,
        forceDirect: Bool = false
    ) -> [SplitDNSEntry] {
        guard !settings.splitDNSDomains.isEmpty else { return [] }

        let sortedPairs = settings.splitDNSDomains
            .compactMap { rawKey, rawValue -> (domain: String, dns: String)? in
                guard let domain = AdBlockRules.normalizeDomain(rawKey) else { return nil }
                let dns = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !dns.isEmpty else { return nil }
                return (domain: domain, dns: dns)
            }
            .sorted { $0.domain < $1.domain }

        struct GroupKey: Hashable {
            let address: String
            let host: String?
            let isDirect: Bool
        }

        var order: [GroupKey] = []
        var groupedDomains: [GroupKey: [String]] = [:]

        for pair in sortedPairs {
            let isDirect = forceDirect || shouldTreatSplitDNSAsDirect(pair.dns)
            let normalized = normalizeDNSAddress(
                pair.dns,
                isDirect: isDirect,
                fallback: isDirect ? "local" : VPNSettings.defaultRemoteDNS,
                networkHasIPv4: networkHasIPv4
            )
            let effectiveDirect = isDirect || isDirectDNSAddressScheme(normalized.address)
            let key = GroupKey(address: normalized.address, host: normalized.host, isDirect: effectiveDirect)
            if groupedDomains[key] == nil {
                order.append(key)
                groupedDomains[key] = []
            }
            let domainEntry = "domain:\(pair.domain)"
            if groupedDomains[key]?.contains(domainEntry) == false {
                groupedDomains[key]?.append(domainEntry)
            }
        }

        return order.enumerated().compactMap { idx, key in
            guard let domains = groupedDomains[key], !domains.isEmpty else { return nil }
            let tag = key.isDirect ? "dns-split-direct-\(idx)" : "dns-split-\(idx)"
            return SplitDNSEntry(
                tag: tag,
                address: key.address,
                host: key.host,
                domains: domains,
                isDirect: key.isDirect
            )
        }
    }

    private static func isDirectDNSAddressScheme(_ normalizedAddress: String) -> Bool {
        guard let schemeEnd = normalizedAddress.range(of: "://")?.lowerBound else {
            return false
        }
        return normalizedAddress[..<schemeEnd].lowercased().hasSuffix("+local")
    }

    private static func shouldTreatSplitDNSAsDirect(_ raw: String) -> Bool {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower == "local" || lower == "localhost" {
            return true
        }
        if let schemeEnd = lower.range(of: "://")?.lowerBound {
            let scheme = String(lower[..<schemeEnd])
            if scheme.hasSuffix("+local") {
                return true
            }
            if let host = URL(string: raw)?.host {
                return VPNNode.isPrivateAddressOrDomain(host)
            }
            return false
        }
        let hostCandidate: String
        if lower.hasPrefix("["), let closeIdx = lower.firstIndex(of: "]") {
            hostCandidate = String(lower[lower.index(after: lower.startIndex)..<closeIdx])
        } else if let colonIdx = lower.lastIndex(of: ":"), lower.firstIndex(of: ":") == colonIdx {
            hostCandidate = String(lower[..<colonIdx])
        } else {
            hostCandidate = lower
        }
        return VPNNode.isPrivateAddressOrDomain(hostCandidate)
    }

    internal static func buildDNSConfig(
        settings: VPNSettings,
        bootstrapHosts: [String: [String]],
        proxyServerHostnames: [String],
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule],
        speedtestDomains: [String],
        useFakeIP: Bool,
        geoAssets: GeoAssetAvailability,
        networkHasIPv4: Bool = true
    ) -> [String: Any] {
        let directDNS = normalizeDNSAddress(settings.directDNS, isDirect: true, fallback: "local", networkHasIPv4: networkHasIPv4)
        let remoteDNS = normalizeDNSAddress(settings.effectiveRemoteDNS, isDirect: false, fallback: VPNSettings.defaultRemoteDNS, networkHasIPv4: networkHasIPv4)
        let splitEntries = resolvedSplitDNSEntries(
            settings: settings,
            networkHasIPv4: networkHasIPv4,
            forceDirect: settings.routingMode == .direct
        )

        var hosts = bootstrapHosts
        let useGoogleForSpeedtest = isRemoteDNSFiltering(settings: settings, resolvedRemoteHost: remoteDNS.host)
            || isCloudflareDNS(address: remoteDNS.address, host: remoteDNS.host)
        var pinnedDNSNames = [
            remoteDNS.host,
            directDNS.host,
            isIPAddress(defaultDirectDoHHost) ? nil : defaultDirectDoHHost,
            useGoogleForSpeedtest ? "dns.google" : nil,
        ].compactMap { $0 }
        pinnedDNSNames.append(contentsOf: splitEntries.compactMap(\.host))
        for dnsHost in pinnedDNSNames {
            if hosts[dnsHost] == nil,
               let knownIPs = wellKnownDNSBootstrapHostsForNetwork(
                   dnsHost,
                   includeIPv6: settings.enableIPv6 || !networkHasIPv4,
                   networkHasIPv4: networkHasIPv4
               )
            {
                hosts[dnsHost] = knownIPs
            }
        }

        let queryStrategy = (!settings.enableIPv6 && networkHasIPv4) ? "UseIPv4" : "UseIP"

        let bootstrapFallbackAddress = networkHasIPv4
            ? "udp+local://1.1.1.1:53"
            : defaultDirectIPv6UDPAddress

        if settings.routingMode == .direct {
            var servers: [Any] = []
            var directBootstrapDomains: [String] = []
            if let directHost = directDNS.host {
                directBootstrapDomains.append("full:\(directHost)")
            }
            directBootstrapDomains.append(contentsOf: splitEntries.compactMap { $0.host.map { "full:\($0)" } })
            let uniqueDirectBootstrap = deduplicated(directBootstrapDomains)
            if !uniqueDirectBootstrap.isEmpty {
                servers.append([
                    "address": bootstrapFallbackAddress,
                    "tag": "dns-bootstrap",
                    "domains": uniqueDirectBootstrap,
                    "skipFallback": true,
                ] as [String: Any])
            }
            for entry in splitEntries {
                servers.append([
                    "address": entry.address,
                    "tag": entry.tag,
                    "domains": entry.domains,
                    "skipFallback": true,
                ] as [String: Any])
            }
            servers.append([
                "address": directDNS.address,
                "tag": "dns-direct",
            ] as [String: Any])

            var dns: [String: Any] = [
                "tag": "dns-internal",
                "servers": servers,
                "queryStrategy": queryStrategy,
                "serveStale": true,
                "serveExpiredTTL": 300,
                "disableFallbackIfMatch": true,
            ]
            if !hosts.isEmpty {
                dns["hosts"] = hosts
            }
            return dns
        }

        var servers: [Any] = []

        // 1. Protect Speedtest, Apple Mensura, and Exit-IP probes from FakeDNS bogons, IPv6 leak blocks & filtering DoH
        let includeSpeedtest = settings.adBlockEnabled
            || (!settings.enableIPv6 && settings.blockIPv6Leaks)
            || useFakeIP
        let protectedRemoteDomains = deduplicated(
            (includeSpeedtest ? speedtestDomains : [])
                + AdBlockRules.exitIPProbeDomains
        )
        if !protectedRemoteDomains.isEmpty {
            let speedtestAddress = useGoogleForSpeedtest
                ? "https://dns.google/dns-query"
                : remoteDNS.address
            servers.append([
                "address": speedtestAddress,
                "tag": "dns-speedtest",
                "domains": protectedRemoteDomains.map { "domain:\($0)" },
                "skipFallback": true,
            ] as [String: Any])
        }

        // 2. Unified AdBlock Allowlist split: proxy domains -> `dns-allowlist`, direct domains -> `dns-allowlist-direct` (+local, never proxied)
        let allowlistDomains = deduplicated(settings.adBlockAllowlist.compactMap { AdBlockRules.normalizeDomain($0) })
        var directAllowlistDomains: [String] = []
        var proxyAllowlistDomains: [String] = []
        for domain in allowlistDomains {
            if settings.routingMode == .rule && shouldRouteDomainDirect(
                domain,
                settings: settings,
                bypassDomains: bypassDomains,
                enabledCustomRules: enabledCustomRules,
                geoAssets: geoAssets
            ) {
                directAllowlistDomains.append(domain)
            } else {
                proxyAllowlistDomains.append(domain)
            }
        }
        if !proxyAllowlistDomains.isEmpty {
            let unfilteredRemote = "https://1.1.1.1/dns-query"
            servers.append([
                "address": unfilteredRemote,
                "tag": "dns-allowlist",
                "domains": proxyAllowlistDomains.map { "domain:\($0)" },
                "skipFallback": true,
            ] as [String: Any])
        }
        if !directAllowlistDomains.isEmpty {
            servers.append([
                "address": networkHasIPv4 ? defaultDirectDoHAddress : defaultDirectIPv6UDPAddress,
                "tag": "dns-allowlist-direct",
                "domains": directAllowlistDomains.map { "domain:\($0)" },
                "skipFallback": true,
            ] as [String: Any])
        }

        // 3. Bootstrap proxy server hostnames + DoH hostnames directly so DNS loops are impossible
        var bootstrapDomains: [String] = proxyServerHostnames.map { "full:\($0)" }
        if let remoteHost = remoteDNS.host {
            bootstrapDomains.append("full:\(remoteHost)")
        }
        if let directHost = directDNS.host {
            bootstrapDomains.append("full:\(directHost)")
        }
        if !isIPAddress(defaultDirectDoHHost),
           (!proxyAllowlistDomains.isEmpty || (!directAllowlistDomains.isEmpty && networkHasIPv4))
        {
            bootstrapDomains.append("full:\(defaultDirectDoHHost)")
        }
        if useGoogleForSpeedtest {
            bootstrapDomains.append("full:dns.google")
        }
        bootstrapDomains.append(contentsOf: splitEntries.compactMap { $0.host.map { "full:\($0)" } })
        let uniqueBootstrapDomains = deduplicated(bootstrapDomains)
        if !uniqueBootstrapDomains.isEmpty {
            let bootstrapAddress = directDNS.host == nil ? directDNS.address : bootstrapFallbackAddress
            servers.append([
                "address": bootstrapAddress,
                "tag": "dns-bootstrap",
                "domains": uniqueBootstrapDomains,
                "skipFallback": true,
            ] as [String: Any])
        }

        // 3.5. User-configured per-domain split DNS entries (pinned above direct/FakeDNS/remote fallback)
        for entry in splitEntries {
            servers.append([
                "address": entry.address,
                "tag": entry.tag,
                "domains": entry.domains,
                "skipFallback": true,
            ] as [String: Any])
        }

        // 4. Direct-routed domains (Apple OTA/APNs, FakeDNS strict bypasses, custom direct, service direct, remote rule-set direct, custom bypass, regional bypass)
        var directDomains: [String] = []
        if settings.bypassAPNs {
            directDomains.append(contentsOf: appleSystemBypassDomains.map { "domain:\($0)" })
        }
        if useFakeIP {
            directDomains.append(contentsOf: fakeDNSBypassDomains.map { "domain:\($0)" })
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
                "skipFallback": false,
            ] as [String: Any])
            if networkHasIPv4 && directDNS.address != defaultDirectFallbackAddress {
                servers.append([
                    "address": defaultDirectFallbackAddress,
                    "tag": "dns-direct-fallback",
                    "domains": uniqueDirectDomains,
                    "skipFallback": true,
                ] as [String: Any])
            }
        }

        // 5. Optional FakeDNS for non-direct proxied domains
        if useFakeIP {
            servers.append("fakedns")
        }

        // 6. Default fallback remote DNS (routed via proxy through dns-remote-proxy rule)
        servers.append([
            "address": remoteDNS.address,
            "tag": "dns-remote",
        ] as [String: Any])
        let backupRemote = remoteDNS.address.contains("1.1.1.1")
            ? "https://8.8.8.8/dns-query"
            : "https://1.1.1.1/dns-query"
        if remoteDNS.address != backupRemote {
            servers.append([
                "address": backupRemote,
                "tag": "dns-remote-fallback",
            ] as [String: Any])
        }

        var dns: [String: Any] = [
            "tag": "dns-internal",
            "servers": servers,
            "queryStrategy": queryStrategy,
            "serveStale": true,
            "serveExpiredTTL": 300,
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
        geoAssets: GeoAssetAvailability,
        networkHasIPv4: Bool = true
    ) -> [String: Any] {
        var rules: [[String: Any]] = []

        if !settings.enableIPv6 && networkHasIPv4 {
            // Preserve AAAA resolution for local and Apple system domains.
            let skipAAAADomains = deduplicated(
                ["domain:localhost", "domain:local", "domain:lan", "domain:home.arpa", "domain:router.local"]
                    + appleSystemBypassDomains.map { "domain:\($0)" }
            )
            rules.append([
                "action": "hijack",
                "qType": "28",
                "domain": skipAAAADomains,
            ])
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

            // Unified allowlist + exit-IP probes + speedtest domains bypass blocking rules in dns-out.
            let includeSpeedtest = settings.adBlockEnabled
                || (!settings.enableIPv6 && settings.blockIPv6Leaks)
                || useFakeIP
            let allowlistDomains = deduplicated(
                settings.adBlockAllowlist.compactMap { AdBlockRules.normalizeDomain($0) }
                    + AdBlockRules.exitIPProbeDomains
                    + (includeSpeedtest ? speedtestDomains : [])
            )
            if !allowlistDomains.isEmpty {
                rules.append([
                    "action": "hijack",
                    "qType": "1,28",
                    "domain": allowlistDomains.map { "domain:\($0)" },
                ])
            }

            // Custom direct/proxy rules take precedence over local AdBlock suffixes.
            var customAllowDomains: [String] = []
            for rule in enabledCustomRules where rule.action != .block && rule.matchType != .ipCIDR {
                if let formatted = formatXrayDomainRule(matchType: rule.matchType, value: rule.value) {
                    customAllowDomains.append(formatted)
                }
            }
            if !customAllowDomains.isEmpty {
                rules.append([
                    "action": "hijack",
                    "qType": "1,28",
                    "domain": deduplicated(customAllowDomains),
                ])
            }

            var blockedDNSDomains: [String] = []
            if settings.adBlockEnabled {
                // Keep AdBlock compact using local curated suffixes (no monolithic geosite:category-ads-all).
                let effectiveAds = AdBlockRules.effectiveDomainSuffixes(excluding: settings.adBlockAllowlist)
                blockedDNSDomains.append(contentsOf: effectiveAds.map { "domain:\($0)" })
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
            let normalizedAllow = settings.adBlockAllowlist.compactMap { AdBlockRules.normalizeDomain($0) }
                + AdBlockRules.exitIPProbeDomains
            let uniqueBlocked = deduplicated(blockedDNSDomains).filter { entry in
                guard !normalizedAllow.isEmpty else { return true }
                let plain = entry.replacingOccurrences(of: "domain:", with: "").replacingOccurrences(of: "full:", with: "")
                return !AdBlockRules.isDomainAllowlisted(plain, allowlist: normalizedAllow)
            }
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
        if settings.routingMode == .direct {
            rules.append([
                "action": "direct",
            ])
        } else {
            // Never leak TXT/MX/SRV/PTR/CAA queries outside the tunnel in Rule/Global mode.
            rules.append([
                "action": "return",
                "rCode": 0,
            ])
        }

        return [
            "tag": "dns-out",
            "protocol": "dns",
            "settings": [
                "rules": rules,
            ],
        ]
    }

    internal static func isRemoteDNSFiltering(settings: VPNSettings, resolvedRemoteHost: String?) -> Bool {
        if settings.dnsPreset.isFiltering {
            return true
        }
        guard let host = resolvedRemoteHost?.lowercased() else { return false }
        return host == "dns.adguard-dns.com"
            || host == "family.adguard-dns.com"
            || host == "d.adguard-dns.com"
            || host == "dns.nextdns.io"
            || host == "freedns.controld.com"
            || host == "dns.quad9.net"
            || host == "1.1.1.2"
    }

    internal static func isCloudflareDNS(address: String, host: String?) -> Bool {
        if let lowerHost = host?.lowercased(),
           lowerHost == "cloudflare-dns.com"
            || lowerHost.hasSuffix(".cloudflare-dns.com")
            || lowerHost == "one.one.one.one"
            || lowerHost == "security.cloudflare-dns.com"
        {
            return true
        }
        let lowerAddress = address.lowercased()
        let cloudflareIPs = [
            "1.1.1.1",
            "1.0.0.1",
            "1.1.1.2",
            "1.0.0.2",
            "1.1.1.3",
            "1.0.0.3",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "2606:4700:4700::1112",
            "2606:4700:4700::1002",
            "2606:4700:4700::1113",
            "2606:4700:4700::1003",
        ]
        return cloudflareIPs.contains { lowerAddress.contains($0) }
    }
}
