import Foundation

/// Generates strict sing-box 1.14.13 JSON configurations for iOS NetworkExtension,
/// headless TrollStore/macOS sidecar mode, and single-node latency probes.
/// Uses typed DNS servers only (no legacy `address` or top-level `fakeip`),
/// WireGuard/Tailscale in top-level `endpoints` (never `outbounds`),
/// and sing-box 1.14 route rule actions (no legacy `block` or `dns` outbounds).
public enum SingBoxConfigGenerator: Sendable {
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
                return "Failed to serialize sing-box configuration to JSON."
            }
        }
    }

    private static let reservedTags: Set<String> = [
        "direct", "proxy", "auto", "tun-in", "lan-in", "sidecar-in",
        "local", "remote", "fakeip", "speedtest-dns", "allowlist-dns", "direct-dns", "test-proxy",
    ]

    private static let validTUICCongestionControls: Set<String> = [
        "cubic", "new_reno", "bbr",
    ]

    private static let validTUICUDPRelayModes: Set<String> = [
        "native", "quic",
    ]

    private static let shadowsocksCipherAliases: [String: String] = [
        "aead_aes_128_gcm": "aes-128-gcm",
        "aead_aes_192_gcm": "aes-192-gcm",
        "aead_aes_256_gcm": "aes-256-gcm",
        "chacha20-poly1305": "chacha20-ietf-poly1305",
        "aead_chacha20_poly1305": "chacha20-ietf-poly1305",
        "xchacha20-poly1305": "xchacha20-ietf-poly1305",
        "aead_xchacha20_poly1305": "xchacha20-ietf-poly1305",
    ]

    private static let supportedSingBoxShadowsocksCiphers: Set<String> = [
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "none",
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "rc4-md5",
        "chacha20-ietf",
        "xchacha20",
    ]

    private static let supportedVMessSecurities: Set<String> = [
        "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr",
    ]

    /// Computes deterministic sing-box outbound/endpoint tags matching `generate(...)`
    /// and `generateSidecarConfig(...)` 1:1.
    public static func outboundTagMap(for nodes: [VPNNode]) -> [UUID: String] {
        var usedTags: Set<String> = reservedTags.map { $0.lowercased() }.reduce(into: Set<String>()) { $0.insert($1) }
        var map: [UUID: String] = [:]
        for node in nodes {
            map[node.id] = makeUniqueTag(from: node.name, fallback: node.protocol.shortTag, used: &usedTags)
        }
        return map
    }

    // MARK: - Full TUN Config

    public static func generate(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        settings: VPNSettings,
        preResolvedHosts: [String: [String]] = [:],
        networkHasIPv4: Bool = true,
        highMemoryProfile: Bool = false,
        quarantinedNodeIDs: Set<UUID> = [],
        lanBindAddress: String? = nil
    ) throws -> String {
        _ = highMemoryProfile
        guard !nodes.isEmpty else {
            throw GeneratorError.noNodes
        }

        let nodesByID = Dictionary(nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let tagsByID = outboundTagMap(for: nodes)
        var allProxyTags: [String] = []
        var nonQuarantinedTags: [String] = []
        var outbounds: [[String: Any]] = []
        var endpoints: [[String: Any]] = []
        var warpNodeTag: String?
        var warpEndpointIPs: [String] = []
        var warpEndpointPorts: [Int] = []

        let normalizedPreResolved = Dictionary(
            preResolvedHosts.map { (XrayConfigGenerator.cleanHost($0.key).lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )

        var proxyServerHostnames: [String] = []
        for node in nodes {
            guard let tag = tagsByID[node.id] else { continue }
            allProxyTags.append(tag)
            if !quarantinedNodeIDs.contains(node.id) {
                nonQuarantinedTags.append(tag)
            }
            if warpNodeTag == nil && NodeCountryResolver.resolve(for: node) == NodeCountryResolver.warpGroup {
                warpNodeTag = tag
            }

            let serverHost = XrayConfigGenerator.cleanHost(node.server)
            let serverLower = serverHost.lowercased()
            if !serverLower.isEmpty,
               !XrayConfigGenerator.isIPAddress(serverLower),
               node.protocol != .tailscale,
               !proxyServerHostnames.contains(serverLower)
            {
                proxyServerHostnames.append(serverLower)
            }

            let detourTag = XrayConfigGenerator.resolveDetourTag(for: node, nodesByID: nodesByID, tagsByID: tagsByID)
            if node.isCloudflareWARPNode && detourTag == nil {
                if XrayConfigGenerator.isIPAddress(serverHost) {
                    warpEndpointIPs.append(serverHost)
                } else if let resolved = normalizedPreResolved[serverLower] {
                    warpEndpointIPs.append(contentsOf: resolved.filter { XrayConfigGenerator.isIPAddress($0) })
                }
                if (1...65535).contains(node.port) {
                    warpEndpointPorts.append(node.port)
                }
            }

            if isEndpointProtocol(node.protocol) {
                endpoints.append(buildEndpoint(
                    node: node,
                    tag: tag,
                    detour: detourTag,
                    settings: settings,
                    networkHasIPv4: networkHasIPv4
                ))
            } else {
                outbounds.append(buildOutbound(
                    node: node,
                    tag: tag,
                    detour: detourTag,
                    settings: settings
                ))
            }
        }

        let activeNodeTag: String
        if let activeNodeID, let tag = tagsByID[activeNodeID] {
            activeNodeTag = tag
        } else {
            activeNodeTag = allProxyTags[0]
        }

        let useURLTest = settings.autoSelectFastest && settings.routingMode != .direct && allProxyTags.count > 1
        let useSelector = allProxyTags.count > 1
        let urlTestTags = nonQuarantinedTags.isEmpty ? allProxyTags : nonQuarantinedTags

        if useURLTest {
            let clampedInterval = max(60, min(3600, settings.urlTestIntervalSeconds))
            outbounds.append([
                "type": "urltest",
                "tag": "auto",
                "outbounds": urlTestTags,
                "url": XrayConfigGenerator.validatedHTTPURL(settings.urlTestURL),
                "interval": "\(clampedInterval)s",
                "tolerance": max(0, settings.urlTestToleranceMs),
            ])
        }

        if useSelector {
            var selectorMembers: [String] = []
            if useURLTest {
                selectorMembers.append("auto")
            }
            selectorMembers.append(contentsOf: allProxyTags)
            outbounds.append([
                "type": "selector",
                "tag": "proxy",
                "outbounds": selectorMembers,
                "default": useURLTest ? "auto" : activeNodeTag,
            ])
        }

        outbounds.append([
            "type": "direct",
            "tag": "direct",
        ])

        let primaryProxyTag = useSelector ? "proxy" : activeNodeTag

        var serviceNodeTags: [String: String] = [:]
        for group in ServiceRoutingGroup.allCases {
            let overrideAction = settings.serviceRoutingOverrides[group.rawValue]
            guard overrideAction != .direct && overrideAction != .block else { continue }
            if let targetNodeID = settings.serviceRoutingNodeIDs[group.rawValue],
               let targetTag = tagsByID[targetNodeID]
            {
                serviceNodeTags[group.rawValue] = targetTag
            }
        }

        let useFakeIP = settings.enableFakeIP && settings.routingMode != .direct
        let bypassDomains = settings.customBypassDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let enabledCustomRules = settings.customRules.filter {
            $0.enabled && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        let speedtestDomains = XrayConfigGenerator.effectiveSpeedtestAllowDomains(
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            serviceOverrides: settings.serviceRoutingOverrides
        )

        var inbounds: [[String: Any]] = [
            buildTUNInbound(settings: settings, networkHasIPv4: networkHasIPv4),
        ]
        if settings.lanSharingEnabled, let lanInbound = buildLANInbound(settings: settings, bindAddress: lanBindAddress) {
            inbounds.append(lanInbound)
        }

        let dnsConfig = buildDNSConfig(
            settings: settings,
            primaryProxyTag: primaryProxyTag,
            proxyServerHostnames: proxyServerHostnames,
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            speedtestDomains: speedtestDomains,
            useFakeIP: useFakeIP,
            networkHasIPv4: networkHasIPv4
        )

        let routeConfig = buildRouteConfig(
            settings: settings,
            primaryProxyTag: primaryProxyTag,
            useFakeIP: useFakeIP,
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            speedtestDomains: speedtestDomains,
            networkHasIPv4: networkHasIPv4,
            warpNodeTag: warpNodeTag,
            serviceNodeTags: serviceNodeTags,
            warpEndpointIPs: warpEndpointIPs,
            warpEndpointPorts: warpEndpointPorts
        )

        var root: [String: Any] = [
            "log": buildLogConfig(settings.logLevel),
            "dns": dnsConfig,
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": routeConfig,
        ]
        if !endpoints.isEmpty {
            root["endpoints"] = endpoints
        }

        return try serialize(root)
    }

    // MARK: - Headless Sidecar Config

    /// Generates a headless sing-box 1.14.13 sidecar configuration containing ONLY the
    /// placeholder `socks` inbound (`sidecar-in` at `127.0.0.1:1`, rewritten by Go `StartSidecar`
    /// with an ephemeral port and 256-bit credentials), target outbound(s) / endpoint(s), and `direct`.
    /// Emits ZERO TUN inbound, ZERO DNS section, ZERO FakeIP, and ZERO `.srs` rule sets.
    public static func generateSidecarConfig(
        nodes: [VPNNode],
        settings: VPNSettings
    ) throws -> String {
        guard !nodes.isEmpty else {
            throw GeneratorError.noNodes
        }

        let nodesByID = Dictionary(nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let tagsByID = outboundTagMap(for: nodes)
        var outbounds: [[String: Any]] = []
        var endpoints: [[String: Any]] = []
        var firstTag: String?

        for node in nodes {
            guard let tag = tagsByID[node.id] else { continue }
            if firstTag == nil {
                firstTag = tag
            }
            let detourTag = XrayConfigGenerator.resolveDetourTag(for: node, nodesByID: nodesByID, tagsByID: tagsByID)
            if isEndpointProtocol(node.protocol) {
                endpoints.append(buildEndpoint(
                    node: node,
                    tag: tag,
                    detour: detourTag,
                    settings: settings,
                    networkHasIPv4: true
                ))
            } else {
                outbounds.append(buildOutbound(
                    node: node,
                    tag: tag,
                    detour: detourTag,
                    settings: settings
                ))
            }
        }

        outbounds.append([
            "type": "direct",
            "tag": "direct",
        ])

        var root: [String: Any] = [
            "log": buildLogConfig(settings.logLevel),
            "inbounds": [
                [
                    "type": "socks",
                    "tag": "sidecar-in",
                    "listen": "127.0.0.1",
                    "listen_port": 1,
                ] as [String: Any],
            ],
            "outbounds": outbounds,
            "route": [
                "auto_detect_interface": false,
                "final": firstTag ?? "direct",
                "rules": [] as [[String: Any]],
            ] as [String: Any],
        ]
        if !endpoints.isEmpty {
            root["endpoints"] = endpoints
        }

        return try serialize(root)
    }

    // MARK: - Single-Node Probe Config

    /// Generates a minimal headless sing-box 1.14.13 config for `LibXrayTestSingBoxNode`
    /// with target tag `"test-proxy"`, `direct` outbound, and local DNS resolver only.
    public static func generateSingleNodeTestConfig(
        node: VPNNode,
        settings: VPNSettings
    ) throws -> String {
        var outbounds: [[String: Any]] = []
        var endpoints: [[String: Any]] = []

        if isEndpointProtocol(node.protocol) {
            endpoints.append(buildEndpoint(
                node: node,
                tag: "test-proxy",
                detour: nil,
                settings: settings,
                networkHasIPv4: true
            ))
        } else {
            outbounds.append(buildOutbound(
                node: node,
                tag: "test-proxy",
                detour: nil,
                settings: settings
            ))
        }

        outbounds.append([
            "type": "direct",
            "tag": "direct",
        ])

        var root: [String: Any] = [
            "log": buildLogConfig(settings.logLevel),
            "dns": [
                "servers": [
                    [
                        "type": "local",
                        "tag": "local",
                    ] as [String: Any],
                ],
                "strategy": settings.enableIPv6 ? "prefer_ipv4" : "ipv4_only",
                "independent_cache": true,
            ] as [String: Any],
            "inbounds": [] as [[String: Any]],
            "outbounds": outbounds,
            "route": [
                "auto_detect_interface": false,
                "default_domain_resolver": "local",
                "final": "test-proxy",
                "rules": [] as [[String: Any]],
            ] as [String: Any],
        ]
        if !endpoints.isEmpty {
            root["endpoints"] = endpoints
        }

        return try serialize(root)
    }

    // MARK: - Log & Inbounds

    private static func buildLogConfig(_ rawLevel: String) -> [String: Any] {
        let lower = rawLevel.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch lower {
        case "none", "off":
            return [
                "disabled": true,
                "level": "warn",
                "timestamp": false,
            ]
        case "trace":
            return ["level": "trace", "timestamp": false]
        case "debug":
            return ["level": "debug", "timestamp": false]
        case "info":
            return ["level": "info", "timestamp": false]
        case "warn", "warning":
            return ["level": "warn", "timestamp": false]
        case "error":
            return ["level": "error", "timestamp": false]
        case "fatal":
            return ["level": "fatal", "timestamp": false]
        case "panic":
            return ["level": "panic", "timestamp": false]
        default:
            return ["level": "warn", "timestamp": false]
        }
    }

    private static func buildTUNInbound(settings: VPNSettings, networkHasIPv4: Bool) -> [String: Any] {
        var addresses: [String] = ["172.19.0.1/30"]
        if settings.enableIPv6 || !networkHasIPv4 {
            addresses.append("fdfe:dcba:9876::1/126")
        }
        return [
            "type": "tun",
            "tag": "tun-in",
            "address": addresses,
            "mtu": XrayConfigGenerator.effectiveTUNMTU(for: settings),
            "auto_route": false,
            "stack": settings.tunStack.rawValue,
        ]
    }

    private static func buildLANInbound(settings: VPNSettings, bindAddress: String?) -> [String: Any]? {
        let port = max(1024, min(65535, settings.lanSharingPort))
        let user = settings.lanSharingUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        let pass = settings.lanSharingPassword.trimmingCharacters(in: .whitespacesAndNewlines)

        // Never expose an open 0.0.0.0 proxy when only one credential field is populated.
        if user.isEmpty != pass.isEmpty {
            return nil
        }

        let listenAddress: String
        if let cleanBind = nonEmpty(bindAddress), XrayConfigGenerator.isRFC1918IPv4(cleanBind) {
            listenAddress = cleanBind
        } else {
            listenAddress = "0.0.0.0"
        }

        var inbound: [String: Any] = [
            "type": "mixed",
            "tag": "lan-in",
            "listen": listenAddress,
            "listen_port": port,
        ]
        if !user.isEmpty && !pass.isEmpty {
            inbound["users"] = [
                [
                    "username": user,
                    "password": pass,
                ] as [String: Any],
            ]
        }
        return inbound
    }

    // MARK: - Typed DNS (sing-box 1.14)

    private struct ParsedDNSServer {
        let type: String
        let server: String?
        let port: Int?
        let path: String?
        let host: String?
        let isLocalType: Bool
        let forcesDirect: Bool
    }

    private struct SplitDNSGroup {
        let tag: String
        let serverDict: [String: Any]?
        let domains: [String]
        let isDirect: Bool
    }

    private static func buildDNSConfig(
        settings: VPNSettings,
        primaryProxyTag: String,
        proxyServerHostnames: [String],
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule],
        speedtestDomains: [String],
        useFakeIP: Bool,
        networkHasIPv4: Bool
    ) -> [String: Any] {
        var servers: [[String: Any]] = [
            [
                "type": "local",
                "tag": "local",
            ],
        ]
        var rules: [[String: Any]] = []

        let directParsed = parseDNSAddress(settings.directDNS, fallback: "local")
        let directDNSTag: String
        if directParsed.isLocalType {
            directDNSTag = "local"
        } else {
            directDNSTag = "direct-dns"
            servers.append(materializeDNSServer(directParsed, tag: directDNSTag, detour: nil))
        }

        let strategy = settings.enableIPv6
            ? "prefer_ipv4"
            : (networkHasIPv4 ? "ipv4_only" : "prefer_ipv4")

        let splitGroups = buildSplitDNSGroups(
            settings: settings,
            primaryProxyTag: primaryProxyTag,
            forceDirect: settings.routingMode == .direct
        )
        for group in splitGroups {
            if let serverDict = group.serverDict {
                servers.append(serverDict)
            }
        }

        if settings.routingMode == .direct {
            for group in splitGroups {
                rules.append([
                    "domain_suffix": group.domains,
                    "action": "route",
                    "server": group.tag,
                ])
            }
            return [
                "servers": servers,
                "rules": rules,
                "final": directDNSTag,
                "strategy": strategy,
                "independent_cache": true,
            ]
        }

        var remoteParsed = parseDNSAddress(settings.effectiveRemoteDNS, fallback: VPNSettings.defaultRemoteDNS)
        if remoteParsed.isLocalType {
            remoteParsed = parseDNSAddress(VPNSettings.defaultRemoteDNS, fallback: VPNSettings.defaultRemoteDNS)
        }
        servers.append(materializeDNSServer(remoteParsed, tag: "remote", detour: primaryProxyTag))

        if useFakeIP {
            servers.append([
                "type": "fakeip",
                "tag": "fakeip",
                "inet4_range": "198.18.0.0/15",
                "inet6_range": "fc00::/18",
            ])
        }

        let isFilteringRemote = XrayConfigGenerator.isRemoteDNSFiltering(
            settings: settings,
            resolvedRemoteHost: remoteParsed.host
        )
        let useGoogleForSpeedtest = isFilteringRemote
            || XrayConfigGenerator.isCloudflareDNS(
                address: settings.effectiveRemoteDNS,
                host: remoteParsed.host
            )
        let speedtestDNSTag: String
        if useGoogleForSpeedtest {
            speedtestDNSTag = "speedtest-dns"
            servers.append([
                "type": "https",
                "tag": speedtestDNSTag,
                "server": "dns.google",
                "server_port": 443,
                "path": "/dns-query",
                "detour": primaryProxyTag,
            ])
        } else {
            speedtestDNSTag = "remote"
        }

        // Preserve AAAA for local/Apple system domains before suppressing AAAA leaks.
        if !settings.enableIPv6 && settings.blockIPv6Leaks && networkHasIPv4 {
            let preserveAAAADomains = XrayConfigGenerator.deduplicated(
                ["localhost", "local", "lan", "home.arpa", "router.local"]
                    + XrayConfigGenerator.appleSystemBypassDomains
            )
            rules.append([
                "query_type": ["AAAA"],
                "domain_suffix": preserveAAAADomains,
                "action": "route",
                "server": directDNSTag,
            ])
            rules.append([
                "query_type": ["AAAA"],
                "action": "predefined",
                "rcode": "NOERROR",
            ])
        }

        if settings.blockQUIC || useFakeIP {
            rules.append([
                "query_type": ["HTTPS", "SVCB"],
                "action": "predefined",
                "rcode": "NOERROR",
            ])
        }

        // Bootstrap proxy server hostnames directly via local/direct DNS to prevent loops.
        if !proxyServerHostnames.isEmpty {
            rules.append([
                "domain": XrayConfigGenerator.deduplicated(proxyServerHostnames),
                "action": "route",
                "server": directDNSTag,
            ])
        }

        // Protect speedtest, Apple Mensura, and exit-IP probes from FakeIP and filtering DoH.
        let includeSpeedtest = settings.adBlockEnabled
            || (!settings.enableIPv6 && settings.blockIPv6Leaks)
            || useFakeIP
        let protectedRemoteDomains = XrayConfigGenerator.deduplicated(
            (includeSpeedtest ? speedtestDomains : []) + AdBlockRules.exitIPProbeDomains
        )
        if !protectedRemoteDomains.isEmpty {
            rules.append([
                "domain_suffix": protectedRemoteDomains,
                "action": "route",
                "server": speedtestDNSTag,
            ])
        }

        // Unified AdBlock allowlist split between direct and proxy resolution.
        let allowlistDomains = XrayConfigGenerator.deduplicated(
            settings.adBlockAllowlist.compactMap { AdBlockRules.normalizeDomain($0) }
        )
        var directAllowlist: [String] = []
        var proxyAllowlist: [String] = []
        for domain in allowlistDomains {
            if settings.routingMode == .rule && XrayConfigGenerator.shouldRouteDomainDirect(
                domain,
                settings: settings,
                bypassDomains: bypassDomains,
                enabledCustomRules: enabledCustomRules,
                geoAssets: .none
            ) {
                directAllowlist.append(domain)
            } else {
                proxyAllowlist.append(domain)
            }
        }
        if !directAllowlist.isEmpty {
            rules.append([
                "domain_suffix": directAllowlist,
                "action": "route",
                "server": directDNSTag,
            ])
        }
        if !proxyAllowlist.isEmpty {
            var proxyAllowTag = "remote"
            if isFilteringRemote {
                proxyAllowTag = "allowlist-dns"
                servers.append([
                    "type": "https",
                    "tag": proxyAllowTag,
                    "server": "unfiltered.adguard-dns.com",
                    "server_port": 443,
                    "path": "/dns-query",
                    "detour": primaryProxyTag,
                ])
            }
            rules.append([
                "domain_suffix": proxyAllowlist,
                "action": "route",
                "server": proxyAllowTag,
            ])
        }

        // Scoped split DNS rules from settings.splitDNSDomains.
        for group in splitGroups {
            rules.append([
                "domain_suffix": group.domains,
                "action": "route",
                "server": group.tag,
            ])
        }

        // Direct/Apple OTA/APNs/FakeIP-bypass/regional bypass domains -> direct/local DNS.
        var directSuffixes: [String] = []
        var directExact: [String] = []
        var directKeywords: [String] = []
        var directRegexes: [String] = []

        if settings.bypassAPNs {
            directSuffixes.append(contentsOf: XrayConfigGenerator.appleSystemBypassDomains)
        }
        if useFakeIP {
            directSuffixes.append(contentsOf: XrayConfigGenerator.fakeDNSBypassDomains)
        }
        if settings.routingMode == .rule {
            for rule in enabledCustomRules where rule.action == .direct && rule.matchType != .ipCIDR {
                appendCustomDomainMatcher(
                    rule,
                    exact: &directExact,
                    suffix: &directSuffixes,
                    keyword: &directKeywords
                )
            }
            for group in ServiceRoutingGroup.allCases where settings.serviceRoutingOverrides[group.rawValue] == .direct {
                directSuffixes.append(contentsOf: group.domains.compactMap { AdBlockRules.normalizeDomain($0) })
            }
            for ruleSet in settings.remoteRuleSets where ruleSet.enabled && ruleSet.action == .direct {
                appendCachedRuleDomains(
                    ruleSet.cachedDomains,
                    exact: &directExact,
                    suffix: &directSuffixes,
                    keyword: &directKeywords,
                    regex: &directRegexes
                )
            }
            directSuffixes.append(contentsOf: bypassDomains.compactMap { AdBlockRules.normalizeDomain($0) })
            if settings.regionalBypass != .none {
                if let tld = settings.regionalBypass.countryTLDSuffix,
                   let normalizedTLD = AdBlockRules.normalizeDomain(tld)
                {
                    directSuffixes.append(normalizedTLD)
                }
                directSuffixes.append(contentsOf: settings.regionalBypass.curatedBypassDomains.compactMap {
                    AdBlockRules.normalizeDomain($0)
                })
            }
        }

        // Blocked domains -> NXDOMAIN.
        var blockedSuffixes: [String] = []
        var blockedExact: [String] = []
        var blockedKeywords: [String] = []
        var blockedRegexes: [String] = []

        for rule in enabledCustomRules where rule.action == .block && rule.matchType != .ipCIDR {
            appendCustomDomainMatcher(
                rule,
                exact: &blockedExact,
                suffix: &blockedSuffixes,
                keyword: &blockedKeywords
            )
        }
        for group in ServiceRoutingGroup.allCases where settings.serviceRoutingOverrides[group.rawValue] == .block {
            blockedSuffixes.append(contentsOf: group.domains.compactMap { AdBlockRules.normalizeDomain($0) })
        }
        for ruleSet in settings.remoteRuleSets where ruleSet.enabled && ruleSet.action == .block {
            appendCachedRuleDomains(
                ruleSet.cachedDomains,
                exact: &blockedExact,
                suffix: &blockedSuffixes,
                keyword: &blockedKeywords,
                regex: &blockedRegexes
            )
        }
        if settings.adBlockEnabled {
            blockedSuffixes.append(contentsOf: AdBlockRules.effectiveDomainSuffixes(excluding: settings.adBlockAllowlist))
        }
        let protectedAllow = settings.adBlockAllowlist.compactMap { AdBlockRules.normalizeDomain($0) }
            + AdBlockRules.exitIPProbeDomains
        let filterAllowed: ([String]) -> [String] = { items in
            XrayConfigGenerator.deduplicated(items).filter { !AdBlockRules.isDomainAllowlisted($0, allowlist: protectedAllow) }
        }
        if let blockRule = makeDomainMatchRule(
            exact: filterAllowed(blockedExact),
            suffix: filterAllowed(blockedSuffixes),
            keyword: XrayConfigGenerator.deduplicated(blockedKeywords),
            regex: XrayConfigGenerator.deduplicated(blockedRegexes)
        ) {
            var rule = blockRule
            rule["action"] = "predefined"
            rule["rcode"] = "NXDOMAIN"
            rules.append(rule)
        }

        if let directRule = makeDomainMatchRule(
            exact: XrayConfigGenerator.deduplicated(directExact),
            suffix: XrayConfigGenerator.deduplicated(directSuffixes),
            keyword: XrayConfigGenerator.deduplicated(directKeywords),
            regex: XrayConfigGenerator.deduplicated(directRegexes)
        ) {
            var rule = directRule
            rule["action"] = "route"
            rule["server"] = directDNSTag
            rules.append(rule)
        }

        if useFakeIP {
            let fakeQueryTypes = (settings.enableIPv6 || !networkHasIPv4) ? ["A", "AAAA"] : ["A"]
            rules.append([
                "query_type": fakeQueryTypes,
                "action": "route",
                "server": "fakeip",
            ])
        }

        return [
            "servers": servers,
            "rules": rules,
            "final": "remote",
            "strategy": strategy,
            "independent_cache": true,
        ]
    }

    private static func buildSplitDNSGroups(
        settings: VPNSettings,
        primaryProxyTag: String,
        forceDirect: Bool
    ) -> [SplitDNSGroup] {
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
            let type: String
            let server: String
            let port: Int
            let path: String
            let isDirect: Bool
        }

        var order: [GroupKey] = []
        var parsedByKey: [GroupKey: ParsedDNSServer] = [:]
        var domainsByKey: [GroupKey: [String]] = [:]

        for pair in sortedPairs {
            let parsed = parseDNSAddress(pair.dns, fallback: forceDirect ? "local" : VPNSettings.defaultRemoteDNS)
            let isDirect = forceDirect || parsed.forcesDirect || shouldTreatSplitDNSAsDirect(pair.dns)
            let key = GroupKey(
                type: parsed.type,
                server: parsed.server ?? "",
                port: parsed.port ?? 0,
                path: parsed.path ?? "",
                isDirect: isDirect
            )
            if domainsByKey[key] == nil {
                order.append(key)
                parsedByKey[key] = parsed
                domainsByKey[key] = []
            }
            if domainsByKey[key]?.contains(pair.domain) == false {
                domainsByKey[key]?.append(pair.domain)
            }
        }

        return order.enumerated().compactMap { idx, key in
            guard let parsed = parsedByKey[key],
                  let domains = domainsByKey[key],
                  !domains.isEmpty
            else {
                return nil
            }
            if parsed.isLocalType {
                return SplitDNSGroup(tag: "local", serverDict: nil, domains: domains, isDirect: true)
            }
            let tag = key.isDirect ? "split-dns-direct-\(idx)" : "split-dns-\(idx)"
            let detour: String? = key.isDirect ? nil : primaryProxyTag
            let serverDict = materializeDNSServer(parsed, tag: tag, detour: detour)
            return SplitDNSGroup(tag: tag, serverDict: serverDict, domains: domains, isDirect: key.isDirect)
        }
    }

    private static func materializeDNSServer(
        _ parsed: ParsedDNSServer,
        tag: String,
        detour: String?
    ) -> [String: Any] {
        if parsed.isLocalType {
            return [
                "type": "local",
                "tag": tag,
            ]
        }
        var dict: [String: Any] = [
            "type": parsed.type,
            "tag": tag,
            "server": parsed.server ?? "dns.google",
        ]
        if let port = parsed.port {
            dict["server_port"] = port
        }
        if let path = parsed.path, !path.isEmpty {
            dict["path"] = path
        }
        if let detour = nonEmpty(detour) {
            dict["detour"] = detour
        } else if let host = parsed.host, !XrayConfigGenerator.isIPAddress(host) {
            dict["domain_resolver"] = "local"
        }
        return dict
    }

    private static func parseDNSAddress(_ raw: String, fallback: String) -> ParsedDNSServer {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let effective = trimmed.isEmpty ? fallback : trimmed
        let lower = effective.lowercased()

        if lower == "local" || lower == "localhost" {
            return ParsedDNSServer(
                type: "local",
                server: nil,
                port: nil,
                path: nil,
                host: nil,
                isLocalType: true,
                forcesDirect: true
            )
        }

        if effective.contains("://") {
            guard let url = URL(string: effective),
                  let rawScheme = url.scheme?.lowercased(),
                  let rawHost = url.host,
                  !rawHost.isEmpty
            else {
                if fallback.lowercased() != lower {
                    return parseDNSAddress(fallback, fallback: "local")
                }
                return ParsedDNSServer(
                    type: "local",
                    server: nil,
                    port: nil,
                    path: nil,
                    host: nil,
                    isLocalType: true,
                    forcesDirect: true
                )
            }

            let forcesDirect = rawScheme.hasSuffix("+local")
            let baseScheme = forcesDirect ? String(rawScheme.dropLast("+local".count)) : rawScheme
            let serverHost = XrayConfigGenerator.cleanHost(rawHost)
            let hostForResolver: String? = XrayConfigGenerator.isIPAddress(serverHost) ? nil : serverHost.lowercased()
            let basePath = (!url.path.isEmpty && url.path != "/") ? url.path : "/dns-query"
            let querySuffix = url.query.flatMap { $0.isEmpty ? nil : "?\($0)" } ?? ""
            let dohPath = basePath + querySuffix

            switch baseScheme {
            case "https", "doh":
                return ParsedDNSServer(
                    type: "https",
                    server: serverHost,
                    port: url.port ?? 443,
                    path: dohPath,
                    host: hostForResolver,
                    isLocalType: false,
                    forcesDirect: forcesDirect
                )
            case "h3":
                return ParsedDNSServer(
                    type: "h3",
                    server: serverHost,
                    port: url.port ?? 443,
                    path: dohPath,
                    host: hostForResolver,
                    isLocalType: false,
                    forcesDirect: forcesDirect
                )
            case "tls", "dot":
                return ParsedDNSServer(
                    type: "tls",
                    server: serverHost,
                    port: url.port ?? 853,
                    path: nil,
                    host: hostForResolver,
                    isLocalType: false,
                    forcesDirect: forcesDirect
                )
            case "quic", "doq":
                return ParsedDNSServer(
                    type: "quic",
                    server: serverHost,
                    port: url.port ?? 853,
                    path: nil,
                    host: hostForResolver,
                    isLocalType: false,
                    forcesDirect: forcesDirect
                )
            case "tcp":
                return ParsedDNSServer(
                    type: "tcp",
                    server: serverHost,
                    port: url.port ?? 53,
                    path: nil,
                    host: hostForResolver,
                    isLocalType: false,
                    forcesDirect: forcesDirect
                )
            case "udp":
                return ParsedDNSServer(
                    type: "udp",
                    server: serverHost,
                    port: url.port ?? 53,
                    path: nil,
                    host: hostForResolver,
                    isLocalType: false,
                    forcesDirect: forcesDirect
                )
            default:
                if fallback.lowercased() != lower {
                    return parseDNSAddress(fallback, fallback: "local")
                }
                return ParsedDNSServer(
                    type: "https",
                    server: "dns.google",
                    port: 443,
                    path: "/dns-query",
                    host: "dns.google",
                    isLocalType: false,
                    forcesDirect: false
                )
            }
        }

        // Bare IP, IP:port, [IPv6]:port, or bare hostname
        var serverHost = effective
        var serverPort: Int?
        if !XrayConfigGenerator.isIPAddress(effective) {
            if effective.hasPrefix("["), let closeIdx = effective.firstIndex(of: "]") {
                let inside = String(effective[effective.index(after: effective.startIndex)..<closeIdx])
                let remainder = effective[effective.index(after: closeIdx)...]
                if remainder.isEmpty, XrayConfigGenerator.isIPAddress(inside) {
                    serverHost = inside
                } else if remainder.hasPrefix(":"),
                          XrayConfigGenerator.isIPAddress(inside),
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
                let candidate = String(effective[..<colonIdx])
                if !candidate.isEmpty {
                    serverHost = candidate
                    serverPort = port
                }
            }
        }

        let cleaned = XrayConfigGenerator.cleanHost(serverHost)
        if XrayConfigGenerator.isIPAddress(cleaned) {
            return ParsedDNSServer(
                type: "udp",
                server: cleaned,
                port: serverPort ?? 53,
                path: nil,
                host: nil,
                isLocalType: false,
                forcesDirect: VPNNode.isPrivateAddressOrDomain(cleaned)
            )
        }
        return ParsedDNSServer(
            type: "https",
            server: cleaned,
            port: serverPort ?? 443,
            path: "/dns-query",
            host: cleaned.lowercased(),
            isLocalType: false,
            forcesDirect: VPNNode.isPrivateAddressOrDomain(cleaned)
        )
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
        return VPNNode.isPrivateAddressOrDomain(XrayConfigGenerator.cleanHost(lower))
    }

    // MARK: - Outbounds & Endpoints

    private static func isEndpointProtocol(_ proto: VPNProtocol) -> Bool {
        switch proto {
        case .wireguard, .tailscale:
            return true
        case .vless, .vmess, .trojan, .shadowsocks, .hysteria2, .tuic, .anytls, .socks, .http, .shadowtls, .ssh, .naive:
            return false
        }
    }

    private static func buildEndpoint(
        node: VPNNode,
        tag: String,
        detour: String?,
        settings: VPNSettings,
        networkHasIPv4: Bool
    ) -> [String: Any] {
        switch node.protocol {
        case .wireguard:
            let ipv4Only = !settings.enableIPv6 && settings.blockIPv6Leaks && networkHasIPv4
            let rawAllowed = ((node.allowedIPs?.isEmpty == false) ? node.allowedIPs! : ["0.0.0.0/0", "::/0"])
                .map { XrayConfigGenerator.normalizeCIDR($0) }
            let allowed: [String]
            if ipv4Only {
                let filtered = rawAllowed.filter { !$0.contains(":") }
                allowed = filtered.isEmpty ? ["0.0.0.0/0"] : filtered
            } else {
                allowed = rawAllowed
            }

            let defaultAddresses = node.isCloudflareWARPNode ? ["172.16.0.2/32"] : ["10.0.0.2/32"]
            let rawAddresses = ((node.localAddresses?.isEmpty == false) ? node.localAddresses! : defaultAddresses)
                .map { XrayConfigGenerator.normalizeCIDR($0) }
            let addresses: [String]
            if ipv4Only {
                let filtered = rawAddresses.filter { !$0.contains(":") }
                addresses = filtered.isEmpty ? defaultAddresses : filtered
            } else {
                addresses = rawAddresses
            }

            var peer: [String: Any] = [
                "address": XrayConfigGenerator.cleanHost(node.server),
                "port": node.port,
                "public_key": nonEmpty(node.publicKey) ?? (node.isCloudflareWARPNode ? VPNNode.cloudflareWARPDefaultPublicKey : ""),
                "allowed_ips": allowed,
                "persistent_keepalive_interval": 25,
            ]
            if let psk = nonEmpty(node.preSharedKey) {
                peer["pre_shared_key"] = psk
            }
            if let reserved = node.reserved, reserved.count == 3, reserved.allSatisfy({ (0...255).contains($0) }) {
                peer["reserved"] = reserved
            }

            let rawMTU = node.mtu.flatMap { $0 > 0 ? $0 : nil } ?? 1280
            let effectiveMTU = node.isCloudflareWARPNode ? 1280 : max(1280, min(1500, rawMTU))
            var endpoint: [String: Any] = [
                "type": "wireguard",
                "tag": tag,
                "address": addresses,
                "private_key": node.privateKey ?? "",
                "mtu": effectiveMTU,
                "peers": [peer],
            ]
            if let detour = nonEmpty(detour) {
                endpoint["detour"] = detour
            }
            return endpoint

        case .tailscale:
            var endpoint: [String: Any] = [
                "type": "tailscale",
                "tag": tag,
                "ephemeral": true,
            ]
            if let authKey = nonEmpty(node.password) {
                endpoint["auth_key"] = authKey
            }
            if let hostname = nonEmpty(node.username) {
                endpoint["hostname"] = hostname
            }
            let serverClean = XrayConfigGenerator.cleanHost(node.server)
            let serverLower = serverClean.lowercased()
            if !serverClean.isEmpty && serverLower != "tailscale" && serverLower != "controlplane.tailscale.com" {
                endpoint["control_url"] = serverClean.contains("://") ? serverClean : "https://\(serverClean)"
            }
            if let detour = nonEmpty(detour) {
                endpoint["detour"] = detour
            }
            return endpoint

        case .vless, .vmess, .trojan, .shadowsocks, .hysteria2, .tuic, .anytls, .socks, .http, .shadowtls, .ssh, .naive:
            return buildOutbound(node: node, tag: tag, detour: detour, settings: settings)
        }
    }

    private static func buildOutbound(
        node: VPNNode,
        tag: String,
        detour: String?,
        settings: VPNSettings
    ) -> [String: Any] {
        let server = XrayConfigGenerator.cleanHost(node.server)
        let fallbackHost: String? = {
            guard let sni = nonEmpty(node.tls?.serverName),
                  sni.lowercased() != server.lowercased()
            else {
                return nil
            }
            return sni
        }()
        let transportType = node.transport?.type ?? .tcp

        switch node.protocol {
        case .vless:
            var outbound: [String: Any] = [
                "type": "vless",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "uuid": node.uuid ?? "",
            ]
            let tcpHdr = nonEmpty(node.transport?.tcpHeaderType)?.lowercased()
            let isPlainTCP = (node.transport == nil || transportType == .tcp) && (tcpHdr == nil || tcpHdr == "none")
            var flowActive = false
            if let flow = nonEmpty(node.flow),
               VPNNode.supportedVLESSFlows.contains(flow),
               node.tls?.enabled == true,
               isPlainTCP
            {
                outbound["flow"] = "xtls-rprx-vision"
                flowActive = true
            }
            if let encoding = normalizePacketEncoding(node.packetEncoding) {
                outbound["packet_encoding"] = encoding
            } else {
                outbound["packet_encoding"] = "xudp"
            }
            if let tls = node.tls, tls.enabled {
                outbound["tls"] = buildTLSConfig(
                    tls,
                    defaultServerName: server,
                    transportType: transportType,
                    settings: settings,
                    allowReality: true,
                    naiveTLS: false
                )
            }
            if let transport = buildTransportConfig(node: node, fallbackHost: fallbackHost) {
                outbound["transport"] = transport
            }
            if settings.enableMultiplex && !settings.gamingModeEnabled && !flowActive && transportType != .xhttp {
                outbound["multiplex"] = [
                    "enabled": true,
                    "protocol": "h2mux",
                    "max_connections": 4,
                ] as [String: Any]
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: true)
            return outbound

        case .vmess:
            let rawSecurity = nonEmpty(node.security)?.lowercased() ?? "auto"
            let security = supportedVMessSecurities.contains(rawSecurity) ? rawSecurity : "auto"
            var outbound: [String: Any] = [
                "type": "vmess",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "uuid": node.uuid ?? "",
                "security": security,
                "alter_id": max(0, node.alterId ?? 0),
                "packet_encoding": normalizePacketEncoding(node.packetEncoding) ?? "xudp",
            ]
            if let tls = node.tls, tls.enabled {
                outbound["tls"] = buildTLSConfig(
                    tls,
                    defaultServerName: server,
                    transportType: transportType,
                    settings: settings,
                    allowReality: true,
                    naiveTLS: false
                )
            }
            if let transport = buildTransportConfig(node: node, fallbackHost: fallbackHost) {
                outbound["transport"] = transport
            }
            if settings.enableMultiplex && !settings.gamingModeEnabled && transportType != .xhttp {
                outbound["multiplex"] = [
                    "enabled": true,
                    "protocol": "h2mux",
                    "max_connections": 4,
                ] as [String: Any]
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: true)
            return outbound

        case .trojan:
            var outbound: [String: Any] = [
                "type": "trojan",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "password": node.password ?? "",
            ]
            if let tls = node.tls, tls.enabled {
                outbound["tls"] = buildTLSConfig(
                    tls,
                    defaultServerName: server,
                    transportType: transportType,
                    settings: settings,
                    allowReality: true,
                    naiveTLS: false
                )
            }
            if let transport = buildTransportConfig(node: node, fallbackHost: fallbackHost) {
                outbound["transport"] = transport
            }
            if settings.enableMultiplex && !settings.gamingModeEnabled && transportType != .xhttp {
                outbound["multiplex"] = [
                    "enabled": true,
                    "protocol": "h2mux",
                    "max_connections": 4,
                ] as [String: Any]
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: true)
            return outbound

        case .shadowsocks:
            let rawMethod = nonEmpty(node.method)?.lowercased() ?? "aes-256-gcm"
            let mappedMethod = shadowsocksCipherAliases[rawMethod] ?? rawMethod
            let method = supportedSingBoxShadowsocksCiphers.contains(mappedMethod) ? mappedMethod : "aes-256-gcm"
            var outbound: [String: Any] = [
                "type": "shadowsocks",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "method": method,
                "password": node.password ?? "",
            ]
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: true)
            return outbound

        case .hysteria2:
            var tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: server, alpn: ["h3"])
            tlsConfig.enabled = true
            if tlsConfig.alpn.isEmpty {
                tlsConfig.alpn = ["h3"]
            }
            var outbound: [String: Any] = [
                "type": "hysteria2",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "password": node.password ?? "",
                "tls": buildTLSConfig(
                    tlsConfig,
                    defaultServerName: server,
                    transportType: nil,
                    settings: settings,
                    allowReality: false,
                    naiveTLS: false
                ),
            ]
            if let up = node.upMbps, up > 0 {
                outbound["up_mbps"] = up
            }
            if let down = node.downMbps, down > 0 {
                outbound["down_mbps"] = down
            }
            if let obfsType = nonEmpty(node.obfsType)?.lowercased(),
               obfsType == "salamander",
               let obfsPassword = nonEmpty(node.obfsPassword)
            {
                outbound["obfs"] = [
                    "type": "salamander",
                    "password": obfsPassword,
                ]
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: false)
            return outbound

        case .tuic:
            var tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: server, alpn: ["h3"])
            tlsConfig.enabled = true
            if tlsConfig.alpn.isEmpty {
                tlsConfig.alpn = ["h3"]
            }
            let rawCC = nonEmpty(node.congestionControl)?.lowercased() ?? "bbr"
            let cc = validTUICCongestionControls.contains(rawCC) ? rawCC : "bbr"
            let rawRelay = nonEmpty(node.udpRelayMode)?.lowercased() ?? "native"
            let udpRelay = validTUICUDPRelayModes.contains(rawRelay) ? rawRelay : "native"
            let heartbeat = XrayConfigGenerator.normalizeGoDuration(node.heartbeat) ?? "10s"

            var outbound: [String: Any] = [
                "type": "tuic",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "uuid": node.uuid ?? "",
                "password": node.password ?? "",
                "congestion_control": cc,
                "udp_relay_mode": udpRelay,
                "zero_rtt_handshake": node.zeroRTTHandshake ?? false,
                "heartbeat": heartbeat,
                "tls": buildTLSConfig(
                    tlsConfig,
                    defaultServerName: server,
                    transportType: nil,
                    settings: settings,
                    allowReality: false,
                    naiveTLS: false
                ),
            ]
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: false)
            return outbound

        case .anytls:
            var tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: server)
            tlsConfig.enabled = true
            var outbound: [String: Any] = [
                "type": "anytls",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "password": node.password ?? "",
                "tls": buildTLSConfig(
                    tlsConfig,
                    defaultServerName: server,
                    transportType: .tcp,
                    settings: settings,
                    allowReality: false,
                    naiveTLS: false
                ),
            ]
            if let checkInterval = XrayConfigGenerator.normalizeGoDuration(node.idleSessionCheckInterval) {
                outbound["idle_session_check_interval"] = checkInterval
            }
            if let timeout = XrayConfigGenerator.normalizeGoDuration(node.idleSessionTimeout) {
                outbound["idle_session_timeout"] = timeout
            }
            if let minIdle = node.minIdleSession, minIdle > 0 {
                outbound["min_idle_session"] = minIdle
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: true)
            return outbound

        case .shadowtls:
            var tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: server)
            tlsConfig.enabled = true
            let version = max(1, min(3, node.shadowTLSVersion ?? 3))
            var outbound: [String: Any] = [
                "type": "shadowtls",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "version": version,
                "tls": buildTLSConfig(
                    tlsConfig,
                    defaultServerName: server,
                    transportType: .tcp,
                    settings: settings,
                    allowReality: false,
                    naiveTLS: false
                ),
            ]
            if version >= 2, let pass = nonEmpty(node.password) {
                outbound["password"] = pass
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: true)
            return outbound

        case .ssh:
            var outbound: [String: Any] = [
                "type": "ssh",
                "tag": tag,
                "server": server,
                "server_port": node.port,
            ]
            if let user = nonEmpty(node.username) {
                outbound["user"] = user
            }
            if let pass = nonEmpty(node.password) {
                outbound["password"] = pass
            }
            if let privKey = nonEmpty(node.privateKey) {
                outbound["private_key"] = privKey
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: true)
            return outbound

        case .naive:
            var tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: server)
            tlsConfig.enabled = true
            var outbound: [String: Any] = [
                "type": "naive",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "tls": buildTLSConfig(
                    tlsConfig,
                    defaultServerName: server,
                    transportType: nil,
                    settings: settings,
                    allowReality: false,
                    naiveTLS: true
                ),
            ]
            if let user = nonEmpty(node.username) {
                outbound["username"] = user
            }
            if let pass = nonEmpty(node.password) {
                outbound["password"] = pass
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: false)
            return outbound

        case .socks:
            let rawVersion = nonEmpty(node.method)?.lowercased()
            let version = (rawVersion == "4" || rawVersion == "4a") ? rawVersion! : "5"
            var outbound: [String: Any] = [
                "type": "socks",
                "tag": tag,
                "server": server,
                "server_port": node.port,
                "version": version,
            ]
            if let user = nonEmpty(node.username) {
                outbound["username"] = user
            }
            if version == "5", let pass = nonEmpty(node.password) {
                outbound["password"] = pass
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: true)
            return outbound

        case .http:
            var outbound: [String: Any] = [
                "type": "http",
                "tag": tag,
                "server": server,
                "server_port": node.port,
            ]
            if let user = nonEmpty(node.username) {
                outbound["username"] = user
            }
            if let pass = nonEmpty(node.password) {
                outbound["password"] = pass
            }
            if let tls = node.tls, tls.enabled {
                outbound["tls"] = buildTLSConfig(
                    tls,
                    defaultServerName: server,
                    transportType: .tcp,
                    settings: settings,
                    allowReality: false,
                    naiveTLS: false
                )
            }
            applyDialFields(into: &outbound, detour: detour, settings: settings, supportsTFO: true)
            return outbound

        case .wireguard, .tailscale:
            // Routed into top-level `endpoints` before reaching buildOutbound.
            return [
                "type": "direct",
                "tag": tag,
            ]
        }
    }

    private static func applyDialFields(
        into outbound: inout [String: Any],
        detour: String?,
        settings: VPNSettings,
        supportsTFO: Bool
    ) {
        if let detour = nonEmpty(detour) {
            outbound["detour"] = detour
            return
        }
        if supportsTFO && settings.enableTCPFastOpen {
            outbound["tcp_fast_open"] = true
        }
    }

    private static func buildTLSConfig(
        _ config: VPNTLSConfig,
        defaultServerName: String,
        transportType: VPNTransportType?,
        settings: VPNSettings,
        allowReality: Bool,
        naiveTLS: Bool
    ) -> [String: Any] {
        var tls: [String: Any] = [
            "enabled": true,
        ]
        if let sni = nonEmpty(config.serverName) {
            tls["server_name"] = sni
        } else if !defaultServerName.isEmpty && !XrayConfigGenerator.isIPAddress(defaultServerName) {
            tls["server_name"] = defaultServerName
        }

        if let ech = nonEmpty(config.echConfigList) {
            tls["ech"] = [
                "enabled": true,
                "config": [ech],
            ] as [String: Any]
        }

        if naiveTLS {
            // sing-box NaiveProxy TLS only supports server_name, certificate, certificate_path, and ech.
            return tls
        }

        let realitySupportedTransport = transportType == nil || transportType == .tcp || transportType == .grpc
        let realityPubKey = allowReality && realitySupportedTransport ? nonEmpty(config.realityPublicKey) : nil

        // Enforce insecure = false whenever strictTLSVerification is enabled.
        if settings.strictTLSVerification {
            tls["insecure"] = false
        } else if realityPubKey == nil {
            tls["insecure"] = config.insecure
        } else {
            tls["insecure"] = false
        }

        if realityPubKey == nil && settings.enforceTLS12Minimum {
            tls["min_version"] = "1.2"
        }

        var alpn = config.alpn
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if transportType == .ws || transportType == .httpupgrade {
            let hasH2OrH3 = alpn.contains {
                let lower = $0.lowercased()
                return lower == "h2" || lower == "h3"
            }
            if alpn.isEmpty || hasH2OrH3 {
                alpn = ["http/1.1"]
            }
        }
        if !alpn.isEmpty && realityPubKey == nil {
            tls["alpn"] = alpn
        }

        if let realityPubKey {
            let fp = XrayConfigGenerator.normalizeUTLSFingerprint(config.fingerprint ?? "chrome")
            tls["utls"] = [
                "enabled": true,
                "fingerprint": fp,
            ] as [String: Any]
            tls["reality"] = [
                "enabled": true,
                "public_key": realityPubKey,
                "short_id": (config.realityShortId ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            ] as [String: Any]
        } else if let rawFP = nonEmpty(config.fingerprint) {
            tls["utls"] = [
                "enabled": true,
                "fingerprint": XrayConfigGenerator.normalizeUTLSFingerprint(rawFP),
            ] as [String: Any]
        }

        return tls
    }

    private static func buildTransportConfig(node: VPNNode, fallbackHost: String?) -> [String: Any]? {
        guard let transport = node.transport else { return nil }
        switch transport.type {
        case .tcp, .kcp, .xhttp:
            return nil

        case .ws:
            var dict: [String: Any] = [
                "type": "ws",
                "path": nonEmpty(transport.path) ?? "/",
            ]
            var headers = transport.headers ?? [:]
            let hasHostHeader = headers.keys.contains { $0.caseInsensitiveCompare("Host") == .orderedSame }
            if !hasHostHeader, let host = nonEmpty(transport.host) ?? fallbackHost {
                headers["Host"] = host
            }
            if !headers.isEmpty {
                dict["headers"] = headers
            }
            if let ed = node.effectiveWSEarlyData, ed > 0 {
                dict["max_early_data"] = ed
                dict["early_data_header_name"] = nonEmpty(transport.earlyDataHeaderName) ?? "Sec-WebSocket-Protocol"
            }
            return dict

        case .httpupgrade:
            var dict: [String: Any] = [
                "type": "httpupgrade",
                "path": nonEmpty(transport.path) ?? "/",
            ]
            let rawHeaders = transport.headers ?? [:]
            let headerHost = rawHeaders.first { $0.key.caseInsensitiveCompare("Host") == .orderedSame }?.value
            if let host = nonEmpty(transport.host) ?? nonEmpty(headerHost) ?? fallbackHost {
                dict["host"] = host
            }
            let filteredHeaders = rawHeaders.filter { $0.key.caseInsensitiveCompare("Host") != .orderedSame }
            if !filteredHeaders.isEmpty {
                dict["headers"] = filteredHeaders
            }
            return dict

        case .grpc:
            return [
                "type": "grpc",
                "service_name": (transport.serviceName ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            ]

        case .http:
            var dict: [String: Any] = [
                "type": "http",
                "path": nonEmpty(transport.path) ?? "/",
            ]
            if let host = nonEmpty(transport.host) ?? fallbackHost {
                dict["host"] = [host]
            }
            if let headers = transport.headers, !headers.isEmpty {
                dict["headers"] = headers
            }
            return dict
        }
    }

    // MARK: - Route Rules & Rule Sets (sing-box 1.14 Rule Actions)

    private static func buildRouteConfig(
        settings: VPNSettings,
        primaryProxyTag: String,
        useFakeIP: Bool,
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule],
        speedtestDomains: [String],
        networkHasIPv4: Bool,
        warpNodeTag: String?,
        serviceNodeTags: [String: String],
        warpEndpointIPs: [String],
        warpEndpointPorts: [Int]
    ) -> [String: Any] {
        var rules: [[String: Any]] = [
            [
                "action": "sniff",
                "timeout": "100ms",
            ],
            [
                "protocol": "dns",
                "action": "hijack-dns",
            ],
        ]

        if settings.routingMode == .direct {
            return [
                "rules": rules,
                "final": "direct",
                "auto_detect_interface": false,
                "default_domain_resolver": "local",
            ]
        }

        if settings.bypassLAN {
            rules.append([
                "ip_is_private": true,
                "action": "route",
                "outbound": "direct",
            ])
        }

        // NTP direct bypass so clock sync never stalls TLS handshakes.
        rules.append([
            "port": [123],
            "action": "route",
            "outbound": "direct",
        ])

        if settings.bypassAPNs {
            rules.append([
                "domain_suffix": XrayConfigGenerator.appleSystemBypassDomains,
                "action": "route",
                "outbound": "direct",
            ])
            rules.append([
                "network": "tcp",
                "port": [2197, 5223],
                "action": "route",
                "outbound": "direct",
            ])
            var apnsIPs = XrayConfigGenerator.appleAPNsIPv4CIDRs
            if settings.enableIPv6 || !networkHasIPv4 {
                apnsIPs.append(contentsOf: XrayConfigGenerator.appleAPNsIPv6CIDRs)
            }
            rules.append([
                "ip_cidr": apnsIPs,
                "action": "route",
                "outbound": "direct",
            ])
        }

        // Unified AdBlock allowlist bypass (placed above AdBlock and block-QUIC).
        let allowlistDomains = XrayConfigGenerator.deduplicated(
            settings.adBlockAllowlist.compactMap { AdBlockRules.normalizeDomain($0) }
        )
        var directAllowlist: [String] = []
        var proxyAllowlist: [String] = []
        for domain in allowlistDomains {
            if settings.routingMode == .rule && XrayConfigGenerator.shouldRouteDomainDirect(
                domain,
                settings: settings,
                bypassDomains: bypassDomains,
                enabledCustomRules: enabledCustomRules,
                geoAssets: .none
            ) {
                directAllowlist.append(domain)
            } else {
                proxyAllowlist.append(domain)
            }
        }
        if !directAllowlist.isEmpty {
            rules.append([
                "domain_suffix": directAllowlist,
                "action": "route",
                "outbound": "direct",
            ])
        }
        if !proxyAllowlist.isEmpty {
            rules.append([
                "domain_suffix": proxyAllowlist,
                "action": "route",
                "outbound": primaryProxyTag,
            ])
        }

        // Protected speedtest, Apple Mensura, exit-IP probes, and WARP API endpoints.
        let includeSpeedtest = settings.adBlockEnabled
            || (!settings.enableIPv6 && settings.blockIPv6Leaks)
            || useFakeIP
        let protectedProxyDomains = XrayConfigGenerator.deduplicated(
            (includeSpeedtest ? speedtestDomains : []) + AdBlockRules.exitIPProbeDomains
        )
        if !protectedProxyDomains.isEmpty {
            rules.append([
                "domain_suffix": protectedProxyDomains,
                "action": "route",
                "outbound": primaryProxyTag,
            ])
        }
        rules.append([
            "domain_suffix": ["api.cloudflareclient.com"],
            "action": "route",
            "outbound": primaryProxyTag,
        ])

        var remoteRuleSets: [[String: Any]] = []
        var ruleSetTagsByAction: [CustomRuleAction: [String]] = [:]
        var usedRuleSetTags: Set<String> = []
        for (index, ruleSet) in settings.remoteRuleSets.enumerated() where ruleSet.enabled {
            let trimmedURL = ruleSet.url.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let url = URL(string: trimmedURL),
                  let scheme = url.scheme?.lowercased(),
                  scheme == "https" || scheme == "http",
                  url.path.lowercased().hasSuffix(".srs")
            else {
                continue
            }
            let baseTag = makeRuleSetTag(name: ruleSet.name, index: index, used: &usedRuleSetTags)
            remoteRuleSets.append([
                "type": "remote",
                "tag": baseTag,
                "format": "binary",
                "url": trimmedURL,
                "download_detour": primaryProxyTag,
            ])
            ruleSetTagsByAction[ruleSet.action, default: []].append(baseTag)
        }

        if settings.routingMode == .rule {
            for rule in enabledCustomRules where rule.action == .direct {
                if let built = buildCustomRouteRule(rule, primaryProxyTag: primaryProxyTag) {
                    rules.append(built)
                }
            }
        }

        for rule in enabledCustomRules where rule.action == .block {
            if let built = buildCustomRouteRule(rule, primaryProxyTag: primaryProxyTag) {
                rules.append(built)
            }
        }

        for group in ServiceRoutingGroup.allCases where settings.serviceRoutingOverrides[group.rawValue] == .block {
            let domains = XrayConfigGenerator.deduplicated(group.domains.compactMap { AdBlockRules.normalizeDomain($0) })
            if !domains.isEmpty {
                rules.append([
                    "domain_suffix": domains,
                    "action": "reject",
                ])
            }
        }

        if let blockSets = ruleSetTagsByAction[.block], !blockSets.isEmpty {
            rules.append([
                "rule_set": blockSets,
                "action": "reject",
            ])
        }
        for ruleSet in settings.remoteRuleSets where ruleSet.enabled && ruleSet.action == .block {
            rules.append(contentsOf: buildCachedRuleSetRouteRules(ruleSet, primaryProxyTag: primaryProxyTag))
        }

        if settings.adBlockEnabled {
            let effectiveAds = AdBlockRules.effectiveDomainSuffixes(excluding: settings.adBlockAllowlist)
            if !effectiveAds.isEmpty {
                rules.append([
                    "domain_suffix": effectiveAds,
                    "action": "reject",
                ])
            }
        }

        if settings.routingMode == .rule {
            for group in ServiceRoutingGroup.allCases where settings.serviceRoutingOverrides[group.rawValue] == .direct {
                let domains = XrayConfigGenerator.deduplicated(group.domains.compactMap { AdBlockRules.normalizeDomain($0) })
                if !domains.isEmpty {
                    rules.append([
                        "domain_suffix": domains,
                        "action": "route",
                        "outbound": "direct",
                    ])
                }
            }

            if let directSets = ruleSetTagsByAction[.direct], !directSets.isEmpty {
                rules.append([
                    "rule_set": directSets,
                    "action": "route",
                    "outbound": "direct",
                ])
            }
            for ruleSet in settings.remoteRuleSets where ruleSet.enabled && ruleSet.action == .direct {
                rules.append(contentsOf: buildCachedRuleSetRouteRules(ruleSet, primaryProxyTag: primaryProxyTag))
            }

            let normalizedBypass = XrayConfigGenerator.deduplicated(bypassDomains.compactMap { AdBlockRules.normalizeDomain($0) })
            if !normalizedBypass.isEmpty {
                rules.append([
                    "domain_suffix": normalizedBypass,
                    "action": "route",
                    "outbound": "direct",
                ])
            }

            // Explicit per-service node pins (covers all groups including .banking).
            for group in ServiceRoutingGroup.allCases {
                let overrideAction = settings.serviceRoutingOverrides[group.rawValue]
                guard overrideAction != .block,
                      overrideAction != .direct,
                      let pinnedTag = serviceNodeTags[group.rawValue],
                      !pinnedTag.isEmpty
                else {
                    continue
                }
                let domains = XrayConfigGenerator.deduplicated(group.domains.compactMap { AdBlockRules.normalizeDomain($0) })
                if !domains.isEmpty {
                    rules.append([
                        "domain_suffix": domains,
                        "action": "route",
                        "outbound": pinnedTag,
                    ])
                }
            }
        }

        if settings.warpSelectiveMode, let warpNodeTag, !warpNodeTag.isEmpty {
            rules.append([
                "domain_suffix": XrayConfigGenerator.selectiveWARPDomains,
                "action": "route",
                "outbound": warpNodeTag,
            ])
        }

        if settings.routingMode == .rule {
            for rule in enabledCustomRules where rule.action == .proxy {
                if let built = buildCustomRouteRule(rule, primaryProxyTag: primaryProxyTag) {
                    rules.append(built)
                }
            }

            for group in ServiceRoutingGroup.allCases where settings.serviceRoutingOverrides[group.rawValue] == .proxy {
                if let pinnedTag = serviceNodeTags[group.rawValue], !pinnedTag.isEmpty {
                    continue
                }
                let domains = XrayConfigGenerator.deduplicated(group.domains.compactMap { AdBlockRules.normalizeDomain($0) })
                if !domains.isEmpty {
                    rules.append([
                        "domain_suffix": domains,
                        "action": "route",
                        "outbound": primaryProxyTag,
                    ])
                }
            }

            if let proxySets = ruleSetTagsByAction[.proxy], !proxySets.isEmpty {
                rules.append([
                    "rule_set": proxySets,
                    "action": "route",
                    "outbound": primaryProxyTag,
                ])
            }
            for ruleSet in settings.remoteRuleSets where ruleSet.enabled && ruleSet.action == .proxy {
                rules.append(contentsOf: buildCachedRuleSetRouteRules(ruleSet, primaryProxyTag: primaryProxyTag))
            }

            if settings.regionalBypass != .none {
                var regionalDomains: [String] = []
                if let tld = settings.regionalBypass.countryTLDSuffix,
                   let normalizedTLD = AdBlockRules.normalizeDomain(tld)
                {
                    regionalDomains.append(normalizedTLD)
                }
                regionalDomains.append(contentsOf: settings.regionalBypass.curatedBypassDomains.compactMap {
                    AdBlockRules.normalizeDomain($0)
                })
                let uniqueRegional = XrayConfigGenerator.deduplicated(regionalDomains)
                if !uniqueRegional.isEmpty {
                    rules.append([
                        "domain_suffix": uniqueRegional,
                        "action": "route",
                        "outbound": "direct",
                    ])
                }
                let staticCIDRs = settings.regionalBypass.staticRegionalIPv4CIDRs
                if !staticCIDRs.isEmpty {
                    rules.append([
                        "ip_cidr": staticCIDRs,
                        "action": "route",
                        "outbound": "direct",
                    ])
                }
            }
        }

        // Cloudflare WARP endpoint UDP direct bypass (above block-ipv6-leak and block-quic).
        if !warpEndpointIPs.isEmpty {
            var normalizedWARPIPs: [String] = []
            var includeWARPSubnet = false
            for raw in warpEndpointIPs {
                let trimmed = XrayConfigGenerator.cleanHost(raw)
                guard !trimmed.isEmpty, let cidr = XrayConfigGenerator.validatedCIDR(trimmed) else { continue }
                normalizedWARPIPs.append(cidr)
                let ipPart = String(cidr.split(separator: "/", maxSplits: 1)[0])
                if XrayConfigGenerator.isIPInCIDRs(ipPart, cidrs: ["162.159.192.0/21"]) {
                    includeWARPSubnet = true
                }
            }
            if includeWARPSubnet {
                normalizedWARPIPs.append("162.159.192.0/21")
            }
            let uniqueWARPIPs = XrayConfigGenerator.deduplicated(normalizedWARPIPs)
            if !uniqueWARPIPs.isEmpty {
                let ports = Set([500, 1701, 2408, 4500] + warpEndpointPorts.filter { (1...65535).contains($0) }).sorted()
                rules.append([
                    "network": "udp",
                    "ip_cidr": uniqueWARPIPs,
                    "port": ports,
                    "action": "route",
                    "outbound": "direct",
                ])
            }
        }

        if !settings.enableIPv6 && settings.blockIPv6Leaks && networkHasIPv4 {
            rules.append([
                "ip_cidr": ["::/0"],
                "action": "reject",
            ])
        }

        if settings.blockQUIC {
            rules.append([
                "network": "udp",
                "port": 443,
                "action": "reject",
            ])
        }

        var route: [String: Any] = [
            "rules": rules,
            "final": primaryProxyTag,
            "auto_detect_interface": false,
            "default_domain_resolver": "local",
        ]
        if !remoteRuleSets.isEmpty {
            route["rule_set"] = remoteRuleSets
        }
        return route
    }

    private static func buildCustomRouteRule(
        _ rule: CustomRoutingRule,
        primaryProxyTag: String
    ) -> [String: Any]? {
        var entry: [String: Any] = [:]
        switch rule.matchType {
        case .domain:
            guard let domain = AdBlockRules.normalizeDomain(rule.value) else { return nil }
            entry["domain"] = [domain]
        case .domainSuffix:
            guard let domain = AdBlockRules.normalizeDomain(rule.value) else { return nil }
            entry["domain_suffix"] = [domain]
        case .domainKeyword:
            let keyword = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !keyword.isEmpty, !keyword.contains(where: { $0.isWhitespace }) else { return nil }
            entry["domain_keyword"] = [keyword]
        case .ipCIDR:
            guard let cidr = XrayConfigGenerator.validatedCIDR(rule.value) else { return nil }
            entry["ip_cidr"] = [cidr]
        }
        applyRouteAction(rule.action, primaryProxyTag: primaryProxyTag, into: &entry)
        return entry
    }

    private static func buildCachedRuleSetRouteRules(
        _ ruleSet: RemoteRuleSet,
        primaryProxyTag: String
    ) -> [[String: Any]] {
        var exact: [String] = []
        var suffix: [String] = []
        var keyword: [String] = []
        var regex: [String] = []
        appendCachedRuleDomains(
            ruleSet.cachedDomains,
            exact: &exact,
            suffix: &suffix,
            keyword: &keyword,
            regex: &regex
        )

        var emitted: [[String: Any]] = []
        if var domainRule = makeDomainMatchRule(
            exact: XrayConfigGenerator.deduplicated(exact),
            suffix: XrayConfigGenerator.deduplicated(suffix),
            keyword: XrayConfigGenerator.deduplicated(keyword),
            regex: XrayConfigGenerator.deduplicated(regex)
        ) {
            applyRouteAction(ruleSet.action, primaryProxyTag: primaryProxyTag, into: &domainRule)
            emitted.append(domainRule)
        }

        let cidrs = XrayConfigGenerator.deduplicated(ruleSet.cachedCIDRs.compactMap { XrayConfigGenerator.validatedCIDR($0) })
        if !cidrs.isEmpty {
            var ipRule: [String: Any] = ["ip_cidr": cidrs]
            applyRouteAction(ruleSet.action, primaryProxyTag: primaryProxyTag, into: &ipRule)
            emitted.append(ipRule)
        }
        return emitted
    }

    private static func applyRouteAction(
        _ action: CustomRuleAction,
        primaryProxyTag: String,
        into entry: inout [String: Any]
    ) {
        switch action {
        case .block:
            entry["action"] = "reject"
        case .direct:
            entry["action"] = "route"
            entry["outbound"] = "direct"
        case .proxy:
            entry["action"] = "route"
            entry["outbound"] = primaryProxyTag
        }
    }

    private static func appendCustomDomainMatcher(
        _ rule: CustomRoutingRule,
        exact: inout [String],
        suffix: inout [String],
        keyword: inout [String]
    ) {
        switch rule.matchType {
        case .domain:
            if let domain = AdBlockRules.normalizeDomain(rule.value) {
                exact.append(domain)
            }
        case .domainSuffix:
            if let domain = AdBlockRules.normalizeDomain(rule.value) {
                suffix.append(domain)
            }
        case .domainKeyword:
            let kw = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !kw.isEmpty && !kw.contains(where: { $0.isWhitespace }) {
                keyword.append(kw)
            }
        case .ipCIDR:
            break
        }
    }

    private static func appendCachedRuleDomains(
        _ rawDomains: [String],
        exact: inout [String],
        suffix: inout [String],
        keyword: inout [String],
        regex: inout [String]
    ) {
        for raw in rawDomains {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !trimmed.isEmpty, !trimmed.hasPrefix("geosite:") else { continue }
            if trimmed.hasPrefix("full:") {
                if let normalized = AdBlockRules.normalizeDomain(String(trimmed.dropFirst(5))) {
                    exact.append(normalized)
                }
            } else if trimmed.hasPrefix("domain:") {
                if let normalized = AdBlockRules.normalizeDomain(String(trimmed.dropFirst(7))) {
                    suffix.append(normalized)
                }
            } else if trimmed.hasPrefix("keyword:") {
                let payload = String(trimmed.dropFirst(8)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !payload.isEmpty {
                    keyword.append(payload)
                }
            } else if trimmed.hasPrefix("regexp:") {
                let payload = String(trimmed.dropFirst(7)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !payload.isEmpty {
                    regex.append(payload)
                }
            } else if let normalized = AdBlockRules.normalizeDomain(trimmed) {
                suffix.append(normalized)
            }
        }
    }

    private static func makeDomainMatchRule(
        exact: [String],
        suffix: [String],
        keyword: [String],
        regex: [String]
    ) -> [String: Any]? {
        var rule: [String: Any] = [:]
        if !exact.isEmpty { rule["domain"] = exact }
        if !suffix.isEmpty { rule["domain_suffix"] = suffix }
        if !keyword.isEmpty { rule["domain_keyword"] = keyword }
        if !regex.isEmpty { rule["domain_regex"] = regex }
        return rule.isEmpty ? nil : rule
    }

    // MARK: - Helpers

    private static func normalizePacketEncoding(_ raw: String?) -> String? {
        guard let value = nonEmpty(raw)?.lowercased() else { return nil }
        switch value {
        case "xudp", "packetaddr":
            return value
        case "none":
            return ""
        default:
            return "xudp"
        }
    }

    private static func makeUniqueTag(from name: String, fallback: String, used: inout Set<String>) -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = trimmed.isEmpty ? fallback : trimmed
        var candidate = base
        var counter = 2
        while used.contains(candidate.lowercased()) {
            candidate = "\(base) (\(counter))"
            counter += 1
        }
        used.insert(candidate.lowercased())
        return candidate
    }

    private static func makeRuleSetTag(name: String, index: Int, used: inout Set<String>) -> String {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let slugScalars = lower.unicodeScalars.map { scalar -> Character in
            if scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || scalar == "-" || scalar == "_") {
                return Character(scalar)
            }
            return "-"
        }
        let collapsed = String(slugScalars)
            .split(separator: "-", omittingEmptySubsequences: true)
            .joined(separator: "-")
        let base = collapsed.isEmpty ? "ruleset-\(index)" : "rs-\(collapsed)"
        var candidate = base
        var counter = 2
        while !used.insert(candidate).inserted {
            candidate = "\(base)-\(counter)"
            counter += 1
        }
        return candidate
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }

    private static func serialize(_ object: [String: Any]) throws -> String {
        let data = try JSONSerialization.data(
            withJSONObject: object,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        )
        guard let string = String(data: data, encoding: .utf8) else {
            throw GeneratorError.serializationFailed
        }
        return string
    }
}
