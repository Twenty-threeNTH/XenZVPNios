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
        "dns-remote", "dns-direct", "dns-bootstrap", "dns-internal",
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
        "ocsp.apple.com",
        "ocsp2.apple.com",
        "xp.apple.com",
        "configuration.apple.com",
        "captive.apple.com",
        "push.apple.com",
        "push-apple.com.akadns.net",
        "ess.apple.com",
        "init.ess.apple.com",
        "identity.ess.apple.com",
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

    /// Deterministic bootstrap IPs for well-known remote DoH hostnames to prevent DNS chicken-and-egg stalls.
    internal static let wellKnownDNSBootstrapHosts: [String: [String]] = [
        "dns.google": ["8.8.8.8", "8.8.4.4"],
        "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
        "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
        "security.cloudflare-dns.com": ["1.1.1.2", "1.0.0.2"],
        "dns.quad9.net": ["9.9.9.9", "149.112.112.112"],
        "dns.adguard-dns.com": ["94.140.14.14", "94.140.15.15"],
        "dns.nextdns.io": ["45.90.28.0", "45.90.30.0"],
        "freedns.controld.com": ["76.76.2.2", "76.76.10.2"],
    ]

    internal static func effectiveSpeedtestAllowDomains(
        bypassDomains: [String],
        enabledCustomRules: [CustomRoutingRule]
    ) -> [String] {
        let overrides = (bypassDomains + enabledCustomRules.map(\.value))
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
                    || override.contains(lower)
                    || lower.contains(override)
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

    public static func generate(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        settings: VPNSettings,
        preResolvedHosts: [String: [String]] = [:],
        geoAssets: GeoAssetAvailability = .none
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
            } else if let resolved = preResolvedHosts[key] ?? preResolvedHosts[node.server] {
                let filtered = resolved.filter { addr in
                    let trimmed = addr.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard isIPAddress(trimmed) else { return false }
                    return settings.enableIPv6 || !trimmed.contains(":")
                }
                if !filtered.isEmpty {
                    bootstrapHosts[key] = deduplicated(filtered)
                }
            }
        }

        let nodeTagsByID = outboundTagMap(for: nodes)
        let supportedNodesByID = Dictionary(supportedNodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var supportedNodeTags: [String] = []
        var outbounds: [[String: Any]] = []

        for node in supportedNodes {
            guard let tag = nodeTagsByID[node.id] else { continue }
            supportedNodeTags.append(tag)
            let detourTag = resolveDetourTag(for: node, nodesByID: supportedNodesByID, tagsByID: nodeTagsByID)
            outbounds.append(buildOutbound(node: node, tag: tag, detour: detourTag, settings: settings))
        }

        let activeNodeTag: String
        if let activeNodeID, supportedNodesByID[activeNodeID] != nil, let tag = nodeTagsByID[activeNodeID] {
            activeNodeTag = tag
        } else {
            activeNodeTag = supportedNodeTags[0]
        }

        let hasWireGuard = supportedNodes.contains { $0.protocol == .wireguard }
        let useFakeIP = settings.enableFakeIP && !hasWireGuard && settings.routingMode != .direct
        let useBalancer = settings.autoSelectFastest && settings.routingMode != .direct

        let bypassDomains = settings.customBypassDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let enabledCustomRules = settings.customRules.filter {
            $0.enabled && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        let speedtestDomains = effectiveSpeedtestAllowDomains(
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules
        )

        outbounds.append(buildDirectOutbound(settings: settings))
        outbounds.append(buildBlockOutbound())
        outbounds.append(buildDNSOutbound(
            settings: settings,
            speedtestDomains: speedtestDomains,
            enabledCustomRules: enabledCustomRules,
            useFakeIP: useFakeIP,
            geoAssets: geoAssets
        ))

        let dnsConfig = buildDNSConfig(
            settings: settings,
            bootstrapHosts: bootstrapHosts,
            proxyServerHostnames: proxyServerHostnames,
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            speedtestDomains: speedtestDomains,
            useFakeIP: useFakeIP,
            geoAssets: geoAssets
        )

        let tunInbound = buildTUNInbound(settings: settings, useFakeIP: useFakeIP)
        var inbounds: [[String: Any]] = [tunInbound]
        if settings.lanSharingEnabled {
            inbounds.append(buildLANInbound(settings: settings))
        }

        let routingConfig = buildRoutingConfig(
            settings: settings,
            activeNodeTag: activeNodeTag,
            supportedNodeTags: supportedNodeTags,
            useBalancer: useBalancer,
            useFakeIP: useFakeIP,
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            speedtestDomains: speedtestDomains,
            geoAssets: geoAssets
        )

        let logLevel = normalizeXrayLogLevel(settings.logLevel)

        var root: [String: Any] = [
            "log": [
                "loglevel": logLevel,
                "access": "none",
            ],
            "stats": [:] as [String: Any],
            "policy": [
                "levels": [
                    "0": [
                        "handshake": 5,
                        "connIdle": 600,
                        "uplinkOnly": 2,
                        "downlinkOnly": 5,
                        "bufferSize": 128,
                    ] as [String: Any],
                ],
                "system": [
                    "statsInboundUplink": true,
                    "statsInboundDownlink": true,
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
                "subjectSelector": supportedNodeTags,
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
        timeoutSeconds: Int = 6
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
                    return settings.enableIPv6 || !trimmed.contains(":")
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
            outbounds.append(buildOutbound(node: chain[idx], tag: tag, detour: detourTag, settings: settings))
        }
        outbounds.append(buildDirectOutbound(settings: settings))

        var dns: [String: Any] = [
            "servers": ["localhost"],
            "queryStrategy": settings.enableIPv6 ? "UseIP" : "UseIPv4",
        ]
        if !bootstrapHosts.isEmpty {
            dns["hosts"] = bootstrapHosts
        }

        let handshakeTimeout = max(4, timeoutSeconds)
        let root: [String: Any] = [
            "policy": [
                "levels": [
                    "0": [
                        "handshake": handshakeTimeout,
                        "connIdle": 30,
                        "uplinkOnly": 2,
                        "downlinkOnly": 2,
                    ] as [String: Any],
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
    /// ensures `tun-in` (without macOS auto-route keys), enables stats/policy telemetry, upgrades legacy
    /// `vnext`/`servers`/`blackhole`/`proxySettings`/`allowInsecure`/`wsSettings.headers.Host`, and replaces
    /// `geoip:private` with explicit CIDRs when `geoip.dat` is unavailable.
    public static func normalizeRawXrayConfig(
        _ rawJSON: String,
        settings: VPNSettings,
        geoAssets: GeoAssetAvailability = .none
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

        var policy = (root["policy"] as? [String: Any]) ?? [:]
        var systemPolicy = (policy["system"] as? [String: Any]) ?? [:]
        systemPolicy["statsInboundUplink"] = true
        systemPolicy["statsInboundDownlink"] = true
        systemPolicy["statsOutboundUplink"] = true
        systemPolicy["statsOutboundDownlink"] = true
        policy["system"] = systemPolicy
        root["policy"] = policy

        // 2. TUN inbound normalization for iOS
        let hasFakeDNS = root["fakeDns"] != nil || root["fakedns"] != nil
        var inbounds = (root["inbounds"] as? [[String: Any]]) ?? []
        if let tunIndex = inbounds.firstIndex(where: { ($0["protocol"] as? String)?.lowercased() == "tun" }) {
            var tun = inbounds[tunIndex]
            if (tun["tag"] as? String)?.isEmpty ?? true {
                tun["tag"] = "tun-in"
            }
            var tunSettings = (tun["settings"] as? [String: Any]) ?? [:]
            tunSettings["name"] = "utun0"
            tunSettings["mtu"] = effectiveTUNMTU(for: settings)
            tunSettings["userLevel"] = 0
            tunSettings.removeValue(forKey: "autoOutboundsInterface")
            tunSettings.removeValue(forKey: "autoSystemRoutingTable")
            tun["settings"] = tunSettings
            inbounds[tunIndex] = tun
        } else {
            inbounds.insert(buildTUNInbound(settings: settings, useFakeIP: hasFakeDNS), at: 0)
        }
        if settings.lanSharingEnabled && !inbounds.contains(where: { ($0["tag"] as? String) == "lan-in" }) {
            inbounds.append(buildLANInbound(settings: settings))
        }
        root["inbounds"] = inbounds

        // 3. Upgrade legacy Xray outbounds to v26.12.22 schema
        if let rawOutbounds = root["outbounds"] as? [[String: Any]] {
            root["outbounds"] = rawOutbounds.map { normalizeRawOutbound($0) }
        }

        // 4. Replace geoip:private in routing rules when geoip.dat is absent
        if !geoAssets.hasGeoIP,
           var routing = root["routing"] as? [String: Any],
           var rules = routing["rules"] as? [[String: Any]]
        {
            for idx in rules.indices {
                if let ipList = rules[idx]["ip"] as? [String],
                   ipList.contains(where: { $0.lowercased() == "geoip:private" })
                {
                    var expanded: [String] = []
                    for entry in ipList {
                        if entry.lowercased() == "geoip:private" {
                            expanded.append(contentsOf: privateNetworkCIDRs)
                        } else {
                            expanded.append(entry)
                        }
                    }
                    rules[idx]["ip"] = deduplicated(expanded)
                }
            }
            routing["rules"] = rules
            root["routing"] = routing
        }

        return try serialize(root)
    }

    private static func normalizeRawOutbound(_ outbound: [String: Any]) -> [String: Any] {
        var copy = outbound
        let proto = (copy["protocol"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""

        if proto == "blackhole" {
            copy["protocol"] = "freedom"
            copy["settings"] = [
                "firewall": [["action": "block"]],
            ]
            copy.removeValue(forKey: "streamSettings")
            copy.removeValue(forKey: "proxySettings")
            return copy
        }

        var settings = (copy["settings"] as? [String: Any]) ?? [:]
        var stream = (copy["streamSettings"] as? [String: Any]) ?? [:]
        var sockopt = (stream["sockopt"] as? [String: Any]) ?? [:]

        // Migrate removed proxySettings.tag -> streamSettings.sockopt.dialerProxy
        if let proxySettings = copy["proxySettings"] as? [String: Any],
           let detourTag = proxySettings["tag"] as? String,
           !detourTag.isEmpty
        {
            if sockopt["dialerProxy"] == nil {
                sockopt["dialerProxy"] = detourTag
            }
        }
        copy.removeValue(forKey: "proxySettings")

        // Flatten removed vnext / servers arrays
        switch proto {
        case "vless", "vmess":
            if let vnext = (settings["vnext"] as? [[String: Any]])?.first {
                var flat: [String: Any] = [:]
                if let addr = vnext["address"] { flat["address"] = addr }
                if let port = vnext["port"] { flat["port"] = port }
                if let user = (vnext["users"] as? [[String: Any]])?.first {
                    if let id = user["id"] { flat["id"] = id }
                    if proto == "vless" {
                        flat["encryption"] = (user["encryption"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "none"
                        if let flow = user["flow"] as? String, !flow.isEmpty { flat["flow"] = flow }
                    } else {
                        flat["security"] = (user["security"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "auto"
                    }
                }
                settings = flat
            }
        case "trojan":
            if let srv = (settings["servers"] as? [[String: Any]])?.first {
                var flat: [String: Any] = [:]
                if let addr = srv["address"] { flat["address"] = addr }
                if let port = srv["port"] { flat["port"] = port }
                if let pw = srv["password"] { flat["password"] = pw }
                settings = flat
            }
        case "shadowsocks":
            if let srv = (settings["servers"] as? [[String: Any]])?.first {
                var flat: [String: Any] = [:]
                if let addr = srv["address"] { flat["address"] = addr }
                if let port = srv["port"] { flat["port"] = port }
                if let method = srv["method"] { flat["method"] = method }
                if let pw = srv["password"] { flat["password"] = pw }
                settings = flat
            }
        case "socks", "http":
            if let srv = (settings["servers"] as? [[String: Any]])?.first {
                var flat: [String: Any] = [:]
                if let addr = srv["address"] { flat["address"] = addr }
                if let port = srv["port"] { flat["port"] = port }
                if let user = (srv["users"] as? [[String: Any]])?.first {
                    if let u = user["user"] as? String, !u.isEmpty { flat["user"] = u }
                    if let p = user["pass"] as? String, !p.isEmpty { flat["pass"] = p }
                }
                settings = flat
            }
        case "wireguard":
            settings["noKernelTun"] = true
        case "freedom":
            if let ds = settings["domainStrategy"] as? String, !ds.isEmpty {
                settings.removeValue(forKey: "domainStrategy")
                if sockopt["domainStrategy"] == nil {
                    sockopt["domainStrategy"] = ds
                }
            }
        default:
            break
        }
        copy["settings"] = settings

        // Strip removed allowInsecure from tlsSettings
        if var tlsSettings = stream["tlsSettings"] as? [String: Any] {
            tlsSettings.removeValue(forKey: "allowInsecure")
            stream["tlsSettings"] = tlsSettings
        }

        // Hoist Host out of wsSettings.headers / httpupgradeSettings.headers
        for key in ["wsSettings", "httpupgradeSettings"] {
            if var transportDict = stream[key] as? [String: Any],
               var headers = transportDict["headers"] as? [String: Any]
            {
                if let hostKey = headers.keys.first(where: { $0.caseInsensitiveCompare("Host") == .orderedSame }) {
                    if (transportDict["host"] as? String)?.isEmpty ?? true,
                       let hostVal = headers[hostKey] as? String, !hostVal.isEmpty
                    {
                        transportDict["host"] = hostVal
                    }
                    headers.removeValue(forKey: hostKey)
                    if headers.isEmpty {
                        transportDict.removeValue(forKey: "headers")
                    } else {
                        transportDict["headers"] = headers
                    }
                    stream[key] = transportDict
                }
            }
        }

        if !sockopt.isEmpty {
            stream["sockopt"] = sockopt
        }
        if !stream.isEmpty {
            copy["streamSettings"] = stream
        }

        // Remove legacy ignored top-level mux block
        copy.removeValue(forKey: "mux")
        return copy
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

    internal static func isIPAddress(_ value: String) -> Bool {
        let cleaned = cleanHost(value)
        var ipv4 = in_addr()
        if inet_pton(AF_INET, cleaned, &ipv4) == 1 { return true }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, cleaned, &ipv6) == 1 { return true }
        return false
    }

    internal static func cleanHost(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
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
            return "info"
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

    // MARK: - URI Export

    /// Builds a shareable URI for any VPNNode (falling back to reconstructing from node fields).
    public static func buildURI(for node: VPNNode) -> String {
        if let original = node.originalURI?.trimmingCharacters(in: .whitespacesAndNewlines),
           !original.isEmpty,
           original.contains("://")
        {
            return original
        }

        let fragment = node.name.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed) ?? node.name
        let host = node.server.contains(":") ? "[\(node.server)]" : node.server

        switch node.protocol {
        case .vless:
            var comps = URLComponents()
            comps.scheme = "vless"
            comps.user = node.uuid ?? ""
            comps.host = node.server
            comps.port = node.port
            let encryptionVal = (node.vlessEncryption?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 } ?? "none"
            var items: [URLQueryItem] = [URLQueryItem(name: "encryption", value: encryptionVal)]
            if let flow = node.flow, !flow.isEmpty {
                items.append(URLQueryItem(name: "flow", value: flow))
            }
            if let tls = node.tls, tls.enabled {
                if let pbk = tls.realityPublicKey, !pbk.isEmpty {
                    items.append(URLQueryItem(name: "security", value: "reality"))
                    items.append(URLQueryItem(name: "pbk", value: pbk))
                    if let sid = tls.realityShortId, !sid.isEmpty {
                        items.append(URLQueryItem(name: "sid", value: sid))
                    }
                    if let spx = tls.realitySpiderX, !spx.isEmpty {
                        items.append(URLQueryItem(name: "spx", value: spx))
                    }
                    if let pqv = tls.realityMldsa65Verify, !pqv.isEmpty {
                        items.append(URLQueryItem(name: "pqv", value: pqv))
                    }
                } else {
                    items.append(URLQueryItem(name: "security", value: "tls"))
                    if let pcs = tls.pinnedPeerCertSha256, !pcs.isEmpty {
                        items.append(URLQueryItem(name: "pcs", value: pcs))
                    }
                    if let vcn = tls.verifyPeerCertByName, !vcn.isEmpty {
                        items.append(URLQueryItem(name: "vcn", value: vcn))
                    }
                }
                if let sni = tls.serverName, !sni.isEmpty {
                    items.append(URLQueryItem(name: "sni", value: sni))
                }
                if let fp = tls.fingerprint, !fp.isEmpty {
                    items.append(URLQueryItem(name: "fp", value: fp))
                }
                if !tls.alpn.isEmpty {
                    items.append(URLQueryItem(name: "alpn", value: tls.alpn.joined(separator: ",")))
                }
                if tls.insecure {
                    items.append(URLQueryItem(name: "allowInsecure", value: "1"))
                }
            }
            appendTransportItems(node.transport, into: &items)
            comps.queryItems = items
            comps.fragment = node.name
            return comps.string ?? "vless://\(node.uuid ?? "")@\(host):\(node.port)#\(fragment)"

        case .vmess:
            var dict: [String: Any] = [
                "v": "2",
                "ps": node.name,
                "add": node.server,
                "port": String(node.port),
                "id": node.uuid ?? "",
                "aid": String(node.alterId ?? 0),
                "scy": node.security ?? "auto",
                "net": node.transport?.type.rawValue ?? "tcp",
                "tls": (node.tls?.enabled == true) ? "tls" : "",
            ]
            if let sni = node.tls?.serverName, !sni.isEmpty { dict["sni"] = sni }
            if let fp = node.tls?.fingerprint, !fp.isEmpty { dict["fp"] = fp }
            if let hostHeader = node.transport?.host, !hostHeader.isEmpty { dict["host"] = hostHeader }
            if let path = node.transport?.path ?? node.transport?.serviceName, !path.isEmpty { dict["path"] = path }
            if let headerType = node.transport?.kcpHeaderType ?? node.transport?.tcpHeaderType, !headerType.isEmpty {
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
            comps.host = node.server
            comps.port = node.port
            var items: [URLQueryItem] = []
            if let tls = node.tls, tls.enabled {
                if let pbk = tls.realityPublicKey, !pbk.isEmpty {
                    items.append(URLQueryItem(name: "security", value: "reality"))
                    items.append(URLQueryItem(name: "pbk", value: pbk))
                    if let sid = tls.realityShortId, !sid.isEmpty {
                        items.append(URLQueryItem(name: "sid", value: sid))
                    }
                    if let spx = tls.realitySpiderX, !spx.isEmpty {
                        items.append(URLQueryItem(name: "spx", value: spx))
                    }
                    if let pqv = tls.realityMldsa65Verify, !pqv.isEmpty {
                        items.append(URLQueryItem(name: "pqv", value: pqv))
                    }
                } else {
                    items.append(URLQueryItem(name: "security", value: "tls"))
                    if let pcs = tls.pinnedPeerCertSha256, !pcs.isEmpty {
                        items.append(URLQueryItem(name: "pcs", value: pcs))
                    }
                    if let vcn = tls.verifyPeerCertByName, !vcn.isEmpty {
                        items.append(URLQueryItem(name: "vcn", value: vcn))
                    }
                }
                if let sni = tls.serverName, !sni.isEmpty {
                    items.append(URLQueryItem(name: "sni", value: sni))
                }
                if !tls.alpn.isEmpty {
                    items.append(URLQueryItem(name: "alpn", value: tls.alpn.joined(separator: ",")))
                }
                if tls.insecure {
                    items.append(URLQueryItem(name: "allowInsecure", value: "1"))
                }
                if let fp = tls.fingerprint, !fp.isEmpty {
                    items.append(URLQueryItem(name: "fp", value: fp))
                }
            }
            appendTransportItems(node.transport, into: &items)
            if !items.isEmpty { comps.queryItems = items }
            comps.fragment = node.name
            return comps.string ?? "trojan://\(node.password ?? "")@\(host):\(node.port)#\(fragment)"

        case .shadowsocks:
            let userInfo = "\(node.method ?? "aes-256-gcm"):\(node.password ?? "")"
            let encoded = Data(userInfo.utf8).base64EncodedString()
            return "ss://\(encoded)@\(host):\(node.port)#\(fragment)"

        case .hysteria2:
            var comps = URLComponents()
            comps.scheme = "hysteria2"
            comps.user = node.password ?? ""
            comps.host = node.server
            comps.port = node.port
            var items: [URLQueryItem] = []
            if let sni = node.tls?.serverName, !sni.isEmpty {
                items.append(URLQueryItem(name: "sni", value: sni))
            }
            if let pcs = node.tls?.pinnedPeerCertSha256, !pcs.isEmpty {
                items.append(URLQueryItem(name: "pcs", value: pcs))
            }
            if let vcn = node.tls?.verifyPeerCertByName, !vcn.isEmpty {
                items.append(URLQueryItem(name: "vcn", value: vcn))
            }
            if node.tls?.insecure == true {
                items.append(URLQueryItem(name: "insecure", value: "1"))
            }
            if let obfsType = node.obfsType, !obfsType.isEmpty {
                items.append(URLQueryItem(name: "obfs", value: obfsType))
                if let obfsPass = node.obfsPassword, !obfsPass.isEmpty {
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
            comps.host = node.server
            comps.port = node.port
            var items: [URLQueryItem] = []
            if let pub = node.publicKey, !pub.isEmpty {
                items.append(URLQueryItem(name: "publickey", value: pub))
            }
            if let psk = node.preSharedKey, !psk.isEmpty {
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
            comps.host = node.server
            comps.port = node.port
            var items: [URLQueryItem] = [
                URLQueryItem(name: "congestion_control", value: (node.congestionControl?.isEmpty == false) ? node.congestionControl! : "bbr"),
                URLQueryItem(name: "udp_relay_mode", value: (node.udpRelayMode?.isEmpty == false) ? node.udpRelayMode! : "native"),
            ]
            if let sni = node.tls?.serverName, !sni.isEmpty {
                items.append(URLQueryItem(name: "sni", value: sni))
            }
            if let alpn = node.tls?.alpn, !alpn.isEmpty {
                items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
            } else {
                items.append(URLQueryItem(name: "alpn", value: "h3"))
            }
            if node.tls?.insecure == true {
                items.append(URLQueryItem(name: "allow_insecure", value: "1"))
            }
            if node.zeroRTTHandshake == true {
                items.append(URLQueryItem(name: "zero_rtt_handshake", value: "1"))
            }
            if let hb = node.heartbeat, !hb.isEmpty {
                items.append(URLQueryItem(name: "heartbeat", value: hb))
            }
            comps.queryItems = items
            comps.fragment = node.name
            return comps.string ?? "tuic://\(node.uuid ?? ""):\(node.password ?? "")@\(host):\(node.port)#\(fragment)"

        case .anytls:
            var comps = URLComponents()
            comps.scheme = "anytls"
            comps.user = node.password ?? ""
            comps.host = node.server
            comps.port = node.port
            var items: [URLQueryItem] = []
            if let sni = node.tls?.serverName, !sni.isEmpty {
                items.append(URLQueryItem(name: "sni", value: sni))
            }
            if let fp = node.tls?.fingerprint, !fp.isEmpty {
                items.append(URLQueryItem(name: "fp", value: fp))
            }
            if let alpn = node.tls?.alpn, !alpn.isEmpty {
                items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
            }
            if node.tls?.insecure == true {
                items.append(URLQueryItem(name: "insecure", value: "1"))
            }
            if let ci = node.idleSessionCheckInterval, !ci.isEmpty {
                items.append(URLQueryItem(name: "idle_session_check_interval", value: ci))
            }
            if let to = node.idleSessionTimeout, !to.isEmpty {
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
            comps.host = node.server
            comps.port = node.port
            var items: [URLQueryItem] = [
                URLQueryItem(name: "version", value: String(max(1, min(3, node.shadowTLSVersion ?? 3)))),
            ]
            if let sni = node.tls?.serverName, !sni.isEmpty {
                items.append(URLQueryItem(name: "sni", value: sni))
            }
            if let fp = node.tls?.fingerprint, !fp.isEmpty {
                items.append(URLQueryItem(name: "fp", value: fp))
            }
            if let alpn = node.tls?.alpn, !alpn.isEmpty {
                items.append(URLQueryItem(name: "alpn", value: alpn.joined(separator: ",")))
            }
            if node.tls?.insecure == true {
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
            comps.host = node.server
            comps.port = node.port
            comps.fragment = node.name
            return comps.string ?? "\(scheme)://\(host):\(node.port)#\(fragment)"

        case .http:
            var comps = URLComponents()
            comps.scheme = (node.tls?.enabled == true) ? "https" : "http"
            if let user = node.username, !user.isEmpty {
                comps.user = user
                if let pass = node.password, !pass.isEmpty {
                    comps.password = pass
                }
            }
            comps.host = node.server
            comps.port = node.port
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
            comps.host = node.server
            comps.port = node.port
            comps.fragment = node.name
            return comps.string ?? "ssh://\(host):\(node.port)#\(fragment)"
        }
    }

    private static func appendTransportItems(_ transport: VPNTransportConfig?, into items: inout [URLQueryItem]) {
        guard let transport else {
            items.append(URLQueryItem(name: "type", value: "tcp"))
            return
        }
        if transport.type == .tcp {
            items.append(URLQueryItem(name: "type", value: "tcp"))
            if let hdr = transport.tcpHeaderType, !hdr.isEmpty, hdr.lowercased() != "none" {
                items.append(URLQueryItem(name: "headerType", value: hdr))
                if let host = transport.host, !host.isEmpty {
                    items.append(URLQueryItem(name: "host", value: host))
                }
                if let path = transport.path, !path.isEmpty {
                    items.append(URLQueryItem(name: "path", value: path))
                }
            }
            return
        }

        items.append(URLQueryItem(name: "type", value: transport.type.rawValue))
        if let host = transport.host, !host.isEmpty {
            items.append(URLQueryItem(name: "host", value: host))
        }
        if var path = transport.path, !path.isEmpty {
            if transport.type == .ws, let ed = transport.maxEarlyData, ed > 0, !path.contains("ed=") {
                path += (path.contains("?") ? "&" : "?") + "ed=\(ed)"
            }
            items.append(URLQueryItem(name: "path", value: path))
        }
        if let svc = transport.serviceName, !svc.isEmpty {
            items.append(URLQueryItem(name: "serviceName", value: svc))
        }
        if transport.type == .xhttp {
            if let mode = transport.xhttpMode, !mode.isEmpty {
                items.append(URLQueryItem(name: "mode", value: mode))
            }
            if let extra = transport.xhttpExtra, !extra.isEmpty {
                items.append(URLQueryItem(name: "extra", value: extra))
            }
        }
        if transport.type == .kcp {
            if let seed = transport.kcpSeed, !seed.isEmpty {
                items.append(URLQueryItem(name: "seed", value: seed))
            }
            if let hdr = transport.kcpHeaderType, !hdr.isEmpty, hdr.lowercased() != "none" {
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
        "auth",
        "secretkey",
        "privatekey",
        "private_key",
        "publickey",
        "public_key",
        "presharedkey",
        "pre_shared_key",
        "shortid",
        "short_id",
        "token",
        "access_token",
        "license",
        "license_key",
        "client_id",
        "seed",
        "mldsa65verify",
        "nextdnsprofileid",
        "next_dns_profile_id",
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
                } else if lowerKey == "address", let str = v as? String, let masked = redactNextDNSAddressIfNeeded(str) {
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

    private static func redactNextDNSAddressIfNeeded(_ address: String) -> String? {
        guard let range = address.range(of: "dns.nextdns.io/", options: [.caseInsensitive]) else {
            return nil
        }
        let pathStart = range.upperBound
        let profilePart = String(address[pathStart...]).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !profilePart.isEmpty, profilePart.lowercased() != "dns-query" else {
            return nil
        }
        let prefix = String(address[..<pathStart])
        return "\(prefix)••••••••"
    }
}
