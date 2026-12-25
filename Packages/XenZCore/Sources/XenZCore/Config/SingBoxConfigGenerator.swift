import Foundation

/// Generates strict sing-box v1.14.10 JSON configurations.
/// Avoids deprecated/removed fields from <= 1.12 (legacy DNS address/fakeip, dns outbound,
/// inbound sniff flag, legacy tun inet4_address/inet6_address, and wireguard outbounds).
public enum SingBoxConfigGenerator {
    public enum GeneratorError: LocalizedError, Sendable {
        case noNodes
        case serializationFailed

        public var errorDescription: String? {
            switch self {
            case .noNodes:
                return "Add at least one VPN server node before connecting."
            case .serializationFailed:
                return "Failed to serialize sing-box configuration to JSON."
            }
        }
    }

    internal static let reservedTags: Set<String> = [
        "direct", "proxy", "auto", "tun-in", "block", "remote", "local", "system-bootstrap", "bootstrap-hosts", "geosite-ads", "fakeip",
    ]

    internal static let validUTLSFingerprints: Set<String> = [
        "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized",
    ]

    /// Apple Software Update, System Services, OCSP, Captive Portal, and APNs domains
    /// that must bypass the VPN tunnel and resolve via local DNS to keep iOS OTA updates and push notifications reliable.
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
    ]

    /// Speedtest and Apple Mensura domains protected from AdBlock false positives and FakeIP bogons.
    public static let speedtestAllowDomains: [String] = [
        "speedtest.net",
        "ooklaserver.net",
        "speedtestcustom.com",
        "mensura.cdn-apple.com",
    ]

    /// Deterministic bootstrap IPs for well-known remote DoH/DoT/DoQ hostnames to prevent DNS chicken-and-egg stalls.
    internal static let wellKnownDNSBootstrapHosts: [String: [String]] = [
        "dns.google": ["8.8.8.8", "8.8.4.4"],
        "cloudflare-dns.com": ["1.1.1.1", "1.0.0.1"],
        "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
        "dns.quad9.net": ["9.9.9.9", "149.112.112.112"],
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

    /// Computes deterministic sing-box outbound/endpoint tags matching `generate(...)` 1:1.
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
        preResolvedHosts: [String: [String]] = [:]
    ) throws -> String {
        guard !nodes.isEmpty else {
            throw GeneratorError.noNodes
        }

        // Build deterministic bootstrap hosts for sslip.io/nip.io/xip.io and pre-resolved servers
        var bootstrapHosts: [String: [String]] = [:]
        for node in nodes {
            let key = node.server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !key.isEmpty, !isIPAddress(key), bootstrapHosts[key] == nil else { continue }
            if let embeddedIP = extractEmbeddedIP(from: key) {
                bootstrapHosts[key] = [embeddedIP]
            } else if let resolved = preResolvedHosts[key] ?? preResolvedHosts[node.server] {
                let filtered = resolved.filter { addr in
                    let trimmed = addr.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard isIPAddress(trimmed) else { return false }
                    return settings.enableIPv6 || !trimmed.contains(":")
                }
                if !filtered.isEmpty {
                    var unique: [String] = []
                    for ip in filtered where !unique.contains(ip) {
                        unique.append(ip)
                    }
                    bootstrapHosts[key] = unique
                }
            }
        }

        let nodeTagsByID = outboundTagMap(for: nodes)
        let nodesByID = Dictionary(uniqueKeysWithValues: nodes.map { ($0.id, $0) })
        var allNodeTags: [String] = []
        var endpoints: [[String: Any]] = []
        var outbounds: [[String: Any]] = []

        for node in nodes {
            guard let tag = nodeTagsByID[node.id] else { continue }
            allNodeTags.append(tag)
            let detourTag = resolveDetourTag(for: node, nodesByID: nodesByID, tagsByID: nodeTagsByID)
            let serverKey = node.server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let domainResolver = (detourTag == nil && bootstrapHosts[serverKey] != nil) ? "bootstrap-hosts" : nil

            if node.protocol == .wireguard {
                endpoints.append(buildWireGuardEndpoint(node: node, tag: tag, domainResolver: domainResolver, detour: detourTag))
            } else {
                outbounds.append(buildOutbound(node: node, tag: tag, domainResolver: domainResolver, detour: detourTag, settings: settings))
            }
        }

        let selectedTag: String
        if settings.autoSelectFastest {
            selectedTag = "auto"
        } else if let activeNodeID, let tag = nodeTagsByID[activeNodeID] {
            selectedTag = tag
        } else {
            selectedTag = allNodeTags[0]
        }

        var selectorMembers: [String] = ["auto"]
        selectorMembers.append(contentsOf: allNodeTags)

        let clampedInterval = max(60, min(3600, settings.urlTestIntervalSeconds))
        let clampedTolerance = max(10, min(1000, settings.urlTestToleranceMs))

        let urlTestOutbound: [String: Any] = [
            "type": "urltest",
            "tag": "auto",
            "outbounds": allNodeTags,
            "url": validatedHTTPURL(settings.urlTestURL),
            "interval": "\(clampedInterval)s",
            "tolerance": clampedTolerance,
            "idle_timeout": "30m",
            "interrupt_exist_connections": false,
        ]

        let selectorOutbound: [String: Any] = [
            "type": "selector",
            "tag": "proxy",
            "outbounds": selectorMembers,
            "default": selectedTag,
        ]

        let directOutbound: [String: Any] = [
            "type": "direct",
            "tag": "direct",
            "connect_timeout": "5s",
            "tcp_keep_alive": "1m",
            "tcp_keep_alive_interval": "15s",
            "udp_fragment": true,
        ]

        outbounds.append(urlTestOutbound)
        outbounds.append(selectorOutbound)
        outbounds.append(directOutbound)

        let useFakeIP = settings.enableFakeIP && endpoints.isEmpty
        let (ruleSets, regionalRuleSetTags, regionalDNSSiteTags) = buildRuleSets(settings: settings)

        let bypassDomains = settings.customBypassDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let enabledCustomRules = settings.customRules.filter {
            $0.enabled && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }

        let dnsConfig = buildDNSConfig(
            settings: settings,
            bootstrapHosts: bootstrapHosts,
            regionalDNSSiteTags: regionalDNSSiteTags,
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            useFakeIP: useFakeIP
        )

        let tunInbound = buildTUNInbound(settings: settings)

        let routeConfig = buildRouteConfig(
            settings: settings,
            bypassDomains: bypassDomains,
            enabledCustomRules: enabledCustomRules,
            ruleSets: ruleSets,
            regionalRuleSetTags: regionalRuleSetTags
        )

        let validLogLevel = ["trace", "debug", "info", "warn", "error", "fatal", "panic"].contains(settings.logLevel.lowercased())
            ? settings.logLevel.lowercased()
            : "info"

        var root: [String: Any] = [
            "log": [
                "level": validLogLevel,
                "timestamp": true,
            ],
            "dns": dnsConfig,
            "inbounds": [tunInbound],
            "outbounds": outbounds,
            "route": routeConfig,
            "experimental": [
                "cache_file": [
                    "enabled": true,
                    "store_dns": true,
                    "store_fakeip": useFakeIP,
                ],
                "clash_api": [
                    "default_mode": settings.routingMode.rawValue,
                ],
            ],
        ]

        if !endpoints.isEmpty {
            root["endpoints"] = endpoints
        }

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

    /// Normalizes a raw sing-box JSON subscription payload so it includes a TUN inbound
    /// and matches the user's selected clash_api default_mode.
    public static func normalizeRawSingBoxConfig(_ rawJSON: String, settings: VPNSettings) throws -> String {
        guard let data = rawJSON.data(using: .utf8),
              var root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            throw GeneratorError.serializationFailed
        }

        var inbounds = (root["inbounds"] as? [[String: Any]]) ?? []
        let hasTun = inbounds.contains { ($0["type"] as? String)?.lowercased() == "tun" }
        if !hasTun {
            inbounds.insert(buildTUNInbound(settings: settings), at: 0)
            root["inbounds"] = inbounds
        }

        var experimental = (root["experimental"] as? [String: Any]) ?? [:]
        var clashAPI = (experimental["clash_api"] as? [String: Any]) ?? [:]
        clashAPI["default_mode"] = settings.routingMode.rawValue
        experimental["clash_api"] = clashAPI
        if experimental["cache_file"] == nil {
            experimental["cache_file"] = ["enabled": true]
        }
        root["experimental"] = experimental

        return try serialize(root)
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
        var ipv4 = in_addr()
        if inet_pton(AF_INET, value, &ipv4) == 1 { return true }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, value, &ipv6) == 1 { return true }
        return false
    }

    private static func makeUniqueTag(from name: String, fallback: String, used: inout Set<String>) -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let base = trimmed.isEmpty ? fallback : trimmed
        var candidate = base
        var counter = 2
        while used.contains(candidate) {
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
            var items: [URLQueryItem] = [URLQueryItem(name: "encryption", value: "none")]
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
                } else {
                    items.append(URLQueryItem(name: "security", value: "tls"))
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
                items.append(URLQueryItem(name: "security", value: "tls"))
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
        guard let transport, transport.type != .tcp else {
            items.append(URLQueryItem(name: "type", value: "tcp"))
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
    }

    // MARK: - Secret Redaction

    private static let sensitiveJSONKeys: Set<String> = [
        "uuid",
        "password",
        "private_key",
        "pre_shared_key",
        "public_key",
        "short_id",
        "token",
        "access_token",
        "license",
        "license_key",
        "client_id",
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
            var copy: [String: Any] = [:]
            for (k, v) in dict {
                if sensitiveJSONKeys.contains(k.lowercased()), let str = v as? String, !str.isEmpty {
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
}
