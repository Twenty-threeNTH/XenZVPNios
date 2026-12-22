import Foundation

/// Generates strict sing-box v1.14.10 JSON configurations.
/// Avoids deprecated/removed fields from <= 1.12 (legacy DNS address/fakeip, dns outbound,
/// inbound sniff flag, legacy tun inet4_address/inet6_address, and wireguard outbounds).
public enum SingBoxConfigGenerator {
    public enum GeneratorError: LocalizedError {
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

    private static let reservedTags: Set<String> = [
        "direct", "proxy", "auto", "tun-in", "block", "remote", "local", "system-bootstrap", "bootstrap-hosts", "geosite-ads", "fakeip",
    ]

    private static let validUTLSFingerprints: Set<String> = [
        "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized",
    ]

    private static let ansiRegex = try? NSRegularExpression(pattern: "(?:\\x1B\\[[0-9;]*[A-Za-z]|\\[[0-9;]+m)")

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
            "udp_fragment": true,
        ]

        outbounds.append(urlTestOutbound)
        outbounds.append(selectorOutbound)
        outbounds.append(directOutbound)

        // Build DNS servers using sing-box v1.14 typed server format
        let localDNSResult = buildDNSServer(tag: "local", input: settings.directDNS, defaultType: "udp", detour: nil)
        let remoteDNSResult = buildDNSServer(tag: "remote", input: settings.remoteDNS, defaultType: "https", detour: "proxy")
        var dnsServers: [[String: Any]] = [remoteDNSResult.server, localDNSResult.server]
        if localDNSResult.needsSystemBootstrap {
            dnsServers.append([
                "tag": "system-bootstrap",
                "type": "local",
            ])
        }
        if !bootstrapHosts.isEmpty {
            dnsServers.append([
                "tag": "bootstrap-hosts",
                "type": "hosts",
                "predefined": bootstrapHosts,
            ])
        }

        let useFakeIP = settings.enableFakeIP && endpoints.isEmpty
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

        // Build remote binary rule-sets (.srs)
        var ruleSets: [[String: Any]] = []
        var regionalRuleSetTags: [String] = []
        var regionalDNSSiteTags: [String] = []

        if settings.adBlockEnabled {
            ruleSets.append([
                "tag": "geosite-ads",
                "type": "remote",
                "format": "binary",
                "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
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
                    "update_interval": "7d",
                ])
                regionalRuleSetTags.append(tag)
                regionalDNSSiteTags.append(tag)
            }
        }

        let bypassDomains = settings.customBypassDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let enabledCustomRules = settings.customRules.filter {
            $0.enabled && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }

        // Build DNS rules (never emit ip_cidr in dns.rules)
        var dnsRules: [[String: Any]] = [
            ["clash_mode": "direct", "server": "local"],
        ]
        if settings.adBlockEnabled {
            dnsRules.append(["rule_set": ["geosite-ads"], "action": "reject"])
            dnsRules.append(["domain_suffix": AdBlockRules.domainSuffixes, "action": "reject"])
        }
        for rule in enabledCustomRules where rule.matchType != .ipCIDR && rule.action == .block {
            let cleanValue = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            dnsRules.append([dnsOrRouteMatchKey(rule.matchType): [cleanValue], "action": "reject"])
        }
        if !settings.enableIPv6 {
            dnsRules.append(["query_type": ["AAAA"], "action": "predefined", "rcode": "NOERROR"])
        }
        if settings.blockQUIC || useFakeIP {
            dnsRules.append(["query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR"])
        }
        if useFakeIP {
            dnsRules.append(["clash_mode": "global", "query_type": fakeIPQueryTypes, "server": "fakeip"])
        }
        dnsRules.append(["clash_mode": "global", "server": "remote"])
        for rule in enabledCustomRules where rule.matchType != .ipCIDR && rule.action != .block {
            let cleanValue = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
            var entry: [String: Any] = [dnsOrRouteMatchKey(rule.matchType): [cleanValue]]
            switch rule.action {
            case .direct:
                entry["server"] = "local"
            case .proxy:
                entry["server"] = "remote"
            case .block:
                break
            }
            dnsRules.append(entry)
        }
        if !bypassDomains.isEmpty {
            dnsRules.append(["domain_suffix": bypassDomains, "server": "local"])
        }
        if settings.regionalBypass != .none {
            if let tld = settings.regionalBypass.countryTLDSuffix {
                dnsRules.append(["domain_suffix": [tld], "server": "local"])
            }
            if !regionalDNSSiteTags.isEmpty {
                dnsRules.append(["rule_set": regionalDNSSiteTags, "server": "local"])
            }
        }
        if useFakeIP {
            dnsRules.append(["query_type": fakeIPQueryTypes, "server": "fakeip"])
        }

        let dnsConfig: [String: Any] = [
            "servers": dnsServers,
            "rules": dnsRules,
            "final": "remote",
            "strategy": settings.enableIPv6 ? "prefer_ipv4" : "ipv4_only",
            "cache_capacity": 4096,
            "optimistic": ["enabled": true],
        ]

        // Build TUN inbound using sing-box v1.14 address array
        var tunAddresses = ["172.19.0.1/30"]
        if settings.enableIPv6 {
            tunAddresses.append("fdfe:dcba:9876::1/126")
        }

        var tunInbound: [String: Any] = [
            "type": "tun",
            "tag": "tun-in",
            "address": tunAddresses,
            "mtu": max(1280, min(9000, settings.tunMTU)),
            "auto_route": true,
            "strict_route": true,
            "stack": settings.tunStack.rawValue,
            "udp_timeout": "5m",
        ]
        if settings.tunStack != .system {
            tunInbound["endpoint_independent_nat"] = true
        }

        // Build routing rules using sing-box v1.14 rule actions
        var routeRules: [[String: Any]] = [
            // Skip sniffing on port 53 so DNS packets never wait on the sniff timeout.
            ["action": "sniff", "timeout": "150ms", "port": [53], "invert": true],
            ["port": [53], "action": "hijack-dns"],
            ["protocol": "dns", "action": "hijack-dns"],
            ["clash_mode": "direct", "outbound": "direct"],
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

        if settings.adBlockEnabled {
            routeRules.append(["rule_set": ["geosite-ads"], "action": "reject"])
            routeRules.append(["domain_suffix": AdBlockRules.domainSuffixes, "action": "reject"])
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

    private static func dnsOrRouteMatchKey(_ type: CustomRuleMatchType) -> String {
        switch type {
        case .domain: return "domain"
        case .domainSuffix: return "domain_suffix"
        case .domainKeyword: return "domain_keyword"
        case .ipCIDR: return "ip_cidr"
        }
    }

    private static func resolveDetourTag(
        for node: VPNNode,
        nodesByID: [UUID: VPNNode],
        tagsByID: [UUID: String]
    ) -> String? {
        guard let targetID = node.detourNodeID,
              targetID != node.id,
              nodesByID[targetID] != nil,
              let targetTag = tagsByID[targetID]
        else {
            return nil
        }

        var visited: Set<UUID> = [node.id]
        var cursor: UUID? = targetID
        while let currentID = cursor {
            if visited.contains(currentID) {
                return nil
            }
            visited.insert(currentID)
            cursor = nodesByID[currentID]?.detourNodeID
        }
        return targetTag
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
            var addresses = ["172.19.0.1/30"]
            if settings.enableIPv6 {
                addresses.append("fdfe:dcba:9876::1/126")
            }
            var tunObj: [String: Any] = [
                "type": "tun",
                "tag": "tun-in",
                "address": addresses,
                "mtu": max(1280, min(9000, settings.tunMTU)),
                "auto_route": true,
                "strict_route": true,
                "stack": settings.tunStack.rawValue,
                "udp_timeout": "5m",
            ]
            if settings.tunStack != .system {
                tunObj["endpoint_independent_nat"] = true
            }
            inbounds.insert(tunObj, at: 0)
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

    // MARK: - Protocol Builders

    private static func buildOutbound(
        node: VPNNode,
        tag: String,
        domainResolver: String? = nil,
        detour: String? = nil,
        settings: VPNSettings = VPNSettings()
    ) -> [String: Any] {
        var obj: [String: Any] = [
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
        ]
        if let detour, !detour.isEmpty {
            obj["detour"] = detour
        } else if let domainResolver, !domainResolver.isEmpty {
            obj["domain_resolver"] = domainResolver
        }

        let fallbackHost: String? = {
            guard let sni = node.tls?.serverName?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !sni.isEmpty,
                  sni.lowercased() != node.server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            else {
                return nil
            }
            return sni
        }()

        switch node.protocol {
        case .vless:
            obj["type"] = "vless"
            obj["uuid"] = node.uuid ?? ""
            let rawTransport = node.transport == nil || node.transport?.type == .tcp
            let flowActive: Bool
            if let flow = node.flow, !flow.isEmpty, node.tls?.enabled == true, rawTransport {
                obj["flow"] = flow
                flowActive = true
            } else {
                flowActive = false
            }
            if let encoding = node.packetEncoding, !encoding.isEmpty {
                obj["packet_encoding"] = encoding
            } else if !flowActive {
                obj["packet_encoding"] = "xudp"
            }
            if let tls = buildTLS(node.tls) {
                obj["tls"] = tls
            }
            if let transport = buildTransport(node.transport, fallbackHost: fallbackHost) {
                obj["transport"] = transport
            }

        case .vmess:
            obj["type"] = "vmess"
            obj["uuid"] = node.uuid ?? ""
            obj["security"] = node.security ?? "auto"
            obj["alter_id"] = node.alterId ?? 0
            if let tls = buildTLS(node.tls) {
                obj["tls"] = tls
            }
            if let transport = buildTransport(node.transport, fallbackHost: fallbackHost) {
                obj["transport"] = transport
            }

        case .trojan:
            obj["type"] = "trojan"
            obj["password"] = node.password ?? ""
            if let tls = buildTLS(node.tls) {
                obj["tls"] = tls
            }
            if let transport = buildTransport(node.transport, fallbackHost: fallbackHost) {
                obj["transport"] = transport
            }

        case .shadowsocks:
            obj["type"] = "shadowsocks"
            obj["method"] = node.method ?? "aes-256-gcm"
            obj["password"] = node.password ?? ""

        case .hysteria2:
            obj["type"] = "hysteria2"
            obj["password"] = node.password ?? ""
            if let up = node.upMbps, up > 0 {
                obj["up_mbps"] = up
            }
            if let down = node.downMbps, down > 0 {
                obj["down_mbps"] = down
            }
            if let obfsType = node.obfsType, !obfsType.isEmpty,
               let obfsPassword = node.obfsPassword, !obfsPassword.isEmpty
            {
                obj["obfs"] = [
                    "type": obfsType,
                    "password": obfsPassword,
                ]
            }
            let tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: node.server)
            if let tls = buildTLS(tlsConfig) {
                obj["tls"] = tls
            }

        case .tuic:
            obj["type"] = "tuic"
            obj["uuid"] = node.uuid ?? ""
            obj["password"] = node.password ?? ""
            obj["congestion_control"] = (node.congestionControl?.isEmpty == false) ? node.congestionControl! : "bbr"
            obj["udp_relay_mode"] = (node.udpRelayMode?.isEmpty == false) ? node.udpRelayMode! : "native"
            if node.zeroRTTHandshake == true {
                obj["zero_rtt_handshake"] = true
            }
            if let heartbeat = normalizeGoDuration(node.heartbeat) {
                obj["heartbeat"] = heartbeat
            }
            var tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: node.server, alpn: ["h3"])
            tlsConfig.enabled = true
            if tlsConfig.alpn.isEmpty {
                tlsConfig.alpn = ["h3"]
            }
            if let tls = buildTLS(tlsConfig) {
                obj["tls"] = tls
            }

        case .anytls:
            obj["type"] = "anytls"
            obj["password"] = node.password ?? ""
            if let checkInterval = normalizeGoDuration(node.idleSessionCheckInterval) {
                obj["idle_session_check_interval"] = checkInterval
            }
            if let idleTimeout = normalizeGoDuration(node.idleSessionTimeout) {
                obj["idle_session_timeout"] = idleTimeout
            }
            if let minIdle = node.minIdleSession, minIdle > 0 {
                obj["min_idle_session"] = minIdle
            }
            var tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: node.server)
            tlsConfig.enabled = true
            if let tls = buildTLS(tlsConfig) {
                obj["tls"] = tls
            }

        case .shadowtls:
            let version = max(1, min(3, node.shadowTLSVersion ?? 3))
            obj["type"] = "shadowtls"
            obj["version"] = version
            if version >= 2, let pass = node.password, !pass.isEmpty {
                obj["password"] = pass
            }
            var tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: node.server)
            tlsConfig.enabled = true
            if let tls = buildTLS(tlsConfig) {
                obj["tls"] = tls
            }

        case .socks:
            obj["type"] = "socks"
            obj["version"] = "5"
            if let username = node.username, !username.isEmpty {
                obj["username"] = username
            }
            if let password = node.password, !password.isEmpty {
                obj["password"] = password
            }

        case .http:
            obj["type"] = "http"
            if let username = node.username, !username.isEmpty {
                obj["username"] = username
            }
            if let password = node.password, !password.isEmpty {
                obj["password"] = password
            }
            if let tls = buildTLS(node.tls) {
                obj["tls"] = tls
            }

        case .wireguard:
            break
        }

        obj["connect_timeout"] = "5s"
        obj["udp_fragment"] = true
        let tfoSupported: Set<VPNProtocol> = [.vless, .vmess, .trojan, .shadowsocks, .shadowtls, .socks, .http]
        if settings.enableTCPFastOpen, detour == nil, tfoSupported.contains(node.protocol) {
            obj["tcp_fast_open"] = true
        }
        let muxSupported: Set<VPNProtocol> = [.vless, .vmess, .trojan, .shadowsocks]
        if settings.enableMultiplex, muxSupported.contains(node.protocol), !(obj["flow"] is String) {
            obj["multiplex"] = [
                "enabled": true,
                "protocol": "h2mux",
                "max_connections": 4,
                "min_streams": 4,
                "padding": false,
            ] as [String: Any]
        }

        return obj
    }

    private static func buildWireGuardEndpoint(
        node: VPNNode,
        tag: String,
        domainResolver: String? = nil,
        detour: String? = nil
    ) -> [String: Any] {
        let allowed = ((node.allowedIPs?.isEmpty == false) ? node.allowedIPs! : ["0.0.0.0/0", "::/0"]).map { normalizeCIDR($0) }
        var peer: [String: Any] = [
            "address": node.server,
            "port": node.port,
            "public_key": node.publicKey ?? "",
            "allowed_ips": allowed,
        ]
        if let psk = node.preSharedKey, !psk.isEmpty {
            peer["pre_shared_key"] = psk
        }
        if let reserved = node.reserved, reserved.count == 3 {
            peer["reserved"] = reserved
        }

        let addresses = ((node.localAddresses?.isEmpty == false) ? node.localAddresses! : ["10.0.0.2/32"]).map { normalizeCIDR($0) }
        var endpoint: [String: Any] = [
            "type": "wireguard",
            "tag": tag,
            "address": addresses,
            "private_key": node.privateKey ?? "",
            "mtu": node.mtu ?? 1380,
            "connect_timeout": "5s",
            "udp_fragment": true,
            "peers": [peer],
        ]
        if let detour, !detour.isEmpty {
            endpoint["detour"] = detour
        } else if let domainResolver, !domainResolver.isEmpty {
            endpoint["domain_resolver"] = domainResolver
        }
        return endpoint
    }

    private static func normalizeCIDR(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("/") else { return trimmed }
        return trimmed.contains(":") ? "\(trimmed)/128" : "\(trimmed)/32"
    }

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

    private static let goDurationRegex = try? NSRegularExpression(pattern: "^(?:[0-9]+(?:\\.[0-9]+)?(?:ns|us|µs|ms|s|m|h))+$")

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

    private static func normalizeUTLSFingerprint(_ raw: String) -> String {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower == "randomizednoalpn" {
            return "randomized"
        }
        return validUTLSFingerprints.contains(lower) ? lower : "chrome"
    }

    private static func buildTLS(_ config: VPNTLSConfig?) -> [String: Any]? {
        guard let config, config.enabled else { return nil }
        var tls: [String: Any] = [
            "enabled": true,
        ]
        if let sni = config.serverName, !sni.isEmpty {
            tls["server_name"] = sni
        }
        if config.insecure {
            tls["insecure"] = true
        }
        if !config.alpn.isEmpty {
            tls["alpn"] = config.alpn
        }
        let hasReality = !(config.realityPublicKey?.isEmpty ?? true)
        if let fp = config.fingerprint, !fp.isEmpty {
            tls["utls"] = [
                "enabled": true,
                "fingerprint": normalizeUTLSFingerprint(fp),
            ]
        } else if hasReality {
            // sing-box v1.14 requires uTLS to be enabled for Reality handshakes
            tls["utls"] = [
                "enabled": true,
                "fingerprint": "chrome",
            ]
        }
        if let pbk = config.realityPublicKey, !pbk.isEmpty {
            var reality: [String: Any] = [
                "enabled": true,
                "public_key": pbk,
            ]
            if let sid = config.realityShortId, !sid.isEmpty {
                reality["short_id"] = sid
            }
            tls["reality"] = reality
        }
        return tls
    }

    private static func buildTransport(_ config: VPNTransportConfig?, fallbackHost: String? = nil) -> [String: Any]? {
        guard let config, config.type != .tcp else { return nil }
        switch config.type {
        case .tcp:
            return nil
        case .ws:
            let wsPath: String
            let maxEarlyData: Int?
            let earlyDataHeaderName: String?
            if let ed = config.maxEarlyData, ed > 0 {
                wsPath = config.path ?? "/"
                maxEarlyData = ed
                earlyDataHeaderName = config.earlyDataHeaderName ?? "Sec-WebSocket-Protocol"
            } else {
                let extracted = URIProtocolParsers.extractWebSocketEarlyData(from: config.path)
                wsPath = extracted.path
                maxEarlyData = extracted.maxEarlyData
                earlyDataHeaderName = extracted.headerName
            }

            var ws: [String: Any] = [
                "type": "ws",
                "path": wsPath,
            ]
            var headers = config.headers ?? [:]
            let hasHostHeader = headers.keys.contains { $0.caseInsensitiveCompare("Host") == .orderedSame }
            if !hasHostHeader {
                if let host = config.host, !host.isEmpty {
                    headers["Host"] = host
                } else if let fallbackHost, !fallbackHost.isEmpty {
                    headers["Host"] = fallbackHost
                }
            }
            if !headers.isEmpty {
                ws["headers"] = headers
            }
            if let maxEarlyData, maxEarlyData > 0 {
                ws["max_early_data"] = maxEarlyData
                ws["early_data_header_name"] = earlyDataHeaderName ?? "Sec-WebSocket-Protocol"
            }
            return ws
        case .grpc:
            return [
                "type": "grpc",
                "service_name": config.serviceName ?? "",
            ]
        case .http:
            var http: [String: Any] = [
                "type": "http",
                "path": config.path ?? "/",
            ]
            if let host = config.host, !host.isEmpty {
                http["host"] = [host]
            } else if let fallbackHost, !fallbackHost.isEmpty {
                http["host"] = [fallbackHost]
            }
            return http
        case .httpupgrade:
            var upgrade: [String: Any] = [
                "type": "httpupgrade",
                "path": config.path ?? "/",
            ]
            if let host = config.host, !host.isEmpty {
                upgrade["host"] = host
            } else if let fallbackHost, !fallbackHost.isEmpty {
                upgrade["host"] = fallbackHost
            }
            if let headers = config.headers {
                let extraHeaders = headers.filter { $0.key.caseInsensitiveCompare("Host") != .orderedSame }
                if !extraHeaders.isEmpty {
                    upgrade["headers"] = extraHeaders
                }
            }
            return upgrade
        }
    }

    private static func buildDNSServer(
        tag: String,
        input: String,
        defaultType: String,
        detour: String?
    ) -> (server: [String: Any], needsSystemBootstrap: Bool) {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let effective = trimmed.isEmpty ? "1.1.1.1" : trimmed

        var obj: [String: Any] = ["tag": tag]

        if effective.lowercased() == "local" {
            obj["type"] = "local"
            return (obj, false)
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
            if !isIPAddress(cleanedHost) {
                if tag == "local" {
                    obj["domain_resolver"] = "system-bootstrap"
                    needsSystemBootstrap = true
                } else {
                    obj["domain_resolver"] = "local"
                }
            }
            return (obj, needsSystemBootstrap)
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
        if !isIPAddress(cleanedHost) {
            if tag == "local" {
                obj["domain_resolver"] = "system-bootstrap"
                needsSystemBootstrap = true
            } else {
                obj["domain_resolver"] = "local"
            }
        }
        return (obj, needsSystemBootstrap)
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

    private static func isIPAddress(_ value: String) -> Bool {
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
            comps.scheme = "socks5"
            if let user = node.username, !user.isEmpty {
                comps.user = user
                if let pass = node.password, !pass.isEmpty {
                    comps.password = pass
                }
            }
            comps.host = node.server
            comps.port = node.port
            comps.fragment = node.name
            return comps.string ?? "socks5://\(host):\(node.port)#\(fragment)"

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
