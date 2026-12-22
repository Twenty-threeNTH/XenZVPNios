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

    private static let reservedTags: Set<String> = ["direct", "proxy", "auto", "tun-in", "block", "remote", "local", "bootstrap-hosts"]

    private static let validUTLSFingerprints: Set<String> = [
        "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized",
    ]

    private static let ansiRegex = try? NSRegularExpression(pattern: "(?:\\x1B\\[[0-9;]*[A-Za-z]|\\[[0-9;]+m)")

    /// Deterministic outbound tag per node (same algorithm as `generate`).
    public static func outboundTags(for nodes: [VPNNode]) -> [UUID: String] {
        var used: Set<String> = reservedTags
        var map: [UUID: String] = [:]
        for node in nodes {
            map[node.id] = makeUniqueTag(from: node.name, fallback: node.protocol.shortTag, used: &used)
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

        var usedTags: Set<String> = reservedTags
        var nodeTagsByID: [UUID: String] = [:]
        var allNodeTags: [String] = []
        var endpoints: [[String: Any]] = []
        var outbounds: [[String: Any]] = []

        for node in nodes {
            let tag = makeUniqueTag(from: node.name, fallback: node.protocol.shortTag, used: &usedTags)
            nodeTagsByID[node.id] = tag
            allNodeTags.append(tag)
            let serverKey = node.server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let domainResolver = bootstrapHosts[serverKey] != nil ? "bootstrap-hosts" : nil

            if node.protocol == .wireguard {
                endpoints.append(buildWireGuardEndpoint(node: node, tag: tag, domainResolver: domainResolver))
            } else {
                outbounds.append(buildOutbound(node: node, tag: tag, domainResolver: domainResolver, settings: settings))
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

        let urlTestOutbound: [String: Any] = [
            "type": "urltest",
            "tag": "auto",
            "outbounds": allNodeTags,
            "url": settings.urlTestURL.isEmpty ? "https://www.gstatic.com/generate_204" : settings.urlTestURL,
            "interval": "5m",
            "tolerance": 50,
            "idle_timeout": "30m",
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
        ]

        outbounds.append(urlTestOutbound)
        outbounds.append(selectorOutbound)
        outbounds.append(directOutbound)

        // Build DNS servers using sing-box v1.14 typed server format
        let localDNSServer = buildDNSServer(tag: "local", input: settings.directDNS, defaultType: "udp", detour: nil)
        let remoteDNSServer = buildDNSServer(tag: "remote", input: settings.remoteDNS, defaultType: "https", detour: "proxy")
        var dnsServers: [[String: Any]] = [remoteDNSServer, localDNSServer]
        if !bootstrapHosts.isEmpty {
            dnsServers.append([
                "tag": "bootstrap-hosts",
                "type": "hosts",
                "predefined": bootstrapHosts,
            ])
        }

        let customBlock = ruleMatchers(settings.blockRules)
        let customDirect = ruleMatchers(settings.directRules)
        let customProxy = ruleMatchers(settings.proxyRules)
        let bypassDomainsList = settings.customBypassDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let adDomains = settings.blockAds ? AdBlockRules.domainSuffixes : []
        let blockDomains = adDomains + customBlock.domains
        let directDomains = bypassDomainsList + customDirect.domains
        let useFakeIP = settings.enableFakeIP && endpoints.isEmpty

        var dnsRules: [[String: Any]] = [
            ["clash_mode": "direct", "server": "local"],
            ["clash_mode": "global", "server": "remote"],
        ]
        if !blockDomains.isEmpty {
            dnsRules.append(["domain_suffix": blockDomains, "action": "reject"])
        }
        if !directDomains.isEmpty {
            dnsRules.append(["domain_suffix": directDomains, "server": "local"])
        }
        if useFakeIP {
            dnsServers.append(["tag": "fakeip", "type": "fakeip", "inet4_range": "198.18.0.0/15"] as [String: Any])
            dnsRules.append(["query_type": ["A"], "server": "fakeip"])
            if settings.enableIPv6 {
                dnsServers[dnsServers.count - 1]["inet6_range"] = "fc00::/18"
                dnsRules[dnsRules.count - 1]["query_type"] = ["A", "AAAA"]
            }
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

        let tunInbound: [String: Any] = [
            "type": "tun",
            "tag": "tun-in",
            "address": tunAddresses,
            "mtu": max(1280, min(9000, settings.tunMTU)),
            "auto_route": true,
            "strict_route": true,
            "stack": settings.tunStack.rawValue,
            "udp_timeout": "5m",
        ]

        // Build routing rules using sing-box v1.14 rule actions
        var routeRules: [[String: Any]] = [
            ["action": "sniff", "timeout": "300ms"],
            ["protocol": "dns", "action": "hijack-dns"],
        ]
        if settings.blockQUIC {
            routeRules.append(["protocol": "quic", "action": "reject"])
        }
        if !blockDomains.isEmpty {
            routeRules.append(["domain_suffix": blockDomains, "action": "reject"])
        }
        if !customBlock.cidrs.isEmpty {
            routeRules.append(["ip_cidr": customBlock.cidrs, "action": "reject"])
        }
        routeRules.append(["clash_mode": "direct", "outbound": "direct"])
        routeRules.append(["clash_mode": "global", "outbound": "proxy"])

        if settings.bypassLAN {
            routeRules.append(["ip_is_private": true, "outbound": "direct"])
        }

        if !directDomains.isEmpty {
            routeRules.append(["domain_suffix": directDomains, "outbound": "direct"])
        }
        if !customDirect.cidrs.isEmpty {
            routeRules.append(["ip_cidr": customDirect.cidrs, "outbound": "direct"])
        }
        if !customProxy.domains.isEmpty {
            routeRules.append(["domain_suffix": customProxy.domains, "outbound": "proxy"])
        }
        if !customProxy.cidrs.isEmpty {
            routeRules.append(["ip_cidr": customProxy.cidrs, "outbound": "proxy"])
        }

        let routeConfig: [String: Any] = [
            "default_domain_resolver": "local",
            "auto_detect_interface": true,
            "final": "proxy",
            "rules": routeRules,
        ]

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
            inbounds.insert([
                "type": "tun",
                "tag": "tun-in",
                "address": addresses,
                "mtu": max(1280, min(9000, settings.tunMTU)),
                "auto_route": true,
                "strict_route": true,
                "stack": settings.tunStack.rawValue,
            ], at: 0)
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

    private static func buildOutbound(node: VPNNode, tag: String, domainResolver: String? = nil, settings: VPNSettings = VPNSettings()) -> [String: Any] {
        var obj: [String: Any] = [
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
        ]
        if let domainResolver, !domainResolver.isEmpty {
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

        case .wireguard:
            break
        }

        obj["udp_fragment"] = true
        let tcpBased: Set<VPNProtocol> = [.vless, .vmess, .trojan, .shadowsocks]
        if settings.enableTCPFastOpen, tcpBased.contains(node.protocol) {
            obj["tcp_fast_open"] = true
        }
        if settings.enableMultiplex, tcpBased.contains(node.protocol), !(obj["flow"] is String) {
            obj["multiplex"] = [
                "enabled": true, "protocol": "h2mux", "max_connections": 4,
                "min_streams": 4, "padding": false,
            ] as [String: Any]
        }
        return obj
    }

    private static func buildWireGuardEndpoint(node: VPNNode, tag: String, domainResolver: String? = nil) -> [String: Any] {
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
            "mtu": node.mtu ?? 1420,
            "udp_fragment": true,
            "peers": [peer],
        ]
        if let domainResolver, !domainResolver.isEmpty {
            endpoint["domain_resolver"] = domainResolver
        }
        return endpoint
    }

    /// Splits user rule entries into domain suffixes and IP CIDRs.
    static func ruleMatchers(_ entries: [String]) -> (domains: [String], cidrs: [String]) {
        var domains: [String] = []
        var cidrs: [String] = []
        for raw in entries {
            let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !t.isEmpty else { continue }
            let ipPart = t.split(separator: "/", maxSplits: 1).first.map(String.init) ?? t
            if isIPAddress(ipPart) {
                cidrs.append(normalizeCIDR(t))
            } else {
                domains.append(t.lowercased())
            }
        }
        return (domains, cidrs)
    }

    private static func normalizeCIDR(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("/") else { return trimmed }
        return trimmed.contains(":") ? "\(trimmed)/128" : "\(trimmed)/32"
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
            if headers["Host"] == nil {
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
            return upgrade
        }
    }

    private static func buildDNSServer(
        tag: String,
        input: String,
        defaultType: String,
        detour: String?
    ) -> [String: Any] {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let effective = trimmed.isEmpty ? "1.1.1.1" : trimmed

        var obj: [String: Any] = ["tag": tag]

        if effective.lowercased() == "local" {
            obj["type"] = "local"
            return obj
        }

        if let url = URL(string: effective), let scheme = url.scheme?.lowercased(), let host = url.host, !host.isEmpty {
            switch scheme {
            case "https", "doh":
                obj["type"] = "https"
                obj["server"] = host
                if let port = url.port { obj["server_port"] = port }
                if !url.path.isEmpty && url.path != "/" {
                    obj["path"] = url.path
                }
            case "tls", "dot":
                obj["type"] = "tls"
                obj["server"] = host
                if let port = url.port { obj["server_port"] = port }
            case "quic", "doq":
                obj["type"] = "quic"
                obj["server"] = host
                if let port = url.port { obj["server_port"] = port }
            default:
                obj["type"] = "udp"
                obj["server"] = host
                if let port = url.port { obj["server_port"] = port }
            }
            if let detour, !detour.isEmpty {
                obj["detour"] = detour
            }
            if !isIPAddress(host), tag != "local" {
                obj["domain_resolver"] = "local"
            }
            return obj
        }

        obj["type"] = defaultType
        obj["server"] = effective
        if let detour, !detour.isEmpty {
            obj["detour"] = detour
        }
        if !isIPAddress(effective), tag != "local" {
            obj["domain_resolver"] = "local"
        }
        return obj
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
