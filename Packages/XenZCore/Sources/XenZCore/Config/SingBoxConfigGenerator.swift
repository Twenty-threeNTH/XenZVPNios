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

    private static let reservedTags: Set<String> = ["direct", "proxy", "auto", "tun-in", "block", "remote", "local"]

    public static func generate(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        settings: VPNSettings
    ) throws -> String {
        guard !nodes.isEmpty else {
            throw GeneratorError.noNodes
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

            if node.protocol == .wireguard {
                endpoints.append(buildWireGuardEndpoint(node: node, tag: tag))
            } else {
                outbounds.append(buildOutbound(node: node, tag: tag))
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

        let dnsConfig: [String: Any] = [
            "servers": [remoteDNSServer, localDNSServer],
            "rules": [
                ["clash_mode": "direct", "server": "local"],
                ["clash_mode": "global", "server": "remote"],
            ],
            "final": "remote",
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
        ]

        // Build routing rules using sing-box v1.14 rule actions
        var routeRules: [[String: Any]] = [
            ["action": "sniff"],
            ["protocol": "dns", "action": "hijack-dns"],
            ["clash_mode": "direct", "outbound": "direct"],
            ["clash_mode": "global", "outbound": "proxy"],
        ]

        if settings.bypassLAN {
            routeRules.append(["ip_is_private": true, "outbound": "direct"])
        }

        let bypassDomains = settings.customBypassDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if !bypassDomains.isEmpty {
            routeRules.append(["domain_suffix": bypassDomains, "outbound": "direct"])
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

    private static func buildOutbound(node: VPNNode, tag: String) -> [String: Any] {
        var obj: [String: Any] = [
            "tag": tag,
            "server": node.server,
            "server_port": node.port,
        ]

        switch node.protocol {
        case .vless:
            obj["type"] = "vless"
            obj["uuid"] = node.uuid ?? ""
            if let flow = node.flow, !flow.isEmpty {
                obj["flow"] = flow
            }
            if let encoding = node.packetEncoding, !encoding.isEmpty {
                obj["packet_encoding"] = encoding
            }
            if let tls = buildTLS(node.tls) {
                obj["tls"] = tls
            }
            if let transport = buildTransport(node.transport) {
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
            if let transport = buildTransport(node.transport) {
                obj["transport"] = transport
            }

        case .trojan:
            obj["type"] = "trojan"
            obj["password"] = node.password ?? ""
            if let tls = buildTLS(node.tls) {
                obj["tls"] = tls
            }
            if let transport = buildTransport(node.transport) {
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

        return obj
    }

    private static func buildWireGuardEndpoint(node: VPNNode, tag: String) -> [String: Any] {
        var peer: [String: Any] = [
            "address": node.server,
            "port": node.port,
            "public_key": node.publicKey ?? "",
            "allowed_ips": (node.allowedIPs?.isEmpty == false) ? node.allowedIPs! : ["0.0.0.0/0", "::/0"],
        ]
        if let psk = node.preSharedKey, !psk.isEmpty {
            peer["pre_shared_key"] = psk
        }
        if let reserved = node.reserved, reserved.count == 3 {
            peer["reserved"] = reserved
        }

        let addresses = (node.localAddresses?.isEmpty == false) ? node.localAddresses! : ["10.0.0.2/32"]
        return [
            "type": "wireguard",
            "tag": tag,
            "address": addresses,
            "private_key": node.privateKey ?? "",
            "mtu": node.mtu ?? 1420,
            "peers": [peer],
        ]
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
        if let fp = config.fingerprint, !fp.isEmpty {
            tls["utls"] = [
                "enabled": true,
                "fingerprint": fp,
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

    private static func buildTransport(_ config: VPNTransportConfig?) -> [String: Any]? {
        guard let config, config.type != .tcp else { return nil }
        switch config.type {
        case .tcp:
            return nil
        case .ws:
            var ws: [String: Any] = [
                "type": "ws",
                "path": config.path ?? "/",
            ]
            var headers = config.headers ?? [:]
            if let host = config.host, !host.isEmpty, headers["Host"] == nil {
                headers["Host"] = host
            }
            if !headers.isEmpty {
                ws["headers"] = headers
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
            }
            return http
        case .httpupgrade:
            var upgrade: [String: Any] = [
                "type": "httpupgrade",
                "path": config.path ?? "/",
            ]
            if let host = config.host, !host.isEmpty {
                upgrade["host"] = host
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
}
