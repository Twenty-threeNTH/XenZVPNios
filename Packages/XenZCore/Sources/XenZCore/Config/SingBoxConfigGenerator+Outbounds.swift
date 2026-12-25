import Foundation

extension SingBoxConfigGenerator {
    // MARK: - Protocol Builders

    internal static func buildOutbound(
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
            if let tls = buildTLS(node.tls, transportType: node.transport?.type) {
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
            if let tls = buildTLS(node.tls, transportType: node.transport?.type) {
                obj["tls"] = tls
            }
            if let transport = buildTransport(node.transport, fallbackHost: fallbackHost) {
                obj["transport"] = transport
            }

        case .trojan:
            obj["type"] = "trojan"
            obj["password"] = node.password ?? ""
            if let tls = buildTLS(node.tls, transportType: node.transport?.type) {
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
            let rawVersion = node.method?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if rawVersion == "4" || rawVersion == "4a" {
                obj["version"] = rawVersion!
            } else {
                obj["version"] = "5"
            }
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

        case .ssh:
            obj["type"] = "ssh"
            if let username = node.username, !username.isEmpty {
                obj["user"] = username
            }
            if let password = node.password, !password.isEmpty {
                obj["password"] = password
            }
            if let privateKey = node.privateKey, !privateKey.isEmpty {
                obj["private_key"] = privateKey
            }

        case .wireguard:
            break
        }

        obj["connect_timeout"] = "5s"
        obj["udp_fragment"] = true
        let tcpKeepAliveSupported: Set<VPNProtocol> = [
            .vless, .vmess, .trojan, .shadowsocks, .anytls, .shadowtls, .socks, .http, .ssh,
        ]
        if detour == nil, tcpKeepAliveSupported.contains(node.protocol) {
            obj["tcp_keep_alive"] = "1m"
            obj["tcp_keep_alive_interval"] = "15s"
        }
        let tfoSupported: Set<VPNProtocol> = [.vless, .vmess, .trojan, .shadowsocks, .shadowtls, .socks, .http, .ssh]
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

    internal static func buildWireGuardEndpoint(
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
            "persistent_keepalive_interval": 25,
        ]
        if let psk = node.preSharedKey, !psk.isEmpty {
            peer["pre_shared_key"] = psk
        }
        if let reserved = node.reserved, reserved.count == 3 {
            peer["reserved"] = reserved
        }

        let addresses = ((node.localAddresses?.isEmpty == false) ? node.localAddresses! : ["10.0.0.2/32"]).map { normalizeCIDR($0) }
        let effectiveMTU = node.mtu.flatMap { $0 > 0 ? $0 : nil } ?? 1280
        var endpoint: [String: Any] = [
            "type": "wireguard",
            "tag": tag,
            "address": addresses,
            "private_key": node.privateKey ?? "",
            "mtu": effectiveMTU,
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

    internal static func buildTLS(_ config: VPNTLSConfig?, transportType: VPNTransportType? = nil) -> [String: Any]? {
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
        let hasReality = !(config.realityPublicKey?.isEmpty ?? true)
        var alpn = config.alpn
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if !hasReality, transportType == .ws || transportType == .httpupgrade {
            let hasH2OrH3 = alpn.contains { value in
                let lower = value.lowercased()
                return lower == "h2" || lower == "h3"
            }
            if alpn.isEmpty || hasH2OrH3 {
                alpn = ["http/1.1"]
            }
        }
        if !alpn.isEmpty {
            tls["alpn"] = alpn
        }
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

    internal static func buildTransport(_ config: VPNTransportConfig?, fallbackHost: String? = nil) -> [String: Any]? {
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

    internal static func resolveDetourTag(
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

    internal static func normalizeCIDR(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("/") else { return trimmed }
        return trimmed.contains(":") ? "\(trimmed)/128" : "\(trimmed)/32"
    }

    internal static func normalizeUTLSFingerprint(_ raw: String) -> String {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower == "randomizednoalpn" {
            return "randomized"
        }
        return validUTLSFingerprints.contains(lower) ? lower : "chrome"
    }
}
