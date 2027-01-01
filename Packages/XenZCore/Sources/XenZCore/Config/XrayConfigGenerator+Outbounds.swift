import Foundation

extension XrayConfigGenerator {
    // MARK: - Built-in Outbounds

    internal static func buildDirectOutbound(settings: VPNSettings, networkHasIPv4: Bool = true) -> [String: Any] {
        [
            "tag": "direct",
            "protocol": "freedom",
            "settings": [
                "userLevel": settings.gamingModeEnabled ? 1 : 0,
            ] as [String: Any],
            "streamSettings": [
                "sockopt": [
                    "domainStrategy": (!settings.enableIPv6 && networkHasIPv4) ? "UseIPv4" : "UseIP",
                    "tcpKeepAliveIdle": 60,
                    "tcpKeepAliveInterval": 15,
                    "tcpNoDelay": true,
                ] as [String: Any],
            ] as [String: Any],
        ]
    }

    /// Instant-drop, zero-warning block outbound using Xray v26.12.22 `freedom` firewall rules.
    internal static func buildBlockOutbound() -> [String: Any] {
        [
            "tag": "block",
            "protocol": "freedom",
            "settings": [
                "firewall": [
                    [
                        "action": "block",
                        "delay": "0",
                        "logLevel": "none",
                    ] as [String: Any],
                ],
            ] as [String: Any],
        ]
    }

    // MARK: - Proxy Outbound Builders (Xray-core v26.12.22 Flat Settings)

    internal static func buildOutbound(
        node: VPNNode,
        tag: String,
        detour: String? = nil,
        settings: VPNSettings = VPNSettings(),
        networkHasIPv4: Bool = true,
        disableMultiplex: Bool = false
    ) -> [String: Any] {
        let activeLevel = settings.gamingModeEnabled ? 1 : 0
        let fallbackHost: String? = {
            guard let sni = node.tls?.serverName?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !sni.isEmpty,
                  sni.lowercased() != cleanHost(node.server).lowercased()
            else {
                return nil
            }
            return sni
        }()

        switch node.protocol {
        case .vless:
            var protoSettings: [String: Any] = [
                "address": cleanHost(node.server),
                "port": node.port,
                "level": activeLevel,
                "id": node.uuid ?? "",
                "encryption": nonEmpty(node.vlessEncryption) ?? "none",
            ]
            let tcpHdr = nonEmpty(node.transport?.tcpHeaderType)?.lowercased()
            let isPlainRawTCP = (node.transport == nil || node.transport?.type == .tcp)
                && (tcpHdr == nil || tcpHdr == "none")
            let flowActive: Bool
            if let flow = nonEmpty(node.flow),
               VPNNode.supportedVLESSFlows.contains(flow),
               node.tls?.enabled == true,
               isPlainRawTCP
            {
                protoSettings["flow"] = flow
                flowActive = true
            } else {
                flowActive = false
            }
            // In Gaming Mode, keep multiplex suppressed so Xray-core v26.12.22 uses native single-stream VLESS XUDP automatically.
            if settings.enableMultiplex, !settings.gamingModeEnabled, !disableMultiplex, !flowActive, node.transport?.type != .xhttp {
                protoSettings["multiplex"] = [
                    "maxInnerConns": 8,
                    "xudpMaxInnerConns": 8,
                    "xudpProxyUDP443": "reject",
                ] as [String: Any]
            }

            let stream = buildStreamSettings(
                node: node,
                fallbackHost: fallbackHost,
                detour: detour,
                settings: settings,
                supportsTCPKeepAlive: node.transport?.type != .kcp
            )
            return [
                "tag": tag,
                "protocol": "vless",
                "settings": protoSettings,
                "streamSettings": stream,
            ]

        case .vmess:
            var protoSettings: [String: Any] = [
                "address": cleanHost(node.server),
                "port": node.port,
                "level": activeLevel,
                "id": node.uuid ?? "",
                "security": nonEmpty(node.security) ?? "auto",
            ]
            if settings.enableMultiplex, !settings.gamingModeEnabled, !disableMultiplex, node.transport?.type != .xhttp {
                protoSettings["multiplex"] = [
                    "maxInnerConns": 8,
                    "xudpMaxInnerConns": 8,
                    "xudpProxyUDP443": "reject",
                ] as [String: Any]
            }

            let stream = buildStreamSettings(
                node: node,
                fallbackHost: fallbackHost,
                detour: detour,
                settings: settings,
                supportsTCPKeepAlive: node.transport?.type != .kcp
            )
            return [
                "tag": tag,
                "protocol": "vmess",
                "settings": protoSettings,
                "streamSettings": stream,
            ]

        case .trojan:
            let protoSettings: [String: Any] = [
                "address": cleanHost(node.server),
                "port": node.port,
                "level": activeLevel,
                "password": node.password ?? "",
            ]
            let stream = buildStreamSettings(
                node: node,
                fallbackHost: fallbackHost,
                detour: detour,
                settings: settings,
                supportsTCPKeepAlive: node.transport?.type != .kcp
            )
            return [
                "tag": tag,
                "protocol": "trojan",
                "settings": protoSettings,
                "streamSettings": stream,
            ]

        case .shadowsocks:
            let protoSettings: [String: Any] = [
                "address": cleanHost(node.server),
                "port": node.port,
                "level": activeLevel,
                "method": nonEmpty(node.method) ?? "aes-256-gcm",
                "password": node.password ?? "",
            ]
            var outbound: [String: Any] = [
                "tag": tag,
                "protocol": "shadowsocks",
                "settings": protoSettings,
            ]
            var stream: [String: Any] = [:]
            if let fragMask = buildTCPFragmentMask(from: settings.antiDPI) {
                stream["finalmask"] = ["tcp": [fragMask]]
            }
            if let sockopt = buildSockopt(detour: detour, settings: settings, supportsTCPKeepAlive: true) {
                stream["sockopt"] = sockopt
            }
            if !stream.isEmpty {
                outbound["streamSettings"] = stream
            }
            return outbound

        case .hysteria2:
            let protoSettings: [String: Any] = [
                "version": 2,
                "address": cleanHost(node.server),
                "port": node.port,
            ]

            var tlsConfig = node.tls ?? VPNTLSConfig(enabled: true, serverName: cleanHost(node.server), alpn: ["h3"])
            tlsConfig.enabled = true
            if tlsConfig.alpn.isEmpty {
                tlsConfig.alpn = ["h3"]
            }
            var stream: [String: Any] = [
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": buildTLSSettings(
                    tlsConfig,
                    defaultServerName: cleanHost(node.server),
                    transportType: nil,
                    enforceTLS12Minimum: settings.enforceTLS12Minimum,
                    useSystemCA: node.useSystemCA ?? false
                ),
                "hysteriaSettings": [
                    "version": 2,
                    "auth": node.password ?? "",
                    "udpIdleTimeout": 60,
                ] as [String: Any],
            ]

            var finalmask: [String: Any] = [:]
            var udpMasks: [[String: Any]] = []
            if let obfsType = nonEmpty(node.obfsType)?.lowercased(),
               obfsType == "salamander",
               let obfsPassword = nonEmpty(node.obfsPassword)
            {
                udpMasks.append([
                    "type": "salamander",
                    "settings": [
                        "password": obfsPassword,
                    ],
                ])
            }
            if let noiseMask = buildUDPNoiseMask(from: settings.antiDPI) {
                udpMasks.append(noiseMask)
            }
            if !udpMasks.isEmpty {
                finalmask["udp"] = udpMasks
            }
            let upMbps = node.upMbps ?? 0
            let downMbps = node.downMbps ?? 0
            if upMbps > 0 || downMbps > 0 {
                var quicParams: [String: Any] = [
                    "congestion": "brutal",
                ]
                if upMbps > 0 {
                    quicParams["brutalUp"] = "\(upMbps) mbps"
                }
                if downMbps > 0 {
                    quicParams["brutalDown"] = "\(downMbps) mbps"
                }
                finalmask["quicParams"] = quicParams
            }
            if !finalmask.isEmpty {
                stream["finalmask"] = finalmask
            }

            if let detour = nonEmpty(detour) {
                stream["sockopt"] = ["dialerProxy": detour]
            }

            return [
                "tag": tag,
                "protocol": "hysteria",
                "settings": protoSettings,
                "streamSettings": stream,
            ]

        case .wireguard:
            let ipv4Only = !settings.enableIPv6 && settings.blockIPv6Leaks && networkHasIPv4
            let rawAllowed = ((node.allowedIPs?.isEmpty == false) ? node.allowedIPs! : ["0.0.0.0/0", "::/0"]).map { normalizeCIDR($0) }
            let allowed: [String]
            if ipv4Only {
                let filtered = rawAllowed.filter { !$0.contains(":") }
                allowed = filtered.isEmpty ? ["0.0.0.0/0"] : filtered
            } else {
                allowed = rawAllowed
            }
            let cleanServer = cleanHost(node.server)
            let endpoint = cleanServer.contains(":") ? "[\(cleanServer)]:\(node.port)" : "\(cleanServer):\(node.port)"
            var peer: [String: Any] = [
                "publicKey": nonEmpty(node.publicKey) ?? (node.isCloudflareWARPNode ? VPNNode.cloudflareWARPDefaultPublicKey : ""),
                "endpoint": endpoint,
                "keepAlive": 25,
                "allowedIPs": allowed,
            ]
            if let psk = nonEmpty(node.preSharedKey) {
                peer["preSharedKey"] = psk
            }

            let defaultAddresses = node.isCloudflareWARPNode ? ["172.16.0.2/32"] : ["10.0.0.2/32"]
            let rawAddresses = ((node.localAddresses?.isEmpty == false) ? node.localAddresses! : defaultAddresses).map { normalizeCIDR($0) }
            let addresses: [String]
            if ipv4Only {
                let filtered = rawAddresses.filter { !$0.contains(":") }
                addresses = filtered.isEmpty ? defaultAddresses : filtered
            } else {
                addresses = rawAddresses
            }
            let rawMTU = node.mtu.flatMap { $0 > 0 ? $0 : nil } ?? 1280
            let effectiveMTU = node.isCloudflareWARPNode ? 1280 : max(1280, min(1500, rawMTU))
            var wgSettings: [String: Any] = [
                "noKernelTun": true,
                "secretKey": node.privateKey ?? "",
                "address": addresses,
                "mtu": effectiveMTU,
                "peers": [peer],
                "remoteDNS": networkHasIPv4 ? ["1.1.1.1", "8.8.8.8"] : ["2606:4700:4700::1111", "2001:4860:4860::8888"],
            ]
            if let reserved = node.reserved, reserved.count == 3, reserved.allSatisfy({ (0...255).contains($0) }) {
                wgSettings["reserved"] = reserved
            }

            var wgSockopt: [String: Any] = [
                "domainStrategy": (!settings.enableIPv6 && networkHasIPv4) ? "ForceIPv4" : "ForceIPv4v6",
            ]
            let resolvedDetour = nonEmpty(detour)
            if let resolvedDetour {
                wgSockopt["dialerProxy"] = resolvedDetour
            }
            var wgStream: [String: Any] = [
                "sockopt": wgSockopt,
            ]
            if resolvedDetour == nil, let noiseMask = buildUDPNoiseMask(from: settings.antiDPI) {
                wgStream["finalmask"] = ["udp": [noiseMask]]
            }
            return [
                "tag": tag,
                "protocol": "wireguard",
                "settings": wgSettings,
                "streamSettings": wgStream,
            ]

        case .socks:
            var protoSettings: [String: Any] = [
                "address": cleanHost(node.server),
                "port": node.port,
                "level": activeLevel,
            ]
            if let user = nonEmpty(node.username) {
                protoSettings["user"] = user
            }
            if let pass = nonEmpty(node.password) {
                protoSettings["pass"] = pass
            }
            var outbound: [String: Any] = [
                "tag": tag,
                "protocol": "socks",
                "settings": protoSettings,
            ]
            var stream: [String: Any] = [:]
            if let fragMask = buildTCPFragmentMask(from: settings.antiDPI) {
                stream["finalmask"] = ["tcp": [fragMask]]
            }
            if let sockopt = buildSockopt(detour: detour, settings: settings, supportsTCPKeepAlive: true) {
                stream["sockopt"] = sockopt
            }
            if !stream.isEmpty {
                outbound["streamSettings"] = stream
            }
            return outbound

        case .http:
            var protoSettings: [String: Any] = [
                "address": cleanHost(node.server),
                "port": node.port,
                "level": activeLevel,
            ]
            if let user = nonEmpty(node.username) {
                protoSettings["user"] = user
            }
            if let pass = nonEmpty(node.password) {
                protoSettings["pass"] = pass
            }
            var outbound: [String: Any] = [
                "tag": tag,
                "protocol": "http",
                "settings": protoSettings,
            ]
            var stream: [String: Any] = [:]
            if let tls = node.tls, tls.enabled {
                stream["network"] = "raw"
                stream["security"] = "tls"
                stream["tlsSettings"] = buildTLSSettings(
                    tls,
                    defaultServerName: cleanHost(node.server),
                    transportType: .tcp,
                    enforceTLS12Minimum: settings.enforceTLS12Minimum,
                    useSystemCA: node.useSystemCA ?? false
                )
            }
            if let fragMask = buildTCPFragmentMask(from: settings.antiDPI) {
                stream["finalmask"] = ["tcp": [fragMask]]
            }
            if let sockopt = buildSockopt(detour: detour, settings: settings, supportsTCPKeepAlive: true) {
                stream["sockopt"] = sockopt
            }
            if !stream.isEmpty {
                outbound["streamSettings"] = stream
            }
            return outbound

        case .tuic, .anytls, .shadowtls, .ssh, .naive, .tailscale:
            // Unsupported legacy / sing-box-only protocols are filtered out before buildOutbound is called.
            return [
                "tag": tag,
                "protocol": "freedom",
                "settings": [
                    "firewall": [["action": "block", "delay": "0", "logLevel": "none"]],
                ],
            ]
        }
    }

    // MARK: - Stream, Transport & TLS Builders

    internal static func buildStreamSettings(
        node: VPNNode,
        fallbackHost: String?,
        detour: String?,
        settings: VPNSettings,
        supportsTCPKeepAlive: Bool
    ) -> [String: Any] {
        var stream: [String: Any] = [:]
        var finalmask: [String: Any] = [:]
        let transportType = node.transport?.type ?? .tcp

        switch transportType {
        case .tcp, .http:
            stream["network"] = "raw"
            if let transport = node.transport,
               transport.tcpHeaderType?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "http"
            {
                let path = nonEmpty(transport.path) ?? "/"
                var request: [String: Any] = [
                    "path": [path],
                ]
                if let host = nonEmpty(transport.host) ?? fallbackHost {
                    request["headers"] = [
                        "Host": [host],
                    ]
                }
                stream["rawSettings"] = [
                    "header": [
                        "type": "http",
                        "request": request,
                    ] as [String: Any],
                ]
            }

        case .xhttp:
            stream["network"] = "xhttp"
            let transport = node.transport
            var xhttp: [String: Any] = [
                "path": nonEmpty(transport?.path) ?? "/",
                "mode": nonEmpty(transport?.xhttpMode) ?? "auto",
            ]
            if let host = nonEmpty(transport?.host) ?? fallbackHost {
                xhttp["host"] = host
            }
            if let extraRaw = nonEmpty(transport?.xhttpExtra),
               let extraData = extraRaw.data(using: .utf8),
               let extraObj = (try? JSONSerialization.jsonObject(with: extraData)) as? [String: Any],
               let sanitizedExtra = sanitizeTLSAndTransportTree(extraObj) as? [String: Any],
               !sanitizedExtra.isEmpty
            {
                xhttp["extra"] = sanitizedExtra
                if let ds = sanitizedExtra["downloadSettings"] as? [String: Any], !ds.isEmpty {
                    xhttp["mode"] = "auto"
                }
            }
            stream["xhttpSettings"] = xhttp
            if node.xhttpDisableChromeParrot == true {
                finalmask["quicParams"] = ["disableChromeParrot": true]
            }

        case .ws:
            stream["network"] = "ws"
            let transport = node.transport
            let rawPath = nonEmpty(transport?.path) ?? "/"
            let finalPath: String
            if let ed = node.effectiveWSEarlyData, ed > 0, !rawPath.contains("ed=") {
                finalPath = rawPath + (rawPath.contains("?") ? "&" : "?") + "ed=\(ed)"
            } else {
                finalPath = rawPath
            }
            var ws: [String: Any] = [
                "path": finalPath,
            ]
            // Xray v26: NEVER emit Host inside wsSettings.headers; always emit top-level host.
            let rawHeaders = transport?.headers ?? [:]
            let headerHost = rawHeaders.first(where: { $0.key.caseInsensitiveCompare("Host") == .orderedSame })?.value
            if let host = nonEmpty(transport?.host) ?? nonEmpty(headerHost) ?? fallbackHost {
                ws["host"] = host
            }
            let filteredHeaders = rawHeaders.filter { $0.key.caseInsensitiveCompare("Host") != .orderedSame }
            if !filteredHeaders.isEmpty {
                ws["headers"] = filteredHeaders
            }
            stream["wsSettings"] = ws

        case .httpupgrade:
            stream["network"] = "httpupgrade"
            let transport = node.transport
            var hu: [String: Any] = [
                "path": nonEmpty(transport?.path) ?? "/",
            ]
            // Xray v26: Host inside httpupgradeSettings.headers is an error; always emit top-level host.
            let rawHeaders = transport?.headers ?? [:]
            let headerHost = rawHeaders.first(where: { $0.key.caseInsensitiveCompare("Host") == .orderedSame })?.value
            if let host = nonEmpty(transport?.host) ?? nonEmpty(headerHost) ?? fallbackHost {
                hu["host"] = host
            }
            let filteredHeaders = rawHeaders.filter { $0.key.caseInsensitiveCompare("Host") != .orderedSame }
            if !filteredHeaders.isEmpty {
                hu["headers"] = filteredHeaders
            }
            stream["httpupgradeSettings"] = hu

        case .grpc:
            stream["network"] = "grpc"
            var grpc: [String: Any] = [
                "serviceName": (node.transport?.serviceName ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            ]
            if let authority = nonEmpty(node.transport?.host) {
                grpc["authority"] = authority
            }
            stream["grpcSettings"] = grpc

        case .kcp:
            stream["network"] = "kcp"
            stream["kcpSettings"] = [
                "mtu": 1350,
                "tti": 20,
                "uplinkCapacity": 12,
                "downlinkCapacity": 100,
            ] as [String: Any]

            let seed = nonEmpty(node.transport?.kcpSeed)
            let normalizedHeader = normalizeKCPHeaderType(node.transport?.kcpHeaderType)
            var udpMasks: [[String: Any]] = []
            if let seed {
                udpMasks.append([
                    "type": "mkcp-legacy",
                    "settings": ["value": seed],
                ])
            }
            if let normalizedHeader {
                if seed == nil {
                    udpMasks.append(["type": "mkcp-legacy"])
                }
                udpMasks.append([
                    "type": "mkcp-legacy",
                    "settings": ["header": normalizedHeader],
                ])
            }
            if let noiseMask = buildUDPNoiseMask(from: settings.antiDPI) {
                udpMasks.append(noiseMask)
            }
            if !udpMasks.isEmpty {
                finalmask["udp"] = udpMasks
            }
        }

        // Anti-DPI TCP fragment finalmask (TCP-based transports only; never on UDP mKCP)
        if transportType != .kcp, let fragMask = buildTCPFragmentMask(from: settings.antiDPI) {
            finalmask["tcp"] = [fragMask]
        }

        if !finalmask.isEmpty {
            stream["finalmask"] = finalmask
        }

        // Security: REALITY / TLS / none
        if let tls = node.tls, tls.enabled {
            let realitySupportedTransport = transportType == .tcp || transportType == .xhttp || transportType == .grpc
            if let pbk = nonEmpty(tls.realityPublicKey), realitySupportedTransport {
                stream["security"] = "reality"
                let resolvedServerName: String
                if let sni = nonEmpty(cleanHost(tls.serverName ?? "")), !isIPAddress(sni) {
                    resolvedServerName = sni
                } else if let host = nonEmpty(cleanHost(node.server)), !isIPAddress(host) {
                    resolvedServerName = host
                } else {
                    resolvedServerName = ""
                }
                var reality: [String: Any] = [
                    "serverName": resolvedServerName,
                    "fingerprint": normalizeUTLSFingerprint(tls.fingerprint ?? "chrome"),
                    "publicKey": pbk,
                    "shortId": (tls.realityShortId ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
                ]
                if let spx = nonEmpty(tls.realitySpiderX) {
                    reality["spiderX"] = spx
                }
                if let pqv = nonEmpty(tls.realityMldsa65Verify) {
                    reality["mldsa65Verify"] = pqv
                }
                stream["realitySettings"] = reality
            } else {
                stream["security"] = "tls"
                stream["tlsSettings"] = buildTLSSettings(
                    tls,
                    defaultServerName: cleanHost(node.server),
                    transportType: transportType,
                    enforceTLS12Minimum: settings.enforceTLS12Minimum,
                    useSystemCA: node.useSystemCA ?? false
                )
            }
        } else {
            stream["security"] = "none"
        }

        if let sockopt = buildSockopt(
            detour: detour,
            settings: settings,
            supportsTCPKeepAlive: supportsTCPKeepAlive
        ) {
            stream["sockopt"] = sockopt
        }

        return stream
    }

    /// Builds Xray v26.12.22 `tlsSettings`. NEVER emits removed `allowInsecure: true`.
    /// Emits `minVersion: "1.2"` when `enforceTLS12Minimum` is enabled (NEVER on `realitySettings`).
    internal static func buildTLSSettings(
        _ config: VPNTLSConfig,
        defaultServerName: String,
        transportType: VPNTransportType?,
        enforceTLS12Minimum: Bool = true,
        useSystemCA: Bool = false
    ) -> [String: Any] {
        var tls: [String: Any] = [:]
        if let sni = nonEmpty(config.serverName) {
            tls["serverName"] = sni
        } else if !defaultServerName.isEmpty, !isIPAddress(defaultServerName) {
            tls["serverName"] = defaultServerName
        }

        if enforceTLS12Minimum {
            tls["minVersion"] = "1.2"
        }

        if useSystemCA {
            tls["useSystemCA"] = true
        }

        if let fp = nonEmpty(config.fingerprint) {
            tls["fingerprint"] = normalizeUTLSFingerprint(fp)
        }

        var alpn = config.alpn
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if transportType == .ws || transportType == .httpupgrade {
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

        if let pcs = nonEmpty(config.pinnedPeerCertSha256) {
            tls["pinnedPeerCertSha256"] = pcs
        }
        if let vcn = nonEmpty(config.verifyPeerCertByName) {
            tls["verifyPeerCertByName"] = vcn
        }
        if let echConfigList = nonEmpty(config.echConfigList) {
            tls["echConfigList"] = echConfigList
        }
        if let echForceQuery = nonEmpty(config.echForceQuery) {
            tls["echForceQuery"] = echForceQuery
        }

        return tls
    }

    /// Builds Xray v26.12.22 0-warning `finalmask.tcp` TLS ClientHello / TCP packet fragment entry.
    internal static func buildTCPFragmentMask(from antiDPI: AntiDPIConfig) -> [String: Any]? {
        guard antiDPI.fragmentEnabled else { return nil }
        let rawPackets = nonEmpty(antiDPI.fragmentPackets) ?? "tlshello"
        let packets: String
        if rawPackets.lowercased() == "tlshello" || isValidPositiveRangeString(rawPackets, allowZeroMin: false) {
            packets = rawPackets
        } else {
            packets = "tlshello"
        }
        let rawLength = nonEmpty(antiDPI.fragmentLength) ?? "100-200"
        let length = isValidPositiveRangeString(rawLength, allowZeroMin: false) ? rawLength : "100-200"
        let rawDelay = nonEmpty(antiDPI.fragmentDelay) ?? "1-5"
        let delay = isValidPositiveRangeString(rawDelay, allowZeroMin: true) ? rawDelay : "1-5"
        return [
            "type": "fragment",
            "settings": [
                "packets": packets,
                "length": length,
                "delay": delay,
            ] as [String: Any],
        ]
    }

    /// Builds Xray v26.12.22 0-warning `finalmask.udp` noise entry for WireGuard, Hysteria2, and mKCP.
    internal static func buildUDPNoiseMask(from antiDPI: AntiDPIConfig) -> [String: Any]? {
        guard antiDPI.udpNoiseEnabled else { return nil }
        let rawRand = nonEmpty(antiDPI.udpNoiseRand) ?? "10-20"
        let rand = isValidPositiveRangeString(rawRand, allowZeroMin: false) ? rawRand : "10-20"
        let rawDelay = nonEmpty(antiDPI.udpNoiseDelay) ?? "10-16"
        let delay = isValidPositiveRangeString(rawDelay, allowZeroMin: true) ? rawDelay : "10-16"
        return [
            "type": "noise",
            "settings": [
                "noise": [
                    [
                        "rand": rand,
                        "delay": delay,
                    ] as [String: Any],
                ],
            ] as [String: Any],
        ]
    }

    private static func isValidPositiveRangeString(_ raw: String, allowZeroMin: Bool) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let parts = trimmed.split(separator: "-", omittingEmptySubsequences: false)
        if parts.count == 1, let v = Int(parts[0]) {
            return allowZeroMin ? v >= 0 : v > 0
        }
        if parts.count == 2, let lo = Int(parts[0]), let hi = Int(parts[1]) {
            let minBound = allowZeroMin ? 0 : 1
            return lo >= minBound && hi >= lo
        }
        return false
    }

    internal static func buildSockopt(
        detour: String?,
        settings: VPNSettings,
        supportsTCPKeepAlive: Bool
    ) -> [String: Any]? {
        var sockopt: [String: Any] = [:]
        if let detour = nonEmpty(detour) {
            sockopt["dialerProxy"] = detour
            return sockopt
        }
        if supportsTCPKeepAlive {
            sockopt["tcpKeepAliveIdle"] = 60
            sockopt["tcpKeepAliveInterval"] = 15
            sockopt["tcpNoDelay"] = true
            if settings.enableTCPFastOpen {
                sockopt["tcpFastOpen"] = true
            }
        }
        return sockopt.isEmpty ? nil : sockopt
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

    internal static func normalizeKCPHeaderType(_ raw: String?) -> String? {
        guard let lower = nonEmpty(raw)?.lowercased() else { return nil }
        let mapped = (lower == "wechat-video") ? "wechat" : lower
        let allowed: Set<String> = ["dns", "dtls", "srtp", "utp", "wechat", "wireguard"]
        return allowed.contains(mapped) ? mapped : nil
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}
