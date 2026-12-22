import Foundation

public enum Base64Helper {
    public static func decodeData(_ input: String) -> Data? {
        let stripped = input
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        guard !stripped.isEmpty else { return nil }

        // Handle URL-safe Base64 variants and missing padding
        var normalized = stripped
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")

        let remainder = normalized.count % 4
        if remainder != 0 {
            normalized.append(String(repeating: "=", count: 4 - remainder))
        }
        return Data(base64Encoded: normalized, options: [.ignoreUnknownCharacters])
    }

    public static func decodeString(_ input: String) -> String? {
        guard let data = decodeData(input) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public static func looksLikeBase64Payload(_ input: String) -> Bool {
        let cleaned = input.components(separatedBy: .whitespacesAndNewlines).joined()
        guard cleaned.count >= 16, !cleaned.contains("://") else { return false }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
        guard cleaned.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return false }
        guard let decoded = decodeString(cleaned) else { return false }
        return decoded.contains("://")
    }
}

public enum URIProtocolParsers {
    public static func parseNode(from rawURI: String, subscriptionID: UUID? = nil) -> VPNNode? {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let lower = trimmed.lowercased()
        if lower.hasPrefix("vless://") {
            return parseVLESS(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("vmess://") {
            return parseVMess(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("trojan://") {
            return parseTrojan(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("ss://") {
            return parseShadowsocks(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("hy2://") || lower.hasPrefix("hysteria2://") {
            return parseHysteria2(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("wg://") || lower.hasPrefix("wireguard://") {
            return parseWireGuardURI(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("tuic://") {
            return parseTUIC(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("anytls://") {
            return parseAnyTLS(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("shadowtls://") {
            return parseShadowTLS(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("socks://") || lower.hasPrefix("socks5://") {
            return parseSocks(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            return parseHTTPProxy(trimmed, subscriptionID: subscriptionID)
        }
        return nil
    }

    public static func parseWireGuardConf(_ text: String, fallbackName: String = "WireGuard", subscriptionID: UUID? = nil) -> [VPNNode] {
        var privateKey: String?
        var addresses: [String] = []
        var mtu: Int?
        var peers: [[String: String]] = []

        enum Section {
            case none
            case interface
            case peer
        }
        var section: Section = .none
        var currentPeer: [String: String] = [:]

        func flushPeer() {
            if !currentPeer.isEmpty {
                peers.append(currentPeer)
                currentPeer = [:]
            }
        }

        for rawLine in text.components(separatedBy: .newlines) {
            var line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if let hashIdx = line.firstIndex(of: "#") {
                line = String(line[..<hashIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if let semiIdx = line.firstIndex(of: ";") {
                line = String(line[..<semiIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            guard !line.isEmpty else { continue }

            let lower = line.lowercased()
            if lower == "[interface]" {
                flushPeer()
                section = .interface
                continue
            } else if lower == "[peer]" {
                flushPeer()
                section = .peer
                continue
            }

            let parts = line.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let val = parts[1].trimmingCharacters(in: .whitespacesAndNewlines)

            switch section {
            case .interface:
                switch key {
                case "privatekey":
                    privateKey = val
                case "address":
                    addresses.append(contentsOf: val.split(separator: ",").map {
                        $0.trimmingCharacters(in: .whitespacesAndNewlines)
                    }.filter { !$0.isEmpty })
                case "mtu":
                    mtu = Int(val)
                default:
                    break
                }
            case .peer:
                currentPeer[key] = val
            case .none:
                break
            }
        }
        flushPeer()

        guard let privateKey, !privateKey.isEmpty, !peers.isEmpty else { return [] }
        let normalizedAddrs = addresses.map { normalizeCIDR($0) }
        let localAddrs = normalizedAddrs.isEmpty ? ["10.0.0.2/32"] : normalizedAddrs

        var nodes: [VPNNode] = []
        for (index, peer) in peers.enumerated() {
            guard let pubKey = peer["publickey"], !pubKey.isEmpty,
                  let endpoint = peer["endpoint"],
                  let (host, port) = splitHostPort(endpoint)
            else {
                continue
            }
            let psk = nonEmpty(peer["presharedkey"])
            let allowed = peer["allowedips"]?.split(separator: ",").map {
                $0.trimmingCharacters(in: .whitespacesAndNewlines)
            }.filter { !$0.isEmpty }
            let reserved = parseReserved(peer["reserved"])
            let name = peers.count == 1 ? fallbackName : "\(fallbackName) #\(index + 1)"

            nodes.append(VPNNode(
                name: name,
                protocol: .wireguard,
                server: host,
                port: port,
                privateKey: privateKey,
                publicKey: pubKey,
                preSharedKey: psk,
                localAddresses: localAddrs,
                mtu: mtu ?? 1420,
                reserved: reserved,
                allowedIPs: (allowed?.isEmpty == false) ? allowed : ["0.0.0.0/0", "::/0"],
                subscriptionID: subscriptionID,
                originalURI: text
            ))
        }
        return nodes
    }

    // MARK: - VLESS

    private static func parseVLESS(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let uuid = nonEmpty(components.user),
              let host = nonEmpty(components.host),
              let port = validatedPort(components.port)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? "VLESS \(host)"
        let security = params["security"]?.lowercased() ?? "none"
        let realityPubKey = nonEmpty(params["pbk"])
        let tlsEnabled = security == "tls" || security == "reality" || realityPubKey != nil
        let tls = tlsEnabled ? VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? nonEmpty(params["peer"]) ?? nonEmpty(params["host"]) ?? host,
            insecure: parseBool(params["allowinsecure"] ?? params["insecure"]),
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"]),
            realityPublicKey: realityPubKey,
            realityShortId: nonEmpty(params["sid"])
        ) : nil

        let transport = parseTransport(
            typeString: params["type"] ?? "tcp",
            path: params["path"],
            host: params["host"],
            serviceName: params["servicename"],
            headerType: params["headertype"],
            sniFallback: params["sni"]
        )

        return VPNNode(
            name: name,
            protocol: .vless,
            server: cleanIPv6Host(host),
            port: port,
            uuid: uuid,
            flow: nonEmpty(params["flow"]),
            packetEncoding: nonEmpty(params["packetencoding"]),
            transport: transport,
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - VMess (V2RayN JSON + URI fallback)

    private static func parseVMess(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        let body = String(uri.dropFirst("vmess://".count)).trimmingCharacters(in: .whitespacesAndNewlines)

        // Check V2RayN Base64 JSON format first
        let payloadWithoutFragment = body.split(separator: "#", maxSplits: 1).first.map(String.init) ?? body
        if let jsonData = Base64Helper.decodeData(payloadWithoutFragment),
           let dict = (try? JSONSerialization.jsonObject(with: jsonData)) as? [String: Any],
           let host = nonEmpty(stringValue(dict["add"])),
           let port = validatedPort(intValue(dict["port"])),
           let uuid = nonEmpty(stringValue(dict["id"]))
        {
            let name = nonEmpty(stringValue(dict["ps"])) ?? "VMess \(host)"
            let alterId = intValue(dict["aid"]) ?? 0
            let security = nonEmpty(stringValue(dict["scy"])) ?? "auto"
            let tlsFlag = stringValue(dict["tls"])?.lowercased() ?? ""
            let tlsEnabled = tlsFlag == "tls" || tlsFlag == "1" || tlsFlag == "true"
            let sni = nonEmpty(stringValue(dict["sni"])) ?? nonEmpty(stringValue(dict["host"])) ?? host
            let tls = tlsEnabled ? VPNTLSConfig(
                enabled: true,
                serverName: sni,
                insecure: parseBool(stringValue(dict["allowInsecure"]) ?? stringValue(dict["insecure"])),
                alpn: parseCSV(stringValue(dict["alpn"])),
                fingerprint: nonEmpty(stringValue(dict["fp"]))
            ) : nil

            let net = stringValue(dict["net"]) ?? "tcp"
            let transport = parseTransport(
                typeString: net,
                path: stringValue(dict["path"]),
                host: stringValue(dict["host"]),
                serviceName: stringValue(dict["path"]),
                headerType: stringValue(dict["type"]),
                sniFallback: nonEmpty(stringValue(dict["sni"]))
            )

            return VPNNode(
                name: name,
                protocol: .vmess,
                server: cleanIPv6Host(host),
                port: port,
                uuid: uuid,
                security: security,
                alterId: alterId,
                transport: transport,
                tls: tls,
                subscriptionID: subscriptionID,
                originalURI: uri
            )
        }

        // Standard URI fallback: vmess://uuid@host:port?...#name
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let uuid = nonEmpty(components.user),
              let host = nonEmpty(components.host),
              let port = validatedPort(components.port)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? "VMess \(host)"
        let security = params["security"]?.lowercased() ?? ""
        let tlsEnabled = security == "tls" || parseBool(params["tls"])
        let tls = tlsEnabled ? VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? nonEmpty(params["host"]) ?? host,
            insecure: parseBool(params["allowinsecure"] ?? params["insecure"]),
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"])
        ) : nil
        let transport = parseTransport(
            typeString: params["type"] ?? params["net"] ?? "tcp",
            path: params["path"],
            host: params["host"],
            serviceName: params["servicename"],
            headerType: params["headertype"],
            sniFallback: params["sni"]
        )

        return VPNNode(
            name: name,
            protocol: .vmess,
            server: cleanIPv6Host(host),
            port: port,
            uuid: uuid,
            security: nonEmpty(params["encryption"]) ?? "auto",
            alterId: Int(params["aid"] ?? "0") ?? 0,
            transport: transport,
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - Trojan

    private static func parseTrojan(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let password = nonEmpty(components.user?.removingPercentEncoding ?? components.user),
              let host = nonEmpty(components.host),
              let port = validatedPort(components.port)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? "Trojan \(host)"
        let sec = params["security"]?.lowercased()
        let tlsEnabled = sec != "none"
        let tls = tlsEnabled ? VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? nonEmpty(params["peer"]) ?? nonEmpty(params["host"]) ?? host,
            insecure: parseBool(params["allowinsecure"] ?? params["insecure"]),
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"]),
            realityPublicKey: nonEmpty(params["pbk"]),
            realityShortId: nonEmpty(params["sid"])
        ) : nil

        let transport = parseTransport(
            typeString: params["type"] ?? "tcp",
            path: params["path"],
            host: params["host"],
            serviceName: params["servicename"],
            headerType: params["headertype"],
            sniFallback: params["sni"]
        )

        return VPNNode(
            name: name,
            protocol: .trojan,
            server: cleanIPv6Host(host),
            port: port,
            password: password,
            transport: transport,
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - Shadowsocks (SIP002 & Legacy)

    private static func parseShadowsocks(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        var rest = String(uri.dropFirst("ss://".count))
        var fragmentName: String?
        if let hashIdx = rest.firstIndex(of: "#") {
            fragmentName = decodedFragment(String(rest[rest.index(after: hashIdx)...]))
            rest = String(rest[..<hashIdx])
        }

        // Strip query params (e.g. ?plugin=...) if present
        if let qIdx = rest.firstIndex(of: "?") {
            rest = String(rest[..<qIdx])
        }

        var method: String?
        var password: String?
        var host: String?
        var port: Int?

        if let atIdx = rest.lastIndex(of: "@") {
            // SIP002: base64(method:password)@host:port or plaintext method:password@host:port
            let userInfoRaw = String(rest[..<atIdx])
            var serverPart = String(rest[rest.index(after: atIdx)...])
            while serverPart.hasSuffix("/") { serverPart.removeLast() }
            guard let (h, p) = splitHostPort(serverPart) else { return nil }
            host = h
            port = p

            let decodedUser = userInfoRaw.removingPercentEncoding ?? userInfoRaw
            let credentials: String
            if let b64 = Base64Helper.decodeString(decodedUser), b64.contains(":") {
                credentials = b64
            } else {
                credentials = decodedUser
            }
            let pair = credentials.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { return nil }
            method = String(pair[0])
            password = String(pair[1])
        } else {
            // Legacy: ss://base64(method:password@host:port)
            guard let decoded = Base64Helper.decodeString(rest),
                  let atIdx = decoded.lastIndex(of: "@")
            else {
                return nil
            }
            let credentials = String(decoded[..<atIdx])
            var serverPart = String(decoded[decoded.index(after: atIdx)...])
            while serverPart.hasSuffix("/") { serverPart.removeLast() }
            guard let (h, p) = splitHostPort(serverPart) else { return nil }
            let pair = credentials.split(separator: ":", maxSplits: 1)
            guard pair.count == 2 else { return nil }
            method = String(pair[0])
            password = String(pair[1])
            host = h
            port = p
        }

        guard let finalHost = nonEmpty(host),
              let finalPort = validatedPort(port),
              let finalMethod = nonEmpty(method),
              let finalPassword = password
        else {
            return nil
        }

        return VPNNode(
            name: fragmentName ?? "SS \(finalHost)",
            protocol: .shadowsocks,
            server: cleanIPv6Host(finalHost),
            port: finalPort,
            password: finalPassword,
            method: finalMethod,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - Hysteria2

    private static func parseHysteria2(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        let normalizedURI = uri.lowercased().hasPrefix("hy2://")
            ? "hysteria2://" + uri.dropFirst("hy2://".count)
            : uri
        guard let (components, fragmentName) = splitFragmentAndParseComponents(normalizedURI),
              let host = nonEmpty(components.host),
              let port = validatedPort(components.port ?? 443)
        else {
            return nil
        }

        let password: String
        if let user = components.user, !user.isEmpty {
            if let pass = components.password, !pass.isEmpty {
                password = "\(user.removingPercentEncoding ?? user):\(pass.removingPercentEncoding ?? pass)"
            } else {
                password = user.removingPercentEncoding ?? user
            }
        } else {
            password = ""
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? "Hysteria2 \(host)"
        let tls = VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? host,
            insecure: parseBool(params["insecure"] ?? params["allowinsecure"]),
            alpn: parseCSV(params["alpn"])
        )

        let obfsType = nonEmpty(params["obfs"])?.lowercased()
        let obfsPassword = nonEmpty(params["obfs-password"] ?? params["obfs_password"])

        return VPNNode(
            name: name,
            protocol: .hysteria2,
            server: cleanIPv6Host(host),
            port: port,
            password: password,
            obfsType: obfsType == "none" ? nil : obfsType,
            obfsPassword: obfsPassword,
            upMbps: parseMbps(params["upmbps"] ?? params["up"]),
            downMbps: parseMbps(params["downmbps"] ?? params["down"]),
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - WireGuard URI

    private static func parseWireGuardURI(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let host = nonEmpty(components.host),
              let port = validatedPort(components.port),
              let privateKey = nonEmpty(components.user?.removingPercentEncoding ?? components.user)
        else {
            return nil
        }

        let params = queryDictionary(components)
        guard let publicKey = nonEmpty(params["publickey"]) else { return nil }
        let name = fragmentName ?? "WireGuard \(host)"
        let localAddrs = parseCSV(params["address"]).map { normalizeCIDR($0) }
        let mtu = params["mtu"].flatMap(Int.init) ?? 1420
        let reserved = parseReserved(params["reserved"])

        return VPNNode(
            name: name,
            protocol: .wireguard,
            server: cleanIPv6Host(host),
            port: port,
            privateKey: privateKey,
            publicKey: publicKey,
            preSharedKey: nonEmpty(params["presharedkey"]),
            localAddresses: localAddrs.isEmpty ? ["10.0.0.2/32"] : localAddrs,
            mtu: mtu,
            reserved: reserved,
            allowedIPs: ["0.0.0.0/0", "::/0"],
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - TUIC v5

    private static func parseTUIC(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let host = nonEmpty(components.host),
              let port = validatedPort(components.port ?? 443),
              let uuid = nonEmpty(components.user?.removingPercentEncoding ?? components.user)
        else {
            return nil
        }

        let password = components.password.map { $0.removingPercentEncoding ?? $0 } ?? ""
        let params = queryDictionary(components)
        let name = fragmentName ?? "TUIC \(host)"
        let alpn = parseCSV(params["alpn"])
        let tls = VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? host,
            insecure: parseBool(params["allow_insecure"] ?? params["allowinsecure"] ?? params["insecure"]),
            alpn: alpn.isEmpty ? ["h3"] : alpn
        )

        return VPNNode(
            name: name,
            protocol: .tuic,
            server: cleanIPv6Host(host),
            port: port,
            uuid: uuid,
            password: password,
            congestionControl: nonEmpty(params["congestion_control"] ?? params["congestion-control"]) ?? "bbr",
            udpRelayMode: nonEmpty(params["udp_relay_mode"] ?? params["udp-relay-mode"]) ?? "native",
            zeroRTTHandshake: parseBool(params["zero_rtt_handshake"] ?? params["reduce_rtt"]),
            heartbeat: nonEmpty(params["heartbeat"]),
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - AnyTLS

    private static func parseAnyTLS(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let host = nonEmpty(components.host),
              let port = validatedPort(components.port ?? 443),
              let password = nonEmpty(components.user?.removingPercentEncoding ?? components.user)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? "AnyTLS \(host)"
        let tls = VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? host,
            insecure: parseBool(params["insecure"] ?? params["allowinsecure"]),
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"])
        )

        return VPNNode(
            name: name,
            protocol: .anytls,
            server: cleanIPv6Host(host),
            port: port,
            password: password,
            idleSessionCheckInterval: nonEmpty(params["idle_session_check_interval"]),
            idleSessionTimeout: nonEmpty(params["idle_session_timeout"]),
            minIdleSession: params["min_idle_session"].flatMap(Int.init),
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - ShadowTLS

    private static func parseShadowTLS(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let host = nonEmpty(components.host),
              let port = validatedPort(components.port ?? 443)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let rawVersion = params["version"].flatMap(Int.init) ?? 3
        let version = max(1, min(3, rawVersion))
        let password = nonEmpty(components.user?.removingPercentEncoding ?? components.user) ?? nonEmpty(params["password"])
        let tls = VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? nonEmpty(params["peer"]) ?? host,
            insecure: parseBool(params["insecure"] ?? params["allowinsecure"]),
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"])
        )

        return VPNNode(
            name: fragmentName ?? "ShadowTLS \(host)",
            protocol: .shadowtls,
            server: cleanIPv6Host(host),
            port: port,
            password: password,
            shadowTLSVersion: version,
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - SOCKS5

    private static func parseSocks(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        let normalizedURI: String
        if uri.lowercased().hasPrefix("socks5://") {
            normalizedURI = uri
        } else if uri.lowercased().hasPrefix("socks://") {
            normalizedURI = "socks5://" + uri.dropFirst("socks://".count)
        } else {
            normalizedURI = uri
        }
        guard let (components, fragmentName) = splitFragmentAndParseComponents(normalizedURI),
              let host = nonEmpty(components.host),
              let port = validatedPort(components.port)
        else {
            return nil
        }

        var username: String?
        var password: String?
        if let rawUser = nonEmpty(components.user?.removingPercentEncoding ?? components.user) {
            if let rawPass = components.password {
                username = rawUser
                password = rawPass.removingPercentEncoding ?? rawPass
            } else if let decoded = Base64Helper.decodeString(rawUser), decoded.contains(":") {
                let parts = decoded.split(separator: ":", maxSplits: 1)
                username = nonEmpty(String(parts[0]))
                password = parts.count > 1 ? String(parts[1]) : nil
            } else {
                username = rawUser
            }
        }

        return VPNNode(
            name: fragmentName ?? "SOCKS5 \(host)",
            protocol: .socks,
            server: cleanIPv6Host(host),
            port: port,
            password: password,
            username: username,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - HTTP / HTTPS Proxy

    private static func parseHTTPProxy(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let host = nonEmpty(components.host)
        else {
            return nil
        }
        // Require explicit credentials or #fragment so bare subscription URLs are never misparsed as HTTP proxies.
        let hasUser = nonEmpty(components.user) != nil
        let hasFragment = fragmentName != nil
        guard hasUser || hasFragment else {
            return nil
        }
        let isTLS = components.scheme?.lowercased() == "https"
        guard let port = validatedPort(components.port ?? (isTLS ? 443 : 80)) else {
            return nil
        }

        let username = nonEmpty(components.user?.removingPercentEncoding ?? components.user)
        let password = components.password.map { $0.removingPercentEncoding ?? $0 }
        let tls = isTLS ? VPNTLSConfig(enabled: true, serverName: host) : nil

        return VPNNode(
            name: fragmentName ?? "HTTP \(host)",
            protocol: .http,
            server: cleanIPv6Host(host),
            port: port,
            password: password,
            username: username,
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - Shared Helpers

    public static func extractWebSocketEarlyData(from rawPath: String?) -> (path: String, maxEarlyData: Int?, headerName: String?) {
        let decoded = (rawPath?.removingPercentEncoding ?? rawPath)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? "/"
        guard !decoded.isEmpty else {
            return ("/", nil, nil)
        }

        let pathPartRaw: String
        let queryPartRaw: String?
        if let qIdx = decoded.firstIndex(of: "?") {
            pathPartRaw = String(decoded[..<qIdx])
            queryPartRaw = String(decoded[decoded.index(after: qIdx)...])
        } else {
            pathPartRaw = decoded
            queryPartRaw = nil
        }

        var pathPart = pathPartRaw.isEmpty ? "/" : pathPartRaw
        if !pathPart.hasPrefix("/") {
            pathPart = "/" + pathPart
        }

        guard let queryPartRaw, !queryPartRaw.isEmpty else {
            return (pathPart, nil, nil)
        }

        var maxEarlyData: Int?
        var remainingPairs: [String] = []
        for pair in queryPartRaw.split(separator: "&", omittingEmptySubsequences: true) {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let key = String(parts[0])
            let val = parts.count > 1 ? String(parts[1]) : ""
            if key.lowercased() == "ed", let parsed = Int(val), parsed > 0 {
                maxEarlyData = parsed
            } else {
                remainingPairs.append(String(pair))
            }
        }

        let cleanPath = remainingPairs.isEmpty
            ? pathPart
            : "\(pathPart)?\(remainingPairs.joined(separator: "&"))"
        return (cleanPath, maxEarlyData, maxEarlyData != nil ? "Sec-WebSocket-Protocol" : nil)
    }

    private static func parseTransport(
        typeString: String,
        path: String?,
        host: String?,
        serviceName: String?,
        headerType: String? = nil,
        sniFallback: String? = nil
    ) -> VPNTransportConfig? {
        let lower = typeString.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let resolvedHost = nonEmpty(host) ?? nonEmpty(sniFallback)
        switch lower {
        case "", "tcp", "raw", "none":
            if headerType?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "http" {
                return VPNTransportConfig(
                    type: .http,
                    path: nonEmpty(path?.removingPercentEncoding ?? path) ?? "/",
                    host: resolvedHost
                )
            }
            return nil
        case "ws", "websocket":
            let extracted = extractWebSocketEarlyData(from: path)
            return VPNTransportConfig(
                type: .ws,
                path: extracted.path,
                host: resolvedHost,
                maxEarlyData: extracted.maxEarlyData,
                earlyDataHeaderName: extracted.headerName
            )
        case "grpc":
            return VPNTransportConfig(
                type: .grpc,
                serviceName: nonEmpty(serviceName) ?? nonEmpty(path) ?? ""
            )
        case "http", "h2":
            return VPNTransportConfig(
                type: .http,
                path: nonEmpty(path?.removingPercentEncoding ?? path) ?? "/",
                host: resolvedHost
            )
        case "httpupgrade":
            return VPNTransportConfig(
                type: .httpupgrade,
                path: nonEmpty(path?.removingPercentEncoding ?? path) ?? "/",
                host: resolvedHost
            )
        default:
            return nil
        }
    }

    private static func queryDictionary(_ components: URLComponents) -> [String: String] {
        var result: [String: String] = [:]
        for item in components.queryItems ?? [] {
            result[item.name.lowercased()] = item.value ?? ""
        }
        return result
    }

    private static func splitFragmentAndParseComponents(_ uri: String) -> (URLComponents, String?)? {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        let basePart: String
        let rawFragment: String?
        if let hashIdx = trimmed.firstIndex(of: "#") {
            basePart = String(trimmed[..<hashIdx])
            let afterHash = trimmed[trimmed.index(after: hashIdx)...]
            rawFragment = afterHash.isEmpty ? nil : String(afterHash)
        } else {
            basePart = trimmed
            rawFragment = nil
        }

        let components = URLComponents(string: basePart)
            ?? URLComponents(string: basePart.replacingOccurrences(of: " ", with: "%20"))
        guard let components else { return nil }
        return (components, decodedFragment(rawFragment))
    }

    private static func normalizeCIDR(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("/") else { return trimmed }
        return trimmed.contains(":") ? "\(trimmed)/128" : "\(trimmed)/32"
    }

    private static func decodedFragment(_ fragment: String?) -> String? {
        guard let fragment = nonEmpty(fragment) else { return nil }
        let replaced = fragment.replacingOccurrences(of: "+", with: " ")
        return nonEmpty(replaced.removingPercentEncoding ?? replaced)
    }

    private static func splitHostPort(_ value: String) -> (String, Int)? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("[") {
            guard let closeIdx = trimmed.firstIndex(of: "]") else { return nil }
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeIdx])
            let afterBracket = trimmed[trimmed.index(after: closeIdx)...]
            guard afterBracket.hasPrefix(":"),
                  let port = validatedPort(Int(afterBracket.dropFirst()))
            else {
                return nil
            }
            return (host, port)
        }
        guard let colonIdx = trimmed.lastIndex(of: ":") else { return nil }
        let host = String(trimmed[..<colonIdx])
        guard !host.isEmpty,
              let port = validatedPort(Int(trimmed[trimmed.index(after: colonIdx)...]))
        else {
            return nil
        }
        return (host, port)
    }

    private static func validatedPort(_ port: Int?) -> Int? {
        guard let port, (1...65535).contains(port) else { return nil }
        return port
    }

    private static func cleanIPv6Host(_ host: String) -> String {
        host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    }

    private static func parseCSV(_ value: String?) -> [String] {
        guard let value = nonEmpty(value) else { return [] }
        return value
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private static func parseBool(_ value: String?) -> Bool {
        guard let value = value?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return false
        }
        return value == "1" || value == "true" || value == "yes"
    }

    private static func parseMbps(_ value: String?) -> Int? {
        guard let raw = nonEmpty(value)?.lowercased() else { return nil }
        let digits = raw.components(separatedBy: CharacterSet.decimalDigits.inverted).joined()
        return Int(digits)
    }

    private static func parseReserved(_ value: String?) -> [Int]? {
        guard let value = nonEmpty(value) else { return nil }
        if value.contains(",") {
            let parts = value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard parts.count == 3 else { return nil }
            let ints = parts.compactMap(Int.init).filter { (0...255).contains($0) }
            return ints.count == 3 ? ints : nil
        }
        if let data = Base64Helper.decodeData(value), data.count == 3 {
            return data.map(Int.init)
        }
        return nil
    }

    private static func stringValue(_ value: Any?) -> String? {
        switch value {
        case let s as String: return s
        case let n as NSNumber: return n.stringValue
        default: return nil
        }
    }

    private static func intValue(_ value: Any?) -> Int? {
        switch value {
        case let i as Int: return i
        case let n as NSNumber: return n.intValue
        case let s as String: return Int(s.trimmingCharacters(in: .whitespacesAndNewlines))
        default: return nil
        }
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}
