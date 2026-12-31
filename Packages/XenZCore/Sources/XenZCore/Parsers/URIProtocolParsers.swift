#if canImport(CoreFoundation)
import CoreFoundation
#endif
import Foundation

public enum Base64Helper {
    public static func decodeData(_ input: String) -> Data? {
        var stripped = input
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        while stripped.hasPrefix("\u{FEFF}") {
            stripped.removeFirst()
        }
        guard !stripped.isEmpty else { return nil }

        // Handle URL-safe Base64 variants and missing padding
        var normalized = stripped
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")

        let remainder = normalized.count % 4
        if remainder == 1 {
            return nil
        } else if remainder != 0 {
            normalized.append(String(repeating: "=", count: 4 - remainder))
        }
        return Data(base64Encoded: normalized, options: [.ignoreUnknownCharacters])
    }

    public static func decodeString(_ input: String) -> String? {
        guard let data = decodeData(input) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public static func looksLikeBase64Payload(_ input: String) -> Bool {
        var cleaned = input.components(separatedBy: .whitespacesAndNewlines).joined()
        while cleaned.hasPrefix("\u{FEFF}") {
            cleaned.removeFirst()
        }
        guard cleaned.count >= 16, !cleaned.contains("://") else { return false }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
        guard cleaned.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return false }
        guard let decoded = decodeString(cleaned) else { return false }
        var decodedTrimmed = decoded.trimmingCharacters(in: .whitespacesAndNewlines)
        while decodedTrimmed.hasPrefix("\u{FEFF}") {
            decodedTrimmed.removeFirst()
        }
        let lower = decodedTrimmed.lowercased()
        if decodedTrimmed.contains("://") {
            return true
        }
        if decodedTrimmed.contains("proxies:") {
            return true
        }
        if lower.contains("[interface]") && lower.contains("[peer]") {
            return true
        }
        if (decodedTrimmed.hasPrefix("{") || decodedTrimmed.hasPrefix("["))
            && (lower.contains("\"outbounds\"") || lower.contains("\"endpoints\"") || lower.contains("\"protocol\""))
        {
            return true
        }
        if lower.contains("#profile-title:") || lower.contains("#subscription-userinfo:") {
            return true
        }
        return false
    }
}

public enum URIProtocolParsers {
    private static let scannableSchemes: [String] = [
        "hysteria2://",
        "wireguard://",
        "shadowtls://",
        "socks5h://",
        "socks4a://",
        "v2rayn://",
        "anytls://",
        "trojan://",
        "socks5://",
        "socks4://",
        "vless://",
        "vmess://",
        "socks://",
        "https://",
        "http://",
        "tuic://",
        "hy2://",
        "ssh://",
        "wg://",
        "ss://",
    ]

    private static let maxPayloadBytes = 5 * 1024 * 1024
    private static let maxURIs = 2000

    public static func extractNodes(from text: String, subscriptionID: UUID? = nil) -> [VPNNode] {
        guard text.utf8.count <= maxPayloadBytes else { return [] }
        return Array(
            extractCandidateURIs(from: text)
                .compactMap { parseNodeDirectly(from: $0, subscriptionID: subscriptionID) }
                .prefix(maxURIs)
        )
    }

    public static func extractCandidateURIs(from text: String) -> [String] {
        guard text.utf8.count <= maxPayloadBytes else { return [] }
        let sanitized = UniversalLinkResolver.sanitizeInput(text)
        guard !sanitized.isEmpty else { return [] }
        var results: [String] = []
        for rawLine in sanitized.components(separatedBy: .newlines) {
            if results.count >= maxURIs { break }
            let line = stripBOM(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            if shouldSkipMetadataOrRoutingLine(line) {
                continue
            }

            let candidates = scanURITokens(in: line)
            for candidate in candidates {
                if results.count >= maxURIs { break }
                let lower = candidate.lowercased()
                if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
                    if looksLikeHTTPProxyURI(candidate) {
                        results.append(candidate)
                    }
                } else {
                    results.append(candidate)
                }
            }
        }
        return results
    }

    public static func parseNode(from rawURI: String, subscriptionID: UUID? = nil) -> VPNNode? {
        let trimmed = UniversalLinkResolver.sanitizeInput(rawURI)
        guard !trimmed.isEmpty, !shouldSkipMetadataOrRoutingLine(trimmed) else { return nil }

        if let direct = parseNodeDirectly(from: trimmed, subscriptionID: subscriptionID) {
            return direct
        }

        // Handle messy single-line pastes with leading/trailing text or emojis
        for candidate in scanURITokens(in: trimmed) {
            if let node = parseNodeDirectly(from: candidate, subscriptionID: subscriptionID) {
                return node
            }
        }
        return nil
    }

    private static func parseNodeDirectly(from rawURI: String, subscriptionID: UUID? = nil) -> VPNNode? {
        let trimmed = UniversalLinkResolver.sanitizeInput(rawURI)
        guard !trimmed.isEmpty, !shouldSkipMetadataOrRoutingLine(trimmed) else { return nil }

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
        } else if lower.hasPrefix("socks://")
            || lower.hasPrefix("socks5://")
            || lower.hasPrefix("socks5h://")
            || lower.hasPrefix("socks4://")
            || lower.hasPrefix("socks4a://")
        {
            return parseSocks(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("ssh://") {
            return parseSSH(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("v2rayn://") {
            return parseV2RayN(trimmed, subscriptionID: subscriptionID)
        } else if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            return parseHTTPProxy(trimmed, subscriptionID: subscriptionID)
        }
        return nil
    }

    public static func parseWireGuardConf(_ text: String, fallbackName: String = "WireGuard", subscriptionID: UUID? = nil) -> [VPNNode] {
        let cleanText = UniversalLinkResolver.sanitizeInput(text)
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

        for rawLine in cleanText.components(separatedBy: .newlines) {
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
                mtu: mtu ?? 1280,
                reserved: reserved,
                allowedIPs: (allowed?.isEmpty == false) ? allowed : ["0.0.0.0/0", "::/0"],
                subscriptionID: subscriptionID,
                originalURI: cleanText
            ))
        }
        return nodes
    }

    // MARK: - VLESS

    private static func parseVLESS(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let uuid = nonEmpty(components.user),
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? "VLESS \(server)"
        let security = params["security"]?.lowercased() ?? "none"
        let realityPubKey = nonEmpty(params["pbk"])
        let pin = extractCertPin(from: params)
        let tlsEnabled = security == "tls" || security == "reality" || realityPubKey != nil
        let insecure = realityPubKey == nil && pin == nil && extractInsecureFlag(from: params)
        let useSystemCA = params["usesystemca"].map { parseBool($0) }
        let disableChromeParrot = parseBool(params["disablechromeparrot"]) ? true : nil
        let tls = tlsEnabled ? VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? nonEmpty(params["peer"]) ?? nonEmpty(params["host"]) ?? server,
            insecure: insecure,
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"]),
            realityPublicKey: realityPubKey,
            realityShortId: nonEmpty(params["sid"]),
            pinnedPeerCertSha256: pin,
            verifyPeerCertByName: extractVerifyCertName(from: params),
            realitySpiderX: nonEmpty(params["spx"] ?? params["spiderx"]),
            realityMldsa65Verify: nonEmpty(params["pqv"] ?? params["mldsa65verify"]),
            echConfigList: extractECHConfigList(from: params),
            echForceQuery: extractECHForceQuery(from: params)
        ) : nil

        let rawEncryption = nonEmpty(params["encryption"])
        let vlessEncryption = (rawEncryption?.lowercased() == "none") ? nil : rawEncryption

        let transport = parseTransport(
            typeString: params["type"] ?? "tcp",
            path: params["path"],
            host: params["host"] ?? params["authority"],
            serviceName: params["servicename"],
            headerType: params["headertype"],
            xhttpMode: params["mode"],
            xhttpExtra: params["extra"],
            kcpSeed: params["seed"],
            sniFallback: params["sni"],
            valuesAlreadyDecoded: true
        )

        return VPNNode(
            name: name,
            protocol: .vless,
            server: server,
            port: port,
            uuid: uuid,
            flow: nonEmpty(params["flow"]),
            vlessEncryption: vlessEncryption,
            packetEncoding: nonEmpty(params["packetencoding"]),
            useSystemCA: useSystemCA,
            wsEarlyData: transport?.type == .ws ? transport?.maxEarlyData : nil,
            xhttpDisableChromeParrot: disableChromeParrot,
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
           let rawHost = nonEmpty(stringValue(ciDictValue(dict, keys: ["add"]))),
           let server = nonEmpty(cleanIPv6Host(rawHost)),
           let port = validatedPort(intValue(ciDictValue(dict, keys: ["port"]))),
           let uuid = nonEmpty(stringValue(ciDictValue(dict, keys: ["id"])))
        {
            let name = nonEmpty(stringValue(ciDictValue(dict, keys: ["ps"]))) ?? "VMess \(server)"
            let alterId = intValue(ciDictValue(dict, keys: ["aid"])) ?? 0
            let security = nonEmpty(stringValue(ciDictValue(dict, keys: ["scy"]))) ?? "auto"
            let tlsFlag = stringValue(ciDictValue(dict, keys: ["tls"]))?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let tlsEnabled = tlsFlag == "tls" || tlsFlag == "1" || tlsFlag == "true"
            let pin = nonEmpty(stringValue(ciDictValue(dict, keys: ["pcs", "pinSHA256", "pinnedPeerCertSha256"])))
            let insecure = pin == nil && parseBool(stringValue(ciDictValue(dict, keys: ["allowInsecure", "insecure", "allow_insecure", "skip-cert-verify"])))
            let useSystemCA = ciDictValue(dict, keys: ["useSystemCA", "usesystemca"]).flatMap { stringValue($0).map { parseBool($0) } }
            let sni = nonEmpty(stringValue(ciDictValue(dict, keys: ["sni"]))) ?? nonEmpty(stringValue(ciDictValue(dict, keys: ["host"]))) ?? server
            let tls = tlsEnabled ? VPNTLSConfig(
                enabled: true,
                serverName: sni,
                insecure: insecure,
                alpn: parseCSV(stringValue(ciDictValue(dict, keys: ["alpn"]))),
                fingerprint: nonEmpty(stringValue(ciDictValue(dict, keys: ["fp"]))),
                pinnedPeerCertSha256: pin,
                verifyPeerCertByName: nonEmpty(stringValue(ciDictValue(dict, keys: ["vcn", "verifyPeerCertByName"]))),
                echConfigList: nonEmpty(stringValue(ciDictValue(dict, keys: ["ech", "echConfigList"]))),
                echForceQuery: nonEmpty(stringValue(ciDictValue(dict, keys: ["echForceQuery", "echforcequery"])))
            ) : nil

            let net = stringValue(ciDictValue(dict, keys: ["net"])) ?? "tcp"
            let extraJSON = extractJSONExtraString(ciDictValue(dict, keys: ["extra"]))
            let transport = parseTransport(
                typeString: net,
                path: stringValue(ciDictValue(dict, keys: ["path"])),
                host: stringValue(ciDictValue(dict, keys: ["host"])),
                serviceName: stringValue(ciDictValue(dict, keys: ["path"])),
                headerType: stringValue(ciDictValue(dict, keys: ["type"])),
                xhttpMode: stringValue(ciDictValue(dict, keys: ["mode"])),
                xhttpExtra: extraJSON,
                kcpSeed: stringValue(ciDictValue(dict, keys: ["seed"])) ?? stringValue(ciDictValue(dict, keys: ["path"])),
                sniFallback: nonEmpty(stringValue(ciDictValue(dict, keys: ["sni"]))),
                valuesAlreadyDecoded: false,
                xhttpExtraAlreadyDecoded: true
            )

            return VPNNode(
                name: name,
                protocol: .vmess,
                server: server,
                port: port,
                uuid: uuid,
                security: security,
                alterId: alterId,
                useSystemCA: useSystemCA,
                wsEarlyData: transport?.type == .ws ? transport?.maxEarlyData : nil,
                transport: transport,
                tls: tls,
                subscriptionID: subscriptionID,
                originalURI: uri
            )
        }

        // Shadowrocket query-style VMess: vmess://base64(method:uuid@host:port)?remarks=...&obfs=...&tls=1
        let fragmentParts = body.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let beforeFragment = String(fragmentParts[0])
        let srFragmentName = fragmentParts.count > 1 ? decodedFragment(String(fragmentParts[1])) : nil
        let querySplit = beforeFragment.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let base64Candidate = String(querySplit[0]).trimmingCharacters(in: CharacterSet(charactersIn: "/ \t\r\n"))
        let rawQuery = querySplit.count > 1 ? String(querySplit[1]) : ""

        if !base64Candidate.contains("@"),
           let decoded = Base64Helper.decodeString(base64Candidate),
           let atIdx = decoded.lastIndex(of: "@")
        {
            let credPart = String(decoded[..<atIdx])
            var serverPart = String(decoded[decoded.index(after: atIdx)...])
            while serverPart.hasSuffix("/") { serverPart.removeLast() }
            if let (rawHost, port) = splitHostPort(serverPart),
               let server = nonEmpty(cleanIPv6Host(rawHost))
            {
                let cipherFromCred: String
                let uuid: String
                if let colonIdx = credPart.firstIndex(of: ":") {
                    cipherFromCred = nonEmpty(String(credPart[..<colonIdx])) ?? "auto"
                    uuid = String(credPart[credPart.index(after: colonIdx)...]).trimmingCharacters(in: .whitespacesAndNewlines)
                } else {
                    cipherFromCred = "auto"
                    uuid = credPart.trimmingCharacters(in: .whitespacesAndNewlines)
                }

                if !uuid.isEmpty {
                    let params = parseQueryParameters(rawQuery)
                    let name = decodedFragment(params["remarks"] ?? params["remark"] ?? params["ps"])
                        ?? srFragmentName
                        ?? "VMess \(server)"
                    let obfsHost = extractShadowrocketObfsHost(params["obfsparam"])
                    let hostHeader = nonEmpty(params["host"]) ?? obfsHost
                    let secParam = params["security"]?.lowercased() ?? ""
                    let tlsFlag = params["tls"]?.lowercased() ?? ""
                    let tlsEnabled = parseBool(tlsFlag) || tlsFlag == "tls" || secParam == "tls"
                    let pin = extractCertPin(from: params)
                    let insecure = pin == nil && extractInsecureFlag(from: params)
                    let useSystemCA = params["usesystemca"].map { parseBool($0) }
                    let sni = nonEmpty(params["peer"]) ?? nonEmpty(params["sni"]) ?? hostHeader ?? server
                    let tls = tlsEnabled ? VPNTLSConfig(
                        enabled: true,
                        serverName: sni,
                        insecure: insecure,
                        alpn: parseCSV(params["alpn"]),
                        fingerprint: nonEmpty(params["fp"]),
                        pinnedPeerCertSha256: pin,
                        verifyPeerCertByName: extractVerifyCertName(from: params),
                        echConfigList: extractECHConfigList(from: params),
                        echForceQuery: extractECHForceQuery(from: params)
                    ) : nil

                    let transportTypeStr = nonEmpty(params["obfs"])
                        ?? nonEmpty(params["type"])
                        ?? nonEmpty(params["net"])
                        ?? (parseBool(params["ws"]) ? "ws" : "tcp")
                    let transport = parseTransport(
                        typeString: transportTypeStr,
                        path: params["path"] ?? params["wspath"],
                        host: hostHeader,
                        serviceName: params["servicename"] ?? params["path"],
                        headerType: params["headertype"],
                        xhttpMode: params["mode"],
                        xhttpExtra: params["extra"],
                        kcpSeed: params["seed"],
                        sniFallback: nonEmpty(params["peer"]) ?? nonEmpty(params["sni"]),
                        valuesAlreadyDecoded: true
                    )

                    let resolvedCipher: String
                    if let explicit = nonEmpty(params["scy"] ?? params["method"] ?? params["cipher"] ?? params["encryption"]) {
                        resolvedCipher = explicit
                    } else if !secParam.isEmpty && secParam != "tls" && secParam != "reality" {
                        resolvedCipher = params["security"] ?? cipherFromCred
                    } else {
                        resolvedCipher = cipherFromCred
                    }

                    return VPNNode(
                        name: name,
                        protocol: .vmess,
                        server: server,
                        port: port,
                        uuid: uuid,
                        security: resolvedCipher,
                        alterId: intValue(params["alterid"] ?? params["aid"]) ?? 0,
                        useSystemCA: useSystemCA,
                        wsEarlyData: transport?.type == .ws ? transport?.maxEarlyData : nil,
                        transport: transport,
                        tls: tls,
                        subscriptionID: subscriptionID,
                        originalURI: uri
                    )
                }
            }
        }

        // Standard URI fallback: vmess://uuid@host:port?...#name
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let uuid = nonEmpty(components.user),
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? decodedFragment(params["remarks"] ?? params["remark"]) ?? "VMess \(server)"
        let obfsHost = extractShadowrocketObfsHost(params["obfsparam"])
        let hostHeader = nonEmpty(params["host"]) ?? obfsHost
        let security = params["security"]?.lowercased() ?? ""
        let tlsEnabled = security == "tls" || parseBool(params["tls"]) || params["tls"]?.lowercased() == "tls"
        let pin = extractCertPin(from: params)
        let insecure = pin == nil && extractInsecureFlag(from: params)
        let useSystemCA = params["usesystemca"].map { parseBool($0) }
        let tls = tlsEnabled ? VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? nonEmpty(params["peer"]) ?? hostHeader ?? server,
            insecure: insecure,
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"]),
            pinnedPeerCertSha256: pin,
            verifyPeerCertByName: extractVerifyCertName(from: params),
            echConfigList: extractECHConfigList(from: params),
            echForceQuery: extractECHForceQuery(from: params)
        ) : nil
        let transport = parseTransport(
            typeString: params["obfs"] ?? params["type"] ?? params["net"] ?? "tcp",
            path: params["path"],
            host: hostHeader,
            serviceName: params["servicename"],
            headerType: params["headertype"],
            xhttpMode: params["mode"],
            xhttpExtra: params["extra"],
            kcpSeed: params["seed"],
            sniFallback: params["sni"] ?? params["peer"],
            valuesAlreadyDecoded: true
        )

        return VPNNode(
            name: name,
            protocol: .vmess,
            server: server,
            port: port,
            uuid: uuid,
            security: nonEmpty(params["encryption"] ?? params["scy"]) ?? "auto",
            alterId: Int(params["alterid"] ?? params["aid"] ?? "0") ?? 0,
            useSystemCA: useSystemCA,
            wsEarlyData: transport?.type == .ws ? transport?.maxEarlyData : nil,
            transport: transport,
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - Trojan

    private static func parseTrojan(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let password = nonEmpty(components.user),
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? "Trojan \(server)"
        let sec = params["security"]?.lowercased()
        let realityPubKey = nonEmpty(params["pbk"])
        let pin = extractCertPin(from: params)
        let tlsEnabled = sec != "none" || realityPubKey != nil
        let insecure = realityPubKey == nil && pin == nil && extractInsecureFlag(from: params)
        let useSystemCA = params["usesystemca"].map { parseBool($0) }
        let disableChromeParrot = parseBool(params["disablechromeparrot"]) ? true : nil
        let tls = tlsEnabled ? VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? nonEmpty(params["peer"]) ?? nonEmpty(params["host"]) ?? server,
            insecure: insecure,
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"]),
            realityPublicKey: realityPubKey,
            realityShortId: nonEmpty(params["sid"]),
            pinnedPeerCertSha256: pin,
            verifyPeerCertByName: extractVerifyCertName(from: params),
            realitySpiderX: nonEmpty(params["spx"] ?? params["spiderx"]),
            realityMldsa65Verify: nonEmpty(params["pqv"] ?? params["mldsa65verify"]),
            echConfigList: extractECHConfigList(from: params),
            echForceQuery: extractECHForceQuery(from: params)
        ) : nil

        let transport = parseTransport(
            typeString: params["type"] ?? "tcp",
            path: params["path"],
            host: params["host"] ?? params["authority"],
            serviceName: params["servicename"],
            headerType: params["headertype"],
            xhttpMode: params["mode"],
            xhttpExtra: params["extra"],
            kcpSeed: params["seed"],
            sniFallback: params["sni"],
            valuesAlreadyDecoded: true
        )

        return VPNNode(
            name: name,
            protocol: .trojan,
            server: server,
            port: port,
            password: password,
            useSystemCA: useSystemCA,
            wsEarlyData: transport?.type == .ws ? transport?.maxEarlyData : nil,
            xhttpDisableChromeParrot: disableChromeParrot,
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

        guard let rawHost = nonEmpty(host),
              let finalHost = nonEmpty(cleanIPv6Host(rawHost)),
              let finalPort = validatedPort(port),
              let finalMethod = nonEmpty(method),
              let finalPassword = password
        else {
            return nil
        }

        return VPNNode(
            name: fragmentName ?? "SS \(finalHost)",
            protocol: .shadowsocks,
            server: finalHost,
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
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port ?? 443)
        else {
            return nil
        }

        let password: String
        if let user = components.user, !user.isEmpty {
            if let pass = components.password, !pass.isEmpty {
                password = "\(user):\(pass)"
            } else {
                password = user
            }
        } else {
            password = ""
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? "Hysteria2 \(server)"
        let pin = extractCertPin(from: params)
        let insecure = pin == nil && extractInsecureFlag(from: params)
        let useSystemCA = params["usesystemca"].map { parseBool($0) }
        let tls = VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? server,
            insecure: insecure,
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"]),
            pinnedPeerCertSha256: pin,
            verifyPeerCertByName: extractVerifyCertName(from: params),
            echConfigList: extractECHConfigList(from: params),
            echForceQuery: extractECHForceQuery(from: params)
        )

        let obfsType = nonEmpty(params["obfs"])?.lowercased()
        let obfsPassword = nonEmpty(params["obfs-password"] ?? params["obfs_password"])

        return VPNNode(
            name: name,
            protocol: .hysteria2,
            server: server,
            port: port,
            password: password,
            obfsType: obfsType == "none" ? nil : obfsType,
            obfsPassword: obfsPassword,
            upMbps: parseMbps(params["upmbps"] ?? params["up"]),
            downMbps: parseMbps(params["downmbps"] ?? params["down"]),
            useSystemCA: useSystemCA,
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - WireGuard URI

    private static func parseWireGuardURI(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port),
              let privateKey = nonEmpty(components.user)
        else {
            return nil
        }

        let params = queryDictionary(components)
        guard let publicKey = nonEmpty(params["publickey"]) else { return nil }
        let name = fragmentName ?? "WireGuard \(server)"
        let localAddrs = parseCSV(params["address"]).map { normalizeCIDR($0) }
        let mtu = params["mtu"].flatMap(Int.init) ?? 1280
        let reserved = parseReserved(params["reserved"])

        return VPNNode(
            name: name,
            protocol: .wireguard,
            server: server,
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
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port ?? 443),
              let uuid = nonEmpty(components.user)
        else {
            return nil
        }

        let password = components.password ?? ""
        let params = queryDictionary(components)
        let name = fragmentName ?? "TUIC \(server)"
        let alpn = parseCSV(params["alpn"])
        let pin = extractCertPin(from: params)
        let insecure = pin == nil && extractInsecureFlag(from: params)
        let tls = VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? server,
            insecure: insecure,
            alpn: alpn.isEmpty ? ["h3"] : alpn,
            fingerprint: nonEmpty(params["fp"]),
            pinnedPeerCertSha256: pin,
            verifyPeerCertByName: extractVerifyCertName(from: params)
        )

        return VPNNode(
            name: name,
            protocol: .tuic,
            server: server,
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
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port ?? 443),
              let password = nonEmpty(components.user)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let name = fragmentName ?? "AnyTLS \(server)"
        let pin = extractCertPin(from: params)
        let tls = VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? server,
            insecure: pin == nil && extractInsecureFlag(from: params),
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"]),
            pinnedPeerCertSha256: pin,
            verifyPeerCertByName: extractVerifyCertName(from: params)
        )

        return VPNNode(
            name: name,
            protocol: .anytls,
            server: server,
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
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port ?? 443)
        else {
            return nil
        }

        let params = queryDictionary(components)
        let rawVersion = params["version"].flatMap(Int.init) ?? 3
        let version = max(1, min(3, rawVersion))
        let password = nonEmpty(components.user) ?? nonEmpty(params["password"])
        let pin = extractCertPin(from: params)
        let tls = VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? nonEmpty(params["peer"]) ?? server,
            insecure: pin == nil && extractInsecureFlag(from: params),
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"]),
            pinnedPeerCertSha256: pin,
            verifyPeerCertByName: extractVerifyCertName(from: params)
        )

        return VPNNode(
            name: fragmentName ?? "ShadowTLS \(server)",
            protocol: .shadowtls,
            server: server,
            port: port,
            password: password,
            shadowTLSVersion: version,
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - SOCKS (SOCKS5 / SOCKS5h / SOCKS4 / SOCKS4a)

    private static func parseSocks(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        let lower = uri.lowercased()
        let socksVersion: String?
        let defaultPrefix: String
        let normalizedURI: String

        if lower.hasPrefix("socks5h://") {
            socksVersion = nil
            defaultPrefix = "SOCKS5"
            normalizedURI = "socks5://" + uri.dropFirst("socks5h://".count)
        } else if lower.hasPrefix("socks5://") {
            socksVersion = nil
            defaultPrefix = "SOCKS5"
            normalizedURI = uri
        } else if lower.hasPrefix("socks4a://") {
            socksVersion = "4a"
            defaultPrefix = "SOCKS4a"
            normalizedURI = "socks5://" + uri.dropFirst("socks4a://".count)
        } else if lower.hasPrefix("socks4://") {
            socksVersion = "4"
            defaultPrefix = "SOCKS4"
            normalizedURI = "socks5://" + uri.dropFirst("socks4://".count)
        } else if lower.hasPrefix("socks://") {
            socksVersion = nil
            defaultPrefix = "SOCKS5"
            normalizedURI = "socks5://" + uri.dropFirst("socks://".count)
        } else {
            socksVersion = nil
            defaultPrefix = "SOCKS5"
            normalizedURI = uri
        }

        // Handle legacy Base64 socks://base64(user:pass@host:port)#name
        let afterNorm = String(normalizedURI.dropFirst("socks5://".count))
        let fragParts = afterNorm.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let bodyBeforeFrag = String(fragParts[0])
        let rawFrag = fragParts.count > 1 ? String(fragParts[1]) : nil
        let legacyFragName = decodedFragment(rawFrag)
        if !bodyBeforeFrag.contains("@"), !bodyBeforeFrag.contains(":"),
           let decoded = Base64Helper.decodeString(bodyBeforeFrag)
        {
            let rebuilt = "socks5://\(decoded)"
            if let (components, _) = splitFragmentAndParseComponents(rebuilt),
               let rawHost = nonEmpty(components.host),
               let server = nonEmpty(cleanIPv6Host(rawHost)),
               let port = validatedPort(components.port)
            {
                return VPNNode(
                    name: legacyFragName ?? "\(defaultPrefix) \(server)",
                    protocol: .socks,
                    server: server,
                    port: port,
                    password: components.password,
                    method: socksVersion,
                    username: nonEmpty(components.user),
                    subscriptionID: subscriptionID,
                    originalURI: uri
                )
            }
        }

        guard let (components, fragmentName) = splitFragmentAndParseComponents(normalizedURI),
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port)
        else {
            return nil
        }

        var username: String?
        var password: String?
        if let rawUser = nonEmpty(components.user) {
            if let rawPass = components.password {
                username = rawUser
                password = rawPass
            } else if let decoded = Base64Helper.decodeString(rawUser), decoded.contains(":") {
                let parts = decoded.split(separator: ":", maxSplits: 1)
                username = nonEmpty(String(parts[0]))
                password = parts.count > 1 ? String(parts[1]) : nil
            } else {
                username = rawUser
            }
        }

        return VPNNode(
            name: fragmentName ?? "\(defaultPrefix) \(server)",
            protocol: .socks,
            server: server,
            port: port,
            password: password,
            method: socksVersion,
            username: username,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - SSH

    private static func parseSSH(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        let afterScheme = String(uri.dropFirst("ssh://".count))
        let fragSplit = afterScheme.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let bodyBeforeFrag = String(fragSplit[0])
        let rawFragName = fragSplit.count > 1 ? decodedFragment(String(fragSplit[1])) : nil

        // Support legacy Base64 ssh://base64(user:pass@host:port)#name
        let effectiveURI: String
        if !bodyBeforeFrag.contains("@"), !bodyBeforeFrag.contains(":"), !bodyBeforeFrag.contains("?"),
           let decoded = Base64Helper.decodeString(bodyBeforeFrag),
           decoded.contains("@") || decoded.contains(":")
        {
            effectiveURI = "ssh://\(decoded)"
        } else {
            effectiveURI = uri
        }

        guard let (components, fragmentName) = splitFragmentAndParseComponents(effectiveURI),
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost)),
              let port = validatedPort(components.port ?? 22)
        else {
            return nil
        }

        let params = queryDictionary(components)
        var username: String?
        var password: String?
        if let rawUser = nonEmpty(components.user) {
            if let rawPass = components.password {
                username = rawUser
                password = rawPass
            } else if let decoded = Base64Helper.decodeString(rawUser), decoded.contains(":") {
                let parts = decoded.split(separator: ":", maxSplits: 1)
                username = nonEmpty(String(parts[0]))
                password = parts.count > 1 ? String(parts[1]) : nil
            } else {
                username = rawUser
            }
        }
        if username == nil {
            username = nonEmpty(params["user"] ?? params["username"])
        }
        if password == nil {
            password = nonEmpty(params["password"] ?? params["pass"])
        }

        var privateKey: String?
        if let rawKey = nonEmpty(params["private_key"] ?? params["privatekey"] ?? params["private-key"] ?? params["key"]) {
            if rawKey.contains("-----BEGIN") {
                privateKey = rawKey
            } else if let decodedKey = Base64Helper.decodeString(rawKey), decodedKey.contains("-----BEGIN") {
                privateKey = decodedKey
            } else {
                privateKey = rawKey
            }
        }

        return VPNNode(
            name: fragmentName ?? rawFragName ?? "SSH \(server)",
            protocol: .ssh,
            server: server,
            port: port,
            password: password,
            privateKey: privateKey,
            username: username,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - V2RayN Wrapper URI

    private static func parseV2RayN(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        let body = String(uri.dropFirst("v2rayn://".count)).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !body.isEmpty else { return nil }

        // Check literal scheme prefix first to avoid prematurely percent-decoding inner URIs.
        let lowerRaw = body.lowercased()
        if !lowerRaw.hasPrefix("v2rayn://"),
           scannableSchemes.contains(where: { lowerRaw.hasPrefix($0) })
        {
            return parseNodeDirectly(from: body, subscriptionID: subscriptionID)
        }

        let decodedBody = body.removingPercentEncoding ?? body
        let lowerBody = decodedBody.lowercased()
        if !lowerBody.hasPrefix("v2rayn://"),
           scannableSchemes.contains(where: { lowerBody.hasPrefix($0) })
        {
            return parseNodeDirectly(from: decodedBody, subscriptionID: subscriptionID)
        }

        let withoutFrag = body.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? body
        if let decoded = Base64Helper.decodeString(withoutFrag) {
            let trimmedDecoded = stripBOM(decoded).trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedDecoded.hasPrefix("{") {
                return parseVMess("vmess://\(body)", subscriptionID: subscriptionID)
            }
            let lowerDecoded = trimmedDecoded.lowercased()
            if !lowerDecoded.hasPrefix("v2rayn://"),
               scannableSchemes.contains(where: { lowerDecoded.hasPrefix($0) })
            {
                return parseNodeDirectly(from: trimmedDecoded, subscriptionID: subscriptionID)
            }
        }
        return nil
    }

    // MARK: - HTTP / HTTPS Proxy

    private static let httpProxyQueryMarkers: Set<String> = [
        "sni", "fp", "alpn", "pcs", "pinsha256", "pinnedpeercertsha256",
        "vcn", "verifypeercertbyname", "insecure", "allowinsecure", "allow_insecure",
        "skip-cert-verify", "usesystemca",
    ]

    private static func parseHTTPProxy(_ uri: String, subscriptionID: UUID?) -> VPNNode? {
        guard let (components, fragmentName) = splitFragmentAndParseComponents(uri),
              let rawHost = nonEmpty(components.host),
              let server = nonEmpty(cleanIPv6Host(rawHost))
        else {
            return nil
        }
        // Require explicit credentials or proxy query markers so subscription/webpage URLs (even root-path #Title) are never misparsed as HTTP proxies.
        let params = queryDictionary(components)
        let hasUser = nonEmpty(components.user) != nil
        let hasProxyQueryMarker = params.keys.contains { httpProxyQueryMarkers.contains($0) }
        guard hasUser || hasProxyQueryMarker else {
            return nil
        }
        let isTLS = components.scheme?.lowercased() == "https"
        guard let port = validatedPort(components.port ?? (isTLS ? 443 : 80)) else {
            return nil
        }

        let username = nonEmpty(components.user)
        let password = components.password
        let pin = extractCertPin(from: params)
        let insecure = pin == nil && extractInsecureFlag(from: params)
        let useSystemCA = params["usesystemca"].map { parseBool($0) }
        let tls = isTLS ? VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(params["sni"]) ?? server,
            insecure: insecure,
            alpn: parseCSV(params["alpn"]),
            fingerprint: nonEmpty(params["fp"]),
            pinnedPeerCertSha256: pin,
            verifyPeerCertByName: extractVerifyCertName(from: params)
        ) : nil

        return VPNNode(
            name: fragmentName ?? "HTTP \(server)",
            protocol: .http,
            server: server,
            port: port,
            password: password,
            username: username,
            useSystemCA: useSystemCA,
            tls: tls,
            subscriptionID: subscriptionID,
            originalURI: uri
        )
    }

    // MARK: - Shared Helpers

    public static func extractWebSocketEarlyData(from rawPath: String?, alreadyDecoded: Bool = false) -> (path: String, maxEarlyData: Int?, headerName: String?) {
        let base = alreadyDecoded ? rawPath : (rawPath?.removingPercentEncoding ?? rawPath)
        let decoded = base?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "/"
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

    private static func extractCertPin(from params: [String: String]) -> String? {
        nonEmpty(params["pcs"] ?? params["pinsha256"] ?? params["pinnedpeercertsha256"])
    }

    private static func extractVerifyCertName(from params: [String: String]) -> String? {
        nonEmpty(params["vcn"] ?? params["verifypeercertbyname"])
    }

    private static func extractECHConfigList(from params: [String: String]) -> String? {
        nonEmpty(params["ech"] ?? params["echconfiglist"])
    }

    private static func extractECHForceQuery(from params: [String: String]) -> String? {
        nonEmpty(params["echforcequery"])
    }

    private static func extractInsecureFlag(from params: [String: String]) -> Bool {
        parseBool(params["allowinsecure"] ?? params["insecure"] ?? params["allow_insecure"] ?? params["skip-cert-verify"])
    }

    private static func ciDictValue(_ dict: [String: Any], keys: [String]) -> Any? {
        for key in keys {
            if let val = dict[key] { return val }
        }
        var lowerMap: [String: Any] = [:]
        lowerMap.reserveCapacity(dict.count)
        for (k, v) in dict {
            let lk = k.lowercased()
            if lowerMap[lk] == nil {
                lowerMap[lk] = v
            }
        }
        for key in keys {
            if let val = lowerMap[key.lowercased()] { return val }
        }
        return nil
    }

    private static func extractJSONExtraString(_ rawValue: Any?) -> String? {
        if let s = nonEmpty(stringValue(rawValue)) {
            return XrayConfigGenerator.sanitizeXHTTPExtraJSON(s)
        }
        if let obj = rawValue,
           JSONSerialization.isValidJSONObject(obj),
           let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys, .withoutEscapingSlashes]),
           let serialized = String(data: data, encoding: .utf8)
        {
            return XrayConfigGenerator.sanitizeXHTTPExtraJSON(serialized)
        }
        return nil
    }

    private static func parseTransport(
        typeString: String,
        path: String?,
        host: String?,
        serviceName: String?,
        headerType: String? = nil,
        xhttpMode: String? = nil,
        xhttpExtra: String? = nil,
        kcpSeed: String? = nil,
        sniFallback: String? = nil,
        valuesAlreadyDecoded: Bool = false,
        xhttpExtraAlreadyDecoded: Bool = false
    ) -> VPNTransportConfig? {
        let lower = typeString.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let resolvedHost = nonEmpty(host) ?? nonEmpty(sniFallback)
        let decodedPath = nonEmpty(valuesAlreadyDecoded ? path : (path?.removingPercentEncoding ?? path))
        let extraDecoded = (valuesAlreadyDecoded || xhttpExtraAlreadyDecoded)
            ? xhttpExtra
            : (xhttpExtra?.removingPercentEncoding ?? xhttpExtra)
        let decodedExtra = XrayConfigGenerator.sanitizeXHTTPExtraJSON(extraDecoded)
        switch lower {
        case "", "tcp", "raw", "none":
            if headerType?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "http" {
                return VPNTransportConfig(
                    type: .tcp,
                    path: decodedPath ?? "/",
                    host: resolvedHost,
                    tcpHeaderType: "http"
                )
            }
            return nil
        case "xhttp", "splithttp":
            return VPNTransportConfig(
                type: .xhttp,
                path: decodedPath ?? "/",
                host: resolvedHost,
                xhttpMode: nonEmpty(xhttpMode),
                xhttpExtra: decodedExtra
            )
        case "kcp", "mkcp":
            let cleanedHeader = nonEmpty(headerType)
            return VPNTransportConfig(
                type: .kcp,
                kcpSeed: nonEmpty(kcpSeed),
                kcpHeaderType: (cleanedHeader?.lowercased() == "none") ? nil : cleanedHeader
            )
        case "ws", "websocket":
            let extracted = extractWebSocketEarlyData(from: path, alreadyDecoded: valuesAlreadyDecoded)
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
                host: nonEmpty(host),
                serviceName: nonEmpty(serviceName) ?? nonEmpty(path) ?? ""
            )
        case "http", "h2":
            return VPNTransportConfig(
                type: .http,
                path: decodedPath ?? "/",
                host: resolvedHost
            )
        case "httpupgrade":
            return VPNTransportConfig(
                type: .httpupgrade,
                path: decodedPath ?? "/",
                host: resolvedHost
            )
        default:
            return nil
        }
    }

    public static func parseQueryParameters(_ rawQuery: String) -> [String: String] {
        guard !rawQuery.isEmpty else { return [:] }
        var result: [String: String] = [:]
        for rawPair in rawQuery.split(separator: "&", omittingEmptySubsequences: true) {
            let parts = rawPair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            let rawKey = String(parts[0])
            let rawVal = parts.count > 1 ? String(parts[1]) : ""
            let key = (rawKey.removingPercentEncoding ?? rawKey)
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            let value = rawVal.removingPercentEncoding ?? rawVal
            if !key.isEmpty {
                result[key] = value
            }
        }
        return result
    }

    private static func queryDictionary(_ components: URLComponents) -> [String: String] {
        if let rawQuery = components.percentEncodedQuery, !rawQuery.isEmpty {
            return parseQueryParameters(rawQuery)
        }
        var result: [String: String] = [:]
        for item in components.queryItems ?? [] {
            result[item.name.lowercased()] = item.value ?? ""
        }
        return result
    }

    private static func splitFragmentAndParseComponents(_ uri: String) -> (URLComponents, String?)? {
        let trimmed = stripBOM(uri).trimmingCharacters(in: .whitespacesAndNewlines)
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
            ?? sanitizeQueryAndParseComponents(basePart)
        guard let components else { return nil }
        return (components, decodedFragment(rawFragment))
    }

    private static func sanitizeQueryAndParseComponents(_ basePart: String) -> URLComponents? {
        guard let qIdx = basePart.firstIndex(of: "?") else { return nil }
        let prefix = String(basePart[..<qIdx]).replacingOccurrences(of: " ", with: "%20")
        let rawQuery = String(basePart[basePart.index(after: qIdx)...])
        var allowed = CharacterSet.urlQueryAllowed
        allowed.insert(charactersIn: "%")
        guard let encodedQuery = rawQuery.addingPercentEncoding(withAllowedCharacters: allowed) else {
            return nil
        }
        return URLComponents(string: "\(prefix)?\(encodedQuery)")
    }

    private static func shouldSkipMetadataOrRoutingLine(_ line: String) -> Bool {
        if line.hasPrefix("#") {
            return true
        }
        let lower = line.lowercased()
        if lower.hasPrefix("happ://routing") || lower.hasPrefix("happ://crypt") || lower.hasPrefix("ajk://") {
            return true
        }
        return false
    }

    private static func scanURITokens(in line: String) -> [String] {
        var foundStarts: [String.Index] = []
        for scheme in scannableSchemes {
            var searchStart = line.startIndex
            while searchStart < line.endIndex,
                  let range = line.range(of: scheme, options: [.caseInsensitive], range: searchStart..<line.endIndex)
            {
                searchStart = range.upperBound
                if range.lowerBound > line.startIndex {
                    let prev = line[line.index(before: range.lowerBound)]
                    if prev.isASCII && (prev.isLetter || prev.isNumber || prev == "+" || prev == "-" || prev == ".") {
                        continue
                    }
                }
                if !foundStarts.contains(range.lowerBound) {
                    foundStarts.append(range.lowerBound)
                }
            }
        }
        guard !foundStarts.isEmpty else { return [] }
        foundStarts.sort()

        var tokens: [String] = []
        for idx in foundStarts.indices {
            let start = foundStarts[idx]
            let end = (idx + 1 < foundStarts.count) ? foundStarts[idx + 1] : line.endIndex
            let opener: Character? = start > line.startIndex ? line[line.index(before: start)] : nil
            var candidate = String(line[start..<end]).trimmingCharacters(in: .whitespacesAndNewlines)

            if let opener, let closer = matchingDelimiter(for: opener), let closeIdx = candidate.firstIndex(of: closer) {
                if closer != ")" || !candidate[..<closeIdx].contains(Character("(")) {
                    candidate = String(candidate[..<closeIdx])
                }
            }

            if !candidate.contains("#") {
                if let wsIdx = candidate.firstIndex(where: { $0.isWhitespace || $0.isNewline }) {
                    candidate = String(candidate[..<wsIdx])
                }
            }

            candidate = trimTrailingNoise(candidate, hadOpeningParen: opener == "(")
            if !candidate.isEmpty {
                tokens.append(candidate)
            }
        }
        return tokens
    }

    private static func matchingDelimiter(for opener: Character) -> Character? {
        switch opener {
        case "`": return "`"
        case "\"": return "\""
        case "'": return "'"
        case "<": return ">"
        case "(": return ")"
        case "“": return "”"
        case "‘": return "’"
        case "«": return "»"
        case "「": return "」"
        case "『": return "』"
        default: return nil
        }
    }

    private static func trimTrailingNoise(_ raw: String, hadOpeningParen: Bool) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while let last = s.last {
            if last == "`" || last == "\"" || last == "'" || last == ">" || last == "," || last == ";"
                || last == "“" || last == "”" || last == "‘" || last == "’"
                || last == "«" || last == "»" || last == "「" || last == "」"
                || last == "『" || last == "』"
            {
                s.removeLast()
            } else if last == ")" {
                let openCount = s.filter { $0 == "(" }.count
                let closeCount = s.filter { $0 == ")" }.count
                if hadOpeningParen || closeCount > openCount {
                    s.removeLast()
                } else {
                    break
                }
            } else if last == "." && !s.contains("#") {
                s.removeLast()
            } else {
                break
            }
        }
        return s.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func looksLikeHTTPProxyURI(_ candidate: String) -> Bool {
        guard let (components, _) = splitFragmentAndParseComponents(candidate),
              let rawHost = nonEmpty(components.host),
              !cleanIPv6Host(rawHost).isEmpty
        else {
            return false
        }
        let hasUser = nonEmpty(components.user) != nil
        let params = queryDictionary(components)
        let hasProxyQueryMarker = params.keys.contains { httpProxyQueryMarkers.contains($0) }
        return hasUser || hasProxyQueryMarker
    }

    private static func extractShadowrocketObfsHost(_ raw: String?) -> String? {
        guard let cleaned = nonEmpty(raw) else { return nil }
        if cleaned.hasPrefix("{"),
           let data = cleaned.data(using: .utf8),
           let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        {
            return nonEmpty(stringValue(dict["Host"]) ?? stringValue(dict["host"]))
        }
        return cleaned
    }

    private static func stripBOM(_ text: String) -> String {
        UniversalLinkResolver.stripInvisibleCharacters(text)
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
            let host = VPNNode.normalizeHost(String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeIdx]))
            guard !host.isEmpty else { return nil }
            let afterBracket = trimmed[trimmed.index(after: closeIdx)...]
            guard afterBracket.hasPrefix(":") else { return nil }
            let portText = String(afterBracket.dropFirst()).trimmingCharacters(in: .whitespacesAndNewlines)
            guard let port = validatedPort(Int(portText)) else {
                return nil
            }
            return (host, port)
        }
        guard let colonIdx = trimmed.lastIndex(of: ":") else { return nil }
        let host = VPNNode.normalizeHost(String(trimmed[..<colonIdx]))
        guard !host.isEmpty, !host.contains(":") else { return nil }
        let portText = String(trimmed[trimmed.index(after: colonIdx)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = validatedPort(Int(portText)) else {
            return nil
        }
        return (host, port)
    }

    private static func validatedPort(_ port: Int?) -> Int? {
        guard let port, (1...65535).contains(port) else { return nil }
        return port
    }

    private static func cleanIPv6Host(_ host: String) -> String {
        VPNNode.normalizeHost(host)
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
        ClashYAMLParser.parseMbps(value)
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

    private static func isBooleanNSNumber(_ n: NSNumber) -> Bool {
        #if canImport(CoreFoundation)
        return CFGetTypeID(n) == CFBooleanGetTypeID()
        #else
        return String(cString: n.objCType) == "B" || String(cString: n.objCType) == "c"
        #endif
    }

    private static func stringValue(_ value: Any?) -> String? {
        switch value {
        case let s as String: return s
        case let n as NSNumber: return isBooleanNSNumber(n) ? (n.boolValue ? "true" : "false") : n.stringValue
        default: return nil
        }
    }

    private static func intValue(_ value: Any?) -> Int? {
        switch value {
        case let i as Int: return i
        case let n as NSNumber: return isBooleanNSNumber(n) ? nil : n.intValue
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
