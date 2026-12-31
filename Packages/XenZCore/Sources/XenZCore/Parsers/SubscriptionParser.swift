#if canImport(CoreFoundation)
import CoreFoundation
#endif
import Foundation

public enum SubscriptionParser {
    private static let maxPayloadBytes = 5 * 1024 * 1024
    private static let maxNodes = 2000

    public enum ParserError: LocalizedError, Equatable, Sendable {
        case emptyPayload
        case payloadTooLarge
        case noValidNodes

        public var errorDescription: String? {
            switch self {
            case .emptyPayload:
                return "The subscription payload is empty."
            case .payloadTooLarge:
                return "The subscription payload exceeds the 5 MB safety limit."
            case .noValidNodes:
                return "No supported VPN configurations were found in the payload."
            }
        }
    }

    /// Order-preserving first-wins deduplication using each node's canonical `deduplicationKey`.
    public static func deduplicateNodes(_ nodes: [VPNNode]) -> [VPNNode] {
        var seen = Set<String>()
        seen.reserveCapacity(nodes.count)
        var result: [VPNNode] = []
        result.reserveCapacity(nodes.count)
        for node in nodes {
            if seen.insert(node.deduplicationKey).inserted {
                result.append(node)
            }
        }
        return result
    }

    public static func parse(
        rawPayload: String,
        fallbackName: String = "Imported",
        subscriptionID: UUID? = nil
    ) throws -> ImportResult {
        guard rawPayload.utf8.count <= maxPayloadBytes else {
            throw ParserError.payloadTooLarge
        }
        let initialTrimmed = UniversalLinkResolver.sanitizeInput(rawPayload)
        guard !initialTrimmed.isEmpty else {
            throw ParserError.emptyPayload
        }

        // Unwrap full-payload Base64 (standard or URL-safe unpadded) early so Base64-encoded
        // JSON, JSON arrays, Clash YAML, WireGuard .conf, and URI lists all parse uniformly.
        let trimmed: String
        if Base64Helper.looksLikeBase64Payload(initialTrimmed),
           let decoded = Base64Helper.decodeString(initialTrimmed)
        {
            guard decoded.utf8.count <= maxPayloadBytes else {
                throw ParserError.payloadTooLarge
            }
            let cleanedDecoded = UniversalLinkResolver.sanitizeInput(decoded)
            trimmed = cleanedDecoded.isEmpty ? initialTrimmed : cleanedDecoded
        } else {
            trimmed = initialTrimmed
        }

        // 1. XTLS / V2Box / Happ JSON array subscription: [{ "remarks": ..., "outbounds": [...] }, ...]
        if trimmed.hasPrefix("["),
           let data = trimmed.data(using: .utf8),
           let array = (try? JSONSerialization.jsonObject(with: data)) as? [[String: Any]]
        {
            let nodes = Array(extractJSONArrayNodes(from: array, fallbackName: fallbackName, subscriptionID: subscriptionID).prefix(maxNodes))
            guard !nodes.isEmpty else {
                throw ParserError.noValidNodes
            }
            let hasXrayEntry = array.contains { isXrayStyleJSON($0) || $0["protocol"] is String }
            return ImportResult(
                format: hasXrayEntry ? .xrayJSON : .singBoxJSON,
                nodes: nodes,
                rawXrayConfig: nil
            )
        }

        // 2. Single JSON object: Xray / V2Ray JSON OR legacy sing-box JSON
        if trimmed.hasPrefix("{"),
           let data = trimmed.data(using: .utf8),
           let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        {
            if isXrayStyleJSON(json) {
                let remarks = nonEmpty(
                    stringValue(json["remarks"])
                        ?? stringValue(json["remark"])
                        ?? stringValue(json["name"])
                )
                let nodes = Array(extractXrayNodes(
                    from: json,
                    remarksOverride: remarks,
                    fallbackName: fallbackName,
                    subscriptionID: subscriptionID
                ).prefix(maxNodes))
                if nodes.isEmpty && json["inbounds"] == nil && json["routing"] == nil {
                    throw ParserError.noValidNodes
                }
                return ImportResult(format: .xrayJSON, nodes: nodes, rawXrayConfig: trimmed)
            }

            if json["outbounds"] != nil || json["endpoints"] != nil {
                let nodes = Array(extractSingBoxNodes(from: json, subscriptionID: subscriptionID).prefix(maxNodes))
                guard !nodes.isEmpty else {
                    throw ParserError.noValidNodes
                }
                // Never pass legacy sing-box JSON raw to Xray-core; import extracted nodes cleanly.
                return ImportResult(format: .singBoxJSON, nodes: nodes, rawXrayConfig: nil)
            }
        }

        // 3. Clash / Mihomo YAML
        if trimmed.contains("proxies:") {
            let clashNodes = ClashYAMLParser.parse(yamlString: trimmed, subscriptionID: subscriptionID)
            if !clashNodes.isEmpty {
                return ImportResult(format: .clashYAML, nodes: clashNodes)
            }
        }

        // 4. WireGuard .conf INI
        let lower = trimmed.lowercased()
        if lower.contains("[interface]") && lower.contains("[peer]") {
            let wgNodes = Array(URIProtocolParsers.parseWireGuardConf(
                trimmed,
                fallbackName: fallbackName,
                subscriptionID: subscriptionID
            ).prefix(maxNodes))
            if !wgNodes.isEmpty {
                return ImportResult(format: .wireGuardConf, nodes: wgNodes)
            }
        }

        // 5. Plaintext or messy Telegram/chat URI list (strips #headers, happ://routing lines)
        let nodes = Array(URIProtocolParsers.extractNodes(from: trimmed, subscriptionID: subscriptionID).prefix(maxNodes))
        guard !nodes.isEmpty else {
            throw ParserError.noValidNodes
        }
        return ImportResult(format: .uriList, nodes: nodes)
    }

    // MARK: - XTLS / V2Box / Happ JSON Array Subscriptions

    private static func extractJSONArrayNodes(
        from entries: [[String: Any]],
        fallbackName: String,
        subscriptionID: UUID?
    ) -> [VPNNode] {
        var allNodes: [VPNNode] = []

        for (index, entry) in entries.enumerated() {
            let remarks = nonEmpty(
                stringValue(entry["remarks"])
                    ?? stringValue(entry["remark"])
                    ?? stringValue(entry["name"])
                    ?? stringValue(entry["ps"])
            )
            let entryFallback = remarks ?? "\(fallbackName) #\(index + 1)"

            if isXrayStyleJSON(entry) {
                let extracted = extractXrayNodes(
                    from: entry,
                    remarksOverride: remarks,
                    fallbackName: entryFallback,
                    subscriptionID: subscriptionID
                )
                allNodes.append(contentsOf: extracted)
            } else if entry["outbounds"] != nil || entry["endpoints"] != nil {
                var extracted = extractSingBoxNodes(from: entry, subscriptionID: subscriptionID)
                if let remarks, extracted.count == 1 {
                    extracted[0].name = remarks
                }
                allNodes.append(contentsOf: extracted)
            } else if entry["protocol"] is String {
                let wrapped: [String: Any] = ["outbounds": [entry]]
                let extracted = extractXrayNodes(
                    from: wrapped,
                    remarksOverride: remarks,
                    fallbackName: entryFallback,
                    subscriptionID: subscriptionID
                )
                allNodes.append(contentsOf: extracted)
            } else if entry["type"] is String {
                let wrapped: [String: Any] = ["outbounds": [entry]]
                var extracted = extractSingBoxNodes(from: wrapped, subscriptionID: subscriptionID)
                if let remarks, extracted.count == 1 {
                    extracted[0].name = remarks
                }
                allNodes.append(contentsOf: extracted)
            }
        }

        return allNodes
    }

    private static func isXrayStyleJSON(_ json: [String: Any]) -> Bool {
        guard let outbounds = json["outbounds"] as? [[String: Any]] else { return false }
        let hasProtocol = outbounds.contains { $0["protocol"] is String }
        let hasType = outbounds.contains { $0["type"] is String }
        return hasProtocol && !hasType
    }

    // MARK: - Xray / V2Ray JSON

    private static func extractXrayNodes(
        from json: [String: Any],
        remarksOverride: String?,
        fallbackName: String,
        subscriptionID: UUID?
    ) -> [VPNNode] {
        guard let outbounds = json["outbounds"] as? [[String: Any]] else { return [] }

        var nodes: [VPNNode] = []
        var pendingDetours: [(nodeIndex: Int, detourTag: String)] = []
        var idByTag: [String: UUID] = [:]

        func appendNode(_ node: VPNNode, originalTag: String?, detourTag: String?) {
            if let originalTag, !originalTag.isEmpty, idByTag[originalTag] == nil {
                idByTag[originalTag] = node.id
            }
            if idByTag[node.name] == nil {
                idByTag[node.name] = node.id
            }
            if let detourTag, !detourTag.isEmpty {
                pendingDetours.append((nodes.count, detourTag))
            }
            nodes.append(node)
        }

        for outbound in outbounds {
            guard let proto = (outbound["protocol"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                  !proto.isEmpty
            else {
                continue
            }
            // Skip built-in non-proxy Xray outbounds
            if ["freedom", "blackhole", "dns", "loopback", "direct", "block"].contains(proto) {
                continue
            }

            let rawTag = nonEmpty(stringValue(outbound["tag"]))
            let settings = outbound["settings"] as? [String: Any] ?? [:]
            let stream = outbound["streamSettings"] as? [String: Any]
            if let rawNet = stringValue(stream?.first(where: { $0.key.lowercased() == "network" })?.value)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased(),
               rawNet == "quic"
            {
                continue
            }
            let sockopt = stream?["sockopt"] as? [String: Any]
            let proxySettings = outbound["proxySettings"] as? [String: Any]
            let detourTag = nonEmpty(stringValue(sockopt?["dialerProxy"]) ?? stringValue(proxySettings?["tag"]))

            switch proto {
            case "vless":
                let vnextList = extractFlatOrLegacyEntries(from: settings, legacyKey: "vnext")
                for vnext in vnextList {
                    guard let rawServer = nonEmpty(stringValue(vnext["address"])),
                          let server = nonEmpty(cleanIPv6Host(rawServer)),
                          let port = validatedPort(intValue(vnext["port"]))
                    else {
                        continue
                    }
                    let users = vnext["users"] as? [[String: Any]] ?? [vnext]
                    guard let user = users.first,
                          let uuid = nonEmpty(stringValue(user["id"]))
                    else {
                        continue
                    }
                    let rawEnc = nonEmpty(stringValue(user["encryption"]) ?? stringValue(vnext["encryption"]))
                    let vlessEnc = (rawEnc?.lowercased() == "none") ? nil : rawEnc
                    let rawFlow = nonEmpty(stringValue(user["flow"]) ?? stringValue(vnext["flow"]))
                    let flow = rawFlow.flatMap { VPNNode.supportedVLESSFlows.contains($0) ? $0 : nil }
                    let transport = parseXrayTransport(stream)
                    let tls = parseXrayTLS(stream, defaultServer: server, hostFallback: transport?.host, forceTLS: false)
                    let useSystemCA = (stream?["tlsSettings"] as? [String: Any]).flatMap { $0["useSystemCA"] != nil ? boolValue($0["useSystemCA"]) : nil }
                    let disableChromeParrot = ((stream?["finalmask"] as? [String: Any])?["quicParams"] as? [String: Any]).flatMap { boolValue($0["disableChromeParrot"]) ? true : nil }
                    let name = rawTag ?? "VLESS \(server)"
                    appendNode(VPNNode(
                        name: name,
                        protocol: .vless,
                        server: server,
                        port: port,
                        uuid: uuid,
                        flow: flow,
                        vlessEncryption: vlessEnc,
                        useSystemCA: useSystemCA,
                        wsEarlyData: transport?.type == .ws ? transport?.maxEarlyData : nil,
                        xhttpDisableChromeParrot: disableChromeParrot,
                        transport: transport,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), originalTag: rawTag, detourTag: detourTag)
                }

            case "vmess":
                let vnextList = extractFlatOrLegacyEntries(from: settings, legacyKey: "vnext")
                for vnext in vnextList {
                    guard let rawServer = nonEmpty(stringValue(vnext["address"])),
                          let server = nonEmpty(cleanIPv6Host(rawServer)),
                          let port = validatedPort(intValue(vnext["port"]))
                    else {
                        continue
                    }
                    let users = vnext["users"] as? [[String: Any]] ?? [vnext]
                    guard let user = users.first,
                          let uuid = nonEmpty(stringValue(user["id"]))
                    else {
                        continue
                    }
                    let transport = parseXrayTransport(stream)
                    let tls = parseXrayTLS(stream, defaultServer: server, hostFallback: transport?.host, forceTLS: false)
                    let useSystemCA = (stream?["tlsSettings"] as? [String: Any]).flatMap { $0["useSystemCA"] != nil ? boolValue($0["useSystemCA"]) : nil }
                    let disableChromeParrot = ((stream?["finalmask"] as? [String: Any])?["quicParams"] as? [String: Any]).flatMap { boolValue($0["disableChromeParrot"]) ? true : nil }
                    let name = rawTag ?? "VMess \(server)"
                    appendNode(VPNNode(
                        name: name,
                        protocol: .vmess,
                        server: server,
                        port: port,
                        uuid: uuid,
                        security: nonEmpty(stringValue(user["security"])) ?? "auto",
                        alterId: intValue(user["alterId"]) ?? 0,
                        useSystemCA: useSystemCA,
                        wsEarlyData: transport?.type == .ws ? transport?.maxEarlyData : nil,
                        xhttpDisableChromeParrot: disableChromeParrot,
                        transport: transport,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), originalTag: rawTag, detourTag: detourTag)
                }

            case "trojan":
                let servers = extractFlatOrLegacyEntries(from: settings, legacyKey: "servers")
                for srv in servers {
                    guard let rawServer = nonEmpty(stringValue(srv["address"])),
                          let server = nonEmpty(cleanIPv6Host(rawServer)),
                          let port = validatedPort(intValue(srv["port"])),
                          let password = nonEmpty(stringValue(srv["password"]))
                    else {
                        continue
                    }
                    let transport = parseXrayTransport(stream)
                    let secExplicit = (stream?["security"] as? String)?.lowercased()
                    let tls = parseXrayTLS(
                        stream,
                        defaultServer: server,
                        hostFallback: transport?.host,
                        forceTLS: secExplicit != "none"
                    )
                    let useSystemCA = (stream?["tlsSettings"] as? [String: Any]).flatMap { $0["useSystemCA"] != nil ? boolValue($0["useSystemCA"]) : nil }
                    let disableChromeParrot = ((stream?["finalmask"] as? [String: Any])?["quicParams"] as? [String: Any]).flatMap { boolValue($0["disableChromeParrot"]) ? true : nil }
                    let name = rawTag ?? "Trojan \(server)"
                    appendNode(VPNNode(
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
                        subscriptionID: subscriptionID
                    ), originalTag: rawTag, detourTag: detourTag)
                }

            case "shadowsocks", "ss":
                let servers = extractFlatOrLegacyEntries(from: settings, legacyKey: "servers")
                for srv in servers {
                    guard let rawServer = nonEmpty(stringValue(srv["address"])),
                          let server = nonEmpty(cleanIPv6Host(rawServer)),
                          let port = validatedPort(intValue(srv["port"])),
                          let method = nonEmpty(stringValue(srv["method"])),
                          let password = stringValue(srv["password"])
                    else {
                        continue
                    }
                    let name = rawTag ?? "SS \(server)"
                    appendNode(VPNNode(
                        name: name,
                        protocol: .shadowsocks,
                        server: server,
                        port: port,
                        password: password,
                        method: method,
                        subscriptionID: subscriptionID
                    ), originalTag: rawTag, detourTag: detourTag)
                }

            case "hysteria", "hysteria2", "hy2":
                guard let rawServer = nonEmpty(stringValue(settings["address"])),
                      let server = nonEmpty(cleanIPv6Host(rawServer))
                else {
                    continue
                }
                let port: Int
                if let rawPort = settings["port"], !(rawPort is NSNull) {
                    guard let validated = validatedPort(intValue(rawPort)) else {
                        continue
                    }
                    port = validated
                } else {
                    port = 443
                }
                let hySettings = stream?["hysteriaSettings"] as? [String: Any]
                let password = stringValue(hySettings?["auth"]) ?? stringValue(settings["password"]) ?? ""
                let finalmask = stream?["finalmask"] as? [String: Any]
                let udpMasks = finalmask?["udp"] as? [[String: Any]] ?? []
                var obfsType: String?
                var obfsPassword: String?
                for mask in udpMasks {
                    if let mType = nonEmpty(stringValue(mask["type"]))?.lowercased(), mType == "salamander" {
                        let mSettings = mask["settings"] as? [String: Any]
                        obfsType = "salamander"
                        obfsPassword = nonEmpty(stringValue(mSettings?["password"]))
                        break
                    }
                }
                let quicParams = finalmask?["quicParams"] as? [String: Any]
                let upMbps = parseMbps(quicParams?["brutalUp"] ?? quicParams?["up"])
                let downMbps = parseMbps(quicParams?["brutalDown"] ?? quicParams?["down"])
                let tls = parseXrayTLS(stream, defaultServer: server, hostFallback: nil, forceTLS: true)
                let useSystemCA = (stream?["tlsSettings"] as? [String: Any]).flatMap { $0["useSystemCA"] != nil ? boolValue($0["useSystemCA"]) : nil }
                let name = rawTag ?? "Hysteria2 \(server)"
                appendNode(VPNNode(
                    name: name,
                    protocol: .hysteria2,
                    server: server,
                    port: port,
                    password: password,
                    obfsType: obfsType,
                    obfsPassword: obfsPassword,
                    upMbps: upMbps,
                    downMbps: downMbps,
                    useSystemCA: useSystemCA,
                    tls: tls,
                    subscriptionID: subscriptionID
                ), originalTag: rawTag, detourTag: detourTag)

            case "socks", "socks5", "socks4", "socks4a", "socks5h":
                let servers = extractFlatOrLegacyEntries(from: settings, legacyKey: "servers")
                let socksVersion: String?
                switch proto {
                case "socks4": socksVersion = "4"
                case "socks4a": socksVersion = "4a"
                default: socksVersion = nonEmpty(stringValue(settings["version"]))
                }
                for srv in servers {
                    guard let rawServer = nonEmpty(stringValue(srv["address"])),
                          let server = nonEmpty(cleanIPv6Host(rawServer)),
                          let port = validatedPort(intValue(srv["port"]))
                    else {
                        continue
                    }
                    let users = srv["users"] as? [[String: Any]]
                    let user = users?.first
                    let username = nonEmpty(stringValue(user?["user"]) ?? stringValue(srv["user"]) ?? stringValue(srv["username"]))
                    let password = nonEmpty(stringValue(user?["pass"]) ?? stringValue(srv["pass"]) ?? stringValue(srv["password"]))
                    let name = rawTag ?? "SOCKS \(server)"
                    appendNode(VPNNode(
                        name: name,
                        protocol: .socks,
                        server: server,
                        port: port,
                        password: password,
                        method: socksVersion,
                        username: username,
                        subscriptionID: subscriptionID
                    ), originalTag: rawTag, detourTag: detourTag)
                }

            case "http", "https":
                let servers = extractFlatOrLegacyEntries(from: settings, legacyKey: "servers")
                for srv in servers {
                    guard let rawServer = nonEmpty(stringValue(srv["address"])),
                          let server = nonEmpty(cleanIPv6Host(rawServer)),
                          let port = validatedPort(intValue(srv["port"]))
                    else {
                        continue
                    }
                    let users = srv["users"] as? [[String: Any]]
                    let user = users?.first
                    let username = nonEmpty(stringValue(user?["user"]) ?? stringValue(srv["user"]) ?? stringValue(srv["username"]))
                    let password = nonEmpty(stringValue(user?["pass"]) ?? stringValue(srv["pass"]) ?? stringValue(srv["password"]))
                    let tls = parseXrayTLS(stream, defaultServer: server, hostFallback: nil, forceTLS: proto == "https")
                    let useSystemCA = (stream?["tlsSettings"] as? [String: Any]).flatMap { $0["useSystemCA"] != nil ? boolValue($0["useSystemCA"]) : nil }
                    let name = rawTag ?? "HTTP \(server)"
                    appendNode(VPNNode(
                        name: name,
                        protocol: .http,
                        server: server,
                        port: port,
                        password: password,
                        username: username,
                        useSystemCA: useSystemCA,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), originalTag: rawTag, detourTag: detourTag)
                }

            case "wireguard", "wg":
                guard let secretKey = nonEmpty(stringValue(settings["secretKey"]) ?? stringValue(settings["privateKey"]) ?? stringValue(settings["private_key"])),
                      let peers = settings["peers"] as? [[String: Any]]
                else {
                    continue
                }
                let rawAddresses: [String]
                if let arr = settings["address"] as? [Any] {
                    rawAddresses = arr.compactMap { nonEmpty(stringValue($0)) }
                } else if let single = nonEmpty(stringValue(settings["address"])) {
                    rawAddresses = single.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                } else {
                    rawAddresses = []
                }
                let normalizedAddrs = rawAddresses.map { normalizeCIDR($0) }
                let localAddrs = normalizedAddrs.isEmpty ? ["10.0.0.2/32"] : normalizedAddrs
                let mtu = intValue(settings["mtu"]) ?? 1280
                let reserved = parseReserved(settings["reserved"])

                for peer in peers {
                    guard let publicKey = nonEmpty(stringValue(peer["publicKey"]) ?? stringValue(peer["public_key"])),
                          let endpoint = nonEmpty(stringValue(peer["endpoint"])),
                          let (rawServer, port) = splitHostPort(endpoint),
                          let server = nonEmpty(cleanIPv6Host(rawServer))
                    else {
                        continue
                    }
                    let psk = nonEmpty(stringValue(peer["preSharedKey"]) ?? stringValue(peer["presharedKey"]) ?? stringValue(peer["pre_shared_key"]))
                    let allowed = stringArray(peer["allowedIPs"] ?? peer["allowed_ips"])
                    let peerReserved = parseReserved(peer["reserved"]) ?? reserved
                    let name = rawTag ?? "WG \(server)"
                    appendNode(VPNNode(
                        name: name,
                        protocol: .wireguard,
                        server: server,
                        port: port,
                        privateKey: secretKey,
                        publicKey: publicKey,
                        preSharedKey: psk,
                        localAddresses: localAddrs,
                        mtu: mtu,
                        reserved: peerReserved,
                        allowedIPs: allowed.isEmpty ? ["0.0.0.0/0", "::/0"] : allowed,
                        subscriptionID: subscriptionID
                    ), originalTag: rawTag, detourTag: detourTag)
                }

            default:
                break
            }
        }

        // Apply entry-level remarks when present (V2Box / Happ JSON arrays use generic "proxy" tags)
        if let remarks = nonEmpty(remarksOverride) {
            if nodes.count == 1 {
                nodes[0].name = remarks
            } else {
                let genericTags: Set<String> = ["proxy", "out", "outbound", "default", "main"]
                for idx in nodes.indices where genericTags.contains(nodes[idx].name.lowercased()) {
                    nodes[idx].name = "\(remarks) #\(idx + 1)"
                }
            }
        } else if nodes.count == 1, ["proxy", "out", "outbound"].contains(nodes[0].name.lowercased()) {
            nodes[0].name = fallbackName
        }

        // Second pass: resolve detour tag references to node UUIDs
        for entry in pendingDetours {
            if let targetID = idByTag[entry.detourTag], targetID != nodes[entry.nodeIndex].id {
                nodes[entry.nodeIndex].detourNodeID = targetID
            }
        }

        return nodes
    }

    private static func parseXrayTLS(
        _ stream: [String: Any]?,
        defaultServer: String,
        hostFallback: String?,
        forceTLS: Bool
    ) -> VPNTLSConfig? {
        let security = (stream?["security"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? "none"
        let realitySettings = stream?["realitySettings"] as? [String: Any]
        let tlsSettings = (stream?["tlsSettings"] as? [String: Any])
            ?? (stream?["xtlsSettings"] as? [String: Any])
        let realityPubKey = nonEmpty(stringValue(realitySettings?["publicKey"]) ?? stringValue(realitySettings?["pbk"]))

        if security == "reality" || realityPubKey != nil {
            return VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(realitySettings?["serverName"])) ?? hostFallback ?? defaultServer,
                insecure: false,
                alpn: stringArray(realitySettings?["alpn"]),
                fingerprint: nonEmpty(stringValue(realitySettings?["fingerprint"])),
                realityPublicKey: realityPubKey,
                realityShortId: nonEmpty(stringValue(realitySettings?["shortId"]) ?? stringValue(realitySettings?["sid"])),
                realitySpiderX: nonEmpty(stringValue(realitySettings?["spiderX"]) ?? stringValue(realitySettings?["spx"])),
                realityMldsa65Verify: nonEmpty(stringValue(realitySettings?["mldsa65Verify"]) ?? stringValue(realitySettings?["pqv"]))
            )
        }

        if security == "tls" || security == "xtls" || forceTLS {
            let pin = nonEmpty(stringValue(tlsSettings?["pinnedPeerCertSha256"]) ?? stringValue(tlsSettings?["pinnedPeerCertificateChainSha256"]))
            let insecure = pin == nil && boolValue(tlsSettings?["allowInsecure"])
            return VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(tlsSettings?["serverName"])) ?? hostFallback ?? defaultServer,
                insecure: insecure,
                alpn: stringArray(tlsSettings?["alpn"]),
                fingerprint: nonEmpty(stringValue(tlsSettings?["fingerprint"])),
                pinnedPeerCertSha256: pin,
                verifyPeerCertByName: nonEmpty(stringValue(tlsSettings?["verifyPeerCertByName"])),
                echConfigList: nonEmpty(stringValue(tlsSettings?["echConfigList"])),
                echForceQuery: nonEmpty(stringValue(tlsSettings?["echForceQuery"]))
            )
        }

        return nil
    }

    private static func parseXrayTransport(_ stream: [String: Any]?) -> VPNTransportConfig? {
        guard let stream else { return nil }
        let network = (stream["network"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? "tcp"

        switch network {
        case "xhttp", "splithttp":
            let xhttp = (stream["xhttpSettings"] as? [String: Any])
                ?? (stream["splithttpSettings"] as? [String: Any])
            let extraString = XrayConfigGenerator.mergeAndSanitizeXHTTPExtra(
                extra: xhttp?["extra"],
                downloadSettings: xhttp?["downloadSettings"] ?? xhttp?["download-settings"]
            )
            return VPNTransportConfig(
                type: .xhttp,
                path: nonEmpty(stringValue(xhttp?["path"])) ?? "/",
                host: nonEmpty(stringValue(xhttp?["host"])),
                xhttpMode: nonEmpty(stringValue(xhttp?["mode"])),
                xhttpExtra: extraString
            )

        case "kcp", "mkcp":
            let kcp = stream["kcpSettings"] as? [String: Any]
            let legacyHeader = (kcp?["header"] as? [String: Any]).flatMap { nonEmpty(stringValue($0["type"])) }
            var seed = nonEmpty(stringValue(kcp?["seed"]))
            var headerType = (legacyHeader?.lowercased() == "none") ? nil : legacyHeader

            if let finalmask = stream["finalmask"] as? [String: Any],
               let udpMasks = finalmask["udp"] as? [[String: Any]]
            {
                for mask in udpMasks {
                    guard (mask["type"] as? String)?.lowercased() == "mkcp-legacy",
                          let maskSettings = mask["settings"] as? [String: Any]
                    else {
                        continue
                    }
                    if seed == nil, let val = nonEmpty(stringValue(maskSettings["value"])) {
                        seed = val
                    }
                    if headerType == nil, let hdr = nonEmpty(stringValue(maskSettings["header"])), hdr.lowercased() != "none" {
                        headerType = hdr
                    }
                }
            }
            return VPNTransportConfig(
                type: .kcp,
                kcpSeed: seed,
                kcpHeaderType: headerType
            )

        case "ws", "websocket":
            let ws = stream["wsSettings"] as? [String: Any]
            let headers = stringDictionary(ws?["headers"])
            let host = nonEmpty(stringValue(ws?["host"]))
                ?? headers?.first(where: { $0.key.caseInsensitiveCompare("Host") == .orderedSame })?.value
            let rawPath = nonEmpty(stringValue(ws?["path"])) ?? "/"
            let extracted = URIProtocolParsers.extractWebSocketEarlyData(from: rawPath)
            return VPNTransportConfig(
                type: .ws,
                path: extracted.path,
                host: nonEmpty(host),
                headers: headers,
                maxEarlyData: extracted.maxEarlyData,
                earlyDataHeaderName: extracted.headerName
            )

        case "grpc":
            let grpc = stream["grpcSettings"] as? [String: Any]
            return VPNTransportConfig(
                type: .grpc,
                host: nonEmpty(stringValue(grpc?["authority"])),
                serviceName: nonEmpty(stringValue(grpc?["serviceName"])) ?? ""
            )

        case "h2", "h3", "http":
            let http = stream["httpSettings"] as? [String: Any]
            let pathVal = (http?["path"] as? [Any]).flatMap { stringValue($0.first) }
                ?? stringValue(http?["path"])
            let hostVal = (http?["host"] as? [Any]).flatMap { stringValue($0.first) }
                ?? stringValue(http?["host"])
            return VPNTransportConfig(
                type: .http,
                path: nonEmpty(pathVal) ?? "/",
                host: nonEmpty(hostVal)
            )

        case "httpupgrade":
            let hu = stream["httpupgradeSettings"] as? [String: Any]
            let headers = stringDictionary(hu?["headers"])
            let host = nonEmpty(stringValue(hu?["host"]))
                ?? headers?.first(where: { $0.key.caseInsensitiveCompare("Host") == .orderedSame })?.value
            return VPNTransportConfig(
                type: .httpupgrade,
                path: nonEmpty(stringValue(hu?["path"])) ?? "/",
                host: nonEmpty(host),
                headers: headers
            )

        case "tcp", "raw", "":
            let rawOrTCP = (stream["rawSettings"] as? [String: Any])
                ?? (stream["tcpSettings"] as? [String: Any])
            let header = rawOrTCP?["header"] as? [String: Any]
            if (header?["type"] as? String)?.lowercased() == "http" {
                let request = header?["request"] as? [String: Any]
                let pathVal = (request?["path"] as? [Any]).flatMap { stringValue($0.first) }
                    ?? stringValue(request?["path"])
                let reqHeaders = request?["headers"] as? [String: Any]
                let rawHost = reqHeaders?.first(where: { $0.key.caseInsensitiveCompare("Host") == .orderedSame })?.value
                let hostVal = (rawHost as? [Any]).flatMap { stringValue($0.first) }
                    ?? stringValue(rawHost)
                return VPNTransportConfig(
                    type: .tcp,
                    path: nonEmpty(pathVal) ?? "/",
                    host: nonEmpty(hostVal),
                    tcpHeaderType: "http"
                )
            }
            return nil

        default:
            return nil
        }
    }

    // MARK: - sing-box JSON

    private static func extractSingBoxNodes(from json: [String: Any], subscriptionID: UUID?) -> [VPNNode] {
        var nodes: [VPNNode] = []
        var pendingDetours: [(nodeIndex: Int, detourTag: String)] = []
        var idByTag: [String: UUID] = [:]

        func appendNode(_ node: VPNNode, detourTag: String?) {
            idByTag[node.name] = node.id
            if let detourTag, !detourTag.isEmpty {
                pendingDetours.append((nodes.count, detourTag))
            }
            nodes.append(node)
        }

        if let outbounds = json["outbounds"] as? [[String: Any]] {
            for outbound in outbounds {
                guard let type = (outbound["type"] as? String)?.lowercased(),
                      let rawServer = outbound["server"] as? String,
                      !rawServer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      let port = validatedPort(intValue(outbound["server_port"]))
                else {
                    continue
                }
                let server = cleanIPv6Host(rawServer)
                guard !server.isEmpty else {
                    continue
                }
                let tag = (outbound["tag"] as? String) ?? "\(type.uppercased()) \(server)"
                let detourTag = outbound["detour"] as? String
                let tls = parseSingBoxTLS(outbound["tls"] as? [String: Any])
                let transport = parseSingBoxTransport(outbound["transport"] as? [String: Any])

                switch type {
                case "vless":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .vless,
                        server: server,
                        port: port,
                        uuid: outbound["uuid"] as? String,
                        flow: outbound["flow"] as? String,
                        packetEncoding: outbound["packet_encoding"] as? String,
                        transport: transport,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "vmess":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .vmess,
                        server: server,
                        port: port,
                        uuid: outbound["uuid"] as? String,
                        security: outbound["security"] as? String ?? "auto",
                        alterId: intValue(outbound["alter_id"]) ?? 0,
                        transport: transport,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "trojan":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .trojan,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        transport: transport,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "shadowsocks":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .shadowsocks,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        method: outbound["method"] as? String,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "hysteria2":
                    let obfs = outbound["obfs"] as? [String: Any]
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .hysteria2,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        obfsType: obfs?["type"] as? String,
                        obfsPassword: obfs?["password"] as? String,
                        upMbps: intValue(outbound["up_mbps"]),
                        downMbps: intValue(outbound["down_mbps"]),
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "tuic":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .tuic,
                        server: server,
                        port: port,
                        uuid: outbound["uuid"] as? String,
                        password: outbound["password"] as? String,
                        congestionControl: outbound["congestion_control"] as? String ?? "bbr",
                        udpRelayMode: outbound["udp_relay_mode"] as? String ?? "native",
                        zeroRTTHandshake: outbound["zero_rtt_handshake"] as? Bool,
                        heartbeat: outbound["heartbeat"] as? String,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "anytls":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .anytls,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        idleSessionCheckInterval: outbound["idle_session_check_interval"] as? String,
                        idleSessionTimeout: outbound["idle_session_timeout"] as? String,
                        minIdleSession: intValue(outbound["min_idle_session"]),
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "shadowtls":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .shadowtls,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        shadowTLSVersion: intValue(outbound["version"]) ?? 3,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "socks":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .socks,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        method: nonEmpty(stringValue(outbound["version"])),
                        username: outbound["username"] as? String,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "http":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .http,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        username: outbound["username"] as? String,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                case "ssh":
                    appendNode(VPNNode(
                        name: tag,
                        protocol: .ssh,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        privateKey: outbound["private_key"] as? String,
                        username: (outbound["user"] as? String) ?? (outbound["username"] as? String),
                        subscriptionID: subscriptionID
                    ), detourTag: detourTag)
                default:
                    break
                }
            }
        }

        if let endpoints = json["endpoints"] as? [[String: Any]] {
            for endpoint in endpoints {
                guard let type = (endpoint["type"] as? String)?.lowercased(),
                      type == "wireguard",
                      let peers = endpoint["peers"] as? [[String: Any]],
                      let peer = peers.first,
                      let rawServer = peer["address"] as? String,
                      !rawServer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      let port = validatedPort(intValue(peer["port"]))
                else {
                    continue
                }
                let server = cleanIPv6Host(rawServer)
                guard !server.isEmpty else {
                    continue
                }
                let tag = (endpoint["tag"] as? String) ?? "WG \(server)"
                let detourTag = endpoint["detour"] as? String
                appendNode(VPNNode(
                    name: tag,
                    protocol: .wireguard,
                    server: server,
                    port: port,
                    privateKey: endpoint["private_key"] as? String,
                    publicKey: peer["public_key"] as? String,
                    preSharedKey: peer["pre_shared_key"] as? String,
                    localAddresses: endpoint["address"] as? [String],
                    mtu: intValue(endpoint["mtu"]),
                    reserved: parseReserved(peer["reserved"]),
                    allowedIPs: peer["allowed_ips"] as? [String],
                    subscriptionID: subscriptionID
                ), detourTag: detourTag)
            }
        }

        // Second pass: resolve detour tag references to node UUIDs
        for entry in pendingDetours {
            if let targetID = idByTag[entry.detourTag], targetID != nodes[entry.nodeIndex].id {
                nodes[entry.nodeIndex].detourNodeID = targetID
            }
        }

        return nodes
    }

    private static func parseSingBoxTLS(_ dict: [String: Any]?) -> VPNTLSConfig? {
        guard let dict, (dict["enabled"] as? Bool) == true else { return nil }
        let utls = dict["utls"] as? [String: Any]
        let reality = dict["reality"] as? [String: Any]
        let utlsEnabled = (utls?["enabled"] as? Bool) != false
        let realityEnabled = (reality?["enabled"] as? Bool) != false
        let realityPubKey = realityEnabled ? nonEmpty(reality?["public_key"] as? String) : nil
        return VPNTLSConfig(
            enabled: true,
            serverName: nonEmpty(dict["server_name"] as? String),
            insecure: realityPubKey == nil && ((dict["insecure"] as? Bool) ?? false),
            alpn: stringArray(dict["alpn"]),
            fingerprint: utlsEnabled ? nonEmpty(utls?["fingerprint"] as? String) : nil,
            realityPublicKey: realityPubKey,
            realityShortId: realityEnabled ? nonEmpty(reality?["short_id"] as? String) : nil
        )
    }

    private static func parseSingBoxTransport(_ dict: [String: Any]?) -> VPNTransportConfig? {
        guard let dict, let rawType = (dict["type"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else { return nil }
        let type: VPNTransportType?
        switch rawType {
        case "websocket", "ws": type = .ws
        case "h2", "http": type = .http
        case "splithttp", "xhttp": type = .xhttp
        case "mkcp", "kcp": type = .kcp
        case "raw", "tcp": type = .tcp
        default: type = VPNTransportType(rawValue: rawType)
        }
        guard let type else { return nil }
        let headers = dict["headers"] as? [String: String]
        let hostVal: String?
        if let h = dict["host"] as? String {
            hostVal = h
        } else if let hs = dict["host"] as? [String] {
            hostVal = hs.first
        } else {
            hostVal = headers?.first(where: { $0.key.caseInsensitiveCompare("Host") == .orderedSame })?.value
        }
        return VPNTransportConfig(
            type: type,
            path: nonEmpty(dict["path"] as? String),
            host: nonEmpty(hostVal),
            serviceName: nonEmpty(dict["service_name"] as? String),
            headers: headers,
            maxEarlyData: intValue(dict["max_early_data"]),
            earlyDataHeaderName: nonEmpty(dict["early_data_header_name"] as? String)
        )
    }

    // MARK: - Helpers

    private static func extractFlatOrLegacyEntries(from settings: [String: Any], legacyKey: String) -> [[String: Any]] {
        let targetLower = legacyKey.lowercased()
        for (k, v) in settings where k.lowercased() == targetLower {
            if let legacyList = v as? [[String: Any]], !legacyList.isEmpty {
                return legacyList
            }
        }
        for (k, v) in settings where k.lowercased() == "address" {
            if nonEmpty(stringValue(v)) != nil {
                return [settings]
            }
        }
        return []
    }

    private static func stripBOM(_ text: String) -> String {
        UniversalLinkResolver.stripInvisibleCharacters(text)
    }

    private static func validatedPort(_ port: Int?) -> Int? {
        guard let port, (1...65535).contains(port) else { return nil }
        return port
    }

    private static func cleanIPv6Host(_ host: String) -> String {
        VPNNode.normalizeHost(host)
    }

    private static func normalizeCIDR(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("/") else { return trimmed }
        return trimmed.contains(":") ? "\(trimmed)/128" : "\(trimmed)/32"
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

    private static func parseReserved(_ value: Any?) -> [Int]? {
        if let arr = value as? [Any] {
            let ints = arr.compactMap { intValue($0) }.filter { (0...255).contains($0) }
            return (arr.count == 3 && ints.count == 3) ? ints : nil
        }
        guard let str = nonEmpty(stringValue(value)) else { return nil }
        if str.contains(",") {
            let parts = str.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard parts.count == 3 else { return nil }
            let ints = parts.compactMap(Int.init).filter { (0...255).contains($0) }
            return ints.count == 3 ? ints : nil
        }
        if let data = Base64Helper.decodeData(str), data.count == 3 {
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

    private static func boolValue(_ value: Any?) -> Bool {
        switch value {
        case let b as Bool: return b
        case let n as NSNumber: return n.boolValue
        case let s as String:
            let l = s.lowercased()
            return l == "true" || l == "1" || l == "yes"
        default: return false
        }
    }

    private static func stringArray(_ value: Any?) -> [String] {
        guard let arr = value as? [Any] else { return [] }
        return arr.compactMap { nonEmpty(stringValue($0)) }
    }

    private static func stringDictionary(_ value: Any?) -> [String: String]? {
        guard let raw = value as? [String: Any] else { return nil }
        var out: [String: String] = [:]
        for (k, v) in raw {
            if let s = stringValue(v) {
                out[k] = s
            }
        }
        return out.isEmpty ? nil : out
    }

    private static func parseMbps(_ value: Any?) -> Int? {
        ClashYAMLParser.parseMbps(value)
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}
