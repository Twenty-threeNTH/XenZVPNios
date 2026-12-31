#if canImport(CoreFoundation)
import CoreFoundation
#endif
import Foundation
import Yams

public enum ClashYAMLParser {
    private static let maxPayloadBytes = 5 * 1024 * 1024
    private static let maxNodes = 2000
    private static let maxYAMLAliases = 256

    public static func parse(yamlString: String, subscriptionID: UUID? = nil) -> [VPNNode] {
        guard yamlString.utf8.count <= maxPayloadBytes else { return [] }
        // Guard against YAML billion-laughs / anchor-alias amplification bombs before invoking libyaml.
        var aliasCount = 0
        var depthEstimate = 0
        var maxDepth = 0
        for byte in yamlString.utf8 {
            if byte == 0x2A || byte == 0x26 { // '*' or '&'
                aliasCount += 1
                if aliasCount > maxYAMLAliases { return [] }
            } else if byte == 0x7B || byte == 0x5B { // '{' or '['
                depthEstimate += 1
                if depthEstimate > maxDepth { maxDepth = depthEstimate }
                if maxDepth > 64 { return [] }
            } else if byte == 0x7D || byte == 0x5D { // '}' or ']'
                depthEstimate = max(0, depthEstimate - 1)
            }
        }
        let cleaned = UniversalLinkResolver.sanitizeInput(yamlString)
        guard let root = try? Yams.load(yaml: cleaned) as? [String: Any],
              let proxies = root["proxies"] as? [[String: Any]]
        else {
            return []
        }

        var nodes: [VPNNode] = []
        var dialerProxyLinks: [(index: Int, targetName: String)] = []
        for proxy in proxies.prefix(maxNodes) {
            guard let node = parseProxy(proxy, subscriptionID: subscriptionID) else { continue }
            let index = nodes.count
            nodes.append(node)
            if let dialer = nonEmpty(stringValue(proxy["dialer-proxy"])) {
                dialerProxyLinks.append((index: index, targetName: dialer))
            }
        }

        if !dialerProxyLinks.isEmpty {
            var idByName: [String: UUID] = [:]
            for node in nodes where idByName[node.name] == nil {
                idByName[node.name] = node.id
            }
            for link in dialerProxyLinks {
                if let targetID = idByName[link.targetName], targetID != nodes[link.index].id {
                    nodes[link.index].detourNodeID = targetID
                }
            }
        }
        return nodes
    }

    private static let uTLSProfileNames: Set<String> = [
        "chrome", "firefox", "safari", "ios", "android", "edge",
        "360", "qq", "random", "randomized", "none",
    ]

    private static func looksLikeUTLSFingerprint(_ value: String) -> Bool {
        uTLSProfileNames.contains(value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }

    private static func ciValue(_ dict: [String: Any], keys: [String]) -> Any? {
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

    private static func extractTLSFields(from dict: [String: Any]) -> (pin: String?, uTLSFingerprint: String?, vcn: String?) {
        let explicitPin = nonEmpty(stringValue(ciValue(dict, keys: [
            "pcs", "pinSHA256", "pin-sha256", "pinned-peer-cert-sha256", "pinnedPeerCertSha256",
        ])))
        let rawFingerprint = nonEmpty(stringValue(ciValue(dict, keys: ["fingerprint"])))
        let rawClientFP = nonEmpty(stringValue(ciValue(dict, keys: ["client-fingerprint", "clientFingerprint"])))
        let pin: String?
        if let explicitPin {
            pin = explicitPin
        } else if let rawFingerprint, !looksLikeUTLSFingerprint(rawFingerprint) {
            pin = rawFingerprint
        } else {
            pin = nil
        }
        let uTLSFP: String?
        if let rawClientFP {
            uTLSFP = rawClientFP
        } else if let rawFingerprint, looksLikeUTLSFingerprint(rawFingerprint), rawFingerprint.lowercased() != "none" {
            uTLSFP = rawFingerprint
        } else {
            uTLSFP = nil
        }
        let vcn = nonEmpty(stringValue(ciValue(dict, keys: ["vcn", "verify-peer-cert-by-name", "verifyPeerCertByName"])))
        return (pin, uTLSFP, vcn)
    }

    private static func extractRealityOpts(from dict: [String: Any]) -> (pubKey: String?, shortId: String?, spiderX: String?, pqv: String?) {
        guard let realityOpts = ciValue(dict, keys: ["reality-opts", "realityOpts"]) as? [String: Any] else {
            return (nil, nil, nil, nil)
        }
        return (
            pubKey: nonEmpty(stringValue(ciValue(realityOpts, keys: ["public-key", "publicKey", "pbk"]))),
            shortId: nonEmpty(stringValue(ciValue(realityOpts, keys: ["short-id", "shortId", "sid"]))),
            spiderX: nonEmpty(stringValue(ciValue(realityOpts, keys: ["spider-x", "spiderX", "spx"]))),
            pqv: nonEmpty(stringValue(ciValue(realityOpts, keys: ["mldsa65-verify", "mldsa65Verify", "pqv"])))
        )
    }

    private static func cleanIPv6Host(_ host: String) -> String {
        VPNNode.normalizeHost(host)
    }

    private static func parseProxy(_ dict: [String: Any], subscriptionID: UUID?) -> VPNNode? {
        guard let type = stringValue(dict["type"])?.lowercased(),
              let name = nonEmpty(stringValue(dict["name"])),
              let rawServer = nonEmpty(stringValue(dict["server"])),
              let port = validatedPort(intValue(dict["port"]))
        else {
            return nil
        }
        let server = cleanIPv6Host(rawServer)
        guard !server.isEmpty else { return nil }
        let useSystemCA = (ciValue(dict, keys: ["use-system-ca", "useSystemCA"]) != nil)
            ? boolValue(ciValue(dict, keys: ["use-system-ca", "useSystemCA"]))
            : nil
        let xhttpOpts = (dict["xhttp-opts"] as? [String: Any]) ?? (dict["splithttp-opts"] as? [String: Any])
        let disableChromeParrot = (boolValue(ciValue(dict, keys: ["disable-chrome-parrot", "disableChromeParrot"]))
            || boolValue(xhttpOpts.flatMap { ciValue($0, keys: ["disable-chrome-parrot", "disableChromeParrot"]) })) ? true : nil

        switch type {
        case "vless":
            guard let uuid = nonEmpty(stringValue(dict["uuid"])) else { return nil }
            let transport = parseClashTransport(dict)
            let reality = extractRealityOpts(from: dict)
            let tlsFields = extractTLSFields(from: dict)
            let tlsEnabled = boolValue(dict["tls"]) || reality.pubKey != nil
            let rawEnc = nonEmpty(stringValue(dict["encryption"]))
            let vlessEnc = (rawEnc?.lowercased() == "none") ? nil : rawEnc
            let insecure = tlsFields.pin == nil && reality.pubKey == nil && boolValue(ciValue(dict, keys: ["skip-cert-verify", "skipCertVerify"]))
            let tls = tlsEnabled ? VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(ciValue(dict, keys: ["servername", "serverName", "sni"]))) ?? nonEmpty(transport?.host) ?? server,
                insecure: insecure,
                alpn: stringArray(ciValue(dict, keys: ["alpn"])),
                fingerprint: tlsFields.uTLSFingerprint,
                realityPublicKey: reality.pubKey,
                realityShortId: reality.shortId,
                pinnedPeerCertSha256: tlsFields.pin,
                verifyPeerCertByName: tlsFields.vcn,
                realitySpiderX: reality.spiderX,
                realityMldsa65Verify: reality.pqv
            ) : nil
            return VPNNode(
                name: name,
                protocol: .vless,
                server: server,
                port: port,
                uuid: uuid,
                flow: nonEmpty(stringValue(dict["flow"])),
                vlessEncryption: vlessEnc,
                packetEncoding: nonEmpty(stringValue(dict["packet-encoding"])),
                useSystemCA: useSystemCA,
                wsEarlyData: transport?.type == .ws ? transport?.maxEarlyData : nil,
                xhttpDisableChromeParrot: disableChromeParrot,
                transport: transport,
                tls: tls,
                subscriptionID: subscriptionID
            )

        case "vmess":
            guard let uuid = nonEmpty(stringValue(dict["uuid"])) else { return nil }
            let tlsEnabled = boolValue(dict["tls"])
            let transport = parseClashTransport(dict)
            let tlsFields = extractTLSFields(from: dict)
            let insecure = tlsFields.pin == nil && boolValue(ciValue(dict, keys: ["skip-cert-verify", "skipCertVerify"]))
            let tls = tlsEnabled ? VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(ciValue(dict, keys: ["servername", "serverName", "sni"]))) ?? nonEmpty(transport?.host) ?? server,
                insecure: insecure,
                alpn: stringArray(ciValue(dict, keys: ["alpn"])),
                fingerprint: tlsFields.uTLSFingerprint,
                pinnedPeerCertSha256: tlsFields.pin,
                verifyPeerCertByName: tlsFields.vcn
            ) : nil
            return VPNNode(
                name: name,
                protocol: .vmess,
                server: server,
                port: port,
                uuid: uuid,
                security: nonEmpty(stringValue(dict["cipher"])) ?? "auto",
                alterId: intValue(dict["alterId"]) ?? 0,
                useSystemCA: useSystemCA,
                wsEarlyData: transport?.type == .ws ? transport?.maxEarlyData : nil,
                xhttpDisableChromeParrot: disableChromeParrot,
                transport: transport,
                tls: tls,
                subscriptionID: subscriptionID
            )

        case "trojan":
            guard let password = nonEmpty(stringValue(dict["password"])) else { return nil }
            let transport = parseClashTransport(dict)
            let reality = extractRealityOpts(from: dict)
            let tlsFields = extractTLSFields(from: dict)
            let insecure = tlsFields.pin == nil && reality.pubKey == nil && boolValue(ciValue(dict, keys: ["skip-cert-verify", "skipCertVerify"]))
            let tls = VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(ciValue(dict, keys: ["sni", "servername", "serverName"]))) ?? nonEmpty(transport?.host) ?? server,
                insecure: insecure,
                alpn: stringArray(ciValue(dict, keys: ["alpn"])),
                fingerprint: tlsFields.uTLSFingerprint,
                realityPublicKey: reality.pubKey,
                realityShortId: reality.shortId,
                pinnedPeerCertSha256: tlsFields.pin,
                verifyPeerCertByName: tlsFields.vcn,
                realitySpiderX: reality.spiderX,
                realityMldsa65Verify: reality.pqv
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
                subscriptionID: subscriptionID
            )

        case "ss", "shadowsocks":
            guard let cipher = nonEmpty(stringValue(dict["cipher"])),
                  let password = stringValue(dict["password"])
            else {
                return nil
            }
            return VPNNode(
                name: name,
                protocol: .shadowsocks,
                server: server,
                port: port,
                password: password,
                method: cipher,
                subscriptionID: subscriptionID
            )

        case "hysteria2", "hy2":
            guard let password = stringValue(dict["password"]) else { return nil }
            let tlsFields = extractTLSFields(from: dict)
            let insecure = tlsFields.pin == nil && boolValue(ciValue(dict, keys: ["skip-cert-verify", "skipCertVerify"]))
            let tls = VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(ciValue(dict, keys: ["sni", "servername", "serverName"]))) ?? server,
                insecure: insecure,
                alpn: stringArray(ciValue(dict, keys: ["alpn"])),
                fingerprint: tlsFields.uTLSFingerprint,
                pinnedPeerCertSha256: tlsFields.pin,
                verifyPeerCertByName: tlsFields.vcn
            )
            return VPNNode(
                name: name,
                protocol: .hysteria2,
                server: server,
                port: port,
                password: password,
                obfsType: nonEmpty(stringValue(dict["obfs"])),
                obfsPassword: nonEmpty(stringValue(dict["obfs-password"])),
                upMbps: parseMbps(dict["up"]),
                downMbps: parseMbps(dict["down"]),
                useSystemCA: useSystemCA,
                tls: tls,
                subscriptionID: subscriptionID
            )

        case "wireguard", "wg":
            guard let privateKey = nonEmpty(stringValue(dict["private-key"])),
                  let publicKey = nonEmpty(stringValue(dict["public-key"]))
            else {
                return nil
            }
            var addresses: [String] = []
            if let ip = nonEmpty(stringValue(dict["ip"])) {
                addresses.append(ip.contains("/") ? ip : "\(ip)/32")
            }
            if let ipv6 = nonEmpty(stringValue(dict["ipv6"])) {
                addresses.append(ipv6.contains("/") ? ipv6 : "\(ipv6)/128")
            }
            let reserved = parseReserved(dict["reserved"])

            return VPNNode(
                name: name,
                protocol: .wireguard,
                server: server,
                port: port,
                privateKey: privateKey,
                publicKey: publicKey,
                preSharedKey: nonEmpty(stringValue(dict["pre-shared-key"]) ?? stringValue(dict["preshared-key"])),
                localAddresses: addresses.isEmpty ? ["10.0.0.2/32"] : addresses,
                mtu: intValue(dict["mtu"]) ?? 1280,
                reserved: reserved,
                allowedIPs: ["0.0.0.0/0", "::/0"],
                subscriptionID: subscriptionID
            )

        case "tuic":
            guard let uuid = nonEmpty(stringValue(dict["uuid"])) else { return nil }
            let alpnList = stringArray(ciValue(dict, keys: ["alpn"]))
            let tlsFields = extractTLSFields(from: dict)
            let tls = VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(ciValue(dict, keys: ["sni", "servername", "serverName"]))) ?? server,
                insecure: tlsFields.pin == nil && boolValue(ciValue(dict, keys: ["skip-cert-verify", "skipCertVerify"])),
                alpn: alpnList.isEmpty ? ["h3"] : alpnList,
                fingerprint: tlsFields.uTLSFingerprint,
                pinnedPeerCertSha256: tlsFields.pin,
                verifyPeerCertByName: tlsFields.vcn
            )
            return VPNNode(
                name: name,
                protocol: .tuic,
                server: server,
                port: port,
                uuid: uuid,
                password: stringValue(dict["password"]) ?? "",
                congestionControl: nonEmpty(stringValue(dict["congestion-controller"]) ?? stringValue(dict["congestion-control"])) ?? "bbr",
                udpRelayMode: nonEmpty(stringValue(dict["udp-relay-mode"])) ?? "native",
                zeroRTTHandshake: boolValue(dict["reduce-rtt"]),
                heartbeat: nonEmpty(stringValue(dict["heartbeat-interval"]) ?? stringValue(dict["heartbeat"])),
                tls: tls,
                subscriptionID: subscriptionID
            )

        case "anytls":
            guard let password = stringValue(dict["password"]) else { return nil }
            let tls = VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(dict["sni"])) ?? nonEmpty(stringValue(dict["servername"])) ?? server,
                insecure: boolValue(dict["skip-cert-verify"]),
                alpn: stringArray(dict["alpn"]),
                fingerprint: nonEmpty(stringValue(dict["client-fingerprint"]))
            )
            return VPNNode(
                name: name,
                protocol: .anytls,
                server: server,
                port: port,
                password: password,
                idleSessionCheckInterval: nonEmpty(stringValue(dict["idle-session-check-interval"])),
                idleSessionTimeout: nonEmpty(stringValue(dict["idle-session-timeout"])),
                minIdleSession: intValue(dict["min-idle-session"]),
                tls: tls,
                subscriptionID: subscriptionID
            )

        case "shadowtls":
            let version = intValue(dict["version"]) ?? 3
            let tls = VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(dict["sni"])) ?? nonEmpty(stringValue(dict["servername"])) ?? server,
                insecure: boolValue(dict["skip-cert-verify"]),
                alpn: stringArray(dict["alpn"]),
                fingerprint: nonEmpty(stringValue(dict["client-fingerprint"]))
            )
            return VPNNode(
                name: name,
                protocol: .shadowtls,
                server: server,
                port: port,
                password: stringValue(dict["password"]),
                shadowTLSVersion: max(1, min(3, version)),
                tls: tls,
                subscriptionID: subscriptionID
            )

        case "socks5", "socks5h", "socks4", "socks4a", "socks":
            let socksVersion: String?
            switch type {
            case "socks4": socksVersion = "4"
            case "socks4a": socksVersion = "4a"
            default: socksVersion = nonEmpty(stringValue(dict["version"]))
            }
            return VPNNode(
                name: name,
                protocol: .socks,
                server: server,
                port: port,
                password: nonEmpty(stringValue(dict["password"])),
                method: socksVersion,
                username: nonEmpty(stringValue(dict["username"])),
                subscriptionID: subscriptionID
            )

        case "ssh":
            return VPNNode(
                name: name,
                protocol: .ssh,
                server: server,
                port: port,
                password: nonEmpty(stringValue(dict["password"])),
                privateKey: nonEmpty(stringValue(dict["private-key"]) ?? stringValue(dict["private_key"])),
                username: nonEmpty(stringValue(dict["username"]) ?? stringValue(dict["user"])),
                subscriptionID: subscriptionID
            )

        case "http":
            let tlsEnabled = boolValue(dict["tls"])
            let tlsFields = extractTLSFields(from: dict)
            let insecure = tlsFields.pin == nil && boolValue(ciValue(dict, keys: ["skip-cert-verify", "skipCertVerify"]))
            let tls = tlsEnabled ? VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(ciValue(dict, keys: ["sni", "servername", "serverName"]))) ?? server,
                insecure: insecure,
                alpn: stringArray(ciValue(dict, keys: ["alpn"])),
                fingerprint: tlsFields.uTLSFingerprint,
                pinnedPeerCertSha256: tlsFields.pin,
                verifyPeerCertByName: tlsFields.vcn
            ) : nil
            return VPNNode(
                name: name,
                protocol: .http,
                server: server,
                port: port,
                password: nonEmpty(stringValue(dict["password"])),
                username: nonEmpty(stringValue(dict["username"])),
                useSystemCA: useSystemCA,
                tls: tls,
                subscriptionID: subscriptionID
            )

        default:
            return nil
        }
    }

    private static func parseClashTransport(_ dict: [String: Any]) -> VPNTransportConfig? {
        guard let network = stringValue(dict["network"])?.lowercased() else { return nil }
        switch network {
        case "ws":
            let opts = dict["ws-opts"] as? [String: Any]
            let headers = opts?["headers"] as? [String: Any]
            var strHeaders: [String: String] = [:]
            headers?.forEach { strHeaders[$0.key] = String(describing: $0.value) }
            let host = strHeaders.first(where: { $0.key.caseInsensitiveCompare("Host") == .orderedSame })?.value
                ?? stringValue(opts?["host"])
            let rawPath = nonEmpty(stringValue(opts?["path"])) ?? "/"
            var maxEarlyData = intValue(opts?["max-early-data"])
            var earlyDataHeader = nonEmpty(stringValue(opts?["early-data-header-name"]))
            let normalizedPath: String
            if let ed = maxEarlyData, ed > 0 {
                normalizedPath = rawPath
                if earlyDataHeader == nil {
                    earlyDataHeader = "Sec-WebSocket-Protocol"
                }
            } else {
                let extracted = URIProtocolParsers.extractWebSocketEarlyData(from: rawPath)
                normalizedPath = extracted.path
                maxEarlyData = extracted.maxEarlyData
                if earlyDataHeader == nil {
                    earlyDataHeader = extracted.headerName
                }
            }
            return VPNTransportConfig(
                type: .ws,
                path: normalizedPath,
                host: nonEmpty(host),
                headers: strHeaders.isEmpty ? nil : strHeaders,
                maxEarlyData: (maxEarlyData ?? 0) > 0 ? maxEarlyData : nil,
                earlyDataHeaderName: (maxEarlyData ?? 0) > 0 ? earlyDataHeader : nil
            )
        case "grpc":
            let opts = dict["grpc-opts"] as? [String: Any]
            let authority = opts.flatMap { nonEmpty(stringValue(ciValue($0, keys: ["authority", "host"]))) }
            return VPNTransportConfig(
                type: .grpc,
                host: authority,
                serviceName: nonEmpty(stringValue(opts?["grpc-service-name"])) ?? ""
            )
        case "h2", "http":
            let opts = dict["h2-opts"] as? [String: Any] ?? dict["http-opts"] as? [String: Any]
            let pathVal = (opts?["path"] as? [String])?.first ?? stringValue(opts?["path"])
            let hostVal = (opts?["host"] as? [String])?.first ?? stringValue(opts?["host"])
            return VPNTransportConfig(
                type: .http,
                path: nonEmpty(pathVal) ?? "/",
                host: nonEmpty(hostVal)
            )
        case "xhttp", "splithttp":
            let opts = (dict["xhttp-opts"] as? [String: Any]) ?? (dict["splithttp-opts"] as? [String: Any])
            let extraString = XrayConfigGenerator.mergeAndSanitizeXHTTPExtra(
                extra: opts.flatMap { ciValue($0, keys: ["extra"]) },
                downloadSettings: opts.flatMap { ciValue($0, keys: ["downloadSettings", "download-settings"]) }
            )
            return VPNTransportConfig(
                type: .xhttp,
                path: nonEmpty(stringValue(opts?["path"])) ?? "/",
                host: nonEmpty(stringValue(opts?["host"])),
                xhttpMode: nonEmpty(stringValue(opts?["mode"])),
                xhttpExtra: extraString
            )
        case "kcp", "mkcp":
            let opts = dict["kcp-opts"] as? [String: Any]
            let headerType = nonEmpty(stringValue(opts?["header-type"]) ?? stringValue(opts?["type"]))
            return VPNTransportConfig(
                type: .kcp,
                kcpSeed: nonEmpty(stringValue(opts?["seed"])),
                kcpHeaderType: (headerType?.lowercased() == "none") ? nil : headerType
            )
        case "httpupgrade":
            let opts = (dict["httpupgrade-opts"] as? [String: Any]) ?? (dict["ws-opts"] as? [String: Any])
            let headers = opts?["headers"] as? [String: Any]
            var strHeaders: [String: String] = [:]
            headers?.forEach { strHeaders[$0.key] = String(describing: $0.value) }
            let host = nonEmpty(stringValue(opts?["host"]))
                ?? strHeaders.first(where: { $0.key.caseInsensitiveCompare("Host") == .orderedSame })?.value
            let rawPath = nonEmpty(stringValue(opts?["path"])) ?? "/"
            return VPNTransportConfig(
                type: .httpupgrade,
                path: rawPath,
                host: nonEmpty(host),
                headers: strHeaders.isEmpty ? nil : strHeaders
            )
        default:
            return nil
        }
    }

    private static func validatedPort(_ port: Int?) -> Int? {
        guard let port, (1...65535).contains(port) else { return nil }
        return port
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
            let l = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return l == "true" || l == "1" || l == "yes"
        default: return false
        }
    }

    private static func stringArray(_ value: Any?) -> [String] {
        guard let arr = value as? [Any] else { return [] }
        return arr.compactMap { nonEmpty(stringValue($0)) }
    }

    internal static func parseMbps(_ value: Any?) -> Int? {
        if let i = intValue(value) { return i }
        guard let raw = stringValue(value)?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return nil
        }
        let lower = raw.lowercased()
        let numberPart = lower.prefix(while: { $0.isNumber || $0 == "." })
        guard let numeric = Double(numberPart), numeric.isFinite, numeric > 0 else {
            return nil
        }
        let unit = lower.dropFirst(numberPart.count).trimmingCharacters(in: .whitespacesAndNewlines)
        let mbps: Double
        if unit.hasPrefix("g") {
            mbps = numeric * 1000.0
        } else if unit.hasPrefix("k") {
            mbps = numeric / 1000.0
        } else if unit == "bps" || unit == "b/s" {
            mbps = numeric / 1_000_000.0
        } else {
            mbps = numeric
        }
        return max(1, Int(mbps.rounded()))
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}
