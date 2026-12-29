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
        var cleaned = yamlString
        while cleaned.hasPrefix("\u{FEFF}") {
            cleaned.removeFirst()
        }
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

    private static func cleanIPv6Host(_ host: String) -> String {
        host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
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
        let useSystemCA = dict["use-system-ca"] != nil || dict["useSystemCA"] != nil
            ? (boolValue(dict["use-system-ca"]) || boolValue(dict["useSystemCA"]))
            : nil
        let xhttpOpts = (dict["xhttp-opts"] as? [String: Any]) ?? (dict["splithttp-opts"] as? [String: Any])
        let disableChromeParrot = (boolValue(dict["disable-chrome-parrot"]) || boolValue(xhttpOpts?["disable-chrome-parrot"])) ? true : nil

        switch type {
        case "vless":
            guard let uuid = nonEmpty(stringValue(dict["uuid"])) else { return nil }
            let transport = parseClashTransport(dict)
            let realityOpts = dict["reality-opts"] as? [String: Any]
            let realityPubKey = nonEmpty(stringValue(realityOpts?["public-key"]))
            let tlsEnabled = boolValue(dict["tls"]) || realityPubKey != nil
            let rawEnc = nonEmpty(stringValue(dict["encryption"]))
            let vlessEnc = (rawEnc?.lowercased() == "none") ? nil : rawEnc
            let pin = nonEmpty(stringValue(dict["fingerprint"]) ?? stringValue(dict["pcs"]))
            let insecure = pin == nil && realityPubKey == nil && boolValue(dict["skip-cert-verify"])
            let tls = tlsEnabled ? VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(dict["servername"])) ?? nonEmpty(stringValue(dict["sni"])) ?? nonEmpty(transport?.host) ?? server,
                insecure: insecure,
                alpn: stringArray(dict["alpn"]),
                fingerprint: nonEmpty(stringValue(dict["client-fingerprint"])),
                realityPublicKey: realityPubKey,
                realityShortId: nonEmpty(stringValue(realityOpts?["short-id"])),
                pinnedPeerCertSha256: pin,
                verifyPeerCertByName: nonEmpty(stringValue(dict["vcn"])),
                realitySpiderX: nonEmpty(stringValue(realityOpts?["spider-x"]) ?? stringValue(realityOpts?["spiderX"])),
                realityMldsa65Verify: nonEmpty(stringValue(realityOpts?["mldsa65-verify"]) ?? stringValue(realityOpts?["pqv"]))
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
            let pin = nonEmpty(stringValue(dict["fingerprint"]) ?? stringValue(dict["pcs"]))
            let insecure = pin == nil && boolValue(dict["skip-cert-verify"])
            let tls = tlsEnabled ? VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(dict["servername"])) ?? nonEmpty(stringValue(dict["sni"])) ?? nonEmpty(transport?.host) ?? server,
                insecure: insecure,
                alpn: stringArray(dict["alpn"]),
                fingerprint: nonEmpty(stringValue(dict["client-fingerprint"])),
                pinnedPeerCertSha256: pin,
                verifyPeerCertByName: nonEmpty(stringValue(dict["vcn"]))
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
            let pin = nonEmpty(stringValue(dict["fingerprint"]) ?? stringValue(dict["pcs"]))
            let insecure = pin == nil && boolValue(dict["skip-cert-verify"])
            let tls = VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(dict["sni"])) ?? nonEmpty(stringValue(dict["servername"])) ?? nonEmpty(transport?.host) ?? server,
                insecure: insecure,
                alpn: stringArray(dict["alpn"]),
                fingerprint: nonEmpty(stringValue(dict["client-fingerprint"])),
                pinnedPeerCertSha256: pin,
                verifyPeerCertByName: nonEmpty(stringValue(dict["vcn"]))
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
            let pin = nonEmpty(stringValue(dict["fingerprint"]) ?? stringValue(dict["pcs"]))
            let insecure = pin == nil && boolValue(dict["skip-cert-verify"])
            let tls = VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(dict["sni"])) ?? server,
                insecure: insecure,
                alpn: stringArray(dict["alpn"]),
                fingerprint: nonEmpty(stringValue(dict["client-fingerprint"])),
                pinnedPeerCertSha256: pin,
                verifyPeerCertByName: nonEmpty(stringValue(dict["vcn"]))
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
            let alpnList = stringArray(dict["alpn"])
            let tls = VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(dict["sni"])) ?? nonEmpty(stringValue(dict["servername"])) ?? server,
                insecure: boolValue(dict["skip-cert-verify"]),
                alpn: alpnList.isEmpty ? ["h3"] : alpnList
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
            let tls = tlsEnabled ? VPNTLSConfig(
                enabled: true,
                serverName: nonEmpty(stringValue(dict["sni"])) ?? server,
                insecure: boolValue(dict["skip-cert-verify"])
            ) : nil
            return VPNNode(
                name: name,
                protocol: .http,
                server: server,
                port: port,
                password: nonEmpty(stringValue(dict["password"])),
                username: nonEmpty(stringValue(dict["username"])),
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
            return VPNTransportConfig(
                type: .grpc,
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
            let extraString: String?
            if let s = nonEmpty(stringValue(opts?["extra"])) {
                extraString = s
            } else if let obj = opts?["extra"],
                      JSONSerialization.isValidJSONObject(obj),
                      let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
                      let serialized = String(data: data, encoding: .utf8)
            {
                extraString = serialized
            } else {
                extraString = nil
            }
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
            let l = s.lowercased()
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
