import Foundation

public enum SubscriptionParser {
    public enum ParserError: LocalizedError {
        case emptyPayload
        case noValidNodes

        public var errorDescription: String? {
            switch self {
            case .emptyPayload:
                return "The subscription payload is empty."
            case .noValidNodes:
                return "No supported VPN configurations were found in the payload."
            }
        }
    }

    public static func parse(
        rawPayload: String,
        fallbackName: String = "Imported",
        subscriptionID: UUID? = nil
    ) throws -> ImportResult {
        let trimmed = rawPayload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ParserError.emptyPayload
        }

        // 1. sing-box JSON
        if trimmed.hasPrefix("{"), let data = trimmed.data(using: .utf8),
           let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
           (json["outbounds"] != nil || json["endpoints"] != nil)
        {
            let nodes = extractSingBoxNodes(from: json, subscriptionID: subscriptionID)
            return ImportResult(format: .singBoxJSON, nodes: nodes, rawSingBoxConfig: trimmed)
        }

        // 2. Clash / Mihomo YAML
        if trimmed.contains("proxies:") {
            let clashNodes = ClashYAMLParser.parse(yamlString: trimmed, subscriptionID: subscriptionID)
            if !clashNodes.isEmpty {
                return ImportResult(format: .clashYAML, nodes: clashNodes)
            }
        }

        // 3. WireGuard .conf INI
        let lower = trimmed.lowercased()
        if lower.contains("[interface]") && lower.contains("[peer]") {
            let wgNodes = URIProtocolParsers.parseWireGuardConf(
                trimmed,
                fallbackName: fallbackName,
                subscriptionID: subscriptionID
            )
            if !wgNodes.isEmpty {
                return ImportResult(format: .wireGuardConf, nodes: wgNodes)
            }
        }

        // 4. Base64 or plaintext URI list
        let uriText: String
        if Base64Helper.looksLikeBase64Payload(trimmed), let decoded = Base64Helper.decodeString(trimmed) {
            uriText = decoded
        } else {
            uriText = trimmed
        }

        let nodes = uriText
            .components(separatedBy: .newlines)
            .compactMap { URIProtocolParsers.parseNode(from: $0, subscriptionID: subscriptionID) }

        guard !nodes.isEmpty else {
            throw ParserError.noValidNodes
        }
        return ImportResult(format: .uriList, nodes: nodes)
    }

    private static func extractSingBoxNodes(from json: [String: Any], subscriptionID: UUID?) -> [VPNNode] {
        var nodes: [VPNNode] = []

        if let outbounds = json["outbounds"] as? [[String: Any]] {
            for outbound in outbounds {
                guard let type = (outbound["type"] as? String)?.lowercased(),
                      let server = outbound["server"] as? String,
                      let port = outbound["server_port"] as? Int
                else {
                    continue
                }
                let tag = (outbound["tag"] as? String) ?? "\(type.uppercased()) \(server)"
                let tls = parseSingBoxTLS(outbound["tls"] as? [String: Any])
                let transport = parseSingBoxTransport(outbound["transport"] as? [String: Any])

                switch type {
                case "vless":
                    nodes.append(VPNNode(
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
                    ))
                case "vmess":
                    nodes.append(VPNNode(
                        name: tag,
                        protocol: .vmess,
                        server: server,
                        port: port,
                        uuid: outbound["uuid"] as? String,
                        security: outbound["security"] as? String ?? "auto",
                        alterId: outbound["alter_id"] as? Int ?? 0,
                        transport: transport,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ))
                case "trojan":
                    nodes.append(VPNNode(
                        name: tag,
                        protocol: .trojan,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        transport: transport,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ))
                case "shadowsocks":
                    nodes.append(VPNNode(
                        name: tag,
                        protocol: .shadowsocks,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        method: outbound["method"] as? String,
                        subscriptionID: subscriptionID
                    ))
                case "hysteria2":
                    let obfs = outbound["obfs"] as? [String: Any]
                    nodes.append(VPNNode(
                        name: tag,
                        protocol: .hysteria2,
                        server: server,
                        port: port,
                        password: outbound["password"] as? String,
                        obfsType: obfs?["type"] as? String,
                        obfsPassword: obfs?["password"] as? String,
                        upMbps: outbound["up_mbps"] as? Int,
                        downMbps: outbound["down_mbps"] as? Int,
                        tls: tls,
                        subscriptionID: subscriptionID
                    ))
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
                      let server = peer["address"] as? String,
                      let port = peer["port"] as? Int
                else {
                    continue
                }
                let tag = (endpoint["tag"] as? String) ?? "WG \(server)"
                nodes.append(VPNNode(
                    name: tag,
                    protocol: .wireguard,
                    server: server,
                    port: port,
                    privateKey: endpoint["private_key"] as? String,
                    publicKey: peer["public_key"] as? String,
                    preSharedKey: peer["pre_shared_key"] as? String,
                    localAddresses: endpoint["address"] as? [String],
                    mtu: endpoint["mtu"] as? Int,
                    reserved: peer["reserved"] as? [Int],
                    allowedIPs: peer["allowed_ips"] as? [String],
                    subscriptionID: subscriptionID
                ))
            }
        }

        return nodes
    }

    private static func parseSingBoxTLS(_ dict: [String: Any]?) -> VPNTLSConfig? {
        guard let dict, (dict["enabled"] as? Bool) == true else { return nil }
        let utls = dict["utls"] as? [String: Any]
        let reality = dict["reality"] as? [String: Any]
        return VPNTLSConfig(
            enabled: true,
            serverName: dict["server_name"] as? String,
            insecure: (dict["insecure"] as? Bool) ?? false,
            alpn: (dict["alpn"] as? [String]) ?? [],
            fingerprint: utls?["fingerprint"] as? String,
            realityPublicKey: reality?["public_key"] as? String,
            realityShortId: reality?["short_id"] as? String
        )
    }

    private static func parseSingBoxTransport(_ dict: [String: Any]?) -> VPNTransportConfig? {
        guard let dict, let typeStr = (dict["type"] as? String)?.lowercased(),
              let type = VPNTransportType(rawValue: typeStr)
        else {
            return nil
        }
        let headers = dict["headers"] as? [String: String]
        let hostVal: String?
        if let h = dict["host"] as? String {
            hostVal = h
        } else if let hs = dict["host"] as? [String] {
            hostVal = hs.first
        } else {
            hostVal = headers?["Host"] ?? headers?["host"]
        }
        return VPNTransportConfig(
            type: type,
            path: dict["path"] as? String,
            host: hostVal,
            serviceName: dict["service_name"] as? String,
            headers: headers
        )
    }
}
