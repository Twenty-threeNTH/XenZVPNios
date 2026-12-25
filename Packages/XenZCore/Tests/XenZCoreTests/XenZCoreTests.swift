import XCTest
@testable import XenZCore

final class XenZCoreTests: XCTestCase {
    // MARK: - URI & Subscription Parsers

    func testParseVLESSRealityXHTTPmKCPAndEncryptionURIs() throws {
        // REALITY + spx + pqv
        let realityURI = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.apple.com&fp=chrome&pbk=abcDEF123456&sid=a1b2c3&spx=%2Fspider&pqv=pqvVerifyKey&type=tcp#Singapore%20Reality"
        let realityNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: realityURI))
        XCTAssertEqual(realityNode.protocol, .vless)
        XCTAssertEqual(realityNode.name, "Singapore Reality")
        XCTAssertEqual(realityNode.server, "example.com")
        XCTAssertEqual(realityNode.port, 443)
        XCTAssertEqual(realityNode.uuid, "11111111-2222-3333-4444-555555555555")
        XCTAssertEqual(realityNode.flow, "xtls-rprx-vision")
        XCTAssertNil(realityNode.vlessEncryption)
        XCTAssertEqual(realityNode.tls?.enabled, true)
        XCTAssertEqual(realityNode.tls?.serverName, "www.apple.com")
        XCTAssertEqual(realityNode.tls?.fingerprint, "chrome")
        XCTAssertEqual(realityNode.tls?.realityPublicKey, "abcDEF123456")
        XCTAssertEqual(realityNode.tls?.realityShortId, "a1b2c3")
        XCTAssertEqual(realityNode.tls?.realitySpiderX, "/spider")
        XCTAssertEqual(realityNode.tls?.realityMldsa65Verify, "pqvVerifyKey")
        XCTAssertTrue(realityNode.isXraySupported)
        XCTAssertNil(realityNode.xrayCompatibilityWarning)

        // XHTTP (SplitHTTP) + VLESS Encryption + Cert Pinning (pcs/vcn)
        let xhttpURI = "vless://11111111-2222-3333-4444-555555555555@xhttp.example.com:443?encryption=mlkem768x25519plus.native.0rtt.TESTKEY&security=tls&sni=xhttp.example.com&fp=chrome&pcs=0123456789abcdef&vcn=xhttp.example.com&type=splithttp&host=cdn.example.com&path=%2Fxhttp&mode=packet-up&extra=%7B%22noGRPCHeader%22%3Atrue%7D#XHTTP%20Enc"
        let xhttpNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: xhttpURI))
        XCTAssertEqual(xhttpNode.transport?.type, .xhttp)
        XCTAssertEqual(xhttpNode.transport?.host, "cdn.example.com")
        XCTAssertEqual(xhttpNode.transport?.path, "/xhttp")
        XCTAssertEqual(xhttpNode.transport?.xhttpMode, "packet-up")
        XCTAssertEqual(xhttpNode.transport?.xhttpExtra, #"{"noGRPCHeader":true}"#)
        XCTAssertEqual(xhttpNode.vlessEncryption, "mlkem768x25519plus.native.0rtt.TESTKEY")
        XCTAssertEqual(xhttpNode.tls?.pinnedPeerCertSha256, "0123456789abcdef")
        XCTAssertEqual(xhttpNode.tls?.verifyPeerCertByName, "xhttp.example.com")
        XCTAssertTrue(xhttpNode.isXraySupported)
        XCTAssertNil(xhttpNode.xrayCompatibilityWarning)

        // mKCP + VLESS Encryption without TLS
        let kcpURI = "vless://11111111-2222-3333-4444-555555555555@kcp.example.com:8443?encryption=mlkem768x25519plus.native.0rtt.TESTKEY&security=none&type=mkcp&seed=kcpSecret&headerType=srtp#mKCP%20Node"
        let kcpNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: kcpURI))
        XCTAssertEqual(kcpNode.transport?.type, .kcp)
        XCTAssertEqual(kcpNode.transport?.kcpSeed, "kcpSecret")
        XCTAssertEqual(kcpNode.transport?.kcpHeaderType, "srtp")
        XCTAssertNil(kcpNode.tls)
        XCTAssertTrue(kcpNode.isXraySupported)
        XCTAssertNil(kcpNode.xrayCompatibilityWarning)
    }

    func testParseVLESSWebSocketGRPCAndTCPHTTPHeaderDisguise() throws {
        let ws = "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?security=tls&sni=cdn.example.com&type=ws&host=ws.example.com&path=%2Ftunnel#WS%20Node"
        let wsNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: ws))
        XCTAssertEqual(wsNode.transport?.type, .ws)
        XCTAssertEqual(wsNode.transport?.path, "/tunnel")
        XCTAssertEqual(wsNode.transport?.host, "ws.example.com")

        let grpc = "vless://11111111-2222-3333-4444-555555555555@grpc.example.com:8443?security=tls&type=grpc&serviceName=xenz-grpc&authority=auth.example.com#gRPC%20Node"
        let grpcNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: grpc))
        XCTAssertEqual(grpcNode.transport?.type, .grpc)
        XCTAssertEqual(grpcNode.transport?.serviceName, "xenz-grpc")
        XCTAssertEqual(grpcNode.transport?.host, "auth.example.com")

        // TCP HTTP header disguise stays .tcp with tcpHeaderType="http" (supported in Xray via rawSettings)
        let httpHeaderURI = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=tcp&headerType=http&host=bug.example.com&path=%2Ffake#TCPHTTP"
        let httpHeaderNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: httpHeaderURI))
        XCTAssertEqual(httpHeaderNode.transport?.type, .tcp)
        XCTAssertEqual(httpHeaderNode.transport?.tcpHeaderType, "http")
        XCTAssertEqual(httpHeaderNode.transport?.host, "bug.example.com")
        XCTAssertEqual(httpHeaderNode.transport?.path, "/fake")
        XCTAssertTrue(httpHeaderNode.isXraySupported)
    }

    func testParseVMessTrojanShadowsocksHysteria2WireGuard() throws {
        // VMess Base64 JSON
        let json: [String: Any] = [
            "v": "2",
            "ps": "Tokyo VMess",
            "add": "jp.example.com",
            "port": "443",
            "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "host": "jp.example.com",
            "path": "/vmess",
            "tls": "tls",
            "sni": "jp.example.com",
        ]
        let data = try JSONSerialization.data(withJSONObject: json)
        let vmessNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: "vmess://" + data.base64EncodedString()))
        XCTAssertEqual(vmessNode.protocol, .vmess)
        XCTAssertEqual(vmessNode.name, "Tokyo VMess")
        XCTAssertEqual(vmessNode.transport?.type, .ws)
        XCTAssertEqual(vmessNode.tls?.enabled, true)

        // Trojan with allowInsecure=1 -> supported with non-blocking compatibility warning
        let trojanURI = "trojan://secretpass@tr.example.com:443?security=tls&sni=tr.example.com&alpn=h2,http/1.1&allowInsecure=1#US%20Trojan"
        let trojanNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: trojanURI))
        XCTAssertEqual(trojanNode.protocol, .trojan)
        XCTAssertEqual(trojanNode.password, "secretpass")
        XCTAssertEqual(trojanNode.tls?.insecure, true)
        XCTAssertEqual(trojanNode.tls?.alpn, ["h2", "http/1.1"])
        XCTAssertTrue(trojanNode.isXraySupported)
        XCTAssertNotNil(trojanNode.xrayCompatibilityWarning)

        // Shadowsocks SIP002, Legacy, and Shadowsocks-2022
        let userInfo = Data("aes-256-gcm:my-secret".utf8).base64EncodedString()
        let ss1 = try XCTUnwrap(URIProtocolParsers.parseNode(from: "ss://\(userInfo)@ss1.example.com:8388#SS%20SIP002"))
        XCTAssertEqual(ss1.method, "aes-256-gcm")
        XCTAssertEqual(ss1.password, "my-secret")
        XCTAssertTrue(ss1.isXraySupported)

        let legacyPayload = Data("chacha20-ietf-poly1305:legacy-pass@ss2.example.com:9000".utf8).base64EncodedString()
        let ss2 = try XCTUnwrap(URIProtocolParsers.parseNode(from: "ss://\(legacyPayload)#Legacy"))
        XCTAssertEqual(ss2.method, "chacha20-ietf-poly1305")
        XCTAssertEqual(ss2.server, "ss2.example.com")

        let ss2022User = Data("2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg==".utf8).base64EncodedString()
        let ss2022 = try XCTUnwrap(URIProtocolParsers.parseNode(from: "ss://\(ss2022User)@ss2022.example.com:8388#SS2022"))
        XCTAssertEqual(ss2022.method, "2022-blake3-aes-128-gcm")
        XCTAssertTrue(ss2022.isXraySupported)

        // Hysteria2 with pcs cert pin (clears allowInsecure warning!)
        let hy2URI = "hy2://hy2pass@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=obfspass&upmbps=100&downmbps=300&insecure=1&pcs=abcdef0123456789#HK%20HY2"
        let hy2Node = try XCTUnwrap(URIProtocolParsers.parseNode(from: hy2URI))
        XCTAssertEqual(hy2Node.protocol, .hysteria2)
        XCTAssertEqual(hy2Node.obfsType, "salamander")
        XCTAssertEqual(hy2Node.obfsPassword, "obfspass")
        XCTAssertEqual(hy2Node.upMbps, 100)
        XCTAssertEqual(hy2Node.downMbps, 300)
        XCTAssertEqual(hy2Node.tls?.pinnedPeerCertSha256, "abcdef0123456789")
        XCTAssertTrue(hy2Node.isXraySupported)
        XCTAssertNil(hy2Node.xrayCompatibilityWarning)

        // WireGuard .conf
        let conf = """
        [Interface]
        PrivateKey = cHJpdmF0ZS1rZXktdGVzdC0wMDAwMDAwMDAwMDAwMDA=
        Address = 10.7.0.2/32, fd00::2/128
        MTU = 1380

        [Peer]
        PublicKey = cHVibGljLWtleS10ZXN0LTAwMDAwMDAwMDAwMDAwMDAw=
        PresharedKey = cHNrLWtleS10ZXN0LTAwMDAwMDAwMDAwMDAwMDAwMDA=
        Endpoint = wg.example.com:51820
        AllowedIPs = 0.0.0.0/0, ::/0
        """
        let wgNodes = URIProtocolParsers.parseWireGuardConf(conf, fallbackName: "Home WG")
        XCTAssertEqual(wgNodes.count, 1)
        XCTAssertEqual(wgNodes[0].protocol, .wireguard)
        XCTAssertEqual(wgNodes[0].mtu, 1380)
        XCTAssertEqual(wgNodes[0].localAddresses, ["10.7.0.2/32", "fd00::2/128"])
    }

    func testParseBase64SubscriptionClashYAMLAndHeaders() throws {
        let list = [
            "trojan://pass1@a.example.com:443?sni=a.example.com#NodeA",
            "ss://\(Data("aes-128-gcm:pass2".utf8).base64EncodedString())@b.example.com:8388#NodeB",
        ].joined(separator: "\n")
        let encoded = Data(list.utf8).base64EncodedString()
        let result = try SubscriptionParser.parse(rawPayload: encoded)
        XCTAssertEqual(result.format, .uriList)
        XCTAssertEqual(result.nodes.count, 2)
        XCTAssertNil(result.rawXrayConfig)

        let yaml = """
        proxies:
          - name: "SG VLESS XHTTP"
            type: vless
            server: sg.example.com
            port: 443
            uuid: 11111111-2222-3333-4444-555555555555
            encryption: mlkem768x25519plus.native.0rtt.TEST
            tls: true
            servername: www.cloudflare.com
            client-fingerprint: chrome
            network: xhttp
            xhttp-opts:
              path: /xh
              host: cdn.example.com
              mode: packet-up
          - name: "JP HY2"
            type: hysteria2
            server: jp.example.com
            port: 443
            password: secret
            sni: jp.example.com
            obfs: salamander
            obfs-password: obfs
          - name: "EU WG"
            type: wireguard
            server: eu.example.com
            port: 51820
            ip: 10.0.0.2
            private-key: priv
            public-key: pub
        """
        let clashRes = try SubscriptionParser.parse(rawPayload: yaml)
        XCTAssertEqual(clashRes.format, .clashYAML)
        XCTAssertEqual(clashRes.nodes.count, 3)
        XCTAssertEqual(clashRes.nodes[0].transport?.type, .xhttp)
        XCTAssertEqual(clashRes.nodes[0].transport?.xhttpMode, "packet-up")
        XCTAssertEqual(clashRes.nodes[0].vlessEncryption, "mlkem768x25519plus.native.0rtt.TEST")
        XCTAssertEqual(clashRes.nodes[1].protocol, .hysteria2)
        XCTAssertEqual(clashRes.nodes[2].protocol, .wireguard)

        let titleBase64 = "base64:" + Data("XenZVPN VIP".utf8).base64EncodedString()
        let meta = SubscriptionHeaderParser.parse(headers: [
            "Subscription-Userinfo": "upload=1048576; download=2097152; total=10737418240; expire=1893456000",
            "profile-title": titleBase64,
            "profile-update-interval": "12",
            "profile-web-page-url": "https://xenzvpn.example.com",
        ])
        XCTAssertEqual(meta.title, "XenZVPN VIP")
        XCTAssertEqual(meta.updateIntervalHours, 12)
        XCTAssertEqual(meta.userInfo?.upload, 1_048_576)
        XCTAssertEqual(meta.userInfo?.download, 2_097_152)
        XCTAssertEqual(meta.userInfo?.total, 10_737_418_240)
        XCTAssertNotNil(meta.userInfo?.expire)
        XCTAssertEqual(meta.webPageURL, "https://xenzvpn.example.com")
    }

    // MARK: - Xray-core v26.12.22 Config Generation

    func testXrayConfigGeneratorV26SchemaAllRoutingModes() throws {
        let nodes = [
            VPNNode(
                name: "Node1",
                protocol: .vless,
                server: "v.example.com",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                flow: "xtls-rprx-vision",
                tls: VPNTLSConfig(
                    enabled: true,
                    serverName: "www.apple.com",
                    fingerprint: "chrome",
                    realityPublicKey: "Ae77dcqG4uScE7mUtcNUxc-FRgEoAy2lXZ5cnHXKaQY",
                    realityShortId: "ab12",
                    realitySpiderX: "/spx",
                    realityMldsa65Verify: "pqv-key"
                )
            ),
            VPNNode(
                name: "WG1",
                protocol: .wireguard,
                server: "wg.example.com",
                port: 51820,
                privateKey: "SOtem6oDuA+m4yxJZcwFOfh8I9RtBHXKcKyd2rhQ9FE=",
                publicKey: "vsycXCg5txjlXDUPYmXAXH/s4OOQhh297RL4VgFvND0=",
                localAddresses: ["10.0.0.2", "fd00::2"],
                mtu: 1420,
                reserved: [1, 2, 3]
            ),
        ]

        for mode in RoutingMode.allCases {
            var settings = VPNSettings()
            settings.routingMode = mode
            let configString = try XrayConfigGenerator.generate(nodes: nodes, activeNodeID: nodes[0].id, settings: settings)
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(configString.utf8)) as? [String: Any])

            // Zero removed/deprecated Xray v26 fields
            XCTAssertFalse(configString.contains("\"vnext\""))
            XCTAssertFalse(configString.contains("\"servers\" : [{\"address\""))
            XCTAssertFalse(configString.contains("\"allowInsecure\""))
            XCTAssertFalse(configString.contains("\"proxySettings\""))
            XCTAssertFalse(configString.contains("\"blackhole\""))
            XCTAssertFalse(configString.contains("\"autoOutboundsInterface\""))
            XCTAssertFalse(configString.contains("\"autoSystemRoutingTable\""))
            XCTAssertFalse(configString.contains("\"nonIPQuery\""))
            XCTAssertFalse(configString.contains("\"blockTypes\""))
            XCTAssertFalse(configString.contains("\"mux\""))

            // Log, stats, policy
            let log = try XCTUnwrap(json["log"] as? [String: Any])
            XCTAssertEqual(log["access"] as? String, "none")
            XCTAssertNotNil(json["stats"])
            let policy = try XCTUnwrap(json["policy"] as? [String: Any])
            let sysPolicy = try XCTUnwrap(policy["system"] as? [String: Any])
            XCTAssertEqual(sysPolicy["statsInboundUplink"] as? Bool, true)
            XCTAssertEqual(sysPolicy["statsOutboundDownlink"] as? Bool, true)

            // Native iOS TUN inbound
            let inbounds = try XCTUnwrap(json["inbounds"] as? [[String: Any]])
            XCTAssertEqual(inbounds.count, 1)
            XCTAssertEqual(inbounds[0]["tag"] as? String, "tun-in")
            XCTAssertEqual(inbounds[0]["protocol"] as? String, "tun")
            let tunSettings = try XCTUnwrap(inbounds[0]["settings"] as? [String: Any])
            XCTAssertEqual(tunSettings["name"] as? String, "utun0")
            XCTAssertEqual(tunSettings["mtu"] as? Int, 4064)
            XCTAssertEqual(tunSettings["userLevel"] as? Int, 0)
            XCTAssertNil(tunSettings["autoOutboundsInterface"])
            XCTAssertNil(tunSettings["autoSystemRoutingTable"])

            // Flat VLESS + WireGuard + freedom/block/dns-out outbounds
            let outbounds = try XCTUnwrap(json["outbounds"] as? [[String: Any]])
            let vlessOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "Node1" }))
            XCTAssertEqual(vlessOB["protocol"] as? String, "vless")
            let vlessSettings = try XCTUnwrap(vlessOB["settings"] as? [String: Any])
            XCTAssertEqual(vlessSettings["address"] as? String, "v.example.com")
            XCTAssertEqual(vlessSettings["port"] as? Int, 443)
            XCTAssertEqual(vlessSettings["id"] as? String, "11111111-2222-3333-4444-555555555555")
            XCTAssertEqual(vlessSettings["flow"] as? String, "xtls-rprx-vision")
            XCTAssertEqual(vlessSettings["encryption"] as? String, "none")
            let vlessStream = try XCTUnwrap(vlessOB["streamSettings"] as? [String: Any])
            let reality = try XCTUnwrap(vlessStream["realitySettings"] as? [String: Any])
            XCTAssertEqual(reality["spiderX"] as? String, "/spx")
            XCTAssertEqual(reality["mldsa65Verify"] as? String, "pqv-key")

            let wgOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "WG1" }))
            XCTAssertEqual(wgOB["protocol"] as? String, "wireguard")
            let wgSettings = try XCTUnwrap(wgOB["settings"] as? [String: Any])
            XCTAssertEqual(wgSettings["noKernelTun"] as? Bool, true)
            XCTAssertEqual(wgSettings["address"] as? [String], ["10.0.0.2/32", "fd00::2/128"])
            XCTAssertEqual(wgSettings["mtu"] as? Int, 1420)
            XCTAssertEqual(wgSettings["reserved"] as? [Int], [1, 2, 3])
            let wgPeers = try XCTUnwrap(wgSettings["peers"] as? [[String: Any]])
            XCTAssertEqual(wgPeers.first?["keepAlive"] as? Int, 25)
            XCTAssertEqual(wgPeers.first?["endpoint"] as? String, "wg.example.com:51820")

            let blockOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "block" }))
            XCTAssertEqual(blockOB["protocol"] as? String, "freedom")
            let blockSettings = try XCTUnwrap(blockOB["settings"] as? [String: Any])
            let firewall = try XCTUnwrap(blockSettings["firewall"] as? [[String: Any]])
            XCTAssertEqual(firewall.first?["action"] as? String, "block")

            let directOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "direct" }))
            XCTAssertEqual(directOB["protocol"] as? String, "freedom")
            let directSockopt = try XCTUnwrap((directOB["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])
            XCTAssertEqual(directSockopt["domainStrategy"] as? String, "UseIPv4")

            // Manual mode omits burstObservatory and routing.balancers
            XCTAssertNil(json["burstObservatory"])
            let routing = try XCTUnwrap(json["routing"] as? [String: Any])
            XCTAssertNil(routing["balancers"])
            let rules = try XCTUnwrap(routing["rules"] as? [[String: Any]])
            XCTAssertEqual(rules.first?["ruleTag"] as? String, "dns-hijack")
            XCTAssertEqual(rules.first?["outboundTag"] as? String, "dns-out")

            if mode == .direct {
                XCTAssertEqual(rules.last?["ruleTag"] as? String, "direct-all")
                XCTAssertEqual(rules.last?["outboundTag"] as? String, "direct")
            } else if mode == .global {
                XCTAssertEqual(rules.last?["ruleTag"] as? String, "global-proxy")
                XCTAssertEqual(rules.last?["outboundTag"] as? String, "Node1")
            } else {
                XCTAssertEqual(rules.last?["ruleTag"] as? String, "default-proxy")
                XCTAssertEqual(rules.last?["outboundTag"] as? String, "Node1")
            }
        }
    }

    func testXrayTransportsXHTTPmKCPHysteria2WSHTTPUpgradeGRPCAndCertPinning() throws {
        let entryID = UUID()
        let nodes: [VPNNode] = [
            VPNNode(
                id: entryID,
                name: "VLESS-XHTTP",
                protocol: .vless,
                server: "xhttp.example.com",
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111",
                vlessEncryption: "mlkem768x25519plus.native.0rtt.KEY",
                transport: VPNTransportConfig(
                    type: .xhttp,
                    path: "/xhttp",
                    host: "cdn.example.com",
                    xhttpMode: "packet-up",
                    xhttpExtra: #"{"noGRPCHeader":true}"#
                ),
                tls: VPNTLSConfig(
                    enabled: true,
                    serverName: "xhttp.example.com",
                    insecure: true, // MUST NEVER be emitted
                    alpn: ["h2", "http/1.1"],
                    fingerprint: "chrome",
                    pinnedPeerCertSha256: "0123456789abcdef",
                    verifyPeerCertByName: "xhttp.example.com"
                )
            ),
            VPNNode(
                name: "VLESS-mKCP",
                protocol: .vless,
                server: "kcp.example.com",
                port: 8443,
                uuid: "11111111-1111-4111-8111-111111111111",
                vlessEncryption: "mlkem768x25519plus.native.0rtt.KEY",
                transport: VPNTransportConfig(type: .kcp, kcpSeed: "my-kcp-seed", kcpHeaderType: "srtp")
            ),
            VPNNode(
                name: "VLESS-WS",
                protocol: .vless,
                server: "ws.example.com",
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111",
                flow: "xtls-rprx-vision", // stripped on non-raw transport
                transport: VPNTransportConfig(
                    type: .ws,
                    path: "/ws",
                    host: nil,
                    headers: ["Host": "hdr.example.com", "User-Agent": "XenZ"],
                    maxEarlyData: 2048
                ),
                tls: VPNTLSConfig(enabled: true, serverName: "ws.example.com", alpn: ["h2", "http/1.1"], fingerprint: "randomizednoalpn")
            ),
            VPNNode(
                name: "Trojan-HU",
                protocol: .trojan,
                server: "hu.example.com",
                port: 443,
                password: "secret",
                transport: VPNTransportConfig(
                    type: .httpupgrade,
                    path: "/up",
                    host: "up.example.com",
                    headers: ["Host": "up.example.com", "X-Custom": "1"]
                ),
                tls: VPNTLSConfig(enabled: true, serverName: "hu.example.com", alpn: ["h3"])
            ),
            VPNNode(
                name: "VLESS-TCP-HTTP",
                protocol: .vless,
                server: "raw.example.com",
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111",
                transport: VPNTransportConfig(type: .tcp, path: "/mask", host: "bug.example.com", tcpHeaderType: "http"),
                tls: VPNTLSConfig(enabled: true, serverName: "raw.example.com")
            ),
            VPNNode(
                name: "HY2-Full",
                protocol: .hysteria2,
                server: "hy2.example.com",
                port: 8443,
                password: "hy2-password",
                obfsType: "salamander",
                obfsPassword: "sal-password",
                upMbps: 50,
                downMbps: 200,
                tls: VPNTLSConfig(enabled: true, serverName: "hy2.example.com")
            ),
            VPNNode(
                name: "VMess-Mux",
                protocol: .vmess,
                server: "vm.example.com",
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111",
                tls: VPNTLSConfig(enabled: true, serverName: "vm.example.com")
            ),
            VPNNode(
                name: "SS-2022",
                protocol: .shadowsocks,
                server: "203.0.113.12",
                port: 8388,
                password: "MDEyMzQ1Njc4OWFiY2RlZg==",
                method: "2022-blake3-aes-128-gcm"
            ),
            VPNNode(
                name: "SOCKS-Detour",
                protocol: .socks,
                server: "203.0.113.15",
                port: 1080,
                password: "bob",
                username: "alice",
                detourNodeID: entryID
            ),
            VPNNode(
                name: "HTTPS-Proxy",
                protocol: .http,
                server: "proxy.example.com",
                port: 8443,
                password: "p",
                username: "u",
                tls: VPNTLSConfig(enabled: true, serverName: "proxy.example.com")
            ),
        ]

        var settings = VPNSettings()
        settings.enableTCPFastOpen = true
        settings.enableMultiplex = true

        let configStr = try XrayConfigGenerator.generate(nodes: nodes, activeNodeID: entryID, settings: settings)
        XCTAssertFalse(configStr.contains("allowInsecure"))
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(configStr.utf8)) as? [String: Any])
        let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])
        func ob(_ tag: String) throws -> [String: Any] {
            try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == tag }))
        }

        // XHTTP + VLESS encryption + pcs/vcn + no multiplex on XHTTP
        let xhttpOB = try ob("VLESS-XHTTP")
        let xhttpSet = try XCTUnwrap(xhttpOB["settings"] as? [String: Any])
        XCTAssertEqual(xhttpSet["encryption"] as? String, "mlkem768x25519plus.native.0rtt.KEY")
        XCTAssertNil(xhttpSet["multiplex"])
        let xhttpStream = try XCTUnwrap(xhttpOB["streamSettings"] as? [String: Any])
        XCTAssertEqual(xhttpStream["network"] as? String, "xhttp")
        let xhttpTransport = try XCTUnwrap(xhttpStream["xhttpSettings"] as? [String: Any])
        XCTAssertEqual(xhttpTransport["mode"] as? String, "packet-up")
        XCTAssertEqual(xhttpTransport["host"] as? String, "cdn.example.com")
        XCTAssertEqual((xhttpTransport["extra"] as? [String: Any])?["noGRPCHeader"] as? Bool, true)
        let xhttpTLS = try XCTUnwrap(xhttpStream["tlsSettings"] as? [String: Any])
        XCTAssertEqual(xhttpTLS["pinnedPeerCertSha256"] as? String, "0123456789abcdef")
        XCTAssertEqual(xhttpTLS["verifyPeerCertByName"] as? String, "xhttp.example.com")
        XCTAssertNil(xhttpTLS["allowInsecure"])
        let xhttpSockopt = try XCTUnwrap(xhttpStream["sockopt"] as? [String: Any])
        XCTAssertEqual(xhttpSockopt["tcpFastOpen"] as? Bool, true)

        // mKCP: seed & header emitted via finalmask.udp (mkcp-legacy), not ignored kcpSettings fields
        let kcpOB = try ob("VLESS-mKCP")
        let kcpStream = try XCTUnwrap(kcpOB["streamSettings"] as? [String: Any])
        XCTAssertEqual(kcpStream["network"] as? String, "kcp")
        XCTAssertEqual(kcpStream["security"] as? String, "none")
        let kcpSettings = try XCTUnwrap(kcpStream["kcpSettings"] as? [String: Any])
        XCTAssertNil(kcpSettings["seed"])
        XCTAssertNil(kcpSettings["header"])
        let kcpFinalmask = try XCTUnwrap(kcpStream["finalmask"] as? [String: Any])
        let kcpUDPMasks = try XCTUnwrap(kcpFinalmask["udp"] as? [[String: Any]])
        XCTAssertEqual(kcpUDPMasks.count, 2)
        XCTAssertEqual(kcpUDPMasks[0]["type"] as? String, "mkcp-legacy")
        XCTAssertEqual((kcpUDPMasks[0]["settings"] as? [String: Any])?["value"] as? String, "my-kcp-seed")
        XCTAssertEqual(kcpUDPMasks[1]["type"] as? String, "mkcp-legacy")
        XCTAssertEqual((kcpUDPMasks[1]["settings"] as? [String: Any])?["header"] as? String, "srtp")
        XCTAssertNil(kcpStream["sockopt"])

        // mKCP header-only with legacy "wechat-video" -> emits [mkcp-legacy, mkcp-legacy(header: "wechat")]
        let kcpHeaderOnly = VPNNode(
            name: "KCP-WeChat",
            protocol: .vless,
            server: "kcp.example.com",
            port: 8443,
            uuid: "11111111-1111-4111-8111-111111111111",
            vlessEncryption: "mlkem768x25519plus.native.0rtt.KEY",
            transport: VPNTransportConfig(type: .kcp, kcpHeaderType: "wechat-video")
        )
        let kcpHeaderJSON = try XrayConfigGenerator.generate(nodes: [kcpHeaderOnly], activeNodeID: kcpHeaderOnly.id, settings: VPNSettings())
        let kcpHeaderRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(kcpHeaderJSON.utf8)) as? [String: Any])
        let kcpHeaderOB = try XCTUnwrap((kcpHeaderRoot["outbounds"] as? [[String: Any]])?.first)
        let kcpHeaderMasks = try XCTUnwrap(((kcpHeaderOB["streamSettings"] as? [String: Any])?["finalmask"] as? [String: Any])?["udp"] as? [[String: Any]])
        XCTAssertEqual(kcpHeaderMasks.count, 2)
        XCTAssertEqual(kcpHeaderMasks[0]["type"] as? String, "mkcp-legacy")
        XCTAssertNil(kcpHeaderMasks[0]["settings"])
        XCTAssertEqual(kcpHeaderMasks[1]["type"] as? String, "mkcp-legacy")
        XCTAssertEqual((kcpHeaderMasks[1]["settings"] as? [String: Any])?["header"] as? String, "wechat")

        // WS: top-level host (NEVER in headers), ?ed=2048 in path, ALPN forced http/1.1, flow stripped, settings.multiplex active
        let wsOB = try ob("VLESS-WS")
        let wsSet = try XCTUnwrap(wsOB["settings"] as? [String: Any])
        XCTAssertNil(wsSet["flow"])
        let wsMux = try XCTUnwrap(wsSet["multiplex"] as? [String: Any])
        XCTAssertEqual(wsMux["maxInnerConns"] as? Int, 8)
        XCTAssertEqual(wsMux["xudpMaxInnerConns"] as? Int, 8)
        XCTAssertEqual(wsMux["xudpProxyUDP443"] as? String, "reject")
        let wsStream = try XCTUnwrap(wsOB["streamSettings"] as? [String: Any])
        let wsTransport = try XCTUnwrap(wsStream["wsSettings"] as? [String: Any])
        XCTAssertEqual(wsTransport["host"] as? String, "hdr.example.com")
        XCTAssertEqual(wsTransport["path"] as? String, "/ws?ed=2048")
        let wsHeaders = try XCTUnwrap(wsTransport["headers"] as? [String: String])
        XCTAssertNil(wsHeaders["Host"])
        XCTAssertEqual(wsHeaders["User-Agent"], "XenZ")
        let wsTLS = try XCTUnwrap(wsStream["tlsSettings"] as? [String: Any])
        XCTAssertEqual(wsTLS["alpn"] as? [String], ["http/1.1"])
        XCTAssertEqual(wsTLS["fingerprint"] as? String, "randomized")

        // HTTPUpgrade: top-level host, non-Host headers only, ALPN http/1.1
        let huOB = try ob("Trojan-HU")
        let huStream = try XCTUnwrap(huOB["streamSettings"] as? [String: Any])
        let huTransport = try XCTUnwrap(huStream["httpupgradeSettings"] as? [String: Any])
        XCTAssertEqual(huTransport["host"] as? String, "up.example.com")
        let huHeaders = try XCTUnwrap(huTransport["headers"] as? [String: String])
        XCTAssertNil(huHeaders["Host"])
        XCTAssertEqual(huHeaders["X-Custom"], "1")
        XCTAssertEqual((huStream["tlsSettings"] as? [String: Any])?["alpn"] as? [String], ["http/1.1"])

        // TCP HTTP header disguise via rawSettings
        let rawOB = try ob("VLESS-TCP-HTTP")
        let rawStream = try XCTUnwrap(rawOB["streamSettings"] as? [String: Any])
        XCTAssertEqual(rawStream["network"] as? String, "raw")
        let rawHdr = try XCTUnwrap((rawStream["rawSettings"] as? [String: Any])?["header"] as? [String: Any])
        XCTAssertEqual(rawHdr["type"] as? String, "http")

        // Hysteria2 v2 + finalmask (Salamander + Brutal)
        let hy2OB = try ob("HY2-Full")
        XCTAssertEqual(hy2OB["protocol"] as? String, "hysteria")
        XCTAssertEqual((hy2OB["settings"] as? [String: Any])?["version"] as? Int, 2)
        let hy2Stream = try XCTUnwrap(hy2OB["streamSettings"] as? [String: Any])
        XCTAssertEqual(hy2Stream["network"] as? String, "hysteria")
        XCTAssertEqual((hy2Stream["hysteriaSettings"] as? [String: Any])?["auth"] as? String, "hy2-password")
        let finalmask = try XCTUnwrap(hy2Stream["finalmask"] as? [String: Any])
        let udpMasks = try XCTUnwrap(finalmask["udp"] as? [[String: Any]])
        XCTAssertEqual(udpMasks.first?["type"] as? String, "salamander")
        XCTAssertEqual((udpMasks.first?["settings"] as? [String: Any])?["password"] as? String, "sal-password")
        let quicParams = try XCTUnwrap(finalmask["quicParams"] as? [String: Any])
        XCTAssertEqual(quicParams["congestion"] as? String, "brutal")
        XCTAssertEqual(quicParams["brutalUp"] as? String, "50 mbps")
        XCTAssertEqual(quicParams["brutalDown"] as? String, "200 mbps")
        XCTAssertEqual((hy2Stream["tlsSettings"] as? [String: Any])?["alpn"] as? [String], ["h3"])

        // VMess settings.multiplex
        let vmessSet = try XCTUnwrap(try ob("VMess-Mux")["settings"] as? [String: Any])
        let vmessMux = try XCTUnwrap(vmessSet["multiplex"] as? [String: Any])
        XCTAssertEqual(vmessMux["maxInnerConns"] as? Int, 8)
        XCTAssertEqual(vmessMux["xudpMaxInnerConns"] as? Int, 8)
        XCTAssertEqual(vmessMux["xudpProxyUDP443"] as? String, "reject")

        // SOCKS detour via dialerProxy (omits tcpFastOpen on detoured hop)
        let socksStream = try XCTUnwrap(try ob("SOCKS-Detour")["streamSettings"] as? [String: Any])
        let socksSockopt = try XCTUnwrap(socksStream["sockopt"] as? [String: Any])
        XCTAssertEqual(socksSockopt["dialerProxy"] as? String, "VLESS-XHTTP")
        XCTAssertNil(socksSockopt["tcpFastOpen"])

        // HTTPS proxy TLS
        let httpsStream = try XCTUnwrap(try ob("HTTPS-Proxy")["streamSettings"] as? [String: Any])
        XCTAssertEqual(httpsStream["security"] as? String, "tls")
    }

    func testAutoSelectFastestBalancerAndFakeDNSAndSpeedtestAllowlist() throws {
        let n1 = VPNNode(
            name: "d", // deliberately collides with prefix of "direct"/"dns-out"!
            protocol: .vless,
            server: "1.2.3.4",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            tls: VPNTLSConfig(enabled: true, serverName: "a.example.com")
        )
        let n2 = VPNNode(
            name: "SG-Fast",
            protocol: .trojan,
            server: "1.2.3.5",
            port: 443,
            password: "pw",
            tls: VPNTLSConfig(enabled: true, serverName: "b.example.com")
        )

        // Tag collision guard: "d" must not remain "d" (which is a prefix of "direct"/"dns-out")
        let tagMap = XrayConfigGenerator.outboundTagMap(for: [n1, n2])
        let n1Tag = try XCTUnwrap(tagMap[n1.id])
        XCTAssertFalse("direct".hasPrefix(n1Tag))
        XCTAssertFalse("dns-out".hasPrefix(n1Tag))

        var settings = VPNSettings()
        settings.autoSelectFastest = true
        settings.enableFakeIP = true
        settings.enableIPv6 = true
        settings.adBlockEnabled = true
        settings.blockQUIC = true
        settings.urlTestIntervalSeconds = 180
        settings.regionalBypass = .kh

        let jsonStr = try XrayConfigGenerator.generate(
            nodes: [n1, n2],
            activeNodeID: n2.id,
            settings: settings,
            geoAssets: .both
        )
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])

        // FakeDNS pools
        let fakeDns = try XCTUnwrap(root["fakeDns"] as? [[String: Any]])
        XCTAssertEqual(fakeDns.count, 2)
        XCTAssertEqual(fakeDns[0]["ipPool"] as? String, "198.18.0.0/15")
        XCTAssertEqual(fakeDns[1]["ipPool"] as? String, "fc00::/18")

        // TUN sniffing includes fakedns
        let tunIn = try XCTUnwrap((root["inbounds"] as? [[String: Any]])?.first)
        let sniffing = try XCTUnwrap(tunIn["sniffing"] as? [String: Any])
        XCTAssertEqual(sniffing["destOverride"] as? [String], ["fakedns", "http", "tls", "quic"])

        // burstObservatory + routing.balancers
        let burst = try XCTUnwrap(root["burstObservatory"] as? [String: Any])
        XCTAssertEqual(burst["subjectSelector"] as? [String], [n1Tag, "SG-Fast"])
        XCTAssertEqual((burst["pingConfig"] as? [String: Any])?["interval"] as? String, "180s")

        let routing = try XCTUnwrap(root["routing"] as? [String: Any])
        XCTAssertEqual(routing["domainStrategy"] as? String, "AsIs")
        let balancers = try XCTUnwrap(routing["balancers"] as? [[String: Any]])
        XCTAssertEqual(balancers.first?["tag"] as? String, "proxy")
        XCTAssertEqual((balancers.first?["strategy"] as? [String: Any])?["type"] as? String, "leastPing")
        XCTAssertEqual(balancers.first?["fallbackTag"] as? String, "SG-Fast")

        // Route rule ordering: dns-hijack -> dns-remote-proxy -> ntp -> quic -> speedtest-allow -> adblock -> apple-ota -> apns-5223 -> lan-bypass -> regional -> default-proxy
        let rules = try XCTUnwrap(routing["rules"] as? [[String: Any]])
        let idxByTag = Dictionary(uniqueKeysWithValues: rules.enumerated().compactMap { i, r in
            (r["ruleTag"] as? String).map { ($0, i) }
        })
        XCTAssertLessThan(try XCTUnwrap(idxByTag["dns-hijack"]), try XCTUnwrap(idxByTag["dns-remote-proxy"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["speedtest-allow"]), try XCTUnwrap(idxByTag["adblock"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["adblock"]), try XCTUnwrap(idxByTag["apple-ota-apns"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["apple-ota-apns"]), try XCTUnwrap(idxByTag["lan-bypass"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["lan-bypass"]), try XCTUnwrap(idxByTag["regional-kh-domain"]))
        XCTAssertEqual(rules[try XCTUnwrap(idxByTag["default-proxy"])]["balancerTag"] as? String, "proxy")
        XCTAssertEqual(rules[try XCTUnwrap(idxByTag["dns-remote-proxy"])]["balancerTag"] as? String, "proxy")

        // AdBlock includes geosite:category-ads-all & regional includes geoip:kh when geoAssets == .both
        let adDomains = try XCTUnwrap(rules[try XCTUnwrap(idxByTag["adblock"])]["domain"] as? [String])
        XCTAssertTrue(adDomains.contains("geosite:category-ads-all"))
        XCTAssertTrue(adDomains.contains("domain:doubleclick.net"))
        let khGeoIPIdx = try XCTUnwrap(idxByTag["regional-kh-geoip"])
        XCTAssertEqual(rules[khGeoIPIdx]["ip"] as? [String], ["geoip:kh"])

        // When geoAssets == .none, NO geoip: or geosite: strings are emitted (100% offline safe)
        let offlineStr = try XrayConfigGenerator.generate(nodes: [n1, n2], activeNodeID: n2.id, settings: settings, geoAssets: .none)
        XCTAssertFalse(offlineStr.contains("geoip:"))
        XCTAssertFalse(offlineStr.contains("geosite:"))
        XCTAssertTrue(offlineStr.contains("10.0.0.0/8"))
        XCTAssertTrue(offlineStr.contains("domain:ababank.com"))

        // User override excludes domain from speedtest allowlist
        settings.customBypassDomains = ["speedtest.net"]
        settings.customRules = [
            CustomRoutingRule(matchType: .domainSuffix, value: "mensura.cdn-apple.com", action: .block, enabled: true),
        ]
        let overrideStr = try XrayConfigGenerator.generate(nodes: [n1, n2], activeNodeID: n2.id, settings: settings, geoAssets: .none)
        let overrideRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(overrideStr.utf8)) as? [String: Any])
        let overrideRules = try XCTUnwrap((overrideRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        let speedtestRule = try XCTUnwrap(overrideRules.first(where: { $0["ruleTag"] as? String == "speedtest-allow" }))
        let speedDomains = try XCTUnwrap(speedtestRule["domain"] as? [String])
        XCTAssertFalse(speedDomains.contains("domain:speedtest.net"))
        XCTAssertFalse(speedDomains.contains("domain:mensura.cdn-apple.com"))
        XCTAssertTrue(speedDomains.contains("domain:ooklaserver.net"))
    }

    func testDNSNormalizationBootstrapHostsAndLoopPrevention() throws {
        // Unsupported tls:// (DoT) and h3:// normalize cleanly to https:// / https+local://
        XCTAssertEqual(
            XrayConfigGenerator.normalizeDNSAddress("tls://dns.google:853", isDirect: false, fallback: "https://dns.google/dns-query").address,
            "https://dns.google/dns-query"
        )
        XCTAssertEqual(
            XrayConfigGenerator.normalizeDNSAddress("h3://cloudflare-dns.com/dns-query", isDirect: false, fallback: "https://dns.google/dns-query").address,
            "https://cloudflare-dns.com/dns-query"
        )
        XCTAssertEqual(
            XrayConfigGenerator.normalizeDNSAddress("tls://dns.alidns.com:853", isDirect: true, fallback: "local").address,
            "https+local://dns.alidns.com/dns-query"
        )
        XCTAssertEqual(
            XrayConfigGenerator.normalizeDNSAddress("local", isDirect: true, fallback: "local").address,
            "localhost"
        )
        XCTAssertEqual(
            XrayConfigGenerator.normalizeDNSAddress("1.1.1.1:5353", isDirect: true, fallback: "local").address,
            "udp+local://1.1.1.1:5353"
        )
        XCTAssertEqual(
            XrayConfigGenerator.normalizeDNSAddress("tcp://8.8.8.8:53", isDirect: false, fallback: "https://dns.google/dns-query").address,
            "tcp://8.8.8.8:53"
        )
        XCTAssertEqual(
            XrayConfigGenerator.normalizeDNSAddress("https://[2001:4860:4860::8888]:443/dns-query", isDirect: false, fallback: "https://dns.google/dns-query").address,
            "https://[2001:4860:4860::8888]:443/dns-query"
        )

        // Embedded IP & preResolvedHosts populate dns.hosts + dns-bootstrap entry
        XCTAssertEqual(XrayConfigGenerator.extractEmbeddedIP(from: "172-64-151-167.sslip.io"), "172.64.151.167")
        XCTAssertEqual(XrayConfigGenerator.extractEmbeddedIP(from: "proxy-104-16-132-229.nip.io"), "104.16.132.229")
        XCTAssertEqual(XrayConfigGenerator.extractEmbeddedIP(from: "sub.172.64.151.167.xip.io"), "172.64.151.167")
        XCTAssertNil(XrayConfigGenerator.extractEmbeddedIP(from: "999-1-2-3.sslip.io"))

        let nodes = [
            VPNNode(
                name: "SSLIP",
                protocol: .vless,
                server: "172-64-151-167.sslip.io",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                tls: VPNTLSConfig(enabled: true, serverName: "172-64-151-167.sslip.io")
            ),
            VPNNode(
                name: "PreResolved",
                protocol: .trojan,
                server: "edge.example.com",
                port: 443,
                password: "secret",
                tls: VPNTLSConfig(enabled: true, serverName: "edge.example.com")
            ),
        ]
        var settings = VPNSettings()
        settings.enableIPv6 = false
        settings.remoteDNS = "h3://dns.google/dns-query"
        settings.directDNS = "https://dns.alidns.com/dns-query"

        let jsonStr = try XrayConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: nodes[0].id,
            settings: settings,
            preResolvedHosts: ["edge.example.com": ["2001:db8::1", "198.51.100.20"]]
        )
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])
        let dns = try XCTUnwrap(root["dns"] as? [String: Any])
        let hosts = try XCTUnwrap(dns["hosts"] as? [String: [String]])
        XCTAssertEqual(hosts["172-64-151-167.sslip.io"], ["172.64.151.167"])
        XCTAssertEqual(hosts["edge.example.com"], ["198.51.100.20"])
        XCTAssertEqual(hosts["dns.google"], ["8.8.8.8", "8.8.4.4"])

        let servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let bootstrap = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "dns-bootstrap" }))
        XCTAssertEqual(bootstrap["address"] as? String, "localhost")
        XCTAssertEqual(bootstrap["skipFallback"] as? Bool, true)
        let bootDomains = try XCTUnwrap(bootstrap["domains"] as? [String])
        XCTAssertTrue(bootDomains.contains("full:172-64-151-167.sslip.io"))
        XCTAssertTrue(bootDomains.contains("full:edge.example.com"))
        XCTAssertTrue(bootDomains.contains("full:dns.google"))
        XCTAssertTrue(bootDomains.contains("full:dns.alidns.com"))

        let remoteServer = try XCTUnwrap(servers.last(where: { $0["tag"] as? String == "dns-remote" }))
        XCTAssertEqual(remoteServer["address"] as? String, "https://dns.google/dns-query")
    }

    func testUnsupportedProtocolsCompatibilityWarningsAndNoSupportedNodesError() throws {
        let tuic = VPNNode(name: "TUIC", protocol: .tuic, server: "t.example.com", port: 443, uuid: "u", password: "p")
        let anytls = VPNNode(name: "AnyTLS", protocol: .anytls, server: "a.example.com", port: 443, password: "p")
        let shadowtls = VPNNode(name: "STLS", protocol: .shadowtls, server: "s.example.com", port: 443, password: "p")
        let ssh = VPNNode(name: "SSH", protocol: .ssh, server: "ssh.example.com", port: 22, password: "p", username: "root")
        let h2Node = VPNNode(
            name: "LegacyH2",
            protocol: .vless,
            server: "h2.example.com",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            transport: VPNTransportConfig(type: .http, path: "/h2"),
            tls: VPNTLSConfig(enabled: true, serverName: "h2.example.com")
        )
        let plainPublicVLESS = VPNNode(
            name: "PlainPub",
            protocol: .vless,
            server: "1.2.3.4",
            port: 80,
            uuid: "11111111-1111-4111-8111-111111111111"
        )
        let plainPrivateVLESS = VPNNode(
            name: "PlainLAN",
            protocol: .vless,
            server: "192.168.1.10",
            port: 80,
            uuid: "11111111-1111-4111-8111-111111111111"
        )
        let badCipherSS = VPNNode(
            name: "OldSS",
            protocol: .shadowsocks,
            server: "1.2.3.4",
            port: 8388,
            password: "pw",
            method: "aes-256-cfb"
        )

        for unsupported in [tuic, anytls, shadowtls, ssh, h2Node, plainPublicVLESS, badCipherSS] {
            XCTAssertFalse(unsupported.isXraySupported, "Expected unsupported: \(unsupported.name)")
            XCTAssertNotNil(unsupported.xrayCompatibilityWarning, "Expected warning: \(unsupported.name)")
        }
        XCTAssertTrue(plainPrivateVLESS.isXraySupported)

        // All-unsupported node list throws GeneratorError.noSupportedNodes
        XCTAssertThrowsError(try XrayConfigGenerator.generate(nodes: [tuic, anytls], activeNodeID: tuic.id, settings: VPNSettings())) { error in
            guard case XrayConfigGenerator.GeneratorError.noSupportedNodes(let detail) = error else {
                XCTFail("Expected .noSupportedNodes, got \(error)")
                return
            }
            XCTAssertFalse(detail.isEmpty)
        }

        // Mixed list excludes unsupported nodes cleanly when active node is supported
        let validNode = VPNNode(
            name: "Valid",
            protocol: .trojan,
            server: "ok.example.com",
            port: 443,
            password: "pw",
            tls: VPNTLSConfig(enabled: true, serverName: "ok.example.com")
        )
        let mixedJSON = try XrayConfigGenerator.generate(nodes: [validNode, tuic, ssh, h2Node], activeNodeID: validNode.id, settings: VPNSettings())
        XCTAssertTrue(mixedJSON.contains("\"Valid\""))
        XCTAssertFalse(mixedJSON.contains("\"TUIC\""))
        XCTAssertFalse(mixedJSON.contains("\"SSH\""))
        XCTAssertFalse(mixedJSON.contains("\"LegacyH2\""))

        // Selecting an unsupported node explicitly in manual mode throws .noSupportedNodes
        XCTAssertThrowsError(try XrayConfigGenerator.generate(nodes: [validNode, tuic], activeNodeID: tuic.id, settings: VPNSettings())) { error in
            guard case XrayConfigGenerator.GeneratorError.noSupportedNodes = error else {
                XCTFail("Expected .noSupportedNodes, got \(error)")
                return
            }
        }
    }

    func testNormalizeRawXrayConfigUpgradesLegacySchemaAndTUN() throws {
        let legacyRawXray = """
        {
          "inbounds": [
            {
              "tag": "tun-in",
              "protocol": "tun",
              "settings": {
                "name": "utun9",
                "mtu": 1500,
                "autoOutboundsInterface": "en0",
                "autoSystemRoutingTable": true
              }
            }
          ],
          "outbounds": [
            {
              "tag": "proxy",
              "protocol": "vless",
              "settings": {
                "vnext": [{
                  "address": "sg.example.com",
                  "port": 443,
                  "users": [{ "id": "11111111-1111-4111-8111-111111111111", "encryption": "none" }]
                }]
              },
              "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": { "serverName": "sg.example.com", "allowInsecure": true },
                "wsSettings": { "path": "/ws", "headers": { "Host": "cdn.example.com", "X-Test": "1" } }
              },
              "proxySettings": { "tag": "entry" },
              "mux": { "enabled": true }
            },
            { "tag": "block", "protocol": "blackhole" }
          ],
          "routing": {
            "rules": [
              { "ip": ["geoip:private"], "outboundTag": "direct" }
            ]
          }
        }
        """

        var settings = VPNSettings()
        settings.tunMTU = 0 // Auto -> 4064
        let normalizedStr = try XrayConfigGenerator.normalizeRawXrayConfig(legacyRawXray, settings: settings, geoAssets: .none)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(normalizedStr.utf8)) as? [String: Any])

        // TUN normalized without macOS auto-route keys
        let tun = try XCTUnwrap((root["inbounds"] as? [[String: Any]])?.first)
        let tunSettings = try XCTUnwrap(tun["settings"] as? [String: Any])
        XCTAssertEqual(tunSettings["name"] as? String, "utun0")
        XCTAssertEqual(tunSettings["mtu"] as? Int, 4064)
        XCTAssertNil(tunSettings["autoOutboundsInterface"])
        XCTAssertNil(tunSettings["autoSystemRoutingTable"])

        // Flat outbound + stripped allowInsecure + dialerProxy + hoisted WS host + freedom-firewall block
        let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])
        let proxy = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "proxy" }))
        XCTAssertNil(proxy["mux"])
        XCTAssertNil(proxy["proxySettings"])
        let pSettings = try XCTUnwrap(proxy["settings"] as? [String: Any])
        XCTAssertEqual(pSettings["address"] as? String, "sg.example.com")
        XCTAssertEqual(pSettings["id"] as? String, "11111111-1111-4111-8111-111111111111")
        let pStream = try XCTUnwrap(proxy["streamSettings"] as? [String: Any])
        XCTAssertNil((pStream["tlsSettings"] as? [String: Any])?["allowInsecure"])
        XCTAssertEqual((pStream["sockopt"] as? [String: Any])?["dialerProxy"] as? String, "entry")
        let wsSet = try XCTUnwrap(pStream["wsSettings"] as? [String: Any])
        XCTAssertEqual(wsSet["host"] as? String, "cdn.example.com")
        XCTAssertNil((wsSet["headers"] as? [String: String])?["Host"])

        let block = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "block" }))
        XCTAssertEqual(block["protocol"] as? String, "freedom")

        // geoip:private expanded to offline private CIDRs when geoAssets == .none
        XCTAssertFalse(normalizedStr.contains("geoip:private"))
        XCTAssertTrue(normalizedStr.contains("10.0.0.0/8"))
    }

    func testBuildURIRoundTripAndSecretRedaction() throws {
        let nodes = [
            VPNNode(
                name: "SG VLESS XHTTP",
                protocol: .vless,
                server: "v.example.com",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                vlessEncryption: "mlkem768x25519plus.native.0rtt.SECRETKEY",
                transport: VPNTransportConfig(type: .xhttp, path: "/xh", host: "cdn.example.com", xhttpMode: "packet-up"),
                tls: VPNTLSConfig(
                    enabled: true,
                    serverName: "www.apple.com",
                    fingerprint: "chrome",
                    realityPublicKey: "pbk123",
                    realityShortId: "ab12",
                    realitySpiderX: "/spx",
                    realityMldsa65Verify: "pqv123"
                )
            ),
            VPNNode(
                name: "US Trojan",
                protocol: .trojan,
                server: "tr.example.com",
                port: 443,
                password: "secret",
                tls: VPNTLSConfig(enabled: true, serverName: "tr.example.com", pinnedPeerCertSha256: "aabbcc", verifyPeerCertByName: "tr.example.com")
            ),
            VPNNode(
                name: "JP SS",
                protocol: .shadowsocks,
                server: "ss.example.com",
                port: 8388,
                password: "pass",
                method: "aes-256-gcm"
            ),
            VPNNode(
                name: "HK HY2",
                protocol: .hysteria2,
                server: "hy.example.com",
                port: 8443,
                password: "hy2pass",
                obfsType: "salamander",
                obfsPassword: "obfs",
                upMbps: 100,
                downMbps: 300,
                tls: VPNTLSConfig(enabled: true, serverName: "hy.example.com", pinnedPeerCertSha256: "deadbeef")
            ),
            VPNNode(
                name: "EU WG",
                protocol: .wireguard,
                server: "wg.example.com",
                port: 51820,
                privateKey: "privkey",
                publicKey: "pubkey",
                localAddresses: ["10.0.0.2/32"],
                mtu: 1420
            ),
            VPNNode(
                name: "SOCKS5",
                protocol: .socks,
                server: "socks.example.com",
                port: 1080,
                password: "bob",
                username: "alice"
            ),
            VPNNode(
                name: "HTTPS",
                protocol: .http,
                server: "proxy.example.com",
                port: 8443,
                password: "pass",
                username: "user",
                tls: VPNTLSConfig(enabled: true, serverName: "proxy.example.com")
            ),
        ]

        for node in nodes {
            let uri = XrayConfigGenerator.buildURI(for: node)
            let parsed = URIProtocolParsers.parseNode(from: uri)
            XCTAssertNotNil(parsed, "Failed round-trip for \(node.protocol.rawValue): \(uri)")
            XCTAssertEqual(parsed?.protocol, node.protocol)
            XCTAssertEqual(parsed?.server, node.server)
            XCTAssertEqual(parsed?.port, node.port)
        }

        // Redact secrets (including Xray camelCase keys + non-"none" encryption, preserving "encryption": "none")
        let secretPayload = """
        {
          "address": "162.159.192.1",
          "id": "11111111-2222-3333-4444-555555555555",
          "password": "SECRET_PASSWORD",
          "pass": "SOCKS_PASS",
          "auth": "HY2_AUTH",
          "secretKey": "WG_SECRET_KEY",
          "publicKey": "REALITY_PBK",
          "shortId": "abcd1234",
          "encryption": "mlkem768x25519plus.native.0rtt.KEY",
          "token": "WARP_BEARER_TOKEN",
          "client_id": "AQID"
        }
        """
        let redacted = XrayConfigGenerator.redactSecrets(in: secretPayload)
        XCTAssertTrue(redacted.contains("162.159.192.1"))
        for secret in ["11111111-2222-3333-4444-555555555555", "SECRET_PASSWORD", "SOCKS_PASS", "HY2_AUTH", "WG_SECRET_KEY", "REALITY_PBK", "abcd1234", "mlkem768x25519plus", "WARP_BEARER_TOKEN", "AQID"] {
            XCTAssertFalse(redacted.contains(secret), "Secret was not redacted: \(secret)")
        }
        XCTAssertTrue(redacted.contains("••••••••"))

        let plainEncPayload = #"{"encryption":"none","id":"secret-uuid"}"#
        let plainRedacted = XrayConfigGenerator.redactSecrets(in: plainEncPayload)
        XCTAssertTrue(plainRedacted.contains("\"none\""))
        XCTAssertFalse(plainRedacted.contains("secret-uuid"))
    }

    // MARK: - Models, Storage, Validation, Cycle Guard & Backward Compat

    func testModelsBackwardCompatSettingsMigrationAndGeoAssetStorage() throws {
        // VPNTransportType decodes aliases splithttp -> .xhttp and mkcp -> .kcp
        let splitDecoded = try JSONDecoder().decode(VPNTransportConfig.self, from: Data(#"{"type":"splithttp","path":"/s"}"#.utf8))
        XCTAssertEqual(splitDecoded.type, .xhttp)
        let mkcpDecoded = try JSONDecoder().decode(VPNTransportConfig.self, from: Data(#"{"type":"mkcp","kcpSeed":"abc"}"#.utf8))
        XCTAssertEqual(mkcpDecoded.type, .kcp)

        // Legacy v1.4.x SubscriptionProfile with rawSingBoxConfig & useRawConfig=true decodes safely with rawXrayConfig=nil & useRawConfig=false
        let legacySubJSON = Data(#"{"name":"Legacy Sub","rawSingBoxConfig":"{\"outbounds\":[]}","useRawConfig":true,"nodes":[]}"#.utf8)
        let decodedSub = try JSONDecoder().decode(SubscriptionProfile.self, from: legacySubJSON)
        XCTAssertEqual(decodedSub.name, "Legacy Sub")
        XCTAssertNil(decodedSub.rawXrayConfig)
        XCTAssertFalse(decodedSub.useRawConfig)

        // Defaults, v1 -> v2 migration, and resetNetworkDefaults()
        let defaults = VPNSettings()
        XCTAssertEqual(defaults.tunMTU, 0)
        XCTAssertEqual(defaults.remoteDNS, "https://dns.google/dns-query")
        XCTAssertEqual(defaults.directDNS, "local")
        XCTAssertEqual(defaults.bypassAPNs, true)
        XCTAssertEqual(defaults.autoVerifyIP, true)
        XCTAssertEqual(defaults.sendDeviceHWID, false)
        XCTAssertEqual(defaults.blockQUIC, true)

        let v1JSON = Data(#"{"remoteDNS":"1.1.1.1","urlTestURL":"http://cp.cloudflare.com/generate_204","blockAds":true,"trustedSSIDs":["Home"]}"#.utf8)
        let migrated = try JSONDecoder().decode(VPNSettings.self, from: v1JSON)
        XCTAssertEqual(migrated.remoteDNS, "https://dns.google/dns-query")
        XCTAssertEqual(migrated.urlTestURL, "https://www.gstatic.com/generate_204")
        XCTAssertTrue(migrated.adBlockEnabled)
        XCTAssertEqual(migrated.trustedWiFiSSIDs, ["Home"])

        var custom = VPNSettings()
        custom.tunMTU = 1360
        custom.killSwitchEnabled = true
        custom.sendDeviceHWID = true
        custom.resetNetworkDefaults()
        XCTAssertEqual(custom.tunMTU, 0)
        XCTAssertTrue(custom.killSwitchEnabled)
        XCTAssertTrue(custom.sendDeviceHWID)

        // Effective TUN MTU clamp
        for (configured, expected) in [(0, 4064), (1280, 1280), (1360, 1360), (9000, 9000), (500, 1280), (12000, 9000)] {
            var s = VPNSettings()
            s.tunMTU = configured
            XCTAssertEqual(XrayConfigGenerator.effectiveTUNMTU(for: s), expected)
        }

        // SharedContainerStore geoIPURL, geoSiteURL, ipcSocketURL, geoAssetAvailability, error & IPC secret persistence
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenzcore-v2-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = SharedContainerStore(overrideBaseDirectory: tempDir)
        XCTAssertEqual(store.ipcSocketURL, store.commandSocketURL)
        XCTAssertEqual(store.geoIPURL.lastPathComponent, "geoip.dat")
        XCTAssertEqual(store.geoSiteURL.lastPathComponent, "geosite.dat")
        XCTAssertEqual(store.geoAssetAvailability, .none)

        try Data("mock-geoip".utf8).write(to: store.geoIPURL)
        try Data("mock-geosite".utf8).write(to: store.geoSiteURL)
        XCTAssertTrue(store.geoAssetAvailability.hasGeoIP)
        XCTAssertTrue(store.geoAssetAvailability.hasGeoSite)
        XCTAssertTrue(store.geoAssetAvailability.supportsGeoIP(countryCode: "kh"))

        let s1 = store.loadOrCreateIPCSecret()
        XCTAssertEqual(s1.count, 64)
        XCTAssertEqual(store.loadOrCreateIPCSecret(), s1)

        store.saveLastTunnelError("Xray failed")
        XCTAssertTrue(store.loadLastTunnelError()?.contains("Xray failed") == true)
        store.clearLastTunnelError()
        XCTAssertNil(store.loadLastTunnelError())

        // BackupCrypto round-trip
        let sampleNode = VPNNode(name: "SG", protocol: .trojan, server: "sg.example.com", port: 443, password: "pw", tls: VPNTLSConfig(enabled: true, serverName: "sg.example.com"))
        let state = PersistedAppState(subscriptions: [SubscriptionProfile(name: "Main", nodes: [sampleNode])], activeNodeID: sampleNode.id, settings: VPNSettings(adBlockEnabled: true, regionalBypass: .kh))
        let encrypted = try BackupCrypto.encrypt(state: state, password: "correct-horse-battery")
        let decrypted = try BackupCrypto.decrypt(data: encrypted, password: "correct-horse-battery")
        XCTAssertEqual(decrypted.subscriptions.first?.name, "Main")
        XCTAssertEqual(decrypted.settings.regionalBypass, .kh)
        XCTAssertThrowsError(try BackupCrypto.decrypt(data: encrypted, password: "wrong-password"))
    }

    func testValidationHelpersDetourCyclesANSIAndSubscriptionJSON() throws {
        XCTAssertEqual(XrayConfigGenerator.validatedCIDR("1.2.3.4"), "1.2.3.4/32")
        XCTAssertEqual(XrayConfigGenerator.validatedCIDR("10.0.0.0/24"), "10.0.0.0/24")
        XCTAssertEqual(XrayConfigGenerator.validatedCIDR("2001:db8::1"), "2001:db8::1/128")
        XCTAssertNil(XrayConfigGenerator.validatedCIDR("not-an-ip"))
        XCTAssertNil(XrayConfigGenerator.validatedCIDR("1.2.3.4/33"))

        XCTAssertEqual(XrayConfigGenerator.validatedHTTPURL("https://cp.cloudflare.com/generate_204"), "https://cp.cloudflare.com/generate_204")
        XCTAssertEqual(XrayConfigGenerator.validatedHTTPURL("ftp://example.com"), "https://www.gstatic.com/generate_204")
        XCTAssertEqual(XrayConfigGenerator.normalizeGoDuration("30"), "30s")
        XCTAssertEqual(XrayConfigGenerator.normalizeGoDuration("1m30s"), "1m30s")
        XCTAssertNil(XrayConfigGenerator.normalizeGoDuration("bad"))

        let escRaw = "\u{001B}[31mERROR\u{001B}[0m[0038] dns: exchange failed"
        XCTAssertEqual(XrayConfigGenerator.stripANSICodes(escRaw), "ERROR[0038] dns: exchange failed")

        // Detour cycle guard + Xray JSON round-trip detour resolution
        let a = UUID(), b = UUID(), c = UUID(), d = UUID()
        let chainNodes = [
            VPNNode(id: a, name: "A", protocol: .trojan, server: "a.example.com", port: 443, password: "p", detourNodeID: b, tls: VPNTLSConfig(enabled: true, serverName: "a.example.com")),
            VPNNode(id: b, name: "B", protocol: .trojan, server: "b.example.com", port: 443, password: "p", detourNodeID: c, tls: VPNTLSConfig(enabled: true, serverName: "b.example.com")),
            VPNNode(id: c, name: "C", protocol: .trojan, server: "c.example.com", port: 443, password: "p", tls: VPNTLSConfig(enabled: true, serverName: "c.example.com")),
            VPNNode(id: d, name: "D", protocol: .trojan, server: "d.example.com", port: 443, password: "p", tls: VPNTLSConfig(enabled: true, serverName: "d.example.com")),
        ]
        XCTAssertTrue(XrayConfigGenerator.wouldCreateDetourCycle(nodeID: a, proposedDetourID: a, in: chainNodes))
        XCTAssertTrue(XrayConfigGenerator.wouldCreateDetourCycle(nodeID: c, proposedDetourID: a, in: chainNodes))
        XCTAssertFalse(XrayConfigGenerator.wouldCreateDetourCycle(nodeID: d, proposedDetourID: a, in: chainNodes))

        let generatedXray = try XrayConfigGenerator.generate(nodes: chainNodes, activeNodeID: a, settings: VPNSettings())
        let parsedXray = try SubscriptionParser.parse(rawPayload: generatedXray)
        XCTAssertEqual(parsedXray.format, .xrayJSON)
        XCTAssertNotNil(parsedXray.rawXrayConfig)
        let parsedA = try XCTUnwrap(parsedXray.nodes.first(where: { $0.name == "A" }))
        let parsedB = try XCTUnwrap(parsedXray.nodes.first(where: { $0.name == "B" }))
        XCTAssertEqual(parsedA.detourNodeID, parsedB.id)

        // Legacy sing-box JSON parses nodes cleanly with rawXrayConfig == nil
        let legacySingBox = """
        {
          "outbounds": [
            { "type": "trojan", "tag": "Legacy-TR", "server": "tr.example.com", "server_port": 443, "password": "pw", "tls": { "enabled": true, "server_name": "tr.example.com" } }
          ]
        }
        """
        let parsedLegacy = try SubscriptionParser.parse(rawPayload: legacySingBox)
        XCTAssertEqual(parsedLegacy.format, .singBoxJSON)
        XCTAssertNil(parsedLegacy.rawXrayConfig)
        XCTAssertEqual(parsedLegacy.nodes.count, 1)
    }

    // MARK: - Universal Links (Unlocked XHTTP/mKCP + xray:// + V2Box/Happ/AJK/WARP + SSRF)

    func testUniversalLinksXraySchemeUnlockedXHTTPmKCPAndSecurityGuards() throws {
        // 1. NEW xray:// scheme wrapper
        XCTAssertEqual(
            UniversalLinkResolver.resolve("xray://import/https://example.com/xray-sub#XrayProfile"),
            .remoteSubscription(url: "https://example.com/xray-sub", name: "XrayProfile")
        )
        let xhttpURI = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&sni=example.com#XHTTPNode"
        XCTAssertEqual(
            UniversalLinkResolver.resolve("xray://add/\(xhttpURI)"),
            .directPayload(payload: xhttpURI, name: "XHTTPNode")
        )

        // 2. UNLOCKED xhttp, splithttp, kcp, mkcp URIs now resolve to .directPayload!
        for uri in [
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls#XH",
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=splithttp&security=tls#SH",
            "vless://11111111-2222-3333-4444-555555555555@example.com:8443?type=kcp&encryption=mlkem768x25519plus.native.0rtt.K#KCP",
            "vless://11111111-2222-3333-4444-555555555555@example.com:8443?type=mkcp&encryption=mlkem768x25519plus.native.0rtt.K#MKCP",
        ] {
            if case .directPayload(let payload, _) = UniversalLinkResolver.resolve(uri) {
                XCTAssertEqual(payload, uri)
            } else {
                XCTFail("Expected unlocked Xray transport URI to resolve as .directPayload: \(uri)")
            }
        }

        // 3. V2Box, Happ, AJK, WARP, Shadowrocket, Hiddify, Clash, sing-box://, sub://
        XCTAssertEqual(
            UniversalLinkResolver.resolve("happ://add/https://example.com/sub"),
            .remoteSubscription(url: "https://example.com/sub", name: nil)
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("v2box://install-sub?url=https%3A%2F%2Fexample.com%2Fsub&name=V2Box+Sub"),
            .remoteSubscription(url: "https://example.com/sub", name: "V2Box Sub")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://import?url=https%3A%2F%2Fexample.com%2Fsub&name=AJK%20VIP"),
            .remoteSubscription(url: "https://example.com/sub", name: "AJK VIP")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("warp://162.159.192.1:2408?detour=SG#CF-WARP"),
            .warpImport(endpoint: "162.159.192.1:2408", name: "CF-WARP", detourTag: "SG")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("sing-box://import-remote-profile?url=https%3A%2F%2Fexample.com%2Fsub#BoxProfile"),
            .remoteSubscription(url: "https://example.com/sub", name: "BoxProfile")
        )
        let subB64 = Data("https://example.com/sub".utf8).base64EncodedString()
        XCTAssertEqual(
            UniversalLinkResolver.resolve("shadowrocket://add/sub://\(subB64)?remark=SR+Sub"),
            .remoteSubscription(url: "https://example.com/sub", name: "SR Sub")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("hiddify://import/https://example.com/sub#Hiddify"),
            .remoteSubscription(url: "https://example.com/sub", name: "Hiddify")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("clash://install-config?url=https%3A%2F%2Fexample.com%2Fclash.yaml&name=ClashSub"),
            .remoteSubscription(url: "https://example.com/clash.yaml", name: "ClashSub")
        )

        // 4. Unsupported formats remain .unsupported (.ovpn, happ://crypt*, happ://routing*, encrypted .v2box, opaque ajk://)
        let ovpnText = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n"
        if case .unsupported(let msg) = UniversalLinkResolver.resolve(ovpnText) {
            XCTAssertTrue(msg.lowercased().contains("openvpn"))
        } else {
            XCTFail("Expected OpenVPN to remain .unsupported")
        }
        if case .unsupported = UniversalLinkResolver.resolve("https://example.com/profile.ovpn") {} else {
            XCTFail("Expected .ovpn URL to remain .unsupported")
        }
        if case .unsupported = UniversalLinkResolver.resolve("happ://crypt3/abc123") {} else {
            XCTFail("Expected happ://crypt3/ to remain .unsupported")
        }
        if case .unsupported = UniversalLinkResolver.resolve("happ://routing/onadd/eyJ0ZXN0IjoxfQ==") {} else {
            XCTFail("Expected happ://routing/ to remain .unsupported")
        }
        if case .unsupported = UniversalLinkResolver.resolve("ajk://encryptedOpaqueBlobXYZ!!!") {} else {
            XCTFail("Expected opaque ajk:// to remain .unsupported")
        }
        XCTAssertTrue(UniversalLinkResolver.isEncryptedV2BoxFile(url: URL(fileURLWithPath: "/tmp/p.v2box"), data: Data([0x00, 0x1A, 0xFF])))

        // 5. Post-unwrap SSRF protection
        for blockedLink in [
            "http://127.0.0.1:8080/sub",
            "http://[::1]/sub",
            "http://169.254.169.254/latest/meta-data",
            "xray://import/http://127.0.0.1/sub",
            "happ://add/http://localhost/sub",
            "ajk://import?url=http%3A%2F%2F127.0.0.1%2Fsub",
        ] {
            XCTAssertEqual(
                UniversalLinkResolver.resolve(blockedLink, enforceSSRFGuard: true),
                .unsupported(message: "Blocked unsafe local/loopback subscription link."),
                "Expected SSRF block for \(blockedLink)"
            )
        }

        // 6. WARP client_id reserved decoding & FakeIP disabled with WireGuard
        XCTAssertEqual(UniversalLinkResolver.decodeWARPReserved(fromClientID: "AQID"), [1, 2, 3])
        XCTAssertEqual(UniversalLinkResolver.decodeWARPReserved(fromClientID: "-_-_"), [251, 255, 191])
        XCTAssertNil(UniversalLinkResolver.decodeWARPReserved(fromClientID: "YWJjZGVm"))

        let wgNode = VPNNode(name: "CF-WARP", protocol: .wireguard, server: "162.159.192.1", port: 2408, privateKey: "priv", publicKey: "pub", reserved: [1, 2, 3])
        var fakeSettings = VPNSettings()
        fakeSettings.enableFakeIP = true
        let wgJSON = try XrayConfigGenerator.generate(nodes: [wgNode], activeNodeID: wgNode.id, settings: fakeSettings)
        XCTAssertFalse(wgJSON.contains("\"fakeDns\""))
        XCTAssertFalse(wgJSON.contains("\"fakedns\""))
    }
}
