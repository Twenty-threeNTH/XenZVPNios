import CommonCrypto
import CryptoKit
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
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
            XCTAssertEqual(log["loglevel"] as? String, "warning")
            XCTAssertEqual(log["access"] as? String, "none")
            XCTAssertNotNil(json["stats"])
            let policy = try XCTUnwrap(json["policy"] as? [String: Any])
            let levels = try XCTUnwrap(policy["levels"] as? [String: Any])
            let level0 = try XCTUnwrap(levels["0"] as? [String: Any])
            XCTAssertEqual(level0["handshake"] as? Int, 4)
            XCTAssertEqual(level0["connIdle"] as? Int, 90)
            XCTAssertEqual(level0["uplinkOnly"] as? Int, 1)
            XCTAssertEqual(level0["downlinkOnly"] as? Int, 2)
            XCTAssertEqual(level0["bufferSize"] as? Int, 64)
            let level1 = try XCTUnwrap(levels["1"] as? [String: Any])
            XCTAssertEqual(level1["connIdle"] as? Int, 180)
            XCTAssertEqual(level1["bufferSize"] as? Int, 64)
            let sysPolicy = try XCTUnwrap(policy["system"] as? [String: Any])
            XCTAssertEqual(sysPolicy["statsInboundUplink"] as? Bool, false)
            XCTAssertEqual(sysPolicy["statsInboundDownlink"] as? Bool, false)
            XCTAssertEqual(sysPolicy["statsOutboundUplink"] as? Bool, true)
            XCTAssertEqual(sysPolicy["statsOutboundDownlink"] as? Bool, true)

            // Native iOS TUN inbound
            let inbounds = try XCTUnwrap(json["inbounds"] as? [[String: Any]])
            XCTAssertEqual(inbounds.count, 1)
            XCTAssertEqual(inbounds[0]["tag"] as? String, "tun-in")
            XCTAssertEqual(inbounds[0]["protocol"] as? String, "tun")
            let tunSettings = try XCTUnwrap(inbounds[0]["settings"] as? [String: Any])
            XCTAssertEqual(tunSettings["name"] as? String, "utun0")
            XCTAssertEqual(tunSettings["mtu"] as? Int, 1400)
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
            let vlessSockopt = try XCTUnwrap(vlessStream["sockopt"] as? [String: Any])
            XCTAssertEqual(vlessSockopt["tcpNoDelay"] as? Bool, true)
            XCTAssertNil(vlessSockopt["tcpMptcp"])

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
            XCTAssertEqual(firewall.first?["delay"] as? String, "0")
            XCTAssertEqual(firewall.first?["logLevel"] as? String, "none")

            let directOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "direct" }))
            XCTAssertEqual(directOB["protocol"] as? String, "freedom")
            let directSockopt = try XCTUnwrap((directOB["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])
            XCTAssertEqual(directSockopt["domainStrategy"] as? String, "UseIPv4")
            XCTAssertEqual(directSockopt["tcpNoDelay"] as? Bool, true)
            XCTAssertNil(directSockopt["tcpMptcp"])

            // Manual mode omits burstObservatory and routing.balancers
            XCTAssertNil(json["burstObservatory"])
            let routing = try XCTUnwrap(json["routing"] as? [String: Any])
            XCTAssertNil(routing["balancers"])
            let rules = try XCTUnwrap(routing["rules"] as? [[String: Any]])
            XCTAssertEqual(rules.first?["ruleTag"] as? String, "dns-hijack")
            XCTAssertEqual(rules.first?["network"] as? String, "udp")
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
        XCTAssertEqual(fakeDns[0]["poolSize"] as? Int, 4096)
        XCTAssertEqual(fakeDns[1]["ipPool"] as? String, "fc00::/18")
        XCTAssertEqual(fakeDns[1]["poolSize"] as? Int, 4096)

        // TUN sniffing includes fakedns
        let tunIn = try XCTUnwrap((root["inbounds"] as? [[String: Any]])?.first)
        let sniffing = try XCTUnwrap(tunIn["sniffing"] as? [String: Any])
        XCTAssertEqual(sniffing["destOverride"] as? [String], ["fakedns", "http", "tls", "quic"])

        // burstObservatory + routing.balancers
        let burst = try XCTUnwrap(root["burstObservatory"] as? [String: Any])
        XCTAssertEqual(burst["subjectSelector"] as? [String], [n1Tag, "SG-Fast"])
        XCTAssertEqual((burst["pingConfig"] as? [String: Any])?["interval"] as? String, "180s")

        let routing = try XCTUnwrap(root["routing"] as? [String: Any])
        XCTAssertEqual(routing["domainStrategy"] as? String, "IPIfNonMatch")
        let balancers = try XCTUnwrap(routing["balancers"] as? [[String: Any]])
        XCTAssertEqual(balancers.first?["tag"] as? String, "proxy")
        XCTAssertEqual((balancers.first?["strategy"] as? [String: Any])?["type"] as? String, "leastPing")
        XCTAssertEqual(balancers.first?["fallbackTag"] as? String, "SG-Fast")

        // Blueprint rule ordering: dns-hijack -> dns-remote-proxy -> lan-bypass -> ntp-direct -> apple-ota-apns -> speedtest-allow -> adblock -> regional-kh-domain -> regional-kh-geoip -> block-quic -> default-proxy
        let rules = try XCTUnwrap(routing["rules"] as? [[String: Any]])
        let idxByTag = Dictionary(uniqueKeysWithValues: rules.enumerated().compactMap { i, r in
            (r["ruleTag"] as? String).map { ($0, i) }
        })
        XCTAssertLessThan(try XCTUnwrap(idxByTag["dns-hijack"]), try XCTUnwrap(idxByTag["dns-remote-proxy"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["dns-remote-proxy"]), try XCTUnwrap(idxByTag["lan-bypass"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["lan-bypass"]), try XCTUnwrap(idxByTag["ntp-direct"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["ntp-direct"]), try XCTUnwrap(idxByTag["apple-ota-apns"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["apple-ota-apns"]), try XCTUnwrap(idxByTag["speedtest-allow"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["speedtest-allow"]), try XCTUnwrap(idxByTag["adblock"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["adblock"]), try XCTUnwrap(idxByTag["regional-kh-domain"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["regional-kh-domain"]), try XCTUnwrap(idxByTag["regional-kh-geoip"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["regional-kh-geoip"]), try XCTUnwrap(idxByTag["block-quic"]))
        XCTAssertLessThan(try XCTUnwrap(idxByTag["block-quic"]), try XCTUnwrap(idxByTag["default-proxy"]))
        XCTAssertEqual(rules[try XCTUnwrap(idxByTag["default-proxy"])]["balancerTag"] as? String, "proxy")
        XCTAssertEqual(rules[try XCTUnwrap(idxByTag["dns-remote-proxy"])]["balancerTag"] as? String, "proxy")

        // AdBlock omits monolithic geosite:category-ads-all & regional KH uses static IPv4 CIDRs even when geoAssets == .both
        let adDomains = try XCTUnwrap(rules[try XCTUnwrap(idxByTag["adblock"])]["domain"] as? [String])
        XCTAssertFalse(adDomains.contains("geosite:category-ads-all"))
        XCTAssertTrue(adDomains.contains("domain:doubleclick.net"))
        let khGeoIPIdx = try XCTUnwrap(idxByTag["regional-kh-geoip"])
        let khIPs = try XCTUnwrap(rules[khGeoIPIdx]["ip"] as? [String])
        XCTAssertFalse(khIPs.contains("geoip:kh"))
        XCTAssertEqual(khIPs.count, RegionalBypassCountry.cambodiaIPv4CIDRs.count)
        XCTAssertTrue(khIPs.contains("36.37.128.0/17"))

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
            XrayConfigGenerator.defaultDirectDoHAddress
        )
        XCTAssertEqual(
            XrayConfigGenerator.normalizeDNSAddress("local", isDirect: true, fallback: "local", networkHasIPv4: false).address,
            XrayConfigGenerator.defaultDirectIPv6UDPAddress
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
        let serverTags = servers.compactMap { $0["tag"] as? String }
        XCTAssertEqual(serverTags.count, Set(serverTags).count)
        let bootstrap = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "dns-bootstrap" }))
        XCTAssertEqual(bootstrap["address"] as? String, "udp+local://1.1.1.1:53")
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
        settings.tunMTU = 0 // Auto -> 1400
        let normalizedStr = try XrayConfigGenerator.normalizeRawXrayConfig(legacyRawXray, settings: settings, geoAssets: .none)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(normalizedStr.utf8)) as? [String: Any])

        // TUN normalized without macOS auto-route keys
        let tun = try XCTUnwrap((root["inbounds"] as? [[String: Any]])?.first)
        let tunSettings = try XCTUnwrap(tun["settings"] as? [String: Any])
        XCTAssertEqual(tunSettings["name"] as? String, "utun0")
        XCTAssertEqual(tunSettings["mtu"] as? Int, 1400)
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
        for (configured, expected) in [(0, 1400), (1280, 1280), (1360, 1360), (9000, 9000), (500, 1280), (12000, 9000)] {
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

    // MARK: - v2.1.0 Features & Hardening Tests

    func testAPNsPushFastLaneAndConnIdle90AcrossRuleAndGlobalModes() throws {
        let node = VPNNode(
            name: "SG-Main",
            protocol: .vless,
            server: "sg.example.com",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            tls: VPNTLSConfig(enabled: true, serverName: "sg.example.com")
        )

        for mode in [RoutingMode.rule, RoutingMode.global] {
            var settings = VPNSettings()
            settings.routingMode = mode
            settings.bypassAPNs = true
            settings.enableIPv6 = true

            let jsonStr = try XrayConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: settings)
            let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])
            let levels = try XCTUnwrap((root["policy"] as? [String: Any])?["levels"] as? [String: Any])
            let level0 = try XCTUnwrap(levels["0"] as? [String: Any])
            XCTAssertEqual(level0["connIdle"] as? Int, 90)

            let rules = try XCTUnwrap((root["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
            let otaRule = try XCTUnwrap(rules.first(where: { $0["ruleTag"] as? String == "apple-ota-apns" }))
            XCTAssertEqual(otaRule["outboundTag"] as? String, "direct")
            let otaDomains = try XCTUnwrap(otaRule["domain"] as? [String])
            XCTAssertTrue(otaDomains.contains("domain:push.apple.com"))
            XCTAssertTrue(otaDomains.contains("domain:ess.apple.com"))

            let portsRule = try XCTUnwrap(rules.first(where: { $0["ruleTag"] as? String == "apns-ports" }))
            XCTAssertEqual(portsRule["network"] as? String, "tcp")
            XCTAssertEqual(portsRule["port"] as? String, "2197,5223")
            XCTAssertEqual(portsRule["outboundTag"] as? String, "direct")

            let ipRule = try XCTUnwrap(rules.first(where: { $0["ruleTag"] as? String == "apns-ip" }))
            let ips = try XCTUnwrap(ipRule["ip"] as? [String])
            XCTAssertTrue(ips.contains("17.0.0.0/8"))
            XCTAssertTrue(ips.contains("2620:149:a44::/48"))
            XCTAssertEqual(ipRule["outboundTag"] as? String, "direct")
        }
    }

    func testAntiDPIFinalMaskZeroDeprecatedFieldsAndGamingModeAndTLS12Min() throws {
        let balanced = AntiDPIConfig.preset(.balanced)
        XCTAssertTrue(balanced.fragmentEnabled)
        XCTAssertEqual(balanced.fragmentPackets, "tlshello")
        XCTAssertEqual(balanced.fragmentLength, "100-200")
        XCTAssertEqual(balanced.fragmentDelay, "1-5")
        XCTAssertTrue(balanced.udpNoiseEnabled)
        XCTAssertEqual(balanced.udpNoiseRand, "10-20")
        XCTAssertEqual(balanced.udpNoiseDelay, "10-16")

        let aggressive = AntiDPIConfig.preset(.aggressive)
        XCTAssertTrue(aggressive.fragmentEnabled)
        XCTAssertEqual(aggressive.fragmentPackets, "tlshello")
        XCTAssertEqual(aggressive.fragmentLength, "50-100")
        XCTAssertEqual(aggressive.fragmentDelay, "1-5")
        XCTAssertTrue(aggressive.udpNoiseEnabled)
        XCTAssertEqual(aggressive.udpNoiseRand, "20-40")
        XCTAssertEqual(aggressive.udpNoiseDelay, "10-20")

        let nodes: [VPNNode] = [
            VPNNode(
                name: "VLESS-TLS",
                protocol: .vless,
                server: "tls.example.com",
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111",
                tls: VPNTLSConfig(enabled: true, serverName: "tls.example.com")
            ),
            VPNNode(
                name: "VLESS-REALITY",
                protocol: .vless,
                server: "real.example.com",
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111",
                transport: VPNTransportConfig(type: .xhttp, path: "/xh", xhttpMode: "auto"),
                tls: VPNTLSConfig(enabled: true, serverName: "www.apple.com", realityPublicKey: "pbk123", realityShortId: "ab")
            ),
            VPNNode(
                name: "VMess-TCP",
                protocol: .vmess,
                server: "vm.example.com",
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111",
                tls: VPNTLSConfig(enabled: true, serverName: "vm.example.com")
            ),
            VPNNode(
                name: "SS-Node",
                protocol: .shadowsocks,
                server: "203.0.113.10",
                port: 8388,
                password: "pw",
                method: "aes-256-gcm"
            ),
            VPNNode(
                name: "HY2-Sal",
                protocol: .hysteria2,
                server: "hy2.example.com",
                port: 8443,
                password: "hy2pw",
                obfsType: "salamander",
                obfsPassword: "salpw",
                upMbps: 50,
                downMbps: 200,
                tls: VPNTLSConfig(enabled: true, serverName: "hy2.example.com")
            ),
            VPNNode(
                name: "WG-Node",
                protocol: .wireguard,
                server: "162.159.192.1",
                port: 2408,
                privateKey: "priv",
                publicKey: "pub"
            ),
            VPNNode(
                name: "KCP-Node",
                protocol: .vless,
                server: "192.168.1.50",
                port: 8443,
                uuid: "11111111-1111-4111-8111-111111111111",
                transport: VPNTransportConfig(type: .kcp, kcpSeed: "seed1", kcpHeaderType: "srtp")
            ),
        ]

        var settings = VPNSettings()
        settings.antiDPI = balanced
        settings.enableMultiplex = true
        settings.gamingModeEnabled = true
        settings.enforceTLS12Minimum = true

        let jsonStr = try XrayConfigGenerator.generate(nodes: nodes, activeNodeID: nodes[0].id, settings: settings)
        // Must NEVER emit deprecated freedom settings.fragment or settings.noises
        XCTAssertFalse(jsonStr.contains("\"noises\""))
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])
        let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])
        func ob(_ tag: String) throws -> [String: Any] {
            try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == tag }))
        }

        // Direct freedom outbound has NO deprecated fragment/noises
        let directSet = try XCTUnwrap(try ob("direct")["settings"] as? [String: Any])
        XCTAssertNil(directSet["fragment"])
        XCTAssertNil(directSet["noises"])

        // Gaming mode suppresses outbound multiplex on VLESS and VMess
        XCTAssertNil((try ob("VLESS-TLS")["settings"] as? [String: Any])?["multiplex"])
        XCTAssertNil((try ob("VMess-TCP")["settings"] as? [String: Any])?["multiplex"])

        // TLS 1.2 minVersion present on tlsSettings, NEVER on realitySettings
        let vlessTLSStream = try XCTUnwrap(try ob("VLESS-TLS")["streamSettings"] as? [String: Any])
        XCTAssertEqual((vlessTLSStream["tlsSettings"] as? [String: Any])?["minVersion"] as? String, "1.2")
        let vlessTCPMasks = try XCTUnwrap((vlessTLSStream["finalmask"] as? [String: Any])?["tcp"] as? [[String: Any]])
        XCTAssertEqual(vlessTCPMasks.first?["type"] as? String, "fragment")
        let fragSet = try XCTUnwrap(vlessTCPMasks.first?["settings"] as? [String: Any])
        XCTAssertEqual(fragSet["packets"] as? String, "tlshello")
        XCTAssertEqual(fragSet["length"] as? String, "100-200")
        XCTAssertEqual(fragSet["delay"] as? String, "1-5")

        let realityStream = try XCTUnwrap(try ob("VLESS-REALITY")["streamSettings"] as? [String: Any])
        let realitySet = try XCTUnwrap(realityStream["realitySettings"] as? [String: Any])
        XCTAssertNil(realitySet["minVersion"])
        XCTAssertNotNil((realityStream["finalmask"] as? [String: Any])?["tcp"])

        // Shadowsocks gets finalmask.tcp
        let ssStream = try XCTUnwrap(try ob("SS-Node")["streamSettings"] as? [String: Any])
        XCTAssertEqual(((ssStream["finalmask"] as? [String: Any])?["tcp"] as? [[String: Any]])?.first?["type"] as? String, "fragment")

        // Hysteria2: noise appended AFTER salamander, preserving quicParams, NO finalmask.tcp, minVersion 1.2
        let hy2Stream = try XCTUnwrap(try ob("HY2-Sal")["streamSettings"] as? [String: Any])
        XCTAssertEqual((hy2Stream["tlsSettings"] as? [String: Any])?["minVersion"] as? String, "1.2")
        let hy2Mask = try XCTUnwrap(hy2Stream["finalmask"] as? [String: Any])
        XCTAssertNil(hy2Mask["tcp"])
        let hy2UDP = try XCTUnwrap(hy2Mask["udp"] as? [[String: Any]])
        XCTAssertEqual(hy2UDP.count, 2)
        XCTAssertEqual(hy2UDP[0]["type"] as? String, "salamander")
        XCTAssertEqual(hy2UDP[1]["type"] as? String, "noise")
        XCTAssertEqual((hy2Mask["quicParams"] as? [String: Any])?["congestion"] as? String, "brutal")

        // WireGuard: sockopt.domainStrategy + finalmask.udp noise, NO finalmask.tcp
        let wgStream = try XCTUnwrap(try ob("WG-Node")["streamSettings"] as? [String: Any])
        XCTAssertEqual((wgStream["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "UseIPv4")
        let wgMask = try XCTUnwrap(wgStream["finalmask"] as? [String: Any])
        XCTAssertNil(wgMask["tcp"])
        let wgUDP = try XCTUnwrap(wgMask["udp"] as? [[String: Any]])
        XCTAssertEqual(wgUDP.first?["type"] as? String, "noise")

        // mKCP: noise appended AFTER mkcp-legacy entries, NO finalmask.tcp
        let kcpStream = try XCTUnwrap(try ob("KCP-Node")["streamSettings"] as? [String: Any])
        let kcpMask = try XCTUnwrap(kcpStream["finalmask"] as? [String: Any])
        XCTAssertNil(kcpMask["tcp"])
        let kcpUDP = try XCTUnwrap(kcpMask["udp"] as? [[String: Any]])
        XCTAssertEqual(kcpUDP.count, 3)
        XCTAssertEqual(kcpUDP[0]["type"] as? String, "mkcp-legacy")
        XCTAssertEqual(kcpUDP[1]["type"] as? String, "mkcp-legacy")
        XCTAssertEqual(kcpUDP[2]["type"] as? String, "noise")

        // enforceTLS12Minimum == false omits minVersion
        settings.enforceTLS12Minimum = false
        let noMinStr = try XrayConfigGenerator.generate(nodes: [nodes[0]], activeNodeID: nodes[0].id, settings: settings)
        let noMinRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(noMinStr.utf8)) as? [String: Any])
        let noMinOB = try XCTUnwrap((noMinRoot["outbounds"] as? [[String: Any]])?.first)
        XCTAssertNil(((noMinOB["streamSettings"] as? [String: Any])?["tlsSettings"] as? [String: Any])?["minVersion"])
    }

    func testLANSharingInboundIPv6LeakBlockServiceRoutingRuleSetsAndDNSPresets() throws {
        let node = VPNNode(
            name: "lan-in", // collides with reserved "lan-in" inbound tag!
            protocol: .vless,
            server: "sg.example.com",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            tls: VPNTLSConfig(enabled: true, serverName: "sg.example.com")
        )
        let tagMap = XrayConfigGenerator.outboundTagMap(for: [node])
        XCTAssertNotEqual(tagMap[node.id], "lan-in")

        var settings = VPNSettings()
        settings.enableIPv6 = false
        settings.blockIPv6Leaks = true
        settings.lanSharingEnabled = true
        settings.lanSharingPort = 99999 // clamps to 65535
        settings.lanSharingUsername = "lanuser"
        settings.lanSharingPassword = "lansecretpassword"
        settings.dnsPreset = .nextdns
        settings.nextDNSProfileID = "ab12cd"
        settings.serviceRoutingOverrides = [
            ServiceRoutingGroup.ai.rawValue: .proxy,
            ServiceRoutingGroup.banking.rawValue: .direct,
            ServiceRoutingGroup.social.rawValue: .block,
        ]
        settings.remoteRuleSets = [
            RemoteRuleSet(
                name: "BlockList",
                url: "https://example.com/block.txt",
                action: .block,
                enabled: true,
                ruleCount: 2,
                cachedDomains: ["tracker.example.com", "geosite:category-ads-all"],
                cachedCIDRs: ["198.51.100.0/24"]
            ),
            RemoteRuleSet(
                name: "DirectList",
                url: "https://example.com/direct.txt",
                action: .direct,
                enabled: true,
                ruleCount: 1,
                cachedDomains: ["localbank.example.com"],
                cachedCIDRs: []
            ),
            RemoteRuleSet(
                name: "DisabledList",
                url: "https://example.com/off.txt",
                action: .block,
                enabled: false,
                ruleCount: 1,
                cachedDomains: ["shouldnotemit.example.com"],
                cachedCIDRs: []
            ),
        ]

        let jsonStr = try XrayConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: settings, geoAssets: .none)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])

        // LAN Sharing mixed inbound
        let inbounds = try XCTUnwrap(root["inbounds"] as? [[String: Any]])
        XCTAssertEqual(inbounds.count, 2)
        let lanIn = try XCTUnwrap(inbounds.first(where: { $0["tag"] as? String == "lan-in" }))
        XCTAssertEqual(lanIn["listen"] as? String, "0.0.0.0")
        XCTAssertEqual(lanIn["port"] as? Int, 65535)
        XCTAssertEqual(lanIn["protocol"] as? String, "mixed")
        let lanSet = try XCTUnwrap(lanIn["settings"] as? [String: Any])
        XCTAssertEqual(lanSet["auth"] as? String, "password")
        XCTAssertEqual(lanSet["udp"] as? Bool, true)
        let accounts = try XCTUnwrap(lanSet["accounts"] as? [[String: Any]])
        XCTAssertEqual(accounts.first?["user"] as? String, "lanuser")
        XCTAssertEqual(accounts.first?["pass"] as? String, "lansecretpassword")
        let lanSniff = try XCTUnwrap(lanIn["sniffing"] as? [String: Any])
        XCTAssertEqual(lanSniff["routeOnly"] as? Bool, true)

        // Secret redaction masks LAN accounts & NextDNS profile ID
        let redacted = XrayConfigGenerator.redactSecrets(in: jsonStr)
        XCTAssertFalse(redacted.contains("lanuser"))
        XCTAssertFalse(redacted.contains("lansecretpassword"))
        XCTAssertFalse(redacted.contains("ab12cd"))
        XCTAssertTrue(redacted.contains("https://dns.nextdns.io/••••••••"))

        // DNS NextDNS URL + bootstrap hosts
        let dns = try XCTUnwrap(root["dns"] as? [String: Any])
        let hosts = try XCTUnwrap(dns["hosts"] as? [String: [String]])
        XCTAssertEqual(hosts["dns.nextdns.io"], ["45.90.28.0", "45.90.30.0"])
        let dnsServers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let remoteDNS = try XCTUnwrap(dnsServers.last(where: { $0["tag"] as? String == "dns-remote" }))
        XCTAssertEqual(remoteDNS["address"] as? String, "https://dns.nextdns.io/ab12cd")

        // Routing: block-ipv6-leak + service routing + remote rule-sets (separate domain & IP, no geosite when geoAssets == .none)
        let rules = try XCTUnwrap((root["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        let ipv6Block = try XCTUnwrap(rules.first(where: { $0["ruleTag"] as? String == "block-ipv6-leak" }))
        XCTAssertEqual(ipv6Block["ip"] as? [String], ["::/0"])
        XCTAssertEqual(ipv6Block["outboundTag"] as? String, "block")

        XCTAssertNotNil(rules.first(where: { $0["ruleTag"] as? String == "service-social-block" }))
        XCTAssertNotNil(rules.first(where: { $0["ruleTag"] as? String == "service-ai-proxy" }))
        XCTAssertNotNil(rules.first(where: { $0["ruleTag"] as? String == "service-banking-direct" }))

        let rsDomain = try XCTUnwrap(rules.first(where: { $0["ruleTag"] as? String == "ruleset-0-block" }))
        XCTAssertEqual(rsDomain["domain"] as? [String], ["domain:tracker.example.com"])
        XCTAssertNil(rsDomain["ip"])
        let rsIP = try XCTUnwrap(rules.first(where: { $0["ruleTag"] as? String == "ruleset-0-block-ip" }))
        XCTAssertEqual(rsIP["ip"] as? [String], ["198.51.100.0/24"])
        XCTAssertNil(rsIP["domain"])
        XCTAssertNotNil(rules.first(where: { $0["ruleTag"] as? String == "ruleset-1-direct" }))
        XCTAssertFalse(jsonStr.contains("shouldnotemit.example.com"))

        // Global mode keeps block-ipv6-leak + service-social-block + ruleset-0-block, omits direct/proxy split rules
        settings.routingMode = .global
        settings.lanSharingUsername = ""
        settings.lanSharingPassword = ""
        let globalStr = try XrayConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: settings, geoAssets: .none)
        let globalRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(globalStr.utf8)) as? [String: Any])
        let globalLAN = try XCTUnwrap((globalRoot["inbounds"] as? [[String: Any]])?.first(where: { $0["tag"] as? String == "lan-in" }))
        XCTAssertEqual((globalLAN["settings"] as? [String: Any])?["auth"] as? String, "noauth")
        XCTAssertNil((globalLAN["settings"] as? [String: Any])?["accounts"])
        let globalRules = try XCTUnwrap((globalRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertNotNil(globalRules.first(where: { $0["ruleTag"] as? String == "block-ipv6-leak" }))
        XCTAssertNotNil(globalRules.first(where: { $0["ruleTag"] as? String == "service-social-block" }))
        XCTAssertNotNil(globalRules.first(where: { $0["ruleTag"] as? String == "ruleset-0-block" }))
        XCTAssertNil(globalRules.first(where: { $0["ruleTag"] as? String == "service-banking-direct" }))
        XCTAssertNil(globalRules.first(where: { $0["ruleTag"] as? String == "ruleset-1-direct" }))

        // All DNSPreset URLs resolve cleanly
        XCTAssertEqual(DNSPreset.cloudflare.remoteURL(), "https://cloudflare-dns.com/dns-query")
        XCTAssertEqual(DNSPreset.cloudflareMalware.remoteURL(), "https://1.1.1.2/dns-query")
        XCTAssertEqual(DNSPreset.google.remoteURL(), "https://dns.google/dns-query")
        XCTAssertEqual(DNSPreset.quad9.remoteURL(), "https://dns.quad9.net/dns-query")
        XCTAssertEqual(DNSPreset.adguard.remoteURL(), "https://dns.adguard-dns.com/dns-query")
        XCTAssertEqual(DNSPreset.nextdns.remoteURL(nextDNSProfileID: "xyz-99"), "https://dns.nextdns.io/xyz-99")
        XCTAssertEqual(DNSPreset.controld.remoteURL(), "https://freedns.controld.com/p2")
        XCTAssertNil(DNSPreset.custom.remoteURL())
        XCTAssertEqual(ServiceRoutingGroup.allCases.count, 9)
    }

    func testGenerateSingleNodeTestConfigAndDetourChain() throws {
        let relayID = UUID()
        let relay = VPNNode(
            id: relayID,
            name: "Relay",
            protocol: .vless,
            server: "relay.example.com",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            tls: VPNTLSConfig(enabled: true, serverName: "relay.example.com")
        )
        let warp = VPNNode(
            name: "WARP+",
            protocol: .wireguard,
            server: "engage.cloudflareclient.com",
            port: 2408,
            privateKey: "priv",
            publicKey: "pub",
            reserved: [1, 2, 3],
            detourNodeID: relayID
        )

        let cfg = try XrayConfigGenerator.generateSingleNodeTestConfig(
            node: warp,
            allNodes: [relay, warp],
            preResolvedHosts: ["relay.example.com": ["198.51.100.5"]],
            timeoutSeconds: 8
        )
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(cfg.utf8)) as? [String: Any])
        XCTAssertNil(root["inbounds"])
        XCTAssertNil(root["log"])
        let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])
        XCTAssertEqual(outbounds.count, 3)
        XCTAssertEqual(outbounds[0]["tag"] as? String, "test-proxy")
        XCTAssertEqual(outbounds[0]["protocol"] as? String, "wireguard")
        XCTAssertEqual(((outbounds[0]["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["dialerProxy"] as? String, "test-detour-1")
        XCTAssertEqual(outbounds[1]["tag"] as? String, "test-detour-1")
        XCTAssertEqual(outbounds[2]["tag"] as? String, "direct")
        let level0 = try XCTUnwrap(((root["policy"] as? [String: Any])?["levels"] as? [String: Any])?["0"] as? [String: Any])
        XCTAssertEqual(level0["handshake"] as? Int, 8)
        let hosts = try XCTUnwrap((root["dns"] as? [String: Any])?["hosts"] as? [String: [String]])
        XCTAssertEqual(hosts["relay.example.com"], ["198.51.100.5"])

        let unsupported = VPNNode(name: "TUIC", protocol: .tuic, server: "t.example.com", port: 443, uuid: "u", password: "p")
        XCTAssertThrowsError(try XrayConfigGenerator.generateSingleNodeTestConfig(node: unsupported))
    }

    func testAJKUniversalLinksPercentEncodedBase64VMessJSONPrefixesAndQueryKeys() throws {
        // 1. Percent-encoded Base64 (+, /, =) directly under ajk://
        let subURL = "https://example.com/sub?a=1&b=2"
        let b64Sub = Data(subURL.utf8).base64EncodedString()
        let encodedB64 = b64Sub
            .replacingOccurrences(of: "+", with: "%2B")
            .replacingOccurrences(of: "/", with: "%2F")
            .replacingOccurrences(of: "=", with: "%3D")
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://\(encodedB64)"),
            .remoteSubscription(url: subURL, name: nil)
        )

        // 2. Base64-encoded VMess JSON under ajk://<b64> and ajk://config/<b64>
        let vmessJSON = #"{"v":"2","ps":"AJK VMess","add":"vm.example.com","port":"443","id":"11111111-1111-4111-8111-111111111111","aid":"0","net":"ws","tls":"tls"}"#
        let vmessB64 = Data(vmessJSON.utf8).base64EncodedString()
        let vmessB64Pct = vmessB64.replacingOccurrences(of: "=", with: "%3D")
        if case .directPayload(let payload, let name) = UniversalLinkResolver.resolve("ajk://\(vmessB64Pct)") {
            XCTAssertTrue(payload.hasPrefix("vmess://"))
            XCTAssertEqual(name, "AJK VMess")
        } else {
            XCTFail("Expected ajk://<b64-vmess-json> to resolve to .directPayload")
        }
        if case .directPayload(let payload, let name) = UniversalLinkResolver.resolve("ajk://config/\(vmessB64)") {
            XCTAssertTrue(payload.hasPrefix("vmess://"))
            XCTAssertEqual(name, "AJK VMess")
        } else {
            XCTFail("Expected ajk://config/<b64-vmess-json> to resolve to .directPayload")
        }

        // 3. New prefixes: v2ray/, share/, install-proxy/, import-remote-profile/
        let vlessURI = "vless://11111111-1111-4111-8111-111111111111@v.example.com:443?security=tls#AJKNode"
        for prefix in ["config/", "v2ray/", "share/", "install-proxy/"] {
            XCTAssertEqual(
                UniversalLinkResolver.resolve("ajk://\(prefix)\(vlessURI)"),
                .directPayload(payload: vlessURI, name: "AJKNode"),
                "Failed AJK prefix \(prefix)"
            )
        }
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://import-remote-profile/https://example.com/profile#Remote"),
            .remoteSubscription(url: "https://example.com/profile", name: "Remote")
        )

        // 4. Query keys: ?link=, ?data=, ?node=
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://open?link=https%3A%2F%2Fexample.com%2Flinksub&name=LinkSub"),
            .remoteSubscription(url: "https://example.com/linksub", name: "LinkSub")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://open?data=\(encodedB64)&name=DataSub"),
            .remoteSubscription(url: subURL, name: "DataSub")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://open?node=\(vlessURI)"),
            .directPayload(payload: vlessURI, name: "AJKNode")
        )
    }

    func testBackupCryptoV2HardeningAADTampingAndV1BackwardCompat() throws {
        XCTAssertEqual(BackupCrypto.currentVersion, 2)
        XCTAssertEqual(BackupCrypto.defaultIterations, 600_000)
        XCTAssertEqual(BackupCrypto.minimumPasswordLength, 8)

        // Rejects < 8 char passwords
        XCTAssertThrowsError(try BackupCrypto.encryptData(Data("hello".utf8), password: "1234567")) { err in
            XCTAssertEqual(err as? BackupCryptoError, .passwordTooShort)
        }

        // Round-trip encryptData / decryptData
        let payload = Data("XenZVPN secret payload v2".utf8)
        let encrypted = try BackupCrypto.encryptData(payload, password: "strong-pass-8")
        let decrypted = try BackupCrypto.decryptData(encrypted, password: "strong-pass-8")
        XCTAssertEqual(decrypted, payload)

        // Envelope carries v2 + 600_000 iterations
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        var envelope = try decoder.decode(EncryptedBackupEnvelope.self, from: encrypted)
        XCTAssertEqual(envelope.version, 2)
        XCTAssertEqual(envelope.iterations, 600_000)

        // Tampering AAD-bound iterations field MUST fail decryption
        envelope.iterations = 600_001
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let tamperedData = try encoder.encode(envelope)
        XCTAssertThrowsError(try BackupCrypto.decryptData(tamperedData, password: "strong-pass-8")) { err in
            XCTAssertEqual(err as? BackupCryptoError, .invalidPasswordOrCorrupted)
        }

        // Legacy v1 backward-compatible decryption (no AAD, 120k iterations)
        let v1Salt = Data((0..<32).map { UInt8($0 + 1) })
        let v1Password = "legacy12"
        var derived = [UInt8](repeating: 0, count: 32)
        let derivedCount = derived.count
        let passBytes = Array(v1Password.utf8)
        let status = passBytes.withUnsafeBytes { pPtr in
            v1Salt.withUnsafeBytes { sPtr in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    pPtr.bindMemory(to: Int8.self).baseAddress,
                    passBytes.count,
                    sPtr.bindMemory(to: UInt8.self).baseAddress,
                    v1Salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(120_000),
                    &derived,
                    derivedCount
                )
            }
        }
        XCTAssertTrue(status == kCCSuccess)
        let v1Key = SymmetricKey(data: derived)
        let v1Plain = Data("legacy-v1-backup".utf8)
        let v1Box = try AES.GCM.seal(v1Plain, using: v1Key)
        let v1Env = EncryptedBackupEnvelope(
            version: 1,
            createdAt: Date(),
            salt: v1Salt.base64EncodedString(),
            iterations: 120_000,
            ciphertext: try XCTUnwrap(v1Box.combined).base64EncodedString()
        )
        let v1Data = try encoder.encode(v1Env)
        XCTAssertEqual(try BackupCrypto.decryptData(v1Data, password: v1Password), v1Plain)
    }

    func testAtRestEncryptionLegacyMigrationShareImportTrafficHistoryAndGeoValidator() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenzcore-v21-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let store = SharedContainerStore(overrideBaseDirectory: tempDir)

        // 1. At-rest encryption for subscriptions.json & active_config.json
        let secretNode = VPNNode(
            name: "SecretNode",
            protocol: .vless,
            server: "secret.node.example.com",
            port: 443,
            uuid: "deadbeef-dead-4eef-beef-deadbeef0000",
            tls: VPNTLSConfig(enabled: true, serverName: "secret.node.example.com")
        )
        let appState = PersistedAppState(
            subscriptions: [SubscriptionProfile(name: "VIP", nodes: [secretNode])],
            activeNodeID: secretNode.id,
            settings: VPNSettings(gamingModeEnabled: true, hasCompletedOnboarding: true)
        )
        try store.saveAppState(appState)

        let rawSubText = try String(contentsOf: store.subscriptionsURL, encoding: .utf8)
        XCTAssertTrue(rawSubText.contains("xenz_enc_v1"))
        XCTAssertFalse(rawSubText.contains("deadbeef-dead-4eef-beef-deadbeef0000"))
        XCTAssertFalse(rawSubText.contains("secret.node.example.com"))

        let loadedState = store.loadAppState()
        XCTAssertEqual(loadedState.subscriptions.first?.nodes.first?.uuid, secretNode.uuid)
        XCTAssertTrue(loadedState.settings.gamingModeEnabled)
        XCTAssertTrue(loadedState.settings.hasCompletedOnboarding)

        let rawConfig = #"{"outbounds":[{"tag":"s","settings":{"password":"TOP_SECRET_PASSWORD"}}]}"#
        try store.saveActiveConfig(rawConfig)
        let diskConfig = try String(contentsOf: store.activeConfigURL, encoding: .utf8)
        XCTAssertTrue(diskConfig.contains("xenz_enc_v1"))
        XCTAssertFalse(diskConfig.contains("TOP_SECRET_PASSWORD"))
        XCTAssertEqual(store.loadActiveConfig(), rawConfig)

        // 2. Transparent legacy plaintext read + auto-upgrade on re-save
        let legacyJSON = JSONEncoder()
        legacyJSON.dateEncodingStrategy = .iso8601
        let plainAppData = try legacyJSON.encode(appState)
        try plainAppData.write(to: store.subscriptionsURL)
        try rawConfig.data(using: .utf8)?.write(to: store.activeConfigURL)
        XCTAssertEqual(store.loadAppState().activeNodeID, secretNode.id)
        XCTAssertEqual(store.loadActiveConfig(), rawConfig)
        try store.saveAppState(appState)
        XCTAssertTrue(try String(contentsOf: store.subscriptionsURL, encoding: .utf8).contains("xenz_enc_v1"))

        // 3. PendingShareImport atomic save + consume
        XCTAssertThrowsError(try store.savePendingShareImport("   \n  "))
        try store.savePendingShareImport("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls#Shared")
        let consumed = try XCTUnwrap(store.consumePendingShareImport())
        XCTAssertTrue(consumed.text.hasPrefix("vless://"))
        XCTAssertNil(store.consumePendingShareImport())

        // 4. DailyTrafficRecord 30-day rolling prune & accumulation
        let calendar = Calendar.current
        let baseDay = calendar.startOfDay(for: Date())
        for offset in stride(from: -34, through: 0, by: 1) {
            if let day = calendar.date(byAdding: .day, value: offset, to: baseDay) {
                store.recordTrafficDelta(uplinkDelta: 100, downlinkDelta: 500, sessionSecondsDelta: 60, date: day)
            }
        }
        // Accumulate extra delta on today
        store.recordTrafficDelta(uplinkDelta: 50, downlinkDelta: 250, sessionSecondsDelta: 30, date: baseDay)
        let history = store.loadTrafficHistory()
        XCTAssertEqual(history.count, 30)
        XCTAssertEqual(history.last?.uplinkBytes, 150)
        XCTAssertEqual(history.last?.downlinkBytes, 750)
        XCTAssertEqual(history.last?.totalBytes, 900)
        XCTAssertEqual(history.last?.sessionSeconds, 90)
        store.clearTrafficHistory()
        XCTAssertTrue(store.loadTrafficHistory().isEmpty)

        // 5. validateGeoDataFile protobuf structural validation
        func makeGeoListProtobuf(codes: [String]) -> Data {
            var out = Data()
            for code in codes {
                let codeBytes = Data(code.utf8)
                var entry = Data()
                entry.append(0x0A) // field 1, wire type 2 (country_code)
                entry.append(UInt8(codeBytes.count))
                entry.append(codeBytes)
                entry.append(0x12) // field 2, wire type 2 (dummy CIDR/Domain payload)
                entry.append(0x02)
                entry.append(contentsOf: [0x08, 0x01])

                out.append(0x0A) // top-level field 1, wire type 2 (entry)
                out.append(UInt8(entry.count))
                out.append(entry)
            }
            return out
        }

        let validGeoURL = tempDir.appendingPathComponent("valid_geosite.dat")
        try makeGeoListProtobuf(codes: ["CN", "KH", "US", "PRIVATE", "CATEGORY-ADS-ALL", "GEOLOCATION-!CN"]).write(to: validGeoURL)
        XCTAssertTrue(SharedContainerStore.validateGeoDataFile(at: validGeoURL, minEntries: 5, requiredAnyOf: ["category-ads-all"]))
        XCTAssertTrue(SharedContainerStore.validateGeoDataFile(at: validGeoURL, minEntries: 5, requiredAnyOf: ["kh", "cn"]))
        XCTAssertFalse(SharedContainerStore.validateGeoDataFile(at: validGeoURL, minEntries: 10))
        XCTAssertFalse(SharedContainerStore.validateGeoDataFile(at: validGeoURL, minEntries: 5, requiredAnyOf: ["nonexistent"]))

        let htmlURL = tempDir.appendingPathComponent("error.dat")
        try Data("<html><body>404 Not Found</body></html>".utf8).write(to: htmlURL)
        XCTAssertFalse(SharedContainerStore.validateGeoDataFile(at: htmlURL))

        let truncatedURL = tempDir.appendingPathComponent("truncated.dat")
        try Data([0x0A, 0x20, 0x0A, 0x02, 0x43, 0x4E]).write(to: truncatedURL)
        XCTAssertFalse(SharedContainerStore.validateGeoDataFile(at: truncatedURL))

        // 6. ProvisioningProfileInfo iCloud KVS & Keychain Access Groups
        let entitledProfile = ProvisioningProfileInfo(
            isPresent: true,
            keychainAccessGroups: ["TEAM123.com.xenzvpn.ios.shared"],
            iCloudKVStoreIdentifier: "TEAM123.com.xenzvpn.ios"
        )
        XCTAssertTrue(entitledProfile.hasICloudKVSEntitlement)
        XCTAssertEqual(entitledProfile.keychainAccessGroups.first, "TEAM123.com.xenzvpn.ios.shared")
        XCTAssertFalse(ProvisioningProfileInfo(iCloudKVStoreIdentifier: "$(TeamIdentifierPrefix)com.xenzvpn.ios").hasICloudKVSEntitlement)
        XCTAssertFalse(ProvisioningProfileInfo().hasICloudKVSEntitlement)
    }

    func testNodeCountryResolverQualityMetricsAndSecurityBadges() throws {
        // NodeCountryResolver
        let warpNode = VPNNode(name: "My Node", protocol: .wireguard, server: "engage.cloudflareclient.com", port: 2408)
        XCTAssertEqual(NodeCountryResolver.resolve(for: warpNode), NodeCountryResolver.warpGroup)

        let sgFlag = VPNNode(name: "🇸🇬 Edge 01", protocol: .vless, server: "1.2.3.4", port: 443)
        XCTAssertEqual(NodeCountryResolver.resolve(for: sgFlag).code, "SG")

        let khKhmer = VPNNode(name: "កម្ពុជា Fast", protocol: .vless, server: "1.2.3.4", port: 443)
        XCTAssertEqual(NodeCountryResolver.resolve(for: khKhmer).code, "KH")

        let jpKeyword = VPNNode(name: "Tokyo-Pro-01", protocol: .vless, server: "1.2.3.4", port: 443)
        XCTAssertEqual(NodeCountryResolver.resolve(for: jpKeyword).code, "JP")

        let renamedNode = VPNNode(name: "🇸🇬 SG-01", protocol: .vless, server: "1.2.3.4", port: 443, customDisplayName: "Work Relay")
        XCTAssertEqual(renamedNode.displayName, "Work Relay")
        XCTAssertEqual(NodeCountryResolver.resolve(for: renamedNode).code, "SG")

        XCTAssertEqual(NodeCountryResolver.flagEmoji(forRegionCode: "kh"), "🇰🇭")

        // Security, PQ, and Anti-DPI badges
        let pqAntiDPINode = VPNNode(
            name: "PQ-XHTTP",
            protocol: .vless,
            server: "x.example.com",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            vlessEncryption: "mlkem768x25519plus.native.0rtt.KEY",
            transport: VPNTransportConfig(type: .xhttp, path: "/xh"),
            tls: VPNTLSConfig(enabled: true, serverName: "www.apple.com", realityPublicKey: "pbk123", realityMldsa65Verify: "pqv")
        )
        XCTAssertTrue(pqAntiDPINode.isPostQuantum)
        XCTAssertTrue(pqAntiDPINode.isAntiDPI)
        XCTAssertFalse(pqAntiDPINode.isWeakOrCleartext)
        XCTAssertNil(pqAntiDPINode.securityWarningBadge)

        let hy2Sal = VPNNode(name: "HY2", protocol: .hysteria2, server: "h.example.com", port: 443, password: "p", obfsType: "salamander", obfsPassword: "sal")
        XCTAssertTrue(hy2Sal.isAntiDPI)
        XCTAssertFalse(hy2Sal.isWeakOrCleartext)

        let cleartextHTTP = VPNNode(name: "PlainHTTP", protocol: .http, server: "p.example.com", port: 8080)
        XCTAssertTrue(cleartextHTTP.isWeakOrCleartext)
        XCTAssertEqual(cleartextHTTP.securityWarningBadge, "Cleartext HTTP")

        let unverifiedTLS = VPNNode(
            name: "InsecureTrojan",
            protocol: .trojan,
            server: "t.example.com",
            port: 443,
            password: "pw",
            tls: VPNTLSConfig(enabled: true, serverName: "t.example.com", insecure: true)
        )
        XCTAssertTrue(unverifiedTLS.isWeakOrCleartext)
        XCTAssertEqual(unverifiedTLS.securityWarningBadge, "Unverified TLS")

        // NodeQualityMetrics computation & backward-compatible VPNSettings decoding
        let quality = NodeQualityMetrics.compute(samplesMs: [40, 50, 60], totalProbes: 3)
        XCTAssertEqual(quality.medianLatencyMs, 50)
        XCTAssertEqual(quality.jitterMs, 10)
        XCTAssertEqual(quality.lossPercent, 0)
        XCTAssertGreaterThan(quality.qualityScore, 90)

        let emptySettings = try JSONDecoder().decode(VPNSettings.self, from: Data("{}".utf8))
        XCTAssertEqual(emptySettings.antiDPI.preset, .off)
        XCTAssertEqual(emptySettings.dnsPreset, .cloudflare)
        XCTAssertEqual(emptySettings.lanSharingPort, 10808)
        XCTAssertTrue(emptySettings.blockIPv6Leaks)
        XCTAssertTrue(emptySettings.enforceTLS12Minimum)
        XCTAssertTrue(emptySettings.hapticFeedbackEnabled)
        XCTAssertFalse(emptySettings.gamingModeEnabled)
        XCTAssertFalse(emptySettings.hasCompletedOnboarding)
        XCTAssertEqual(emptySettings.logLevel, "warning")
        XCTAssertFalse(emptySettings.antiDPI.fragmentEnabled)
        XCTAssertEqual(emptySettings.antiDPI.fragmentLength, "100-200")
        XCTAssertEqual(emptySettings.antiDPI.fragmentDelay, "1-5")
        XCTAssertEqual(emptySettings.adBlockAllowlist, [])
        XCTAssertEqual(emptySettings.adGuardProfileID, "")
        XCTAssertFalse(emptySettings.warpSelectiveMode)
        XCTAssertFalse(emptySettings.hasAcceptedVPNPrivacyConsent)
    }

    // MARK: - Wave 2 / Phase 0 / Xray v26.12.22 Permanent Regressions

    func testPhase0RoutingPrecedenceIPv6OnlyAndNoLocalhostOrGeoSiteAds() throws {
        let primary = VPNNode(
            name: "SG-Primary",
            protocol: .vless,
            server: "sg.example.com",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            tls: VPNTLSConfig(enabled: true, serverName: "sg.example.com")
        )
        let warp = VPNNode(
            name: "Cloudflare WARP",
            protocol: .wireguard,
            server: "162.159.192.1",
            port: 2408,
            privateKey: "privkey",
            publicKey: "pubkey",
            localAddresses: ["172.16.0.2/32"]
        )

        var settings = VPNSettings()
        settings.routingMode = .rule
        settings.bypassLAN = true
        settings.bypassAPNs = true
        settings.adBlockEnabled = true
        settings.adBlockAllowlist = ["doubleclick.net", "ababank.com"]
        settings.regionalBypass = .kh
        settings.blockIPv6Leaks = true
        settings.blockQUIC = true
        settings.enableIPv6 = false
        settings.warpSelectiveMode = true
        settings.dnsPreset = .adguardPrivate
        settings.adGuardProfileID = "my-ag-profile-42"

        let cfgStr = try XrayConfigGenerator.generate(
            nodes: [primary, warp],
            activeNodeID: primary.id,
            settings: settings,
            geoAssets: .both,
            networkHasIPv4: true,
            highMemoryProfile: true
        )
        XCTAssertFalse(cfgStr.contains("geosite:category-ads-all"))
        XCTAssertFalse(cfgStr.contains("\"address\" : \"localhost\""))
        XCTAssertFalse(cfgStr.contains("\"localhost\""))
        XCTAssertFalse(cfgStr.contains("\"geoip:kh\""))
        XCTAssertFalse(cfgStr.contains("\"blackhole\""))
        XCTAssertFalse(cfgStr.contains("\"blockDelay\""))

        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(cfgStr.utf8)) as? [String: Any])
        let policyLevels = try XCTUnwrap((root["policy"] as? [String: Any])?["levels"] as? [String: Any])
        XCTAssertEqual((policyLevels["0"] as? [String: Any])?["bufferSize"] as? Int, 256)
        XCTAssertEqual((policyLevels["1"] as? [String: Any])?["bufferSize"] as? Int, 256)

        // Unique DNS tags + AdGuard Private bootstrap pin + secret redaction
        let dns = try XCTUnwrap(root["dns"] as? [String: Any])
        let dnsHosts = try XCTUnwrap(dns["hosts"] as? [String: [String]])
        XCTAssertEqual(dnsHosts["d.adguard-dns.com"], ["94.140.14.14", "94.140.15.15"])
        XCTAssertEqual(dnsHosts["unfiltered.adguard-dns.com"], ["94.140.140.140", "94.140.140.141"])
        XCTAssertEqual(dnsHosts["dns.google"], ["8.8.8.8", "8.8.4.4"])
        let dnsServers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let tags = dnsServers.compactMap { $0["tag"] as? String }
        XCTAssertEqual(tags.count, Set(tags).count)
        XCTAssertTrue(tags.contains("dns-speedtest"))
        XCTAssertTrue(tags.contains("dns-allowlist"))
        XCTAssertTrue(tags.contains("dns-bootstrap"))
        XCTAssertTrue(tags.contains("dns-direct"))
        XCTAssertTrue(tags.contains("dns-remote"))
        XCTAssertEqual(AdBlockRules.exitIPProbeDomains, ["ipinfo.io", "api.ipapi.is", "ipwho.is", "api.ip.sb", "checkip.amazonaws.com", "ifconfig.me", "api64.ipify.org", "api4.ipify.org", "api6.ipify.org"])
        let speedtestServer = try XCTUnwrap(dnsServers.first(where: { $0["tag"] as? String == "dns-speedtest" }))
        XCTAssertEqual(speedtestServer["address"] as? String, "https://dns.google/dns-query")
        let speedtestDomains = try XCTUnwrap(speedtestServer["domains"] as? [String])
        for probeDomain in AdBlockRules.exitIPProbeDomains {
            XCTAssertTrue(speedtestDomains.contains("domain:\(probeDomain)"))
        }
        let redacted = XrayConfigGenerator.redactSecrets(in: cfgStr)
        XCTAssertFalse(redacted.contains("my-ag-profile-42"))
        XCTAssertTrue(redacted.contains("https://d.adguard-dns.com/dns-query/••••••••"))

        // Routing precedence: allowlist-bypass, speedtest-allow, lan-bypass, apple-ota-apns, regional-kh-* all above block-ipv6-leak & block-quic
        let rules = try XCTUnwrap((root["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        let idxByTag = Dictionary(uniqueKeysWithValues: rules.enumerated().compactMap { i, r in
            (r["ruleTag"] as? String).map { ($0, i) }
        })
        let ipv6Idx = try XCTUnwrap(idxByTag["block-ipv6-leak"])
        let quicIdx = try XCTUnwrap(idxByTag["block-quic"])
        XCTAssertLessThan(try XCTUnwrap(idxByTag["lan-bypass"]), ipv6Idx)
        XCTAssertLessThan(try XCTUnwrap(idxByTag["apple-ota-apns"]), ipv6Idx)
        XCTAssertLessThan(try XCTUnwrap(idxByTag["allowlist-bypass"]), ipv6Idx)
        XCTAssertLessThan(try XCTUnwrap(idxByTag["allowlist-bypass-direct"]), ipv6Idx)
        XCTAssertLessThan(try XCTUnwrap(idxByTag["speedtest-allow"]), ipv6Idx)
        XCTAssertLessThan(try XCTUnwrap(idxByTag["regional-kh-domain"]), ipv6Idx)
        XCTAssertLessThan(try XCTUnwrap(idxByTag["regional-kh-geoip"]), ipv6Idx)
        XCTAssertLessThan(try XCTUnwrap(idxByTag["selective-warp"]), ipv6Idx)
        XCTAssertLessThan(ipv6Idx, quicIdx)

        // Unified 3-layer allowlist removed doubleclick.net from adblock rule and dns-out blocked list
        let adDomains = try XCTUnwrap(rules[try XCTUnwrap(idxByTag["adblock"])]["domain"] as? [String])
        XCTAssertFalse(adDomains.contains("domain:doubleclick.net"))
        let dnsOut = try XCTUnwrap((root["outbounds"] as? [[String: Any]])?.first(where: { $0["tag"] as? String == "dns-out" }))
        let dnsOutRules = try XCTUnwrap((dnsOut["settings"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertEqual(dnsOutRules.last?["action"] as? String, "return")
        XCTAssertEqual(dnsOutRules.last?["rCode"] as? Int, 0)
        // Skip AAAA suppression for Apple/local domains
        XCTAssertEqual(dnsOutRules.first?["action"] as? String, "hijack")
        XCTAssertEqual(dnsOutRules.first?["qType"] as? String, "28")

        // Guideline 2.1 IPv6-only NAT64/DNS64 network compliance
        let v6OnlyStr = try XrayConfigGenerator.generate(
            nodes: [primary],
            activeNodeID: primary.id,
            settings: settings,
            geoAssets: .none,
            networkHasIPv4: false
        )
        let v6OnlyRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(v6OnlyStr.utf8)) as? [String: Any])
        let v6OnlyDNS = try XCTUnwrap(v6OnlyRoot["dns"] as? [String: Any])
        XCTAssertEqual(v6OnlyDNS["queryStrategy"] as? String, "UseIP")
        let v6OnlyDirect = try XCTUnwrap((v6OnlyRoot["outbounds"] as? [[String: Any]])?.first(where: { $0["tag"] as? String == "direct" }))
        XCTAssertEqual(((v6OnlyDirect["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "UseIP")
        let v6OnlyRules = try XCTUnwrap((v6OnlyRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertNil(v6OnlyRules.first(where: { $0["ruleTag"] as? String == "block-ipv6-leak" }))
        let v6OnlyDNSOut = try XCTUnwrap((v6OnlyRoot["outbounds"] as? [[String: Any]])?.first(where: { $0["tag"] as? String == "dns-out" }))
        let v6OnlyDNSOutRules = try XCTUnwrap((v6OnlyDNSOut["settings"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertFalse(v6OnlyDNSOutRules.contains(where: { ($0["action"] as? String) == "return" && ($0["qType"] as? String) == "28" }))

        // Direct mode and single-node test config must also never emit "localhost"
        settings.routingMode = .direct
        let directStr = try XrayConfigGenerator.generate(nodes: [primary], activeNodeID: primary.id, settings: settings)
        XCTAssertFalse(directStr.contains("\"localhost\""))
        let testStr = try XrayConfigGenerator.generateSingleNodeTestConfig(node: primary, settings: settings)
        XCTAssertFalse(testStr.contains("\"localhost\""))

        // Normalize legacy blackhole + blockDelay + nonIPQuery + geoip:kh + geosite:category-ads-all
        let legacy = """
        {
          "dns": { "servers": ["localhost", "tls://dns.google:853"] },
          "outbounds": [
            { "tag": "block", "protocol": "blackhole" },
            { "tag": "blk2", "protocol": "freedom", "settings": { "firewall": [{ "action": "block", "blockDelay": "200ms" }] } },
            { "tag": "dns-out", "protocol": "dns", "settings": { "nonIPQuery": "reject", "blockTypes": [64, 65] } }
          ],
          "routing": {
            "rules": [
              { "ip": ["geoip:kh"], "outboundTag": "direct" },
              { "domain": ["geosite:category-ads-all"], "outboundTag": "block" }
            ]
          }
        }
        """
        let normStr = try XrayConfigGenerator.normalizeRawXrayConfig(legacy, settings: VPNSettings(), geoAssets: .both)
        XCTAssertFalse(normStr.contains("\"blackhole\""))
        XCTAssertFalse(normStr.contains("\"blockDelay\""))
        XCTAssertFalse(normStr.contains("\"nonIPQuery\""))
        XCTAssertFalse(normStr.contains("\"blockTypes\""))
        XCTAssertFalse(normStr.contains("\"geoip:kh\""))
        XCTAssertFalse(normStr.contains("geosite:category-ads-all"))
        XCTAssertFalse(normStr.contains("\"localhost\""))
        let normRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(normStr.utf8)) as? [String: Any])
        let normDNS = try XCTUnwrap(normRoot["dns"] as? [String: Any])
        let normHosts = try XCTUnwrap(normDNS["hosts"] as? [String: [String]])
        XCTAssertEqual(normHosts["dns.google"], ["8.8.8.8", "8.8.4.4"])
    }

    func testNew2026NodeFieldsPinClearsInsecureAndFlatJSONAndValidation() throws {
        // URI with pcs clears insecure, parses useSystemCA, wsEarlyData, and xhttpDisableChromeParrot
        let xhttpURI = "vless://11111111-1111-4111-8111-111111111111@xh.example.com:443?security=tls&sni=xh.example.com&allowInsecure=1&pcs=deadbeef&useSystemCA=1&type=xhttp&path=%2Fxh&disableChromeParrot=1#XHTTP26"
        let xhttpNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: xhttpURI))
        XCTAssertEqual(xhttpNode.tls?.insecure, false)
        XCTAssertEqual(xhttpNode.useSystemCA, true)
        XCTAssertEqual(xhttpNode.xhttpDisableChromeParrot, true)

        var fragSettings = VPNSettings()
        fragSettings.antiDPI = .preset(.balanced)
        let genStr = try XrayConfigGenerator.generate(nodes: [xhttpNode], activeNodeID: xhttpNode.id, settings: fragSettings)
        let genRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(genStr.utf8)) as? [String: Any])
        let ob = try XCTUnwrap((genRoot["outbounds"] as? [[String: Any]])?.first)
        let stream = try XCTUnwrap(ob["streamSettings"] as? [String: Any])
        XCTAssertEqual((stream["tlsSettings"] as? [String: Any])?["useSystemCA"] as? Bool, true)
        let fm = try XCTUnwrap(stream["finalmask"] as? [String: Any])
        XCTAssertEqual((fm["quicParams"] as? [String: Any])?["disableChromeParrot"] as? Bool, true)
        XCTAssertNotNil(fm["tcp"])

        let wsURI = "vless://11111111-1111-4111-8111-111111111111@ws.example.com:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048#WS26"
        let wsNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: wsURI))
        XCTAssertEqual(wsNode.wsEarlyData, 2048)
        XCTAssertEqual(wsNode.effectiveWSEarlyData, 2048)

        // Flat Trojan + Shadowsocks JSON (Xray v26 format)
        let flatJSON = """
        {
          "outbounds": [
            { "tag": "FlatTr", "protocol": "trojan", "settings": { "address": "[2001:db8::1]", "port": 443, "password": "pw" }, "streamSettings": { "security": "tls", "tlsSettings": { "allowInsecure": true, "pinnedPeerCertSha256": "abc123" } } },
            { "tag": "FlatSS", "protocol": "shadowsocks", "settings": { "address": "ss.example.com", "port": 8388, "method": "aes-256-gcm", "password": "secret" } }
          ]
        }
        """
        let imported = try SubscriptionParser.parse(rawPayload: flatJSON)
        XCTAssertEqual(imported.nodes.count, 2)
        XCTAssertEqual(imported.nodes[0].server, "2001:db8::1")
        XCTAssertEqual(imported.nodes[0].tls?.insecure, false)
        XCTAssertEqual(imported.nodes[1].protocol, .shadowsocks)

        // Unsupported SS cipher ("none"/"plain"), empty SS password, invalid VLESS flow, REALITY over WS
        XCTAssertFalse(VPNNode(name: "BadSS", protocol: .shadowsocks, server: "a.com", port: 8388, password: "pw", method: "none").isXraySupported)
        XCTAssertFalse(VPNNode(name: "EmptySS", protocol: .shadowsocks, server: "a.com", port: 8388, password: "", method: "aes-256-gcm").isXraySupported)
        XCTAssertFalse(VPNNode(name: "BadFlow", protocol: .vless, server: "a.com", port: 443, uuid: "u", flow: "xtls-rprx-direct", tls: VPNTLSConfig(enabled: true)).isXraySupported)
        XCTAssertFalse(VPNNode(name: "BadReality", protocol: .vless, server: "a.com", port: 443, uuid: "u", transport: VPNTransportConfig(type: .ws, path: "/ws"), tls: VPNTLSConfig(enabled: true, realityPublicKey: "pbk")).isXraySupported)

        // buildURI omits allowInsecure when pcs is set and keeps IPv6 host bracketed
        var rebuilt = xhttpNode
        rebuilt.originalURI = nil
        rebuilt.server = "2001:db8::5"
        rebuilt.tls?.insecure = true
        let exported = XrayConfigGenerator.buildURI(for: rebuilt)
        XCTAssertTrue(exported.contains("[2001:db8::5]:443"))
        XCTAssertFalse(exported.contains("allowInsecure=1"))
        XCTAssertTrue(exported.contains("useSystemCA=1"))
        XCTAssertTrue(exported.contains("disableChromeParrot=1"))
    }

    func testEffectiveRemoteDNSSimulateRouteMatchRulePackStoreAndParserGuards() throws {
        // effectiveRemoteDNS defaults to AdGuard DoH when AdBlock is ON and never returns legacy tcp://8.8.8.8 or tcp://8.8.8.8:53
        var s = VPNSettings()
        s.adBlockEnabled = false
        s.remoteDNS = "tcp://8.8.8.8:53"
        XCTAssertEqual(s.effectiveRemoteDNS, VPNSettings.defaultRemoteDNS)
        s.remoteDNS = "tcp://8.8.8.8"
        XCTAssertEqual(s.effectiveRemoteDNS, VPNSettings.defaultRemoteDNS)
        s.dnsPreset = .custom
        s.remoteDNS = " tcp://8.8.8.8 "
        XCTAssertEqual(s.effectiveRemoteDNS, VPNSettings.defaultRemoteDNS)
        let legacyTCPJSON = #"{"settingsSchemaVersion":2,"dnsPreset":"custom","remoteDNS":"tcp://8.8.8.8"}"#
        let decodedLegacyTCP = try JSONDecoder().decode(VPNSettings.self, from: Data(legacyTCPJSON.utf8))
        XCTAssertEqual(decodedLegacyTCP.remoteDNS, VPNSettings.defaultRemoteDNS)
        XCTAssertEqual(decodedLegacyTCP.effectiveRemoteDNS, VPNSettings.defaultRemoteDNS)
        XCTAssertEqual(decodedLegacyTCP.dnsPreset, .google)
        let legacyTCPPortJSON = #"{"settingsSchemaVersion":2,"dnsPreset":"custom","remoteDNS":"TCP://8.8.8.8:53"}"#
        let decodedLegacyTCPPort = try JSONDecoder().decode(VPNSettings.self, from: Data(legacyTCPPortJSON.utf8))
        XCTAssertEqual(decodedLegacyTCPPort.remoteDNS, VPNSettings.defaultRemoteDNS)
        XCTAssertEqual(decodedLegacyTCPPort.dnsPreset, .google)
        s.dnsPreset = .cloudflare
        s.adBlockEnabled = true
        s.remoteDNS = VPNSettings.defaultRemoteDNS
        XCTAssertEqual(s.effectiveRemoteDNS, "https://dns.adguard-dns.com/dns-query")
        s.dnsPreset = .adguardFamily
        XCTAssertEqual(s.effectiveRemoteDNS, "https://family.adguard-dns.com/dns-query")
        s.dnsPreset = .adguardUnfiltered
        XCTAssertEqual(s.effectiveRemoteDNS, "https://unfiltered.adguard-dns.com/dns-query")
        s.dnsPreset = .adguardPrivate
        s.adGuardProfileID = "prof99"
        s.remoteDNS = VPNSettings.defaultRemoteDNS
        XCTAssertEqual(s.effectiveRemoteDNS, "https://d.adguard-dns.com/dns-query/prof99")

        // simulateRouteMatch precedence
        var simSettings = VPNSettings()
        simSettings.adBlockEnabled = true
        simSettings.adBlockAllowlist = ["doubleclick.net"]
        simSettings.regionalBypass = .kh
        simSettings.warpSelectiveMode = true
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "192.168.1.10", settings: simSettings).ruleTag, "lan-bypass")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "push.apple.com", settings: simSettings).ruleTag, "apple-ota-apns")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "doubleclick.net", settings: simSettings).ruleTag, "allowlist-bypass")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "doubleclick.net", settings: simSettings).dnsLayer, "dns-allowlist")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "ipwho.is", settings: simSettings).ruleTag, "speedtest-allow")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "ipinfo.io", settings: simSettings).ruleTag, "speedtest-allow")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "ipinfo.io", settings: simSettings).dnsLayer, "dns-speedtest")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "api.ipapi.is", settings: simSettings).ruleTag, "speedtest-allow")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "api.ipapi.is", settings: simSettings).dnsLayer, "dns-speedtest")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "checkip.amazonaws.com", settings: simSettings).ruleTag, "speedtest-allow")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "checkip.amazonaws.com", settings: simSettings).dnsLayer, "dns-speedtest")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "ifconfig.me", settings: simSettings).ruleTag, "speedtest-allow")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "ifconfig.me", settings: simSettings).dnsLayer, "dns-speedtest")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "api64.ipify.org", settings: simSettings).ruleTag, "speedtest-allow")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "api64.ipify.org", settings: simSettings).dnsLayer, "dns-speedtest")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "ababank.com", settings: simSettings).ruleTag, "regional-kh-domain")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "chatgpt.com", settings: simSettings, warpNodeTag: "WARP+").outboundTarget, "warp")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "2001:db8::1", settings: simSettings, networkHasIPv4: false).ruleTag, "default-proxy")

        // Cloudflare DoH must also route dns-speedtest via dns.google with pinned bootstrap host and skipFallback: true (FakeIP OFF & ON).
        var cfSettings = VPNSettings()
        cfSettings.adBlockEnabled = false
        cfSettings.enableFakeIP = false
        cfSettings.applyDNSPreset(.cloudflare)
        let cfNode = VPNNode(name: "CF Test", protocol: .vless, server: "example.com", port: 443, uuid: "11111111-1111-1111-1111-111111111111", tls: VPNTLSConfig(enabled: true))
        let cfCfgStr = try XrayConfigGenerator.generate(nodes: [cfNode], activeNodeID: cfNode.id, settings: cfSettings, geoAssets: .none)
        let cfRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(cfCfgStr.utf8)) as? [String: Any])
        let cfDNS = try XCTUnwrap(cfRoot["dns"] as? [String: Any])
        let cfHosts = try XCTUnwrap(cfDNS["hosts"] as? [String: [String]])
        XCTAssertEqual(cfHosts["dns.google"], ["8.8.8.8", "8.8.4.4"])
        XCTAssertEqual(cfHosts["unfiltered.adguard-dns.com"], ["94.140.140.140", "94.140.140.141"])
        let cfServers = try XCTUnwrap(cfDNS["servers"] as? [[String: Any]])
        let cfSpeedtest = try XCTUnwrap(cfServers.first(where: { $0["tag"] as? String == "dns-speedtest" }))
        XCTAssertEqual(cfSpeedtest["address"] as? String, "https://dns.google/dns-query")
        XCTAssertEqual(cfSpeedtest["skipFallback"] as? Bool, true)
        var fakeIPSettings = cfSettings
        fakeIPSettings.enableFakeIP = true
        let fakeIPCfgStr = try XrayConfigGenerator.generate(nodes: [cfNode], activeNodeID: cfNode.id, settings: fakeIPSettings, geoAssets: .none)
        let fakeIPRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(fakeIPCfgStr.utf8)) as? [String: Any])
        let fakeIPDNS = try XCTUnwrap(fakeIPRoot["dns"] as? [String: Any])
        let fakeIPServers = try XCTUnwrap(fakeIPDNS["servers"] as? [Any])
        let fakeIPSpeedtest = try XCTUnwrap(fakeIPServers.compactMap { $0 as? [String: Any] }.first(where: { $0["tag"] as? String == "dns-speedtest" }))
        XCTAssertEqual(fakeIPSpeedtest["skipFallback"] as? Bool, true)
        let cfSpeedtestDomains = try XCTUnwrap(cfSpeedtest["domains"] as? [String])
        XCTAssertTrue(cfSpeedtestDomains.contains("domain:ipinfo.io"))
        XCTAssertTrue(cfSpeedtestDomains.contains("domain:api.ipapi.is"))
        XCTAssertTrue(cfSpeedtestDomains.contains("domain:checkip.amazonaws.com"))
        XCTAssertTrue(cfSpeedtestDomains.contains("domain:ifconfig.me"))
        XCTAssertTrue(cfSpeedtestDomains.contains("domain:api64.ipify.org"))
        let cfBootstrap = try XCTUnwrap(cfServers.first(where: { $0["tag"] as? String == "dns-bootstrap" }))
        let cfBootstrapDomains = try XCTUnwrap(cfBootstrap["domains"] as? [String])
        XCTAssertTrue(cfBootstrapDomains.contains("full:dns.google"))

        // RulePackDocument round-trip & tamper rejection + ServicePreset
        XCTAssertFalse(ServicePreset.allPresets.isEmpty)
        let pack = RulePackDocument(
            name: "KH Pack",
            customRules: [CustomRoutingRule(matchType: .domainSuffix, value: "example.com", action: .direct)],
            adBlockAllowlist: ["ababank.com"],
            customBypassDomains: ["wingbank.com.kh"],
            serviceRoutingOverrides: [ServiceRoutingGroup.gaming.rawValue: .direct]
        )
        let encodedPack = try pack.encodeVerifiedJSON()
        let verified = try RulePackDocument.decodeAndVerify(encodedPack)
        XCTAssertEqual(verified.name, "KH Pack")
        XCTAssertEqual(verified.adBlockAllowlist, ["ababank.com"])
        let tampered = Data(String(decoding: encodedPack, as: UTF8.self).replacingOccurrences(of: "KH Pack", with: "BadPack").utf8)
        XCTAssertThrowsError(try RulePackDocument.decodeAndVerify(tampered))

        // SubscriptionUserInfo overflow safety
        let overflowInfo = SubscriptionUserInfo(upload: Int64.max - 10, download: 100, total: Int64.max)
        XCTAssertEqual(overflowInfo.usedBytes, Int64.max)

        // Lossy enum decoding & corrupt single node resilience
        let badSettingsJSON = Data(#"{"routingMode":"future_mode","dnsPreset":"future_dns","tunStack":"future_stack"}"#.utf8)
        let decodedSettings = try JSONDecoder().decode(VPNSettings.self, from: badSettingsJSON)
        XCTAssertEqual(decodedSettings.routingMode, .rule)
        XCTAssertEqual(decodedSettings.dnsPreset, .cloudflare)
        XCTAssertEqual(decodedSettings.tunStack, .system)

        let partialSubJSON = Data(#"{"name":"Sub","nodes":[{"name":"OK","protocol":"vless","server":"a.com","port":443},{"broken":true}]}"#.utf8)
        let partialSub = try JSONDecoder().decode(SubscriptionProfile.self, from: partialSubJSON)
        XCTAssertEqual(partialSub.nodes.count, 1)
        XCTAssertEqual(partialSub.nodes.first?.name, "OK")

        // Crash-loop circuit breaker + Gregorian dateKey
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenz-w2-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let store = SharedContainerStore(overrideBaseDirectory: tempDir)
        let base = Date(timeIntervalSince1970: 1_767_000_000)
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: base))
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: base.addingTimeInterval(10)))
        XCTAssertTrue(store.recordTunnelStartupAndCheckCrashLoop(now: base.addingTimeInterval(20)))
        store.markTunnelCleanShutdown()
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: base.addingTimeInterval(25)))

        store.recordTrafficDelta(uplinkDelta: Int64.max - 5, downlinkDelta: 10, date: base)
        store.recordTrafficDelta(uplinkDelta: 100, downlinkDelta: 20, date: base)
        let hist = store.loadTrafficHistory()
        XCTAssertEqual(hist.count, 1)
        XCTAssertEqual(hist[0].uplinkBytes, Int64.max)
        XCTAssertTrue(hist[0].dateKey.hasPrefix("202"))

        // Parser safety caps & SSRF numeric/octal/hex/IPv4-compat IPv6 guards
        let hugePayload = String(repeating: "a", count: (5 * 1024 * 1024) + 1)
        XCTAssertThrowsError(try SubscriptionParser.parse(rawPayload: hugePayload))
        let aliasBomb = "a: &a [\"x\",\"x\"]\nb: &b [*a,*a]\n" + String(repeating: "c: &c [*b,*b]\n", count: 140)
        XCTAssertTrue(ClashYAMLParser.parse(yamlString: aliasBomb).isEmpty)
        XCTAssertTrue(UniversalLinkResolver.isBlockedLocalHost(try XCTUnwrap(URL(string: "http://2130706433/sub"))))
        XCTAssertTrue(UniversalLinkResolver.isBlockedLocalHost(try XCTUnwrap(URL(string: "http://0177.0.0.1/sub"))))
        XCTAssertTrue(UniversalLinkResolver.isBlockedLocalHost(try XCTUnwrap(URL(string: "http://0x7f000001/sub"))))
        XCTAssertTrue(UniversalLinkResolver.isBlockedLocalHost(try XCTUnwrap(URL(string: "http://127.1/sub"))))
        XCTAssertTrue(UniversalLinkResolver.isBlockedLocalHost(try XCTUnwrap(URL(string: "http://[::127.0.0.1]/sub"))))
        XCTAssertFalse(UniversalLinkResolver.isBlockedLocalHost(try XCTUnwrap(URL(string: "https://example.com/sub"))))

        // 2000-URI extraction cap
        let manyLines = (0..<2050).map { "vless://11111111-1111-4111-8111-111111111111@s\($0).example.com:443#N\($0)" }.joined(separator: "\n")
        XCTAssertEqual(URIProtocolParsers.extractCandidateURIs(from: manyLines).count, 2000)
    }

    func testLayer2HardeningRegressions() throws {
        let vlessPinned = VPNNode(
            name: "SG-Pinned",
            protocol: .vless,
            server: "sg.example.com",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "sg.example.com",
                insecure: true,
                pinnedPeerCertSha256: "deadbeef01234567"
            )
        )
        let trojanNode = VPNNode(
            name: "TR-Flat",
            protocol: .trojan,
            server: "tr.example.com",
            port: 443,
            password: "tr-password",
            tls: VPNTLSConfig(enabled: true, serverName: "tr.example.com", insecure: true, pinnedPeerCertSha256: "cafebabe")
        )
        let ssNode = VPNNode(
            name: "SS-Flat",
            protocol: .shadowsocks,
            server: "203.0.113.20",
            port: 8388,
            password: "ss-password",
            method: "aes-256-gcm"
        )
        let wgNode = VPNNode(
            name: "WG-V6",
            protocol: .wireguard,
            server: "162.159.192.1",
            port: 2408,
            privateKey: "privkey",
            publicKey: "pubkey",
            localAddresses: ["172.16.0.2/32"]
        )

        // (a), (b), (c), (e), (f), (g) across BOTH adBlockEnabled = false and adBlockEnabled = true
        for adBlock in [false, true] {
            var settings = VPNSettings()
            settings.routingMode = .rule
            settings.adBlockEnabled = adBlock
            settings.enableIPv6 = false
            settings.blockIPv6Leaks = true
            settings.regionalBypass = .kh
            settings.bypassAPNs = true
            settings.enableFakeIP = false

            let cfgStr = try XrayConfigGenerator.generate(
                nodes: [vlessPinned, trojanNode, ssNode],
                activeNodeID: vlessPinned.id,
                settings: settings,
                geoAssets: .none,
                networkHasIPv4: true
            )
            XCTAssertFalse(cfgStr.contains("\"allowInsecure\""))
            let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(cfgStr.utf8)) as? [String: Any])

            // (g) loglevel == "warning"
            XCTAssertEqual((root["log"] as? [String: Any])?["loglevel"] as? String, "warning")

            // serveExpiredTTL == 300
            let dns = try XCTUnwrap(root["dns"] as? [String: Any])
            XCTAssertEqual(dns["serveExpiredTTL"] as? Int, 300)
            let dnsServerEntries = try XCTUnwrap(dns["servers"] as? [Any])
            let dnsTags = dnsServerEntries.compactMap { ($0 as? [String: Any])?["tag"] as? String }
            XCTAssertEqual(dnsTags.count, Set(dnsTags).count)
            let speedtestServer = try XCTUnwrap(
                dnsServerEntries.compactMap { $0 as? [String: Any] }.first(where: { $0["tag"] as? String == "dns-speedtest" })
            )
            let speedtestServerDomains = try XCTUnwrap(speedtestServer["domains"] as? [String])
            XCTAssertTrue(speedtestServerDomains.contains("domain:speedtest.net"))

            // (a) Rule order: speedtest-allow (with speedtest.net), regional-kh-domain, regional-kh-geoip strictly before block-ipv6-leak
            let rules = try XCTUnwrap((root["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
            let idxByTag = Dictionary(uniqueKeysWithValues: rules.enumerated().compactMap { i, r in
                (r["ruleTag"] as? String).map { ($0, i) }
            })
            let ipv6Idx = try XCTUnwrap(idxByTag["block-ipv6-leak"])
            let speedIdx = try XCTUnwrap(idxByTag["speedtest-allow"])
            let khDomainIdx = try XCTUnwrap(idxByTag["regional-kh-domain"])
            let khGeoIPIdx = try XCTUnwrap(idxByTag["regional-kh-geoip"])
            XCTAssertLessThan(speedIdx, ipv6Idx)
            XCTAssertLessThan(khDomainIdx, ipv6Idx)
            XCTAssertLessThan(khGeoIPIdx, ipv6Idx)
            let speedDomains = try XCTUnwrap(rules[speedIdx]["domain"] as? [String])
            XCTAssertTrue(speedDomains.contains("domain:speedtest.net"))

            // simulateRouteMatch mirrors speedtestDomains under default IPv6 leak guard even with adBlockEnabled == false
            XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "speedtest.net", settings: settings).ruleTag, "speedtest-allow")

            // (b) UDP-only dns-hijack
            let hijack = try XCTUnwrap(rules.first(where: { $0["ruleTag"] as? String == "dns-hijack" }))
            XCTAssertEqual(hijack["network"] as? String, "udp")
            XCTAssertEqual(hijack["port"] as? String, "53")
            XCTAssertEqual(hijack["inboundTag"] as? [String], ["tun-in"])
            XCTAssertEqual(hijack["outboundTag"] as? String, "dns-out")

            // (c) block outbound uses freedom + firewall with explicit delay "0" and logLevel "none"
            let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])
            let blockOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "block" }))
            XCTAssertEqual(blockOB["protocol"] as? String, "freedom")
            let firewall = try XCTUnwrap((blockOB["settings"] as? [String: Any])?["firewall"] as? [[String: Any]])
            XCTAssertEqual(firewall.first?["action"] as? String, "block")
            XCTAssertEqual(firewall.first?["delay"] as? String, "0")
            XCTAssertEqual(firewall.first?["logLevel"] as? String, "none")

            // (e) Flat Trojan & Shadowsocks JSON
            let trOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "TR-Flat" }))
            let trSet = try XCTUnwrap(trOB["settings"] as? [String: Any])
            XCTAssertNil(trSet["servers"])
            XCTAssertEqual(trSet["address"] as? String, "tr.example.com")
            XCTAssertEqual(trSet["port"] as? Int, 443)
            XCTAssertEqual(trSet["password"] as? String, "tr-password")
            // (f) allowInsecure omitted when pinnedPeerCertSha256 is set
            let trTLS = try XCTUnwrap((trOB["streamSettings"] as? [String: Any])?["tlsSettings"] as? [String: Any])
            XCTAssertEqual(trTLS["pinnedPeerCertSha256"] as? String, "cafebabe")
            XCTAssertNil(trTLS["allowInsecure"])

            let ssOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "SS-Flat" }))
            let ssSet = try XCTUnwrap(ssOB["settings"] as? [String: Any])
            XCTAssertNil(ssSet["servers"])
            XCTAssertEqual(ssSet["address"] as? String, "203.0.113.20")
            XCTAssertEqual(ssSet["port"] as? Int, 8388)
            XCTAssertEqual(ssSet["method"] as? String, "aes-256-gcm")
            XCTAssertEqual(ssSet["password"] as? String, "ss-password")
        }

        // Direct mode serveExpiredTTL == 300
        var directSettings = VPNSettings()
        directSettings.routingMode = .direct
        let directStr = try XrayConfigGenerator.generate(nodes: [vlessPinned], activeNodeID: vlessPinned.id, settings: directSettings)
        let directRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(directStr.utf8)) as? [String: Any])
        XCTAssertEqual((directRoot["dns"] as? [String: Any])?["serveExpiredTTL"] as? Int, 300)

        // (d) DoH bootstrap host pins (IPv4 + IPv6) for all presets, including all 4 AdGuard hosts & Control D
        let expectedIPv6Pins: [String: [String]] = [
            "dns.adguard-dns.com": ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
            "family.adguard-dns.com": ["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
            "unfiltered.adguard-dns.com": ["2a10:50c0::1:ff", "2a10:50c0::2:ff"],
            "d.adguard-dns.com": ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
            "cloudflare-dns.com": ["2606:4700:4700::1111", "2606:4700:4700::1001"],
            "dns.quad9.net": ["2620:fe::fe", "2620:fe::9"],
            "freedns.controld.com": ["2606:1a40::", "2606:1a40:1::"],
        ]
        for (host, expectedV6) in expectedIPv6Pins {
            let v6Only = try XCTUnwrap(
                XrayConfigGenerator.wellKnownDNSBootstrapHostsForNetwork(host, includeIPv6: true, networkHasIPv4: false),
                "Missing IPv6 bootstrap pins for \(host)"
            )
            XCTAssertEqual(v6Only, expectedV6)
            let dualStack = try XCTUnwrap(
                XrayConfigGenerator.wellKnownDNSBootstrapHostsForNetwork(host, includeIPv6: true, networkHasIPv4: true)
            )
            XCTAssertTrue(dualStack.contains(expectedV6[0]))
            XCTAssertTrue(dualStack.contains(where: { !$0.contains(":") }))
        }

        // Verify generated dns.hosts pins across presets
        for (preset, expectedHost) in [
            (DNSPreset.cloudflare, "cloudflare-dns.com"),
            (DNSPreset.quad9, "dns.quad9.net"),
            (DNSPreset.adguard, "dns.adguard-dns.com"),
            (DNSPreset.adguardFamily, "family.adguard-dns.com"),
            (DNSPreset.adguardUnfiltered, "unfiltered.adguard-dns.com"),
            (DNSPreset.adguardPrivate, "d.adguard-dns.com"),
            (DNSPreset.controld, "freedns.controld.com"),
        ] {
            var presetSettings = VPNSettings()
            presetSettings.adBlockEnabled = false
            presetSettings.enableIPv6 = false
            if preset == .adguardPrivate {
                presetSettings.adGuardProfileID = "prof-1"
            }
            presetSettings.applyDNSPreset(preset)
            let pStr = try XrayConfigGenerator.generate(nodes: [vlessPinned], activeNodeID: vlessPinned.id, settings: presetSettings, networkHasIPv4: true)
            let pRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(pStr.utf8)) as? [String: Any])
            let pHosts = try XCTUnwrap((pRoot["dns"] as? [String: Any])?["hosts"] as? [String: [String]])
            XCTAssertNotNil(pHosts[expectedHost], "Missing host pin for preset \(preset.rawValue)")
            XCTAssertNotNil(pHosts["unfiltered.adguard-dns.com"])
        }

        // (d) networkHasIPv4 == false gating: Control D IPv6 pins, WireGuard, APNs IPv6 CIDRs, generateSingleNodeTestConfig
        var v6Settings = VPNSettings()
        v6Settings.adBlockEnabled = false
        v6Settings.enableIPv6 = false
        v6Settings.blockIPv6Leaks = true
        v6Settings.bypassAPNs = true
        v6Settings.applyDNSPreset(.controld)
        let v6Str = try XrayConfigGenerator.generate(
            nodes: [vlessPinned, wgNode],
            activeNodeID: vlessPinned.id,
            settings: v6Settings,
            networkHasIPv4: false
        )
        let v6Root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(v6Str.utf8)) as? [String: Any])
        let v6DNS = try XCTUnwrap(v6Root["dns"] as? [String: Any])
        XCTAssertEqual(v6DNS["queryStrategy"] as? String, "UseIP")
        let v6Hosts = try XCTUnwrap(v6DNS["hosts"] as? [String: [String]])
        XCTAssertEqual(v6Hosts["freedns.controld.com"], ["2606:1a40::", "2606:1a40:1::"])
        let v6Outbounds = try XCTUnwrap(v6Root["outbounds"] as? [[String: Any]])
        let v6WG = try XCTUnwrap(v6Outbounds.first(where: { $0["tag"] as? String == "WG-V6" }))
        XCTAssertEqual(((v6WG["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "UseIP")
        XCTAssertEqual((v6WG["settings"] as? [String: Any])?["remoteDNS"] as? [String], ["2606:4700:4700::1111", "2001:4860:4860::8888"])
        let v6Rules = try XCTUnwrap((v6Root["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertNil(v6Rules.first(where: { $0["ruleTag"] as? String == "block-ipv6-leak" }))
        let v6APNsRule = try XCTUnwrap(v6Rules.first(where: { $0["ruleTag"] as? String == "apns-ip" }))
        let v6APNsIPs = try XCTUnwrap(v6APNsRule["ip"] as? [String])
        XCTAssertTrue(v6APNsIPs.contains("2620:149:a44::/48"))
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "2620:149:a44::1", settings: v6Settings, networkHasIPv4: false).ruleTag, "apns-ip")
        let v6DNSOut = try XCTUnwrap(v6Outbounds.first(where: { $0["tag"] as? String == "dns-out" }))
        let v6DNSOutRules = try XCTUnwrap((v6DNSOut["settings"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertFalse(v6DNSOutRules.contains(where: { ($0["action"] as? String) == "return" && ($0["qType"] as? String) == "28" }))

        let v6TestStr = try XrayConfigGenerator.generateSingleNodeTestConfig(
            node: wgNode,
            settings: v6Settings,
            networkHasIPv4: false
        )
        let v6TestRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(v6TestStr.utf8)) as? [String: Any])
        let v6TestDNS = try XCTUnwrap(v6TestRoot["dns"] as? [String: Any])
        XCTAssertEqual(v6TestDNS["queryStrategy"] as? String, "UseIP")
        let v6TestDNSServers = try XCTUnwrap(v6TestDNS["servers"] as? [[String: Any]])
        XCTAssertEqual(v6TestDNSServers.first?["address"] as? String, XrayConfigGenerator.defaultDirectIPv6UDPAddress)
        let v6TestOutbounds = try XCTUnwrap(v6TestRoot["outbounds"] as? [[String: Any]])
        XCTAssertEqual(((v6TestOutbounds[0]["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "UseIP")
        XCTAssertEqual(((v6TestOutbounds[1]["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "UseIP")

        // normalizeRawXrayConfig comprehensive regressions (both dual-stack and IPv6-only)
        let rawLegacy = """
        {
          "fakeDns": [
            { "ipPool": "198.18.0.0/15", "poolSize": 65536 },
            { "ipPool": "fc00::/18", "poolSize": 2048 }
          ],
          "fakedns": { "ipPool": "198.18.0.0/15", "poolSize": 99999 },
          "dns": {
            "queryStrategy": "UseIPv4",
            "servers": [
              { "tag": "dns-dup", "address": "https://freedns.controld.com/p2", "domains": ["geosite:category-ads-all", "domain:keep.example.com"] },
              { "tag": "dns-dup", "address": "https://dns.quad9.net/dns-query", "domains": ["domain:two.example.com"] },
              { "tag": "dns-ads-only", "address": "https://dns.google/dns-query", "domains": ["geosite:category-ads-all"] }
            ]
          },
          "outbounds": [
            {
              "tag": "legacy-tr",
              "protocol": "trojan",
              "settings": { "servers": [{ "address": "tr-raw.example.com", "port": 443, "password": "raw-tr-password" }] },
              "streamSettings": {
                "security": "tls",
                "tlsSettings": { "serverName": "tr-raw.example.com", "allowInsecure": true, "pinnedPeerCertSha256": "abc123" },
                "sockopt": { "tcpMptcp": true, "tcpNoDelay": true }
              }
            },
            {
              "tag": "legacy-ss",
              "protocol": "shadowsocks",
              "settings": { "servers": [{ "address": "ss-raw.example.com", "port": 8388, "method": "chacha20-ietf-poly1305", "password": "raw-ss-password" }] },
              "streamSettings": { "sockopt": { "tcpMptcp": true } }
            },
            {
              "tag": "direct",
              "protocol": "freedom",
              "settings": { "domainStrategy": "UseIPv4" }
            },
            {
              "tag": "wg-raw",
              "protocol": "wireguard",
              "settings": {},
              "streamSettings": { "sockopt": { "domainStrategy": "UseIPv4", "tcpMptcp": true } }
            },
            {
              "tag": "blk-ms",
              "protocol": "freedom",
              "settings": {
                "firewall": [
                  { "action": "block", "blockDelay": "200ms" },
                  { "action": "block", "blockDelay": "1-3" },
                  { "action": "block", "blockDelay": "5-1" },
                  { "action": "block", "blockDelay": 2 }
                ]
              }
            },
            {
              "tag": "blk-legacy",
              "protocol": "blackhole"
            },
            {
              "tag": "dns-out",
              "protocol": "dns",
              "settings": {
                "nonIPQuery": "reject",
                "blockTypes": [64, 65],
                "rules": [
                  { "action": "return", "qType": "28", "rCode": 0 },
                  { "action": "return", "domain": ["geosite:category-ads-all", "domain:ads.example.com"], "rCode": 3 },
                  { "action": "return", "domain": ["geosite:category-ads-all"], "rCode": 3 },
                  { "action": "hijack", "qType": "1,28" }
                ]
              }
            }
          ],
          "routing": {
            "rules": [
              { "ruleTag": "dns-hijack", "inboundTag": ["tun-in"], "network": "tcp,udp", "port": "53", "outboundTag": "dns-out" },
              { "inboundTag": ["tun-in"], "port": 53, "outboundTag": "dns-out" },
              { "ruleTag": "block-ipv6-leak", "ip": ["::/0"], "outboundTag": "block" },
              { "ip": ["::/0"], "outboundTag": "block" }
            ]
          }
        }
        """

        let normV6Str = try XrayConfigGenerator.normalizeRawXrayConfig(
            rawLegacy,
            settings: VPNSettings(),
            geoAssets: .both,
            networkHasIPv4: false
        )
        XCTAssertFalse(normV6Str.contains("geosite:category-ads-all"))
        XCTAssertFalse(normV6Str.contains("tcpMptcp"))
        XCTAssertFalse(normV6Str.contains("\"allowInsecure\""))
        XCTAssertFalse(normV6Str.contains("\"blockDelay\""))
        XCTAssertFalse(normV6Str.contains("\"nonIPQuery\""))
        XCTAssertFalse(normV6Str.contains("\"blockTypes\""))
        XCTAssertFalse(normV6Str.contains("\"blackhole\""))
        XCTAssertFalse(normV6Str.contains("\"200ms\""))

        let normRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(normV6Str.utf8)) as? [String: Any])
        XCTAssertEqual((normRoot["log"] as? [String: Any])?["loglevel"] as? String, "warning")

        // FakeDNS poolSize clamped <= 4096 (both casings & array/object forms)
        let normFakePools = try XCTUnwrap(normRoot["fakeDns"] as? [[String: Any]])
        XCTAssertEqual(normFakePools[0]["poolSize"] as? Int, 4096)
        XCTAssertEqual(normFakePools[1]["poolSize"] as? Int, 2048)
        let normFakeLower = try XCTUnwrap(normRoot["fakedns"] as? [String: Any])
        XCTAssertEqual(normFakeLower["poolSize"] as? Int, 4096)

        // DNS tag deduplication, queryStrategy relaxation, geosite removal, IPv6 host pins
        let normDNS = try XCTUnwrap(normRoot["dns"] as? [String: Any])
        XCTAssertEqual(normDNS["queryStrategy"] as? String, "UseIP")
        let normDNSServers = try XCTUnwrap(normDNS["servers"] as? [[String: Any]])
        let normDNSTags = normDNSServers.compactMap { $0["tag"] as? String }
        XCTAssertEqual(normDNSTags, ["dns-dup", "dns-dup-2"])
        XCTAssertEqual(normDNSServers[0]["domains"] as? [String], ["domain:keep.example.com"])
        let normHosts = try XCTUnwrap(normDNS["hosts"] as? [String: [String]])
        XCTAssertEqual(normHosts["freedns.controld.com"], ["2606:1a40::", "2606:1a40:1::"])
        XCTAssertEqual(normHosts["dns.quad9.net"], ["2620:fe::fe", "2620:fe::9"])

        // Routing: UDP-only dns-hijack + block-ipv6-leak stripped on IPv6-only
        let normRules = try XCTUnwrap((normRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertEqual(normRules.count, 2)
        for dnsRule in normRules {
            XCTAssertEqual(dnsRule["network"] as? String, "udp")
            XCTAssertEqual(dnsRule["outboundTag"] as? String, "dns-out")
        }

        // Outbounds: flat Trojan/SS, allowInsecure omitted, tcpMptcp stripped, blockDelay coerced, blackhole upgraded, dns-out cleaned
        let normOBs = try XCTUnwrap(normRoot["outbounds"] as? [[String: Any]])
        let normTR = try XCTUnwrap(normOBs.first(where: { $0["tag"] as? String == "legacy-tr" }))
        let normTRSet = try XCTUnwrap(normTR["settings"] as? [String: Any])
        XCTAssertNil(normTRSet["servers"])
        XCTAssertEqual(normTRSet["address"] as? String, "tr-raw.example.com")
        XCTAssertEqual(normTRSet["port"] as? Int, 443)
        XCTAssertEqual(normTRSet["password"] as? String, "raw-tr-password")
        let normTRStream = try XCTUnwrap(normTR["streamSettings"] as? [String: Any])
        XCTAssertNil((normTRStream["tlsSettings"] as? [String: Any])?["allowInsecure"])
        XCTAssertNil((normTRStream["sockopt"] as? [String: Any])?["tcpMptcp"])
        XCTAssertEqual((normTRStream["sockopt"] as? [String: Any])?["tcpNoDelay"] as? Bool, true)

        let normSS = try XCTUnwrap(normOBs.first(where: { $0["tag"] as? String == "legacy-ss" }))
        let normSSSet = try XCTUnwrap(normSS["settings"] as? [String: Any])
        XCTAssertNil(normSSSet["servers"])
        XCTAssertEqual(normSSSet["address"] as? String, "ss-raw.example.com")
        XCTAssertEqual(normSSSet["port"] as? Int, 8388)
        XCTAssertEqual(normSSSet["method"] as? String, "chacha20-ietf-poly1305")
        XCTAssertEqual(normSSSet["password"] as? String, "raw-ss-password")
        XCTAssertNil(normSS["streamSettings"])

        let normDirect = try XCTUnwrap(normOBs.first(where: { $0["tag"] as? String == "direct" }))
        XCTAssertEqual(((normDirect["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "UseIP")
        let normWG = try XCTUnwrap(normOBs.first(where: { $0["tag"] as? String == "wg-raw" }))
        XCTAssertEqual(((normWG["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "UseIP")

        let normBlkMS = try XCTUnwrap(normOBs.first(where: { $0["tag"] as? String == "blk-ms" }))
        let normFW = try XCTUnwrap((normBlkMS["settings"] as? [String: Any])?["firewall"] as? [[String: Any]])
        XCTAssertEqual(normFW.map { $0["delay"] as? String }, ["0", "1-3", "0", "2"])
        XCTAssertEqual(normFW.map { $0["logLevel"] as? String }, ["none", "none", "none", "none"])

        let normBlkLegacy = try XCTUnwrap(normOBs.first(where: { $0["tag"] as? String == "blk-legacy" }))
        XCTAssertEqual(normBlkLegacy["protocol"] as? String, "freedom")
        let legacyFW = try XCTUnwrap((normBlkLegacy["settings"] as? [String: Any])?["firewall"] as? [[String: Any]])
        XCTAssertEqual(legacyFW.first?["delay"] as? String, "0")
        XCTAssertEqual(legacyFW.first?["logLevel"] as? String, "none")

        let normDNSOut = try XCTUnwrap(normOBs.first(where: { $0["tag"] as? String == "dns-out" }))
        let normDNSOutRules = try XCTUnwrap((normDNSOut["settings"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertEqual(normDNSOutRules.count, 2)
        XCTAssertEqual(normDNSOutRules[0]["domain"] as? [String], ["domain:ads.example.com"])
        XCTAssertEqual(normDNSOutRules[1]["action"] as? String, "hijack")
        XCTAssertEqual(normDNSOutRules[1]["qType"] as? String, "1,28")
    }

    func testLayer4PolicyLevelsUnsortedJitterAndWARPSubnets() throws {
        let nodes: [VPNNode] = [
            VPNNode(
                name: "VLESS-GM",
                protocol: .vless,
                server: "vless.example.com",
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111",
                transport: VPNTransportConfig(type: .ws, path: "/ws", host: "worker.example.com"),
                tls: VPNTLSConfig(enabled: true, serverName: "worker.example.com")
            ),
            VPNNode(
                name: "VMess-GM",
                protocol: .vmess,
                server: "vmess.example.com",
                port: 443,
                uuid: "22222222-2222-4222-8222-222222222222",
                tls: VPNTLSConfig(enabled: true, serverName: "vmess.example.com")
            ),
            VPNNode(
                name: "Trojan-GM",
                protocol: .trojan,
                server: "trojan.example.com",
                port: 443,
                password: "pw",
                tls: VPNTLSConfig(enabled: true, serverName: "trojan.example.com")
            ),
            VPNNode(
                name: "SS-GM",
                protocol: .shadowsocks,
                server: "203.0.113.50",
                port: 8388,
                password: "pw",
                method: "aes-256-gcm"
            ),
            VPNNode(
                name: "SOCKS-GM",
                protocol: .socks,
                server: "203.0.113.51",
                port: 1080
            ),
            VPNNode(
                name: "HTTP-GM",
                protocol: .http,
                server: "203.0.113.52",
                port: 8080
            ),
        ]

        // 1. Gaming Mode ON -> level 1 / userLevel 1, policy levels 0 (90s/64) & 1 (180s/64), multiplex suppressed, zero packetEncoding
        var onSettings = VPNSettings()
        onSettings.gamingModeEnabled = true
        onSettings.enableMultiplex = true
        onSettings.lanSharingEnabled = true
        let onJSON = try XrayConfigGenerator.generate(nodes: nodes, activeNodeID: nodes[0].id, settings: onSettings)
        XCTAssertFalse(onJSON.contains("\"packetEncoding\""))
        let onRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(onJSON.utf8)) as? [String: Any])
        let onLevels = try XCTUnwrap((onRoot["policy"] as? [String: Any])?["levels"] as? [String: Any])
        let onLevel0 = try XCTUnwrap(onLevels["0"] as? [String: Any])
        let onLevel1 = try XCTUnwrap(onLevels["1"] as? [String: Any])
        XCTAssertEqual(onLevel0["connIdle"] as? Int, 90)
        XCTAssertEqual(onLevel0["bufferSize"] as? Int, 64)
        XCTAssertEqual(onLevel1["connIdle"] as? Int, 180)
        XCTAssertEqual(onLevel1["bufferSize"] as? Int, 64)

        let onInbounds = try XCTUnwrap(onRoot["inbounds"] as? [[String: Any]])
        let onTun = try XCTUnwrap(onInbounds.first(where: { $0["tag"] as? String == "tun-in" }))
        XCTAssertEqual((onTun["settings"] as? [String: Any])?["userLevel"] as? Int, 1)
        let onLAN = try XCTUnwrap(onInbounds.first(where: { $0["tag"] as? String == "lan-in" }))
        XCTAssertEqual((onLAN["settings"] as? [String: Any])?["userLevel"] as? Int, 1)

        let onOBs = try XCTUnwrap(onRoot["outbounds"] as? [[String: Any]])
        func ob(_ list: [[String: Any]], _ tag: String) throws -> [String: Any] {
            try XCTUnwrap(list.first(where: { $0["tag"] as? String == tag }))
        }
        for tag in ["VLESS-GM", "VMess-GM", "Trojan-GM", "SS-GM", "SOCKS-GM", "HTTP-GM"] {
            XCTAssertEqual((try ob(onOBs, tag)["settings"] as? [String: Any])?["level"] as? Int, 1)
        }
        XCTAssertNil((try ob(onOBs, "VLESS-GM")["settings"] as? [String: Any])?["multiplex"])
        XCTAssertNil((try ob(onOBs, "VMess-GM")["settings"] as? [String: Any])?["multiplex"])
        XCTAssertEqual((try ob(onOBs, "direct")["settings"] as? [String: Any])?["userLevel"] as? Int, 1)
        XCTAssertNil((try ob(onOBs, "block")["settings"] as? [String: Any])?["userLevel"])

        // 2. Gaming Mode OFF -> level 0 / userLevel 0
        var offSettings = VPNSettings()
        offSettings.gamingModeEnabled = false
        offSettings.lanSharingEnabled = true
        let offJSON = try XrayConfigGenerator.generate(nodes: nodes, activeNodeID: nodes[0].id, settings: offSettings)
        XCTAssertFalse(offJSON.contains("\"packetEncoding\""))
        let offRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(offJSON.utf8)) as? [String: Any])
        let offInbounds = try XCTUnwrap(offRoot["inbounds"] as? [[String: Any]])
        let offTun = try XCTUnwrap(offInbounds.first(where: { $0["tag"] as? String == "tun-in" }))
        XCTAssertEqual((offTun["settings"] as? [String: Any])?["userLevel"] as? Int, 0)
        let offLAN = try XCTUnwrap(offInbounds.first(where: { $0["tag"] as? String == "lan-in" }))
        XCTAssertEqual((offLAN["settings"] as? [String: Any])?["userLevel"] as? Int, 0)
        let offOBs = try XCTUnwrap(offRoot["outbounds"] as? [[String: Any]])
        for tag in ["VLESS-GM", "VMess-GM", "Trojan-GM", "SS-GM", "SOCKS-GM", "HTTP-GM"] {
            XCTAssertEqual((try ob(offOBs, tag)["settings"] as? [String: Any])?["level"] as? Int, 0)
        }
        XCTAssertEqual((try ob(offOBs, "direct")["settings"] as? [String: Any])?["userLevel"] as? Int, 0)

        // 3. normalizeRawXrayConfig populates missing policy.levels["0"]/["1"] & propagates Gaming Mode level/userLevel
        let rawNoPolicy = """
        {
          "inbounds": [
            { "tag": "tun-in", "protocol": "tun", "settings": {} },
            { "tag": "lan-in", "protocol": "mixed", "port": 10808, "settings": { "auth": "noauth", "udp": true } }
          ],
          "outbounds": [
            { "tag": "v", "protocol": "vless", "settings": { "address": "v.example.com", "port": 443, "id": "11111111-1111-4111-8111-111111111111", "encryption": "none" } },
            { "tag": "vm", "protocol": "vmess", "settings": { "vnext": [{ "address": "vm.example.com", "port": 443, "users": [{ "id": "22222222-2222-4222-8222-222222222222" }] }] } },
            { "tag": "tr", "protocol": "trojan", "settings": { "address": "t.example.com", "port": 443, "password": "pw" } },
            { "tag": "ss", "protocol": "shadowsocks", "settings": { "address": "203.0.113.50", "port": 8388, "method": "aes-256-gcm", "password": "pw" } },
            { "tag": "sk", "protocol": "socks", "settings": { "address": "203.0.113.51", "port": 1080 } },
            { "tag": "hp", "protocol": "http", "settings": { "address": "203.0.113.52", "port": 8080 } },
            { "tag": "direct", "protocol": "freedom", "settings": {} },
            { "tag": "block", "protocol": "freedom", "settings": { "firewall": [{ "action": "block", "delay": "0", "logLevel": "none" }] } },
            { "tag": "blk-legacy", "protocol": "blackhole" }
          ]
        }
        """
        let normGMJSON = try XrayConfigGenerator.normalizeRawXrayConfig(rawNoPolicy, settings: onSettings, geoAssets: .none)
        let normGMRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(normGMJSON.utf8)) as? [String: Any])
        let normLevels = try XCTUnwrap((normGMRoot["policy"] as? [String: Any])?["levels"] as? [String: Any])
        let normL0 = try XCTUnwrap(normLevels["0"] as? [String: Any])
        let normL1 = try XCTUnwrap(normLevels["1"] as? [String: Any])
        XCTAssertEqual(normL0["handshake"] as? Int, 4)
        XCTAssertEqual(normL0["connIdle"] as? Int, 90)
        XCTAssertEqual(normL0["uplinkOnly"] as? Int, 1)
        XCTAssertEqual(normL0["downlinkOnly"] as? Int, 2)
        XCTAssertEqual(normL0["bufferSize"] as? Int, 64)
        XCTAssertEqual(normL1["handshake"] as? Int, 4)
        XCTAssertEqual(normL1["connIdle"] as? Int, 180)
        XCTAssertEqual(normL1["uplinkOnly"] as? Int, 2)
        XCTAssertEqual(normL1["downlinkOnly"] as? Int, 5)
        XCTAssertEqual(normL1["bufferSize"] as? Int, 64)

        let normInbounds = try XCTUnwrap(normGMRoot["inbounds"] as? [[String: Any]])
        XCTAssertEqual((normInbounds.first(where: { $0["tag"] as? String == "tun-in" })?["settings"] as? [String: Any])?["userLevel"] as? Int, 1)
        XCTAssertEqual((normInbounds.first(where: { $0["tag"] as? String == "lan-in" })?["settings"] as? [String: Any])?["userLevel"] as? Int, 1)

        let normGMOBs = try XCTUnwrap(normGMRoot["outbounds"] as? [[String: Any]])
        for tag in ["v", "vm", "tr", "ss", "sk", "hp"] {
            XCTAssertEqual((try ob(normGMOBs, tag)["settings"] as? [String: Any])?["level"] as? Int, 1)
        }
        XCTAssertEqual((try ob(normGMOBs, "direct")["settings"] as? [String: Any])?["userLevel"] as? Int, 1)
        XCTAssertNil((try ob(normGMOBs, "block")["settings"] as? [String: Any])?["userLevel"])
        XCTAssertNil((try ob(normGMOBs, "blk-legacy")["settings"] as? [String: Any])?["userLevel"])

        // 4. NodeQualityMetrics.compute preserves probe order for jitter & aligns with Median + 2*Jitter + 5*Loss%
        let oscillating = NodeQualityMetrics.compute(samplesMs: [100, 10, 100, 10], totalProbes: 4)
        XCTAssertEqual(oscillating.medianLatencyMs, 55)
        XCTAssertEqual(oscillating.jitterMs, 90)
        XCTAssertEqual(oscillating.lossPercent, 0)
        XCTAssertEqual(NodeQualityMetrics.weightedLatencyCost(medianLatencyMs: 55, jitterMs: 90, lossPercent: 0), 235)
        XCTAssertEqual(oscillating.qualityScore, 77)

        let withLoss = NodeQualityMetrics.compute(samplesMs: [50, 70, 60], totalProbes: 4)
        XCTAssertEqual(withLoss.medianLatencyMs, 60)
        XCTAssertEqual(withLoss.jitterMs, 15)
        XCTAssertEqual(withLoss.lossPercent, 25)
        XCTAssertEqual(NodeQualityMetrics.weightedLatencyCost(medianLatencyMs: 60, jitterMs: 15, lossPercent: 25), 215)
        XCTAssertEqual(withLoss.qualityScore, 79)

        let empty = NodeQualityMetrics.compute(samplesMs: [0, -5], totalProbes: 4)
        XCTAssertNil(empty.medianLatencyMs)
        XCTAssertNil(empty.jitterMs)
        XCTAssertEqual(empty.lossPercent, 100)
        XCTAssertEqual(empty.qualityScore, 0)

        // 5. NodeCountryResolver matches full 162.159.192.x–162.159.198.x WARP range
        for host in ["162.159.192.1", "162.159.193.1", "162.159.194.1", "162.159.195.1", "162.159.196.1", "162.159.197.1", "162.159.198.1"] {
            let wg = VPNNode(name: "Edge", protocol: .wireguard, server: host, port: 2408, privateKey: "priv", publicKey: "pub")
            XCTAssertEqual(NodeCountryResolver.resolve(for: wg), NodeCountryResolver.warpGroup, "Expected WARP group for \(host)")
        }
        let nonWARP = VPNNode(name: "Edge", protocol: .wireguard, server: "162.159.199.1", port: 2408, privateKey: "priv", publicKey: "pub")
        XCTAssertNotEqual(NodeCountryResolver.resolve(for: nonWARP), NodeCountryResolver.warpGroup)
    }

    func testLayer5SafetyBreakersAllowlistDNSSplitAndSelectiveWARPPrecedence() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenz-l5-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let store = SharedContainerStore(overrideBaseDirectory: tempDir)

        // (a) Non-poisoning crash-loop circuit breaker
        let t0 = Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970))
        XCTAssertNil(store.crashLoopTrippedAt)
        XCTAssertFalse(store.isCrashLoopTripped)
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: t0, windowSeconds: 60, maxCrashes: 3))
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: t0.addingTimeInterval(1), windowSeconds: 60, maxCrashes: 3))
        let tripTime = t0.addingTimeInterval(2)
        XCTAssertTrue(store.recordTunnelStartupAndCheckCrashLoop(now: tripTime, windowSeconds: 60, maxCrashes: 3))
        XCTAssertTrue(store.isCrashLoopTripped)
        XCTAssertEqual(store.crashLoopTrippedAt, tripTime)

        struct StartupHistoryDTO: Decodable {
            let uncleanStartTimestamps: [Date]
            let cooldownUntil: Date?
            let crashLoopTrippedAt: Date?
        }
        let historyDecoder = JSONDecoder()
        historyDecoder.dateDecodingStrategy = .iso8601
        let trippedDTO = try historyDecoder.decode(StartupHistoryDTO.self, from: Data(contentsOf: store.tunnelStartupHistoryURL))
        let expectedCooldown = tripTime.addingTimeInterval(60)
        XCTAssertEqual(trippedDTO.cooldownUntil, expectedCooldown)
        XCTAssertEqual(trippedDTO.crashLoopTrippedAt, tripTime)
        XCTAssertTrue(trippedDTO.uncleanStartTimestamps.isEmpty)

        // Blocked retry at tripTime + 20s must NOT extend cooldownUntil or append timestamps.
        XCTAssertTrue(store.recordTunnelStartupAndCheckCrashLoop(now: tripTime.addingTimeInterval(20), windowSeconds: 60, maxCrashes: 3))
        let afterRetryDTO = try historyDecoder.decode(StartupHistoryDTO.self, from: Data(contentsOf: store.tunnelStartupHistoryURL))
        XCTAssertEqual(afterRetryDTO.cooldownUntil, expectedCooldown)
        XCTAssertEqual(afterRetryDTO.crashLoopTrippedAt, tripTime)
        XCTAssertTrue(afterRetryDTO.uncleanStartTimestamps.isEmpty)
        // Retry at tripTime + 59s is still locked out; after tripTime + 61s the cooldown clears.
        XCTAssertTrue(store.recordTunnelStartupAndCheckCrashLoop(now: tripTime.addingTimeInterval(59), windowSeconds: 60, maxCrashes: 3))
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: tripTime.addingTimeInterval(61), windowSeconds: 60, maxCrashes: 3))
        XCTAssertNil(store.crashLoopTrippedAt)
        XCTAssertFalse(store.isCrashLoopTripped)

        // clearCrashLoopState() clears an active trip immediately.
        let t2 = tripTime.addingTimeInterval(125)
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: t2, windowSeconds: 60, maxCrashes: 3))
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: t2.addingTimeInterval(1), windowSeconds: 60, maxCrashes: 3))
        let t2Trip = t2.addingTimeInterval(2)
        XCTAssertTrue(store.recordTunnelStartupAndCheckCrashLoop(now: t2Trip, windowSeconds: 60, maxCrashes: 3))
        XCTAssertEqual(store.crashLoopTrippedAt(now: t2Trip), t2Trip)
        store.clearCrashLoopState()
        XCTAssertNil(store.crashLoopTrippedAt(now: t2Trip))
        XCTAssertFalse(store.isCrashLoopTripped)
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: t2.addingTimeInterval(5), windowSeconds: 60, maxCrashes: 3))

        // (b) saveLastKnownGoodConfig / loadLastKnownGoodConfig (atomic, encrypted at rest, ignores blank writes)
        XCTAssertNil(store.loadLastKnownGoodConfig())
        let goodConfig = #"{"log":{"loglevel":"warning"},"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#
        store.saveLastKnownGoodConfig(goodConfig)
        XCTAssertEqual(store.loadLastKnownGoodConfig(), goodConfig)
        let rawGoodOnDisk = try String(contentsOf: store.lastKnownGoodConfigURL, encoding: .utf8)
        XCTAssertTrue(rawGoodOnDisk.contains("xenz_enc_v1"))
        store.saveLastKnownGoodConfig("   \n  ")
        XCTAssertEqual(store.loadLastKnownGoodConfig(), goodConfig)

        // LAN sharing password is stripped from settings.json and lazily migrated on loadSettings().
        var lanSettings = VPNSettings()
        lanSettings.lanSharingPassword = "super-secret-lan-pass"
        try store.saveSettings(lanSettings)
        let rawSettingsAfterSave = try String(contentsOf: store.settingsURL, encoding: .utf8)
        XCTAssertFalse(rawSettingsAfterSave.contains("super-secret-lan-pass"))
        XCTAssertEqual(store.loadSettings().lanSharingPassword, "super-secret-lan-pass")

        lanSettings.lanSharingPassword = ""
        try store.saveSettings(lanSettings)
        XCTAssertEqual(store.loadSettings().lanSharingPassword, "")

        let legacySettingsData = Data(#"{"lanSharingPassword":"legacy-lan-password"}"#.utf8)
        try legacySettingsData.write(to: store.settingsURL)
        XCTAssertEqual(store.loadSettings().lanSharingPassword, "legacy-lan-password")
        let strippedLegacySettings = try String(contentsOf: store.settingsURL, encoding: .utf8)
        XCTAssertFalse(strippedLegacySettings.contains("legacy-lan-password"))
        XCTAssertEqual(store.loadSettings().lanSharingPassword, "legacy-lan-password")

        lanSettings.lanSharingPassword = ""
        try store.saveSettings(lanSettings)
        XCTAssertEqual(store.loadSettings().lanSharingPassword, "")

        // (c) Direct-routed allowlist domain DNS split (never proxied through dns-allowlist)
        let primary = VPNNode(
            name: "SG-Primary",
            protocol: .vless,
            server: "sg.example.com",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            tls: VPNTLSConfig(enabled: true, serverName: "sg.example.com")
        )
        let warp = VPNNode(
            name: "Cloudflare WARP",
            protocol: .wireguard,
            server: "162.159.192.1",
            port: 2408,
            privateKey: "privkey",
            publicKey: "pubkey",
            localAddresses: ["172.16.0.2/32"]
        )

        var splitSettings = VPNSettings()
        splitSettings.routingMode = .rule
        splitSettings.adBlockEnabled = true
        splitSettings.regionalBypass = .kh
        splitSettings.directDNS = "https://dns.alidns.com/dns-query"
        splitSettings.adBlockAllowlist = ["doubleclick.net", "ababank.com", "mybank.local"]
        splitSettings.customRules = [
            CustomRoutingRule(matchType: .domainSuffix, value: "mybank.local", action: .direct),
        ]

        let splitJSON = try XrayConfigGenerator.generate(nodes: [primary, warp], activeNodeID: primary.id, settings: splitSettings)
        let splitRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(splitJSON.utf8)) as? [String: Any])
        let splitDNSServers = try XCTUnwrap((splitRoot["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        let proxyAllowDNS = try XCTUnwrap(splitDNSServers.first(where: { $0["tag"] as? String == "dns-allowlist" }))
        let directAllowDNS = try XCTUnwrap(splitDNSServers.first(where: { $0["tag"] as? String == "dns-allowlist-direct" }))
        XCTAssertEqual(proxyAllowDNS["domains"] as? [String], ["domain:doubleclick.net"])
        XCTAssertEqual(directAllowDNS["address"] as? String, XrayConfigGenerator.defaultDirectDoHAddress)
        XCTAssertEqual(directAllowDNS["skipFallback"] as? Bool, true)
        XCTAssertEqual(directAllowDNS["domains"] as? [String], ["domain:ababank.com", "domain:mybank.local"])
        let bootstrapDNS = try XCTUnwrap(splitDNSServers.first(where: { $0["tag"] as? String == "dns-bootstrap" }))
        let bootstrapDomains = try XCTUnwrap(bootstrapDNS["domains"] as? [String])
        XCTAssertTrue(bootstrapDomains.contains("full:\(XrayConfigGenerator.defaultDirectDoHHost)"))

        let splitRules = try XCTUnwrap((splitRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        let splitRemoteRule = try XCTUnwrap(splitRules.first(where: { $0["ruleTag"] as? String == "dns-remote-proxy" }))
        let remoteInbounds = try XCTUnwrap(splitRemoteRule["inboundTag"] as? [String])
        XCTAssertTrue(remoteInbounds.contains("dns-allowlist"))
        XCTAssertFalse(remoteInbounds.contains("dns-allowlist-direct"))

        let directCustomMatch = XrayConfigGenerator.simulateRouteMatch(input: "mybank.local", settings: splitSettings)
        XCTAssertEqual(directCustomMatch.ruleTag, "allowlist-bypass-direct")
        XCTAssertEqual(directCustomMatch.outboundTarget, "direct")
        XCTAssertEqual(directCustomMatch.dnsLayer, "dns-allowlist-direct")
        let proxyAllowMatch = XrayConfigGenerator.simulateRouteMatch(input: "doubleclick.net", settings: splitSettings)
        XCTAssertEqual(proxyAllowMatch.ruleTag, "allowlist-bypass")
        XCTAssertEqual(proxyAllowMatch.outboundTarget, "proxy")
        XCTAssertEqual(proxyAllowMatch.dnsLayer, "dns-allowlist")

        // When all allowlisted domains are direct, dns-allowlist must be omitted from both DNS and dns-remote-proxy.
        splitSettings.adBlockAllowlist = ["ababank.com"]
        let directOnlyJSON = try XrayConfigGenerator.generate(nodes: [primary, warp], activeNodeID: primary.id, settings: splitSettings)
        let directOnlyRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(directOnlyJSON.utf8)) as? [String: Any])
        let directOnlyServers = try XCTUnwrap((directOnlyRoot["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        XCTAssertNil(directOnlyServers.first(where: { $0["tag"] as? String == "dns-allowlist" }))
        XCTAssertNotNil(directOnlyServers.first(where: { $0["tag"] as? String == "dns-allowlist-direct" }))
        let directOnlyRules = try XCTUnwrap((directOnlyRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        let directOnlyRemote = try XCTUnwrap(directOnlyRules.first(where: { $0["ruleTag"] as? String == "dns-remote-proxy" }))
        let directOnlyInbounds = try XCTUnwrap(directOnlyRemote["inboundTag"] as? [String])
        XCTAssertFalse(directOnlyInbounds.contains("dns-allowlist"))
        XCTAssertFalse(directOnlyInbounds.contains("dns-allowlist-direct"))

        // (d) selective-warp appears strictly after custom-direct-* and block rules, and strictly before custom-proxy-* and service-ai-proxy.
        var warpSettings = VPNSettings()
        warpSettings.routingMode = .rule
        warpSettings.adBlockEnabled = true
        warpSettings.warpSelectiveMode = true
        warpSettings.serviceRoutingOverrides = [ServiceRoutingGroup.ai.rawValue: .proxy]
        warpSettings.customRules = [
            CustomRoutingRule(matchType: .domainSuffix, value: "openai.com", action: .proxy),
            CustomRoutingRule(matchType: .domainSuffix, value: "direct.example.com", action: .direct),
            CustomRoutingRule(matchType: .domainSuffix, value: "blocked.example.com", action: .block),
        ]

        let warpJSON = try XrayConfigGenerator.generate(nodes: [primary, warp], activeNodeID: primary.id, settings: warpSettings)
        let warpRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(warpJSON.utf8)) as? [String: Any])
        let warpRules = try XCTUnwrap((warpRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        let warpIdxByTag = Dictionary(uniqueKeysWithValues: warpRules.enumerated().compactMap { i, r in
            (r["ruleTag"] as? String).map { ($0, i) }
        })
        let selectiveIdx = try XCTUnwrap(warpIdxByTag["selective-warp"])
        XCTAssertLessThan(try XCTUnwrap(warpIdxByTag["dns-hijack"]), selectiveIdx)
        XCTAssertLessThan(try XCTUnwrap(warpIdxByTag["lan-bypass"]), selectiveIdx)
        XCTAssertLessThan(try XCTUnwrap(warpIdxByTag["ntp-direct"]), selectiveIdx)
        XCTAssertLessThan(try XCTUnwrap(warpIdxByTag["apple-ota-apns"]), selectiveIdx)
        XCTAssertLessThan(try XCTUnwrap(warpIdxByTag["speedtest-allow"]), selectiveIdx)
        XCTAssertLessThan(try XCTUnwrap(warpIdxByTag["custom-direct-1"]), selectiveIdx)
        XCTAssertLessThan(try XCTUnwrap(warpIdxByTag["custom-block-2"]), selectiveIdx)
        XCTAssertLessThan(try XCTUnwrap(warpIdxByTag["adblock"]), selectiveIdx)
        XCTAssertLessThan(selectiveIdx, try XCTUnwrap(warpIdxByTag["custom-proxy-0"]))
        XCTAssertLessThan(selectiveIdx, try XCTUnwrap(warpIdxByTag["service-ai-proxy"]))
        XCTAssertLessThan(selectiveIdx, try XCTUnwrap(warpIdxByTag["block-ipv6-leak"]))
    }

    func testHardeningRegressionsNetworkProbeStorageTestConfigSimulatorNormalizerAndActiveNodes() throws {
        // 1. NetworkInterfaceProbe.isRoutableIPv4Candidate + hasActiveIPv4 smoke test
        #if canImport(Darwin) || canImport(Glibc)
        let upAndRunning = UInt32(IFF_UP) | UInt32(IFF_RUNNING)
        let upOnly = UInt32(IFF_UP)
        let upRunningLoopback = upAndRunning | UInt32(IFF_LOOPBACK)
        XCTAssertTrue(NetworkInterfaceProbe.isRoutableIPv4Candidate(interfaceName: "en0", flags: upAndRunning, ipv4HostOrder: 0xC0A8_010A))
        XCTAssertTrue(NetworkInterfaceProbe.isRoutableIPv4Candidate(interfaceName: "pdp_ip0", flags: upAndRunning, ipv4HostOrder: 0x0A00_0002))
        XCTAssertTrue(NetworkInterfaceProbe.isRoutableIPv4Candidate(interfaceName: "en0", flags: upAndRunning, ipv4HostOrder: 0xAC13_0004))
        XCTAssertFalse(NetworkInterfaceProbe.isRoutableIPv4Candidate(interfaceName: "en0", flags: upOnly, ipv4HostOrder: 0xC0A8_010A))
        XCTAssertFalse(NetworkInterfaceProbe.isRoutableIPv4Candidate(interfaceName: "en0", flags: upRunningLoopback, ipv4HostOrder: 0xC0A8_010A))
        for excluded in ["utun0", "lo0", "awdl0", "llw0", "ipsec0", "bridge100", "ap1", "anpi0", "ppp0"] {
            XCTAssertFalse(
                NetworkInterfaceProbe.isRoutableIPv4Candidate(interfaceName: excluded, flags: upAndRunning, ipv4HostOrder: 0xC0A8_010A),
                "Expected excluded interface \(excluded)"
            )
        }
        for invalidIP: UInt32 in [0x0000_0000, 0x7F00_0001, 0xA9FE_0101, 0xAC13_0001] {
            XCTAssertFalse(NetworkInterfaceProbe.isRoutableIPv4Candidate(interfaceName: "en0", flags: upAndRunning, ipv4HostOrder: invalidIP))
        }
        #endif
        _ = NetworkInterfaceProbe.hasActiveIPv4()

        // 2. SharedContainerStore: migrateSecretsToKeychainIfNeeded preserves newer .lan_sharing.key,
        //    loadAppState does not resurrect cleared lanSharingPassword when settings.json exists,
        //    and crash-loop cooldown clears on backward clock skew.
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenz-hardening-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let store = SharedContainerStore(overrideBaseDirectory: tempDir)

        var newerSettings = VPNSettings()
        newerSettings.lanSharingPassword = "newer-password"
        try store.saveSettings(newerSettings)
        let staleSettingsData = Data(#"{"lanSharingPassword":"stale-password"}"#.utf8)
        try staleSettingsData.write(to: store.settingsURL)
        _ = store.migrateSecretsToKeychainIfNeeded()
        XCTAssertEqual(store.loadSettings().lanSharingPassword, "newer-password")
        let strippedAfterMigrate = try String(contentsOf: store.settingsURL, encoding: .utf8)
        XCTAssertFalse(strippedAfterMigrate.contains("stale-password"))

        // Non-resurrection when settings.json exists with cleared password while legacy subscriptions.json still holds one.
        let legacyNode = VPNNode(name: "SG", protocol: .vless, server: "sg.example.com", port: 443, uuid: "11111111-1111-4111-8111-111111111111", tls: VPNTLSConfig(enabled: true))
        let legacyState = PersistedAppState(
            subscriptions: [SubscriptionProfile(name: "Main", nodes: [legacyNode])],
            activeNodeID: legacyNode.id,
            settings: VPNSettings(lanSharingPassword: "deleted-legacy-password")
        )
        let legacyEncoder = JSONEncoder()
        legacyEncoder.dateEncodingStrategy = .iso8601
        try legacyEncoder.encode(legacyState).write(to: store.subscriptionsURL)
        var clearedSettings = VPNSettings()
        clearedSettings.lanSharingPassword = ""
        try store.saveSettings(clearedSettings)
        XCTAssertEqual(store.loadAppState().settings.lanSharingPassword, "")

        // Backward clock skew clears crash-loop cooldown
        let tripBase = Date(timeIntervalSince1970: 1_767_100_000)
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: tripBase, windowSeconds: 60, maxCrashes: 3))
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: tripBase.addingTimeInterval(1), windowSeconds: 60, maxCrashes: 3))
        let tripAt = tripBase.addingTimeInterval(2)
        XCTAssertTrue(store.recordTunnelStartupAndCheckCrashLoop(now: tripAt, windowSeconds: 60, maxCrashes: 3))
        XCTAssertEqual(store.crashLoopTrippedAt(now: tripAt.addingTimeInterval(10)), tripAt)
        let skewedBack = tripAt.addingTimeInterval(-10)
        XCTAssertNil(store.crashLoopTrippedAt(now: skewedBack))
        XCTAssertFalse(store.recordTunnelStartupAndCheckCrashLoop(now: skewedBack, windowSeconds: 60, maxCrashes: 3))
        XCTAssertNil(store.crashLoopTrippedAt(now: skewedBack))

        // 3. generateSingleNodeTestConfig with gamingModeEnabled = true populates both levels "0" and "1"
        var gmSettings = VPNSettings()
        gmSettings.gamingModeEnabled = true
        let gmTestJSON = try XrayConfigGenerator.generateSingleNodeTestConfig(node: legacyNode, settings: gmSettings, timeoutSeconds: 7)
        let gmTestRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(gmTestJSON.utf8)) as? [String: Any])
        let gmLevels = try XCTUnwrap((gmTestRoot["policy"] as? [String: Any])?["levels"] as? [String: Any])
        for levelKey in ["0", "1"] {
            let level = try XCTUnwrap(gmLevels[levelKey] as? [String: Any])
            XCTAssertEqual(level["handshake"] as? Int, 7)
            XCTAssertEqual(level["connIdle"] as? Int, 30)
            XCTAssertEqual(level["uplinkOnly"] as? Int, 1)
            XCTAssertEqual(level["downlinkOnly"] as? Int, 2)
        }

        // 4. simulateRouteMatch exact parity with buildRoutingConfig (direct > selective-warp > proxy + IP path)
        var routeSettings = VPNSettings()
        routeSettings.routingMode = .rule
        routeSettings.warpSelectiveMode = true
        routeSettings.serviceRoutingOverrides = [ServiceRoutingGroup.ai.rawValue: .proxy]
        routeSettings.customBypassDomains = ["claude.ai"]
        routeSettings.customRules = [
            CustomRoutingRule(matchType: .domainSuffix, value: "disabled.example.com", action: .block, enabled: false),
            CustomRoutingRule(matchType: .domainSuffix, value: "openai.com", action: .proxy, enabled: true),
            CustomRoutingRule(matchType: .domainSuffix, value: "anthropic.com", action: .direct, enabled: true),
            CustomRoutingRule(matchType: .ipCIDR, value: "203.0.113.10/32", action: .proxy, enabled: true),
            CustomRoutingRule(matchType: .ipCIDR, value: "203.0.113.10/32", action: .block, enabled: true),
            CustomRoutingRule(matchType: .ipCIDR, value: "203.0.113.10/32", action: .direct, enabled: true),
            CustomRoutingRule(matchType: .ipCIDR, value: "198.51.100.0/24", action: .proxy, enabled: true),
        ]
        routeSettings.remoteRuleSets = [
            RemoteRuleSet(
                name: "DirectRS",
                url: "https://example.com/direct.txt",
                action: .direct,
                enabled: true,
                ruleCount: 2,
                cachedDomains: ["perplexity.ai"],
                cachedCIDRs: ["198.51.100.0/24"]
            ),
            RemoteRuleSet(
                name: "BlockRS",
                url: "https://example.com/block.txt",
                action: .block,
                enabled: true,
                ruleCount: 1,
                cachedDomains: [],
                cachedCIDRs: ["198.51.100.128/25"]
            ),
            RemoteRuleSet(
                name: "ProxyRS",
                url: "https://example.com/proxy.txt",
                action: .proxy,
                enabled: true,
                ruleCount: 1,
                cachedDomains: [],
                cachedCIDRs: ["192.0.2.0/24"]
            ),
        ]

        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "anthropic.com", settings: routeSettings, warpNodeTag: "WARP+").ruleTag, "custom-direct-1")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "perplexity.ai", settings: routeSettings, warpNodeTag: "WARP+").ruleTag, "ruleset-0-direct")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "claude.ai", settings: routeSettings, warpNodeTag: "WARP+").ruleTag, "custom-bypass")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "openai.com", settings: routeSettings, warpNodeTag: "WARP+").ruleTag, "selective-warp")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "chatgpt.com", settings: routeSettings, warpNodeTag: "WARP+").outboundTarget, "warp")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "203.0.113.10", settings: routeSettings).ruleTag, "custom-direct-4")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "198.51.100.200", settings: routeSettings).ruleTag, "ruleset-1-block")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "198.51.100.10", settings: routeSettings).ruleTag, "ruleset-0-direct-ip")
        XCTAssertEqual(XrayConfigGenerator.simulateRouteMatch(input: "192.0.2.5", settings: routeSettings).ruleTag, "ruleset-2-proxy")

        // Verify service-ai-direct beats selective-warp and matches DNS split
        var aiDirectSettings = VPNSettings()
        aiDirectSettings.routingMode = .rule
        aiDirectSettings.warpSelectiveMode = true
        aiDirectSettings.serviceRoutingOverrides = [ServiceRoutingGroup.ai.rawValue: .direct]
        aiDirectSettings.adBlockAllowlist = ["openai.com"]
        let aiDirectMatch = XrayConfigGenerator.simulateRouteMatch(input: "chatgpt.com", settings: aiDirectSettings, warpNodeTag: "WARP+")
        XCTAssertEqual(aiDirectMatch.ruleTag, "service-ai-direct")
        XCTAssertEqual(aiDirectMatch.outboundTarget, "direct")
        XCTAssertEqual(aiDirectMatch.dnsLayer, "dns-direct")
        let aiAllowMatch = XrayConfigGenerator.simulateRouteMatch(input: "openai.com", settings: aiDirectSettings, warpNodeTag: "WARP+")
        XCTAssertEqual(aiAllowMatch.ruleTag, "allowlist-bypass-direct")
        XCTAssertEqual(aiAllowMatch.dnsLayer, "dns-allowlist-direct")

        // IPv6-only dns-allowlist-direct switches to UDP+local IPv6 literal and skips defaultDirectDoHHost bootstrap pin
        let v6AllowJSON = try XrayConfigGenerator.generate(nodes: [legacyNode], activeNodeID: legacyNode.id, settings: aiDirectSettings, geoAssets: .none, networkHasIPv4: false)
        let v6AllowRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(v6AllowJSON.utf8)) as? [String: Any])
        let v6AllowServers = try XCTUnwrap((v6AllowRoot["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        let v6AllowDirect = try XCTUnwrap(v6AllowServers.first(where: { $0["tag"] as? String == "dns-allowlist-direct" }))
        XCTAssertEqual(v6AllowDirect["address"] as? String, XrayConfigGenerator.defaultDirectIPv6UDPAddress)
        let v6Bootstrap = try XCTUnwrap(v6AllowServers.first(where: { $0["tag"] as? String == "dns-bootstrap" }))
        let v6BootstrapDomains = try XCTUnwrap(v6Bootstrap["domains"] as? [String])
        XCTAssertFalse(v6BootstrapDomains.contains("full:\(XrayConfigGenerator.defaultDirectDoHHost)"))

        // Verify generated routing rules match direct-before-selective-warp order
        let warpDirectJSON = try XrayConfigGenerator.generate(
            nodes: [
                legacyNode,
                VPNNode(name: "CF WARP", protocol: .wireguard, server: "162.159.192.1", port: 2408, privateKey: "priv", publicKey: "pub"),
            ],
            activeNodeID: legacyNode.id,
            settings: routeSettings
        )
        let warpDirectRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(warpDirectJSON.utf8)) as? [String: Any])
        let warpDirectRules = try XCTUnwrap((warpDirectRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        let warpDirectIdx = Dictionary(uniqueKeysWithValues: warpDirectRules.enumerated().compactMap { i, r in
            (r["ruleTag"] as? String).map { ($0, i) }
        })
        let swIdx = try XCTUnwrap(warpDirectIdx["selective-warp"])
        XCTAssertLessThan(try XCTUnwrap(warpDirectIdx["ruleset-0-direct"]), swIdx)
        XCTAssertLessThan(try XCTUnwrap(warpDirectIdx["custom-bypass"]), swIdx)
        XCTAssertLessThan(swIdx, try XCTUnwrap(warpDirectIdx["custom-proxy-0"]))
        XCTAssertLessThan(swIdx, try XCTUnwrap(warpDirectIdx["service-ai-proxy"]))

        // 5. normalizeRawXrayConfig: empty domains fallback, missing geosite/geoip stripping,
        //    implicit fakedns synthesis, bufferSize cap, multi-IP ::/0 filtering, and qType "28,65" drop.
        let rawEdgeCases = """
        {
          "policy": {
            "levels": {
              "0": { "handshake": 6, "bufferSize": 512 },
              "1": { "handshake": 5, "bufferSize": 32 }
            }
          },
          "dns": {
            "servers": [
              "fakedns",
              { "tag": "dns-fallback", "address": "https://dns.google/dns-query", "domains": [], "expectIPs": ["geoip:us"], "unexpectedIPs": ["geoip:cn"] },
              { "tag": "dns-gs-only", "address": "https://cloudflare-dns.com/dns-query", "domains": ["geosite:cn"] }
            ]
          },
          "outbounds": [
            {
              "tag": "dns-out",
              "protocol": "dns",
              "settings": {
                "rules": [
                  { "action": "drop", "qType": "28,65" },
                  { "action": "return", "qType": "28", "rCode": 0 },
                  { "action": "return", "domain": ["geosite:geolocation-!cn"], "rCode": 3 },
                  { "action": "hijack", "qType": "1,28" }
                ]
              }
            }
          ],
          "routing": {
            "rules": [
              { "ruleTag": "multi-blk", "ip": ["::/0", "0::/0", "198.51.100.0/24"], "outboundTag": "block" },
              { "ruleTag": "v6-only-blk", "ip": ["0::/0"], "outboundTag": "block" }
            ]
          }
        }
        """
        let edgeLowMem = try XrayConfigGenerator.normalizeRawXrayConfig(rawEdgeCases, settings: VPNSettings(), geoAssets: .none, networkHasIPv4: false, highMemoryProfile: false)
        let edgeRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(edgeLowMem.utf8)) as? [String: Any])
        let edgeLevels = try XCTUnwrap((edgeRoot["policy"] as? [String: Any])?["levels"] as? [String: Any])
        XCTAssertEqual((edgeLevels["0"] as? [String: Any])?["bufferSize"] as? Int, 64)
        XCTAssertEqual((edgeLevels["1"] as? [String: Any])?["bufferSize"] as? Int, 32)
        let edgeFake = try XCTUnwrap(edgeRoot["fakeDns"] as? [[String: Any]])
        XCTAssertEqual(edgeFake.first?["poolSize"] as? Int, 4096)
        let edgeTun = try XCTUnwrap((edgeRoot["inbounds"] as? [[String: Any]])?.first)
        XCTAssertEqual((edgeTun["sniffing"] as? [String: Any])?["destOverride"] as? [String], ["fakedns", "http", "tls", "quic"])
        let edgeServers = try XCTUnwrap((edgeRoot["dns"] as? [String: Any])?["servers"] as? [Any])
        let fallbackServer = try XCTUnwrap(edgeServers.compactMap { $0 as? [String: Any] }.first(where: { $0["tag"] as? String == "dns-fallback" }))
        XCTAssertEqual(fallbackServer["domains"] as? [String], [])
        XCTAssertNil(fallbackServer["expectIPs"])
        XCTAssertNil(fallbackServer["unexpectedIPs"])
        XCTAssertNil(edgeServers.compactMap { $0 as? [String: Any] }.first(where: { $0["tag"] as? String == "dns-gs-only" }))
        let edgeDNSOut = try XCTUnwrap((edgeRoot["outbounds"] as? [[String: Any]])?.first(where: { $0["tag"] as? String == "dns-out" }))
        let edgeDNSOutRules = try XCTUnwrap((edgeDNSOut["settings"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertEqual(edgeDNSOutRules.count, 2)
        XCTAssertEqual(edgeDNSOutRules[0]["action"] as? String, "drop")
        XCTAssertEqual(edgeDNSOutRules[0]["qType"] as? String, "65")
        XCTAssertEqual(edgeDNSOutRules[1]["qType"] as? String, "1,28")
        let edgeRules = try XCTUnwrap((edgeRoot["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertEqual(edgeRules.count, 1)
        XCTAssertEqual(edgeRules[0]["ip"] as? [String], ["198.51.100.0/24"])

        let edgeHighMem = try XrayConfigGenerator.normalizeRawXrayConfig(rawEdgeCases, settings: VPNSettings(), geoAssets: .none, networkHasIPv4: false, highMemoryProfile: true)
        let edgeHighRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(edgeHighMem.utf8)) as? [String: Any])
        let edgeHighLevels = try XCTUnwrap((edgeHighRoot["policy"] as? [String: Any])?["levels"] as? [String: Any])
        XCTAssertEqual((edgeHighLevels["0"] as? [String: Any])?["bufferSize"] as? Int, 256)

        // Dict-form implicit fakedns + case-insensitive FakeDNS poolSize missing/0 clamping
        let dictFakeJSON = #"{"dns":{"servers":[{"address":"fakedns"}]},"routing":{"rules":[]}}"#
        let dictFakeOut = try XrayConfigGenerator.normalizeRawXrayConfig(dictFakeJSON, settings: VPNSettings(), geoAssets: .none)
        let dictFakeRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(dictFakeOut.utf8)) as? [String: Any])
        XCTAssertEqual((dictFakeRoot["fakeDns"] as? [[String: Any]])?.first?["poolSize"] as? Int, 4096)
        let mixedCaseFakeJSON = #"{"FakeDNS":[{"ipPool":"198.18.0.0/15"},{"ipPool":"fc00::/18","poolSize":0}]}"#
        let mixedCaseOut = try XrayConfigGenerator.normalizeRawXrayConfig(mixedCaseFakeJSON, settings: VPNSettings(), geoAssets: .none)
        let mixedCaseRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(mixedCaseOut.utf8)) as? [String: Any])
        XCTAssertNil(mixedCaseRoot["fakeDns"])
        let clampedPools = try XCTUnwrap(mixedCaseRoot["FakeDNS"] as? [[String: Any]])
        XCTAssertEqual(clampedPools.map { $0["poolSize"] as? Int }, [4096, 4096])

        // 6. PersistedAppState.activeNodesForConfig
        let hop2 = VPNNode(name: "Hop2", protocol: .trojan, server: "hop2.example.com", port: 443, password: "p", tls: VPNTLSConfig(enabled: true))
        let hop1 = VPNNode(name: "Hop1", protocol: .trojan, server: "hop1.example.com", port: 443, password: "p", detourNodeID: hop2.id, tls: VPNTLSConfig(enabled: true))
        let mainNode = VPNNode(name: "Main", protocol: .vless, server: "main.example.com", port: 443, uuid: "11111111-1111-4111-8111-111111111111", detourNodeID: hop1.id, tls: VPNTLSConfig(enabled: true))
        let warpNode = VPNNode(name: "CF WARP", protocol: .wireguard, server: "162.159.192.1", port: 2408, privateKey: "priv", publicKey: "pub")
        let subA = SubscriptionProfile(name: "SubA", nodes: [mainNode])
        let subB = SubscriptionProfile(name: "SubB", nodes: [hop1, hop2, warpNode])
        var persisted = PersistedAppState(subscriptions: [subA, subB], activeNodeID: mainNode.id, activeSubscriptionID: subA.id, settings: VPNSettings(warpSelectiveMode: false))
        XCTAssertEqual(persisted.activeNodesForConfig.map(\.id), [mainNode.id, hop1.id, hop2.id])
        persisted.settings.warpSelectiveMode = true
        XCTAssertEqual(persisted.activeNodesForConfig.map(\.id), [mainNode.id, warpNode.id, hop1.id, hop2.id])
        let emptySub = SubscriptionProfile(name: "Empty", nodes: [])
        let emptyState = PersistedAppState(subscriptions: [emptySub, subB], activeSubscriptionID: emptySub.id)
        XCTAssertEqual(emptyState.activeNodesForConfig.map(\.id), [hop1.id, hop2.id, warpNode.id])
    }

    // MARK: - Hardening & Reliability Regression Tests

    func testSanitizedPasteAndDeepLinkUnwrapping() throws {
        // 1. BOM after whitespace, ZWSP/bidi/soft-hyphen stripping, smart quotes, backticks, angle brackets
        let messyURL = "  \u{FEFF}“‘`\u{200B}<https://sub.example.com/pa\u{00AD}th?tok\u{2066}en=abc\u{2069}>\u{200F}`’”  "
        XCTAssertEqual(
            UniversalLinkResolver.sanitizeInput(messyURL),
            "https://sub.example.com/path?token=abc"
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve(messyURL),
            .remoteSubscription(url: "https://sub.example.com/path?token=abc", name: nil)
        )

        // Markdown link preserving balanced parentheses inside URL
        let mdLink = "[Sub](https://example.com/sub(1))"
        XCTAssertEqual(UniversalLinkResolver.sanitizeInput(mdLink), "https://example.com/sub(1)")
        XCTAssertEqual(
            UniversalLinkResolver.resolve(mdLink),
            .remoteSubscription(url: "https://example.com/sub(1)", name: nil)
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("Import here: [Sub](https://example.com/sub(1)) please"),
            .remoteSubscription(url: "https://example.com/sub(1)", name: nil)
        )

        // Line-wrapped single URL repaired, while multi-URI / YAML / HTML remain intact
        let wrappedURL = "https://example.com/sub?token=abcd\nefgh1234\n&flag=1"
        XCTAssertEqual(
            UniversalLinkResolver.sanitizeInput(wrappedURL),
            "https://example.com/sub?token=abcdefgh1234&flag=1"
        )
        let htmlDoc = "<!doctype html>\n<html><body>ok</body></html>"
        XCTAssertEqual(UniversalLinkResolver.sanitizeInput(htmlDoc), htmlDoc)

        // Spaces in HTTP(S) subscription URL percent-encoded via parsedURL.absoluteString
        XCTAssertEqual(
            UniversalLinkResolver.resolve("https://example.com/my sub?a=1"),
            .remoteSubscription(url: "https://example.com/my%20sub?a=1", name: nil)
        )

        // 2. sub:// Base64 trailing '/', unencoded inner URL preserving ?token=, and sub://import?url=
        let subB64 = Data("https://example.com/sub".utf8).base64EncodedString()
        XCTAssertEqual(
            UniversalLinkResolver.resolve("sub://\(subB64)/"),
            .remoteSubscription(url: "https://example.com/sub", name: nil)
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("sub://https://example.com/sub?token=abc#MySub"),
            .remoteSubscription(url: "https://example.com/sub?token=abc", name: "MySub")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("sub://import?url=https%3A%2F%2Fexample.com%2Fsub%3Ftoken%3Dxyz&name=Imported"),
            .remoteSubscription(url: "https://example.com/sub?token=xyz", name: "Imported")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("sub://?url=https%3A%2F%2Fexample.com%2Fqsub"),
            .remoteSubscription(url: "https://example.com/qsub", name: nil)
        )

        // 3. clash://, v2rayng://, shadowrocket://sub/, hiddify://auto/
        XCTAssertEqual(
            UniversalLinkResolver.resolve("clash://install-config?url=https%3A%2F%2Fexample.com%2Fconfig.yaml&name=Clash"),
            .remoteSubscription(url: "https://example.com/config.yaml", name: "Clash")
        )
        let rawVLESS = "vless://11111111-1111-4111-8111-111111111111@v.example.com:443?security=tls&sni=v.example.com#VNode"
        XCTAssertEqual(
            UniversalLinkResolver.resolve("v2rayng://install-sub?url=https%3A%2F%2Fexample.com%2Fng"),
            .remoteSubscription(url: "https://example.com/ng", name: nil)
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("shadowrocket://sub/\(subB64)"),
            .remoteSubscription(url: "https://example.com/sub", name: nil)
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("hiddify://auto/https://example.com/hiddify"),
            .remoteSubscription(url: "https://example.com/hiddify", name: nil)
        )

        // 4. Direct payloads: raw vless://, multi-line Base64, fenced Clash YAML
        XCTAssertEqual(
            UniversalLinkResolver.resolve(rawVLESS),
            .directPayload(payload: rawVLESS, name: "VNode")
        )
        let b64Multi = Data("\(rawVLESS)\n".utf8).base64EncodedString()
        let wrappedB64 = String(b64Multi.prefix(24)) + "\n" + String(b64Multi.dropFirst(24))
        if case .directPayload(let payload, _) = UniversalLinkResolver.resolve(wrappedB64) {
            XCTAssertTrue(payload.contains("vless://"))
        } else {
            XCTFail("Expected multi-line Base64 subscription to resolve as .directPayload")
        }
        let fencedYAML = """
        ```yaml
        proxies:
          - name: Fenced-VLESS
            type: vless
            server: f.example.com
            port: 443
            uuid: 11111111-1111-4111-8111-111111111111
            tls: true
        ```
        """
        if case .directPayload(let yamlPayload, _) = UniversalLinkResolver.resolve(fencedYAML) {
            XCTAssertFalse(yamlPayload.contains("```"))
            let parsedYAML = try SubscriptionParser.parse(rawPayload: fencedYAML)
            XCTAssertEqual(parsedYAML.format, .clashYAML)
            XCTAssertEqual(parsedYAML.nodes.count, 1)
        } else {
            XCTFail("Expected fenced Clash YAML to resolve as .directPayload")
        }

        // 5. Root-path https://sub.example.com/#Provider is NOT an HTTP proxy node
        XCTAssertTrue(URIProtocolParsers.extractCandidateURIs(from: "https://sub.example.com/#Provider").isEmpty)
        XCTAssertNil(URIProtocolParsers.parseNode(from: "https://sub.example.com/#Provider"))
        XCTAssertEqual(
            UniversalLinkResolver.resolve("https://sub.example.com/#Provider"),
            .remoteSubscription(url: "https://sub.example.com/", name: "Provider")
        )

        // 6. ZWSP-only input rejected everywhere
        let zwspOnly = "  \u{FEFF}\u{200B}\u{200C}\u{2060}\u{00AD}  "
        XCTAssertEqual(UniversalLinkResolver.sanitizeInput(zwspOnly), "")
        if case .unsupported = UniversalLinkResolver.resolve(zwspOnly) {} else {
            XCTFail("Expected ZWSP-only input to be unsupported")
        }
        XCTAssertThrowsError(try SubscriptionParser.parse(rawPayload: zwspOnly))
        XCTAssertNil(URIProtocolParsers.parseNode(from: zwspOnly))
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenz-share-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let shareStore = SharedContainerStore(overrideBaseDirectory: tmpDir)
        XCTAssertThrowsError(try shareStore.savePendingShareImport(zwspOnly))
    }

    func testAllowInsecureStrippedRecursivelyAndModernTLSParsing() throws {
        // 1. Recursive case-insensitive stripping in xhttp.extra (dict & JSON string), splithttpSettings, inbounds, transport
        let nestedExtraDictJSON = """
        {
          "downloadSettings": {
            "security": "tls",
            "tlsSettings": {
              "AllowInsecure": true,
              "allowInsecureIfPinnedPeerCertificate": true,
              "serverName": "dl.example.com"
            }
          },
          "extra": "{\\"downloadSettings\\":{\\"tlsSettings\\":{\\"allowinsecure\\":true,\\"serverName\\":\\"nested.example.com\\"}}}"
        }
        """
        let sanitizedExtra = try XCTUnwrap(XrayConfigGenerator.sanitizeXHTTPExtraJSON(nestedExtraDictJSON))
        XCTAssertFalse(sanitizedExtra.lowercased().contains("allowinsecure"))
        XCTAssertTrue(sanitizedExtra.contains("dl.example.com"))
        XCTAssertTrue(sanitizedExtra.contains("nested.example.com"))

        let rawConfigWithNestedInsecure = """
        {
          "inbounds": [
            {
              "tag": "tun-in",
              "protocol": "tun",
              "settings": { "name": "utun0", "mtu": 1400 },
              "streamSettings": { "tlsSettings": { "allowInsecure": true, "serverName": "in.example.com" } }
            }
          ],
          "transport": {
            "tlsSettings": { "allowInsecureIfPinnedPeerCertificate": true, "serverName": "tr.example.com" }
          },
          "outbounds": [
            {
              "tag": "xh-node",
              "protocol": "vless",
              "settings": { "address": "xh.example.com", "port": 443, "id": "11111111-1111-4111-8111-111111111111", "encryption": "none" },
              "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": { "serverName": "xh.example.com", "AllowInsecure": true },
                "xhttpSettings": {
                  "path": "/xh",
                  "downloadSettings": { "tlsSettings": { "allowInsecure": true, "serverName": "dl-sib.example.com" } },
                  "extra": { "downloadSettings": { "tlsSettings": { "allowInsecureIfPinnedPeerCertificate": true } } }
                },
                "splithttpSettings": {
                  "path": "/sh",
                  "downloadSettings": { "tlsSettings": { "ALLOWINSECURE": true } }
                },
                "sockopt": { "TCPMptcp": true, "tcpNoDelay": true },
                "wsSettings": { "headers": { "host": "ws-host.example.com", "User-Agent": "UA" } }
              }
            }
          ]
        }
        """
        let normalized = try XrayConfigGenerator.normalizeRawXrayConfig(rawConfigWithNestedInsecure, settings: VPNSettings())
        XCTAssertFalse(normalized.lowercased().contains("allowinsecure"))
        XCTAssertFalse(normalized.lowercased().contains("tcpmptcp"))
        XCTAssertTrue(normalized.contains("ws-host.example.com"))
        let normRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(normalized.utf8)) as? [String: Any])
        let normOB = try XCTUnwrap((normRoot["outbounds"] as? [[String: Any]])?.first)
        let normStream = try XCTUnwrap(normOB["streamSettings"] as? [String: Any])
        let normWS = try XCTUnwrap(normStream["wsSettings"] as? [String: Any])
        XCTAssertEqual(normWS["host"] as? String, "ws-host.example.com")
        XCTAssertNil((normWS["headers"] as? [String: Any])?["host"])

        // 2. Modern TLS fields (pcs / pinSHA256 / vcn / fp) across VLESS, VMess, Trojan, HY2, HTTPS
        let vlessURI = "vless://11111111-1111-4111-8111-111111111111@vl.example.com:443?security=tls&sni=vl.example.com&pinSHA256=pinVL&vcn=vcn.vl.com&allowInsecure=1&fp=chrome#VL"
        let vlessNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: vlessURI))
        XCTAssertEqual(vlessNode.tls?.pinnedPeerCertSha256, "pinVL")
        XCTAssertEqual(vlessNode.tls?.verifyPeerCertByName, "vcn.vl.com")
        XCTAssertEqual(vlessNode.tls?.insecure, false)

        let vmessDict: [String: Any] = [
            "v": "2", "ps": "VM", "add": "vm.example.com", "port": "443",
            "id": "22222222-2222-4222-8222-222222222222", "aid": "0", "scy": "auto",
            "net": "xhttp", "path": "/vmxh", "mode": "packet-up", "tls": "tls",
            "sni": "vm.example.com", "PINSHA256": "pinVM", "VCN": "vcn.vm.com", "ALLOWINSECURE": "1",
            "extra": ["downloadSettings": ["tlsSettings": ["allowInsecure": true, "serverName": "vm-dl.example.com"]]],
        ]
        let vmessData = try JSONSerialization.data(withJSONObject: vmessDict)
        let vmessNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: "vmess://" + vmessData.base64EncodedString()))
        XCTAssertEqual(vmessNode.tls?.pinnedPeerCertSha256, "pinVM")
        XCTAssertEqual(vmessNode.tls?.verifyPeerCertByName, "vcn.vm.com")
        XCTAssertEqual(vmessNode.tls?.insecure, false)
        XCTAssertEqual(vmessNode.transport?.xhttpMode, "packet-up")
        XCTAssertFalse((vmessNode.transport?.xhttpExtra ?? "").lowercased().contains("allowinsecure"))

        let trojanURI = "trojan://secret@tr.example.com:443?security=tls&sni=tr.example.com&pcs=pinTR&vcn=vcn.tr.com&insecure=1#TR"
        let trojanNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: trojanURI))
        XCTAssertEqual(trojanNode.tls?.pinnedPeerCertSha256, "pinTR")
        XCTAssertEqual(trojanNode.tls?.verifyPeerCertByName, "vcn.tr.com")
        XCTAssertEqual(trojanNode.tls?.insecure, false)

        let hy2URI = "hy2://pw@hy.example.com:443?sni=hy.example.com&fp=firefox&alpn=h3&pinSHA256=pinHY&vcn=vcn.hy.com&insecure=1#HY"
        let hy2Node = try XCTUnwrap(URIProtocolParsers.parseNode(from: hy2URI))
        XCTAssertEqual(hy2Node.tls?.fingerprint, "firefox")
        XCTAssertEqual(hy2Node.tls?.pinnedPeerCertSha256, "pinHY")
        XCTAssertEqual(hy2Node.tls?.verifyPeerCertByName, "vcn.hy.com")
        XCTAssertEqual(hy2Node.tls?.insecure, false)

        let httpsURI = "https://user:pass@proxy.example.com:8443?sni=p.example.com&fp=safari&alpn=h2,http/1.1&pcs=pinHT&vcn=vcn.ht.com&insecure=1&useSystemCA=1#HTTPS"
        let httpsNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: httpsURI))
        XCTAssertEqual(httpsNode.protocol, .http)
        XCTAssertEqual(httpsNode.tls?.serverName, "p.example.com")
        XCTAssertEqual(httpsNode.tls?.fingerprint, "safari")
        XCTAssertEqual(httpsNode.tls?.alpn, ["h2", "http/1.1"])
        XCTAssertEqual(httpsNode.tls?.pinnedPeerCertSha256, "pinHT")
        XCTAssertEqual(httpsNode.tls?.verifyPeerCertByName, "vcn.ht.com")
        XCTAssertEqual(httpsNode.tls?.insecure, false)
        XCTAssertEqual(httpsNode.useSystemCA, true)

        // 3. Clash YAML: fingerprint: chrome must NOT pollute pinnedPeerCertSha256; Trojan reality-opts supported
        let clashYAML = """
        proxies:
          - name: ClashVLESS
            type: vless
            server: cv.example.com
            port: 443
            uuid: 33333333-3333-4333-8333-333333333333
            tls: true
            fingerprint: chrome
            skip-cert-verify: true
            verify-peer-cert-by-name: vcn.cv.com
            network: grpc
            grpc-opts:
              grpc-service-name: "  svc  "
              authority: grpc.cv.com
          - name: ClashTrojanReality
            type: trojan
            server: ct.example.com
            port: 443
            password: pw
            sni: www.example.com
            reality-opts:
              public-key: pbkTR
              short-id: "  abcd  "
              spider-x: /tr
              mldsa65-verify: pqvTR
          - name: ClashHY2
            type: hysteria2
            server: ch.example.com
            port: 443
            password: pw
            servername: sni.ch.com
            fingerprint: firefox
          - name: ClashHTTPS
            type: http
            server: cp.example.com
            port: 8443
            tls: true
            servername: sni.cp.com
            pin-sha256: pinCP
            vcn: vcn.cp.com
            alpn: [h2, http/1.1]
        """
        let clashNodes = ClashYAMLParser.parse(yamlString: clashYAML)
        XCTAssertEqual(clashNodes.count, 4)
        XCTAssertNil(clashNodes[0].tls?.pinnedPeerCertSha256)
        XCTAssertEqual(clashNodes[0].tls?.fingerprint, "chrome")
        XCTAssertEqual(clashNodes[0].tls?.insecure, true)
        XCTAssertEqual(clashNodes[0].tls?.verifyPeerCertByName, "vcn.cv.com")
        XCTAssertEqual(clashNodes[0].transport?.host, "grpc.cv.com")
        XCTAssertEqual(clashNodes[1].tls?.realityPublicKey, "pbkTR")
        XCTAssertEqual(clashNodes[1].tls?.realityShortId, "abcd")
        XCTAssertEqual(clashNodes[1].tls?.realitySpiderX, "/tr")
        XCTAssertEqual(clashNodes[1].tls?.realityMldsa65Verify, "pqvTR")
        XCTAssertEqual(clashNodes[1].tls?.insecure, false)
        XCTAssertEqual(clashNodes[2].tls?.serverName, "sni.ch.com")
        XCTAssertNil(clashNodes[2].tls?.pinnedPeerCertSha256)
        XCTAssertEqual(clashNodes[2].tls?.fingerprint, "firefox")
        XCTAssertEqual(clashNodes[3].tls?.serverName, "sni.cp.com")
        XCTAssertEqual(clashNodes[3].tls?.pinnedPeerCertSha256, "pinCP")
        XCTAssertEqual(clashNodes[3].tls?.verifyPeerCertByName, "vcn.cp.com")
        XCTAssertEqual(clashNodes[3].tls?.alpn, ["h2", "http/1.1"])

        // 4. buildURI round-trip for PQ VLESS/REALITY/XHTTP, VMess xhttpMode/xhttpExtra/kcpSeed, HY2 fp/alpn, HTTPS TLS
        var pqNode = VPNNode(
            name: "PQ-RT",
            protocol: .vless,
            server: "pq.example.com",
            port: 443,
            uuid: "44444444-4444-4444-8444-444444444444",
            vlessEncryption: "mlkem768x25519plus.native.0rtt.KEY",
            transport: VPNTransportConfig(type: .xhttp, path: "/pq", host: "pq.example.com", xhttpMode: "stream-one"),
            tls: VPNTLSConfig(enabled: true, serverName: "  www.apple.com  ", fingerprint: "  chrome  ", realityPublicKey: "  pbkPQ  ", realityShortId: "  01ab  ", realitySpiderX: "  /  ", realityMldsa65Verify: "  pqvKey  ")
        )
        let pqURI = XrayConfigGenerator.buildURI(for: pqNode)
        let pqParsed = try XCTUnwrap(URIProtocolParsers.parseNode(from: pqURI))
        XCTAssertEqual(pqParsed.vlessEncryption, "mlkem768x25519plus.native.0rtt.KEY")
        XCTAssertEqual(pqParsed.tls?.realityPublicKey, "pbkPQ")
        XCTAssertEqual(pqParsed.tls?.realityShortId, "01ab")
        XCTAssertEqual(pqParsed.tls?.realityMldsa65Verify, "pqvKey")
        XCTAssertEqual(pqParsed.transport?.xhttpMode, "stream-one")

        let vmessKCP = VPNNode(
            name: "VM-KCP",
            protocol: .vmess,
            server: "kcp.example.com",
            port: 443,
            uuid: "55555555-5555-4555-8555-555555555555",
            transport: VPNTransportConfig(type: .kcp, kcpSeed: "my-seed", kcpHeaderType: "srtp")
        )
        let vmessKCPURI = XrayConfigGenerator.buildURI(for: vmessKCP)
        let vmessKCPParsed = try XCTUnwrap(URIProtocolParsers.parseNode(from: vmessKCPURI))
        XCTAssertEqual(vmessKCPParsed.transport?.kcpSeed, "my-seed")

        var vmessXH = vmessNode
        vmessXH.originalURI = nil
        let vmessXHURI = XrayConfigGenerator.buildURI(for: vmessXH)
        let vmessXHParsed = try XCTUnwrap(URIProtocolParsers.parseNode(from: vmessXHURI))
        XCTAssertEqual(vmessXHParsed.transport?.xhttpMode, "packet-up")
        XCTAssertFalse((vmessXHParsed.transport?.xhttpExtra ?? "").lowercased().contains("allowinsecure"))

        var hy2Export = hy2Node
        hy2Export.originalURI = nil
        hy2Export.tls?.alpn = ["h3"]
        let hy2ExportURI = XrayConfigGenerator.buildURI(for: hy2Export)
        XCTAssertTrue(hy2ExportURI.contains("fp=firefox"))
        XCTAssertTrue(hy2ExportURI.contains("alpn=h3"))

        var httpsExport = httpsNode
        httpsExport.originalURI = nil
        let httpsExportURI = XrayConfigGenerator.buildURI(for: httpsExport)
        XCTAssertTrue(httpsExportURI.contains("sni=p.example.com"))
        XCTAssertTrue(httpsExportURI.contains("pcs=pinHT"))
        XCTAssertTrue(httpsExportURI.contains("vcn=vcn.ht.com"))
        XCTAssertTrue(httpsExportURI.contains("fp=safari"))
        XCTAssertTrue(httpsExportURI.contains("alpn="))

        // Outbound generation strips nested allowInsecure and trims grpc serviceName / reality shortId
        pqNode.transport = VPNTransportConfig(type: .grpc, serviceName: "  mySvc  ")
        let genJSON = try XrayConfigGenerator.generate(nodes: [pqNode, vmessXH], activeNodeID: pqNode.id, settings: VPNSettings())
        XCTAssertFalse(genJSON.lowercased().contains("allowinsecure"))
        let genRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(genJSON.utf8)) as? [String: Any])
        let genOBs = try XCTUnwrap(genRoot["outbounds"] as? [[String: Any]])
        let genPQ = try XCTUnwrap(genOBs.first(where: { $0["tag"] as? String == "PQ-RT" }))
        let genPQStream = try XCTUnwrap(genPQ["streamSettings"] as? [String: Any])
        XCTAssertEqual((genPQStream["grpcSettings"] as? [String: Any])?["serviceName"] as? String, "mySvc")
        XCTAssertEqual((genPQStream["realitySettings"] as? [String: Any])?["shortId"] as? String, "01ab")
    }

    func testIPv6HostNormalizationAndDeterministicDeduplication() throws {
        // 1. normalizeHost, formatHostForEndpoint, isIPLiteral, endpointDescription
        XCTAssertEqual(VPNNode.normalizeHost("  \u{200B}[ 2001:db8::1 ]\u{FEFF}  "), "2001:db8::1")
        XCTAssertEqual(VPNNode.normalizeHost("[]"), "")
        XCTAssertEqual(VPNNode.normalizeHost("[  ]"), "")
        XCTAssertEqual(VPNNode.formatHostForEndpoint("[2001:db8::1]"), "[2001:db8::1]")
        XCTAssertEqual(VPNNode.formatHostForEndpoint("example.com"), "example.com")
        XCTAssertTrue(VPNNode.isIPLiteral("[2001:db8::1]"))
        XCTAssertTrue(VPNNode.isIPLiteral("203.0.113.10"))
        XCTAssertFalse(VPNNode.isIPLiteral("vpn.example.com"))

        let v6Node = VPNNode(name: "V6", protocol: .trojan, server: "[2001:db8::1]", port: 443, password: "pw", tls: VPNTLSConfig(enabled: true))
        XCTAssertEqual(v6Node.endpointDescription, "[2001:db8::1]:443")
        XCTAssertFalse(VPNNode(name: "Empty", protocol: .trojan, server: "[  ]", port: 443, password: "pw", tls: VPNTLSConfig(enabled: true)).isXraySupported)
        XCTAssertFalse(VPNNode(name: "BadPort", protocol: .trojan, server: "a.com", port: 0, password: "pw", tls: VPNTLSConfig(enabled: true)).isXraySupported)
        XCTAssertFalse(VPNNode(name: "HighPort", protocol: .trojan, server: "a.com", port: 70000, password: "pw", tls: VPNTLSConfig(enabled: true)).isXraySupported)

        // 2. splitHostPort rejects []:443, [  ]:443, bare IPv6, invalid ports
        let badWG = """
        [Interface]
        PrivateKey = cHJpdmF0ZS1rZXktdGVzdC0wMDAwMDAwMDAwMDAwMDA=
        [Peer]
        PublicKey = cHVibGljLWtleS10ZXN0LTAwMDAwMDAwMDAwMDAwMDA=
        Endpoint = []:443
        [Peer]
        PublicKey = cHVibGljLWtleS10ZXN0LTAwMDAwMDAwMDAwMDAwMDA=
        Endpoint = [  ]:443
        [Peer]
        PublicKey = cHVibGljLWtleS10ZXN0LTAwMDAwMDAwMDAwMDAwMDA=
        Endpoint = 2001:db8::1:443
        [Peer]
        PublicKey = cHVibGljLWtleS10ZXN0LTAwMDAwMDAwMDAwMDAwMDA=
        Endpoint = [ 2001:db8::1 ]: 51820
        """
        let wgNodes = URIProtocolParsers.parseWireGuardConf(badWG)
        XCTAssertEqual(wgNodes.count, 1)
        XCTAssertEqual(wgNodes[0].server, "2001:db8::1")
        XCTAssertEqual(wgNodes[0].port, 51820)

        // Xray JSON Hysteria2 rejects explicit invalid port while defaulting absent port to 443
        let hy2PortJSON = """
        {
          "outbounds": [
            { "tag": "HY-Bad", "protocol": "hysteria2", "settings": { "address": "h.example.com", "port": 0 }, "streamSettings": { "hysteriaSettings": { "auth": "pw" } } },
            { "tag": "HY-Default", "protocol": "hysteria2", "settings": { "address": "h.example.com" }, "streamSettings": { "hysteriaSettings": { "auth": "pw" } } }
          ]
        }
        """
        let hy2Parsed = try SubscriptionParser.parse(rawPayload: hy2PortJSON)
        XCTAssertEqual(hy2Parsed.nodes.count, 1)
        XCTAssertEqual(hy2Parsed.nodes[0].name, "HY-Default")
        XCTAssertEqual(hy2Parsed.nodes[0].port, 443)

        // 3. Deterministic order-preserving deduplication (brackets, trailing dots, CDN SNI/Host, credentials)
        let dup1 = VPNNode(
            name: "First",
            protocol: .vless,
            server: "[2001:db8::1]",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            transport: VPNTransportConfig(type: .ws, path: "/ws", host: "cdn1.example.com."),
            tls: VPNTLSConfig(enabled: true, serverName: "CDN1.EXAMPLE.COM.")
        )
        let dup1Clone = VPNNode(
            name: "Duplicate",
            protocol: .vless,
            server: "2001:db8::1",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            transport: VPNTransportConfig(type: .ws, path: "/ws", host: "cdn1.example.com"),
            tls: VPNTLSConfig(enabled: true, serverName: "cdn1.example.com")
        )
        let cdnVariant = VPNNode(
            name: "CDN2",
            protocol: .vless,
            server: "2001:db8::1",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            transport: VPNTransportConfig(type: .ws, path: "/ws", host: "cdn2.example.com"),
            tls: VPNTLSConfig(enabled: true, serverName: "cdn2.example.com")
        )
        let credVariant = VPNNode(
            name: "Cred2",
            protocol: .vless,
            server: "2001:db8::1",
            port: 443,
            uuid: "99999999-9999-4999-8999-999999999999",
            transport: VPNTransportConfig(type: .ws, path: "/ws", host: "cdn1.example.com"),
            tls: VPNTLSConfig(enabled: true, serverName: "cdn1.example.com")
        )
        let deduped = SubscriptionParser.deduplicateNodes([dup1, dup1Clone, cdnVariant, credVariant])
        XCTAssertEqual(deduped.map(\.name), ["First", "CDN2", "Cred2"])
    }

    func testNodeCountryResolverStrictBoundariesAndQuarantineFiltering() throws {
        func groupCode(_ name: String, custom: String? = nil) -> String {
            NodeCountryResolver.resolve(for: VPNNode(name: name, protocol: .vless, server: "1.2.3.4", port: 443, customDisplayName: custom)).code
        }

        // Flag pair strict run-length=2 & valid ISO-2 country checks
        XCTAssertEqual(groupCode("🇻🇵🇳"), "OTHER")
        XCTAssertEqual(groupCode("🇻🇮🇵 Singapore"), "SG")
        XCTAssertEqual(groupCode("🇫🇷🇪🇪"), "OTHER")
        XCTAssertEqual(groupCode("🇺🇳 Global"), "OTHER")
        XCTAssertEqual(groupCode("🇪🇺 Europe"), "OTHER")
        XCTAssertEqual(groupCode("🇸🇬 Edge"), "SG")

        // Unicode scalar boundaries, diacritic folding & compound city keywords
        XCTAssertEqual(groupCode("ÉUS"), "OTHER")
        XCTAssertEqual(groupCode("Zürich-01"), "CH")
        XCTAssertEqual(groupCode("Türkiye-01"), "TR")
        XCTAssertEqual(groupCode("phnompenh-01"), "KH")
        XCTAssertEqual(groupCode("siemreap"), "KH")
        XCTAssertEqual(groupCode("losangeles-1"), "US")
        XCTAssertEqual(groupCode("kualalumpur"), "MY")
        XCTAssertEqual(groupCode("hochiminh"), "VN")
        XCTAssertEqual(groupCode("saopaulo"), "BR")
        XCTAssertEqual(groupCode("sanfrancisco"), "US")
        XCTAssertEqual(groupCode("lasvegas"), "US")
        XCTAssertEqual(groupCode("newdelhi"), "IN")

        // Unambiguous lowercase ISO-2 matches
        XCTAssertEqual(groupCode("hk-01"), "HK")
        XCTAssertEqual(groupCode("sg-01"), "SG")
        XCTAssertEqual(groupCode("jp_01"), "JP")
        XCTAssertEqual(groupCode("de-fra"), "DE")
        XCTAssertEqual(groupCode("nl-01"), "NL")
        XCTAssertEqual(groupCode("uk-01"), "GB")
        XCTAssertEqual(groupCode("kh-01"), "KH")

        // Ambiguous lowercase & English/VPN contexts rejected
        for falsePositive in [
            "my-server", "in-app", "id-01", "it-support", "for-us", "custom",
            "MY-Server", "MY VPN", "MY Home", "MY Node",
            "Node ID 01", "Server ID-5", "ALL IN ONE", "BUILT-IN",
            "IT-Office", "IT Support", "System CA", "Custom CA",
            "TR-Flat", "TR-01",
        ] {
            XCTAssertEqual(groupCode(falsePositive), "OTHER", "Unexpected match for \(falsePositive)")
        }

        // Valid uppercase US & bracketed/pipe-delimited ambiguous codes
        XCTAssertEqual(groupCode("US-01"), "US")
        XCTAssertEqual(groupCode("US | Fast"), "US")
        XCTAssertEqual(groupCode("🇺🇸 US-01"), "US")
        XCTAssertEqual(groupCode("US_West"), "US")
        XCTAssertEqual(groupCode("[MY] Edge"), "MY")
        XCTAssertEqual(groupCode("(MY) Fast"), "MY")
        XCTAssertEqual(groupCode("TR | Fast"), "TR")
        XCTAssertEqual(groupCode("TR-Istanbul"), "TR")
        XCTAssertEqual(groupCode("[TR] Relay"), "TR")

        // Dynamic remark edit: region customDisplayName overrides; generic label preserves base region
        XCTAssertEqual(groupCode("🇸🇬 SG-01", custom: "🇯🇵 Tokyo Relay"), "JP")
        XCTAssertEqual(groupCode("🇸🇬 SG-01", custom: "Work Relay"), "SG")

        // SharedContainerStore quarantine lifecycle (3 failures -> 30 min quarantine)
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenz-quar-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let store = SharedContainerStore(overrideBaseDirectory: tempDir)
        let n1 = VPNNode(name: "NodeA", protocol: .trojan, server: "a.example.com", port: 443, password: "p", tls: VPNTLSConfig(enabled: true))
        let n2 = VPNNode(name: "NodeB", protocol: .trojan, server: "b.example.com", port: 443, password: "p", tls: VPNTLSConfig(enabled: true))
        let n3 = VPNNode(name: "NodeC", protocol: .trojan, server: "c.example.com", port: 443, password: "p", tls: VPNTLSConfig(enabled: true))
        let t0 = Date()

        XCTAssertFalse(store.recordNodeFailure(n1.id, now: t0))
        XCTAssertFalse(store.recordNodeFailure(n1.id, now: t0))
        XCTAssertFalse(store.isNodeQuarantined(n1.id, now: t0))
        XCTAssertTrue(store.recordNodeFailure(n1.id, now: t0))
        XCTAssertTrue(store.isNodeQuarantined(n1.id, now: t0.addingTimeInterval(1799)))
        XCTAssertFalse(store.isNodeQuarantined(n1.id, now: t0.addingTimeInterval(1800)))

        store.quarantineNode(n1.id, now: t0)
        XCTAssertEqual(store.activeQuarantinedNodeIDs(now: t0), [n1.id])

        // XrayConfigGenerator filters quarantined nodes from balancer & burstObservatory (and falls back if all quarantined)
        var autoSettings = VPNSettings()
        autoSettings.autoSelectFastest = true
        let filteredJSON = try XrayConfigGenerator.generate(
            nodes: [n1, n2, n3],
            activeNodeID: n1.id,
            settings: autoSettings,
            quarantinedNodeIDs: [n1.id]
        )
        let filteredRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(filteredJSON.utf8)) as? [String: Any])
        let burst = try XCTUnwrap(filteredRoot["burstObservatory"] as? [String: Any])
        XCTAssertEqual(burst["subjectSelector"] as? [String], ["NodeB", "NodeC"])
        let balancer = try XCTUnwrap(((filteredRoot["routing"] as? [String: Any])?["balancers"] as? [[String: Any]])?.first)
        XCTAssertEqual(balancer["selector"] as? [String], ["NodeB", "NodeC"])
        XCTAssertEqual(balancer["fallbackTag"] as? String, "NodeB")

        let allQuarJSON = try XrayConfigGenerator.generate(
            nodes: [n1, n2, n3],
            activeNodeID: n1.id,
            settings: autoSettings,
            quarantinedNodeIDs: [n1.id, n2.id, n3.id]
        )
        let allQuarRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(allQuarJSON.utf8)) as? [String: Any])
        let allQuarBurst = try XCTUnwrap(allQuarRoot["burstObservatory"] as? [String: Any])
        XCTAssertEqual(allQuarBurst["subjectSelector"] as? [String], ["NodeA", "NodeB", "NodeC"])

        store.recordNodeSuccess(n1.id)
        XCTAssertTrue(store.activeQuarantinedNodeIDs(now: t0).isEmpty)
        store.quarantineNode(n2.id, now: t0)
        store.quarantineNode(n3.id, now: t0)
        store.clearQuarantine(for: Set([n2.id]))
        XCTAssertEqual(store.activeQuarantinedNodeIDs(now: t0), [n3.id])
        store.clearQuarantine()
        XCTAssertTrue(store.activeQuarantinedNodeIDs(now: t0).isEmpty)
    }
}
