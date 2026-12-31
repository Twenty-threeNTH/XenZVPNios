import Foundation
import XCTest
@testable import XenZCore

final class ParserTests: XCTestCase {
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

    func testSubscriptionParserHandlesFlatAndLegacyEmptyVnextXTLSAndSkipsQUIC() throws {
        let payload = """
        {
          "outbounds": [
            {
              "tag": "Flat-VLESS-Empty-vnext",
              "protocol": "vless",
              "settings": {
                "address": "v1.example.com",
                "port": 443,
                "id": "11111111-1111-4111-8111-111111111111",
                "encryption": "none",
                "vnext": []
              },
              "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                  "serverName": "v1.example.com",
                  "echConfigList": "ECH_BASE64_CONFIG",
                  "echForceQuery": "full"
                }
              }
            },
            {
              "tag": "Flat-VLESS-Mixed-Vnext",
              "protocol": "vless",
              "settings": {
                "address": "v2.example.com",
                "port": 443,
                "id": "22222222-2222-4222-8222-222222222222",
                "encryption": "none",
                "Vnext": []
              },
              "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": { "serverName": "v2.example.com" }
              }
            },
            {
              "tag": "Legacy-VLESS-Mixed-Vnext",
              "protocol": "vless",
              "settings": {
                "Vnext": [
                  {
                    "address": "v3.example.com",
                    "port": 443,
                    "users": [{ "id": "33333333-3333-4333-8333-333333333333", "encryption": "none" }]
                  }
                ]
              },
              "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": { "serverName": "v3.example.com" }
              }
            },
            {
              "tag": "Flat-Trojan-Empty-servers",
              "protocol": "trojan",
              "settings": {
                "address": "t1.example.com",
                "port": 443,
                "password": "pw1",
                "servers": []
              },
              "streamSettings": {
                "security": "tls",
                "tlsSettings": { "serverName": "t1.example.com" }
              }
            },
            {
              "tag": "Flat-Trojan-Mixed-Servers",
              "protocol": "trojan",
              "settings": {
                "address": "t2.example.com",
                "port": 443,
                "password": "pw2",
                "Servers": []
              },
              "streamSettings": {
                "security": "tls",
                "tlsSettings": { "serverName": "t2.example.com" }
              }
            },
            {
              "tag": "Legacy-Trojan-Mixed-Servers",
              "protocol": "trojan",
              "settings": {
                "Servers": [
                  {
                    "address": "t3.example.com",
                    "port": 443,
                    "password": "pw3"
                  }
                ]
              },
              "streamSettings": {
                "security": "tls",
                "tlsSettings": { "serverName": "t3.example.com" }
              }
            },
            {
              "tag": "XTLS-Direct",
              "protocol": "vless",
              "settings": {
                "address": "xtls1.example.com",
                "port": 443,
                "id": "44444444-4444-4444-8444-444444444444",
                "flow": "xtls-rprx-direct"
              },
              "streamSettings": {
                "network": "tcp",
                "security": "xtls",
                "xtlsSettings": { "serverName": "xtls1.example.com", "alpn": ["h2"] }
              }
            },
            {
              "tag": "XTLS-Vision",
              "protocol": "vless",
              "settings": {
                "address": "xtls2.example.com",
                "port": 443,
                "id": "55555555-5555-4555-8555-555555555555",
                "flow": "xtls-rprx-vision"
              },
              "streamSettings": {
                "network": "tcp",
                "security": "xtls",
                "xtlsSettings": { "serverName": "xtls2.example.com" }
              }
            },
            {
              "tag": "QUIC-Skip",
              "protocol": "vless",
              "settings": {
                "address": "quic.example.com",
                "port": 443,
                "id": "66666666-6666-4666-8666-666666666666"
              },
              "streamSettings": {
                "network": "quic",
                "security": "tls"
              }
            },
            {
              "tag": "Legacy-H2",
              "protocol": "vless",
              "settings": {
                "address": "h2.example.com",
                "port": 443,
                "id": "77777777-7777-4777-8777-777777777777"
              },
              "streamSettings": {
                "network": "h2",
                "security": "tls",
                "httpSettings": { "path": ["/h2"], "host": ["h2.example.com"] }
              }
            },
            {
              "tag": "Legacy-H3",
              "protocol": "vless",
              "settings": {
                "address": "h3.example.com",
                "port": 443,
                "id": "88888888-8888-4888-8888-888888888888"
              },
              "streamSettings": {
                "network": "h3",
                "security": "tls",
                "httpSettings": { "path": ["/h3"], "host": ["h3.example.com"] }
              }
            },
            {
              "tag": "Legacy-HTTP",
              "protocol": "vless",
              "settings": {
                "address": "http.example.com",
                "port": 443,
                "id": "99999999-9999-4999-8999-999999999999"
              },
              "streamSettings": {
                "network": "http",
                "security": "tls",
                "httpSettings": { "path": ["/http"], "host": ["http.example.com"] }
              }
            }
          ]
        }
        """

        let result = try SubscriptionParser.parse(rawPayload: payload)
        XCTAssertEqual(result.format, .xrayJSON)
        func node(_ name: String) throws -> VPNNode {
            try XCTUnwrap(result.nodes.first(where: { $0.name == name }), "Missing parsed node '\(name)'")
        }

        // Flat & mixed-case empty/non-empty vnext / servers
        let v1 = try node("Flat-VLESS-Empty-vnext")
        XCTAssertEqual(v1.server, "v1.example.com")
        XCTAssertEqual(v1.port, 443)
        XCTAssertEqual(v1.uuid, "11111111-1111-4111-8111-111111111111")
        XCTAssertEqual(v1.tls?.echConfigList, "ECH_BASE64_CONFIG")
        XCTAssertEqual(v1.tls?.echForceQuery, "full")

        XCTAssertEqual((try node("Flat-VLESS-Mixed-Vnext")).server, "v2.example.com")
        XCTAssertEqual((try node("Legacy-VLESS-Mixed-Vnext")).server, "v3.example.com")
        XCTAssertEqual((try node("Flat-Trojan-Empty-servers")).password, "pw1")
        XCTAssertEqual((try node("Flat-Trojan-Mixed-Servers")).password, "pw2")
        XCTAssertEqual((try node("Legacy-Trojan-Mixed-Servers")).password, "pw3")

        // XTLS parsed as enabled TLS; xtls-rprx-direct stripped, xtls-rprx-vision kept
        let xtlsDirect = try node("XTLS-Direct")
        XCTAssertEqual(xtlsDirect.tls?.enabled, true)
        XCTAssertEqual(xtlsDirect.tls?.serverName, "xtls1.example.com")
        XCTAssertEqual(xtlsDirect.tls?.alpn, ["h2"])
        XCTAssertNil(xtlsDirect.flow)

        let xtlsVision = try node("XTLS-Vision")
        XCTAssertEqual(xtlsVision.tls?.enabled, true)
        XCTAssertEqual(xtlsVision.tls?.serverName, "xtls2.example.com")
        XCTAssertEqual(xtlsVision.flow, "xtls-rprx-vision")

        // QUIC outbound skipped while valid siblings are preserved
        XCTAssertNil(result.nodes.first(where: { $0.name == "QUIC-Skip" }))

        // Legacy h2 / h3 / http map to .http (unsupported by Xray)
        for (tag, expectedPath, expectedHost) in [
            ("Legacy-H2", "/h2", "h2.example.com"),
            ("Legacy-H3", "/h3", "h3.example.com"),
            ("Legacy-HTTP", "/http", "http.example.com"),
        ] {
            let legacy = try node(tag)
            XCTAssertEqual(legacy.transport?.type, .http, "Expected .http transport for \(tag)")
            XCTAssertEqual(legacy.transport?.path, expectedPath)
            XCTAssertEqual(legacy.transport?.host, expectedHost)
            XCTAssertFalse(legacy.isXraySupported, "Expected \(tag) to be marked unsupported in Xray")
        }

        // Sole QUIC outbound throws ParserError.noValidNodes
        let soleQUIC = """
        {
          "outbounds": [
            {
              "tag": "Only-QUIC",
              "protocol": "vless",
              "settings": {
                "address": "quic.example.com",
                "port": 443,
                "id": "66666666-6666-4666-8666-666666666666"
              },
              "streamSettings": {
                "network": "quic",
                "security": "tls"
              }
            }
          ]
        }
        """
        XCTAssertThrowsError(try SubscriptionParser.parse(rawPayload: soleQUIC)) { error in
            XCTAssertEqual(error as? SubscriptionParser.ParserError, .noValidNodes)
        }
    }
}
