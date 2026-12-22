import XCTest
@testable import XenZCore

final class XenZCoreTests: XCTestCase {
    func testParseVLESSRealityURI() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.apple.com&fp=chrome&pbk=abcDEF123456&sid=a1b2c3&type=tcp#Singapore%20Reality"
        let node = URIProtocolParsers.parseNode(from: uri)
        XCTAssertNotNil(node)
        XCTAssertEqual(node?.protocol, .vless)
        XCTAssertEqual(node?.name, "Singapore Reality")
        XCTAssertEqual(node?.server, "example.com")
        XCTAssertEqual(node?.port, 443)
        XCTAssertEqual(node?.uuid, "11111111-2222-3333-4444-555555555555")
        XCTAssertEqual(node?.flow, "xtls-rprx-vision")
        XCTAssertEqual(node?.tls?.enabled, true)
        XCTAssertEqual(node?.tls?.serverName, "www.apple.com")
        XCTAssertEqual(node?.tls?.fingerprint, "chrome")
        XCTAssertEqual(node?.tls?.realityPublicKey, "abcDEF123456")
        XCTAssertEqual(node?.tls?.realityShortId, "a1b2c3")
    }

    func testParseVLESSWebSocketAndGRPC() {
        let ws = "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?security=tls&sni=cdn.example.com&type=ws&host=ws.example.com&path=%2Ftunnel#WS%20Node"
        let wsNode = URIProtocolParsers.parseNode(from: ws)
        XCTAssertEqual(wsNode?.transport?.type, .ws)
        XCTAssertEqual(wsNode?.transport?.path, "/tunnel")
        XCTAssertEqual(wsNode?.transport?.host, "ws.example.com")

        let grpc = "vless://11111111-2222-3333-4444-555555555555@grpc.example.com:8443?security=tls&type=grpc&serviceName=xenz-grpc#gRPC%20Node"
        let grpcNode = URIProtocolParsers.parseNode(from: grpc)
        XCTAssertEqual(grpcNode?.transport?.type, .grpc)
        XCTAssertEqual(grpcNode?.transport?.serviceName, "xenz-grpc")
    }

    func testParseVMessBase64JSON() throws {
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
        let uri = "vmess://" + data.base64EncodedString()
        let node = URIProtocolParsers.parseNode(from: uri)
        XCTAssertNotNil(node)
        XCTAssertEqual(node?.protocol, .vmess)
        XCTAssertEqual(node?.name, "Tokyo VMess")
        XCTAssertEqual(node?.server, "jp.example.com")
        XCTAssertEqual(node?.port, 443)
        XCTAssertEqual(node?.transport?.type, .ws)
        XCTAssertEqual(node?.tls?.enabled, true)
    }

    func testParseTrojanURI() {
        let uri = "trojan://secretpass@tr.example.com:443?security=tls&sni=tr.example.com&alpn=h2,http/1.1&allowInsecure=1#US%20Trojan"
        let node = URIProtocolParsers.parseNode(from: uri)
        XCTAssertNotNil(node)
        XCTAssertEqual(node?.protocol, .trojan)
        XCTAssertEqual(node?.password, "secretpass")
        XCTAssertEqual(node?.tls?.insecure, true)
        XCTAssertEqual(node?.tls?.alpn, ["h2", "http/1.1"])
    }

    func testParseShadowsocksSIP002AndLegacy() {
        let userInfo = Data("aes-256-gcm:my-secret".utf8).base64EncodedString()
        let sip002 = "ss://\(userInfo)@ss1.example.com:8388#SS%20SIP002"
        let node1 = URIProtocolParsers.parseNode(from: sip002)
        XCTAssertEqual(node1?.protocol, .shadowsocks)
        XCTAssertEqual(node1?.method, "aes-256-gcm")
        XCTAssertEqual(node1?.password, "my-secret")
        XCTAssertEqual(node1?.port, 8388)
        XCTAssertEqual(node1?.name, "SS SIP002")

        let legacyPayload = Data("chacha20-ietf-poly1305:legacy-pass@ss2.example.com:9000".utf8).base64EncodedString()
        let node2 = URIProtocolParsers.parseNode(from: "ss://\(legacyPayload)#Legacy")
        XCTAssertEqual(node2?.protocol, .shadowsocks)
        XCTAssertEqual(node2?.method, "chacha20-ietf-poly1305")
        XCTAssertEqual(node2?.password, "legacy-pass")
        XCTAssertEqual(node2?.server, "ss2.example.com")
        XCTAssertEqual(node2?.port, 9000)
    }

    func testParseHysteria2URI() {
        let uri = "hy2://hy2pass@hy.example.com:8443?sni=hy.example.com&obfs=salamander&obfs-password=obfspass&upmbps=100&downmbps=300&insecure=1#HK%20HY2"
        let node = URIProtocolParsers.parseNode(from: uri)
        XCTAssertNotNil(node)
        XCTAssertEqual(node?.protocol, .hysteria2)
        XCTAssertEqual(node?.obfsType, "salamander")
        XCTAssertEqual(node?.obfsPassword, "obfspass")
        XCTAssertEqual(node?.upMbps, 100)
        XCTAssertEqual(node?.downMbps, 300)
        XCTAssertEqual(node?.tls?.insecure, true)
    }

    func testParseWireGuardConfAndURI() {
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
        XCTAssertEqual(wgNodes[0].server, "wg.example.com")
        XCTAssertEqual(wgNodes[0].port, 51820)
        XCTAssertEqual(wgNodes[0].localAddresses, ["10.7.0.2/32", "fd00::2/128"])
    }

    func testParseBase64SubscriptionList() throws {
        let list = [
            "trojan://pass1@a.example.com:443?sni=a.example.com#NodeA",
            "ss://\(Data("aes-128-gcm:pass2".utf8).base64EncodedString())@b.example.com:8388#NodeB",
        ].joined(separator: "\n")
        let encoded = Data(list.utf8).base64EncodedString()
        let result = try SubscriptionParser.parse(rawPayload: encoded)
        XCTAssertEqual(result.format, .uriList)
        XCTAssertEqual(result.nodes.count, 2)
    }

    func testParseClashYAMLSubscription() throws {
        let yaml = """
        proxies:
          - name: "SG VLESS"
            type: vless
            server: sg.example.com
            port: 443
            uuid: 11111111-2222-3333-4444-555555555555
            tls: true
            servername: www.cloudflare.com
            flow: xtls-rprx-vision
            client-fingerprint: chrome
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
        let result = try SubscriptionParser.parse(rawPayload: yaml)
        XCTAssertEqual(result.format, .clashYAML)
        XCTAssertEqual(result.nodes.count, 3)
        XCTAssertEqual(result.nodes[0].protocol, .vless)
        XCTAssertEqual(result.nodes[1].protocol, .hysteria2)
        XCTAssertEqual(result.nodes[2].protocol, .wireguard)
    }

    func testSubscriptionHeaderParser() {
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

    func testSingBoxConfigGeneratorV14Schema() throws {
        let nodes = [
            VPNNode(
                name: "Node1",
                protocol: .vless,
                server: "v.example.com",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                flow: "xtls-rprx-vision",
                tls: VPNTLSConfig(enabled: true, serverName: "www.apple.com", fingerprint: "chrome", realityPublicKey: "pbk123", realityShortId: "ab12")
            ),
            VPNNode(
                name: "WG1",
                protocol: .wireguard,
                server: "wg.example.com",
                port: 51820,
                privateKey: "cHJpdmF0ZS1rZXktdGVzdC0wMDAwMDAwMDAwMDAwMDA=",
                publicKey: "cHVibGljLWtleS10ZXN0LTAwMDAwMDAwMDAwMDAwMDAw=",
                localAddresses: ["10.0.0.2/32"],
                mtu: 1420
            ),
        ]

        for mode in RoutingMode.allCases {
            var settings = VPNSettings()
            settings.routingMode = mode
            let configString = try SingBoxConfigGenerator.generate(nodes: nodes, activeNodeID: nodes[0].id, settings: settings)
            let data = try XCTUnwrap(configString.data(using: .utf8))
            let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])

            // Ensure no removed <= 1.12 fields
            XCTAssertFalse(configString.contains("\"inet4_address\""))
            XCTAssertFalse(configString.contains("\"fakeip\""))
            XCTAssertFalse(configString.contains("\"dns-out\""))

            let endpoints = try XCTUnwrap(json["endpoints"] as? [[String: Any]])
            XCTAssertEqual(endpoints.count, 1)
            XCTAssertEqual(endpoints[0]["type"] as? String, "wireguard")

            let route = try XCTUnwrap(json["route"] as? [String: Any])
            XCTAssertEqual(route["default_domain_resolver"] as? String, "local")

            let experimental = try XCTUnwrap(json["experimental"] as? [String: Any])
            let clashAPI = try XCTUnwrap(experimental["clash_api"] as? [String: Any])
            XCTAssertEqual(clashAPI["default_mode"] as? String, mode.rawValue)

            // Verify upgraded defaults: local DNS and mixed TUN stack
            let dns = try XCTUnwrap(json["dns"] as? [String: Any])
            let servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
            let localServer = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "local" }))
            XCTAssertEqual(localServer["type"] as? String, "local")

            let inbounds = try XCTUnwrap(json["inbounds"] as? [[String: Any]])
            XCTAssertEqual(inbounds[0]["stack"] as? String, "mixed")
        }
    }

    func testBuildURIRoundTrip() {
        let nodes = [
            VPNNode(
                name: "SG VLESS",
                protocol: .vless,
                server: "v.example.com",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                flow: "xtls-rprx-vision",
                tls: VPNTLSConfig(enabled: true, serverName: "www.apple.com", fingerprint: "chrome", realityPublicKey: "pbk123", realityShortId: "ab12")
            ),
            VPNNode(
                name: "US Trojan",
                protocol: .trojan,
                server: "tr.example.com",
                port: 443,
                password: "secret",
                tls: VPNTLSConfig(enabled: true, serverName: "tr.example.com", insecure: true)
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
                tls: VPNTLSConfig(enabled: true, serverName: "hy.example.com", insecure: true)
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
        ]

        for node in nodes {
            let uri = SingBoxConfigGenerator.buildURI(for: node)
            let parsed = URIProtocolParsers.parseNode(from: uri)
            XCTAssertNotNil(parsed, "Failed round-trip for \(node.protocol.rawValue): \(uri)")
            XCTAssertEqual(parsed?.protocol, node.protocol)
            XCTAssertEqual(parsed?.server, node.server)
            XCTAssertEqual(parsed?.port, node.port)
        }
    }

    func testSharedContainerStoreErrorPersistence() {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenzcore-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = SharedContainerStore(overrideBaseDirectory: tempDir)
        XCTAssertNil(store.loadLastTunnelError())
        XCTAssertTrue(store.usesLoopbackIPC)

        store.saveLastTunnelError("Tunnel startup failed")
        let loaded = store.loadLastTunnelError()
        XCTAssertNotNil(loaded)
        XCTAssertTrue(loaded?.contains("Tunnel startup failed") == true)

        store.clearLastTunnelError()
        XCTAssertNil(store.loadLastTunnelError())
    }

    func testUnencodedFragmentURIParsing() {
        let vless = "vless://11111111-2222-3333-4444-555555555555@sg.example.com:443?security=reality&pbk=abcDEF&type=tcp#🇸🇬 SG Fast | Node [1]"
        let vNode = URIProtocolParsers.parseNode(from: vless)
        XCTAssertNotNil(vNode)
        XCTAssertEqual(vNode?.name, "🇸🇬 SG Fast | Node [1]")

        let trojan = "trojan://pass@us.example.com:443?sni=us.example.com#🇺🇸 US Node | VIP"
        let tNode = URIProtocolParsers.parseNode(from: trojan)
        XCTAssertNotNil(tNode)
        XCTAssertEqual(tNode?.name, "🇺🇸 US Node | VIP")

        let hy2 = "hy2://pass@hk.example.com:8443?sni=hk.example.com#🇭🇰 HK Turbo [UDP]"
        let hNode = URIProtocolParsers.parseNode(from: hy2)
        XCTAssertNotNil(hNode)
        XCTAssertEqual(hNode?.name, "🇭🇰 HK Turbo [UDP]")
    }

    func testRealityAutoUTLSAndWireGuardCIDRAndDNSStrategy() throws {
        let nodes = [
            VPNNode(
                name: "RealityNoFP",
                protocol: .vless,
                server: "r.example.com",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                tls: VPNTLSConfig(enabled: true, serverName: "www.apple.com", realityPublicKey: "pbk123")
            ),
            VPNNode(
                name: "WGBare",
                protocol: .wireguard,
                server: "wg.example.com",
                port: 51820,
                privateKey: "priv",
                publicKey: "pub",
                localAddresses: ["10.0.0.2", "fd00::2"],
                allowedIPs: ["0.0.0.0/0", "::/0"]
            ),
        ]

        var settingsV4 = VPNSettings()
        settingsV4.enableIPv6 = false
        let jsonV4Str = try SingBoxConfigGenerator.generate(nodes: nodes, activeNodeID: nodes[0].id, settings: settingsV4)
        XCTAssertFalse(jsonV4Str.contains("independent_cache"))
        let jsonV4 = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonV4Str.utf8)) as? [String: Any])

        let dnsV4 = try XCTUnwrap(jsonV4["dns"] as? [String: Any])
        XCTAssertEqual(dnsV4["strategy"] as? String, "ipv4_only")

        let experimental = try XCTUnwrap(jsonV4["experimental"] as? [String: Any])
        let cacheFile = try XCTUnwrap(experimental["cache_file"] as? [String: Any])
        XCTAssertEqual(cacheFile["store_dns"] as? Bool, true)

        let outbounds = try XCTUnwrap(jsonV4["outbounds"] as? [[String: Any]])
        let tls = try XCTUnwrap(outbounds[0]["tls"] as? [String: Any])
        let utls = try XCTUnwrap(tls["utls"] as? [String: Any])
        XCTAssertEqual(utls["enabled"] as? Bool, true)
        XCTAssertEqual(utls["fingerprint"] as? String, "chrome")

        let endpoints = try XCTUnwrap(jsonV4["endpoints"] as? [[String: Any]])
        XCTAssertEqual(endpoints[0]["address"] as? [String], ["10.0.0.2/32", "fd00::2/128"])

        var settingsV6 = VPNSettings()
        settingsV6.enableIPv6 = true
        let jsonV6Str = try SingBoxConfigGenerator.generate(nodes: nodes, activeNodeID: nodes[0].id, settings: settingsV6)
        let jsonV6 = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonV6Str.utf8)) as? [String: Any])
        let dnsV6 = try XCTUnwrap(jsonV6["dns"] as? [String: Any])
        XCTAssertEqual(dnsV6["strategy"] as? String, "prefer_ipv4")

        // Secret redaction check
        let redacted = SingBoxConfigGenerator.redactSecrets(in: jsonV4Str)
        XCTAssertFalse(redacted.contains("11111111-2222-3333-4444-555555555555"))
        XCTAssertFalse(redacted.contains("pbk123"))
        XCTAssertTrue(redacted.contains("••••••••"))
    }

    func testRandomIPCSecretAndBackwardCompatibleSettings() throws {
        let s1 = SharedContainerStore.generateRandomSecret()
        let s2 = SharedContainerStore.generateRandomSecret()
        XCTAssertEqual(s1.count, 64)
        XCTAssertNotEqual(s1, s2)

        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenzcore-sec-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let store = SharedContainerStore(overrideBaseDirectory: tempDir)
        let persisted1 = store.loadOrCreateIPCSecret()
        let persisted2 = store.loadOrCreateIPCSecret()
        XCTAssertEqual(persisted1, persisted2)
        XCTAssertEqual(persisted1.count, 64)

        // Old v1.1 settings JSON without killSwitchEnabled must decode cleanly
        let legacyJSON = #"{"routingMode":"global","bypassLAN":true,"tunStack":"mixed","directDNS":"local"}"#
        let decoded = try JSONDecoder().decode(VPNSettings.self, from: Data(legacyJSON.utf8))
        XCTAssertEqual(decoded.routingMode, .global)
        XCTAssertEqual(decoded.killSwitchEnabled, false)
    }

    func testEmbeddedIPExtractionAndBootstrapHosts() throws {
        XCTAssertEqual(SingBoxConfigGenerator.extractEmbeddedIP(from: "172-64-151-167.sslip.io"), "172.64.151.167")
        XCTAssertEqual(SingBoxConfigGenerator.extractEmbeddedIP(from: "proxy-104-16-132-229.nip.io"), "104.16.132.229")
        XCTAssertEqual(SingBoxConfigGenerator.extractEmbeddedIP(from: "sub.172.64.151.167.xip.io"), "172.64.151.167")
        XCTAssertNil(SingBoxConfigGenerator.extractEmbeddedIP(from: "999-1-2-3.sslip.io"))
        XCTAssertNil(SingBoxConfigGenerator.extractEmbeddedIP(from: "example.com"))

        let nodes = [
            VPNNode(
                name: "SSLIP",
                protocol: .vless,
                server: "172-64-151-167.sslip.io",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555"
            ),
            VPNNode(
                name: "PreResolved",
                protocol: .trojan,
                server: "edge.example.com",
                port: 443,
                password: "secret"
            ),
        ]

        var settingsV4 = VPNSettings()
        settingsV4.enableIPv6 = false
        let jsonStr = try SingBoxConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: nodes[0].id,
            settings: settingsV4,
            preResolvedHosts: ["edge.example.com": ["2001:db8::1", "198.51.100.20"]]
        )
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])
        let dns = try XCTUnwrap(json["dns"] as? [String: Any])
        let servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let hostsServer = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "bootstrap-hosts" }))
        XCTAssertEqual(hostsServer["type"] as? String, "hosts")
        let predefined = try XCTUnwrap(hostsServer["predefined"] as? [String: [String]])
        XCTAssertEqual(predefined["172-64-151-167.sslip.io"], ["172.64.151.167"])
        XCTAssertEqual(predefined["edge.example.com"], ["198.51.100.20"])

        let outbounds = try XCTUnwrap(json["outbounds"] as? [[String: Any]])
        XCTAssertEqual(outbounds[0]["domain_resolver"] as? String, "bootstrap-hosts")
        XCTAssertEqual(outbounds[1]["domain_resolver"] as? String, "bootstrap-hosts")
    }

    func testXrayStyleVLESSWebSocketEarlyDataAndSNIFallback() throws {
        let uri = "vless://11111111-2222-3333-4444-555555555555@172-64-151-167.sslip.io:443?security=tls&type=ws&host=cdn.example.com&fp=randomized&path=%2F%3Fed%3D2048#SG%20WS"
        let node = try XCTUnwrap(URIProtocolParsers.parseNode(from: uri))
        XCTAssertEqual(node.tls?.serverName, "cdn.example.com")
        XCTAssertEqual(node.transport?.type, .ws)
        XCTAssertEqual(node.transport?.path, "/")
        XCTAssertEqual(node.transport?.maxEarlyData, 2048)
        XCTAssertEqual(node.transport?.earlyDataHeaderName, "Sec-WebSocket-Protocol")
        XCTAssertNil(node.singBoxCompatibilityWarning)

        // Ensure legacy stored nodes with raw ?ed=2048 inside path still normalize cleanly on generate
        let legacyNode = VPNNode(
            name: "LegacyWS",
            protocol: .vless,
            server: "172-64-151-167.sslip.io",
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555",
            transport: VPNTransportConfig(type: .ws, path: "/ws?foo=1&ed=2560", host: nil),
            tls: VPNTLSConfig(enabled: true, serverName: "cdn.example.com", fingerprint: "randomizednoalpn")
        )
        let jsonStr = try SingBoxConfigGenerator.generate(nodes: [legacyNode], activeNodeID: legacyNode.id, settings: VPNSettings())
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])
        let outbounds = try XCTUnwrap(json["outbounds"] as? [[String: Any]])
        let transport = try XCTUnwrap(outbounds[0]["transport"] as? [String: Any])
        XCTAssertEqual(transport["path"] as? String, "/ws?foo=1")
        XCTAssertEqual(transport["max_early_data"] as? Int, 2560)
        XCTAssertEqual(transport["early_data_header_name"] as? String, "Sec-WebSocket-Protocol")
        let headers = try XCTUnwrap(transport["headers"] as? [String: String])
        XCTAssertEqual(headers["Host"], "cdn.example.com")
        let tls = try XCTUnwrap(outbounds[0]["tls"] as? [String: Any])
        let utls = try XCTUnwrap(tls["utls"] as? [String: Any])
        XCTAssertEqual(utls["fingerprint"] as? String, "randomized")

        // headerType=http TCP camouflage
        let httpURI = "vless://11111111-2222-3333-4444-555555555555@example.com:80?type=tcp&headerType=http&host=bug.example.com#HTTP"
        let httpNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: httpURI))
        XCTAssertEqual(httpNode.transport?.type, .http)
        XCTAssertEqual(httpNode.transport?.host, "bug.example.com")

        // xhttp warning detection
        let xhttpURI = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&type=xhttp&pbk=abc#XHTTP"
        let xhttpNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: xhttpURI))
        XCTAssertNotNil(xhttpNode.singBoxCompatibilityWarning)
    }

    func testANSIStrippingAndLegacyTransportDecoding() throws {
        let raw = "[36mINFO[0m[0031] [[38;5;109m2386583901[0m 0ms] inbound/tun[tun-in]: inbound DNS packet from 172.19.0.1:50389"
        XCTAssertEqual(
            SingBoxConfigGenerator.stripANSICodes(raw),
            "INFO[0031] [2386583901 0ms] inbound/tun[tun-in]: inbound DNS packet from 172.19.0.1:50389"
        )

        let escRaw = "\u{001B}[31mERROR\u{001B}[0m[0038] dns: exchange failed"
        XCTAssertEqual(
            SingBoxConfigGenerator.stripANSICodes(escRaw),
            "ERROR[0038] dns: exchange failed"
        )

        let legacyTransportJSON = #"{"type":"ws","path":"/","host":"cdn.example.com"}"#
        let decoded = try JSONDecoder().decode(VPNTransportConfig.self, from: Data(legacyTransportJSON.utf8))
        XCTAssertEqual(decoded.type, .ws)
        XCTAssertNil(decoded.maxEarlyData)
        XCTAssertNil(decoded.earlyDataHeaderName)
    }

    func testNewProtocolsURIClashSingBoxAndRoundTrip() throws {
        // TUIC v5 URI
        let tuicURI = "tuic://11111111-2222-3333-4444-555555555555:tuicpass@tuic.example.com:8443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3&sni=tuic.example.com&zero_rtt_handshake=1&heartbeat=10s#TUIC%20Node"
        let tuic = try XCTUnwrap(URIProtocolParsers.parseNode(from: tuicURI))
        XCTAssertEqual(tuic.protocol, .tuic)
        XCTAssertEqual(tuic.uuid, "11111111-2222-3333-4444-555555555555")
        XCTAssertEqual(tuic.password, "tuicpass")
        XCTAssertEqual(tuic.congestionControl, "bbr")
        XCTAssertEqual(tuic.udpRelayMode, "quic")
        XCTAssertEqual(tuic.zeroRTTHandshake, true)
        XCTAssertEqual(tuic.heartbeat, "10s")

        // AnyTLS URI
        let anytlsURI = "anytls://anypass@any.example.com:443?sni=any.example.com&fp=chrome&min_idle_session=2#AnyTLS%20Node"
        let anytls = try XCTUnwrap(URIProtocolParsers.parseNode(from: anytlsURI))
        XCTAssertEqual(anytls.protocol, .anytls)
        XCTAssertEqual(anytls.password, "anypass")
        XCTAssertEqual(anytls.minIdleSession, 2)
        XCTAssertEqual(anytls.tls?.fingerprint, "chrome")

        // ShadowTLS URI
        let stlsURI = "shadowtls://stlpass@stls.example.com:443?version=3&sni=www.bing.com&fp=safari#ShadowTLS%20Node"
        let stls = try XCTUnwrap(URIProtocolParsers.parseNode(from: stlsURI))
        XCTAssertEqual(stls.protocol, .shadowtls)
        XCTAssertEqual(stls.shadowTLSVersion, 3)
        XCTAssertEqual(stls.password, "stlpass")
        XCTAssertEqual(stls.tls?.serverName, "www.bing.com")

        // SOCKS5 URI
        let socksURI = "socks5://alice:bob@socks.example.com:1080#My%20SOCKS"
        let socks = try XCTUnwrap(URIProtocolParsers.parseNode(from: socksURI))
        XCTAssertEqual(socks.protocol, .socks)
        XCTAssertEqual(socks.username, "alice")
        XCTAssertEqual(socks.password, "bob")
        XCTAssertEqual(socks.port, 1080)

        // HTTP proxy URI (with credentials) & bare subscription URL rejection
        let httpURI = "https://user:pass@proxy.example.com:8443#HTTP%20Exit"
        let http = try XCTUnwrap(URIProtocolParsers.parseNode(from: httpURI))
        XCTAssertEqual(http.protocol, .http)
        XCTAssertEqual(http.username, "user")
        XCTAssertEqual(http.tls?.enabled, true)
        XCTAssertNil(URIProtocolParsers.parseNode(from: "https://example.com/sub?token=abc"))

        // buildURI round-trip (clear originalURI to test reconstruction)
        for original in [tuic, anytls, stls, socks, http] {
            var copy = original
            copy.originalURI = nil
            let built = SingBoxConfigGenerator.buildURI(for: copy)
            let reparsed = URIProtocolParsers.parseNode(from: built)
            XCTAssertNotNil(reparsed, "Round-trip failed for \(original.protocol.rawValue): \(built)")
            XCTAssertEqual(reparsed?.protocol, original.protocol)
            XCTAssertEqual(reparsed?.server, original.server)
            XCTAssertEqual(reparsed?.port, original.port)
        }

        // Clash YAML new protocols
        let yaml = """
        proxies:
          - name: "CL TUIC"
            type: tuic
            server: t.example.com
            port: 443
            uuid: 11111111-2222-3333-4444-555555555555
            password: pw
          - name: "CL AnyTLS"
            type: anytls
            server: a.example.com
            port: 443
            password: pw
          - name: "CL ShadowTLS"
            type: shadowtls
            server: s.example.com
            port: 443
            version: 3
            password: pw
          - name: "CL SOCKS"
            type: socks5
            server: k.example.com
            port: 1080
          - name: "CL HTTP"
            type: http
            server: h.example.com
            port: 8080
        """
        let clashRes = try SubscriptionParser.parse(rawPayload: yaml)
        XCTAssertEqual(clashRes.nodes.map(\.protocol), [.tuic, .anytls, .shadowtls, .socks, .http])
    }

    func testProxyChainingDetourCycleGuardAndOutboundTagMap() throws {
        let entryID = UUID()
        let exitID = UUID()
        let cycleAID = UUID()
        let cycleBID = UUID()

        let entry = VPNNode(
            id: entryID,
            name: "Entry Node",
            protocol: .shadowtls,
            server: "entry.example.com",
            port: 443,
            password: "pw",
            shadowTLSVersion: 3
        )
        let exit = VPNNode(
            id: exitID,
            name: "Exit Node",
            protocol: .socks,
            server: "exit.example.com",
            port: 1080,
            detourNodeID: entryID
        )
        let cycleA = VPNNode(
            id: cycleAID,
            name: "Cycle A",
            protocol: .trojan,
            server: "a.example.com",
            port: 443,
            password: "p",
            detourNodeID: cycleBID
        )
        let cycleB = VPNNode(
            id: cycleBID,
            name: "Cycle B",
            protocol: .trojan,
            server: "b.example.com",
            port: 443,
            password: "p",
            detourNodeID: cycleAID
        )

        let nodes = [entry, exit, cycleA, cycleB]
        let tagMap = SingBoxConfigGenerator.outboundTagMap(for: nodes)
        let jsonStr = try SingBoxConfigGenerator.generate(nodes: nodes, activeNodeID: exitID, settings: VPNSettings())
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])
        let outbounds = try XCTUnwrap(json["outbounds"] as? [[String: Any]])

        let exitOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == tagMap[exitID] }))
        XCTAssertEqual(exitOB["detour"] as? String, tagMap[entryID])
        XCTAssertNil(exitOB["domain_resolver"])

        let cycleAOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == tagMap[cycleAID] }))
        let cycleBOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == tagMap[cycleBID] }))
        XCTAssertNil(cycleAOB["detour"])
        XCTAssertNil(cycleBOB["detour"])

        // Ensure SubscriptionParser resolves sing-box JSON detour tags in 2nd pass
        let parsed = try SubscriptionParser.parse(rawPayload: jsonStr)
        let parsedEntry = try XCTUnwrap(parsed.nodes.first(where: { $0.name == "Entry Node" }))
        let parsedExit = try XCTUnwrap(parsed.nodes.first(where: { $0.name == "Exit Node" }))
        XCTAssertEqual(parsedExit.detourNodeID, parsedEntry.id)
    }

    func testSmartRoutingRemoteRuleSetsCustomRulesAndDNS() throws {
        let node = VPNNode(
            name: "SG",
            protocol: .vless,
            server: "sg.example.com",
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555"
        )
        var settings = VPNSettings()
        settings.adBlockEnabled = true
        settings.blockQUIC = true
        settings.regionalBypass = .cn
        settings.urlTestIntervalSeconds = 120
        settings.urlTestToleranceMs = 80
        settings.customRules = [
            CustomRoutingRule(matchType: .domain, value: "bank.local", action: .direct, enabled: true),
            CustomRoutingRule(matchType: .domainKeyword, value: "tracker", action: .block, enabled: true),
            CustomRoutingRule(matchType: .ipCIDR, value: "203.0.113.5", action: .proxy, enabled: true),
            CustomRoutingRule(matchType: .domainSuffix, value: "disabled.example", action: .block, enabled: false),
        ]

        let jsonStr = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: settings)
        XCTAssertFalse(jsonStr.contains("\"download_detour\""))
        XCTAssertFalse(jsonStr.contains("\"type\" : \"block\""))

        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])
        let outbounds = try XCTUnwrap(json["outbounds"] as? [[String: Any]])
        let auto = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "auto" }))
        XCTAssertEqual(auto["interval"] as? String, "120s")
        XCTAssertEqual(auto["tolerance"] as? Int, 80)

        let route = try XCTUnwrap(json["route"] as? [String: Any])
        let ruleSets = try XCTUnwrap(route["rule_set"] as? [[String: Any]])
        let rsTags = Set(ruleSets.compactMap { $0["tag"] as? String })
        XCTAssertEqual(rsTags, ["geosite-ads", "geoip-cn", "geosite-cn"])

        let routeRules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        XCTAssertTrue(routeRules.contains(where: { $0["protocol"] as? String == "quic" && $0["action"] as? String == "reject" }))
        XCTAssertTrue(routeRules.contains(where: { ($0["rule_set"] as? [String]) == ["geosite-ads"] && $0["action"] as? String == "reject" }))
        XCTAssertTrue(routeRules.contains(where: { ($0["ip_cidr"] as? [String]) == ["203.0.113.5/32"] && $0["outbound"] as? String == "proxy" }))
        XCTAssertFalse(jsonStr.contains("disabled.example"))

        let dns = try XCTUnwrap(json["dns"] as? [String: Any])
        let dnsRules = try XCTUnwrap(dns["rules"] as? [[String: Any]])
        XCTAssertFalse(dnsRules.contains(where: { $0["ip_cidr"] != nil }))
        XCTAssertTrue(dnsRules.contains(where: { ($0["rule_set"] as? [String]) == ["geosite-ads"] && $0["action"] as? String == "reject" }))
        XCTAssertTrue(dnsRules.contains(where: { ($0["rule_set"] as? [String]) == ["geosite-cn"] && $0["server"] as? String == "local" }))
    }

    func testLegacyV12DecodingAndBackupCryptoAndWidgetStatus() throws {
        // Legacy v1.2 VPNSettings JSON without v1.3 fields
        let legacySettingsJSON = #"{"routingMode":"rule","bypassLAN":true,"tunStack":"mixed","directDNS":"local","urlTestURL":"https://www.gstatic.com/generate_204"}"#
        let decodedSettings = try JSONDecoder().decode(VPNSettings.self, from: Data(legacySettingsJSON.utf8))
        XCTAssertEqual(decodedSettings.urlTestIntervalSeconds, 300)
        XCTAssertEqual(decodedSettings.urlTestToleranceMs, 50)
        XCTAssertEqual(decodedSettings.autoFailoverEnabled, true)
        XCTAssertEqual(decodedSettings.failoverThreshold, 3)
        XCTAssertEqual(decodedSettings.usageAlertsEnabled, true)
        XCTAssertEqual(decodedSettings.liveActivityEnabled, true)
        XCTAssertEqual(decodedSettings.adBlockEnabled, false)
        XCTAssertEqual(decodedSettings.regionalBypass, .none)
        XCTAssertEqual(decodedSettings.onDemandPolicy, .always)
        XCTAssertEqual(decodedSettings.appLockEnabled, false)

        // Legacy v1.2 VPNNode JSON without v1.3 optional fields
        let legacyNodeJSON = #"{"id":"11111111-1111-1111-1111-111111111111","name":"Old","protocol":"trojan","server":"old.example.com","port":443,"password":"secret"}"#
        let decodedNode = try JSONDecoder().decode(VPNNode.self, from: Data(legacyNodeJSON.utf8))
        XCTAssertEqual(decodedNode.name, "Old")
        XCTAssertNil(decodedNode.detourNodeID)
        XCTAssertNil(decodedNode.shadowTLSVersion)

        // BackupCrypto round-trip + wrong password + tampered payload
        let state = PersistedAppState(
            subscriptions: [SubscriptionProfile(name: "Main", nodes: [decodedNode])],
            activeNodeID: decodedNode.id,
            settings: VPNSettings(adBlockEnabled: true, regionalBypass: .kh)
        )
        let encrypted = try BackupCrypto.encrypt(state: state, password: "correct-horse-battery")
        let decrypted = try BackupCrypto.decrypt(data: encrypted, password: "correct-horse-battery")
        XCTAssertEqual(decrypted.subscriptions.first?.name, "Main")
        XCTAssertEqual(decrypted.settings.adBlockEnabled, true)
        XCTAssertEqual(decrypted.settings.regionalBypass, .kh)

        XCTAssertThrowsError(try BackupCrypto.decrypt(data: encrypted, password: "wrong-password"))
        XCTAssertThrowsError(try BackupCrypto.encrypt(state: state, password: "123"))

        var tampered = encrypted
        tampered[tampered.count - 4] ^= 0xFF
        XCTAssertThrowsError(try BackupCrypto.decrypt(data: tampered, password: "correct-horse-battery"))

        // WidgetVPNStatus persistence
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenzcore-widget-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let store = SharedContainerStore(overrideBaseDirectory: tempDir)
        let status = WidgetVPNStatus(
            isConnected: true,
            statusText: "Connected",
            activeServerName: "SG Node",
            activeProtocol: "VLESS",
            routingMode: .rule,
            quotaSummary: "10 GB / 100 GB"
        )
        store.saveWidgetStatus(status)
        let loaded = store.loadWidgetStatus()
        XCTAssertEqual(loaded?.isConnected, true)
        XCTAssertEqual(loaded?.activeServerName, "SG Node")
        XCTAssertEqual(loaded?.quotaSummary, "10 GB / 100 GB")
    }

    func testV131ValidationAndCycleGuards() throws {
        // CIDR validation
        XCTAssertEqual(SingBoxConfigGenerator.validatedCIDR("1.2.3.4"), "1.2.3.4/32")
        XCTAssertEqual(SingBoxConfigGenerator.validatedCIDR("10.0.0.0/24"), "10.0.0.0/24")
        XCTAssertEqual(SingBoxConfigGenerator.validatedCIDR("2001:db8::1"), "2001:db8::1/128")
        XCTAssertEqual(SingBoxConfigGenerator.validatedCIDR("2001:db8::/32"), "2001:db8::/32")
        XCTAssertNil(SingBoxConfigGenerator.validatedCIDR("not-an-ip"))
        XCTAssertNil(SingBoxConfigGenerator.validatedCIDR("1.2.3.4/33"))
        XCTAssertNil(SingBoxConfigGenerator.validatedCIDR("2001:db8::1/129"))
        XCTAssertNil(SingBoxConfigGenerator.validatedCIDR(""))

        // HTTP URL validation
        XCTAssertEqual(
            SingBoxConfigGenerator.validatedHTTPURL("https://cp.cloudflare.com/generate_204"),
            "https://cp.cloudflare.com/generate_204"
        )
        XCTAssertEqual(
            SingBoxConfigGenerator.validatedHTTPURL("not a url"),
            "https://www.gstatic.com/generate_204"
        )
        XCTAssertEqual(
            SingBoxConfigGenerator.validatedHTTPURL("ftp://example.com"),
            "https://www.gstatic.com/generate_204"
        )

        // Go duration normalization
        XCTAssertEqual(SingBoxConfigGenerator.normalizeGoDuration("30"), "30s")
        XCTAssertEqual(SingBoxConfigGenerator.normalizeGoDuration("1m30s"), "1m30s")
        XCTAssertNil(SingBoxConfigGenerator.normalizeGoDuration("bad"))

        // Generated config skips malformed ipCIDR, falls back invalid urlTestURL, and normalizes durations
        let tuicNode = VPNNode(
            name: "TUIC",
            protocol: .tuic,
            server: "tuic.example.com",
            port: 8443,
            uuid: "11111111-2222-3333-4444-555555555555",
            password: "pw",
            heartbeat: "15"
        )
        let anytlsNode = VPNNode(
            name: "AnyTLS",
            protocol: .anytls,
            server: "any.example.com",
            port: 443,
            password: "pw",
            idleSessionCheckInterval: "invalid",
            idleSessionTimeout: "30s"
        )
        var settings = VPNSettings()
        settings.urlTestURL = "not a url"
        settings.customRules = [
            CustomRoutingRule(matchType: .ipCIDR, value: "bad-cidr", action: .block, enabled: true),
            CustomRoutingRule(matchType: .ipCIDR, value: "198.51.100.1", action: .direct, enabled: true),
        ]
        let jsonStr = try SingBoxConfigGenerator.generate(nodes: [tuicNode, anytlsNode], activeNodeID: tuicNode.id, settings: settings)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])

        let outbounds = try XCTUnwrap(json["outbounds"] as? [[String: Any]])
        let auto = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "auto" }))
        XCTAssertEqual(auto["url"] as? String, "https://www.gstatic.com/generate_204")

        let tuicOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "TUIC" }))
        XCTAssertEqual(tuicOB["heartbeat"] as? String, "15s")

        let anytlsOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "AnyTLS" }))
        XCTAssertNil(anytlsOB["idle_session_check_interval"])
        XCTAssertEqual(anytlsOB["idle_session_timeout"] as? String, "30s")

        let route = try XCTUnwrap(json["route"] as? [String: Any])
        let rules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        XCTAssertFalse(jsonStr.contains("bad-cidr"))
        XCTAssertTrue(rules.contains(where: { ($0["ip_cidr"] as? [String]) == ["198.51.100.1/32"] && $0["outbound"] as? String == "direct" }))

        // Detour cycle guard
        let a = UUID(), b = UUID(), c = UUID(), d = UUID()
        let chainNodes = [
            VPNNode(id: a, name: "A", protocol: .trojan, server: "a.example.com", port: 443, password: "p", detourNodeID: b),
            VPNNode(id: b, name: "B", protocol: .trojan, server: "b.example.com", port: 443, password: "p", detourNodeID: c),
            VPNNode(id: c, name: "C", protocol: .trojan, server: "c.example.com", port: 443, password: "p"),
            VPNNode(id: d, name: "D", protocol: .trojan, server: "d.example.com", port: 443, password: "p"),
        ]
        XCTAssertTrue(SingBoxConfigGenerator.wouldCreateDetourCycle(nodeID: a, proposedDetourID: a, in: chainNodes))
        XCTAssertTrue(SingBoxConfigGenerator.wouldCreateDetourCycle(nodeID: b, proposedDetourID: a, in: chainNodes))
        XCTAssertTrue(SingBoxConfigGenerator.wouldCreateDetourCycle(nodeID: c, proposedDetourID: a, in: chainNodes))
        XCTAssertFalse(SingBoxConfigGenerator.wouldCreateDetourCycle(nodeID: d, proposedDetourID: a, in: chainNodes))
    }

    func testV140UnifiedSpeedTuningSchemaGuardsAndLegacyDecoding() throws {
        // 1. Defaults & legacy cross-branch decoding
        let defaults = VPNSettings()
        XCTAssertEqual(defaults.tunMTU, 1400)
        XCTAssertTrue(defaults.blockQUIC)
        XCTAssertFalse(defaults.enableFakeIP)
        XCTAssertFalse(defaults.enableTCPFastOpen)
        XCTAssertFalse(defaults.enableMultiplex)

        let legacyJSON = Data("""
        {"blockAds": true, "trustedSSIDs": ["HomeWiFi", "Office"]}
        """.utf8)
        let decodedLegacy = try JSONDecoder().decode(VPNSettings.self, from: legacyJSON)
        XCTAssertTrue(decodedLegacy.adBlockEnabled)
        XCTAssertEqual(decodedLegacy.trustedWiFiSSIDs, ["HomeWiFi", "Office"])
        XCTAssertEqual(decodedLegacy.tunMTU, 1400)
        XCTAssertTrue(decodedLegacy.blockQUIC)

        // 2. Full node matrix for TFO, multiplex, udp_fragment, VLESS flow guard
        let entryID = UUID()
        let nodes: [VPNNode] = [
            VPNNode(
                id: entryID,
                name: "VLESS-Vision",
                protocol: .vless,
                server: "1.2.3.4",
                port: 443,
                uuid: "11111111-1111-1111-1111-111111111111",
                flow: "xtls-rprx-vision",
                tls: VPNTLSConfig(enabled: true, serverName: "example.com")
            ),
            VPNNode(
                name: "VLESS-WS-BadFlow",
                protocol: .vless,
                server: "1.2.3.5",
                port: 443,
                uuid: "11111111-1111-1111-1111-111111111111",
                flow: "xtls-rprx-vision",
                transport: VPNTransportConfig(type: .ws, path: "/ws", host: "cdn.example.com", maxEarlyData: 2048),
                tls: VPNTLSConfig(enabled: true, serverName: "cdn.example.com")
            ),
            VPNNode(
                name: "VLESS-Plain-BadFlow",
                protocol: .vless,
                server: "1.2.3.6",
                port: 80,
                uuid: "11111111-1111-1111-1111-111111111111",
                flow: "xtls-rprx-vision"
            ),
            VPNNode(name: "VMess", protocol: .vmess, server: "1.2.3.7", port: 443, uuid: "11111111-1111-1111-1111-111111111111"),
            VPNNode(name: "Trojan", protocol: .trojan, server: "1.2.3.8", port: 443, password: "pw", tls: VPNTLSConfig(enabled: true, serverName: "t.example.com")),
            VPNNode(name: "SS", protocol: .shadowsocks, server: "1.2.3.9", port: 8388, password: "pw", method: "aes-256-gcm"),
            VPNNode(name: "Hy2", protocol: .hysteria2, server: "1.2.3.10", port: 443, password: "pw", tls: VPNTLSConfig(enabled: true, serverName: "h.example.com")),
            VPNNode(name: "TUIC", protocol: .tuic, server: "1.2.3.11", port: 443, uuid: "11111111-1111-1111-1111-111111111111", password: "pw"),
            VPNNode(name: "AnyTLS", protocol: .anytls, server: "1.2.3.12", port: 443, password: "pw"),
            VPNNode(name: "ShadowTLS", protocol: .shadowtls, server: "1.2.3.13", port: 443, password: "pw", shadowTLSVersion: 3),
            VPNNode(name: "SOCKS", protocol: .socks, server: "1.2.3.14", port: 1080),
            VPNNode(name: "SOCKS-Detour", protocol: .socks, server: "1.2.3.15", port: 1080, detourNodeID: entryID),
            VPNNode(name: "HTTP", protocol: .http, server: "1.2.3.16", port: 8080),
        ]

        var turbo = VPNSettings(
            enableIPv6: true,
            adBlockEnabled: true,
            blockQUIC: true,
            enableFakeIP: true,
            enableTCPFastOpen: true,
            enableMultiplex: true
        )
        turbo.customBypassDomains = ["internal.local"]

        let configStr = try SingBoxConfigGenerator.generate(nodes: nodes, activeNodeID: entryID, settings: turbo)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(configStr.utf8)) as? [String: Any])

        // DNS cache, optimistic DNS, FakeIP, offline AdBlock fallback, customBypassDomains
        let dns = try XCTUnwrap(root["dns"] as? [String: Any])
        XCTAssertEqual(dns["cache_capacity"] as? Int, 4096)
        let optimistic = try XCTUnwrap(dns["optimistic"] as? [String: Any])
        XCTAssertEqual(optimistic["enabled"] as? Bool, true)
        let dnsServers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let fakeIP = try XCTUnwrap(dnsServers.first(where: { $0["tag"] as? String == "fakeip" }))
        XCTAssertEqual(fakeIP["inet4_range"] as? String, "198.18.0.0/15")
        XCTAssertEqual(fakeIP["inet6_range"] as? String, "fc00::/18")

        let dnsRules = try XCTUnwrap(dns["rules"] as? [[String: Any]])
        XCTAssertTrue(dnsRules.contains(where: { ($0["rule_set"] as? [String]) == ["geosite-ads"] && $0["action"] as? String == "reject" }))
        XCTAssertTrue(dnsRules.contains(where: { ($0["domain_suffix"] as? [String]) == AdBlockRules.domainSuffixes && $0["action"] as? String == "reject" }))
        XCTAssertTrue(dnsRules.contains(where: { ($0["domain_suffix"] as? [String]) == ["internal.local"] && $0["server"] as? String == "local" }))

        let exp = try XCTUnwrap(root["experimental"] as? [String: Any])
        let cacheFile = try XCTUnwrap(exp["cache_file"] as? [String: Any])
        XCTAssertEqual(cacheFile["store_fakeip"] as? Bool, true)

        // TUN udp_timeout, urltest idle_timeout, sniff timeout, route rule ordering
        let inbounds = try XCTUnwrap(root["inbounds"] as? [[String: Any]])
        XCTAssertEqual(inbounds.first?["udp_timeout"] as? String, "5m")

        let route = try XCTUnwrap(root["route"] as? [String: Any])
        let routeRules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        XCTAssertEqual(routeRules.first?["timeout"] as? String, "150ms")

        let directIdx = try XCTUnwrap(routeRules.firstIndex(where: { $0["clash_mode"] as? String == "direct" }))
        let quicIdx = try XCTUnwrap(routeRules.firstIndex(where: { $0["protocol"] as? String == "quic" && $0["action"] as? String == "reject" }))
        let adsRuleIdx = try XCTUnwrap(routeRules.firstIndex(where: { ($0["rule_set"] as? [String]) == ["geosite-ads"] && $0["action"] as? String == "reject" }))
        let adsOfflineIdx = try XCTUnwrap(routeRules.firstIndex(where: { ($0["domain_suffix"] as? [String]) == AdBlockRules.domainSuffixes && $0["action"] as? String == "reject" }))
        let globalIdx = try XCTUnwrap(routeRules.firstIndex(where: { $0["clash_mode"] as? String == "global" }))
        XCTAssertLessThan(directIdx, quicIdx)
        XCTAssertLessThan(quicIdx, globalIdx)
        XCTAssertLessThan(adsRuleIdx, globalIdx)
        XCTAssertLessThan(adsOfflineIdx, globalIdx)
        XCTAssertTrue(routeRules.contains(where: { ($0["domain_suffix"] as? [String]) == ["internal.local"] && $0["outbound"] as? String == "direct" }))

        let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])
        let autoOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "auto" }))
        XCTAssertEqual(autoOB["idle_timeout"] as? String, "30m")

        func outbound(_ tag: String) throws -> [String: Any] {
            try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == tag }))
        }

        // udp_fragment on all outbounds
        for tag in ["VLESS-Vision", "VLESS-WS-BadFlow", "VLESS-Plain-BadFlow", "VMess", "Trojan", "SS", "Hy2", "TUIC", "AnyTLS", "ShadowTLS", "SOCKS", "SOCKS-Detour", "HTTP"] {
            XCTAssertEqual(try outbound(tag)["udp_fragment"] as? Bool, true, "Missing udp_fragment on \(tag)")
        }

        // TFO matrix (never on AnyTLS, Hy2, TUIC, or detoured hops)
        for tag in ["VLESS-Vision", "VLESS-WS-BadFlow", "VMess", "Trojan", "SS", "ShadowTLS", "SOCKS", "HTTP"] {
            XCTAssertEqual(try outbound(tag)["tcp_fast_open"] as? Bool, true, "Missing tcp_fast_open on \(tag)")
        }
        for tag in ["AnyTLS", "Hy2", "TUIC", "SOCKS-Detour"] {
            XCTAssertNil(try outbound(tag)["tcp_fast_open"], "Unexpected tcp_fast_open on \(tag)")
        }

        // Multiplex matrix (only VLESS no-flow, VMess, Trojan, SS)
        for tag in ["VLESS-WS-BadFlow", "VLESS-Plain-BadFlow", "VMess", "Trojan", "SS"] {
            XCTAssertNotNil(try outbound(tag)["multiplex"], "Missing multiplex on \(tag)")
        }
        for tag in ["VLESS-Vision", "Hy2", "TUIC", "AnyTLS", "ShadowTLS", "SOCKS", "SOCKS-Detour", "HTTP"] {
            XCTAssertNil(try outbound(tag)["multiplex"], "Unexpected multiplex on \(tag)")
        }

        // VLESS flow stripped on WS & plain TCP with xudp default
        XCTAssertEqual(try outbound("VLESS-Vision")["flow"] as? String, "xtls-rprx-vision")
        XCTAssertNil(try outbound("VLESS-WS-BadFlow")["flow"])
        XCTAssertEqual(try outbound("VLESS-WS-BadFlow")["packet_encoding"] as? String, "xudp")
        XCTAssertNil(try outbound("VLESS-Plain-BadFlow")["flow"])
        XCTAssertEqual(try outbound("VLESS-Plain-BadFlow")["packet_encoding"] as? String, "xudp")

        // buildURI preserves ?ed=2048 on WebSocket path
        let uri = SingBoxConfigGenerator.buildURI(for: nodes[1])
        XCTAssertTrue(uri.contains("ed%3D2048") || uri.contains("ed=2048"), "Expected ?ed=2048 in URI: \(uri)")

        // FakeIP disabled when WireGuard endpoint is present
        let wgNode = VPNNode(name: "WG", protocol: .wireguard, server: "1.2.3.4", port: 51820, privateKey: "priv", publicKey: "pub")
        let wgJSON = try SingBoxConfigGenerator.generate(nodes: [wgNode], activeNodeID: wgNode.id, settings: turbo)
        let wgRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(wgJSON.utf8)) as? [String: Any])
        let wgEndpoints = try XCTUnwrap(wgRoot["endpoints"] as? [[String: Any]])
        XCTAssertEqual(wgEndpoints.first?["udp_fragment"] as? Bool, true)
        let wgDNS = try XCTUnwrap(wgRoot["dns"] as? [String: Any])
        let wgDNSServers = try XCTUnwrap(wgDNS["servers"] as? [[String: Any]])
        XCTAssertFalse(wgDNSServers.contains(where: { $0["tag"] as? String == "fakeip" }))
        let wgExp = try XCTUnwrap(wgRoot["experimental"] as? [String: Any])
        let wgCache = try XCTUnwrap(wgExp["cache_file"] as? [String: Any])
        XCTAssertEqual(wgCache["store_fakeip"] as? Bool, false)
    }

    func testV141DNSBootstrapSIP002ClashDialerProxyAndPortGuards() throws {
        let baseNode = VPNNode(name: "Node", protocol: .trojan, server: "1.2.3.4", port: 443, password: "pw", tls: VPNTLSConfig(enabled: true, serverName: "example.com"))

        // 1. Hostname directDNS gets domain_resolver: "system-bootstrap" + local system-bootstrap server
        var settings = VPNSettings()
        settings.directDNS = "https://dns.alidns.com/dns-query"
        settings.remoteDNS = "h3://dns.google/dns-query"
        let json = try SingBoxConfigGenerator.generate(nodes: [baseNode], activeNodeID: baseNode.id, settings: settings)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
        let dns = try XCTUnwrap(root["dns"] as? [String: Any])
        let servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let localDNS = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "local" }))
        XCTAssertEqual(localDNS["type"] as? String, "https")
        XCTAssertEqual(localDNS["server"] as? String, "dns.alidns.com")
        XCTAssertEqual(localDNS["path"] as? String, "/dns-query")
        XCTAssertEqual(localDNS["domain_resolver"] as? String, "system-bootstrap")
        let bootstrapDNS = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "system-bootstrap" }))
        XCTAssertEqual(bootstrapDNS["type"] as? String, "local")
        let remoteDNS = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "remote" }))
        XCTAssertEqual(remoteDNS["type"] as? String, "h3")
        XCTAssertEqual(remoteDNS["server"] as? String, "dns.google")
        XCTAssertEqual(remoteDNS["path"] as? String, "/dns-query")
        XCTAssertEqual(remoteDNS["domain_resolver"] as? String, "local")

        // 2. tcp:// scheme, bare host:port, and IPv6 DoH (no brackets, no domain_resolver)
        settings.directDNS = "1.1.1.1:5353"
        settings.remoteDNS = "tcp://8.8.8.8:53"
        let portJSON = try SingBoxConfigGenerator.generate(nodes: [baseNode], activeNodeID: baseNode.id, settings: settings)
        let portRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(portJSON.utf8)) as? [String: Any])
        let portServers = try XCTUnwrap((portRoot["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        let localPort = try XCTUnwrap(portServers.first(where: { $0["tag"] as? String == "local" }))
        XCTAssertEqual(localPort["server"] as? String, "1.1.1.1")
        XCTAssertEqual(localPort["server_port"] as? Int, 5353)
        XCTAssertNil(localPort["domain_resolver"])
        XCTAssertFalse(portServers.contains(where: { $0["tag"] as? String == "system-bootstrap" }))
        let remoteTCP = try XCTUnwrap(portServers.first(where: { $0["tag"] as? String == "remote" }))
        XCTAssertEqual(remoteTCP["type"] as? String, "tcp")
        XCTAssertEqual(remoteTCP["server"] as? String, "8.8.8.8")
        XCTAssertEqual(remoteTCP["server_port"] as? Int, 53)

        settings.directDNS = "https://[2606:4700:4700::1111]/dns-query"
        settings.remoteDNS = "https://[2001:4860:4860::8888]:443/dns-query"
        let ipv6JSON = try SingBoxConfigGenerator.generate(nodes: [baseNode], activeNodeID: baseNode.id, settings: settings)
        let ipv6Root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(ipv6JSON.utf8)) as? [String: Any])
        let ipv6Servers = try XCTUnwrap((ipv6Root["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        let ipv6Local = try XCTUnwrap(ipv6Servers.first(where: { $0["tag"] as? String == "local" }))
        XCTAssertEqual(ipv6Local["server"] as? String, "2606:4700:4700::1111")
        XCTAssertNil(ipv6Local["domain_resolver"])
        let ipv6Remote = try XCTUnwrap(ipv6Servers.first(where: { $0["tag"] as? String == "remote" }))
        XCTAssertEqual(ipv6Remote["server"] as? String, "2001:4860:4860::8888")
        XCTAssertEqual(ipv6Remote["server_port"] as? Int, 443)
        XCTAssertNil(ipv6Remote["domain_resolver"])

        // 3. SIP002 trailing slash before query, VLESS pbk= without security=, invalid port > 65535, WG base64 reserved
        let ssUser = Data("aes-256-gcm:secret".utf8).base64EncodedString()
        let ssNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: "ss://\(ssUser)@example.com:8388/?plugin=obfs-local#SS-Slash"))
        XCTAssertEqual(ssNode.server, "example.com")
        XCTAssertEqual(ssNode.port, 8388)
        XCTAssertEqual(ssNode.name, "SS-Slash")

        let realityNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: "vless://11111111-1111-1111-1111-111111111111@example.com:443?pbk=testkey123&sid=abcd&sni=cdn.example.com#Reality-Implicit"))
        XCTAssertEqual(realityNode.tls?.enabled, true)
        XCTAssertEqual(realityNode.tls?.realityPublicKey, "testkey123")
        XCTAssertEqual(realityNode.tls?.realityShortId, "abcd")

        XCTAssertNil(URIProtocolParsers.parseNode(from: "trojan://pw@example.com:70000#BadPort"))
        XCTAssertNil(URIProtocolParsers.parseNode(from: "ss://\(ssUser)@example.com:70000#BadSSPort"))

        let wgURINode = try XCTUnwrap(URIProtocolParsers.parseNode(from: "wireguard://privKey@1.2.3.4:51820?publickey=pubKey&reserved=AQID#WG-B64"))
        XCTAssertEqual(wgURINode.reserved, [1, 2, 3])

        // 4. Clash YAML: VLESS reality-opts without tls: true, httpupgrade, 2-pass dialer-proxy, WG base64 reserved, port guard
        let yaml = """
        proxies:
          - name: Exit
            type: vless
            server: exit.example.com
            port: 443
            uuid: 11111111-1111-1111-1111-111111111111
            sni: sni.example.com
            network: httpupgrade
            httpupgrade-opts:
              path: /up
              host: up.example.com
            reality-opts:
              public-key: rpubkey
              short-id: 0102
            dialer-proxy: Entry
          - name: Entry
            type: wireguard
            server: 1.2.3.4
            port: 51820
            private-key: priv
            public-key: pub
            reserved: AQID
          - name: BadPort
            type: trojan
            server: bad.example.com
            port: 70000
            password: pw
        """
        let clashNodes = ClashYAMLParser.parse(yamlString: yaml)
        XCTAssertEqual(clashNodes.count, 2)
        let exitNode = try XCTUnwrap(clashNodes.first(where: { $0.name == "Exit" }))
        let entryNode = try XCTUnwrap(clashNodes.first(where: { $0.name == "Entry" }))
        XCTAssertEqual(exitNode.tls?.enabled, true)
        XCTAssertEqual(exitNode.tls?.realityPublicKey, "rpubkey")
        XCTAssertEqual(exitNode.tls?.serverName, "sni.example.com")
        XCTAssertEqual(exitNode.transport?.type, .httpupgrade)
        XCTAssertEqual(exitNode.transport?.path, "/up")
        XCTAssertEqual(exitNode.transport?.host, "up.example.com")
        XCTAssertEqual(exitNode.detourNodeID, entryNode.id)
        XCTAssertEqual(entryNode.reserved, [1, 2, 3])
    }

    func testV142LowLatencyDNSRulesNATConnectTimeoutAndFormatBytes() throws {
        let defaults = VPNSettings()
        XCTAssertEqual(defaults.urlTestURL, "http://cp.cloudflare.com/generate_204")

        // 1. Default config (enableIPv6 = false, blockQUIC = true, tunStack = .mixed)
        let trojan = VPNNode(name: "Trojan", protocol: .trojan, server: "1.2.3.4", port: 443, password: "pw", tls: VPNTLSConfig(enabled: true, serverName: "example.com"))
        let wg = VPNNode(name: "WG", protocol: .wireguard, server: "1.2.3.5", port: 51820, privateKey: "priv", publicKey: "pub")
        let defaultJSON = try SingBoxConfigGenerator.generate(nodes: [trojan, wg], activeNodeID: trojan.id, settings: defaults)
        let defaultRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(defaultJSON.utf8)) as? [String: Any])

        // DNS predefined NOERROR rules for AAAA and HTTPS/SVCB ordered between direct and global
        let dns = try XCTUnwrap(defaultRoot["dns"] as? [String: Any])
        let dnsRules = try XCTUnwrap(dns["rules"] as? [[String: Any]])
        let directIdx = try XCTUnwrap(dnsRules.firstIndex(where: { $0["clash_mode"] as? String == "direct" }))
        let aaaaIdx = try XCTUnwrap(dnsRules.firstIndex(where: { ($0["query_type"] as? [String]) == ["AAAA"] && $0["action"] as? String == "predefined" && $0["rcode"] as? String == "NOERROR" }))
        let httpsIdx = try XCTUnwrap(dnsRules.firstIndex(where: { ($0["query_type"] as? [String]) == ["HTTPS", "SVCB"] && $0["action"] as? String == "predefined" && $0["rcode"] as? String == "NOERROR" }))
        let globalIdx = try XCTUnwrap(dnsRules.firstIndex(where: { $0["clash_mode"] as? String == "global" }))
        XCTAssertLessThan(directIdx, aaaaIdx)
        XCTAssertLessThan(directIdx, httpsIdx)
        XCTAssertLessThan(aaaaIdx, globalIdx)
        XCTAssertLessThan(httpsIdx, globalIdx)

        // TUN endpoint_independent_nat on mixed stack, sniff timeout 150ms
        let inbounds = try XCTUnwrap(defaultRoot["inbounds"] as? [[String: Any]])
        XCTAssertEqual(inbounds.first?["endpoint_independent_nat"] as? Bool, true)
        let route = try XCTUnwrap(defaultRoot["route"] as? [String: Any])
        let routeRules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        XCTAssertEqual(routeRules.first?["timeout"] as? String, "150ms")

        // urltest interrupt_exist_connections false, outbound + direct connect_timeout 5s, WG mtu 1380 + connect_timeout 5s
        let outbounds = try XCTUnwrap(defaultRoot["outbounds"] as? [[String: Any]])
        let autoOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "auto" }))
        XCTAssertEqual(autoOB["interrupt_exist_connections"] as? Bool, false)
        XCTAssertEqual(autoOB["url"] as? String, "http://cp.cloudflare.com/generate_204")
        let trojanOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "Trojan" }))
        XCTAssertEqual(trojanOB["connect_timeout"] as? String, "5s")
        let directOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "direct" }))
        XCTAssertEqual(directOB["connect_timeout"] as? String, "5s")
        XCTAssertEqual(directOB["udp_fragment"] as? Bool, true)
        let endpoints = try XCTUnwrap(defaultRoot["endpoints"] as? [[String: Any]])
        let wgEP = try XCTUnwrap(endpoints.first)
        XCTAssertEqual(wgEP["mtu"] as? Int, 1380)
        XCTAssertEqual(wgEP["connect_timeout"] as? String, "5s")

        // 2. IPv6 enabled + blockQUIC disabled + FakeIP disabled omits AAAA and HTTPS/SVCB rules; system stack omits endpoint_independent_nat
        var alt = VPNSettings()
        alt.enableIPv6 = true
        alt.blockQUIC = false
        alt.enableFakeIP = false
        alt.tunStack = .system
        alt.remoteDNS = "udp://1.1.1.1"
        let altJSON = try SingBoxConfigGenerator.generate(nodes: [trojan], activeNodeID: trojan.id, settings: alt)
        let altRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(altJSON.utf8)) as? [String: Any])
        let altDNS = try XCTUnwrap(altRoot["dns"] as? [String: Any])
        let altDNSRules = try XCTUnwrap(altDNS["rules"] as? [[String: Any]])
        XCTAssertFalse(altDNSRules.contains(where: { ($0["query_type"] as? [String]) == ["AAAA"] }))
        XCTAssertFalse(altDNSRules.contains(where: { ($0["query_type"] as? [String]) == ["HTTPS", "SVCB"] }))
        let altDNSServers = try XCTUnwrap(altDNS["servers"] as? [[String: Any]])
        let altRemote = try XCTUnwrap(altDNSServers.first(where: { $0["tag"] as? String == "remote" }))
        XCTAssertEqual(altRemote["type"] as? String, "udp")
        XCTAssertEqual(altRemote["server"] as? String, "1.1.1.1")
        let altInbounds = try XCTUnwrap(altRoot["inbounds"] as? [[String: Any]])
        XCTAssertNil(altInbounds.first?["endpoint_independent_nat"])

        // 3. gVisor stack includes endpoint_independent_nat: true
        alt.tunStack = .gvisor
        alt.remoteDNS = "tcp://1.1.1.1"
        let gvisorJSON = try SingBoxConfigGenerator.generate(nodes: [trojan], activeNodeID: trojan.id, settings: alt)
        let gvisorRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(gvisorJSON.utf8)) as? [String: Any])
        let gvisorInbounds = try XCTUnwrap(gvisorRoot["inbounds"] as? [[String: Any]])
        XCTAssertEqual(gvisorInbounds.first?["endpoint_independent_nat"] as? Bool, true)
        let gvisorServers = try XCTUnwrap((gvisorRoot["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        let gvisorRemote = try XCTUnwrap(gvisorServers.first(where: { $0["tag"] as? String == "remote" }))
        XCTAssertEqual(gvisorRemote["type"] as? String, "tcp")

        // 4. Pure-Swift formatBytes & formatRate
        XCTAssertEqual(SubscriptionUserInfo.formatBytes(0), "0 B")
        XCTAssertEqual(SubscriptionUserInfo.formatBytes(512), "512 B")
        XCTAssertEqual(SubscriptionUserInfo.formatBytes(1024), "1.00 KB")
        XCTAssertEqual(SubscriptionUserInfo.formatBytes(1536), "1.50 KB")
        XCTAssertEqual(SubscriptionUserInfo.formatBytes(1_048_576), "1.00 MB")
        XCTAssertEqual(SubscriptionUserInfo.formatBytes(1_073_741_824), "1.00 GB")
        XCTAssertEqual(SubscriptionUserInfo.formatRate(1536), "1.50 KB/s")
    }

    func testV143SingBoxParserEarlyDataPortGuardTLSAndTransportHeaders() throws {
        let rawConfig = """
        {
          "outbounds": [
            {
              "type": "vless",
              "tag": "WS-LowerHost",
              "server": "172-64-151-167.sslip.io",
              "server_port": 443,
              "uuid": "11111111-2222-3333-4444-555555555555",
              "tls": {
                "enabled": true,
                "server_name": "cdn.example.com",
                "utls": { "enabled": false, "fingerprint": "chrome" },
                "reality": { "enabled": false, "public_key": "ignored-pbk", "short_id": "00" }
              },
              "transport": {
                "type": "ws",
                "path": "/ws",
                "headers": { "host": "lower.example.com" },
                "max_early_data": 2048,
                "early_data_header_name": "Sec-WebSocket-Protocol"
              }
            },
            {
              "type": "vless",
              "tag": "HU-Headers",
              "server": "1.2.3.4",
              "server_port": 443,
              "uuid": "11111111-2222-3333-4444-555555555555",
              "tls": { "enabled": true, "server_name": "up.example.com" },
              "transport": {
                "type": "httpupgrade",
                "path": "/up",
                "host": "up.example.com",
                "headers": { "Host": "up.example.com", "X-Custom": "abc" }
              }
            },
            {
              "type": "trojan",
              "tag": "BadPort",
              "server": "bad.example.com",
              "server_port": 70000,
              "password": "pw"
            },
            {
              "type": "vless",
              "tag": "EmptyServer",
              "server": "   ",
              "server_port": 443,
              "uuid": "11111111-2222-3333-4444-555555555555"
            }
          ],
          "endpoints": [
            {
              "type": "wireguard",
              "tag": "WG-BadPort",
              "private_key": "priv",
              "address": ["10.0.0.2/32"],
              "peers": [{ "address": "1.2.3.5", "port": 0, "public_key": "pub" }]
            },
            {
              "type": "wireguard",
              "tag": "WG-Valid",
              "private_key": "priv",
              "address": ["10.0.0.2/32"],
              "peers": [{ "address": "1.2.3.5", "port": 51820, "public_key": "pub" }]
            }
          ]
        }
        """

        let parsed = try SubscriptionParser.parse(rawPayload: rawConfig)
        XCTAssertEqual(parsed.nodes.count, 3)

        let wsNode = try XCTUnwrap(parsed.nodes.first(where: { $0.name == "WS-LowerHost" }))
        XCTAssertNil(wsNode.tls?.fingerprint)
        XCTAssertNil(wsNode.tls?.realityPublicKey)
        XCTAssertNil(wsNode.tls?.realityShortId)
        XCTAssertEqual(wsNode.transport?.maxEarlyData, 2048)
        XCTAssertEqual(wsNode.transport?.earlyDataHeaderName, "Sec-WebSocket-Protocol")

        let huNode = try XCTUnwrap(parsed.nodes.first(where: { $0.name == "HU-Headers" }))
        XCTAssertEqual(huNode.transport?.type, .httpupgrade)
        XCTAssertEqual(huNode.transport?.headers?["X-Custom"], "abc")

        XCTAssertNotNil(parsed.nodes.first(where: { $0.name == "WG-Valid" }))
        XCTAssertNil(parsed.nodes.first(where: { $0.name == "WG-BadPort" }))
        XCTAssertNil(parsed.nodes.first(where: { $0.name == "BadPort" }))
        XCTAssertNil(parsed.nodes.first(where: { $0.name == "EmptyServer" }))

        let generatedJSON = try SingBoxConfigGenerator.generate(nodes: parsed.nodes, activeNodeID: wsNode.id, settings: VPNSettings())
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(generatedJSON.utf8)) as? [String: Any])
        let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])

        let wsOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "WS-LowerHost" }))
        let wsTransport = try XCTUnwrap(wsOB["transport"] as? [String: Any])
        let wsHeaders = try XCTUnwrap(wsTransport["headers"] as? [String: String])
        XCTAssertEqual(wsHeaders["host"], "lower.example.com")
        XCTAssertNil(wsHeaders["Host"])
        XCTAssertEqual(wsTransport["max_early_data"] as? Int, 2048)
        XCTAssertEqual(wsTransport["early_data_header_name"] as? String, "Sec-WebSocket-Protocol")

        let huOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "HU-Headers" }))
        let huTransport = try XCTUnwrap(huOB["transport"] as? [String: Any])
        XCTAssertEqual(huTransport["host"] as? String, "up.example.com")
        let huHeaders = try XCTUnwrap(huTransport["headers"] as? [String: String])
        XCTAssertEqual(huHeaders["X-Custom"], "abc")
        XCTAssertNil(huHeaders["Host"])
    }
}
