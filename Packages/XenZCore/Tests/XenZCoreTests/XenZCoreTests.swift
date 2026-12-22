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

    func testV130SpeedDefaultsAndFeatures() throws {
        let node = VPNNode(name: "WS", protocol: .vless, server: "1.2.3.4", port: 443,
            uuid: "11111111-2222-3333-4444-555555555555", flow: "xtls-rprx-vision",
            transport: VPNTransportConfig(type: .ws, path: "/"),
            tls: VPNTLSConfig(enabled: true, serverName: "a.com"))
        var st = VPNSettings()
        XCTAssertEqual(st.tunMTU, 1400)
        st.blockAds = true
        st.enableFakeIP = true
        st.enableMultiplex = true
        st.directRules = ["example.org", "10.1.0.0/16"]
        let out = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: st)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(out.utf8)) as? [String: Any])
        let ob = try XCTUnwrap((json["outbounds"] as? [[String: Any]])?.first)
        XCTAssertNil(ob["flow"])
        XCTAssertEqual(ob["packet_encoding"] as? String, "xudp")
        XCTAssertEqual(ob["udp_fragment"] as? Bool, true)
        XCTAssertNotNil(ob["multiplex"])
        let dns = try XCTUnwrap(json["dns"] as? [String: Any])
        XCTAssertEqual(dns["cache_capacity"] as? Int, 4096)
        XCTAssertTrue(out.contains("fakeip"))
        XCTAssertTrue(out.contains("\"quic\""))
        XCTAssertTrue(out.contains("10.1.0.0/16"))
        XCTAssertEqual(SingBoxConfigGenerator.outboundTags(for: [node])[node.id], "WS")
        let old = try JSONDecoder().decode(VPNSettings.self, from: Data("{}".utf8))
        XCTAssertTrue(old.blockQUIC)
    }
}
