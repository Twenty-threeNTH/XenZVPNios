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

            // Verify upgraded defaults: local DNS, system TUN stack, and Auto MTU (0 -> 4064)
            let dns = try XCTUnwrap(json["dns"] as? [String: Any])
            let servers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
            let localServer = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "local" }))
            XCTAssertEqual(localServer["type"] as? String, "local")

            let inbounds = try XCTUnwrap(json["inbounds"] as? [[String: Any]])
            XCTAssertEqual(inbounds[0]["stack"] as? String, "system")
            XCTAssertEqual(inbounds[0]["mtu"] as? Int, 4064)
            XCTAssertNil(inbounds[0]["endpoint_independent_nat"])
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
        let jsonV4 = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonV4Str.utf8)) as? [String: Any])

        let dnsV4 = try XCTUnwrap(jsonV4["dns"] as? [String: Any])
        XCTAssertEqual(dnsV4["strategy"] as? String, "ipv4_only")
        XCTAssertEqual(dnsV4["independent_cache"] as? Bool, true)
        XCTAssertEqual(dnsV4["cache_capacity"] as? Int, 4096)
        let optimisticV4 = try XCTUnwrap(dnsV4["optimistic"] as? [String: Any])
        XCTAssertEqual(optimisticV4["enabled"] as? Bool, true)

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
        for ruleSet in ruleSets {
            XCTAssertEqual(ruleSet["download_detour"] as? String, "proxy")
            XCTAssertEqual(ruleSet["update_interval"] as? String, "7d")
            XCTAssertTrue((ruleSet["url"] as? String)?.hasPrefix("https://cdn.jsdelivr.net/gh/SagerNet/") == true)
        }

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
        XCTAssertEqual(defaults.tunMTU, 0)
        XCTAssertEqual(defaults.tunStack, .system)
        XCTAssertEqual(defaults.remoteDNS, "https://dns.google/dns-query")
        XCTAssertEqual(defaults.directDNS, "local")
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
        XCTAssertEqual(decodedLegacy.tunMTU, 0)
        XCTAssertEqual(decodedLegacy.tunStack, .system)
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
        XCTAssertEqual(routeRules.first?["port"] as? [Int], [53])
        XCTAssertEqual(routeRules.first?["action"] as? String, "hijack-dns")
        XCTAssertEqual(routeRules.dropFirst().first?["action"] as? String, "sniff")
        XCTAssertEqual(routeRules.dropFirst().first?["timeout"] as? String, "100ms")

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
        XCTAssertEqual(remoteDNS["domain_resolver"] as? String, "bootstrap-hosts")
        let wellKnownBootstrap = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "bootstrap-hosts" }))
        let predefinedHosts = try XCTUnwrap(wellKnownBootstrap["predefined"] as? [String: [String]])
        XCTAssertEqual(predefinedHosts["dns.google"], ["8.8.8.8", "8.8.4.4"])

        // Unknown custom DoH hostname still uses local resolver
        var unknownDoHSettings = VPNSettings()
        unknownDoHSettings.remoteDNS = "https://custom-doh.example.com/dns-query"
        let unknownDoHJSON = try SingBoxConfigGenerator.generate(nodes: [baseNode], activeNodeID: baseNode.id, settings: unknownDoHSettings)
        let unknownDoHRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(unknownDoHJSON.utf8)) as? [String: Any])
        let unknownDoHServers = try XCTUnwrap((unknownDoHRoot["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        let unknownRemote = try XCTUnwrap(unknownDoHServers.first(where: { $0["tag"] as? String == "remote" }))
        XCTAssertEqual(unknownRemote["domain_resolver"] as? String, "local")
        XCTAssertFalse(unknownDoHServers.contains(where: { $0["tag"] as? String == "bootstrap-hosts" }))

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
        XCTAssertEqual(defaults.urlTestURL, "https://www.gstatic.com/generate_204")

        // 1. Default config (enableIPv6 = false, blockQUIC = true, tunStack = .system, tunMTU = 0 -> 4064)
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

        // TUN omits endpoint_independent_nat on system stack, Auto MTU -> 4064, port 53 hijack before 100ms sniff
        let inbounds = try XCTUnwrap(defaultRoot["inbounds"] as? [[String: Any]])
        XCTAssertEqual(inbounds.first?["stack"] as? String, "system")
        XCTAssertEqual(inbounds.first?["mtu"] as? Int, 4064)
        XCTAssertNil(inbounds.first?["endpoint_independent_nat"])
        let route = try XCTUnwrap(defaultRoot["route"] as? [String: Any])
        let routeRules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        XCTAssertEqual(routeRules.first?["port"] as? [Int], [53])
        XCTAssertEqual(routeRules.first?["action"] as? String, "hijack-dns")
        XCTAssertEqual(routeRules.dropFirst().first?["action"] as? String, "sniff")
        XCTAssertEqual(routeRules.dropFirst().first?["timeout"] as? String, "100ms")

        // urltest interrupt_exist_connections false, outbound + direct connect_timeout 5s, WG fallback mtu 1280 + keepalive 25
        let outbounds = try XCTUnwrap(defaultRoot["outbounds"] as? [[String: Any]])
        let autoOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "auto" }))
        XCTAssertEqual(autoOB["interrupt_exist_connections"] as? Bool, false)
        XCTAssertEqual(autoOB["url"] as? String, "https://www.gstatic.com/generate_204")
        let trojanOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "Trojan" }))
        XCTAssertEqual(trojanOB["connect_timeout"] as? String, "5s")
        let directOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "direct" }))
        XCTAssertEqual(directOB["connect_timeout"] as? String, "5s")
        XCTAssertEqual(directOB["udp_fragment"] as? Bool, true)
        let endpoints = try XCTUnwrap(defaultRoot["endpoints"] as? [[String: Any]])
        let wgEP = try XCTUnwrap(endpoints.first)
        XCTAssertEqual(wgEP["mtu"] as? Int, 1280)
        XCTAssertEqual(wgEP["connect_timeout"] as? String, "5s")
        let wgPeers = try XCTUnwrap(wgEP["peers"] as? [[String: Any]])
        XCTAssertEqual(wgPeers.first?["persistent_keepalive_interval"] as? Int, 25)

        // 2. IPv6 enabled + blockQUIC disabled + FakeIP disabled omits AAAA and HTTPS/SVCB rules; mixed stack includes endpoint_independent_nat
        var alt = VPNSettings()
        alt.enableIPv6 = true
        alt.blockQUIC = false
        alt.enableFakeIP = false
        alt.tunStack = .mixed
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
        XCTAssertEqual(altInbounds.first?["endpoint_independent_nat"] as? Bool, true)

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

    func testV145DefaultsMigrationAutoMTUAndWireGuardFallbackKeepalive() throws {
        // 1. Default settings contract
        let defaults = VPNSettings()
        XCTAssertEqual(defaults.tunMTU, 0)
        XCTAssertEqual(defaults.tunStack, .system)
        XCTAssertEqual(defaults.remoteDNS, "https://dns.google/dns-query")
        XCTAssertEqual(defaults.directDNS, "local")
        XCTAssertEqual(defaults.urlTestURL, "https://www.gstatic.com/generate_204")
        XCTAssertEqual(defaults.bypassAPNs, true)
        XCTAssertEqual(defaults.autoVerifyIP, true)
        XCTAssertEqual(defaults.sendDeviceHWID, false)
        XCTAssertEqual(defaults.settingsSchemaVersion, VPNSettings.currentSchemaVersion)
        XCTAssertEqual(VPNSettings.currentSchemaVersion, 2)

        // 2. One-time v1 -> v2 migration updates slow v1 defaults
        let v1JSON = Data(#"{"remoteDNS":"1.1.1.1","urlTestURL":"http://cp.cloudflare.com/generate_204"}"#.utf8)
        let migrated = try JSONDecoder().decode(VPNSettings.self, from: v1JSON)
        XCTAssertEqual(migrated.remoteDNS, "https://dns.google/dns-query")
        XCTAssertEqual(migrated.urlTestURL, "https://www.gstatic.com/generate_204")
        XCTAssertEqual(migrated.settingsSchemaVersion, 2)

        // Explicit v2 custom choices are preserved without re-migrating
        let v2JSON = Data(#"{"settingsSchemaVersion":2,"remoteDNS":"1.1.1.1","urlTestURL":"http://cp.cloudflare.com/generate_204"}"#.utf8)
        let preserved = try JSONDecoder().decode(VPNSettings.self, from: v2JSON)
        XCTAssertEqual(preserved.remoteDNS, "1.1.1.1")
        XCTAssertEqual(preserved.urlTestURL, "http://cp.cloudflare.com/generate_204")
        XCTAssertEqual(preserved.settingsSchemaVersion, 2)

        // 3. resetNetworkDefaults() resets network fields while preserving security/rules/HWID
        var custom = VPNSettings()
        custom.tunMTU = 1360
        custom.tunStack = .gvisor
        custom.remoteDNS = "tcp://8.8.8.8"
        custom.bypassAPNs = false
        custom.autoVerifyIP = false
        custom.killSwitchEnabled = true
        custom.onDemandEnabled = true
        custom.appLockEnabled = true
        custom.sendDeviceHWID = true
        custom.customRules = [CustomRoutingRule(matchType: .domain, value: "keep.example", action: .direct, enabled: true)]
        custom.resetNetworkDefaults()
        XCTAssertEqual(custom.tunMTU, 0)
        XCTAssertEqual(custom.tunStack, .system)
        XCTAssertEqual(custom.remoteDNS, "https://dns.google/dns-query")
        XCTAssertEqual(custom.bypassAPNs, true)
        XCTAssertEqual(custom.autoVerifyIP, true)
        XCTAssertEqual(custom.killSwitchEnabled, true)
        XCTAssertEqual(custom.onDemandEnabled, true)
        XCTAssertEqual(custom.appLockEnabled, true)
        XCTAssertEqual(custom.sendDeviceHWID, true)
        XCTAssertEqual(custom.customRules.count, 1)

        // 4. Auto MTU (0 -> 4064) and explicit 1280...9000 preservation in generate() and normalizeRawSingBoxConfig()
        let node = VPNNode(name: "Test", protocol: .trojan, server: "1.2.3.4", port: 443, password: "pw")
        let rawConfig = #"{"outbounds":[{"type":"direct","tag":"direct"}]}"#

        for (configuredMTU, expectedMTU) in [(0, 4064), (1280, 1280), (1360, 1360), (4064, 4064), (9000, 9000), (500, 1280), (12000, 9000)] {
            var s = VPNSettings()
            s.tunMTU = configuredMTU
            let genStr = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: s)
            let genRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(genStr.utf8)) as? [String: Any])
            let genInbounds = try XCTUnwrap(genRoot["inbounds"] as? [[String: Any]])
            XCTAssertEqual(genInbounds.first?["mtu"] as? Int, expectedMTU, "generate() MTU mismatch for \(configuredMTU)")

            let normStr = try SingBoxConfigGenerator.normalizeRawSingBoxConfig(rawConfig, settings: s)
            let normRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(normStr.utf8)) as? [String: Any])
            let normInbounds = try XCTUnwrap(normRoot["inbounds"] as? [[String: Any]])
            XCTAssertEqual(normInbounds.first?["mtu"] as? Int, expectedMTU, "normalizeRawSingBoxConfig() MTU mismatch for \(configuredMTU)")
        }

        // 5. WireGuard fallback MTU 1280 across parsers & generator + persistent_keepalive_interval == 25
        let wgConfNoMTU = """
        [Interface]
        PrivateKey = privkey
        Address = 10.7.0.2/32

        [Peer]
        PublicKey = pubkey
        Endpoint = wg.example.com:51820
        """
        let confNodes = URIProtocolParsers.parseWireGuardConf(wgConfNoMTU, fallbackName: "WG-NoMTU")
        XCTAssertEqual(confNodes.count, 1)
        XCTAssertEqual(confNodes[0].mtu, 1280)

        let wgURINoMTU = try XCTUnwrap(URIProtocolParsers.parseNode(from: "wireguard://privkey@wg.example.com:51820?publickey=pubkey#WG-URI"))
        XCTAssertEqual(wgURINoMTU.mtu, 1280)
        let wgURIExplicit = try XCTUnwrap(URIProtocolParsers.parseNode(from: "wireguard://privkey@wg.example.com:51820?publickey=pubkey&mtu=1380#WG-Explicit"))
        XCTAssertEqual(wgURIExplicit.mtu, 1380)

        let clashWG = """
        proxies:
          - name: "WG-Default"
            type: wireguard
            server: wg.example.com
            port: 51820
            private-key: priv
            public-key: pub
          - name: "WG-Custom"
            type: wireguard
            server: wg.example.com
            port: 51820
            private-key: priv
            public-key: pub
            mtu: 1380
        """
        let clashWGNodes = ClashYAMLParser.parse(yamlString: clashWG)
        XCTAssertEqual(clashWGNodes.first(where: { $0.name == "WG-Default" })?.mtu, 1280)
        XCTAssertEqual(clashWGNodes.first(where: { $0.name == "WG-Custom" })?.mtu, 1380)

        let wgNilMTU = VPNNode(name: "WG-Nil", protocol: .wireguard, server: "1.2.3.4", port: 51820, privateKey: "priv", publicKey: "pub", mtu: nil)
        let wgExplicitMTU = VPNNode(name: "WG-1380", protocol: .wireguard, server: "1.2.3.5", port: 51820, privateKey: "priv", publicKey: "pub", mtu: 1380)
        let wgJSON = try SingBoxConfigGenerator.generate(nodes: [wgNilMTU, wgExplicitMTU], activeNodeID: wgNilMTU.id, settings: defaults)
        let wgRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(wgJSON.utf8)) as? [String: Any])
        let endpoints = try XCTUnwrap(wgRoot["endpoints"] as? [[String: Any]])
        let epNil = try XCTUnwrap(endpoints.first(where: { $0["tag"] as? String == "WG-Nil" }))
        let ep1380 = try XCTUnwrap(endpoints.first(where: { $0["tag"] as? String == "WG-1380" }))
        XCTAssertEqual(epNil["mtu"] as? Int, 1280)
        XCTAssertEqual(ep1380["mtu"] as? Int, 1380)
        let epPeers = try XCTUnwrap(epNil["peers"] as? [[String: Any]])
        XCTAssertEqual(epPeers.first?["persistent_keepalive_interval"] as? Int, 25)
    }

    func testV145DNSBoostingSniffOrderAppleOTABypassAndNTP() throws {
        let node = VPNNode(name: "SG", protocol: .vless, server: "1.2.3.4", port: 443, uuid: "11111111-2222-3333-4444-555555555555")
        var settings = VPNSettings()
        settings.enableFakeIP = true
        settings.blockQUIC = true
        settings.bypassAPNs = true
        settings.regionalBypass = .kh
        settings.customBypassDomains = ["corp.local"]
        settings.customRules = [
            CustomRoutingRule(matchType: .domainSuffix, value: "direct.local", action: .direct, enabled: true),
            CustomRoutingRule(matchType: .domainSuffix, value: "proxy.local", action: .proxy, enabled: true),
        ]
        // Empty DNS settings must fall back to Google DoH + local
        settings.remoteDNS = "   "
        settings.directDNS = ""

        let configStr = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: settings)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(configStr.utf8)) as? [String: Any])

        // DNS boosting & empty fallbacks
        let dns = try XCTUnwrap(root["dns"] as? [String: Any])
        XCTAssertEqual(dns["independent_cache"] as? Bool, true)
        XCTAssertEqual(dns["cache_capacity"] as? Int, 4096)
        let optimistic = try XCTUnwrap(dns["optimistic"] as? [String: Any])
        XCTAssertEqual(optimistic["enabled"] as? Bool, true)

        let dnsServers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let remoteServer = try XCTUnwrap(dnsServers.first(where: { $0["tag"] as? String == "remote" }))
        XCTAssertEqual(remoteServer["type"] as? String, "https")
        XCTAssertEqual(remoteServer["server"] as? String, "dns.google")
        XCTAssertEqual(remoteServer["path"] as? String, "/dns-query")
        let localServer = try XCTUnwrap(dnsServers.first(where: { $0["tag"] as? String == "local" }))
        XCTAssertEqual(localServer["type"] as? String, "local")

        // Verify full Apple Software Update / OTA / System bypass list
        let requiredAppleDomains = [
            "mesu.apple.com",
            "gdmf.apple.com",
            "updates.cdn-apple.com",
            "updates-http.cdn-apple.com",
            "appldnld.apple.com",
            "swscan.apple.com",
            "swcdn.apple.com",
            "swdist.apple.com",
            "gs.apple.com",
            "gsa.apple.com",
            "ocsp.apple.com",
            "ocsp2.apple.com",
            "xp.apple.com",
            "configuration.apple.com",
            "captive.apple.com",
            "push.apple.com",
        ]
        for domain in requiredAppleDomains {
            XCTAssertTrue(SingBoxConfigGenerator.appleSystemBypassDomains.contains(domain), "Missing Apple bypass domain: \(domain)")
        }

        // DNS rule ordering: direct -> Apple bypass (local, excluded from FakeIP) -> custom/regional direct -> HTTPS/SVCB -> global -> FakeIP
        let dnsRules = try XCTUnwrap(dns["rules"] as? [[String: Any]])
        let dnsDirectIdx = try XCTUnwrap(dnsRules.firstIndex(where: { $0["clash_mode"] as? String == "direct" }))
        let dnsAppleIdx = try XCTUnwrap(dnsRules.firstIndex(where: {
            ($0["domain_suffix"] as? [String]) == SingBoxConfigGenerator.appleSystemBypassDomains && $0["server"] as? String == "local"
        }))
        let dnsCustomDirectIdx = try XCTUnwrap(dnsRules.firstIndex(where: {
            ($0["domain_suffix"] as? [String]) == ["direct.local"] && $0["server"] as? String == "local"
        }))
        let dnsBypassIdx = try XCTUnwrap(dnsRules.firstIndex(where: {
            ($0["domain_suffix"] as? [String]) == ["corp.local"] && $0["server"] as? String == "local"
        }))
        let dnsRegionalCuratedIdx = try XCTUnwrap(dnsRules.firstIndex(where: {
            ($0["domain_suffix"] as? [String]) == RegionalBypassCountry.kh.curatedBypassDomains && $0["server"] as? String == "local"
        }))
        let dnsHttpsIdx = try XCTUnwrap(dnsRules.firstIndex(where: {
            ($0["query_type"] as? [String]) == ["HTTPS", "SVCB"] && $0["action"] as? String == "predefined" && $0["rcode"] as? String == "NOERROR"
        }))
        let dnsGlobalFakeIPIdx = try XCTUnwrap(dnsRules.firstIndex(where: {
            $0["clash_mode"] as? String == "global" && $0["server"] as? String == "fakeip"
        }))
        let dnsFallbackFakeIPIdx = try XCTUnwrap(dnsRules.lastIndex(where: { $0["server"] as? String == "fakeip" }))

        XCTAssertLessThan(dnsDirectIdx, dnsAppleIdx)
        XCTAssertLessThan(dnsAppleIdx, dnsHttpsIdx)
        XCTAssertLessThan(dnsCustomDirectIdx, dnsHttpsIdx)
        XCTAssertLessThan(dnsBypassIdx, dnsHttpsIdx)
        XCTAssertLessThan(dnsRegionalCuratedIdx, dnsHttpsIdx)
        XCTAssertLessThan(dnsHttpsIdx, dnsGlobalFakeIPIdx)
        XCTAssertLessThan(dnsAppleIdx, dnsGlobalFakeIPIdx)
        XCTAssertLessThan(dnsAppleIdx, dnsFallbackFakeIPIdx)

        // Route rule ordering: port 53 hijack -> 100ms sniff -> dns hijack -> direct -> NTP 123 -> Apple OTA + APNs 5223 -> clash_mode global
        let route = try XCTUnwrap(root["route"] as? [String: Any])
        let routeRules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        XCTAssertEqual(routeRules[0]["port"] as? [Int], [53])
        XCTAssertEqual(routeRules[0]["action"] as? String, "hijack-dns")
        XCTAssertEqual(routeRules[1]["action"] as? String, "sniff")
        XCTAssertEqual(routeRules[1]["timeout"] as? String, "100ms")
        XCTAssertEqual(routeRules[2]["protocol"] as? String, "dns")
        XCTAssertEqual(routeRules[2]["action"] as? String, "hijack-dns")

        XCTAssertTrue(routeRules.contains(where: { ($0["port"] as? [Int]) == [123] && $0["outbound"] as? String == "direct" }))
        let routeAppleIdx = try XCTUnwrap(routeRules.firstIndex(where: {
            ($0["domain_suffix"] as? [String]) == SingBoxConfigGenerator.appleSystemBypassDomains && $0["outbound"] as? String == "direct"
        }))
        let routeAPNsPortIdx = try XCTUnwrap(routeRules.firstIndex(where: {
            ($0["network"] as? [String]) == ["tcp"] && ($0["port"] as? [Int]) == [5223] && $0["outbound"] as? String == "direct"
        }))
        let routeGlobalIdx = try XCTUnwrap(routeRules.firstIndex(where: { $0["clash_mode"] as? String == "global" }))
        XCTAssertLessThan(routeAppleIdx, routeGlobalIdx)
        XCTAssertLessThan(routeAPNsPortIdx, routeGlobalIdx)
    }

    func testV145CambodiaRegionalBypassCDNAndDownloadDetour() throws {
        let expectedKHDomains = [
            "ababank.com",
            "acledabank.com.kh",
            "wingbank.com.kh",
            "canadiabank.com.kh",
            "smart.com.kh",
            "metfone.com.kh",
            "cellcard.com.kh",
            "khmer24.com",
            "wownow.com",
            "sabay.com",
            "nham24.com",
            "foodpanda.com.kh",
            "grab.com",
        ]
        for domain in expectedKHDomains {
            XCTAssertTrue(RegionalBypassCountry.kh.curatedBypassDomains.contains(domain), "Missing .kh curated domain: \(domain)")
        }
        XCTAssertEqual(RegionalBypassCountry.kh.countryTLDSuffix, ".kh")
        XCTAssertEqual(
            RegionalBypassCountry.kh.geoIPRuleSetURL,
            "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-kh.srs"
        )

        let node = VPNNode(name: "SG", protocol: .vless, server: "1.2.3.4", port: 443, uuid: "11111111-2222-3333-4444-555555555555")
        var settings = VPNSettings()
        settings.regionalBypass = .kh
        settings.adBlockEnabled = true
        let jsonStr = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: settings)
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])

        let route = try XCTUnwrap(root["route"] as? [String: Any])
        let ruleSets = try XCTUnwrap(route["rule_set"] as? [[String: Any]])
        let khGeoIP = try XCTUnwrap(ruleSets.first(where: { $0["tag"] as? String == "geoip-kh" }))
        XCTAssertEqual(khGeoIP["url"] as? String, "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-kh.srs")
        XCTAssertEqual(khGeoIP["download_detour"] as? String, "proxy")
        XCTAssertEqual(khGeoIP["update_interval"] as? String, "7d")

        let adsSet = try XCTUnwrap(ruleSets.first(where: { $0["tag"] as? String == "geosite-ads" }))
        XCTAssertEqual(adsSet["url"] as? String, "https://cdn.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-category-ads-all.srs")
        XCTAssertEqual(adsSet["download_detour"] as? String, "proxy")

        let routeRules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        XCTAssertTrue(routeRules.contains(where: { ($0["domain_suffix"] as? [String]) == [".kh"] && $0["outbound"] as? String == "direct" }))
        XCTAssertTrue(routeRules.contains(where: { ($0["domain_suffix"] as? [String]) == RegionalBypassCountry.kh.curatedBypassDomains && $0["outbound"] as? String == "direct" }))
        XCTAssertTrue(routeRules.contains(where: { ($0["rule_set"] as? [String]) == ["geoip-kh"] && $0["outbound"] as? String == "direct" }))

        let dns = try XCTUnwrap(root["dns"] as? [String: Any])
        let dnsRules = try XCTUnwrap(dns["rules"] as? [[String: Any]])
        XCTAssertTrue(dnsRules.contains(where: { ($0["domain_suffix"] as? [String]) == [".kh"] && $0["server"] as? String == "local" }))
        XCTAssertTrue(dnsRules.contains(where: { ($0["domain_suffix"] as? [String]) == RegionalBypassCountry.kh.curatedBypassDomains && $0["server"] as? String == "local" }))
    }

    func testV145ALPNNormalizationTCPKeepalivesSSHAndSecretRedaction() throws {
        let entryID = UUID()
        let nodes: [VPNNode] = [
            VPNNode(
                id: entryID,
                name: "WS-EmptyALPN",
                protocol: .vless,
                server: "1.2.3.1",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                transport: VPNTransportConfig(type: .ws, path: "/ws", host: "cdn.example.com"),
                tls: VPNTLSConfig(enabled: true, serverName: "cdn.example.com", alpn: [])
            ),
            VPNNode(
                name: "WS-H2ALPN",
                protocol: .trojan,
                server: "1.2.3.2",
                port: 443,
                password: "pw",
                transport: VPNTransportConfig(type: .ws, path: "/ws", host: "ws.example.com"),
                tls: VPNTLSConfig(enabled: true, serverName: "ws.example.com", alpn: ["h2", "http/1.1"])
            ),
            VPNNode(
                name: "HU-H3ALPN",
                protocol: .vless,
                server: "1.2.3.3",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                transport: VPNTransportConfig(type: .httpupgrade, path: "/up", host: "up.example.com"),
                tls: VPNTLSConfig(enabled: true, serverName: "up.example.com", alpn: ["h3"])
            ),
            VPNNode(
                name: "GRPC-H2",
                protocol: .vless,
                server: "1.2.3.4",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                transport: VPNTransportConfig(type: .grpc, serviceName: "svc"),
                tls: VPNTLSConfig(enabled: true, serverName: "grpc.example.com", alpn: ["h2"])
            ),
            VPNNode(
                name: "Reality-NoTouch",
                protocol: .vless,
                server: "1.2.3.5",
                port: 443,
                uuid: "11111111-2222-3333-4444-555555555555",
                transport: VPNTransportConfig(type: .ws, path: "/r"),
                tls: VPNTLSConfig(enabled: true, serverName: "www.apple.com", alpn: ["h2"], realityPublicKey: "pbk123")
            ),
            VPNNode(
                name: "Hy2-UDP",
                protocol: .hysteria2,
                server: "1.2.3.6",
                port: 8443,
                password: "pw",
                tls: VPNTLSConfig(enabled: true, serverName: "hy.example.com")
            ),
            VPNNode(
                name: "Detoured-TCP",
                protocol: .socks,
                server: "1.2.3.7",
                port: 1080,
                detourNodeID: entryID
            ),
            VPNNode(
                name: "SSH-Node",
                protocol: .ssh,
                server: "1.2.3.8",
                port: 22,
                password: "ssh-secret-pass",
                privateKey: "ssh-private-key-secret",
                username: "tunneluser"
            ),
        ]

        let jsonStr = try SingBoxConfigGenerator.generate(nodes: nodes, activeNodeID: entryID, settings: VPNSettings())
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonStr.utf8)) as? [String: Any])
        let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])
        func outbound(_ tag: String) throws -> [String: Any] {
            try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == tag }))
        }

        // ALPN normalization for WS & HTTPUpgrade only
        let wsEmptyTLS = try XCTUnwrap(try outbound("WS-EmptyALPN")["tls"] as? [String: Any])
        XCTAssertEqual(wsEmptyTLS["alpn"] as? [String], ["http/1.1"])
        let wsH2TLS = try XCTUnwrap(try outbound("WS-H2ALPN")["tls"] as? [String: Any])
        XCTAssertEqual(wsH2TLS["alpn"] as? [String], ["http/1.1"])
        let huH3TLS = try XCTUnwrap(try outbound("HU-H3ALPN")["tls"] as? [String: Any])
        XCTAssertEqual(huH3TLS["alpn"] as? [String], ["http/1.1"])

        let grpcTLS = try XCTUnwrap(try outbound("GRPC-H2")["tls"] as? [String: Any])
        XCTAssertEqual(grpcTLS["alpn"] as? [String], ["h2"])
        let realityTLS = try XCTUnwrap(try outbound("Reality-NoTouch")["tls"] as? [String: Any])
        XCTAssertEqual(realityTLS["alpn"] as? [String], ["h2"])

        // TCP keepalives on direct & TCP-capable outbounds (when detour == nil), omitted on UDP & detoured hops
        for tag in ["direct", "WS-EmptyALPN", "WS-H2ALPN", "GRPC-H2", "SSH-Node"] {
            XCTAssertEqual(try outbound(tag)["tcp_keep_alive"] as? String, "1m", "Missing tcp_keep_alive on \(tag)")
            XCTAssertEqual(try outbound(tag)["tcp_keep_alive_interval"] as? String, "15s", "Missing tcp_keep_alive_interval on \(tag)")
        }
        for tag in ["Hy2-UDP", "Detoured-TCP"] {
            XCTAssertNil(try outbound(tag)["tcp_keep_alive"], "Unexpected tcp_keep_alive on \(tag)")
            XCTAssertNil(try outbound(tag)["tcp_keep_alive_interval"], "Unexpected tcp_keep_alive_interval on \(tag)")
        }

        // SSH outbound structure
        let sshOB = try outbound("SSH-Node")
        XCTAssertEqual(sshOB["type"] as? String, "ssh")
        XCTAssertEqual(sshOB["user"] as? String, "tunneluser")

        // redactSecrets masks WARP tokens + private_key + password + uuid
        let secretPayload = """
        {
          "server": "162.159.192.1",
          "private_key": "WARP_PRIV_KEY_SECRET",
          "token": "WARP_BEARER_TOKEN_123",
          "access_token": "WARP_ACCESS_TOKEN_456",
          "license": "WARP_LICENSE_789",
          "license_key": "WARP_LICENSE_KEY_000",
          "client_id": "AQID"
        }
        """
        let redacted = SingBoxConfigGenerator.redactSecrets(in: secretPayload)
        XCTAssertFalse(redacted.contains("WARP_PRIV_KEY_SECRET"))
        XCTAssertFalse(redacted.contains("WARP_BEARER_TOKEN_123"))
        XCTAssertFalse(redacted.contains("WARP_ACCESS_TOKEN_456"))
        XCTAssertFalse(redacted.contains("WARP_LICENSE_789"))
        XCTAssertFalse(redacted.contains("WARP_LICENSE_KEY_000"))
        XCTAssertFalse(redacted.contains("AQID"))
        XCTAssertTrue(redacted.contains("162.159.192.1"))
        XCTAssertTrue(redacted.contains("••••••••"))
    }

    func testV145UniversalLinksHappV2BoxAJKParsersHeadersAndSSRF() throws {
        // 1. Happ deep links
        XCTAssertEqual(
            UniversalLinkResolver.resolve("happ://add/https://example.com/sub"),
            .remoteSubscription(url: "https://example.com/sub", name: nil)
        )
        let happVLESS = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#HappNode"
        XCTAssertEqual(
            UniversalLinkResolver.resolve("happ://add/\(happVLESS)"),
            .directPayload(payload: happVLESS, name: "HappNode")
        )
        if case .unsupported(let routingMsg) = UniversalLinkResolver.resolve("happ://routing/onadd/eyJ0ZXN0IjoxfQ==") {
            XCTAssertFalse(routingMsg.isEmpty)
        } else {
            XCTFail("Expected happ://routing/ to resolve as .unsupported")
        }
        for cryptLink in ["happ://crypt/abc123", "happ://crypt3/abc123", "happ://crypt5/xyz987"] {
            if case .unsupported(let msg) = UniversalLinkResolver.resolve(cryptLink) {
                XCTAssertTrue(msg.lowercased().contains("encrypted") || msg.lowercased().contains("happ"), "Expected clear Happ encrypted warning, got: \(msg)")
            } else {
                XCTFail("Expected \(cryptLink) to resolve as .unsupported")
            }
        }

        // 2. V2Box deep links, encrypted .v2box detection, JSON arrays, and single Xray JSON
        XCTAssertEqual(
            UniversalLinkResolver.resolve("v2box://install-sub?url=https%3A%2F%2Fexample.com%2Fsub&name=V2Box+Sub"),
            .remoteSubscription(url: "https://example.com/sub", name: "V2Box Sub")
        )
        let v2boxVLESS = "vless://11111111-2222-3333-4444-555555555555@v2.example.com:443?security=tls&sni=v2.example.com&type=ws#V2Node"
        XCTAssertEqual(
            UniversalLinkResolver.resolve("v2box://install-config?url=\(v2boxVLESS)"),
            .directPayload(payload: v2boxVLESS, name: "V2Node")
        )
        let v2boxFileURL = URL(fileURLWithPath: "/tmp/provider.v2box")
        XCTAssertTrue(UniversalLinkResolver.isEncryptedV2BoxFile(url: v2boxFileURL, data: Data([0x00, 0x1A, 0xFF, 0x42])))
        XCTAssertTrue(UniversalLinkResolver.isEncryptedV2BoxFile(url: v2boxFileURL, data: Data("opaque-encrypted-blob-without-config".utf8)))
        XCTAssertFalse(UniversalLinkResolver.isEncryptedV2BoxFile(url: v2boxFileURL, data: Data(v2boxVLESS.utf8)))
        XCTAssertFalse(UniversalLinkResolver.isEncryptedV2BoxFile(url: URL(fileURLWithPath: "/tmp/plain.txt"), data: Data([0x00, 0x1A])))

        let jsonArrayPayload = """
        [
          {
            "remarks": "V2Box SG",
            "outbounds": [
              {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                  "vnext": [{
                    "address": "sg.example.com",
                    "port": 443,
                    "users": [{ "id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision" }]
                  }]
                },
                "streamSettings": {
                  "network": "tcp",
                  "security": "reality",
                  "realitySettings": { "serverName": "www.apple.com", "publicKey": "pbk123", "shortId": "ab", "fingerprint": "chrome" }
                }
              }
            ]
          },
          {
            "remarks": "V2Box JP",
            "outbounds": [
              {
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                  "servers": [{ "address": "jp.example.com", "port": 443, "password": "secret" }]
                },
                "streamSettings": {
                  "network": "ws",
                  "security": "tls",
                  "tlsSettings": { "serverName": "jp.example.com" },
                  "wsSettings": { "path": "/ws?ed=2048", "headers": { "Host": "jp.example.com" } }
                }
              }
            ]
          }
        ]
        """
        let arrayResult = try SubscriptionParser.parse(rawPayload: jsonArrayPayload)
        XCTAssertEqual(arrayResult.nodes.count, 2)
        XCTAssertNil(arrayResult.rawSingBoxConfig)
        XCTAssertEqual(arrayResult.nodes[0].name, "V2Box SG")
        XCTAssertEqual(arrayResult.nodes[0].protocol, .vless)
        XCTAssertEqual(arrayResult.nodes[0].tls?.realityPublicKey, "pbk123")
        XCTAssertEqual(arrayResult.nodes[1].name, "V2Box JP")
        XCTAssertEqual(arrayResult.nodes[1].protocol, .trojan)
        XCTAssertEqual(arrayResult.nodes[1].transport?.maxEarlyData, 2048)

        let singleXrayJSON = """
        {
          "remarks": "Single Xray",
          "outbounds": [
            {
              "tag": "vmess-ws",
              "protocol": "vmess",
              "settings": {
                "vnext": [{ "address": "vm.example.com", "port": 443, "users": [{ "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "alterId": 0, "security": "auto" }] }]
              },
              "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": { "serverName": "vm.example.com" },
                "wsSettings": { "path": "/v", "host": "vm.example.com" }
              }
            },
            {
              "tag": "wg-xray",
              "protocol": "wireguard",
              "settings": {
                "secretKey": "privKey",
                "address": ["172.16.0.2/32"],
                "reserved": [1, 2, 3],
                "peers": [{ "publicKey": "pubKey", "endpoint": "162.159.192.1:2408" }]
              }
            },
            { "tag": "direct", "protocol": "freedom" }
          ]
        }
        """
        let xrayResult = try SubscriptionParser.parse(rawPayload: singleXrayJSON)
        XCTAssertEqual(xrayResult.nodes.count, 2)
        XCTAssertNil(xrayResult.rawSingBoxConfig)
        XCTAssertEqual(xrayResult.nodes[0].protocol, .vmess)
        XCTAssertEqual(xrayResult.nodes[1].protocol, .wireguard)
        XCTAssertEqual(xrayResult.nodes[1].mtu, 1280)
        XCTAssertEqual(xrayResult.nodes[1].reserved, [1, 2, 3])

        // 3. AJK deep links (query, add/, import/#, std & URL-safe unpadded Base64, unrecognized warning, SSRF block)
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://import?url=https%3A%2F%2Fexample.com%2Fsub&name=AJK%20VIP"),
            .remoteSubscription(url: "https://example.com/sub", name: "AJK VIP")
        )
        let ajkVLESS = "vless://11111111-2222-3333-4444-555555555555@ajk.example.com:443?security=tls#AJKNode"
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://add/\(ajkVLESS)"),
            .directPayload(payload: ajkVLESS, name: "AJKNode")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://import/https://example.com/sub#MyProfile"),
            .remoteSubscription(url: "https://example.com/sub", name: "MyProfile")
        )

        let stdSubURL = "https://example.com/sub?a=1&b=2"
        let stdB64 = Data(stdSubURL.utf8).base64EncodedString()
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://\(stdB64)"),
            .remoteSubscription(url: stdSubURL, name: nil)
        )

        let urlSafeSubURL = "https://example.com/sub?k=foo&v=bar~bazz"
        let urlSafeUnpadded = Data(urlSafeSubURL.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        XCTAssertTrue(urlSafeUnpadded.contains("-") && urlSafeUnpadded.contains("_") && !urlSafeUnpadded.contains("="))
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://\(urlSafeUnpadded)"),
            .remoteSubscription(url: urlSafeSubURL, name: nil)
        )

        let ajkB64Node = Data(ajkVLESS.utf8).base64EncodedString()
        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://\(ajkB64Node)"),
            .directPayload(payload: ajkVLESS, name: "AJKNode")
        )

        if case .unsupported(let msg) = UniversalLinkResolver.resolve("ajk://encryptedOpaqueBlobXYZ!!!") {
            XCTAssertTrue(msg.lowercased().contains("ajk"), "Expected clear AJK warning, got: \(msg)")
        } else {
            XCTFail("Expected unrecognized ajk:// payload to resolve as .unsupported")
        }

        XCTAssertEqual(
            UniversalLinkResolver.resolve("ajk://import?url=http%3A%2F%2F127.0.0.1%2Fsub", enforceSSRFGuard: true),
            .unsupported(message: "Blocked unsafe local/loopback subscription link.")
        )

        // 4. Other client deep links & direct URIs
        XCTAssertEqual(
            UniversalLinkResolver.resolve("sing-box://import-remote-profile?url=https%3A%2F%2Fexample.com%2Fbox.json#BoxProfile"),
            .remoteSubscription(url: "https://example.com/box.json", name: "BoxProfile")
        )
        let subTargetB64 = Data("https://example.com/sub".utf8).base64EncodedString()
        XCTAssertEqual(
            UniversalLinkResolver.resolve("sub://\(subTargetB64)#SubName"),
            .remoteSubscription(url: "https://example.com/sub", name: "SubName")
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("shadowrocket://add/sub://\(subTargetB64)?remark=SR+Sub"),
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
        let directHY2 = "hy2://pass@hy.example.com:8443?sni=hy.example.com#DirectHY2"
        XCTAssertEqual(
            UniversalLinkResolver.resolve(directHY2),
            .directPayload(payload: directHY2, name: "DirectHY2")
        )

        // 5. Preserve '=' inside query values (ECH keys, Base64 tokens, WS paths)
        let parsedParams = URIProtocolParsers.parseQueryParameters("security=tls&ech=AQID==&path=%2Fws%3Ftoken%3Dabc%3D%3D")
        XCTAssertEqual(parsedParams["ech"], "AQID==")
        XCTAssertEqual(parsedParams["path"], "/ws?token=abc==")

        let eqVLESS = try XCTUnwrap(URIProtocolParsers.parseNode(
            from: "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=ws&path=/ws?token=abc==&ech=AQID==#EqNode"
        ))
        XCTAssertEqual(eqVLESS.transport?.path, "/ws?token=abc==")

        let eqWG = try XCTUnwrap(URIProtocolParsers.parseNode(
            from: "wireguard://privKey==@wg.example.com:51820?publickey=pubKey==&reserved=AQID#WG-Eq"
        ))
        XCTAssertEqual(eqWG.privateKey, "privKey==")
        XCTAssertEqual(eqWG.publicKey, "pubKey==")

        // 6. Messy Telegram paste + standalone happ://routing/ & ajk:// stripping + inline body headers
        let titleB64 = "base64:" + Data("Telegram VIP".utf8).base64EncodedString()
        let messyPaste = """
        \u{FEFF}#profile-title: \(titleB64)
        #profile-update-interval: 6
        #subscription-userinfo: upload=1024; download=2048; total=1048576; expire=1893456000
        #fallback-url: https://backup.example.com/sub
        #support-url: https://t.me/xenzsupport
        #profile-web-page-url: https://xenzvpn.example.com
        happ://routing/onadd/eyJydWxlcyI6W119
        ajk://standalone-metadata-line
        🔥 Fast SG Node: vless://11111111-2222-3333-4444-555555555555@sg.example.com:443?security=tls&sni=sg.example.com#SG%20Fast
        Visit https://t.me/xenzchannel for updates
        🚀 HK Turbo -> hy2://hy2pass@hk.example.com:8443?sni=hk.example.com#HK%20Turbo
        """
        let bodyMeta = SubscriptionHeaderParser.parseBodyMetadata(from: messyPaste)
        XCTAssertEqual(bodyMeta.title, "Telegram VIP")
        XCTAssertEqual(bodyMeta.updateIntervalHours, 6)
        XCTAssertEqual(bodyMeta.userInfo?.upload, 1024)
        XCTAssertEqual(bodyMeta.userInfo?.download, 2048)
        XCTAssertEqual(bodyMeta.userInfo?.total, 1_048_576)
        XCTAssertEqual(bodyMeta.fallbackURL, "https://backup.example.com/sub")
        XCTAssertEqual(bodyMeta.supportURL, "https://t.me/xenzsupport")
        XCTAssertEqual(bodyMeta.webPageURL, "https://xenzvpn.example.com")

        // Header precedence over body metadata on merge
        let mergedMeta = SubscriptionHeaderParser.parse(headers: ["profile-title": "Header Title"], bodyPayload: messyPaste)
        XCTAssertEqual(mergedMeta.title, "Header Title")
        XCTAssertEqual(mergedMeta.fallbackURL, "https://backup.example.com/sub")

        let messyParsed = try SubscriptionParser.parse(rawPayload: messyPaste)
        XCTAssertEqual(messyParsed.format, .uriList)
        XCTAssertEqual(messyParsed.nodes.count, 2)
        XCTAssertEqual(messyParsed.nodes[0].protocol, .vless)
        XCTAssertEqual(messyParsed.nodes[1].protocol, .hysteria2)

        // 7. SSRF loopback & link-local blocking after unwrapping
        for blockedLink in [
            "http://localhost/sub",
            "http://127.0.0.1:8080/sub",
            "http://[::1]/sub",
            "http://0.0.0.0/sub",
            "http://169.254.169.254/latest/meta-data",
            "http://[fe80::1]/sub",
            "happ://add/http://127.0.0.1/sub",
            "v2box://install-sub?url=http%3A%2F%2Flocalhost%2Fsub",
            "sub://\(Data("http://127.0.0.1/sub".utf8).base64EncodedString())",
        ] {
            XCTAssertEqual(
                UniversalLinkResolver.resolve(blockedLink, enforceSSRFGuard: true),
                .unsupported(message: "Blocked unsafe local/loopback subscription link."),
                "Expected SSRF block for \(blockedLink)"
            )
        }
    }

    func testV145WARPReservedDecodingDeepLinksChainingAndFakeIPGuard() throws {
        // 1. WARP client_id Base64 -> 3-byte reserved decoding (standard & URL-safe)
        XCTAssertEqual(UniversalLinkResolver.decodeWARPReserved(fromClientID: "AQID"), [1, 2, 3])
        XCTAssertEqual(UniversalLinkResolver.decodeWARPReserved(fromClientID: "-_-_"), [251, 255, 191])
        XCTAssertEqual(UniversalLinkResolver.decodeWARPReserved(fromClientID: "+/+/"), [251, 255, 191])
        XCTAssertNil(UniversalLinkResolver.decodeWARPReserved(fromClientID: ""))
        XCTAssertNil(UniversalLinkResolver.decodeWARPReserved(fromClientID: "YWJjZGVm")) // 6 bytes != 3

        // 2. warp:// deep links
        XCTAssertEqual(
            UniversalLinkResolver.resolve("warp://auto"),
            .warpImport(endpoint: nil, name: nil, detourTag: nil)
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("warp://162.159.192.1:2408#CF-WARP"),
            .warpImport(endpoint: "162.159.192.1:2408", name: "CF-WARP", detourTag: nil)
        )
        XCTAssertEqual(
            UniversalLinkResolver.resolve("warp://auto?detour=SG-Entry&name=WARP+Chained"),
            .warpImport(endpoint: nil, name: "WARP Chained", detourTag: "SG-Entry")
        )

        // 3. WARP WireGuard endpoint generation: mtu 1280, reserved 3 bytes, optional detour chaining, FakeIP disabled when endpoints non-empty
        let entryID = UUID()
        let entryNode = VPNNode(
            id: entryID,
            name: "SG-Entry",
            protocol: .vless,
            server: "sg.example.com",
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555",
            tls: VPNTLSConfig(enabled: true, serverName: "sg.example.com")
        )
        let reserved = try XCTUnwrap(UniversalLinkResolver.decodeWARPReserved(fromClientID: "AQID"))
        let warpNode = VPNNode(
            name: "CF-WARP",
            protocol: .wireguard,
            server: "162.159.192.1",
            port: 2408,
            privateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            publicKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            localAddresses: ["172.16.0.2/32", "2606:4700:110::1/128"],
            mtu: 1280,
            reserved: reserved,
            allowedIPs: ["0.0.0.0/0", "::/0"],
            detourNodeID: entryID
        )

        var settings = VPNSettings()
        settings.enableFakeIP = true
        let configStr = try SingBoxConfigGenerator.generate(
            nodes: [entryNode, warpNode],
            activeNodeID: warpNode.id,
            settings: settings
        )
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(configStr.utf8)) as? [String: Any])

        let endpoints = try XCTUnwrap(root["endpoints"] as? [[String: Any]])
        XCTAssertEqual(endpoints.count, 1)
        let warpEP = endpoints[0]
        XCTAssertEqual(warpEP["type"] as? String, "wireguard")
        XCTAssertEqual(warpEP["tag"] as? String, "CF-WARP")
        XCTAssertEqual(warpEP["mtu"] as? Int, 1280)
        XCTAssertEqual(warpEP["detour"] as? String, "SG-Entry")
        XCTAssertNil(warpEP["domain_resolver"])

        let peers = try XCTUnwrap(warpEP["peers"] as? [[String: Any]])
        XCTAssertEqual(peers.first?["address"] as? String, "162.159.192.1")
        XCTAssertEqual(peers.first?["port"] as? Int, 2408)
        XCTAssertEqual(peers.first?["reserved"] as? [Int], [1, 2, 3])
        XCTAssertEqual(peers.first?["persistent_keepalive_interval"] as? Int, 25)

        // FakeIP must be automatically disabled when WireGuard endpoints are non-empty
        let dns = try XCTUnwrap(root["dns"] as? [String: Any])
        let dnsServers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        XCTAssertFalse(dnsServers.contains(where: { $0["tag"] as? String == "fakeip" }))
        let exp = try XCTUnwrap(root["experimental"] as? [String: Any])
        let cacheFile = try XCTUnwrap(exp["cache_file"] as? [String: Any])
        XCTAssertEqual(cacheFile["store_fakeip"] as? Bool, false)
    }

    func testV145ExtendedProtocolsSocks4SSHV2RayNShadowrocketVMessAndUnsupportedFormats() throws {
        // 1. URL-safe unpadded sub://
        let urlSafeSubURL = "https://example.com/sub?k=foo&v=bar~bazz"
        let urlSafeUnpadded = Data(urlSafeSubURL.utf8).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        XCTAssertEqual(
            UniversalLinkResolver.resolve("sub://\(urlSafeUnpadded)#URLSafeSub"),
            .remoteSubscription(url: urlSafeSubURL, name: "URLSafeSub")
        )

        // 2. socks4, socks4a, socks5h, ssh URI parsing & sing-box outbound generation
        let s4 = try XCTUnwrap(URIProtocolParsers.parseNode(from: "socks4://user4@1.2.3.4:1080#S4"))
        XCTAssertEqual(s4.protocol, .socks)
        XCTAssertEqual(s4.method, "4")
        XCTAssertEqual(s4.username, "user4")

        let s4a = try XCTUnwrap(URIProtocolParsers.parseNode(from: "socks4a://1.2.3.5:1080#S4A"))
        XCTAssertEqual(s4a.protocol, .socks)
        XCTAssertEqual(s4a.method, "4a")

        let s5h = try XCTUnwrap(URIProtocolParsers.parseNode(from: "socks5h://u5:p5@1.2.3.6:1080#S5H"))
        XCTAssertEqual(s5h.protocol, .socks)
        XCTAssertEqual(s5h.username, "u5")
        XCTAssertEqual(s5h.password, "p5")

        let ssh = try XCTUnwrap(URIProtocolParsers.parseNode(from: "ssh://root:s3cr3t@ssh.example.com:2222#MySSH"))
        XCTAssertEqual(ssh.protocol, .ssh)
        XCTAssertEqual(ssh.username, "root")
        XCTAssertEqual(ssh.password, "s3cr3t")
        XCTAssertEqual(ssh.port, 2222)

        let genStr = try SingBoxConfigGenerator.generate(nodes: [s4, s4a, s5h, ssh], activeNodeID: s4.id, settings: VPNSettings())
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(genStr.utf8)) as? [String: Any])
        let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])
        XCTAssertEqual(outbounds.first(where: { $0["tag"] as? String == "S4" })?["version"] as? String, "4")
        XCTAssertEqual(outbounds.first(where: { $0["tag"] as? String == "S4A" })?["version"] as? String, "4a")
        XCTAssertEqual(outbounds.first(where: { $0["tag"] as? String == "S5H" })?["version"] as? String, "5")
        let sshOB = try XCTUnwrap(outbounds.first(where: { $0["tag"] as? String == "MySSH" }))
        XCTAssertEqual(sshOB["type"] as? String, "ssh")
        XCTAssertEqual(sshOB["user"] as? String, "root")
        XCTAssertEqual(sshOB["password"] as? String, "s3cr3t")

        // 3. Clash YAML socks4/socks4a/socks5h/ssh
        let clashExt = """
        proxies:
          - name: "Clash-S4"
            type: socks4
            server: 1.2.3.4
            port: 1080
          - name: "Clash-S4A"
            type: socks4a
            server: 1.2.3.5
            port: 1080
          - name: "Clash-S5H"
            type: socks5h
            server: 1.2.3.6
            port: 1080
            username: u
            password: p
          - name: "Clash-SSH"
            type: ssh
            server: ssh.example.com
            port: 22
            username: ops
            password: pw
        """
        let clashNodes = ClashYAMLParser.parse(yamlString: clashExt)
        XCTAssertEqual(clashNodes.count, 4)
        XCTAssertEqual(clashNodes.first(where: { $0.name == "Clash-S4" })?.method, "4")
        XCTAssertEqual(clashNodes.first(where: { $0.name == "Clash-S4A" })?.method, "4a")
        XCTAssertEqual(clashNodes.first(where: { $0.name == "Clash-S5H" })?.protocol, .socks)
        XCTAssertEqual(clashNodes.first(where: { $0.name == "Clash-SSH" })?.protocol, .ssh)

        // 4. v2rayn:// Base64 VMess JSON & Shadowrocket query-style vmess://
        let vmessJSON = #"{"v":"2","ps":"V2RayN Node","add":"vn.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","type":"none","host":"vn.example.com","path":"/vn","tls":"tls"}"#
        let vmessB64 = Data(vmessJSON.utf8).base64EncodedString()
        let v2raynNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: "v2rayn://\(vmessB64)"))
        XCTAssertEqual(v2raynNode.protocol, .vmess)
        XCTAssertEqual(v2raynNode.name, "V2RayN Node")
        XCTAssertEqual(v2raynNode.server, "vn.example.com")
        if case .directPayload(_, let resolvedName) = UniversalLinkResolver.resolve("v2rayn://\(vmessB64)") {
            XCTAssertEqual(resolvedName, "V2RayN Node")
        } else {
            XCTFail("Expected v2rayn:// VMess JSON to resolve as .directPayload")
        }

        let srCredB64 = Data("chacha20-poly1305:11111111-2222-3333-4444-555555555555@sr.example.com:443".utf8).base64EncodedString()
        let srURI = "vmess://\(srCredB64)?remarks=SR+VMess&obfs=websocket&path=%2Fsrws&obfsParam=%7B%22Host%22%3A%22cdn.sr.example.com%22%7D&tls=1&peer=cdn.sr.example.com"
        let srNode = try XCTUnwrap(URIProtocolParsers.parseNode(from: srURI))
        XCTAssertEqual(srNode.protocol, .vmess)
        XCTAssertEqual(srNode.name, "SR VMess")
        XCTAssertEqual(srNode.server, "sr.example.com")
        XCTAssertEqual(srNode.security, "chacha20-poly1305")
        XCTAssertEqual(srNode.transport?.type, .ws)
        XCTAssertEqual(srNode.transport?.path, "/srws")
        XCTAssertEqual(srNode.transport?.host, "cdn.sr.example.com")
        XCTAssertEqual(srNode.tls?.enabled, true)
        XCTAssertEqual(srNode.tls?.serverName, "cdn.sr.example.com")

        // 5. Unsupported transport (xhttp / splithttp) & OpenVPN (.ovpn) warnings
        if case .unsupported(let xhttpMsg) = UniversalLinkResolver.resolve(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls#XHTTP"
        ) {
            XCTAssertTrue(xhttpMsg.lowercased().contains("xhttp"))
        } else {
            XCTFail("Expected xhttp URI to resolve as .unsupported")
        }

        let ovpnText = """
        client
        dev tun
        proto udp
        remote vpn.example.com 1194
        <ca>
        -----BEGIN CERTIFICATE-----
        TEST
        -----END CERTIFICATE-----
        </ca>
        """
        if case .unsupported(let ovpnMsg) = UniversalLinkResolver.resolve(ovpnText) {
            XCTAssertTrue(ovpnMsg.lowercased().contains("openvpn"))
        } else {
            XCTFail("Expected OpenVPN config text to resolve as .unsupported")
        }
        if case .unsupported(let ovpnURLMsg) = UniversalLinkResolver.resolve("https://example.com/profile.ovpn") {
            XCTAssertTrue(ovpnURLMsg.lowercased().contains("openvpn"))
        } else {
            XCTFail("Expected .ovpn URL to resolve as .unsupported")
        }
    }

    func testV146SpeedtestCompatKillSwitchGVisorAndDNSBootstrap() throws {
        let node = VPNNode(
            name: "SG",
            protocol: .vless,
            server: "1.2.3.4",
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555",
            tls: VPNTLSConfig(enabled: true, serverName: "example.com")
        )
        let rawConfig = #"{"outbounds":[{"type":"direct","tag":"direct"}]}"#

        // 1. Kill Switch forces gvisor + endpoint_independent_nat; default keeps system without endpoint_independent_nat
        var killSwitchSettings = VPNSettings()
        killSwitchSettings.tunStack = .system
        killSwitchSettings.killSwitchEnabled = true

        let ksGen = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: killSwitchSettings)
        let ksGenRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(ksGen.utf8)) as? [String: Any])
        let ksGenTun = try XCTUnwrap((ksGenRoot["inbounds"] as? [[String: Any]])?.first)
        XCTAssertEqual(ksGenTun["stack"] as? String, "gvisor")
        XCTAssertEqual(ksGenTun["endpoint_independent_nat"] as? Bool, true)

        let ksNorm = try SingBoxConfigGenerator.normalizeRawSingBoxConfig(rawConfig, settings: killSwitchSettings)
        let ksNormRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(ksNorm.utf8)) as? [String: Any])
        let ksNormTun = try XCTUnwrap((ksNormRoot["inbounds"] as? [[String: Any]])?.first)
        XCTAssertEqual(ksNormTun["stack"] as? String, "gvisor")
        XCTAssertEqual(ksNormTun["endpoint_independent_nat"] as? Bool, true)

        let defaultSettings = VPNSettings()
        let defGen = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: defaultSettings)
        let defGenRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(defGen.utf8)) as? [String: Any])
        let defGenTun = try XCTUnwrap((defGenRoot["inbounds"] as? [[String: Any]])?.first)
        XCTAssertEqual(defGenTun["stack"] as? String, "system")
        XCTAssertNil(defGenTun["endpoint_independent_nat"])

        // 2. Well-known DoH endpoints populate bootstrap-hosts and wire remote.domain_resolver
        let wellKnownCases: [(url: String, host: String, ips: [String])] = [
            ("https://dns.google/dns-query", "dns.google", ["8.8.8.8", "8.8.4.4"]),
            ("https://cloudflare-dns.com/dns-query", "cloudflare-dns.com", ["1.1.1.1", "1.0.0.1"]),
            ("https://dns.quad9.net/dns-query", "dns.quad9.net", ["9.9.9.9", "149.112.112.112"]),
        ]
        for entry in wellKnownCases {
            var s = VPNSettings()
            s.remoteDNS = entry.url
            let json = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: s)
            let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
            let servers = try XCTUnwrap((root["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
            let remote = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "remote" }))
            let bootstrap = try XCTUnwrap(servers.first(where: { $0["tag"] as? String == "bootstrap-hosts" }))
            let predefined = try XCTUnwrap(bootstrap["predefined"] as? [String: [String]])
            XCTAssertEqual(remote["domain_resolver"] as? String, "bootstrap-hosts", "Expected bootstrap-hosts for \(entry.url)")
            XCTAssertEqual(predefined[entry.host], entry.ips, "Expected bootstrap IPs for \(entry.host)")
        }

        // 3. Speedtest allowlist protects against AdBlock and FakeIP, ordered after clash_mode: direct
        var allowSettings = VPNSettings()
        allowSettings.adBlockEnabled = true
        allowSettings.enableFakeIP = true
        let allowJSON = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: allowSettings)
        let allowRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(allowJSON.utf8)) as? [String: Any])

        let dnsRules = try XCTUnwrap((allowRoot["dns"] as? [String: Any])?["rules"] as? [[String: Any]])
        let dnsDirectIdx = try XCTUnwrap(dnsRules.firstIndex(where: { $0["clash_mode"] as? String == "direct" }))
        let dnsSpeedtestIdx = try XCTUnwrap(dnsRules.firstIndex(where: {
            ($0["domain_suffix"] as? [String]) == SingBoxConfigGenerator.speedtestAllowDomains && $0["server"] as? String == "remote"
        }))
        let dnsAdsIdx = try XCTUnwrap(dnsRules.firstIndex(where: {
            ($0["rule_set"] as? [String]) == ["geosite-ads"] && $0["action"] as? String == "reject"
        }))
        let dnsFakeIPIdx = try XCTUnwrap(dnsRules.firstIndex(where: { $0["server"] as? String == "fakeip" }))
        XCTAssertLessThan(dnsDirectIdx, dnsSpeedtestIdx)
        XCTAssertLessThan(dnsSpeedtestIdx, dnsAdsIdx)
        XCTAssertLessThan(dnsSpeedtestIdx, dnsFakeIPIdx)

        let routeRules = try XCTUnwrap((allowRoot["route"] as? [String: Any])?["rules"] as? [[String: Any]])
        let routeDirectIdx = try XCTUnwrap(routeRules.firstIndex(where: { $0["clash_mode"] as? String == "direct" }))
        let routeSpeedtestIdx = try XCTUnwrap(routeRules.firstIndex(where: {
            ($0["domain_suffix"] as? [String]) == SingBoxConfigGenerator.speedtestAllowDomains && $0["outbound"] as? String == "proxy"
        }))
        let routeAdsIdx = try XCTUnwrap(routeRules.firstIndex(where: {
            ($0["rule_set"] as? [String]) == ["geosite-ads"] && $0["action"] as? String == "reject"
        }))
        XCTAssertLessThan(routeDirectIdx, routeSpeedtestIdx)
        XCTAssertLessThan(routeSpeedtestIdx, routeAdsIdx)

        // 4. User custom bypass/rules override speedtestAllowDomains cleanly
        allowSettings.customBypassDomains = ["speedtest.net"]
        allowSettings.customRules = [
            CustomRoutingRule(matchType: .domainSuffix, value: "mensura.cdn-apple.com", action: .block, enabled: true),
        ]
        let overrideJSON = try SingBoxConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: allowSettings)
        let overrideRoot = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(overrideJSON.utf8)) as? [String: Any])
        let overrideDNSRules = try XCTUnwrap((overrideRoot["dns"] as? [String: Any])?["rules"] as? [[String: Any]])
        let filteredSpeedtest = try XCTUnwrap(overrideDNSRules.first(where: {
            $0["server"] as? String == "remote" && ($0["domain_suffix"] as? [String]) != nil
        })?["domain_suffix"] as? [String])
        XCTAssertEqual(filteredSpeedtest, ["ooklaserver.net", "speedtestcustom.com"])
        XCTAssertFalse(filteredSpeedtest.contains("speedtest.net"))
        XCTAssertFalse(filteredSpeedtest.contains("mensura.cdn-apple.com"))
    }
}
