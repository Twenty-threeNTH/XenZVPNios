import Foundation
import XCTest
@testable import XenZCore

final class OutboundTests: XCTestCase {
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
        XCTAssertEqual((wgStream["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "ForceIPv4")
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
        XCTAssertEqual(normL0["uplinkOnly"] as? Int, 2)
        XCTAssertEqual(normL0["downlinkOnly"] as? Int, 5)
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

    func testPolicyLevel0TightAndLevel1GamingTimeouts() throws {
        let node = makeSampleVLESSNode(name: "Policy-Check")
        let settings = VPNSettings()

        let defaultJSON = try XrayConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: settings
        )
        let defaultRoot = try parseJSONObject(defaultJSON)
        let defaultLevels = try XCTUnwrap((defaultRoot["policy"] as? [String: Any])?["levels"] as? [String: Any])
        let level0 = try XCTUnwrap(defaultLevels["0"] as? [String: Any])
        let level1 = try XCTUnwrap(defaultLevels["1"] as? [String: Any])

        XCTAssertEqual(level0["handshake"] as? Int, 4)
        XCTAssertEqual(level0["connIdle"] as? Int, 90)
        XCTAssertEqual(level0["uplinkOnly"] as? Int, 2)
        XCTAssertEqual(level0["downlinkOnly"] as? Int, 5)
        XCTAssertEqual(level0["bufferSize"] as? Int, 64)

        XCTAssertEqual(level1["connIdle"] as? Int, 180)
        XCTAssertEqual(level1["uplinkOnly"] as? Int, 2)
        XCTAssertEqual(level1["downlinkOnly"] as? Int, 5)
        XCTAssertEqual(level1["bufferSize"] as? Int, 64)

        let highMemJSON = try XrayConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: settings,
            highMemoryProfile: true
        )
        let highMemRoot = try parseJSONObject(highMemJSON)
        let highMemLevels = try XCTUnwrap((highMemRoot["policy"] as? [String: Any])?["levels"] as? [String: Any])
        let highMemLevel0 = try XCTUnwrap(highMemLevels["0"] as? [String: Any])
        let highMemLevel1 = try XCTUnwrap(highMemLevels["1"] as? [String: Any])

        XCTAssertEqual(highMemLevel0["bufferSize"] as? Int, 256)
        XCTAssertEqual(highMemLevel1["bufferSize"] as? Int, 256)
    }

    func testRealityEmptyOrIPSNIGuardrail() throws {
        let ipServerEmptySNI = makeSampleVLESSNode(
            name: "Reality-IP-Empty",
            server: "203.0.113.10",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "",
                fingerprint: "chrome",
                realityPublicKey: "pubKey1234567890"
            )
        )
        XCTAssertTrue(ipServerEmptySNI.hasMissingRealitySNI)
        XCTAssertEqual(ipServerEmptySNI.securityWarningBadge, "Missing REALITY SNI")
        XCTAssertEqual(
            ipServerEmptySNI.xrayCompatibilityWarning,
            "REALITY SNI (serverName) is missing or an IP address. Modern DPI detectors flag REALITY connections without a valid domain SNI."
        )

        let ipServerIPSNI = makeSampleVLESSNode(
            name: "Reality-IP-SNI",
            server: "203.0.113.10",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "198.51.100.7",
                fingerprint: "chrome",
                realityPublicKey: "pubKey1234567890"
            )
        )
        XCTAssertTrue(ipServerIPSNI.hasMissingRealitySNI)
        XCTAssertEqual(ipServerIPSNI.securityWarningBadge, "Missing REALITY SNI")
        XCTAssertTrue(ipServerIPSNI.xrayCompatibilityWarning?.contains("REALITY SNI") == true)

        let domainServerIPSNI = makeSampleVLESSNode(
            name: "Reality-Domain-IPSNI",
            server: "edge.example.com",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "198.51.100.7",
                fingerprint: "chrome",
                realityPublicKey: "pubKey1234567890"
            )
        )
        XCTAssertTrue(domainServerIPSNI.hasMissingRealitySNI)
        XCTAssertEqual(domainServerIPSNI.securityWarningBadge, "Missing REALITY SNI")
        XCTAssertTrue(domainServerIPSNI.xrayCompatibilityWarning?.contains("REALITY SNI") == true)

        let ipServerValidSNI = makeSampleVLESSNode(
            name: "Reality-Valid-SNI",
            server: "203.0.113.10",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "www.apple.com",
                fingerprint: "chrome",
                realityPublicKey: "pubKey1234567890"
            )
        )
        XCTAssertFalse(ipServerValidSNI.hasMissingRealitySNI)
        XCTAssertNil(ipServerValidSNI.securityWarningBadge)
        XCTAssertNil(ipServerValidSNI.xrayCompatibilityWarning)

        let domainServerEmptySNI = makeSampleVLESSNode(
            name: "Reality-Domain-Empty",
            server: "edge.example.com",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: nil,
                fingerprint: "chrome",
                realityPublicKey: "pubKey1234567890"
            )
        )
        XCTAssertFalse(domainServerEmptySNI.hasMissingRealitySNI)
        XCTAssertNil(domainServerEmptySNI.securityWarningBadge)
        XCTAssertNil(domainServerEmptySNI.xrayCompatibilityWarning)

        let nodes = [ipServerEmptySNI, ipServerIPSNI, ipServerValidSNI, domainServerEmptySNI]
        let tagMap = XrayConfigGenerator.outboundTagMap(for: nodes)
        let configJSON = try XrayConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: ipServerEmptySNI.id,
            settings: VPNSettings()
        )
        let root = try parseJSONObject(configJSON)

        let emptySNIOutbound = try findOutbound(in: root, tag: try XCTUnwrap(tagMap[ipServerEmptySNI.id]))
        let emptySNIReality = try XCTUnwrap((emptySNIOutbound["streamSettings"] as? [String: Any])?["realitySettings"] as? [String: Any])
        XCTAssertEqual(emptySNIReality["serverName"] as? String, "")

        let ipSNIOutbound = try findOutbound(in: root, tag: try XCTUnwrap(tagMap[ipServerIPSNI.id]))
        let ipSNIReality = try XCTUnwrap((ipSNIOutbound["streamSettings"] as? [String: Any])?["realitySettings"] as? [String: Any])
        XCTAssertEqual(ipSNIReality["serverName"] as? String, "")

        let validSNIOutbound = try findOutbound(in: root, tag: try XCTUnwrap(tagMap[ipServerValidSNI.id]))
        let validSNIReality = try XCTUnwrap((validSNIOutbound["streamSettings"] as? [String: Any])?["realitySettings"] as? [String: Any])
        XCTAssertEqual(validSNIReality["serverName"] as? String, "www.apple.com")

        let domainEmptyOutbound = try findOutbound(in: root, tag: try XCTUnwrap(tagMap[domainServerEmptySNI.id]))
        let domainEmptyReality = try XCTUnwrap((domainEmptyOutbound["streamSettings"] as? [String: Any])?["realitySettings"] as? [String: Any])
        XCTAssertEqual(domainEmptyReality["serverName"] as? String, "edge.example.com")
    }

    func testXHTTPDownloadSettingsForcesAutoMode() throws {
        let withDownloadSettings = makeSampleVLESSNode(
            name: "XHTTP-DownloadSettings",
            server: "cdn.example.com",
            transport: VPNTransportConfig(
                type: .xhttp,
                path: "/xhttp",
                host: "cdn.example.com",
                xhttpMode: "stream-up",
                xhttpExtra: #"{"downloadSettings":{"address":"cdn.example.com","port":443}}"#
            ),
            tls: VPNTLSConfig(enabled: true, serverName: "cdn.example.com")
        )
        let normalStreamUp = makeSampleVLESSNode(
            name: "XHTTP-StreamUp",
            server: "cdn.example.com",
            transport: VPNTransportConfig(
                type: .xhttp,
                path: "/xhttp",
                host: "cdn.example.com",
                xhttpMode: "stream-up"
            ),
            tls: VPNTLSConfig(enabled: true, serverName: "cdn.example.com")
        )

        XCTAssertTrue(withDownloadSettings.hasXHTTPDownloadSettings)
        XCTAssertFalse(normalStreamUp.hasXHTTPDownloadSettings)

        let nodes = [withDownloadSettings, normalStreamUp]
        let tagMap = XrayConfigGenerator.outboundTagMap(for: nodes)
        let configJSON = try XrayConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: withDownloadSettings.id,
            settings: VPNSettings()
        )
        let root = try parseJSONObject(configJSON)

        let dsOutbound = try findOutbound(in: root, tag: try XCTUnwrap(tagMap[withDownloadSettings.id]))
        let dsXHTTP = try XCTUnwrap((dsOutbound["streamSettings"] as? [String: Any])?["xhttpSettings"] as? [String: Any])
        XCTAssertEqual(dsXHTTP["mode"] as? String, "auto")
        let dsExtra = try XCTUnwrap(dsXHTTP["extra"] as? [String: Any])
        XCTAssertNotNil(dsExtra["downloadSettings"] as? [String: Any])

        let normalOutbound = try findOutbound(in: root, tag: try XCTUnwrap(tagMap[normalStreamUp.id]))
        let normalXHTTP = try XCTUnwrap((normalOutbound["streamSettings"] as? [String: Any])?["xhttpSettings"] as? [String: Any])
        XCTAssertEqual(normalXHTTP["mode"] as? String, "stream-up")
    }

    func testECHFieldsParsingAndTLSEmission() throws {
        let uri = "vless://11111111-2222-3333-4444-555555555555@ech.example.com:443?security=tls&sni=example.com&ech=BASE64CONFIG&echForceQuery=full#ECH-Node"
        let node = try XCTUnwrap(URIProtocolParsers.parseNode(from: uri))
        XCTAssertEqual(node.tls?.echConfigList, "BASE64CONFIG")
        XCTAssertEqual(node.tls?.echForceQuery, "full")

        let realityNode = makeSampleVLESSNode(
            name: "REALITY-NoECH",
            server: "203.0.113.10",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "www.apple.com",
                fingerprint: "chrome",
                realityPublicKey: "pbk123456",
                echConfigList: "BASE64CONFIG",
                echForceQuery: "full"
            )
        )

        let nodes = [node, realityNode]
        let tagMap = XrayConfigGenerator.outboundTagMap(for: nodes)
        let configJSON = try XrayConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: node.id,
            settings: VPNSettings()
        )
        let root = try parseJSONObject(configJSON)

        let tlsOutbound = try findOutbound(in: root, tag: try XCTUnwrap(tagMap[node.id]))
        let tlsSettings = try XCTUnwrap((tlsOutbound["streamSettings"] as? [String: Any])?["tlsSettings"] as? [String: Any])
        XCTAssertEqual(tlsSettings["echConfigList"] as? String, "BASE64CONFIG")
        XCTAssertEqual(tlsSettings["echForceQuery"] as? String, "full")

        let realityOutbound = try findOutbound(in: root, tag: try XCTUnwrap(tagMap[realityNode.id]))
        let realityStream = try XCTUnwrap(realityOutbound["streamSettings"] as? [String: Any])
        let realitySettings = try XCTUnwrap(realityStream["realitySettings"] as? [String: Any])
        XCTAssertNil(realitySettings["echConfigList"])
        XCTAssertNil(realitySettings["echForceQuery"])
        XCTAssertNil(realityStream["tlsSettings"])

        var rebuilt = node
        rebuilt.originalURI = nil
        let exportedURI = XrayConfigGenerator.buildURI(for: rebuilt)
        XCTAssertTrue(exportedURI.contains("ech=BASE64CONFIG"))
        XCTAssertTrue(exportedURI.contains("echForceQuery=full"))
        let reparsed = try XCTUnwrap(URIProtocolParsers.parseNode(from: exportedURI))
        XCTAssertEqual(reparsed.tls?.echConfigList, "BASE64CONFIG")
        XCTAssertEqual(reparsed.tls?.echForceQuery, "full")
    }

    func testLANInboundRFC1918BindingAndNewSettingsBackwardCompat() throws {
        for rfc1918 in ["10.0.0.5", "172.16.1.2", "172.31.255.254", "192.168.1.42"] {
            XCTAssertTrue(XrayConfigGenerator.isRFC1918IPv4(rfc1918), "Expected RFC1918 for \(rfc1918)")
        }
        for nonRFC1918 in ["8.8.8.8", "172.15.0.1", "172.32.0.1", "127.0.0.1", "", "example.com"] {
            XCTAssertFalse(XrayConfigGenerator.isRFC1918IPv4(nonRFC1918), "Expected non-RFC1918 for \(nonRFC1918)")
        }

        let node = makeSampleVLESSNode(name: "LAN-Bind-Node")
        var settings = VPNSettings()
        settings.lanSharingEnabled = true

        let boundRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [node],
                activeNodeID: node.id,
                settings: settings,
                lanBindAddress: "192.168.1.42"
            )
        )
        let boundInbounds = try XCTUnwrap(boundRoot["inbounds"] as? [[String: Any]])
        let boundLAN = try XCTUnwrap(boundInbounds.first(where: { $0["tag"] as? String == "lan-in" }))
        XCTAssertEqual(boundLAN["listen"] as? String, "192.168.1.42")

        let publicFallbackRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [node],
                activeNodeID: node.id,
                settings: settings,
                lanBindAddress: "8.8.8.8"
            )
        )
        let publicInbounds = try XCTUnwrap(publicFallbackRoot["inbounds"] as? [[String: Any]])
        let publicLAN = try XCTUnwrap(publicInbounds.first(where: { $0["tag"] as? String == "lan-in" }))
        XCTAssertEqual(publicLAN["listen"] as? String, "0.0.0.0")

        let nilFallbackRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [node],
                activeNodeID: node.id,
                settings: settings,
                lanBindAddress: nil
            )
        )
        let nilInbounds = try XCTUnwrap(nilFallbackRoot["inbounds"] as? [[String: Any]])
        let nilLAN = try XCTUnwrap(nilInbounds.first(where: { $0["tag"] as? String == "lan-in" }))
        XCTAssertEqual(nilLAN["listen"] as? String, "0.0.0.0")

        let oldSettings = try JSONDecoder().decode(VPNSettings.self, from: Data("{}".utf8))
        XCTAssertEqual(oldSettings.serviceRoutingNodeIDs, [:])
        XCTAssertEqual(oldSettings.failoverBackupNodeIDs, [])
        XCTAssertTrue(oldSettings.lanSharingAutoShutoffOnWiFiChange)
        XCTAssertEqual(oldSettings.savedRelayPresets, [])

        let legacyRulePackJSON = Data(
            """
            {
              "version": 1,
              "exportedAt": "2026-01-01T00:00:00Z",
              "name": "Legacy Pack",
              "customRules": [],
              "adBlockAllowlist": [],
              "customBypassDomains": [],
              "serviceRoutingOverrides": {},
              "sha256": ""
            }
            """.utf8
        )
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decodedRulePack = try decoder.decode(RulePackDocument.self, from: legacyRulePackJSON)
        XCTAssertEqual(decodedRulePack.name, "Legacy Pack")
        XCTAssertEqual(decodedRulePack.serviceRoutingNodeIDs, [:])
    }

    func testWARPWireGuardOutboundDefaultsIPv4OnlyAndDualStack() throws {
        let decodedReserved = try XCTUnwrap(UniversalLinkResolver.decodeWARPReserved(fromClientID: "AQID"))
        XCTAssertEqual(decodedReserved, [1, 2, 3])

        let warp = VPNNode(
            name: "WARP-Defaults",
            protocol: .wireguard,
            server: "162.159.192.1",
            port: 2408,
            privateKey: "priv",
            publicKey: "",
            localAddresses: ["172.16.0.2/32", "2606:4700:110:8a36::1/128"],
            mtu: 1420,
            reserved: decodedReserved,
            allowedIPs: ["0.0.0.0/0", "::/0"]
        )

        var ipv4Settings = VPNSettings()
        ipv4Settings.enableIPv6 = false
        ipv4Settings.blockIPv6Leaks = true
        let ipv4Root = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [warp],
                activeNodeID: warp.id,
                settings: ipv4Settings,
                networkHasIPv4: true
            )
        )
        let ipv4OB = try findOutbound(in: ipv4Root, tag: "WARP-Defaults")
        let ipv4WG = try XCTUnwrap(ipv4OB["settings"] as? [String: Any])
        XCTAssertEqual(ipv4WG["noKernelTun"] as? Bool, true)
        XCTAssertEqual(ipv4WG["mtu"] as? Int, 1280)
        XCTAssertEqual(ipv4WG["reserved"] as? [Int], [1, 2, 3])
        XCTAssertEqual(ipv4WG["address"] as? [String], ["172.16.0.2/32"])
        let ipv4Peer = try XCTUnwrap((ipv4WG["peers"] as? [[String: Any]])?.first)
        XCTAssertEqual(ipv4Peer["keepAlive"] as? Int, 25)
        XCTAssertEqual(ipv4Peer["publicKey"] as? String, VPNNode.cloudflareWARPDefaultPublicKey)
        XCTAssertEqual(ipv4Peer["allowedIPs"] as? [String], ["0.0.0.0/0"])
        let ipv4Sockopt = try XCTUnwrap((ipv4OB["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])
        XCTAssertEqual(ipv4Sockopt["domainStrategy"] as? String, "ForceIPv4")

        var dualSettings = VPNSettings()
        dualSettings.enableIPv6 = true
        let dualRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [warp],
                activeNodeID: warp.id,
                settings: dualSettings,
                networkHasIPv4: true
            )
        )
        let dualOB = try findOutbound(in: dualRoot, tag: "WARP-Defaults")
        let dualWG = try XCTUnwrap(dualOB["settings"] as? [String: Any])
        XCTAssertEqual(dualWG["mtu"] as? Int, 1280)
        XCTAssertEqual(dualWG["address"] as? [String], ["172.16.0.2/32", "2606:4700:110:8a36::1/128"])
        let dualPeer = try XCTUnwrap((dualWG["peers"] as? [[String: Any]])?.first)
        XCTAssertEqual(dualPeer["allowedIPs"] as? [String], ["0.0.0.0/0", "::/0"])
        let dualSockopt = try XCTUnwrap((dualOB["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])
        XCTAssertEqual(dualSockopt["domainStrategy"] as? String, "ForceIPv4v6")
    }

    func testWARPMultiHopDetourForcesMuxOffAndSkipsUDPNoise() throws {
        let vlessEntry = VPNNode(
            name: "VLESS-Entry",
            protocol: .vless,
            server: "vps1.example.com",
            port: 443,
            uuid: "11111111-1111-4111-8111-111111111111",
            transport: VPNTransportConfig(type: .ws, path: "/ws", host: "vps1.example.com"),
            tls: VPNTLSConfig(enabled: true, serverName: "vps1.example.com")
        )
        let vmessEntry = VPNNode(
            name: "VMess-Entry",
            protocol: .vmess,
            server: "vps2.example.com",
            port: 443,
            uuid: "22222222-2222-4222-8222-222222222222",
            transport: VPNTransportConfig(type: .ws, path: "/vm", host: "vps2.example.com"),
            tls: VPNTLSConfig(enabled: true, serverName: "vps2.example.com")
        )
        let standaloneVLESS = VPNNode(
            name: "VLESS-Standalone",
            protocol: .vless,
            server: "vps3.example.com",
            port: 443,
            uuid: "33333333-3333-4333-8333-333333333333",
            transport: VPNTransportConfig(type: .ws, path: "/ws", host: "vps3.example.com"),
            tls: VPNTLSConfig(enabled: true, serverName: "vps3.example.com")
        )
        let warpViaVLESS = VPNNode(
            name: "WARP-via-VLESS",
            protocol: .wireguard,
            server: "162.159.192.1",
            port: 2408,
            privateKey: "priv1",
            publicKey: VPNNode.cloudflareWARPDefaultPublicKey,
            mtu: 1420,
            reserved: [1, 2, 3],
            detourNodeID: vlessEntry.id
        )
        let warpViaVMess = VPNNode(
            name: "WARP-via-VMess",
            protocol: .wireguard,
            server: "162.159.193.1",
            port: 2408,
            privateKey: "priv2",
            publicKey: VPNNode.cloudflareWARPDefaultPublicKey,
            mtu: 1420,
            reserved: [4, 5, 6],
            detourNodeID: vmessEntry.id
        )

        let nodes = [vlessEntry, vmessEntry, standaloneVLESS, warpViaVLESS, warpViaVMess]
        let tagMap = XrayConfigGenerator.outboundTagMap(for: nodes)
        let vlessEntryTag = try XCTUnwrap(tagMap[vlessEntry.id])
        let vmessEntryTag = try XCTUnwrap(tagMap[vmessEntry.id])
        let standaloneTag = try XCTUnwrap(tagMap[standaloneVLESS.id])
        let warpVLESSTag = try XCTUnwrap(tagMap[warpViaVLESS.id])
        let warpVMessTag = try XCTUnwrap(tagMap[warpViaVMess.id])

        var settings = VPNSettings()
        settings.enableMultiplex = true
        settings.gamingModeEnabled = false
        settings.antiDPI = AntiDPIConfig.preset(.balanced)
        XCTAssertTrue(settings.antiDPI.udpNoiseEnabled)

        let root = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: nodes,
                activeNodeID: warpViaVLESS.id,
                settings: settings
            )
        )

        for (warpTag, expectedEntryTag) in [(warpVLESSTag, vlessEntryTag), (warpVMessTag, vmessEntryTag)] {
            let warpOB = try findOutbound(in: root, tag: warpTag)
            let warpSettings = try XCTUnwrap(warpOB["settings"] as? [String: Any])
            XCTAssertEqual(warpSettings["noKernelTun"] as? Bool, true)
            XCTAssertEqual(warpSettings["mtu"] as? Int, 1280)
            let warpPeer = try XCTUnwrap((warpSettings["peers"] as? [[String: Any]])?.first)
            XCTAssertEqual(warpPeer["keepAlive"] as? Int, 25)
            let warpStream = try XCTUnwrap(warpOB["streamSettings"] as? [String: Any])
            let warpSockopt = try XCTUnwrap(warpStream["sockopt"] as? [String: Any])
            XCTAssertEqual(warpSockopt["dialerProxy"] as? String, expectedEntryTag)
            XCTAssertNil(warpStream["finalmask"])
            XCTAssertNil((warpStream["finalmask"] as? [String: Any])?["udp"])
        }

        let vlessEntryOB = try findOutbound(in: root, tag: vlessEntryTag)
        XCTAssertNil((vlessEntryOB["settings"] as? [String: Any])?["multiplex"])
        let vmessEntryOB = try findOutbound(in: root, tag: vmessEntryTag)
        XCTAssertNil((vmessEntryOB["settings"] as? [String: Any])?["multiplex"])
        let standaloneOB = try findOutbound(in: root, tag: standaloneTag)
        XCTAssertNotNil((standaloneOB["settings"] as? [String: Any])?["multiplex"])

        let testRoot = try parseJSONObject(
            try XrayConfigGenerator.generateSingleNodeTestConfig(
                node: warpViaVLESS,
                allNodes: nodes,
                settings: settings
            )
        )
        let testProxy = try findOutbound(in: testRoot, tag: "test-proxy")
        let testProxyStream = try XCTUnwrap(testProxy["streamSettings"] as? [String: Any])
        XCTAssertEqual((testProxyStream["sockopt"] as? [String: Any])?["dialerProxy"] as? String, "test-detour-1")
        XCTAssertNil(testProxyStream["finalmask"])
        XCTAssertNil((testProxyStream["finalmask"] as? [String: Any])?["udp"])

        let testDetour = try findOutbound(in: testRoot, tag: "test-detour-1")
        XCTAssertNil((testDetour["settings"] as? [String: Any])?["multiplex"])
    }

    func testAllProtocolsEmitFlatXray26SettingsWithZeroVnextServersOrAllowInsecure() throws {
        func findKeysCaseInsensitive(matching targets: Set<String>, in value: Any, path: String = "$") -> [String] {
            var hits: [String] = []
            if let dict = value as? [String: Any] {
                for (key, child) in dict {
                    let childPath = "\(path).\(key)"
                    if targets.contains(key.lowercased()) {
                        hits.append(childPath)
                    }
                    hits.append(contentsOf: findKeysCaseInsensitive(matching: targets, in: child, path: childPath))
                }
            } else if let array = value as? [Any] {
                for (index, element) in array.enumerated() {
                    hits.append(contentsOf: findKeysCaseInsensitive(matching: targets, in: element, path: "\(path)[\(index)]"))
                }
            }
            return hits
        }

        let xhttpExtra = #"{"downloadSettings":{"address":"dl.example.com","port":443,"network":"h2","security":"tls","tlsSettings":{"serverName":"dl.example.com","allowInsecure":true,"allowInsecureIfPinnedPeerCertificate":true}}}"#
        let nodes: [VPNNode] = [
            VPNNode(
                name: "VLESS-REALITY",
                protocol: .vless,
                server: "reality.example.com",
                port: 443,
                uuid: "11111111-1111-4111-8111-111111111111",
                flow: "xtls-rprx-vision",
                transport: VPNTransportConfig(type: .tcp),
                tls: VPNTLSConfig(
                    enabled: true,
                    serverName: "www.apple.com",
                    fingerprint: "chrome",
                    realityPublicKey: "pbk-reality-key",
                    realityShortId: "a1b2"
                )
            ),
            VPNNode(
                name: "VLESS-TLS-XHTTP",
                protocol: .vless,
                server: "xhttp.example.com",
                port: 443,
                uuid: "22222222-2222-4222-8222-222222222222",
                transport: VPNTransportConfig(
                    type: .xhttp,
                    path: "/xhttp",
                    host: "cdn.example.com",
                    xhttpMode: "packet-up",
                    xhttpExtra: xhttpExtra
                ),
                tls: VPNTLSConfig(
                    enabled: true,
                    serverName: "xhttp.example.com",
                    insecure: true
                )
            ),
            VPNNode(
                name: "VMess-WS",
                protocol: .vmess,
                server: "vmess.example.com",
                port: 443,
                uuid: "33333333-3333-4333-8333-333333333333",
                security: "auto",
                transport: VPNTransportConfig(type: .ws, path: "/ws", host: "vmess.example.com"),
                tls: VPNTLSConfig(enabled: true, serverName: "vmess.example.com", insecure: true)
            ),
            VPNNode(
                name: "Trojan-TCP",
                protocol: .trojan,
                server: "trojan.example.com",
                port: 443,
                password: "trojan-password",
                transport: VPNTransportConfig(type: .tcp),
                tls: VPNTLSConfig(enabled: true, serverName: "trojan.example.com", insecure: true)
            ),
            VPNNode(
                name: "Shadowsocks-AEAD",
                protocol: .shadowsocks,
                server: "ss.example.com",
                port: 8388,
                password: "ss-password",
                method: "aes-256-gcm"
            ),
            VPNNode(
                name: "SOCKS5-Auth",
                protocol: .socks,
                server: "socks.example.com",
                port: 1080,
                password: "socks-password",
                username: "socks-user"
            ),
            VPNNode(
                name: "HTTP-TLS",
                protocol: .http,
                server: "http.example.com",
                port: 8443,
                password: "http-password",
                username: "http-user",
                tls: VPNTLSConfig(enabled: true, serverName: "http.example.com", insecure: true)
            ),
            VPNNode(
                name: "Hysteria2-TLS",
                protocol: .hysteria2,
                server: "hy2.example.com",
                port: 8443,
                password: "hy2-password",
                tls: VPNTLSConfig(enabled: true, serverName: "hy2.example.com", insecure: true)
            ),
            VPNNode(
                name: "WireGuard-WARP",
                protocol: .wireguard,
                server: "162.159.192.1",
                port: 2408,
                privateKey: "wg-privkey",
                publicKey: "wg-pubkey",
                reserved: [1, 2, 3]
            ),
        ]

        let json = try XrayConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: nodes[0].id,
            settings: VPNSettings()
        )
        let root = try parseJSONObject(json)
        let outbounds = try XCTUnwrap(root["outbounds"] as? [[String: Any]])

        // Recursive case-insensitive key assertions across generated config
        XCTAssertEqual(findKeysCaseInsensitive(matching: ["vnext"], in: root), [])
        XCTAssertEqual(findKeysCaseInsensitive(matching: ["servers"], in: outbounds, path: "$.outbounds"), [])
        XCTAssertEqual(
            findKeysCaseInsensitive(
                matching: ["allowinsecure", "allowinsecureifpinnedpeercertificate"],
                in: root
            ),
            []
        )

        // Flat settings assertions for VLESS, VMess, Trojan, Shadowsocks, SOCKS5, and HTTP
        let vlessRealitySettings = try XCTUnwrap(try findOutbound(in: root, tag: "VLESS-REALITY")["settings"] as? [String: Any])
        XCTAssertEqual(vlessRealitySettings["address"] as? String, "reality.example.com")
        XCTAssertEqual(vlessRealitySettings["port"] as? Int, 443)
        XCTAssertEqual(vlessRealitySettings["id"] as? String, "11111111-1111-4111-8111-111111111111")
        XCTAssertEqual(vlessRealitySettings["flow"] as? String, "xtls-rprx-vision")

        let vlessXHTTPOB = try findOutbound(in: root, tag: "VLESS-TLS-XHTTP")
        let vlessXHTTPSettings = try XCTUnwrap(vlessXHTTPOB["settings"] as? [String: Any])
        XCTAssertEqual(vlessXHTTPSettings["address"] as? String, "xhttp.example.com")
        XCTAssertEqual(vlessXHTTPSettings["port"] as? Int, 443)
        XCTAssertEqual(vlessXHTTPSettings["id"] as? String, "22222222-2222-4222-8222-222222222222")

        let vmessSettings = try XCTUnwrap(try findOutbound(in: root, tag: "VMess-WS")["settings"] as? [String: Any])
        XCTAssertEqual(vmessSettings["address"] as? String, "vmess.example.com")
        XCTAssertEqual(vmessSettings["port"] as? Int, 443)
        XCTAssertEqual(vmessSettings["id"] as? String, "33333333-3333-4333-8333-333333333333")

        let trojanSettings = try XCTUnwrap(try findOutbound(in: root, tag: "Trojan-TCP")["settings"] as? [String: Any])
        XCTAssertEqual(trojanSettings["address"] as? String, "trojan.example.com")
        XCTAssertEqual(trojanSettings["port"] as? Int, 443)
        XCTAssertEqual(trojanSettings["password"] as? String, "trojan-password")

        let ssSettings = try XCTUnwrap(try findOutbound(in: root, tag: "Shadowsocks-AEAD")["settings"] as? [String: Any])
        XCTAssertEqual(ssSettings["address"] as? String, "ss.example.com")
        XCTAssertEqual(ssSettings["port"] as? Int, 8388)
        XCTAssertEqual(ssSettings["method"] as? String, "aes-256-gcm")
        XCTAssertEqual(ssSettings["password"] as? String, "ss-password")

        let socksSettings = try XCTUnwrap(try findOutbound(in: root, tag: "SOCKS5-Auth")["settings"] as? [String: Any])
        XCTAssertEqual(socksSettings["address"] as? String, "socks.example.com")
        XCTAssertEqual(socksSettings["port"] as? Int, 1080)
        XCTAssertEqual(socksSettings["user"] as? String, "socks-user")
        XCTAssertEqual(socksSettings["pass"] as? String, "socks-password")

        let httpSettings = try XCTUnwrap(try findOutbound(in: root, tag: "HTTP-TLS")["settings"] as? [String: Any])
        XCTAssertEqual(httpSettings["address"] as? String, "http.example.com")
        XCTAssertEqual(httpSettings["port"] as? Int, 8443)
        XCTAssertEqual(httpSettings["user"] as? String, "http-user")
        XCTAssertEqual(httpSettings["pass"] as? String, "http-password")

        // Hysteria2 v2 flat endpoint + hysteriaSettings.auth
        let hy2OB = try findOutbound(in: root, tag: "Hysteria2-TLS")
        let hy2Settings = try XCTUnwrap(hy2OB["settings"] as? [String: Any])
        XCTAssertEqual(hy2Settings["version"] as? Int, 2)
        XCTAssertEqual(hy2Settings["address"] as? String, "hy2.example.com")
        XCTAssertEqual(hy2Settings["port"] as? Int, 8443)
        let hy2Stream = try XCTUnwrap(hy2OB["streamSettings"] as? [String: Any])
        XCTAssertEqual((hy2Stream["hysteriaSettings"] as? [String: Any])?["auth"] as? String, "hy2-password")

        // WireGuard / WARP requires noKernelTun: true
        let wgSettings = try XCTUnwrap(try findOutbound(in: root, tag: "WireGuard-WARP")["settings"] as? [String: Any])
        XCTAssertEqual(wgSettings["noKernelTun"] as? Bool, true)
        XCTAssertEqual(wgSettings["reserved"] as? [Int], [1, 2, 3])

        // VLESS-TLS-XHTTP downloadSettings upgraded h2 -> xhttp (stream-one) with zero allowInsecure
        let xhttpStream = try XCTUnwrap(vlessXHTTPOB["streamSettings"] as? [String: Any])
        let xhttpTransport = try XCTUnwrap(xhttpStream["xhttpSettings"] as? [String: Any])
        XCTAssertEqual(xhttpTransport["mode"] as? String, "auto")
        let xhttpExtraObj = try XCTUnwrap(xhttpTransport["extra"] as? [String: Any])
        let downloadSettings = try XCTUnwrap(xhttpExtraObj["downloadSettings"] as? [String: Any])
        XCTAssertEqual(downloadSettings["network"] as? String, "xhttp")
        let dlXHTTP = try XCTUnwrap(downloadSettings["xhttpSettings"] as? [String: Any])
        XCTAssertEqual(dlXHTTP["mode"] as? String, "stream-one")
        XCTAssertEqual(
            findKeysCaseInsensitive(
                matching: ["allowinsecure", "allowinsecureifpinnedpeercertificate"],
                in: downloadSettings,
                path: "$.downloadSettings"
            ),
            []
        )
    }
}
