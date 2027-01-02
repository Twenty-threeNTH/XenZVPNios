import Foundation
import XCTest
@testable import XenZCore

final class DualCoreAndV22Tests: XCTestCase {
    // MARK: - Helpers

    private func makeTUICNode(
        id: UUID = UUID(),
        name: String = "TUIC-SG",
        server: String = "tuic.example.com",
        port: Int = 443,
        insecure: Bool = false,
        detourNodeID: UUID? = nil
    ) -> VPNNode {
        VPNNode(
            id: id,
            name: name,
            protocol: .tuic,
            server: server,
            port: port,
            uuid: "11111111-2222-3333-4444-555555555555",
            password: "tuic-password",
            congestionControl: "bbr",
            udpRelayMode: "native",
            zeroRTTHandshake: true,
            heartbeat: "15s",
            detourNodeID: detourNodeID,
            tls: VPNTLSConfig(enabled: true, serverName: "tuic.example.com", insecure: insecure, alpn: ["h3"])
        )
    }

    private func makeWireGuardNode(
        id: UUID = UUID(),
        name: String = "WG-Entry",
        server: String = "162.159.192.1",
        port: Int = 2408
    ) -> VPNNode {
        VPNNode(
            id: id,
            name: name,
            protocol: .wireguard,
            server: server,
            port: port,
            privateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            publicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            preSharedKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
            localAddresses: ["10.0.0.2/32", "fd00::2/128"],
            mtu: 1280,
            reserved: [1, 2, 3],
            allowedIPs: ["0.0.0.0/0", "::/0"]
        )
    }

    // MARK: - SingBoxConfigGenerator

    func testSingBoxRuleGlobalAndDirectModes() throws {
        let node = makeSampleVLESSNode(name: "Edge-SG")

        // Rule mode with FakeIP + AdBlock + APNs + custom rule
        var ruleSettings = VPNSettings(
            routingMode: .rule,
            bypassLAN: true,
            bypassAPNs: true,
            enableIPv6: false,
            remoteDNS: "https://dns.google/dns-query",
            directDNS: "local",
            adBlockEnabled: true,
            blockQUIC: true,
            enableFakeIP: true,
            customRules: [
                CustomRoutingRule(matchType: .domainSuffix, value: "blocked.example", action: .block),
                CustomRoutingRule(matchType: .domainSuffix, value: "direct.example", action: .direct),
            ],
            blockIPv6Leaks: true
        )
        let ruleJSON = try SingBoxConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: ruleSettings
        )
        let ruleRoot = try parseJSONObject(ruleJSON)

        let outbounds = try XCTUnwrap(ruleRoot["outbounds"] as? [[String: Any]])
        XCTAssertFalse(outbounds.contains { ($0["type"] as? String) == "block" })
        XCTAssertFalse(outbounds.contains { ($0["type"] as? String) == "dns" })

        let route = try XCTUnwrap(ruleRoot["route"] as? [String: Any])
        XCTAssertEqual(route["final"] as? String, "Edge-SG")
        XCTAssertEqual(route["default_domain_resolver"] as? String, "local")
        let routeRules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        XCTAssertTrue(routeRules.contains { ($0["action"] as? String) == "sniff" })
        XCTAssertTrue(routeRules.contains {
            ($0["protocol"] as? String) == "dns" && ($0["action"] as? String) == "hijack-dns"
        })
        XCTAssertTrue(routeRules.contains {
            ($0["action"] as? String) == "reject"
                && (($0["domain_suffix"] as? [String])?.contains("blocked.example") == true)
        })

        // APNs 17.0.0.0/8 parity with XrayConfigGenerator
        let hasAPNsRule = routeRules.contains { rule in
            let cidrs = rule["ip_cidr"] as? [String] ?? []
            return (rule["outbound"] as? String) == "direct"
                && XrayConfigGenerator.appleAPNsIPv4CIDRs.allSatisfy(cidrs.contains)
        }
        XCTAssertTrue(hasAPNsRule, "Expected APNs 17.0.0.0/8 direct rule in sing-box config")
        XCTAssertTrue(routeRules.contains {
            ($0["network"] as? String) == "tcp"
                && ($0["port"] as? [Int]) == [2197, 5223]
                && ($0["outbound"] as? String) == "direct"
        })

        // Typed DNS + FakeIP (no legacy `address`, no top-level `fakeip`)
        let dns = try XCTUnwrap(ruleRoot["dns"] as? [String: Any])
        XCTAssertNil(dns["fakeip"])
        XCTAssertEqual(dns["final"] as? String, "remote")
        let dnsServers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        for srv in dnsServers {
            XCTAssertNotNil(srv["type"] as? String, "Every sing-box 1.14 DNS server must be typed")
            XCTAssertNil(srv["address"], "Legacy DNS server address field must not be emitted")
        }
        XCTAssertTrue(dnsServers.contains { ($0["type"] as? String) == "local" && ($0["tag"] as? String) == "local" })
        XCTAssertTrue(dnsServers.contains { ($0["type"] as? String) == "https" && ($0["tag"] as? String) == "remote" })
        let fakeIPServer = try XCTUnwrap(dnsServers.first { ($0["type"] as? String) == "fakeip" })
        XCTAssertEqual(fakeIPServer["inet4_range"] as? String, "198.18.0.0/15")
        XCTAssertEqual(fakeIPServer["inet6_range"] as? String, "fc00::/18")
        let dnsRules = try XCTUnwrap(dns["rules"] as? [[String: Any]])
        XCTAssertTrue(dnsRules.contains {
            ($0["action"] as? String) == "predefined"
                && ($0["rcode"] as? String) == "NOERROR"
                && (($0["query_type"] as? [String])?.contains("HTTPS") == true)
        })

        // Global mode omits direct custom routing rules while keeping proxy final
        ruleSettings.routingMode = .global
        let globalJSON = try SingBoxConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: ruleSettings
        )
        let globalRoot = try parseJSONObject(globalJSON)
        let globalRules = try XCTUnwrap((globalRoot["route"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertFalse(globalRules.contains {
            ($0["outbound"] as? String) == "direct"
                && (($0["domain_suffix"] as? [String])?.contains("direct.example") == true)
        })
        XCTAssertEqual((globalRoot["route"] as? [String: Any])?["final"] as? String, "Edge-SG")

        // Direct mode routes final direct and omits FakeIP
        ruleSettings.routingMode = .direct
        let directJSON = try SingBoxConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: ruleSettings
        )
        let directRoot = try parseJSONObject(directJSON)
        XCTAssertEqual((directRoot["route"] as? [String: Any])?["final"] as? String, "direct")
        let directDNS = try XCTUnwrap(directRoot["dns"] as? [String: Any])
        XCTAssertEqual(directDNS["final"] as? String, "local")
        let directServers = try XCTUnwrap(directDNS["servers"] as? [[String: Any]])
        XCTAssertFalse(directServers.contains { ($0["type"] as? String) == "fakeip" })
    }

    func testSingBoxProtocolsEndpointsStrictTLSAndRemoteRuleSets() throws {
        let wgNode = makeWireGuardNode(name: "WG-Peer")
        let tuicNode = makeTUICNode(name: "TUIC-Node", insecure: true)
        let anytlsNode = VPNNode(
            name: "AnyTLS-Node",
            protocol: .anytls,
            server: "anytls.example.com",
            port: 443,
            password: "anytls-password",
            idleSessionCheckInterval: "20s",
            idleSessionTimeout: "45s",
            minIdleSession: 2,
            tls: VPNTLSConfig(enabled: true, serverName: "anytls.example.com", insecure: true)
        )
        let stlsNode = VPNNode(
            name: "STLS-Node",
            protocol: .shadowtls,
            server: "stls.example.com",
            port: 443,
            password: "stls-password",
            shadowTLSVersion: 3,
            tls: VPNTLSConfig(enabled: true, serverName: "www.apple.com", insecure: true)
        )
        let sshNode = VPNNode(
            name: "SSH-Node",
            protocol: .ssh,
            server: "ssh.example.com",
            port: 22,
            password: "ssh-password",
            privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
            username: "root"
        )
        let naiveNode = VPNNode(
            name: "Naive-Node",
            protocol: .naive,
            server: "naive.example.com",
            port: 443,
            password: "naive-password",
            username: "alice",
            tls: VPNTLSConfig(enabled: true, serverName: "naive.example.com", insecure: true)
        )
        let tailscaleNode = VPNNode(
            name: "TS-Node",
            protocol: .tailscale,
            server: "headscale.example.com",
            port: 443,
            password: "tskey-auth-example",
            username: "xenz-ios"
        )

        var settings = VPNSettings(
            routingMode: .rule,
            remoteRuleSets: [
                RemoteRuleSet(
                    name: "Ads SRS",
                    url: "https://example.com/rules/ads.srs",
                    action: .block,
                    enabled: true
                ),
                RemoteRuleSet(
                    name: "Direct Plain",
                    url: "https://example.com/rules/direct.txt",
                    action: .direct,
                    enabled: true,
                    cachedDomains: ["domain:local.test"]
                ),
            ],
            strictTLSVerification: true
        )

        let nodes = [wgNode, tuicNode, anytlsNode, stlsNode, sshNode, naiveNode, tailscaleNode]
        let strictJSON = try SingBoxConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: tuicNode.id,
            settings: settings
        )
        let strictRoot = try parseJSONObject(strictJSON)

        // WireGuard & Tailscale MUST live in top-level `endpoints`, NEVER in `outbounds`.
        let outbounds = try XCTUnwrap(strictRoot["outbounds"] as? [[String: Any]])
        XCTAssertFalse(outbounds.contains { ($0["type"] as? String) == "wireguard" })
        XCTAssertFalse(outbounds.contains { ($0["type"] as? String) == "tailscale" })

        let endpoints = try XCTUnwrap(strictRoot["endpoints"] as? [[String: Any]])
        let wgEndpoint = try XCTUnwrap(endpoints.first { ($0["tag"] as? String) == "WG-Peer" })
        XCTAssertEqual(wgEndpoint["type"] as? String, "wireguard")
        XCTAssertEqual(wgEndpoint["mtu"] as? Int, 1280)
        XCTAssertEqual(wgEndpoint["address"] as? [String], ["10.0.0.2/32"])
        let wgPeers = try XCTUnwrap(wgEndpoint["peers"] as? [[String: Any]])
        XCTAssertEqual(wgPeers.first?["allowed_ips"] as? [String], ["0.0.0.0/0"])
        XCTAssertEqual(wgPeers.first?["reserved"] as? [Int], [1, 2, 3])

        let tsEndpoint = try XCTUnwrap(endpoints.first { ($0["tag"] as? String) == "TS-Node" })
        XCTAssertEqual(tsEndpoint["type"] as? String, "tailscale")
        XCTAssertEqual(tsEndpoint["ephemeral"] as? Bool, true)
        XCTAssertEqual(tsEndpoint["auth_key"] as? String, "tskey-auth-example")
        XCTAssertEqual(tsEndpoint["hostname"] as? String, "xenz-ios")
        XCTAssertEqual(tsEndpoint["control_url"] as? String, "https://headscale.example.com")

        // TUIC v5, AnyTLS, ShadowTLS v3, SSH, NaiveProxy assertions
        let tuicOut = try findOutbound(in: strictRoot, tag: "TUIC-Node")
        XCTAssertEqual(tuicOut["type"] as? String, "tuic")
        XCTAssertEqual(tuicOut["congestion_control"] as? String, "bbr")
        XCTAssertEqual(tuicOut["udp_relay_mode"] as? String, "native")
        XCTAssertEqual(tuicOut["zero_rtt_handshake"] as? Bool, true)
        XCTAssertEqual(tuicOut["heartbeat"] as? String, "15s")
        XCTAssertEqual((tuicOut["tls"] as? [String: Any])?["insecure"] as? Bool, false)

        let anytlsOut = try findOutbound(in: strictRoot, tag: "AnyTLS-Node")
        XCTAssertEqual(anytlsOut["type"] as? String, "anytls")
        XCTAssertEqual(anytlsOut["idle_session_check_interval"] as? String, "20s")
        XCTAssertEqual(anytlsOut["idle_session_timeout"] as? String, "45s")
        XCTAssertEqual(anytlsOut["min_idle_session"] as? Int, 2)
        XCTAssertEqual((anytlsOut["tls"] as? [String: Any])?["insecure"] as? Bool, false)

        let stlsOut = try findOutbound(in: strictRoot, tag: "STLS-Node")
        XCTAssertEqual(stlsOut["type"] as? String, "shadowtls")
        XCTAssertEqual(stlsOut["version"] as? Int, 3)
        XCTAssertEqual(stlsOut["password"] as? String, "stls-password")
        XCTAssertEqual((stlsOut["tls"] as? [String: Any])?["insecure"] as? Bool, false)

        let sshOut = try findOutbound(in: strictRoot, tag: "SSH-Node")
        XCTAssertEqual(sshOut["type"] as? String, "ssh")
        XCTAssertEqual(sshOut["user"] as? String, "root")
        XCTAssertEqual(sshOut["password"] as? String, "ssh-password")
        XCTAssertNotNil(sshOut["private_key"] as? String)

        let naiveOut = try findOutbound(in: strictRoot, tag: "Naive-Node")
        XCTAssertEqual(naiveOut["type"] as? String, "naive")
        XCTAssertEqual(naiveOut["username"] as? String, "alice")
        let naiveTLS = try XCTUnwrap(naiveOut["tls"] as? [String: Any])
        XCTAssertEqual(naiveTLS["server_name"] as? String, "naive.example.com")
        XCTAssertNil(naiveTLS["insecure"])
        XCTAssertNil(naiveTLS["utls"])

        // .srs remote rule-set emitted only for `.srs` URLs
        let route = try XCTUnwrap(strictRoot["route"] as? [String: Any])
        let ruleSets = try XCTUnwrap(route["rule_set"] as? [[String: Any]])
        XCTAssertEqual(ruleSets.count, 1)
        XCTAssertEqual(ruleSets[0]["type"] as? String, "remote")
        XCTAssertEqual(ruleSets[0]["format"] as? String, "binary")
        XCTAssertEqual(ruleSets[0]["url"] as? String, "https://example.com/rules/ads.srs")
        XCTAssertEqual(ruleSets[0]["download_detour"] as? String, "proxy")
        let routeRules = try XCTUnwrap(route["rules"] as? [[String: Any]])
        XCTAssertTrue(routeRules.contains {
            ($0["action"] as? String) == "reject"
                && (($0["rule_set"] as? [String]) == [ruleSets[0]["tag"] as? String ?? ""])
        })

        // Relaxing strictTLSVerification allows explicit insecure = true
        settings.strictTLSVerification = false
        let relaxedJSON = try SingBoxConfigGenerator.generate(
            nodes: [tuicNode],
            activeNodeID: tuicNode.id,
            settings: settings
        )
        let relaxedRoot = try parseJSONObject(relaxedJSON)
        let relaxedTUIC = try findOutbound(in: relaxedRoot, tag: "TUIC-Node")
        XCTAssertEqual((relaxedTUIC["tls"] as? [String: Any])?["insecure"] as? Bool, true)
    }

    func testSingBoxSidecarAndSingleNodeTestConfigs() throws {
        let tuicNode = makeTUICNode(name: "TUIC-Sidecar")
        let wgNode = makeWireGuardNode(name: "WG-Sidecar")
        let settings = VPNSettings(
            enableFakeIP: true,
            remoteRuleSets: [
                RemoteRuleSet(name: "Ads SRS", url: "https://example.com/ads.srs", action: .block, enabled: true),
            ]
        )

        let sidecarJSON = try SingBoxConfigGenerator.generateSidecarConfig(
            nodes: [tuicNode, wgNode],
            settings: settings
        )
        let sidecarRoot = try parseJSONObject(sidecarJSON)
        XCTAssertNil(sidecarRoot["dns"], "Sidecar config must emit ZERO dns section")
        let sidecarInbounds = try XCTUnwrap(sidecarRoot["inbounds"] as? [[String: Any]])
        XCTAssertEqual(sidecarInbounds.count, 1)
        XCTAssertEqual(sidecarInbounds[0]["type"] as? String, "socks")
        XCTAssertEqual(sidecarInbounds[0]["tag"] as? String, "sidecar-in")
        XCTAssertEqual(sidecarInbounds[0]["listen"] as? String, "127.0.0.1")
        XCTAssertEqual(sidecarInbounds[0]["listen_port"] as? Int, 1)
        XCTAssertFalse(sidecarInbounds.contains { ($0["type"] as? String) == "tun" })
        let sidecarRoute = try XCTUnwrap(sidecarRoot["route"] as? [String: Any])
        XCTAssertNil(sidecarRoute["rule_set"], "Sidecar config must emit ZERO .srs rule sets")
        XCTAssertFalse(sidecarJSON.contains("fakeip"), "Sidecar config must emit ZERO FakeIP references")
        XCTAssertFalse(sidecarJSON.contains(".srs"), "Sidecar config must emit ZERO .srs references")
        let sidecarEndpoints = try XCTUnwrap(sidecarRoot["endpoints"] as? [[String: Any]])
        XCTAssertEqual(sidecarEndpoints.first?["type"] as? String, "wireguard")

        // Single-node probe config (regular outbound)
        let probeJSON = try SingBoxConfigGenerator.generateSingleNodeTestConfig(
            node: tuicNode,
            settings: settings
        )
        let probeRoot = try parseJSONObject(probeJSON)
        let probeOut = try findOutbound(in: probeRoot, tag: "test-proxy")
        XCTAssertEqual(probeOut["type"] as? String, "tuic")
        XCTAssertEqual((probeRoot["inbounds"] as? [[String: Any]])?.count, 0)
        XCTAssertEqual((probeRoot["route"] as? [String: Any])?["final"] as? String, "test-proxy")
        let probeDNSServers = try XCTUnwrap((probeRoot["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        XCTAssertEqual(probeDNSServers.count, 1)
        XCTAssertEqual(probeDNSServers[0]["type"] as? String, "local")

        // Single-node probe config (WireGuard endpoint)
        let wgProbeJSON = try SingBoxConfigGenerator.generateSingleNodeTestConfig(
            node: wgNode,
            settings: settings
        )
        let wgProbeRoot = try parseJSONObject(wgProbeJSON)
        let wgProbeEndpoints = try XCTUnwrap(wgProbeRoot["endpoints"] as? [[String: Any]])
        XCTAssertEqual(wgProbeEndpoints.first?["tag"] as? String, "test-proxy")
        XCTAssertEqual(wgProbeEndpoints.first?["type"] as? String, "wireguard")
        XCTAssertThrowsError(try SingBoxConfigGenerator.generate(nodes: [], activeNodeID: nil, settings: settings))
    }

    // MARK: - DualCorePlanner

    func testDualCorePlannerPreferencesAndGamingBypass() throws {
        let vlessPlain = makeSampleVLESSNode(name: "VLESS-Plain")
        let vlessXHTTP = makeSampleVLESSNode(
            name: "VLESS-XHTTP",
            transport: VPNTransportConfig(type: .xhttp, path: "/xhttp")
        )
        let tuicNode = makeTUICNode(name: "TUIC-SG")
        let fragAntiDPI = AntiDPIConfig.preset(.balanced)

        // .auto routing
        XCTAssertEqual(vlessPlain.resolvedCore(preference: .auto), .xray)
        XCTAssertEqual(tuicNode.resolvedCore(preference: .auto), .singbox)
        XCTAssertEqual(
            VPNNode(name: "AnyTLS", protocol: .anytls, server: "a.example", port: 443).resolvedCore(preference: .auto),
            .singbox
        )
        XCTAssertEqual(
            VPNNode(name: "STLS", protocol: .shadowtls, server: "s.example", port: 443).resolvedCore(preference: .auto),
            .singbox
        )
        XCTAssertEqual(
            VPNNode(name: "SSH", protocol: .ssh, server: "ssh.example", port: 22).resolvedCore(preference: .auto),
            .singbox
        )
        XCTAssertEqual(
            VPNNode(name: "Naive", protocol: .naive, server: "n.example", port: 443).resolvedCore(preference: .auto),
            .singbox
        )
        XCTAssertEqual(
            VPNNode(name: "TS", protocol: .tailscale, server: "ts.example", port: 443).resolvedCore(preference: .auto),
            .singbox
        )

        // .preferXray
        XCTAssertEqual(vlessPlain.resolvedCore(preference: .preferXray), .xray)
        XCTAssertEqual(tuicNode.resolvedCore(preference: .preferXray), .singbox)

        // .preferSingBox
        XCTAssertEqual(vlessPlain.resolvedCore(preference: .preferSingBox), .singbox)
        XCTAssertEqual(vlessXHTTP.resolvedCore(preference: .preferSingBox), .xray)
        XCTAssertEqual(vlessPlain.resolvedCore(preference: .preferSingBox, antiDPI: fragAntiDPI), .xray)

        // Gaming Mode UDP bypass runs sing-box directly on utun with zero sidecar
        let gamingSettings = VPNSettings(
            serviceRoutingNodeIDs: [ServiceRoutingGroup.streaming.rawValue: vlessXHTTP.id],
            gamingModeEnabled: true,
            coreEnginePreference: .preferSingBox
        )
        let gamingPlan = try DualCorePlanner.buildPlan(
            nodes: [vlessPlain, vlessXHTTP, tuicNode],
            activeNodeID: tuicNode.id,
            settings: gamingSettings,
            highMemoryProfile: true
        )
        XCTAssertEqual(gamingPlan.primaryCore, .singbox)
        XCTAssertFalse(gamingPlan.usesSidecar)
        XCTAssertNil(gamingPlan.sidecarConfigJSON)
        XCTAssertEqual(gamingPlan.effectiveCoreBadge, .singbox)
    }

    func testDualCorePlannerStandardVsTrollStoreSidecarAndEnvelope() throws {
        let tuicNode = makeTUICNode(name: "TUIC-SG")
        let xrayNode = makeSampleVLESSNode(name: "VLESS-Primary")
        let xrayDetourExit = makeSampleVLESSNode(name: "VLESS-Exit")
        var exitWithDetour = xrayDetourExit
        exitWithDetour.detourNodeID = tuicNode.id

        let mixedSettings = VPNSettings(
            routingMode: .rule,
            bypassLAN: false,
            serviceRoutingNodeIDs: [ServiceRoutingGroup.streaming.rawValue: tuicNode.id],
            coreEnginePreference: .auto
        )

        // Standard iOS (highMemoryProfile: false): Strict Single-Active-Core, NEVER spawns sidecar
        let standardPlan = try DualCorePlanner.buildPlan(
            nodes: [xrayNode, exitWithDetour, tuicNode],
            activeNodeID: xrayNode.id,
            settings: mixedSettings,
            highMemoryProfile: false
        )
        XCTAssertEqual(standardPlan.primaryCore, .xray)
        XCTAssertFalse(standardPlan.usesSidecar)
        XCTAssertNil(standardPlan.sidecarConfigJSON)
        XCTAssertTrue(standardPlan.sidecarBridgeOutbounds.isEmpty)
        XCTAssertEqual(standardPlan.effectiveCoreBadge, .xray)

        // TrollStore (highMemoryProfile: true): Lazy Sidecar dual-core with flat v26 SOCKS5 bridge & loopback direct rule
        let trollPlan = try DualCorePlanner.buildPlan(
            nodes: [xrayNode, exitWithDetour, tuicNode],
            activeNodeID: xrayNode.id,
            settings: mixedSettings,
            highMemoryProfile: true
        )
        XCTAssertEqual(trollPlan.primaryCore, .xray)
        XCTAssertTrue(trollPlan.usesSidecar)
        XCTAssertEqual(trollPlan.effectiveCoreBadge, .dual)
        let sidecarJSON = try XCTUnwrap(trollPlan.sidecarConfigJSON)
        let sidecarRoot = try parseJSONObject(sidecarJSON)
        XCTAssertNil(sidecarRoot["dns"])
        XCTAssertEqual(trollPlan.sidecarBridgeOutbounds.count, 1)
        let bridgeEntry = try XCTUnwrap(trollPlan.sidecarBridgeOutbounds.first)
        XCTAssertTrue(bridgeEntry.key.hasPrefix(DualCorePlanner.sidecarBridgeTagPrefix))
        XCTAssertEqual(bridgeEntry.value, "TUIC-SG")

        let primaryRoot = try parseJSONObject(trollPlan.primaryConfigJSON)
        let bridgeOut = try findOutbound(in: primaryRoot, tag: bridgeEntry.key)
        XCTAssertEqual(bridgeOut["protocol"] as? String, "socks")
        let bridgeSettings = try XCTUnwrap(bridgeOut["settings"] as? [String: Any])
        XCTAssertEqual(bridgeSettings["address"] as? String, "127.0.0.1")
        XCTAssertEqual(bridgeSettings["port"] as? Int, 1)
        XCTAssertNil(bridgeSettings["servers"], "Must use flat Xray v26 SOCKS5 schema without legacy servers array")
        XCTAssertNil(bridgeSettings["users"], "Placeholder must not embed legacy users array")

        let loopbackRule = try XCTUnwrap(findRoutingRule(in: primaryRoot, ruleTag: "loopback-direct"))
        XCTAssertEqual(loopbackRule["outboundTag"] as? String, "direct")
        XCTAssertEqual(loopbackRule["ip"] as? [String], ["127.0.0.0/8", "::1/128"])

        let pinnedRule = try XCTUnwrap(findRoutingRule(in: primaryRoot, ruleTag: "service-streaming-node"))
        XCTAssertEqual(pinnedRule["outboundTag"] as? String, bridgeEntry.key)

        let exitOut = try findOutbound(in: primaryRoot, tag: "VLESS-Exit")
        let exitSockopt = try XCTUnwrap((exitOut["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])
        XCTAssertEqual(exitSockopt["dialerProxy"] as? String, bridgeEntry.key)

        // DualCoreTunnelEnvelope Codable round-trip (allowSidecar: true vs false)
        let envelopeJSON = try trollPlan.encodedEnvelopeJSON(allowSidecar: true)
        let decoded = try JSONDecoder().decode(DualCoreTunnelEnvelope.self, from: Data(envelopeJSON.utf8))
        XCTAssertEqual(decoded.format, DualCoreTunnelEnvelope.formatMarker)
        XCTAssertEqual(decoded.primaryCore, .xray)
        XCTAssertTrue(decoded.allowSidecar)
        XCTAssertEqual(decoded.sidecarConfig, trollPlan.sidecarConfigJSON)
        XCTAssertEqual(decoded.sidecarBridgeOutbounds, trollPlan.sidecarBridgeOutbounds)
        XCTAssertEqual(decoded.effectiveCoreBadge, .dual)

        let strippedJSON = try trollPlan.encodedEnvelopeJSON(allowSidecar: false)
        let decodedStripped = try JSONDecoder().decode(DualCoreTunnelEnvelope.self, from: Data(strippedJSON.utf8))
        XCTAssertFalse(decodedStripped.allowSidecar)
        XCTAssertNil(decodedStripped.sidecarConfig)
        XCTAssertTrue(decodedStripped.sidecarBridgeOutbounds.isEmpty)
        XCTAssertEqual(decodedStripped.effectiveCoreBadge, .xray)

        // Homogenous TrollStore plan stays single-core
        let homogenousPlan = try DualCorePlanner.buildPlan(
            nodes: [xrayNode],
            activeNodeID: xrayNode.id,
            settings: VPNSettings(coreEnginePreference: .auto),
            highMemoryProfile: true
        )
        XCTAssertFalse(homogenousPlan.usesSidecar)
        XCTAssertEqual(homogenousPlan.effectiveCoreBadge, .xray)
    }

    // MARK: - RuleSetParser

    func testRuleSetParserFormatsCommentsAndBounds() {
        let input = """
        # Full-line hash comment
        // Slash comment
        ! AdBlock comment
        ; Semicolon comment
        payload:
          - 'DOMAIN-SUFFIX,Example.COM' # trailing comment
          - '+.wild.example.org'
          - ".dot.example.net"
          - 'DOMAIN,exact.example.com'
          - 'DOMAIN-KEYWORD,analytics'
          - 'IP-CIDR,192.0.2.0/24,no-resolve'
          - 'IP-CIDR6,2001:db8::/32,no-resolve'
        ||ads.doubleclick.net^
        ||tracker.example.io$third-party
        @@||allowed.example.io^
        0.0.0.0 ad.hosts.test
        127.0.0.1 localhost
        127.0.0.1 metric.hosts.test
        plain.domain.test
        198.51.100.10/32
        999.0.0.1/24
        1.2.3.4/33
        2001:db8::/129
        domain:prefix.example.com
        full:api.prefix.example.com
        keyword:telemetry
        geosite:category-ads
        """
        let parsed = RuleSetParser.parse(input)
        XCTAssertEqual(parsed.domains, [
            "domain:example.com",
            "domain:wild.example.org",
            "domain:dot.example.net",
            "full:exact.example.com",
            "keyword:analytics",
            "domain:ads.doubleclick.net",
            "domain:tracker.example.io",
            "domain:ad.hosts.test",
            "domain:metric.hosts.test",
            "domain:plain.domain.test",
            "domain:prefix.example.com",
            "full:api.prefix.example.com",
            "keyword:telemetry",
            "geosite:category-ads",
        ])
        XCTAssertEqual(parsed.cidrs, [
            "192.0.2.0/24",
            "2001:db8::/32",
            "198.51.100.10/32",
        ])
        XCTAssertEqual(parsed.totalCount, parsed.domains.count + parsed.cidrs.count)

        let tuple = RuleSetParser.parseTuple(input)
        XCTAssertEqual(tuple.domains, parsed.domains)
        XCTAssertEqual(tuple.cidrs, parsed.cidrs)

        // Bounds & edge cases
        let capped = RuleSetParser.parse(input, maxRules: 3)
        XCTAssertEqual(capped.totalCount, 3)
        XCTAssertTrue(RuleSetParser.parse(input, maxRules: 0).isEmpty)
        XCTAssertTrue(RuleSetParser.parse("").isEmpty)

        let oversizedDomain = String(repeating: "a", count: RuleSetParser.maxDomainLength + 1) + ".com"
        XCTAssertTrue(RuleSetParser.parse(oversizedDomain).isEmpty)
        XCTAssertTrue(RuleSetParser.isValidIPOrCIDR("10.0.0.0/8"))
        XCTAssertTrue(RuleSetParser.isValidIPOrCIDR("fd00::/8"))
        XCTAssertFalse(RuleSetParser.isValidIPOrCIDR("10.0.0.0/33"))
        XCTAssertFalse(RuleSetParser.isValidIPOrCIDR("fd00::/129"))
    }

    // MARK: - VPNSettings, Reset Helpers, Presets, Regional Bypass, Banking & VPNNode

    func testVPNSettingsV22FieldsAndLegacyDecode() throws {
        var settings = VPNSettings()
        XCTAssertEqual(settings.coreEnginePreference, .auto)
        XCTAssertTrue(settings.autoApplySettingsLive)
        XCTAssertFalse(settings.advancedSettingsMode)
        XCTAssertEqual(settings.appLockTimeout, .immediate)
        XCTAssertTrue(settings.strictTLSVerification)
        XCTAssertEqual(settings.lanSharingAutoOffMode, .onWiFiChange)
        XCTAssertFalse(settings.screenshotRedactionEnabled)
        XCTAssertEqual(settings.splitDNSDomains, [:])
        XCTAssertEqual(settings.networkAutoProfiles, [])
        XCTAssertEqual(settings.stealthAppIcon, "")
        XCTAssertEqual(settings.settingsSchemaVersion, VPNSettings.currentSchemaVersion)

        settings.coreEnginePreference = .preferSingBox
        settings.autoApplySettingsLive = false
        settings.advancedSettingsMode = true
        settings.appLockTimeout = .fiveMinutes
        settings.strictTLSVerification = false
        settings.lanSharingAutoOffMode = .fourHours
        settings.screenshotRedactionEnabled = true
        settings.splitDNSDomains = ["corp.internal": "10.0.0.53"]
        settings.networkAutoProfiles = [
            NetworkAutoProfile(name: "Office", matchType: .wifiSSID, ssid: "OfficeWiFi", action: .switchMode, routingMode: .global),
        ]
        settings.stealthAppIcon = "Utility"

        let encoded = try JSONEncoder().encode(settings)
        let decoded = try JSONDecoder().decode(VPNSettings.self, from: encoded)
        XCTAssertEqual(decoded, settings)

        // Legacy JSON missing all v2.2 keys, using old aliases and v1 defaults
        let legacyJSON = """
        {
            "blockAds": true,
            "trustedSSIDs": ["HomeWiFi"],
            "remoteDNS": "1.1.1.1",
            "urlTestURL": "http://cp.cloudflare.com/generate_204",
            "coreEnginePreference": "future_unknown_engine"
        }
        """
        let fromLegacy = try JSONDecoder().decode(VPNSettings.self, from: Data(legacyJSON.utf8))
        XCTAssertTrue(fromLegacy.adBlockEnabled)
        XCTAssertEqual(fromLegacy.trustedWiFiSSIDs, ["HomeWiFi"])
        XCTAssertEqual(fromLegacy.remoteDNS, VPNSettings.defaultRemoteDNS)
        XCTAssertEqual(fromLegacy.urlTestURL, "https://www.gstatic.com/generate_204")
        XCTAssertEqual(fromLegacy.coreEnginePreference, .auto)
        XCTAssertTrue(fromLegacy.strictTLSVerification)
        XCTAssertEqual(fromLegacy.appLockTimeout, .immediate)
        XCTAssertEqual(fromLegacy.lanSharingAutoOffMode, .onWiFiChange)
        XCTAssertEqual(fromLegacy.settingsSchemaVersion, VPNSettings.currentSchemaVersion)
    }

    func testVPNSettingsSectionResetsAndScenarioPresets() {
        let fresh = VPNSettings()

        // Mutate every section
        var settings = VPNSettings(
            routingMode: .global,
            tunMTU: 1280,
            tunStack: .gvisor,
            remoteDNS: "https://quad9.net/dns-query",
            directDNS: "223.5.5.5",
            blockQUIC: false,
            enableFakeIP: true,
            antiDPI: .preset(.aggressive),
            dnsPreset: .quad9,
            lanSharingEnabled: true,
            lanSharingPort: 10999,
            lanSharingUsername: "lanuser",
            lanSharingPassword: "lanpassword",
            lanSharingAutoShutoffOnWiFiChange: false,
            blockIPv6Leaks: false,
            enforceTLS12Minimum: false,
            gamingModeEnabled: true,
            coreEnginePreference: .preferSingBox,
            appLockTimeout: .never,
            strictTLSVerification: false,
            lanSharingAutoOffMode: .never,
            screenshotRedactionEnabled: true,
            splitDNSDomains: ["home.lan": "192.168.1.1"]
        )

        settings.resetNetworkSectionDefaults()
        XCTAssertEqual(settings.routingMode, fresh.routingMode)
        XCTAssertEqual(settings.tunMTU, fresh.tunMTU)
        XCTAssertEqual(settings.tunStack, fresh.tunStack)
        XCTAssertEqual(settings.gamingModeEnabled, fresh.gamingModeEnabled)
        XCTAssertEqual(settings.coreEnginePreference, fresh.coreEnginePreference)
        // Other sections untouched
        XCTAssertEqual(settings.remoteDNS, "https://quad9.net/dns-query")
        XCTAssertEqual(settings.antiDPI, .preset(.aggressive))
        XCTAssertTrue(settings.lanSharingEnabled)

        settings.resetDNSSectionDefaults()
        XCTAssertEqual(settings.remoteDNS, fresh.remoteDNS)
        XCTAssertEqual(settings.directDNS, fresh.directDNS)
        XCTAssertEqual(settings.dnsPreset, fresh.dnsPreset)
        XCTAssertEqual(settings.enableFakeIP, fresh.enableFakeIP)
        XCTAssertEqual(settings.blockIPv6Leaks, fresh.blockIPv6Leaks)
        XCTAssertEqual(settings.splitDNSDomains, [:])
        XCTAssertEqual(settings.strictTLSVerification, fresh.strictTLSVerification)
        XCTAssertEqual(settings.screenshotRedactionEnabled, fresh.screenshotRedactionEnabled)
        XCTAssertEqual(settings.appLockTimeout, fresh.appLockTimeout)
        // Anti-DPI & Sharing still mutated
        XCTAssertEqual(settings.antiDPI, .preset(.aggressive))
        XCTAssertTrue(settings.lanSharingEnabled)

        settings.strictTLSVerification = false
        settings.resetAntiDPISectionDefaults()
        XCTAssertEqual(settings.antiDPI, fresh.antiDPI)
        XCTAssertEqual(settings.blockQUIC, fresh.blockQUIC)
        XCTAssertEqual(settings.enforceTLS12Minimum, fresh.enforceTLS12Minimum)
        XCTAssertEqual(settings.strictTLSVerification, fresh.strictTLSVerification)
        XCTAssertTrue(settings.lanSharingEnabled)

        settings.resetSharingSectionDefaults()
        XCTAssertEqual(settings.lanSharingEnabled, fresh.lanSharingEnabled)
        XCTAssertEqual(settings.lanSharingPort, fresh.lanSharingPort)
        XCTAssertEqual(settings.lanSharingUsername, fresh.lanSharingUsername)
        XCTAssertEqual(settings.lanSharingPassword, fresh.lanSharingPassword)
        XCTAssertEqual(settings.lanSharingAutoShutoffOnWiFiChange, fresh.lanSharingAutoShutoffOnWiFiChange)
        XCTAssertEqual(settings.lanSharingAutoOffMode, fresh.lanSharingAutoOffMode)

        // All 4 scenario presets
        settings.applyScenarioPreset(.gamingLowPing)
        XCTAssertTrue(settings.gamingModeEnabled)
        XCTAssertTrue(settings.enableTCPFastOpen)
        XCTAssertFalse(settings.blockQUIC)
        XCTAssertEqual(settings.tunMTU, 1360)
        XCTAssertEqual(settings.urlTestIntervalSeconds, 120)

        settings.applyScenarioPreset(.weak5GAntiCensorship)
        XCTAssertFalse(settings.gamingModeEnabled)
        XCTAssertEqual(settings.tunStack, .mixed)
        XCTAssertEqual(settings.tunMTU, 1280)
        XCTAssertTrue(settings.enableFakeIP)
        XCTAssertTrue(settings.blockQUIC)
        XCTAssertEqual(settings.antiDPI, .preset(.balanced))
        XCTAssertEqual(settings.failoverThreshold, 2)

        settings.applyScenarioPreset(.batterySaver)
        XCTAssertTrue(settings.enableMultiplex)
        XCTAssertFalse(settings.enableTCPFastOpen)
        XCTAssertFalse(settings.autoVerifyIP)
        XCTAssertEqual(settings.urlTestIntervalSeconds, 600)

        settings.applyScenarioPreset(.dailyBalanced)
        XCTAssertEqual(settings.tunStack, .system)
        XCTAssertEqual(settings.tunMTU, 0)
        XCTAssertFalse(settings.enableMultiplex)
        XCTAssertFalse(settings.enableFakeIP)
        XCTAssertTrue(settings.blockQUIC)
        XCTAssertEqual(settings.antiDPI, .preset(.off))
        XCTAssertEqual(settings.coreEnginePreference, .auto)
    }

    func testRegionalBypassBankingGroupDisplayNameAndHealthCap() {
        // Expanded Cambodia & SEA bypass domains
        let khDomains = RegionalBypassCountry.kh.curatedBypassDomains
        XCTAssertTrue(khDomains.contains("ababank.com"))
        XCTAssertTrue(khDomains.contains("acledabank.com.kh"))
        XCTAssertTrue(khDomains.contains("bakong.nbc.gov.kh"))
        XCTAssertTrue(khDomains.contains("payway.com.kh"))
        XCTAssertTrue(khDomains.contains("nham24.com"))
        XCTAssertTrue(khDomains.contains("foodpanda.com.kh"))

        XCTAssertTrue(RegionalBypassCountry.vn.curatedBypassDomains.contains("vietcombank.com.vn"))
        XCTAssertTrue(RegionalBypassCountry.th.curatedBypassDomains.contains("kasikornbank.com"))
        XCTAssertTrue(RegionalBypassCountry.sg.curatedBypassDomains.contains("singpass.gov.sg"))
        XCTAssertTrue(RegionalBypassCountry.id.curatedBypassDomains.contains("bca.co.id"))

        // .banking service routing group
        XCTAssertTrue(ServiceRoutingGroup.allCases.contains(.banking))
        XCTAssertEqual(ServiceRoutingGroup.banking.displayName, "Banking & Finance")
        XCTAssertTrue(ServiceRoutingGroup.banking.domains.contains("ababank.com"))
        XCTAssertTrue(ServiceRoutingGroup.banking.domains.contains("bakong.nbc.gov.kh"))
        XCTAssertTrue(ServiceRoutingGroup.banking.domains.contains("paypal.com"))

        // VPNNode.autoCleanedDisplayName
        let messyNode = makeSampleVLESSNode(name: "🇸🇬 🔥 Singapore Fast | 120GB/200GB | Expire: 2027-01-01")
        XCTAssertEqual(messyNode.autoCleanedDisplayName, "🇸🇬 Singapore Fast")

        var customNamed = messyNode
        customNamed.customDisplayName = "  My Custom Node  "
        XCTAssertEqual(customNamed.autoCleanedDisplayName, "My Custom Node")

        // VPNNode.appendHealthSample negative clamp + 24-entry cap
        var healthNode = makeSampleVLESSNode(name: "Health-Test")
        let baseDate = Date(timeIntervalSince1970: 1_700_000_000)
        healthNode.appendHealthSample(latencyMs: -5, success: false, timestamp: baseDate.addingTimeInterval(-1))
        XCTAssertEqual(healthNode.latencyHistory.first?.latencyMs, 0)
        for i in 0..<30 {
            healthNode.appendHealthSample(
                latencyMs: i * 10,
                success: i % 2 == 0,
                timestamp: baseDate.addingTimeInterval(Double(i))
            )
        }
        XCTAssertEqual(healthNode.latencyHistory.count, 24)
        XCTAssertEqual(healthNode.latencyHistory.first?.latencyMs, 60)
        XCTAssertEqual(healthNode.latencyHistory.last?.latencyMs, 290)
    }

    func testStep8RoutingLabelsAndInterfaceSettingsCompatibility() throws {
        XCTAssertEqual(RoutingMode.rule.displayName, "Smart (Auto)")
        XCTAssertEqual(RoutingMode.global.displayName, "All Traffic")
        XCTAssertEqual(RoutingMode.direct.displayName, "Bypass All")
        XCTAssertEqual(RoutingMode.rule.rawValue, "rule")
        XCTAssertEqual(RoutingMode.global.rawValue, "global")
        XCTAssertEqual(RoutingMode.direct.rawValue, "direct")

        let defaults = VPNSettings()
        XCTAssertTrue(defaults.showFloatingStatusBar)
        XCTAssertTrue(defaults.showExitMap)

        let fromEmpty = try JSONDecoder().decode(VPNSettings.self, from: Data("{}".utf8))
        XCTAssertTrue(fromEmpty.showFloatingStatusBar)
        XCTAssertTrue(fromEmpty.showExitMap)

        var disabled = VPNSettings(showFloatingStatusBar: false, showExitMap: false)
        let encoded = try JSONEncoder().encode(disabled)
        let decoded = try JSONDecoder().decode(VPNSettings.self, from: encoded)
        XCTAssertFalse(decoded.showFloatingStatusBar)
        XCTAssertFalse(decoded.showExitMap)
        XCTAssertEqual(decoded, disabled)

        disabled.showFloatingStatusBar = true
        let roundTripped = try JSONDecoder().decode(VPNSettings.self, from: JSONEncoder().encode(disabled))
        XCTAssertTrue(roundTripped.showFloatingStatusBar)
        XCTAssertFalse(roundTripped.showExitMap)
    }
}
