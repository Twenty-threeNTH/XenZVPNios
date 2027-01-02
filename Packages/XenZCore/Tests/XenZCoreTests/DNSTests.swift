import Foundation
import XCTest
@testable import XenZCore

final class DNSTests: XCTestCase {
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
        if !XrayConfigGenerator.isIPAddress(XrayConfigGenerator.defaultDirectDoHHost) {
            XCTAssertEqual(cfHosts["unfiltered.adguard-dns.com"], ["94.140.140.140", "94.140.140.141"])
        }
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
        if !XrayConfigGenerator.isIPAddress(XrayConfigGenerator.defaultDirectDoHHost) {
            XCTAssertTrue(bootstrapDomains.contains("full:\(XrayConfigGenerator.defaultDirectDoHHost)"))
        }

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

    func testCustomDoHPreResolvedPinningAndExpandedBootstrapHosts() throws {
        let node = makeSampleVLESSNode(name: "DNS-Bootstrap-Node")

        // 1. Expanded well-known DoH hosts pin automatically when configured as remoteDNS / directDNS
        let pairs: [(remote: String, remoteHost: String, expectedRemoteV4: [String], direct: String, directHost: String, expectedDirectV4: [String])] = [
            (
                remote: "https://dns.mullvad.net/dns-query",
                remoteHost: "dns.mullvad.net",
                expectedRemoteV4: ["194.242.2.2"],
                direct: "https://doh.dns.sb/dns-query",
                directHost: "doh.dns.sb",
                expectedDirectV4: ["185.222.222.222", "45.11.45.11"]
            ),
            (
                remote: "https://family.cloudflare-dns.com/dns-query",
                remoteHost: "family.cloudflare-dns.com",
                expectedRemoteV4: ["1.1.1.3", "1.0.0.3"],
                direct: "https://dns.adguard.com/dns-query",
                directHost: "dns.adguard.com",
                expectedDirectV4: ["94.140.14.14", "94.140.15.15"]
            ),
        ]

        for pair in pairs {
            var settings = VPNSettings()
            settings.dnsPreset = .custom
            settings.enableIPv6 = false
            settings.remoteDNS = pair.remote
            settings.directDNS = pair.direct

            let json = try XrayConfigGenerator.generate(
                nodes: [node],
                activeNodeID: node.id,
                settings: settings,
                networkHasIPv4: true
            )
            let root = try parseJSONObject(json)
            let hosts = try XCTUnwrap((root["dns"] as? [String: Any])?["hosts"] as? [String: [String]])
            XCTAssertEqual(hosts[pair.remoteHost], pair.expectedRemoteV4)
            XCTAssertEqual(hosts[pair.directHost], pair.expectedDirectV4)

            let hijack = try XCTUnwrap(findRoutingRule(in: root, ruleTag: "dns-hijack"))
            XCTAssertEqual(hijack["network"] as? String, "udp")
            XCTAssertEqual(hijack["port"] as? String, "53")
        }

        // 2. Custom DoH host pre-resolved pinning respects enableIPv6 filtering
        var customSettings = VPNSettings()
        customSettings.dnsPreset = .custom
        customSettings.remoteDNS = "https://my-private-doh.example.com/dns-query"
        let customPreResolved = [
            "my-private-doh.example.com": ["198.51.100.10", "2001:db8::10"],
        ]

        customSettings.enableIPv6 = false
        let v4OnlyJSON = try XrayConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: customSettings,
            preResolvedHosts: customPreResolved,
            networkHasIPv4: true
        )
        let v4OnlyRoot = try parseJSONObject(v4OnlyJSON)
        let v4OnlyHosts = try XCTUnwrap((v4OnlyRoot["dns"] as? [String: Any])?["hosts"] as? [String: [String]])
        XCTAssertEqual(v4OnlyHosts["my-private-doh.example.com"], ["198.51.100.10"])
        let v4Hijack = try XCTUnwrap(findRoutingRule(in: v4OnlyRoot, ruleTag: "dns-hijack"))
        XCTAssertEqual(v4Hijack["network"] as? String, "udp")
        XCTAssertEqual(v4Hijack["port"] as? String, "53")

        customSettings.enableIPv6 = true
        let dualStackJSON = try XrayConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: customSettings,
            preResolvedHosts: customPreResolved,
            networkHasIPv4: true
        )
        let dualStackRoot = try parseJSONObject(dualStackJSON)
        let dualStackHosts = try XCTUnwrap((dualStackRoot["dns"] as? [String: Any])?["hosts"] as? [String: [String]])
        XCTAssertEqual(dualStackHosts["my-private-doh.example.com"], ["198.51.100.10", "2001:db8::10"])
        let dualHijack = try XCTUnwrap(findRoutingRule(in: dualStackRoot, ruleTag: "dns-hijack"))
        XCTAssertEqual(dualHijack["network"] as? String, "udp")
        XCTAssertEqual(dualHijack["port"] as? String, "53")
    }

    func testDNSReliabilityFallbacksAllowlistAndHijackQType() throws {
        XCTAssertEqual(XrayConfigGenerator.defaultDirectDoHAddress, "https+local://1.1.1.1/dns-query")
        XCTAssertNil(
            XrayConfigGenerator.normalizeDNSAddress("local", isDirect: true, fallback: "local").host
        )

        let node = makeSampleVLESSNode(name: "DNS-Fallback-Node")

        // Google remote -> dns-remote-fallback uses 1.1.1.1; AdBlock off so effectiveRemoteDNS is dns.google.
        var googleSettings = VPNSettings()
        googleSettings.routingMode = .rule
        googleSettings.adBlockEnabled = false
        googleSettings.enableFakeIP = false
        googleSettings.bypassAPNs = true
        googleSettings.adBlockAllowlist = ["doubleclick.net"]
        googleSettings.customRules = [
            CustomRoutingRule(matchType: .domainSuffix, value: "allowed.example.com", action: .proxy),
        ]
        googleSettings.applyDNSPreset(.google)

        let googleJSON = try XrayConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: googleSettings,
            geoAssets: .none,
            networkHasIPv4: true
        )
        let googleRoot = try parseJSONObject(googleJSON)

        let directServer = try XCTUnwrap(findDNSServer(in: googleRoot, tag: "dns-direct"))
        XCTAssertEqual(directServer["skipFallback"] as? Bool, false)
        let directFallback = try XCTUnwrap(findDNSServer(in: googleRoot, tag: "dns-direct-fallback"))
        XCTAssertEqual(directFallback["address"] as? String, "udp+local://8.8.8.8:53")
        XCTAssertEqual(directFallback["skipFallback"] as? Bool, true)

        let googleFallback = try XCTUnwrap(findDNSServer(in: googleRoot, tag: "dns-remote-fallback"))
        XCTAssertEqual(googleFallback["address"] as? String, "https://1.1.1.1/dns-query")
        let googleRemoteRule = try XCTUnwrap(findRoutingRule(in: googleRoot, ruleTag: "dns-remote-proxy"))
        let googleInbounds = try XCTUnwrap(googleRemoteRule["inboundTag"] as? [String])
        XCTAssertTrue(googleInbounds.contains("dns-remote-fallback"))

        let allowlistServer = try XCTUnwrap(findDNSServer(in: googleRoot, tag: "dns-allowlist"))
        XCTAssertEqual(allowlistServer["address"] as? String, "https://1.1.1.1/dns-query")

        let dnsOut = try findOutbound(in: googleRoot, tag: "dns-out")
        let dnsOutRules = try XCTUnwrap((dnsOut["settings"] as? [String: Any])?["rules"] as? [[String: Any]])
        let allowlistHijack = try XCTUnwrap(dnsOutRules.first(where: { rule in
            rule["action"] as? String == "hijack"
                && (rule["domain"] as? [String])?.contains("domain:doubleclick.net") == true
        }))
        XCTAssertEqual(allowlistHijack["qType"] as? String, "1,28")
        let customAllowHijack = try XCTUnwrap(dnsOutRules.first(where: { rule in
            rule["action"] as? String == "hijack"
                && (rule["domain"] as? [String])?.contains("domain:allowed.example.com") == true
        }))
        XCTAssertEqual(customAllowHijack["qType"] as? String, "1,28")

        // 1.1.1.1 remote -> dns-remote-fallback flips to 8.8.8.8 and is routed via dns-remote-proxy.
        var cfIPSettings = googleSettings
        cfIPSettings.dnsPreset = .custom
        cfIPSettings.remoteDNS = "https://1.1.1.1/dns-query"

        let cfIPJSON = try XrayConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: cfIPSettings,
            geoAssets: .none,
            networkHasIPv4: true
        )
        let cfIPRoot = try parseJSONObject(cfIPJSON)
        let cfIPFallback = try XCTUnwrap(findDNSServer(in: cfIPRoot, tag: "dns-remote-fallback"))
        XCTAssertEqual(cfIPFallback["address"] as? String, "https://8.8.8.8/dns-query")
        let cfIPRemoteRule = try XCTUnwrap(findRoutingRule(in: cfIPRoot, ruleTag: "dns-remote-proxy"))
        let cfIPInbounds = try XCTUnwrap(cfIPRemoteRule["inboundTag"] as? [String])
        XCTAssertTrue(cfIPInbounds.contains("dns-remote-fallback"))

        // SingBoxConfigGenerator allowlist-dns uses 1.1.1.1 when remote DNS is filtering.
        var sbSettings = VPNSettings()
        sbSettings.routingMode = .rule
        sbSettings.adBlockEnabled = true
        sbSettings.applyDNSPreset(.adguard)
        sbSettings.adBlockAllowlist = ["doubleclick.net"]

        let sbJSON = try SingBoxConfigGenerator.generate(
            nodes: [node],
            activeNodeID: node.id,
            settings: sbSettings,
            networkHasIPv4: true
        )
        let sbRoot = try parseJSONObject(sbJSON)
        let sbServers = try XCTUnwrap((sbRoot["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        let sbAllowlist = try XCTUnwrap(sbServers.first(where: { $0["tag"] as? String == "allowlist-dns" }))
        XCTAssertEqual(sbAllowlist["server"] as? String, "1.1.1.1")
    }
}
