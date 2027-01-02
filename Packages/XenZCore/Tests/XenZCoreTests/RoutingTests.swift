#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import XCTest
@testable import XenZCore

final class RoutingTests: XCTestCase {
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
            XCTAssertEqual(level0["uplinkOnly"] as? Int, 2)
            XCTAssertEqual(level0["downlinkOnly"] as? Int, 5)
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
            XCTAssertEqual(wgSettings["address"] as? [String], ["10.0.0.2/32"])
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
        if !XrayConfigGenerator.isIPAddress(XrayConfigGenerator.defaultDirectDoHHost) {
            XCTAssertEqual(dnsHosts["unfiltered.adguard-dns.com"], ["94.140.140.140", "94.140.140.141"])
        }
        XCTAssertEqual(dnsHosts["dns.google"], ["8.8.8.8", "8.8.4.4"])
        let dnsServers = try XCTUnwrap(dns["servers"] as? [[String: Any]])
        let tags = dnsServers.compactMap { $0["tag"] as? String }
        XCTAssertEqual(tags.count, Set(tags).count)
        XCTAssertTrue(tags.contains("dns-speedtest"))
        XCTAssertTrue(tags.contains("dns-allowlist"))
        XCTAssertTrue(tags.contains("dns-bootstrap"))
        XCTAssertTrue(tags.contains("dns-direct"))
        XCTAssertTrue(tags.contains("dns-remote"))
        XCTAssertEqual(AdBlockRules.exitIPProbeDomains, ["speed.cloudflare.com", "ipinfo.io", "api.ipapi.is", "ipwho.is", "api.ip.sb", "checkip.amazonaws.com", "ifconfig.me", "api64.ipify.org", "api4.ipify.org", "api6.ipify.org"])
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
            XCTAssertEqual(level["uplinkOnly"] as? Int, 2)
            XCTAssertEqual(level["downlinkOnly"] as? Int, 5)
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

    func testFixBrokenDomainSimulateAndThreeLayerAllowlist() throws {
        let blockedSuffix = "doubleclick.net"
        let testHost = "ads.doubleclick.net"
        XCTAssertTrue(AdBlockRules.domainSuffixes.contains(blockedSuffix))

        let node = makeSampleVLESSNode(name: "Allowlist-Node")
        var settings = VPNSettings()
        settings.routingMode = .rule
        settings.adBlockEnabled = true

        // 1. Baseline: domain is blocked by AdBlock
        let blockedMatch = XrayConfigGenerator.simulateRouteMatch(input: testHost, settings: settings)
        XCTAssertEqual(blockedMatch.ruleTag, "adblock")
        XCTAssertEqual(blockedMatch.outboundTarget, "block")
        XCTAssertEqual(blockedMatch.dnsLayer, "dns-out (NXDOMAIN)")
        XCTAssertFalse(blockedMatch.isAllowlisted)

        // 2. Allowlist only: bypasses AdBlock + AdGuard DoH and routes via proxy
        settings.adBlockAllowlist = [blockedSuffix]
        let proxyAllowMatch = XrayConfigGenerator.simulateRouteMatch(input: testHost, settings: settings)
        XCTAssertEqual(proxyAllowMatch.ruleTag, "allowlist-bypass")
        XCTAssertEqual(proxyAllowMatch.outboundTarget, "proxy")
        XCTAssertEqual(proxyAllowMatch.dnsLayer, "dns-allowlist")
        XCTAssertTrue(proxyAllowMatch.isAllowlisted)

        let proxyAllowRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: settings)
        )
        let proxyDNSServer = try XCTUnwrap(findDNSServer(in: proxyAllowRoot, tag: "dns-allowlist"))
        XCTAssertTrue((proxyDNSServer["domains"] as? [String] ?? []).contains("domain:\(blockedSuffix)"))
        XCTAssertNil(findDNSServer(in: proxyAllowRoot, tag: "dns-allowlist-direct"))
        let proxyRule = try XCTUnwrap(findRoutingRule(in: proxyAllowRoot, ruleTag: "allowlist-bypass"))
        XCTAssertTrue((proxyRule["domain"] as? [String] ?? []).contains("domain:\(blockedSuffix)"))
        let adBlockRuleAfterAllow = try XCTUnwrap(findRoutingRule(in: proxyAllowRoot, ruleTag: "adblock"))
        XCTAssertFalse((adBlockRuleAfterAllow["domain"] as? [String] ?? []).contains("domain:\(blockedSuffix)"))

        // 3. Allowlist + customBypassDomains: routes direct across all three layers
        settings.customBypassDomains = [blockedSuffix]
        let directAllowMatch = XrayConfigGenerator.simulateRouteMatch(input: testHost, settings: settings)
        XCTAssertEqual(directAllowMatch.ruleTag, "allowlist-bypass-direct")
        XCTAssertEqual(directAllowMatch.outboundTarget, "direct")
        XCTAssertEqual(directAllowMatch.dnsLayer, "dns-allowlist-direct")
        XCTAssertTrue(directAllowMatch.isAllowlisted)

        let directAllowRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(nodes: [node], activeNodeID: node.id, settings: settings)
        )
        let directDNSServer = try XCTUnwrap(findDNSServer(in: directAllowRoot, tag: "dns-allowlist-direct"))
        XCTAssertTrue((directDNSServer["domains"] as? [String] ?? []).contains("domain:\(blockedSuffix)"))
        XCTAssertNil(findDNSServer(in: directAllowRoot, tag: "dns-allowlist"))
        let directRule = try XCTUnwrap(findRoutingRule(in: directAllowRoot, ruleTag: "allowlist-bypass-direct"))
        XCTAssertEqual(directRule["outboundTag"] as? String, "direct")

        // 4. Removing from customBypassDomains flips back to allowlist-bypass / proxy
        settings.customBypassDomains = []
        settings.customRules = [CustomRoutingRule(matchType: .domainSuffix, value: blockedSuffix, action: .proxy)]
        let forcedProxyMatch = XrayConfigGenerator.simulateRouteMatch(input: testHost, settings: settings)
        XCTAssertEqual(forcedProxyMatch.ruleTag, "allowlist-bypass")
        XCTAssertEqual(forcedProxyMatch.outboundTarget, "proxy")
        XCTAssertEqual(forcedProxyMatch.dnsLayer, "dns-allowlist")
        XCTAssertTrue(forcedProxyMatch.isAllowlisted)

        // 5. Removing from adBlockAllowlist restores AdBlock enforcement while AdBlock is enabled
        settings.adBlockAllowlist = []
        let reblockedMatch = XrayConfigGenerator.simulateRouteMatch(input: testHost, settings: settings)
        XCTAssertEqual(reblockedMatch.ruleTag, "adblock")
        XCTAssertEqual(reblockedMatch.outboundTarget, "block")
        XCTAssertFalse(reblockedMatch.isAllowlisted)

        // 6. Disabling AdBlock lets the explicit custom proxy rule take effect
        settings.adBlockEnabled = false
        let customProxyMatch = XrayConfigGenerator.simulateRouteMatch(input: testHost, settings: settings)
        XCTAssertEqual(customProxyMatch.ruleTag, "custom-proxy-0")
        XCTAssertEqual(customProxyMatch.outboundTarget, "proxy")
        XCTAssertEqual(customProxyMatch.dnsLayer, "dns-remote")
        XCTAssertFalse(customProxyMatch.isAllowlisted)
    }

    func testMultiNodePolicyGroupsPerServiceRoutingAndSimulateMatch() throws {
        let defaultNode = makeSampleVLESSNode(name: "Default-Node")
        let aiNode = makeSampleVLESSNode(name: "AI-US")
        let streamingNode = makeSampleVLESSNode(name: "Streaming-JP")
        let gamingNode = makeSampleVLESSNode(name: "Gaming-SG")
        let nodes = [defaultNode, aiNode, streamingNode, gamingNode]

        let nodeTags = XrayConfigGenerator.outboundTagMap(for: nodes)
        let defaultTag = try XCTUnwrap(nodeTags[defaultNode.id])
        let aiTag = try XCTUnwrap(nodeTags[aiNode.id])
        let streamingTag = try XCTUnwrap(nodeTags[streamingNode.id])
        let gamingTag = try XCTUnwrap(nodeTags[gamingNode.id])
        XCTAssertEqual(Set([defaultTag, aiTag, streamingTag, gamingTag]).count, 4)

        var settings = VPNSettings()
        settings.routingMode = .rule
        settings.serviceRoutingNodeIDs = [
            ServiceRoutingGroup.ai.rawValue: aiNode.id,
            ServiceRoutingGroup.streaming.rawValue: streamingNode.id,
            ServiceRoutingGroup.gaming.rawValue: gamingNode.id,
        ]
        // Also set `.proxy` overrides to confirm pinned groups never emit duplicate `service-*-proxy` rules.
        settings.serviceRoutingOverrides = [
            ServiceRoutingGroup.ai.rawValue: .proxy,
            ServiceRoutingGroup.streaming.rawValue: .proxy,
            ServiceRoutingGroup.gaming.rawValue: .proxy,
        ]

        let root = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: nodes,
                activeNodeID: defaultNode.id,
                settings: settings
            )
        )
        let aiRule = try XCTUnwrap(findRoutingRule(in: root, ruleTag: "service-ai-node"))
        XCTAssertEqual(aiRule["outboundTag"] as? String, aiTag)
        let streamingRule = try XCTUnwrap(findRoutingRule(in: root, ruleTag: "service-streaming-node"))
        XCTAssertEqual(streamingRule["outboundTag"] as? String, streamingTag)
        let gamingRule = try XCTUnwrap(findRoutingRule(in: root, ruleTag: "service-gaming-node"))
        XCTAssertEqual(gamingRule["outboundTag"] as? String, gamingTag)

        XCTAssertNil(findRoutingRule(in: root, ruleTag: "service-ai-proxy"))
        XCTAssertNil(findRoutingRule(in: root, ruleTag: "service-streaming-proxy"))
        XCTAssertNil(findRoutingRule(in: root, ruleTag: "service-gaming-proxy"))

        let serviceNodeTags: [String: String] = [
            ServiceRoutingGroup.ai.rawValue: aiTag,
            ServiceRoutingGroup.streaming.rawValue: streamingTag,
            ServiceRoutingGroup.gaming.rawValue: gamingTag,
        ]
        let aiMatch = XrayConfigGenerator.simulateRouteMatch(
            input: "chatgpt.com",
            settings: settings,
            activeNodeTag: defaultTag,
            geoAssets: .none,
            serviceNodeTags: serviceNodeTags
        )
        XCTAssertEqual(aiMatch.ruleTag, "service-ai-node")
        XCTAssertEqual(aiMatch.outboundTarget, aiTag)

        // Explicit `.direct` and `.block` overrides take precedence over `serviceRoutingNodeIDs`.
        var overrideSettings = settings
        overrideSettings.serviceRoutingOverrides[ServiceRoutingGroup.ai.rawValue] = .direct
        overrideSettings.serviceRoutingOverrides[ServiceRoutingGroup.gaming.rawValue] = .block

        let overrideRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: nodes,
                activeNodeID: defaultNode.id,
                settings: overrideSettings
            )
        )
        let aiDirectRule = try XCTUnwrap(findRoutingRule(in: overrideRoot, ruleTag: "service-ai-direct"))
        XCTAssertEqual(aiDirectRule["outboundTag"] as? String, "direct")
        XCTAssertNil(findRoutingRule(in: overrideRoot, ruleTag: "service-ai-node"))

        let gamingBlockRule = try XCTUnwrap(findRoutingRule(in: overrideRoot, ruleTag: "service-gaming-block"))
        XCTAssertEqual(gamingBlockRule["outboundTag"] as? String, "block")
        XCTAssertNil(findRoutingRule(in: overrideRoot, ruleTag: "service-gaming-node"))

        let streamingStillPinned = try XCTUnwrap(findRoutingRule(in: overrideRoot, ruleTag: "service-streaming-node"))
        XCTAssertEqual(streamingStillPinned["outboundTag"] as? String, streamingTag)
        XCTAssertNil(findRoutingRule(in: overrideRoot, ruleTag: "service-streaming-proxy"))

        let overrideAIMatch = XrayConfigGenerator.simulateRouteMatch(
            input: "chatgpt.com",
            settings: overrideSettings,
            activeNodeTag: defaultTag,
            geoAssets: .none,
            serviceNodeTags: serviceNodeTags
        )
        XCTAssertEqual(overrideAIMatch.ruleTag, "service-ai-direct")
        XCTAssertEqual(overrideAIMatch.outboundTarget, "direct")

        let overrideGamingMatch = XrayConfigGenerator.simulateRouteMatch(
            input: "steampowered.com",
            settings: overrideSettings,
            activeNodeTag: defaultTag,
            geoAssets: .none,
            serviceNodeTags: serviceNodeTags
        )
        XCTAssertEqual(overrideGamingMatch.ruleTag, "service-gaming-block")
        XCTAssertEqual(overrideGamingMatch.outboundTarget, "block")
    }

    func testSpeedCloudflareIncludedInExitIPProbeDomains() throws {
        XCTAssertTrue(AdBlockRules.exitIPProbeDomains.contains("speed.cloudflare.com"))
        XCTAssertEqual(AdBlockRules.exitIPProbeDomains.first, "speed.cloudflare.com")

        let node = makeSampleVLESSNode(name: "CF-Probe")
        var settings = VPNSettings()
        settings.routingMode = .rule

        let root = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [node],
                activeNodeID: node.id,
                settings: settings
            )
        )
        let speedtestRule = try XCTUnwrap(findRoutingRule(in: root, ruleTag: "speedtest-allow"))
        let domains = try XCTUnwrap(speedtestRule["domain"] as? [String])
        XCTAssertTrue(domains.contains("domain:speed.cloudflare.com"))
        XCTAssertEqual(
            XrayConfigGenerator.simulateRouteMatch(input: "speed.cloudflare.com", settings: settings).ruleTag,
            "speedtest-allow"
        )
    }

    func testWARPRoutingGuardsProtectEndpointAndAPI() throws {
        let warpNode = VPNNode(
            name: "CF-WARP",
            protocol: .wireguard,
            server: "162.159.192.1",
            port: 2408,
            privateKey: "priv",
            publicKey: VPNNode.cloudflareWARPDefaultPublicKey,
            reserved: [1, 2, 3]
        )

        func assertGuards(in root: [String: Any]) throws {
            let rules = try XCTUnwrap((root["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
            let idxByTag = Dictionary(uniqueKeysWithValues: rules.enumerated().compactMap { i, r in
                (r["ruleTag"] as? String).map { ($0, i) }
            })

            let apiIdx = try XCTUnwrap(idxByTag["warp-api-allow"])
            let endpointIdx = try XCTUnwrap(idxByTag["warp-endpoint-direct"])
            let adblockIdx = try XCTUnwrap(idxByTag["adblock"])
            let ipv6Idx = try XCTUnwrap(idxByTag["block-ipv6-leak"])
            let quicIdx = try XCTUnwrap(idxByTag["block-quic"])

            let apiRule = rules[apiIdx]
            XCTAssertEqual(apiRule["domain"] as? [String], ["domain:api.cloudflareclient.com"])
            XCTAssertLessThan(apiIdx, adblockIdx)
            XCTAssertLessThan(apiIdx, quicIdx)

            let endpointRule = rules[endpointIdx]
            XCTAssertEqual(endpointRule["network"] as? String, "udp")
            XCTAssertEqual(endpointRule["outboundTag"] as? String, "direct")
            let ips = try XCTUnwrap(endpointRule["ip"] as? [String])
            XCTAssertTrue(ips.contains("162.159.192.1/32"))
            XCTAssertTrue(ips.contains("162.159.192.0/21"))
            let portString = try XCTUnwrap(endpointRule["port"] as? String)
            let ports = Set(portString.split(separator: ",").compactMap { Int($0) })
            for expectedPort in [500, 1701, 2408, 4500] {
                XCTAssertTrue(ports.contains(expectedPort), "Expected port \(expectedPort) in \(portString)")
            }
            XCTAssertLessThan(endpointIdx, ipv6Idx)
            XCTAssertLessThan(endpointIdx, quicIdx)
        }

        var ruleSettings = VPNSettings()
        ruleSettings.routingMode = .rule
        ruleSettings.blockQUIC = true
        ruleSettings.blockIPv6Leaks = true
        ruleSettings.adBlockEnabled = true
        let ruleRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [warpNode],
                activeNodeID: warpNode.id,
                settings: ruleSettings
            )
        )
        try assertGuards(in: ruleRoot)

        var globalSettings = ruleSettings
        globalSettings.routingMode = .global
        let globalRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [warpNode],
                activeNodeID: warpNode.id,
                settings: globalSettings
            )
        )
        try assertGuards(in: globalRoot)

        XCTAssertEqual(
            AdBlockRules.exitIPProbeDomains,
            ["speed.cloudflare.com", "ipinfo.io", "api.ipapi.is", "ipwho.is", "api.ip.sb", "checkip.amazonaws.com", "ifconfig.me", "api64.ipify.org", "api4.ipify.org", "api6.ipify.org"]
        )

        // Detoured WARP node must not emit warp-endpoint-direct
        let relay = makeSampleVLESSNode(name: "Relay", server: "203.0.113.10")
        let detouredWARP = VPNNode(
            name: "CF-WARP-Detoured",
            protocol: .wireguard,
            server: "162.159.192.1",
            port: 2408,
            privateKey: "priv",
            publicKey: VPNNode.cloudflareWARPDefaultPublicKey,
            reserved: [1, 2, 3],
            detourNodeID: relay.id
        )
        let detouredRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [relay, detouredWARP],
                activeNodeID: detouredWARP.id,
                settings: ruleSettings
            )
        )
        XCTAssertNil(findRoutingRule(in: detouredRoot, ruleTag: "warp-endpoint-direct"))

        // Generic WireGuard with enableIPv6 = true preserves IPv6 local address and MTU 1420
        let genericWG = VPNNode(
            name: "Generic-WG",
            protocol: .wireguard,
            server: "wg.example.com",
            port: 51820,
            privateKey: "priv",
            publicKey: "pub",
            localAddresses: ["10.0.0.2", "fd00::2"],
            mtu: 1420,
            reserved: [1, 2, 3]
        )
        var v6Settings = VPNSettings()
        v6Settings.enableIPv6 = true
        let genericRoot = try parseJSONObject(
            try XrayConfigGenerator.generate(
                nodes: [genericWG],
                activeNodeID: genericWG.id,
                settings: v6Settings
            )
        )
        let genericOB = try findOutbound(in: genericRoot, tag: "Generic-WG")
        let genericSettings = try XCTUnwrap(genericOB["settings"] as? [String: Any])
        XCTAssertEqual(genericSettings["address"] as? [String], ["10.0.0.2/32", "fd00::2/128"])
        XCTAssertEqual(genericSettings["mtu"] as? Int, 1420)
    }

    func testWARPDetourCompatibilityAndReservedValidation() throws {
        func makeWG(
            name: String = "Edge",
            server: String = "wg.example.com",
            publicKey: String = "pub",
            localAddresses: [String]? = ["10.0.0.2/32"],
            reserved: [Int]? = [1, 2, 3]
        ) -> VPNNode {
            VPNNode(
                name: name,
                protocol: .wireguard,
                server: server,
                port: 2408,
                privateKey: "priv",
                publicKey: publicKey,
                localAddresses: localAddresses,
                reserved: reserved
            )
        }

        // isCloudflareWARPNode
        XCTAssertTrue(makeWG(publicKey: VPNNode.cloudflareWARPDefaultPublicKey).isCloudflareWARPNode)
        XCTAssertTrue(makeWG(server: "engage.cloudflareclient.com").isCloudflareWARPNode)
        XCTAssertTrue(makeWG(server: "162.159.192.1").isCloudflareWARPNode)
        XCTAssertTrue(makeWG(localAddresses: ["172.16.0.2/32"]).isCloudflareWARPNode)
        XCTAssertTrue(makeWG(name: "WARP+").isCloudflareWARPNode)
        let genericWG = makeWG(name: "Office-WG", server: "wg.example.com", publicKey: "pub", localAddresses: ["10.0.0.2/32"], reserved: nil)
        XCTAssertFalse(genericWG.isCloudflareWARPNode)

        // hasMissingWARPReservedBytes
        let badReservedCases: [[Int]?] = [nil, [], [1, 2], [1, 2, 3, 4], [1, 2, 300]]
        for badReserved in badReservedCases {
            XCTAssertTrue(
                makeWG(server: "162.159.192.1", reserved: badReserved).hasMissingWARPReservedBytes,
                "Expected missing reserved warning for \(String(describing: badReserved))"
            )
        }
        let validWARP = makeWG(name: "WARP+", server: "162.159.192.1", publicKey: VPNNode.cloudflareWARPDefaultPublicKey, reserved: [1, 2, 3])
        XCTAssertFalse(validWARP.hasMissingWARPReservedBytes)
        XCTAssertFalse(genericWG.hasMissingWARPReservedBytes)

        // isLikelyCloudflareWorkerOrCDN
        let workerEntry = makeSampleVLESSNode(name: "Worker", server: "edge.example.workers.dev")
        let pagesEntry = makeSampleVLESSNode(name: "Pages", server: "app.pages.dev")
        let tunnelEntry = makeSampleVLESSNode(name: "Tunnel", server: "tun.cfargotunnel.com")
        let tryCFEntry = makeSampleVLESSNode(name: "TryCF", server: "demo.trycloudflare.com")
        let cfIP104Entry = makeSampleVLESSNode(name: "CF104", server: "104.18.10.20")
        let cfIP172Entry = makeSampleVLESSNode(name: "CF172", server: "172.67.15.2")
        let directVLESSEntry = makeSampleVLESSNode(name: "VPS", server: "203.0.113.10")
        let directTrojanEntry = VPNNode(
            name: "Trojan-VPS",
            protocol: .trojan,
            server: "203.0.113.11",
            port: 443,
            password: "pw",
            tls: VPNTLSConfig(enabled: true, serverName: "vps.example.com")
        )
        let httpEntry = VPNNode(name: "HTTP-Proxy", protocol: .http, server: "203.0.113.20", port: 8080)

        XCTAssertTrue(workerEntry.isLikelyCloudflareWorkerOrCDN)
        XCTAssertTrue(pagesEntry.isLikelyCloudflareWorkerOrCDN)
        XCTAssertTrue(tunnelEntry.isLikelyCloudflareWorkerOrCDN)
        XCTAssertTrue(tryCFEntry.isLikelyCloudflareWorkerOrCDN)
        XCTAssertTrue(cfIP104Entry.isLikelyCloudflareWorkerOrCDN)
        XCTAssertTrue(cfIP172Entry.isLikelyCloudflareWorkerOrCDN)
        XCTAssertFalse(validWARP.isLikelyCloudflareWorkerOrCDN)
        XCTAssertFalse(directVLESSEntry.isLikelyCloudflareWorkerOrCDN)

        // warpDetourCompatibilityWarning(entryNode:)
        XCTAssertNotNil(validWARP.warpDetourCompatibilityWarning(entryNode: workerEntry))
        XCTAssertNotNil(validWARP.warpDetourCompatibilityWarning(entryNode: pagesEntry))
        XCTAssertNotNil(validWARP.warpDetourCompatibilityWarning(entryNode: cfIP104Entry))
        XCTAssertNotNil(validWARP.warpDetourCompatibilityWarning(entryNode: cfIP172Entry))
        XCTAssertNotNil(validWARP.warpDetourCompatibilityWarning(entryNode: httpEntry))
        XCTAssertNotNil(validWARP.warpDetourCompatibilityWarning(entryNode: genericWG))
        XCTAssertNil(validWARP.warpDetourCompatibilityWarning(entryNode: directVLESSEntry))
        XCTAssertNil(validWARP.warpDetourCompatibilityWarning(entryNode: directTrojanEntry))
        XCTAssertNil(validWARP.warpDetourCompatibilityWarning(entryNode: nil))
        XCTAssertNil(directVLESSEntry.warpDetourCompatibilityWarning(entryNode: workerEntry))
    }
}
