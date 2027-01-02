import CommonCrypto
import CryptoKit
import Foundation
import XCTest
@testable import XenZCore

final class CoreModelsAndStorageTests: XCTestCase {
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
            if !XrayConfigGenerator.isIPAddress(XrayConfigGenerator.defaultDirectDoHHost) {
                XCTAssertNotNil(pHosts["unfiltered.adguard-dns.com"])
            }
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
        XCTAssertEqual(((v6WG["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "ForceIPv4v6")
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
        XCTAssertEqual(((v6TestOutbounds[0]["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["domainStrategy"] as? String, "ForceIPv4v6")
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

    func testCachedExitIPSessionPersistenceAndTimestampTolerance() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("xenz-exitip-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let store = SharedContainerStore(overrideBaseDirectory: tempDir)

        XCTAssertNil(store.loadCachedExitIPSession())

        let nodeID = UUID()
        let otherNodeID = UUID()
        let baseDate = Date(timeIntervalSince1970: 1_767_100_000)
        let session = CachedExitIPSession(
            ip: "198.51.100.42",
            country: "Singapore",
            countryCode: "SG",
            city: "Singapore",
            isp: "Example ISP",
            latitude: 1.3521,
            longitude: 103.8198,
            isWARPExit: true,
            checkedAt: baseDate.addingTimeInterval(5),
            connectedDate: baseDate,
            activeNodeID: nodeID,
            isWARPChained: true
        )

        store.saveCachedExitIPSession(session)
        let loaded = try XCTUnwrap(store.loadCachedExitIPSession())
        XCTAssertEqual(loaded, session)

        // Sub-second truncation matches within 2.0s tolerance
        XCTAssertTrue(
            loaded.matches(
                connectedDate: baseDate.addingTimeInterval(0.75),
                activeNodeID: nodeID,
                isWARPChained: true,
                toleranceSeconds: 2.0
            )
        )
        // Boundary and >= 2.0s drift do not match
        XCTAssertFalse(
            loaded.matches(
                connectedDate: baseDate.addingTimeInterval(2.0),
                activeNodeID: nodeID,
                isWARPChained: true,
                toleranceSeconds: 2.0
            )
        )
        XCTAssertFalse(
            loaded.matches(
                connectedDate: baseDate.addingTimeInterval(2.5),
                activeNodeID: nodeID,
                isWARPChained: true,
                toleranceSeconds: 2.0
            )
        )
        // Mismatched node ID, WARP chain flag, or nil connectedDate do not match
        XCTAssertFalse(
            loaded.matches(
                connectedDate: baseDate,
                activeNodeID: otherNodeID,
                isWARPChained: true,
                toleranceSeconds: 2.0
            )
        )
        XCTAssertFalse(
            loaded.matches(
                connectedDate: baseDate,
                activeNodeID: nodeID,
                isWARPChained: false,
                toleranceSeconds: 2.0
            )
        )
        XCTAssertFalse(
            loaded.matches(
                connectedDate: nil,
                activeNodeID: nodeID,
                isWARPChained: true,
                toleranceSeconds: 2.0
            )
        )
        var nilCachedDate = session
        nilCachedDate.connectedDate = nil
        XCTAssertFalse(
            nilCachedDate.matches(
                connectedDate: baseDate,
                activeNodeID: nodeID,
                isWARPChained: true,
                toleranceSeconds: 2.0
            )
        )
        XCTAssertFalse(
            nilCachedDate.matches(
                connectedDate: nil,
                activeNodeID: nodeID,
                isWARPChained: true,
                toleranceSeconds: 2.0
            )
        )

        store.clearCachedExitIPSession()
        XCTAssertNil(store.loadCachedExitIPSession())
    }

    func testVPNNodeStealthHealthBadgesAndPreConnectWarning() throws {
        let fullNode = VPNNode(
            name: "Stealth-Full",
            protocol: .vless,
            server: "cdn.example.com",
            port: 443,
            uuid: "11111111-2222-3333-4444-555555555555",
            vlessEncryption: "mlkem768x25519plus.native.0rtt.TESTKEY123",
            transport: VPNTransportConfig(
                type: .xhttp,
                path: "/xhttp",
                host: "cdn.example.com",
                xhttpMode: "packet-up",
                xhttpExtra: #"{"downloadSettings":{"address":"cdn.example.com","port":443}}"#
            ),
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "cdn.example.com",
                pinnedPeerCertSha256: "0123456789abcdef",
                echConfigList: "BASE64ECH",
                echForceQuery: "full"
            )
        )
        let fullLabels = fullNode.stealthHealthBadges.map(\.label)
        for expected in ["ML-KEM-768", "0-RTT", "XHTTP packet-up", "Split DL", "ECH full", "Cert Pin"] {
            XCTAssertTrue(fullLabels.contains(expected), "Expected badge '\(expected)' in \(fullLabels)")
        }
        XCTAssertNil(fullNode.preConnectStealthWarning)

        let realityOK = makeSampleVLESSNode(
            name: "REALITY-OK",
            server: "203.0.113.10",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "www.apple.com",
                fingerprint: "chrome",
                realityPublicKey: "pbk123456"
            )
        )
        XCTAssertTrue(realityOK.stealthHealthBadges.map(\.label).contains("REALITY OK"))
        XCTAssertNil(realityOK.preConnectStealthWarning)

        let realityBad = makeSampleVLESSNode(
            name: "REALITY-Bad",
            server: "203.0.113.10",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "",
                fingerprint: "chrome",
                realityPublicKey: "pbk123456"
            )
        )
        XCTAssertNotNil(realityBad.preConnectStealthWarning)
        XCTAssertFalse(realityBad.stealthHealthBadges.map(\.label).contains("REALITY OK"))

        let legacyInsecure = makeSampleVLESSNode(
            name: "Legacy-Insecure",
            server: "edge.example.com",
            tls: VPNTLSConfig(
                enabled: true,
                serverName: "edge.example.com",
                insecure: true
            )
        )
        XCTAssertNotNil(legacyInsecure.preConnectStealthWarning)
        XCTAssertTrue(legacyInsecure.preConnectStealthWarning?.contains("allowInsecure") == true)
    }

    func testNormalizeRawXrayConfigMigratesAllXray26BreakingFields() throws {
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

        let rawConfig = """
        {
          "transport": {
            "tcpSettings": { "header": { "type": "none" } }
          },
          "reverse": {
            "bridges": [{ "tag": "bridge", "domain": "rev.example.com" }]
          },
          "dns": {
            "servers": [
              { "tag": "dns-custom", "address": "https://custom-doh.example.com/dns-query" }
            ]
          },
          "outbounds": [
            {
              "tag": "vless-mixed",
              "protocol": "vless",
              "settings": {
                "Vnext": [
                  {
                    "address": "vmixed.example.com",
                    "port": 443,
                    "users": [
                      {
                        "id": "11111111-1111-4111-8111-111111111111",
                        "encryption": "none",
                        "flow": "xtls-rprx-direct"
                      }
                    ]
                  }
                ]
              },
              "streamSettings": {
                "network": "tcp",
                "security": "xtls",
                "xtlsSettings": {
                  "serverName": "vmixed.example.com",
                  "allowInsecure": true
                }
              },
              "proxySettings": { "tag": "direct" },
              "mux": { "enabled": true }
            },
            {
              "tag": "vless-empty-vnext",
              "protocol": "vless",
              "settings": {
                "address": "vflat.example.com",
                "port": 8443,
                "id": "22222222-2222-4222-8222-222222222222",
                "encryption": "none",
                "vnext": []
              },
              "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": { "serverName": "vflat.example.com" }
              }
            },
            {
              "tag": "vmess-h2",
              "protocol": "vmess",
              "settings": {
                "Vnext": [
                  {
                    "address": "vmh2.example.com",
                    "port": 443,
                    "users": [
                      {
                        "id": "33333333-3333-4333-8333-333333333333",
                        "security": "auto"
                      }
                    ]
                  }
                ]
              },
              "streamSettings": {
                "network": "h2",
                "security": "tls",
                "tlsSettings": { "serverName": "h2.example.com", "allowInsecure": true },
                "httpSettings": {
                  "path": ["/h2"],
                  "host": ["h2.example.com"]
                },
                "xhttpSettings": {
                  "downloadSettings": {
                    "tlsSettings": {
                      "serverName": "dl-h2.example.com",
                      "allowInsecure": true
                    }
                  }
                }
              }
            },
            {
              "tag": "trojan-mixed",
              "protocol": "trojan",
              "settings": {
                "Servers": [
                  {
                    "address": "trm.example.com",
                    "port": 443,
                    "password": "tr-mixed-password"
                  }
                ]
              },
              "streamSettings": {
                "security": "tls",
                "tlsSettings": { "serverName": "trm.example.com" }
              }
            },
            {
              "tag": "ss-legacy",
              "protocol": "shadowsocks",
              "settings": {
                "servers": [
                  {
                    "address": "ss.example.com",
                    "port": 8388,
                    "method": "aes-256-gcm",
                    "password": "ss-legacy-password",
                    "uot": true,
                    "ivCheck": true
                  }
                ]
              }
            },
            {
              "tag": "wg-nokernel",
              "protocol": "wireguard",
              "settings": {
                "secretKey": "wg-secret",
                "domainStrategy": "UseIP",
                "peers": [
                  {
                    "publicKey": "wg-public",
                    "endpoint": "162.159.192.1:2408"
                  }
                ]
              }
            },
            {
              "tag": "freedom-legacy",
              "protocol": "freedom",
              "settings": {
                "noise": "legacy-noise",
                "noises": [{ "type": "rand" }],
                "fragment": { "packets": "tlshello" },
                "ipsBlocked": ["198.51.100.0/24"],
                "proxyProtocol": 1,
                "finalRules": [{ "action": "block", "delay": "100ms" }]
              }
            },
            {
              "tag": "dns",
              "protocol": "dns",
              "settings": {}
            },
            {
              "tag": "quic-drop",
              "protocol": "vless",
              "settings": {
                "address": "quic.example.com",
                "port": 443,
                "id": "44444444-4444-4444-8444-444444444444"
              },
              "streamSettings": {
                "network": "quic",
                "security": "tls"
              }
            }
          ],
          "routing": {
            "rules": [
              { "domain": ["domain:quic.example.com"], "outboundTag": "quic-drop" },
              { "inboundTag": ["tun-in"], "port": 53, "network": "tcp,udp", "outboundTag": "dns" }
            ]
          }
        }
        """

        // Case A: With preResolvedHosts for custom DoH host
        let normalizedA = try XrayConfigGenerator.normalizeRawXrayConfig(
            rawConfig,
            settings: VPNSettings(),
            preResolvedHosts: ["custom-doh.example.com": ["203.0.113.53"]]
        )
        let rootA = try parseJSONObject(normalizedA)
        let outboundsA = try XCTUnwrap(rootA["outbounds"] as? [[String: Any]])

        XCTAssertEqual(findKeysCaseInsensitive(matching: ["vnext"], in: rootA), [])
        XCTAssertEqual(findKeysCaseInsensitive(matching: ["servers"], in: outboundsA, path: "$.outbounds"), [])
        XCTAssertEqual(findKeysCaseInsensitive(matching: ["allowinsecure"], in: rootA), [])
        XCTAssertNil(rootA["transport"])
        XCTAssertNil(rootA["reverse"])

        // freedom-legacy deprecated keys removed and finalRules migrated to firewall
        let freedomOB = try findOutbound(in: rootA, tag: "freedom-legacy")
        let freedomSettings = try XCTUnwrap(freedomOB["settings"] as? [String: Any])
        for legacyKey in ["noise", "noises", "fragment", "ipsBlocked", "proxyProtocol", "finalRules"] {
            XCTAssertNil(freedomSettings[legacyKey], "Expected freedom legacy key '\(legacyKey)' to be removed")
        }
        let firewall = try XCTUnwrap(freedomSettings["firewall"] as? [[String: Any]])
        XCTAssertEqual(firewall.first?["action"] as? String, "block")
        XCTAssertEqual(firewall.first?["delay"] as? String, "0")
        XCTAssertEqual(firewall.first?["logLevel"] as? String, "none")

        // quic-drop outbound and routing rule removed
        XCTAssertNil(outboundsA.first(where: { $0["tag"] as? String == "quic-drop" }))
        let rulesA = try XCTUnwrap((rootA["routing"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertNil(rulesA.first(where: { $0["outboundTag"] as? String == "quic-drop" }))

        // vless-mixed migrated cleanly
        let vlessMixed = try findOutbound(in: rootA, tag: "vless-mixed")
        XCTAssertNil(vlessMixed["mux"])
        XCTAssertNil(vlessMixed["proxySettings"])
        let vlessMixedSettings = try XCTUnwrap(vlessMixed["settings"] as? [String: Any])
        XCTAssertEqual(vlessMixedSettings["address"] as? String, "vmixed.example.com")
        XCTAssertEqual(vlessMixedSettings["port"] as? Int, 443)
        XCTAssertEqual(vlessMixedSettings["id"] as? String, "11111111-1111-4111-8111-111111111111")
        XCTAssertNil(vlessMixedSettings["flow"])
        let vlessMixedStream = try XCTUnwrap(vlessMixed["streamSettings"] as? [String: Any])
        XCTAssertEqual(vlessMixedStream["security"] as? String, "tls")
        XCTAssertNil(vlessMixedStream["xtlsSettings"])
        XCTAssertEqual((vlessMixedStream["tlsSettings"] as? [String: Any])?["serverName"] as? String, "vmixed.example.com")
        XCTAssertEqual((vlessMixedStream["sockopt"] as? [String: Any])?["dialerProxy"] as? String, "direct")

        // vless-empty-vnext retains flat fields without vnext
        let vlessEmptySettings = try XCTUnwrap(try findOutbound(in: rootA, tag: "vless-empty-vnext")["settings"] as? [String: Any])
        XCTAssertEqual(vlessEmptySettings["address"] as? String, "vflat.example.com")
        XCTAssertEqual(vlessEmptySettings["port"] as? Int, 8443)
        XCTAssertEqual(vlessEmptySettings["id"] as? String, "22222222-2222-4222-8222-222222222222")
        XCTAssertNil(vlessEmptySettings["vnext"])

        // vmess-h2 upgraded to xhttp (stream-one) with migrated path & host and removed httpSettings
        let vmessH2 = try findOutbound(in: rootA, tag: "vmess-h2")
        let vmessH2Settings = try XCTUnwrap(vmessH2["settings"] as? [String: Any])
        XCTAssertEqual(vmessH2Settings["address"] as? String, "vmh2.example.com")
        XCTAssertEqual(vmessH2Settings["port"] as? Int, 443)
        XCTAssertEqual(vmessH2Settings["id"] as? String, "33333333-3333-4333-8333-333333333333")
        let vmessH2Stream = try XCTUnwrap(vmessH2["streamSettings"] as? [String: Any])
        XCTAssertEqual(vmessH2Stream["network"] as? String, "xhttp")
        XCTAssertNil(vmessH2Stream["httpSettings"])
        let vmessH2XHTTP = try XCTUnwrap(vmessH2Stream["xhttpSettings"] as? [String: Any])
        XCTAssertEqual(vmessH2XHTTP["mode"] as? String, "stream-one")
        XCTAssertEqual(vmessH2XHTTP["path"] as? String, "/h2")
        XCTAssertEqual(vmessH2XHTTP["host"] as? String, "h2.example.com")

        // trojan-mixed flattened
        let trojanMixedSettings = try XCTUnwrap(try findOutbound(in: rootA, tag: "trojan-mixed")["settings"] as? [String: Any])
        XCTAssertEqual(trojanMixedSettings["address"] as? String, "trm.example.com")
        XCTAssertEqual(trojanMixedSettings["port"] as? Int, 443)
        XCTAssertEqual(trojanMixedSettings["password"] as? String, "tr-mixed-password")

        // ss-legacy preserves uot and ivCheck
        let ssLegacySettings = try XCTUnwrap(try findOutbound(in: rootA, tag: "ss-legacy")["settings"] as? [String: Any])
        XCTAssertEqual(ssLegacySettings["address"] as? String, "ss.example.com")
        XCTAssertEqual(ssLegacySettings["port"] as? Int, 8388)
        XCTAssertEqual(ssLegacySettings["uot"] as? Bool, true)
        XCTAssertEqual(ssLegacySettings["ivCheck"] as? Bool, true)

        // wg-nokernel sets noKernelTun: true and moves domainStrategy to sockopt
        let wgOB = try findOutbound(in: rootA, tag: "wg-nokernel")
        let wgSettings = try XCTUnwrap(wgOB["settings"] as? [String: Any])
        XCTAssertEqual(wgSettings["noKernelTun"] as? Bool, true)
        XCTAssertNil(wgSettings["domainStrategy"])
        let wgSockopt = try XCTUnwrap((wgOB["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])
        XCTAssertEqual(wgSockopt["domainStrategy"] as? String, "UseIP")

        // Port-53 rule targeting custom "dns" outbound forced to UDP
        let dnsRule = try XCTUnwrap(rulesA.first(where: { $0["outboundTag"] as? String == "dns" }))
        XCTAssertEqual(dnsRule["network"] as? String, "udp")

        // Pre-resolved custom DoH host pinned in dns.hosts
        let dnsHostsA = try XCTUnwrap((rootA["dns"] as? [String: Any])?["hosts"] as? [String: [String]])
        XCTAssertEqual(dnsHostsA["custom-doh.example.com"], ["203.0.113.53"])

        // Case B: Without preResolvedHosts, dns-bootstrap is prepended for custom-doh.example.com
        let normalizedB = try XrayConfigGenerator.normalizeRawXrayConfig(
            rawConfig,
            settings: VPNSettings()
        )
        let rootB = try parseJSONObject(normalizedB)
        let dnsServersB = try XCTUnwrap((rootB["dns"] as? [String: Any])?["servers"] as? [[String: Any]])
        let bootstrapB = try XCTUnwrap(dnsServersB.first)
        XCTAssertEqual(bootstrapB["tag"] as? String, "dns-bootstrap")
        XCTAssertEqual(bootstrapB["address"] as? String, "udp+local://1.1.1.1:53")
        XCTAssertEqual(bootstrapB["skipFallback"] as? Bool, true)
        let bootstrapDomainsB = try XCTUnwrap(bootstrapB["domains"] as? [String])
        XCTAssertTrue(bootstrapDomainsB.contains("full:custom-doh.example.com"))

        // Case C: Sole "quic" proxy outbound throws .noSupportedNodes
        let soleQUICConfig = """
        {
          "outbounds": [
            {
              "tag": "only-quic",
              "protocol": "vless",
              "settings": {
                "address": "quic.example.com",
                "port": 443,
                "id": "55555555-5555-4555-8555-555555555555"
              },
              "streamSettings": {
                "network": "quic",
                "security": "tls"
              }
            }
          ]
        }
        """
        XCTAssertThrowsError(try XrayConfigGenerator.normalizeRawXrayConfig(soleQUICConfig, settings: VPNSettings())) { error in
            guard case XrayConfigGenerator.GeneratorError.noSupportedNodes = error else {
                XCTFail("Expected GeneratorError.noSupportedNodes, got \(error)")
                return
            }
        }
    }
}
