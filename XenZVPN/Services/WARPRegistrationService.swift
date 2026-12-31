import CryptoKit
import Foundation
import os
import Security
import XenZCore

struct WARPCredentials: Codable, Equatable, Sendable {
    let accountID: String
    let token: String
    let privateKey: String
    let publicKey: String
    let localAddresses: [String]
    let reserved: [Int]
    let licenseKey: String?
    let accountType: String
    let createdAt: Date

    var isWarpPlus: Bool {
        let lower = accountType.lowercased()
        return lower == "unlimited" || lower == "team" || lower.contains("plus")
    }
}

struct WARPEndpointPreset: Identifiable, Hashable, Sendable {
    let id: String
    let label: String
    let host: String
    let defaultPort: Int
}

struct WARPTestResult: Sendable, Equatable {
    let latencyMs: Int?
    let warpStatus: String?
    let error: String?

    var isSuccess: Bool {
        (latencyMs ?? -1) > 0
    }

    var isWarpPlus: Bool {
        warpStatus?.lowercased() == "plus"
    }

    var isWarpActive: Bool {
        let lower = warpStatus?.lowercased() ?? ""
        return lower == "plus" || lower == "on"
    }
}

final class WARPRegistrationService: Sendable {
    static let shared = WARPRegistrationService()

    static let defaultPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    static let defaultEndpointHost = "engage.cloudflareclient.com"
    static let defaultEndpointPort = 2408
    static let supportedPorts: [Int] = [2408, 500, 1701, 4500, 854, 939]
    static let defaultMTU = 1280
    static let warpTraceURL = "https://1.1.1.1/cdn-cgi/trace"

    /// Representative Cloudflare WARP Anycast IPv4 addresses across `162.159.192.x–198.x` for fast scanning.
    static let scanCandidateHosts: [String] = [
        "162.159.192.1", "162.159.192.2", "162.159.192.6",
        "162.159.193.1", "162.159.193.5", "162.159.193.10",
        "162.159.194.1", "162.159.194.2",
        "162.159.195.1", "162.159.195.2", "162.159.195.6",
        "162.159.196.1", "162.159.196.2",
        "162.159.197.1", "162.159.197.2",
        "162.159.198.1", "162.159.198.2",
    ]

    static let endpointPresets: [WARPEndpointPreset] = [
        WARPEndpointPreset(
            id: "engage",
            label: "Default (engage.cloudflareclient.com)",
            host: "engage.cloudflareclient.com",
            defaultPort: 2408
        ),
        WARPEndpointPreset(
            id: "cf-192",
            label: "Clean IP • 162.159.192.1",
            host: "162.159.192.1",
            defaultPort: 2408
        ),
        WARPEndpointPreset(
            id: "cf-193",
            label: "Clean IP • 162.159.193.1",
            host: "162.159.193.1",
            defaultPort: 2408
        ),
        WARPEndpointPreset(
            id: "cf-195",
            label: "Clean IP • 162.159.195.1",
            host: "162.159.195.1",
            defaultPort: 2408
        ),
    ]

    private struct APIEndpointProfile: Sendable {
        let regBaseURL: String
        let userAgent: String
        let cfClientVersion: String
        let includeExtendedRegistrationFields: Bool
    }

    private static let apiProfiles: [APIEndpointProfile] = [
        APIEndpointProfile(
            regBaseURL: "https://api.cloudflareclient.com/v0a5641/reg",
            userAgent: "1.1.1.1/6.38.9-5641 (Android 16.0.0)",
            cfClientVersion: "a-6.38.9-5641",
            includeExtendedRegistrationFields: true
        ),
        APIEndpointProfile(
            regBaseURL: "https://api.cloudflareclient.com/v0a2158/reg",
            userAgent: "okhttp/3.12.1",
            cfClientVersion: "a-6.11-2223",
            includeExtendedRegistrationFields: false
        ),
    ]

    private static let keychainService = "com.xenzvpn.ios.warp"
    private static let keychainAccount = "cloudflare_warp_credentials_v1"

    private let keychainLock = OSAllocatedUnfairLock<Void>(initialState: ())

    private init() {}

    // MARK: - Keychain Persistence

    private static var sharedAccessGroup: String? {
        SharedContainerStore.shared.sharedKeychainAccessGroup
    }

    private func baseKeychainQuery(accessGroup: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private func isAccessGroupFallbackStatus(_ status: OSStatus) -> Bool {
        status == errSecMissingEntitlement || status == errSecParam || status == errSecNotAvailable
    }

    private func upsertCredentialsDataLocked(_ data: Data, accessGroup: String?) -> OSStatus {
        let query = baseKeychainQuery(accessGroup: accessGroup)
        let updateAttributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(addQuery as CFDictionary, nil)
        }
        return updateStatus
    }

    private func readCredentialsDataLocked() -> Data? {
        let accessGroup = Self.sharedAccessGroup
        if let accessGroup {
            var groupQuery = baseKeychainQuery(accessGroup: accessGroup)
            groupQuery[kSecReturnData as String] = true
            groupQuery[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let groupStatus = SecItemCopyMatching(groupQuery as CFDictionary, &item)
            if groupStatus == errSecSuccess, let found = item as? Data {
                return found
            }
            if groupStatus != errSecItemNotFound && !isAccessGroupFallbackStatus(groupStatus) {
                return nil
            }
        }

        // Fallback lookup for ungrouped / legacy items (TrollStore, unsigned, or pre-migration installs).
        var legacyQuery = baseKeychainQuery(accessGroup: nil)
        legacyQuery[kSecReturnData as String] = true
        legacyQuery[kSecReturnAttributes as String] = true
        legacyQuery[kSecMatchLimit as String] = kSecMatchLimitOne
        var legacyItem: CFTypeRef?
        let legacyStatus = SecItemCopyMatching(legacyQuery as CFDictionary, &legacyItem)
        guard legacyStatus == errSecSuccess,
              let dict = legacyItem as? [String: Any],
              let found = dict[kSecValueData as String] as? Data
        else {
            return nil
        }

        if let accessGroup {
            let legacyGroup = dict[kSecAttrAccessGroup as String] as? String
            if legacyGroup != accessGroup, upsertCredentialsDataLocked(found, accessGroup: accessGroup) == errSecSuccess {
                if let legacyGroup, !legacyGroup.isEmpty {
                    SecItemDelete(baseKeychainQuery(accessGroup: legacyGroup) as CFDictionary)
                }
            }
        }
        return found
    }

    private func decodeCredentials(from data: Data?) -> WARPCredentials? {
        guard let data else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(WARPCredentials.self, from: data)
    }

    func loadSavedCredentials() -> WARPCredentials? {
        let data: Data? = keychainLock.withLock { _ in
            readCredentialsDataLocked()
        }
        return decodeCredentials(from: data)
    }

    func saveCredentials(_ credentials: WARPCredentials) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(credentials)

        let status: OSStatus = keychainLock.withLock { _ in
            if let accessGroup = Self.sharedAccessGroup {
                let groupStatus = upsertCredentialsDataLocked(data, accessGroup: accessGroup)
                if groupStatus == errSecSuccess || !isAccessGroupFallbackStatus(groupStatus) {
                    return groupStatus
                }
            }
            return upsertCredentialsDataLocked(data, accessGroup: nil)
        }
        guard status == errSecSuccess else {
            throw makeError("Failed to save WARP credentials to Keychain (OSStatus \(status)).")
        }
    }

    private func deleteLocalKeychainCredentials() -> WARPCredentials? {
        let data: Data? = keychainLock.withLock { _ in
            let existing = readCredentialsDataLocked()
            if let accessGroup = Self.sharedAccessGroup {
                SecItemDelete(baseKeychainQuery(accessGroup: accessGroup) as CFDictionary)
            }
            SecItemDelete(baseKeychainQuery(accessGroup: nil) as CFDictionary)
            return existing
        }
        return decodeCredentials(from: data)
    }

    /// Clears saved credentials locally and fires a best-effort remote `DELETE /reg/{id}`
    /// so Cloudflare's 5-device WARP+ license limit does not leak slots.
    func clearCredentials() {
        let existing = deleteLocalKeychainCredentials()
        if let existing {
            Task.detached(priority: .utility) {
                _ = await self.deleteRemoteAccount(existing)
            }
        }
    }

    /// Clears saved credentials locally and awaits remote `DELETE /reg/{id}` deregistration.
    func clearCredentialsAndDeregister() async {
        let existing = deleteLocalKeychainCredentials()
        if let existing {
            _ = await deleteRemoteAccount(existing)
        }
    }

    /// Deregisters an existing WARP device slot via `DELETE /v0a5641/reg/{id}` (fallback `v0a2158`).
    @discardableResult
    func deleteRemoteAccount(_ credentials: WARPCredentials) async -> Bool {
        let encodedID = credentials.accountID.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed)
            ?? credentials.accountID
        let session = makeEphemeralSession()
        defer { session.finishTasksAndInvalidate() }

        for profile in Self.apiProfiles {
            guard let url = URL(string: "\(profile.regBaseURL)/\(encodedID)") else { continue }
            var request = makeAPIRequest(url: url, method: "DELETE", profile: profile, bearerToken: credentials.token)
            request.timeoutInterval = 12
            if let (_, response) = try? await session.data(for: request),
               let http = response as? HTTPURLResponse
            {
                if (200...299).contains(http.statusCode) || http.statusCode == 404 {
                    return true
                }
            }
        }
        return false
    }

    // MARK: - Cloudflare WARP API

    func registerNewAccount() async throws -> WARPCredentials {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let privateKeyBase64 = privateKey.rawRepresentation.base64EncodedString()
        let publicKeyBase64 = privateKey.publicKey.rawRepresentation.base64EncodedString()

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let tosTimestamp = formatter.string(from: Date())

        let session = makeEphemeralSession()
        defer { session.finishTasksAndInvalidate() }

        var lastError: Error = makeError("Cloudflare WARP registration failed.")

        for (index, profile) in Self.apiProfiles.enumerated() {
            guard let url = URL(string: profile.regBaseURL) else { continue }

            var body: [String: Any] = [
                "key": publicKeyBase64,
                "install_id": "",
                "fcm_token": "",
                "tos": tosTimestamp,
                "model": "PC",
                "serial_number": "",
                "locale": "en_US",
            ]
            if profile.includeExtendedRegistrationFields {
                body["os_version"] = "16.0.0"
                body["key_type"] = "curve25519"
                body["tunnel_type"] = "wireguard"
            }

            let bodyData = try JSONSerialization.data(withJSONObject: body)
            var request = makeAPIRequest(url: url, method: "POST", profile: profile)
            request.httpBody = bodyData

            do {
                let (data, response) = try await session.data(for: request)
                guard let http = response as? HTTPURLResponse else {
                    lastError = makeError("Invalid response from Cloudflare WARP API.")
                    continue
                }
                guard (200...299).contains(http.statusCode) else {
                    let serverMsg = extractAPIError(from: data) ?? "HTTP \(http.statusCode)"
                    lastError = makeError("Cloudflare WARP registration failed: \(serverMsg)")
                    if index + 1 < Self.apiProfiles.count,
                       http.statusCode == 404 || http.statusCode == 410 || http.statusCode == 429 || http.statusCode >= 500
                    {
                        continue
                    }
                    throw lastError
                }

                let credentials = try parseRegistrationPayload(
                    data,
                    privateKeyBase64: privateKeyBase64,
                    fallbackCreatedAt: Date()
                )
                try saveCredentials(credentials)
                return credentials
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                if let urlErr = error as? URLError, urlErr.code == .cancelled || urlErr.code == .timedOut {
                    throw error
                }
                lastError = error
                if index + 1 < Self.apiProfiles.count {
                    continue
                }
                throw error
            }
        }

        throw lastError
    }

    func loadOrRegisterAccount(forceNew: Bool = false) async throws -> WARPCredentials {
        if !forceNew, let existing = loadSavedCredentials() {
            return existing
        }
        return try await registerNewAccount()
    }

    func bindLicenseKey(_ licenseKey: String, to credentials: WARPCredentials? = nil) async throws -> WARPCredentials {
        let trimmedLicense = licenseKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedLicense.isEmpty else {
            throw makeError("Please enter a valid WARP+ license key.")
        }

        let base: WARPCredentials
        if let credentials {
            base = credentials
        } else {
            base = try await loadOrRegisterAccount()
        }

        let encodedID = base.accountID.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? base.accountID
        let bodyData = try JSONSerialization.data(withJSONObject: ["license": trimmedLicense])

        let session = makeEphemeralSession()
        defer { session.finishTasksAndInvalidate() }

        var lastError: Error = makeError("WARP+ license binding failed.")
        var putResponseJSON: [String: Any]?
        var succeeded = false

        for (index, profile) in Self.apiProfiles.enumerated() {
            guard let url = URL(string: "\(profile.regBaseURL)/\(encodedID)/account") else { continue }
            var request = makeAPIRequest(url: url, method: "PUT", profile: profile, bearerToken: base.token)
            request.httpBody = bodyData

            do {
                let (data, response) = try await session.data(for: request)
                guard let http = response as? HTTPURLResponse else {
                    lastError = makeError("Invalid response while binding WARP+ license.")
                    continue
                }
                guard (200...299).contains(http.statusCode) else {
                    let serverMsg = extractAPIError(from: data) ?? "HTTP \(http.statusCode)"
                    lastError = makeError("WARP+ license binding failed: \(serverMsg)")
                    if index + 1 < Self.apiProfiles.count,
                       http.statusCode == 404 || http.statusCode == 410 || http.statusCode == 429 || http.statusCode >= 500
                    {
                        continue
                    }
                    throw lastError
                }
                putResponseJSON = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                succeeded = true
                break
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                if let urlErr = error as? URLError, urlErr.code == .cancelled {
                    throw CancellationError()
                }
                lastError = error
                if index + 1 < Self.apiProfiles.count {
                    continue
                }
                throw error
            }
        }

        guard succeeded else {
            throw lastError
        }

        // Verify actual account status, addresses, and client_id via GET /reg/{id} (never fabricate "unlimited").
        if let verified = await fetchVerifiedRegistration(base: base, fallbackLicense: trimmedLicense, session: session) {
            try saveCredentials(verified)
            return verified
        }

        let accountDict = (putResponseJSON?["account"] as? [String: Any]) ?? putResponseJSON
        let resolvedType = extractAccountType(from: accountDict, fallback: base.accountType)
        let resolvedLicense = (accountDict?["license"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? trimmedLicense

        let updated = WARPCredentials(
            accountID: base.accountID,
            token: base.token,
            privateKey: base.privateKey,
            publicKey: base.publicKey,
            localAddresses: base.localAddresses,
            reserved: base.reserved,
            licenseKey: resolvedLicense,
            accountType: resolvedType,
            createdAt: base.createdAt
        )
        try saveCredentials(updated)
        return updated
    }

    private func fetchVerifiedRegistration(
        base: WARPCredentials,
        fallbackLicense: String?,
        session: URLSession
    ) async -> WARPCredentials? {
        let encodedID = base.accountID.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? base.accountID
        for profile in Self.apiProfiles {
            guard let url = URL(string: "\(profile.regBaseURL)/\(encodedID)") else { continue }
            let request = makeAPIRequest(url: url, method: "GET", profile: profile, bearerToken: base.token)
            guard let (data, response) = try? await session.data(for: request),
                  let http = response as? HTTPURLResponse,
                  (200...299).contains(http.statusCode),
                  let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            else {
                continue
            }

            let accountDict = json["account"] as? [String: Any]
            let resolvedType = extractAccountType(from: accountDict, fallback: base.accountType)
            let resolvedLicense = (accountDict?["license"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? fallbackLicense
                ?? base.licenseKey

            let configDict = json["config"] as? [String: Any]
            let clientID = (configDict?["client_id"] as? String) ?? ""
            let parsedReserved = UniversalLinkResolver.decodeWARPReserved(fromClientID: clientID)
            let reserved = (parsedReserved?.isEmpty == false) ? parsedReserved! : base.reserved

            let peers = configDict?["peers"] as? [[String: Any]]
            let peerPublicKey = (peers?.first?["public_key"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? base.publicKey

            let parsedAddresses = extractLocalAddresses(from: configDict)
            let localAddresses = parsedAddresses.isEmpty ? base.localAddresses : parsedAddresses

            return WARPCredentials(
                accountID: base.accountID,
                token: base.token,
                privateKey: base.privateKey,
                publicKey: peerPublicKey,
                localAddresses: localAddresses,
                reserved: reserved,
                licenseKey: resolvedLicense,
                accountType: resolvedType,
                createdAt: base.createdAt
            )
        }
        return nil
    }

    // MARK: - Ephemeral WARP / WARP+ Connectivity Test (LibXrayTestNode)

    /// Tests a WARP/WARP+ WireGuard node (direct or chained via `detourNodeID`) end-to-end
    /// using an ephemeral zero-TUN Xray-core instance against `https://1.1.1.1/cdn-cgi/trace`,
    /// returning real RTT ms and Cloudflare `warp=plus`/`warp=on` status.
    func testWARPNode(
        _ node: VPNNode,
        allNodes: [VPNNode] = [],
        settings: VPNSettings = VPNSettings(),
        timeoutMs: Int = 6000
    ) async -> WARPTestResult {
        let probe = await LatencyTester.measureSilentUDP(
            node: node,
            allNodes: allNodes,
            settings: settings,
            testURL: Self.warpTraceURL,
            timeoutMs: timeoutMs
        )
        return WARPTestResult(
            latencyMs: probe.latencyMs,
            warpStatus: probe.warpStatus,
            error: probe.error
        )
    }

    // MARK: - Node Construction

    func makeNode(
        from credentials: WARPCredentials,
        endpoint: String = WARPRegistrationService.defaultEndpointHost,
        port: Int = WARPRegistrationService.defaultEndpointPort,
        name: String? = nil,
        detourNodeID: UUID? = nil
    ) -> VPNNode {
        let parsed = Self.parseEndpoint(endpoint, fallbackPort: port)
        let resolvedPort = parsed.port
        let customName = name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let defaultName = (credentials.isWarpPlus ? "Cloudflare WARP+" : "Cloudflare WARP")
            + (detourNodeID != nil ? " (Chained)" : "")
        let resolvedName = (customName?.isEmpty == false) ? customName! : defaultName

        return VPNNode(
            name: resolvedName,
            protocol: .wireguard,
            server: parsed.host,
            port: resolvedPort,
            privateKey: credentials.privateKey,
            publicKey: credentials.publicKey,
            localAddresses: credentials.localAddresses,
            mtu: Self.defaultMTU,
            reserved: credentials.reserved.isEmpty ? nil : credentials.reserved,
            allowedIPs: ["0.0.0.0/0", "::/0"],
            detourNodeID: detourNodeID
        )
    }

    func makeNode(
        endpoint: String = WARPRegistrationService.defaultEndpointHost,
        port: Int = WARPRegistrationService.defaultEndpointPort,
        name: String? = nil,
        detourNodeID: UUID? = nil
    ) throws -> VPNNode {
        guard let credentials = loadSavedCredentials() else {
            throw makeError("No saved Cloudflare WARP account found. Register a WARP account first.")
        }
        return makeNode(
            from: credentials,
            endpoint: endpoint,
            port: port,
            name: name,
            detourNodeID: detourNodeID
        )
    }

    static func parseEndpoint(_ raw: String?, fallbackPort: Int = defaultEndpointPort) -> (host: String, port: Int) {
        let safeFallbackPort = (1...65535).contains(fallbackPort) ? fallbackPort : defaultEndpointPort
        let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if trimmed.isEmpty || trimmed.lowercased() == "auto" {
            return (defaultEndpointHost, safeFallbackPort)
        }

        // Handle bracketed IPv6: [2606:4700:d0::a29f:c001]:2408
        if trimmed.hasPrefix("["), let closeBracket = trimmed.firstIndex(of: "]") {
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeBracket])
            let afterBracket = trimmed[trimmed.index(after: closeBracket)...]
            if afterBracket.hasPrefix(":"), let parsedPort = Int(afterBracket.dropFirst()), (1...65535).contains(parsedPort) {
                return (host.isEmpty ? defaultEndpointHost : host, parsedPort)
            }
            return (host.isEmpty ? defaultEndpointHost : host, safeFallbackPort)
        }

        // Handle host:port (ensure single colon so bare IPv6 isn't split)
        let colonCount = trimmed.filter { $0 == ":" }.count
        if colonCount == 1, let colonIdx = trimmed.lastIndex(of: ":") {
            let host = String(trimmed[..<colonIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
            let portStr = String(trimmed[trimmed.index(after: colonIdx)...])
            if let parsedPort = Int(portStr), (1...65535).contains(parsedPort) {
                return (host.isEmpty ? defaultEndpointHost : host, parsedPort)
            }
            return (host.isEmpty ? defaultEndpointHost : host, safeFallbackPort)
        }

        return (trimmed, safeFallbackPort)
    }

    // MARK: - Helpers

    private func makeAPIRequest(
        url: URL,
        method: String,
        profile: APIEndpointProfile,
        bearerToken: String? = nil
    ) -> URLRequest {
        var request = URLRequest(url: url, timeoutInterval: 15)
        request.httpMethod = method
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "Content-Type")
        request.setValue(profile.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(profile.cfClientVersion, forHTTPHeaderField: "CF-Client-Version")
        if let bearerToken, !bearerToken.isEmpty {
            request.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        return request
    }

    private func parseRegistrationPayload(
        _ data: Data,
        privateKeyBase64: String,
        fallbackCreatedAt: Date
    ) throws -> WARPCredentials {
        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let accountID = json["id"] as? String, !accountID.isEmpty,
              let token = json["token"] as? String, !token.isEmpty
        else {
            throw makeError("Cloudflare WARP returned an unexpected registration payload.")
        }

        let accountDict = json["account"] as? [String: Any]
        let accountType = extractAccountType(from: accountDict, fallback: "free")
        let licenseKey = (accountDict?["license"] as? String).flatMap { $0.isEmpty ? nil : $0 }

        let configDict = json["config"] as? [String: Any]
        let clientID = (configDict?["client_id"] as? String) ?? ""
        let reserved = UniversalLinkResolver.decodeWARPReserved(fromClientID: clientID) ?? []

        let peers = configDict?["peers"] as? [[String: Any]]
        let peerPublicKey = (peers?.first?["public_key"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? Self.defaultPeerPublicKey

        var localAddresses = extractLocalAddresses(from: configDict)
        if localAddresses.isEmpty {
            localAddresses = ["172.16.0.2/32"]
        }

        return WARPCredentials(
            accountID: accountID,
            token: token,
            privateKey: privateKeyBase64,
            publicKey: peerPublicKey,
            localAddresses: localAddresses,
            reserved: reserved,
            licenseKey: licenseKey,
            accountType: accountType,
            createdAt: fallbackCreatedAt
        )
    }

    private func extractLocalAddresses(from configDict: [String: Any]?) -> [String] {
        let interfaceDict = configDict?["interface"] as? [String: Any]
        let addressesDict = interfaceDict?["addresses"] as? [String: Any]
        var localAddresses: [String] = []
        if let v4 = (addressesDict?["v4"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !v4.isEmpty {
            localAddresses.append(v4.contains("/") ? v4 : "\(v4)/32")
        }
        if let v6 = (addressesDict?["v6"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !v6.isEmpty {
            localAddresses.append(v6.contains("/") ? v6 : "\(v6)/128")
        }
        return localAddresses
    }

    private func extractAccountType(from accountDict: [String: Any]?, fallback: String) -> String {
        if let explicit = accountDict?["account_type"] as? String, !explicit.isEmpty {
            return explicit
        }
        if let warpPlus = accountDict?["warp_plus"] as? Bool {
            return warpPlus ? "unlimited" : "free"
        }
        return fallback
    }

    private func makeEphemeralSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        return URLSession(configuration: config)
    }

    private func extractAPIError(from data: Data) -> String? {
        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }
        if let errors = json["errors"] as? [[String: Any]],
           let firstMessage = errors.first?["message"] as? String,
           !firstMessage.isEmpty
        {
            return firstMessage
        }
        if let msg = json["message"] as? String, !msg.isEmpty {
            return msg
        }
        return nil
    }

    private func makeError(_ message: String) -> NSError {
        NSError(domain: "WARPRegistrationService", code: 1, userInfo: [
            NSLocalizedDescriptionKey: message,
        ])
    }
}
