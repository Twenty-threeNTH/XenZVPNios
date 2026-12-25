import CryptoKit
import Foundation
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

final class WARPRegistrationService: @unchecked Sendable {
    static let shared = WARPRegistrationService()

    static let defaultPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    static let defaultEndpointHost = "engage.cloudflareclient.com"
    static let defaultEndpointPort = 2408
    static let supportedPorts: [Int] = [2408, 500, 1701, 4500]
    static let defaultMTU = 1280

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

    private static let regEndpoint = "https://api.cloudflareclient.com/v0a2158/reg"
    private static let keychainService = "com.xenzvpn.ios.warp"
    private static let keychainAccount = "cloudflare_warp_credentials_v1"

    private let keychainLock = NSLock()
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    private init() {
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        self.encoder = enc
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        self.decoder = dec
    }

    // MARK: - Keychain Persistence

    func loadSavedCredentials() -> WARPCredentials? {
        keychainLock.lock()
        defer { keychainLock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return try? decoder.decode(WARPCredentials.self, from: data)
    }

    func saveCredentials(_ credentials: WARPCredentials) throws {
        let data = try encoder.encode(credentials)
        keychainLock.lock()
        defer { keychainLock.unlock() }

        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount,
        ]
        SecItemDelete(baseQuery as CFDictionary)

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw makeError("Failed to save WARP credentials to Keychain (OSStatus \(status)).")
        }
    }

    func clearCredentials() {
        keychainLock.lock()
        defer { keychainLock.unlock() }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: Self.keychainAccount,
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - Cloudflare WARP API

    func registerNewAccount() async throws -> WARPCredentials {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let privateKeyBase64 = privateKey.rawRepresentation.base64EncodedString()
        let publicKeyBase64 = privateKey.publicKey.rawRepresentation.base64EncodedString()

        guard let url = URL(string: Self.regEndpoint) else {
            throw makeError("Invalid Cloudflare WARP registration URL.")
        }

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let tosTimestamp = formatter.string(from: Date())

        let body: [String: Any] = [
            "key": publicKeyBase64,
            "install_id": "",
            "fcm_token": "",
            "tos": tosTimestamp,
            "model": "PC",
            "serial_number": "",
            "locale": "en_US",
        ]
        let bodyData = try JSONSerialization.data(withJSONObject: body)

        var request = URLRequest(url: url, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "Content-Type")
        request.setValue("okhttp/3.12.1", forHTTPHeaderField: "User-Agent")
        request.setValue("a-6.11-2223", forHTTPHeaderField: "CF-Client-Version")
        request.httpBody = bodyData

        let session = makeEphemeralSession()
        defer { session.finishTasksAndInvalidate() }

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw makeError("Invalid response from Cloudflare WARP API.")
        }
        guard (200...299).contains(http.statusCode) else {
            let serverMsg = extractAPIError(from: data) ?? "HTTP \(http.statusCode)"
            throw makeError("Cloudflare WARP registration failed: \(serverMsg)")
        }

        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let accountID = json["id"] as? String, !accountID.isEmpty,
              let token = json["token"] as? String, !token.isEmpty
        else {
            throw makeError("Cloudflare WARP returned an unexpected registration payload.")
        }

        let accountDict = json["account"] as? [String: Any]
        let accountType = (accountDict?["account_type"] as? String) ?? "free"
        let licenseKey = (accountDict?["license"] as? String).flatMap { $0.isEmpty ? nil : $0 }

        let configDict = json["config"] as? [String: Any]
        let clientID = (configDict?["client_id"] as? String) ?? ""
        let reserved = UniversalLinkResolver.decodeWARPReserved(fromClientID: clientID) ?? []

        let peers = configDict?["peers"] as? [[String: Any]]
        let peerPublicKey = (peers?.first?["public_key"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? Self.defaultPeerPublicKey

        let interfaceDict = configDict?["interface"] as? [String: Any]
        let addressesDict = interfaceDict?["addresses"] as? [String: Any]
        var localAddresses: [String] = []
        if let v4 = (addressesDict?["v4"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !v4.isEmpty {
            localAddresses.append(v4.contains("/") ? v4 : "\(v4)/32")
        }
        if let v6 = (addressesDict?["v6"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !v6.isEmpty {
            localAddresses.append(v6.contains("/") ? v6 : "\(v6)/128")
        }
        if localAddresses.isEmpty {
            localAddresses = ["172.16.0.2/32"]
        }

        let credentials = WARPCredentials(
            accountID: accountID,
            token: token,
            privateKey: privateKeyBase64,
            publicKey: peerPublicKey,
            localAddresses: localAddresses,
            reserved: reserved,
            licenseKey: licenseKey,
            accountType: accountType,
            createdAt: Date()
        )
        try? saveCredentials(credentials)
        return credentials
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
        guard let url = URL(string: "\(Self.regEndpoint)/\(encodedID)/account") else {
            throw makeError("Invalid Cloudflare WARP account URL.")
        }

        let bodyData = try JSONSerialization.data(withJSONObject: ["license": trimmedLicense])
        var request = URLRequest(url: url, timeoutInterval: 15)
        request.httpMethod = "PUT"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("Bearer \(base.token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "Content-Type")
        request.setValue("okhttp/3.12.1", forHTTPHeaderField: "User-Agent")
        request.setValue("a-6.11-2223", forHTTPHeaderField: "CF-Client-Version")
        request.httpBody = bodyData

        let session = makeEphemeralSession()
        defer { session.finishTasksAndInvalidate() }

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw makeError("Invalid response while binding WARP+ license.")
        }
        guard (200...299).contains(http.statusCode) else {
            let serverMsg = extractAPIError(from: data) ?? "HTTP \(http.statusCode)"
            throw makeError("WARP+ license binding failed: \(serverMsg)")
        }

        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let accountDict = (json?["account"] as? [String: Any]) ?? json
        let resolvedType: String = {
            if let explicit = accountDict?["account_type"] as? String, !explicit.isEmpty {
                return explicit
            }
            if (accountDict?["warp_plus"] as? Bool) == true {
                return "unlimited"
            }
            return "unlimited"
        }()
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
        try? saveCredentials(updated)
        return updated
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
