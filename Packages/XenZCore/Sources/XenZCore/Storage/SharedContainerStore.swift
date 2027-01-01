import CryptoKit
import Foundation
import os
#if canImport(Security)
import Security
#endif

public struct ProvisioningProfileInfo: Sendable {
    public let isPresent: Bool
    public let name: String?
    public let teamName: String?
    public let expirationDate: Date?
    public let applicationGroups: [String]
    public let networkExtensionCapabilities: [String]
    public let keychainAccessGroups: [String]
    public let iCloudKVStoreIdentifier: String?
    public let hasCloudKitEntitlement: Bool

    public var hasPacketTunnelEntitlement: Bool {
        networkExtensionCapabilities.contains("packet-tunnel-provider")
    }

    public var hasICloudKVSEntitlement: Bool {
        guard let id = iCloudKVStoreIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return false
        }
        return !id.isEmpty && !id.contains("$(")
    }

    public init(
        isPresent: Bool = false,
        name: String? = nil,
        teamName: String? = nil,
        expirationDate: Date? = nil,
        applicationGroups: [String] = [],
        networkExtensionCapabilities: [String] = [],
        keychainAccessGroups: [String] = [],
        iCloudKVStoreIdentifier: String? = nil,
        hasCloudKitEntitlement: Bool = false
    ) {
        self.isPresent = isPresent
        self.name = name
        self.teamName = teamName
        self.expirationDate = expirationDate
        self.applicationGroups = applicationGroups
        self.networkExtensionCapabilities = networkExtensionCapabilities
        self.keychainAccessGroups = keychainAccessGroups
        self.iCloudKVStoreIdentifier = iCloudKVStoreIdentifier
        self.hasCloudKitEntitlement = hasCloudKitEntitlement
    }
}

public struct PendingShareImport: Codable, Equatable, Sendable {
    public var text: String
    public var createdAt: Date

    public init(text: String, createdAt: Date = Date()) {
        self.text = text
        self.createdAt = createdAt
    }
}

public struct NodeQuarantineEntry: Codable, Sendable, Equatable {
    public var consecutiveFailures: Int
    public var quarantinedUntil: Date?

    public init(consecutiveFailures: Int = 0, quarantinedUntil: Date? = nil) {
        self.consecutiveFailures = consecutiveFailures
        self.quarantinedUntil = quarantinedUntil
    }
}

public struct CachedExitIPSession: Codable, Equatable, Sendable {
    public var ip: String
    public var country: String?
    public var countryCode: String?
    public var city: String?
    public var isp: String?
    public var latitude: Double?
    public var longitude: Double?
    public var isWARPExit: Bool
    public var checkedAt: Date
    public var connectedDate: Date?
    public var activeNodeID: UUID?
    public var isWARPChained: Bool

    public init(
        ip: String,
        country: String? = nil,
        countryCode: String? = nil,
        city: String? = nil,
        isp: String? = nil,
        latitude: Double? = nil,
        longitude: Double? = nil,
        isWARPExit: Bool = false,
        checkedAt: Date = Date(),
        connectedDate: Date? = nil,
        activeNodeID: UUID? = nil,
        isWARPChained: Bool = false
    ) {
        self.ip = ip
        self.country = country
        self.countryCode = countryCode
        self.city = city
        self.isp = isp
        self.latitude = latitude
        self.longitude = longitude
        self.isWARPExit = isWARPExit
        self.checkedAt = checkedAt
        self.connectedDate = connectedDate
        self.activeNodeID = activeNodeID
        self.isWARPChained = isWARPChained
    }

    public func matches(
        connectedDate: Date?,
        activeNodeID: UUID?,
        isWARPChained: Bool,
        toleranceSeconds: TimeInterval = 2.0
    ) -> Bool {
        guard let cached = self.connectedDate, let live = connectedDate else {
            return false
        }
        return abs(cached.timeIntervalSince(live)) < toleranceSeconds
            && self.activeNodeID == activeNodeID
            && self.isWARPChained == isWARPChained
    }
}

private struct AtRestEncryptedEnvelope: Codable, Sendable {
    let xenz_enc_v1: String
}

public final class SharedContainerStore: Sendable {
    public static let defaultBaseBundleIdentifier = "com.xenzvpn.ios"
    public static let defaultAppGroupIdentifier = "group.com.xenzvpn.ios"
    public static let loopbackCommandPort: Int32 = 18976
    public static let quarantineFailureThreshold = 3
    public static let quarantineDurationSeconds: TimeInterval = 1800

    public static let shared = SharedContainerStore()

    public let baseBundleIdentifier: String
    public let appGroupIdentifier: String
    public let tunnelBundleIdentifier: String
    public let isTunnelExtensionBundled: Bool
    public let baseDirectory: URL
    public let isUsingAppGroup: Bool
    public let provisioningProfile: ProvisioningProfileInfo

    private struct GeoCacheState: Sendable {
        var geoIPSize: Int64?
        var geoIPMTime: Date?
        var geoSiteSize: Int64?
        var geoSiteMTime: Date?
        var cachedGeoAvailability: XrayConfigGenerator.GeoAssetAvailability?
    }

    private let usesOverrideDirectory: Bool
    private let lock = NSLock()
    private let geoCacheLock = OSAllocatedUnfairLock<GeoCacheState>(initialState: GeoCacheState())

    public init(
        baseBundleIdentifier: String? = nil,
        appGroupIdentifier: String? = nil,
        overrideBaseDirectory: URL? = nil
    ) {
        let info = Bundle.main.infoDictionary
        let isExtension = Bundle.main.bundlePath.hasSuffix(".appex")
        let profile = Self.inspectProvisioningProfile()
        self.provisioningProfile = profile
        self.usesOverrideDirectory = overrideBaseDirectory != nil

        let rawBundleID = Bundle.main.bundleIdentifier
        let derivedMainFromBundle: String? = {
            guard let id = rawBundleID, !id.isEmpty else { return nil }
            if isExtension, let lastDot = id.lastIndex(of: ".") {
                return String(id[..<lastDot])
            }
            return id
        }()

        let infoBase = (info?["BasePackageIdentifier"] as? String).flatMap { $0.contains("$(") || $0.isEmpty ? nil : $0 }
        let resolvedBase = baseBundleIdentifier
            ?? derivedMainFromBundle
            ?? infoBase
            ?? Self.defaultBaseBundleIdentifier

        let discoveredExtension = Self.discoverPacketTunnelBundleID(isExtension: isExtension, fallbackMainID: resolvedBase)
        self.baseBundleIdentifier = resolvedBase
        self.tunnelBundleIdentifier = discoveredExtension.bundleID
        self.isTunnelExtensionBundled = discoveredExtension.isBundled

        // Build ordered deduplicated list of App Group candidates
        var candidates: [String] = []
        func appendCandidate(_ raw: String?) {
            guard let value = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !value.isEmpty,
                  !value.contains("$("),
                  !candidates.contains(value)
            else {
                return
            }
            candidates.append(value)
        }

        appendCandidate(appGroupIdentifier)
        for group in profile.applicationGroups {
            appendCandidate(group)
        }
        appendCandidate("group.\(resolvedBase)")
        appendCandidate(info?["AppGroupIdentifier"] as? String)
        appendCandidate(Self.defaultAppGroupIdentifier)

        if let overrideBaseDirectory {
            self.baseDirectory = overrideBaseDirectory
            self.appGroupIdentifier = candidates.first ?? Self.defaultAppGroupIdentifier
            self.isUsingAppGroup = false
        } else {
            var matchedURL: URL?
            var matchedGroup: String?
            for candidate in candidates {
                if let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: candidate) {
                    matchedURL = url
                    matchedGroup = candidate
                    break
                }
            }
            if let matchedURL, let matchedGroup {
                self.baseDirectory = matchedURL
                self.appGroupIdentifier = matchedGroup
                self.isUsingAppGroup = true
            } else {
                // Short fallback path avoids exceeding iOS UNIX_PATH_MAX (104 bytes)
                self.baseDirectory = FileManager.default.temporaryDirectory.appendingPathComponent("xz", isDirectory: true)
                self.appGroupIdentifier = candidates.first ?? Self.defaultAppGroupIdentifier
                self.isUsingAppGroup = false
            }
        }

        ensureDirectories()
    }

    // MARK: - Container Paths

    public var workingDirectory: URL {
        baseDirectory.appendingPathComponent("working", isDirectory: true)
    }

    public var tempDirectory: URL {
        baseDirectory.appendingPathComponent("temp", isDirectory: true)
    }

    public var commandSocketURL: URL {
        baseDirectory.appendingPathComponent("command.sock")
    }

    public var ipcSocketURL: URL {
        commandSocketURL
    }

    public var geoIPURL: URL {
        workingDirectory.appendingPathComponent("geoip.dat")
    }

    public var geoSiteURL: URL {
        workingDirectory.appendingPathComponent("geosite.dat")
    }

    public var geoAssetAvailability: XrayConfigGenerator.GeoAssetAvailability {
        geoCacheLock.withLock { state in
            let fileManager = FileManager.default
            let ipMeta = Self.fileStat(at: geoIPURL, fileManager: fileManager)
            let siteMeta = Self.fileStat(at: geoSiteURL, fileManager: fileManager)
            if let cached = state.cachedGeoAvailability,
               state.geoIPSize == ipMeta?.size,
               state.geoIPMTime == ipMeta?.mtime,
               state.geoSiteSize == siteMeta?.size,
               state.geoSiteMTime == siteMeta?.mtime
            {
                return cached
            }
            let hasGeoIP = (ipMeta?.size ?? 0) > 0
            let hasGeoSite = (siteMeta?.size ?? 0) > 0
            let codes = hasGeoIP ? Self.scanGeoIPCountryCodes(at: geoIPURL) : nil
            let result = XrayConfigGenerator.GeoAssetAvailability(
                hasGeoIP: hasGeoIP,
                hasGeoSite: hasGeoSite,
                geoIPCountryCodes: codes
            )
            state.geoIPSize = ipMeta?.size
            state.geoIPMTime = ipMeta?.mtime
            state.geoSiteSize = siteMeta?.size
            state.geoSiteMTime = siteMeta?.mtime
            state.cachedGeoAvailability = result
            return result
        }
    }

    /// Uses loopback TCP when App Group container is unavailable or Unix socket path approaches the 104-byte limit.
    public var usesLoopbackIPC: Bool {
        !isUsingAppGroup || commandSocketURL.path.utf8.count >= 100
    }

    public var ipcTransportDescription: String {
        usesLoopbackIPC ? "Loopback TCP :\(Self.loopbackCommandPort)" : "Unix Socket"
    }

    public var subscriptionsURL: URL {
        baseDirectory.appendingPathComponent("subscriptions.json")
    }

    public var settingsURL: URL {
        baseDirectory.appendingPathComponent("settings.json")
    }

    public var activeConfigURL: URL {
        baseDirectory.appendingPathComponent("active_config.json")
    }

    public var activeMetaURL: URL {
        baseDirectory.appendingPathComponent("active_meta.json")
    }

    public var ipcSecretURL: URL {
        baseDirectory.appendingPathComponent("ipc_secret.key")
    }

    public var lastTunnelErrorURL: URL {
        baseDirectory.appendingPathComponent("last_tunnel_error.txt")
    }

    public var tunnelCrashLogURL: URL {
        workingDirectory.appendingPathComponent("CrashReport-tunnel.log")
    }

    public var tunnelStartupHistoryURL: URL {
        baseDirectory.appendingPathComponent("tunnel_startup_history.json")
    }

    public var lastKnownGoodConfigURL: URL {
        baseDirectory.appendingPathComponent("last_good_config.json")
    }

    public var widgetStatusURL: URL {
        baseDirectory.appendingPathComponent("widget_status.json")
    }

    public var pendingShareImportURL: URL {
        baseDirectory.appendingPathComponent("pending_share_import.json")
    }

    public var trafficHistoryURL: URL {
        baseDirectory.appendingPathComponent("traffic_history.json")
    }

    public var quarantineMapURL: URL {
        baseDirectory.appendingPathComponent("quarantine_map.json")
    }

    public var exitIPCacheURL: URL {
        baseDirectory.appendingPathComponent("exit_ip_cache.json")
    }

    private var atRestKeyURL: URL {
        baseDirectory.appendingPathComponent(".at_rest.key")
    }

    private var lanPasswordFallbackURL: URL {
        baseDirectory.appendingPathComponent(".lan_sharing.key")
    }

    private var ipcKeychainService: String {
        "\(baseBundleIdentifier).ipc"
    }

    private var atRestKeychainService: String {
        "\(baseBundleIdentifier).at_rest_key"
    }

    private var lanPasswordKeychainService: String {
        "\(baseBundleIdentifier).lan_sharing"
    }

    private static let lanPasswordKeychainAccount = "lan_sharing_password_v1"

    // MARK: - Random & Coding Helpers

    public static func generateRandomSecret(byteCount: Int = 32) -> String {
        let bytes = randomBytes(count: max(1, byteCount))
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func randomBytes(count: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        #if canImport(Security)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess {
            return bytes
        }
        #endif
        var generator = SystemRandomNumberGenerator()
        for idx in bytes.indices {
            bytes[idx] = UInt8.random(in: 0...255, using: &generator)
        }
        return bytes
    }

    private static func makeEncoder(pretty: Bool = true) -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = pretty ? [.prettyPrinted, .sortedKeys] : [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    private static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }

    // MARK: - Directory Management

    public func ensureDirectories() {
        lock.withLock {
            let fileManager = FileManager.default
            for dir in [baseDirectory, workingDirectory, tempDirectory] {
                try? fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
            }
            excludeFromBackup(baseDirectory)
        }
    }

    // MARK: - IPC Secret (Shared Keychain Access Group + 0o600 File Fallback)

    private enum KeychainReadResult {
        case found(Data)
        case notFound
        case unavailable(Int32)
    }

    private struct TunnelStartupHistory: Codable, Sendable {
        var uncleanStartTimestamps: [Date]
        var lastStartWasCleanlyStopped: Bool
        var cooldownUntil: Date?
        var crashLoopTrippedAt: Date?
    }

    public func loadOrCreateIPCSecret() -> String {
        lock.withLock {
            // 1. Prefer shared Keychain Access Group on entitled iOS builds
            let kcResult = readSharedKeychainItemLocked(service: ipcKeychainService, account: "ipc_secret_v1")
            if case .found(let keychainData) = kcResult,
               let text = String(data: keychainData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
               text.count >= 32
            {
                return text
            }

            // 2. Check legacy/fallback file and perform non-destructive migration into Keychain when available
            if let data = coordinatedRead(from: ipcSecretURL),
               let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
               text.count >= 32
            {
                if case .notFound = kcResult,
                   let utf8 = text.data(using: .utf8),
                   writeSharedKeychainItemLocked(utf8, service: ipcKeychainService, account: "ipc_secret_v1")
                {
                    coordinatedRemove(at: ipcSecretURL)
                }
                return text
            }

            // 3. Generate new random secret (never overwrite Keychain if temporarily unavailable)
            let generated = Self.generateRandomSecret()
            if let data = generated.data(using: .utf8) {
                if case .unavailable = kcResult {
                    try? ensureDirectoryLocked(baseDirectory)
                    try? coordinatedWrite(data, to: ipcSecretURL)
                } else if writeSharedKeychainItemLocked(data, service: ipcKeychainService, account: "ipc_secret_v1") {
                    coordinatedRemove(at: ipcSecretURL)
                } else {
                    try? ensureDirectoryLocked(baseDirectory)
                    try? coordinatedWrite(data, to: ipcSecretURL)
                }
            }
            return generated
        }
    }

    public func saveIPCSecret(_ secret: String) {
        lock.withLock {
            let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, let data = trimmed.data(using: .utf8) else { return }
            if writeSharedKeychainItemLocked(data, service: ipcKeychainService, account: "ipc_secret_v1") {
                coordinatedRemove(at: ipcSecretURL)
            } else {
                try? ensureDirectoryLocked(baseDirectory)
                try? coordinatedWrite(data, to: ipcSecretURL)
            }
        }
    }

    /// Lazily migrates fallback file secrets (`ipc_secret.key`, `.at_rest.key`, `.lan_sharing.key`, and legacy
    /// `settings.json` `lanSharingPassword`) into shared App Group Keychain without removing fallback files
    /// until Keychain writes are confirmed successful.
    @discardableResult
    public func migrateSecretsToKeychainIfNeeded() -> Bool {
        lock.withLock {
            var migratedAny = false
            if case .notFound = readSharedKeychainItemLocked(service: ipcKeychainService, account: "ipc_secret_v1"),
               let data = coordinatedRead(from: ipcSecretURL),
               let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
               text.count >= 32,
               let utf8 = text.data(using: .utf8),
               writeSharedKeychainItemLocked(utf8, service: ipcKeychainService, account: "ipc_secret_v1")
            {
                coordinatedRemove(at: ipcSecretURL)
                migratedAny = true
            }
            if case .notFound = readSharedKeychainItemLocked(service: atRestKeychainService, account: "v1"),
               let fileData = coordinatedRead(from: atRestKeyURL),
               let keyData = Self.extract32ByteKey(from: fileData),
               writeSharedKeychainItemLocked(keyData, service: atRestKeychainService, account: "v1")
            {
                coordinatedRemove(at: atRestKeyURL)
                migratedAny = true
            }
            if case .notFound = readSharedKeychainItemLocked(service: lanPasswordKeychainService, account: Self.lanPasswordKeychainAccount),
               let rawFallback = coordinatedRead(from: lanPasswordFallbackURL),
               let plaintext = decryptAtRestLocked(rawFallback),
               let password = String(data: plaintext, encoding: .utf8),
               !password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
               let utf8 = password.data(using: .utf8),
               writeSharedKeychainItemLocked(utf8, service: lanPasswordKeychainService, account: Self.lanPasswordKeychainAccount)
            {
                coordinatedRemove(at: lanPasswordFallbackURL)
                migratedAny = true
            }
            if let data = coordinatedRead(from: settingsURL),
               var settings = try? Self.makeDecoder().decode(VPNSettings.self, from: data),
               !settings.lanSharingPassword.isEmpty
            {
                let legacyPassword = settings.lanSharingPassword
                let trimmedLegacy = legacyPassword.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmedLegacy.isEmpty {
                    settings.lanSharingPassword = ""
                    if let stripped = try? Self.makeEncoder().encode(settings) {
                        try? coordinatedWrite(stripped, to: settingsURL)
                    }
                } else {
                    let existingResult = readLANSharingPasswordLocked()
                    switch existingResult {
                    case .found:
                        // Never overwrite a newer Keychain or `.lan_sharing.key` password with stale `settings.json`.
                        settings.lanSharingPassword = ""
                        if let stripped = try? Self.makeEncoder().encode(settings) {
                            try? coordinatedWrite(stripped, to: settingsURL)
                        }
                    case .notFound:
                        var persisted = false
                        if let utf8 = legacyPassword.data(using: .utf8) {
                            if writeSharedKeychainItemLocked(utf8, service: lanPasswordKeychainService, account: Self.lanPasswordKeychainAccount) {
                                coordinatedRemove(at: lanPasswordFallbackURL)
                                migratedAny = true
                                persisted = true
                            } else {
                                persisted = saveLANPasswordFallbackLocked(utf8)
                            }
                        }
                        if persisted {
                            settings.lanSharingPassword = ""
                            if let stripped = try? Self.makeEncoder().encode(settings) {
                                try? coordinatedWrite(stripped, to: settingsURL)
                            }
                        }
                    case .unavailable:
                        break
                    }
                }
            }
            return migratedAny
        }
    }

    // MARK: - App State & Settings (At-Rest AES-256-GCM Encryption for subscriptions.json)

    public func loadAppState() -> PersistedAppState {
        lock.withLock {
            let decoder = Self.makeDecoder()
            guard let rawData = coordinatedRead(from: subscriptionsURL),
                  let plaintext = decryptAtRestLocked(rawData),
                  var state = try? decoder.decode(PersistedAppState.self, from: plaintext)
            else {
                return PersistedAppState(settings: loadSettingsLocked())
            }
            let legacySubPassword = state.settings.lanSharingPassword
            let (settingsFromFile, settingsFileExists) = loadSettingsWithStatusLocked()
            if !settingsFromFile.lanSharingPassword.isEmpty {
                state.settings.lanSharingPassword = settingsFromFile.lanSharingPassword
            } else if !settingsFileExists && !legacySubPassword.isEmpty {
                hydrateLANSharingPasswordLocked(in: &state.settings, rewriteSettingsFile: false)
            } else {
                state.settings.lanSharingPassword = ""
            }
            return state
        }
    }

    public func saveAppState(_ state: PersistedAppState) throws {
        try lock.withLock {
            try ensureDirectoryLocked(baseDirectory)
            let persistedPassword = persistLANSharingPasswordLocked(state.settings.lanSharingPassword)
            var diskState = state
            if persistedPassword {
                diskState.settings.lanSharingPassword = ""
            }
            let encoder = Self.makeEncoder()
            let plaintext = try encoder.encode(diskState)
            let encrypted = try encryptAtRestLocked(plaintext)
            try coordinatedWrite(encrypted, to: subscriptionsURL)
            let settingsData = try encoder.encode(diskState.settings)
            try coordinatedWrite(settingsData, to: settingsURL)
        }
    }

    public func loadSettings() -> VPNSettings {
        lock.withLock {
            loadSettingsLocked()
        }
    }

    private func loadSettingsWithStatusLocked() -> (settings: VPNSettings, existed: Bool) {
        let decoder = Self.makeDecoder()
        guard let data = coordinatedRead(from: settingsURL),
              var settings = try? decoder.decode(VPNSettings.self, from: data)
        else {
            var empty = VPNSettings()
            hydrateLANSharingPasswordLocked(in: &empty, rewriteSettingsFile: false)
            return (empty, false)
        }
        hydrateLANSharingPasswordLocked(in: &settings, rewriteSettingsFile: true)
        return (settings, true)
    }

    private func loadSettingsLocked() -> VPNSettings {
        loadSettingsWithStatusLocked().settings
    }

    public func saveSettings(_ settings: VPNSettings) throws {
        try lock.withLock {
            try ensureDirectoryLocked(baseDirectory)
            let persistedPassword = persistLANSharingPasswordLocked(settings.lanSharingPassword)
            var diskSettings = settings
            if persistedPassword {
                diskSettings.lanSharingPassword = ""
            }
            let data = try Self.makeEncoder().encode(diskSettings)
            try coordinatedWrite(data, to: settingsURL)
        }
    }

    @discardableResult
    private func persistLANSharingPasswordLocked(_ password: String) -> Bool {
        if password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            _ = deleteSharedKeychainItemLocked(service: lanPasswordKeychainService, account: Self.lanPasswordKeychainAccount)
            coordinatedRemove(at: lanPasswordFallbackURL)
            return true
        }
        guard let data = password.data(using: .utf8) else { return false }
        if writeSharedKeychainItemLocked(data, service: lanPasswordKeychainService, account: Self.lanPasswordKeychainAccount) {
            coordinatedRemove(at: lanPasswordFallbackURL)
            return true
        }
        return saveLANPasswordFallbackLocked(data)
    }

    @discardableResult
    private func saveLANPasswordFallbackLocked(_ data: Data) -> Bool {
        do {
            try ensureDirectoryLocked(baseDirectory)
            let encrypted = try encryptAtRestLocked(data)
            try coordinatedWrite(encrypted, to: lanPasswordFallbackURL)
            return true
        } catch {
            return false
        }
    }

    private func readLANSharingPasswordLocked() -> KeychainReadResult {
        let kcResult = readSharedKeychainItemLocked(service: lanPasswordKeychainService, account: Self.lanPasswordKeychainAccount)
        if case .found = kcResult {
            return kcResult
        }
        if let rawFallback = coordinatedRead(from: lanPasswordFallbackURL),
           let plaintext = decryptAtRestLocked(rawFallback),
           !plaintext.isEmpty
        {
            if case .notFound = kcResult,
               writeSharedKeychainItemLocked(plaintext, service: lanPasswordKeychainService, account: Self.lanPasswordKeychainAccount)
            {
                coordinatedRemove(at: lanPasswordFallbackURL)
            }
            return .found(plaintext)
        }
        return kcResult
    }

    private func hydrateLANSharingPasswordLocked(in settings: inout VPNSettings, rewriteSettingsFile: Bool) {
        let legacyPassword = settings.lanSharingPassword
        let result = readLANSharingPasswordLocked()
        switch result {
        case .found(let data):
            if let text = String(data: data, encoding: .utf8) {
                settings.lanSharingPassword = text
            }
            if rewriteSettingsFile && !legacyPassword.isEmpty {
                var stripped = settings
                stripped.lanSharingPassword = ""
                if let encoded = try? Self.makeEncoder().encode(stripped) {
                    try? coordinatedWrite(encoded, to: settingsURL)
                }
            }
        case .notFound:
            guard !legacyPassword.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  let data = legacyPassword.data(using: .utf8)
            else {
                settings.lanSharingPassword = ""
                return
            }
            let persisted: Bool
            if writeSharedKeychainItemLocked(data, service: lanPasswordKeychainService, account: Self.lanPasswordKeychainAccount) {
                coordinatedRemove(at: lanPasswordFallbackURL)
                persisted = true
            } else {
                persisted = saveLANPasswordFallbackLocked(data)
            }
            if persisted && rewriteSettingsFile {
                var stripped = settings
                stripped.lanSharingPassword = ""
                if let encoded = try? Self.makeEncoder().encode(stripped) {
                    try? coordinatedWrite(encoded, to: settingsURL)
                }
            }
        case .unavailable:
            // Preserve legacy cleartext value in settings.json until Keychain unlocks.
            break
        }
    }

    // MARK: - Active Xray Config (At-Rest AES-256-GCM Encryption for active_config.json)

    public func saveActiveConfig(_ jsonContent: String) throws {
        try lock.withLock {
            try ensureDirectoryLocked(baseDirectory)
            guard let plaintext = jsonContent.data(using: .utf8) else {
                throw NSError(domain: "SharedContainerStore", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "Failed to encode active config as UTF-8.",
                ])
            }
            let encrypted = try encryptAtRestLocked(plaintext)
            try coordinatedWrite(encrypted, to: activeConfigURL)
        }
    }

    public func loadActiveConfig() -> String? {
        lock.withLock {
            guard let rawData = coordinatedRead(from: activeConfigURL),
                  let plaintext = decryptAtRestLocked(rawData)
            else {
                return nil
            }
            return String(data: plaintext, encoding: .utf8)
        }
    }

    public func clearActiveConfig() {
        lock.withLock {
            coordinatedRemove(at: activeConfigURL)
        }
    }

    /// Atomically persists the last validated working Xray config JSON encrypted at rest in `last_good_config.json`.
    /// Blank payloads are ignored so an existing valid fallback snapshot is never overwritten.
    public func saveLastKnownGoodConfig(_ json: String) {
        guard !json.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        lock.withLock {
            try? ensureDirectoryLocked(baseDirectory)
            guard let plaintext = json.data(using: .utf8),
                  let encrypted = try? encryptAtRestLocked(plaintext)
            else {
                return
            }
            try? coordinatedWrite(encrypted, to: lastKnownGoodConfigURL)
        }
    }

    /// Loads and decrypts the last-known-good Xray config JSON if present and non-empty.
    public func loadLastKnownGoodConfig() -> String? {
        lock.withLock {
            guard let rawData = coordinatedRead(from: lastKnownGoodConfigURL),
                  let plaintext = decryptAtRestLocked(rawData),
                  let text = String(data: plaintext, encoding: .utf8)
            else {
                return nil
            }
            return text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : text
        }
    }

    // MARK: - Tunnel Errors, Crash Logs & Crash-Loop Circuit Breaker

    public func saveLastTunnelError(_ message: String) {
        lock.withLock {
            try? ensureDirectoryLocked(baseDirectory)
            let stamped = "[\(ISO8601DateFormatter().string(from: Date()))] \(message)"
            if let data = stamped.data(using: .utf8) {
                try? coordinatedWrite(data, to: lastTunnelErrorURL)
            }
        }
    }

    public func loadLastTunnelError() -> String? {
        lock.withLock {
            guard let data = coordinatedRead(from: lastTunnelErrorURL),
                  let text = String(data: data, encoding: .utf8)
            else {
                return nil
            }
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }
    }

    public func clearLastTunnelError() {
        lock.withLock {
            coordinatedRemove(at: lastTunnelErrorURL)
        }
    }

    public func loadCrashReportTail(maxBytes: Int = 8192) -> String? {
        lock.withLock {
            guard maxBytes > 0 else { return nil }
            var tailData: Data?
            var coordinatorError: NSError?
            var didRunAccessor = false
            let coordinator = NSFileCoordinator(filePresenter: nil)
            coordinator.coordinate(readingItemAt: tunnelCrashLogURL, options: [], error: &coordinatorError) { coordinatedURL in
                didRunAccessor = true
                tailData = Self.readFileTail(at: coordinatedURL, maxBytes: maxBytes)
            }
            if !didRunAccessor {
                tailData = Self.readFileTail(at: tunnelCrashLogURL, maxBytes: maxBytes)
            }
            guard let data = tailData, !data.isEmpty else { return nil }
            let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            return text.isEmpty ? nil : text
        }
    }

    private static func readFileTail(at url: URL, maxBytes: Int) -> Data? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        guard let endOffset = try? handle.seekToEnd(), endOffset > 0 else { return nil }
        let readCount = min(endOffset, UInt64(maxBytes))
        let startOffset = endOffset - readCount
        guard (try? handle.seek(toOffset: startOffset)) != nil else { return nil }
        return try? handle.read(upToCount: Int(readCount))
    }

    /// Timestamp when the active crash-loop cooldown tripped, or `nil` when not currently locked out.
    public var crashLoopTrippedAt: Date? {
        crashLoopTrippedAt(now: Date())
    }

    /// Timestamp when the active crash-loop cooldown tripped relative to `now`,
    /// or `nil` when not currently locked out or when the stored cooldown is skewed backward.
    public func crashLoopTrippedAt(now: Date = Date()) -> Date? {
        lock.withLock {
            let history = loadTunnelStartupHistoryLocked()
            guard let trippedAt = history.crashLoopTrippedAt,
                  let cooldownUntil = history.cooldownUntil,
                  cooldownUntil >= trippedAt,
                  now < cooldownUntil,
                  cooldownUntil <= now.addingTimeInterval(max(1, cooldownUntil.timeIntervalSince(trippedAt)) + 5)
            else {
                return nil
            }
            return trippedAt
        }
    }

    /// Returns `true` while a crash-loop cooldown window is actively enforced.
    public var isCrashLoopTripped: Bool {
        crashLoopTrippedAt != nil
    }

    /// Records a Packet Tunnel startup attempt and returns `true` when at least `maxCrashes`
    /// unclean starts occurred within `windowSeconds` (default: 3 crashes within 60 seconds).
    /// While an active cooldown is in effect, returns `true` without appending `now` so
    /// On-Demand retries cannot infinitely extend the lockout.
    @discardableResult
    public func recordTunnelStartupAndCheckCrashLoop(
        now: Date = Date(),
        windowSeconds: TimeInterval = 60,
        maxCrashes: Int = 3
    ) -> Bool {
        lock.withLock {
            let effectiveWindow = max(1, windowSeconds)
            let effectiveMaxCrashes = max(1, maxCrashes)
            var history = loadTunnelStartupHistoryLocked()

            if let cooldownUntil = history.cooldownUntil {
                if now < cooldownUntil && cooldownUntil <= now.addingTimeInterval(effectiveWindow + 5) {
                    return true
                }
                history.cooldownUntil = nil
                history.crashLoopTrippedAt = nil
            }

            let cutoff = now.addingTimeInterval(-effectiveWindow)
            // Keep only timestamps inside the rolling window.
            history.uncleanStartTimestamps = history.uncleanStartTimestamps.filter {
                $0 >= cutoff && $0 <= now.addingTimeInterval(5)
            }
            history.uncleanStartTimestamps.append(now)
            history.lastStartWasCleanlyStopped = false

            let tripped: Bool
            if history.uncleanStartTimestamps.count >= effectiveMaxCrashes {
                history.cooldownUntil = now.addingTimeInterval(effectiveWindow)
                history.crashLoopTrippedAt = now
                history.uncleanStartTimestamps = []
                tripped = true
            } else {
                history.cooldownUntil = nil
                history.crashLoopTrippedAt = nil
                tripped = false
            }

            try? ensureDirectoryLocked(baseDirectory)
            if let data = try? Self.makeEncoder(pretty: false).encode(history) {
                try? coordinatedWrite(data, to: tunnelStartupHistoryURL)
            }
            return tripped
        }
    }

    /// Marks the active tunnel session as cleanly stopped so it is not counted toward crash-loop trips.
    public func markTunnelCleanShutdown() {
        lock.withLock {
            resetTunnelStartupHistoryLocked()
        }
    }

    /// Immediately clears any active crash-loop cooldown and recorded unclean startup timestamps.
    public func clearCrashLoopState() {
        lock.withLock {
            resetTunnelStartupHistoryLocked()
        }
    }

    private func resetTunnelStartupHistoryLocked() {
        let history = TunnelStartupHistory(
            uncleanStartTimestamps: [],
            lastStartWasCleanlyStopped: true,
            cooldownUntil: nil,
            crashLoopTrippedAt: nil
        )
        try? ensureDirectoryLocked(baseDirectory)
        if let data = try? Self.makeEncoder(pretty: false).encode(history) {
            try? coordinatedWrite(data, to: tunnelStartupHistoryURL)
        }
    }

    private func loadTunnelStartupHistoryLocked() -> TunnelStartupHistory {
        guard let data = coordinatedRead(from: tunnelStartupHistoryURL),
              let history = try? Self.makeDecoder().decode(TunnelStartupHistory.self, from: data)
        else {
            return TunnelStartupHistory(
                uncleanStartTimestamps: [],
                lastStartWasCleanlyStopped: true,
                cooldownUntil: nil,
                crashLoopTrippedAt: nil
            )
        }
        return history
    }

    // MARK: - Widget Status

    public func saveWidgetStatus(_ status: WidgetVPNStatus) {
        lock.withLock {
            try? ensureDirectoryLocked(baseDirectory)
            guard let data = try? Self.makeEncoder().encode(status) else { return }
            try? coordinatedWrite(data, to: widgetStatusURL)
        }
    }

    public func loadWidgetStatus() -> WidgetVPNStatus? {
        lock.withLock {
            guard let data = coordinatedRead(from: widgetStatusURL),
                  let status = try? Self.makeDecoder().decode(WidgetVPNStatus.self, from: data)
            else {
                return nil
            }
            return status
        }
    }

    // MARK: - Exit IP Session Cache

    public func saveCachedExitIPSession(_ session: CachedExitIPSession) {
        lock.withLock {
            try? ensureDirectoryLocked(baseDirectory)
            guard let data = try? Self.makeEncoder(pretty: false).encode(session) else { return }
            try? coordinatedWrite(data, to: exitIPCacheURL)
        }
    }

    public func loadCachedExitIPSession() -> CachedExitIPSession? {
        lock.withLock {
            guard let data = coordinatedRead(from: exitIPCacheURL),
                  let session = try? Self.makeDecoder().decode(CachedExitIPSession.self, from: data)
            else {
                return nil
            }
            return session
        }
    }

    public func clearCachedExitIPSession() {
        lock.withLock {
            coordinatedRemove(at: exitIPCacheURL)
        }
    }

    // MARK: - Runtime Metadata (`runtime_meta.json`)

    private struct RuntimeMetadata: Codable, Sendable {
        var lastWorkingIPCTransport: String?
        var geoAssetFallbackNotice: Bool?
        var activeCoreBadge: String?
        var lastGeneratedConfigSHA256: String?
    }

    public var runtimeMetadataURL: URL {
        baseDirectory.appendingPathComponent("runtime_meta.json")
    }

    public var lastWorkingIPCTransport: String? {
        get {
            lock.withLock { loadRuntimeMetadataLocked().lastWorkingIPCTransport }
        }
        set {
            let trimmed = newValue?.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalized = (trimmed?.isEmpty == false) ? trimmed : nil
            lock.withLock {
                var meta = loadRuntimeMetadataLocked()
                meta.lastWorkingIPCTransport = normalized
                saveRuntimeMetadataLocked(meta)
            }
        }
    }

    public var geoAssetFallbackNotice: Bool {
        get {
            lock.withLock { loadRuntimeMetadataLocked().geoAssetFallbackNotice ?? false }
        }
        set {
            lock.withLock {
                var meta = loadRuntimeMetadataLocked()
                meta.geoAssetFallbackNotice = newValue
                saveRuntimeMetadataLocked(meta)
            }
        }
    }

    public var activeCoreBadge: String {
        get {
            lock.withLock {
                let stored = loadRuntimeMetadataLocked().activeCoreBadge?.trimmingCharacters(in: .whitespacesAndNewlines)
                return (stored?.isEmpty == false) ? stored! : ActiveCoreEngine.xray.shortTag
            }
        }
        set {
            let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalized = trimmed.isEmpty ? ActiveCoreEngine.xray.shortTag : trimmed
            lock.withLock {
                var meta = loadRuntimeMetadataLocked()
                meta.activeCoreBadge = normalized
                saveRuntimeMetadataLocked(meta)
            }
        }
    }

    public var lastGeneratedConfigSHA256: String? {
        get {
            lock.withLock { loadRuntimeMetadataLocked().lastGeneratedConfigSHA256 }
        }
        set {
            let trimmed = newValue?.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalized = (trimmed?.isEmpty == false) ? trimmed : nil
            lock.withLock {
                var meta = loadRuntimeMetadataLocked()
                meta.lastGeneratedConfigSHA256 = normalized
                saveRuntimeMetadataLocked(meta)
            }
        }
    }

    private func loadRuntimeMetadataLocked() -> RuntimeMetadata {
        guard let data = coordinatedRead(from: runtimeMetadataURL),
              let meta = try? Self.makeDecoder().decode(RuntimeMetadata.self, from: data)
        else {
            return RuntimeMetadata()
        }
        return meta
    }

    private func saveRuntimeMetadataLocked(_ meta: RuntimeMetadata) {
        try? ensureDirectoryLocked(baseDirectory)
        guard let data = try? Self.makeEncoder(pretty: false).encode(meta) else { return }
        try? coordinatedWrite(data, to: runtimeMetadataURL)
    }

    // MARK: - Share Extension Handoff

    public func savePendingShareImport(_ text: String) throws {
        let sanitized = UniversalLinkResolver.sanitizeInput(text)
        guard !sanitized.isEmpty else {
            throw NSError(domain: "SharedContainerStore", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Share import payload is empty.",
            ])
        }
        try lock.withLock {
            try ensureDirectoryLocked(baseDirectory)
            let payload = PendingShareImport(text: sanitized, createdAt: Date())
            let data = try Self.makeEncoder().encode(payload)
            try coordinatedWrite(data, to: pendingShareImportURL)
        }
    }

    // MARK: - Dead-Node Quarantine Store (`quarantine_map.json`)

    public func activeQuarantinedNodeIDs(now: Date = Date()) -> Set<UUID> {
        lock.withLock {
            let map = loadQuarantineMapLocked(now: now, pruneExpired: true)
            var active = Set<UUID>()
            for (id, entry) in map {
                if let until = entry.quarantinedUntil, now < until {
                    active.insert(id)
                }
            }
            return active
        }
    }

    public func isNodeQuarantined(_ nodeID: UUID, now: Date = Date()) -> Bool {
        lock.withLock {
            let map = loadQuarantineMapLocked(now: now, pruneExpired: true)
            guard let entry = map[nodeID], let until = entry.quarantinedUntil else {
                return false
            }
            return now < until
        }
    }

    public func quarantineNode(_ nodeID: UUID, now: Date = Date()) {
        lock.withLock {
            var map = loadQuarantineMapLocked(now: now, pruneExpired: true)
            var entry = map[nodeID] ?? NodeQuarantineEntry()
            entry.consecutiveFailures = max(entry.consecutiveFailures, Self.quarantineFailureThreshold)
            entry.quarantinedUntil = now.addingTimeInterval(Self.quarantineDurationSeconds)
            map[nodeID] = entry
            saveQuarantineMapLocked(map)
        }
    }

    @discardableResult
    public func recordNodeFailure(_ nodeID: UUID, now: Date = Date()) -> Bool {
        lock.withLock {
            var map = loadQuarantineMapLocked(now: now, pruneExpired: true)
            var entry = map[nodeID] ?? NodeQuarantineEntry()
            entry.consecutiveFailures += 1
            let quarantined: Bool
            if entry.consecutiveFailures >= Self.quarantineFailureThreshold {
                entry.quarantinedUntil = now.addingTimeInterval(Self.quarantineDurationSeconds)
                quarantined = true
            } else {
                quarantined = false
            }
            map[nodeID] = entry
            saveQuarantineMapLocked(map)
            return quarantined
        }
    }

    public func recordNodeSuccess(_ nodeID: UUID) {
        lock.withLock {
            var map = loadQuarantineMapLocked(now: Date(), pruneExpired: true)
            if map.removeValue(forKey: nodeID) != nil {
                saveQuarantineMapLocked(map)
            }
        }
    }

    public func clearQuarantine(for nodeID: UUID? = nil) {
        lock.withLock {
            if let nodeID {
                var map = loadQuarantineMapLocked(now: Date(), pruneExpired: false)
                if map.removeValue(forKey: nodeID) != nil {
                    saveQuarantineMapLocked(map)
                }
            } else {
                coordinatedRemove(at: quarantineMapURL)
            }
        }
    }

    public func clearQuarantine(for nodeIDs: Set<UUID>) {
        guard !nodeIDs.isEmpty else { return }
        lock.withLock {
            var map = loadQuarantineMapLocked(now: Date(), pruneExpired: false)
            var changed = false
            for id in nodeIDs {
                if map.removeValue(forKey: id) != nil {
                    changed = true
                }
            }
            if changed {
                saveQuarantineMapLocked(map)
            }
        }
    }

    private func loadQuarantineMapLocked(now: Date, pruneExpired: Bool) -> [UUID: NodeQuarantineEntry] {
        guard let data = coordinatedRead(from: quarantineMapURL),
              let decoded = try? JSONDecoder().decode([String: NodeQuarantineEntry].self, from: data)
        else {
            return [:]
        }
        var loaded: [UUID: NodeQuarantineEntry] = [:]
        var didPrune = false
        for (rawID, entry) in decoded {
            guard let id = UUID(uuidString: rawID) else {
                didPrune = true
                continue
            }
            if let until = entry.quarantinedUntil {
                if now >= until {
                    didPrune = true
                    continue
                }
                loaded[id] = entry
            } else if entry.consecutiveFailures > 0 {
                loaded[id] = entry
            } else {
                didPrune = true
            }
        }
        if didPrune && pruneExpired {
            saveQuarantineMapLocked(loaded)
        }
        return loaded
    }

    private func saveQuarantineMapLocked(_ map: [UUID: NodeQuarantineEntry]) {
        var encodedMap: [String: NodeQuarantineEntry] = [:]
        encodedMap.reserveCapacity(map.count)
        for (id, entry) in map where entry.quarantinedUntil != nil || entry.consecutiveFailures > 0 {
            encodedMap[id.uuidString] = entry
        }
        if encodedMap.isEmpty {
            coordinatedRemove(at: quarantineMapURL)
            return
        }
        try? ensureDirectoryLocked(baseDirectory)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        if let data = try? encoder.encode(encodedMap) {
            try? coordinatedWrite(data, to: quarantineMapURL)
        }
    }

    public func consumePendingShareImport() -> PendingShareImport? {
        lock.withLock {
            var coordinatorError: NSError?
            var readData: Data?
            var didRunAccessor = false
            let fileManager = FileManager.default
            let coordinator = NSFileCoordinator(filePresenter: nil)
            coordinator.coordinate(writingItemAt: pendingShareImportURL, options: [.forDeleting], error: &coordinatorError) { coordinatedURL in
                didRunAccessor = true
                readData = try? Data(contentsOf: coordinatedURL)
                try? fileManager.removeItem(at: coordinatedURL)
            }
            if !didRunAccessor {
                readData = try? Data(contentsOf: pendingShareImportURL)
                try? fileManager.removeItem(at: pendingShareImportURL)
            }
            guard let data = readData,
                  let pending = try? Self.makeDecoder().decode(PendingShareImport.self, from: data)
            else {
                return nil
            }
            return pending
        }
    }

    // MARK: - Daily Traffic Analytics History (30-Day Rolling Window, Gregorian Calendar)

    private static let gregorianCalendar = Calendar(identifier: .gregorian)

    public func loadTrafficHistory() -> [DailyTrafficRecord] {
        lock.withLock {
            loadTrafficHistoryLocked()
        }
    }

    public func recordTrafficDelta(
        uplinkDelta: Int64,
        downlinkDelta: Int64,
        sessionSecondsDelta: Int = 0,
        date: Date = Date()
    ) {
        let up = max(0, uplinkDelta)
        let down = max(0, downlinkDelta)
        let secs = max(0, sessionSecondsDelta)
        guard up > 0 || down > 0 || secs > 0 else { return }

        lock.withLock {
            var records = loadTrafficHistoryLocked()
            let key = Self.formatDateKey(for: date)
            if let idx = records.firstIndex(where: { $0.dateKey == key }) {
                let (nextUp, upOverflow) = records[idx].uplinkBytes.addingReportingOverflow(up)
                let (nextDown, downOverflow) = records[idx].downlinkBytes.addingReportingOverflow(down)
                let (nextSecs, secsOverflow) = records[idx].sessionSeconds.addingReportingOverflow(secs)
                records[idx].uplinkBytes = upOverflow ? Int64.max : nextUp
                records[idx].downlinkBytes = downOverflow ? Int64.max : nextDown
                records[idx].sessionSeconds = secsOverflow ? Int.max : nextSecs
            } else {
                records.append(DailyTrafficRecord(
                    dateKey: key,
                    uplinkBytes: up,
                    downlinkBytes: down,
                    sessionSeconds: secs
                ))
            }

            records.sort { $0.dateKey < $1.dateKey }

            let latestKey = records.last?.dateKey ?? key
            let referenceDate = Self.parseDateKey(latestKey) ?? date
            if let cutoffDate = Self.gregorianCalendar.date(byAdding: .day, value: -29, to: referenceDate) {
                let cutoffKey = Self.formatDateKey(for: cutoffDate)
                records = records.filter { $0.dateKey >= cutoffKey }
            }
            if records.count > 30 {
                records = Array(records.suffix(30))
            }

            try? ensureDirectoryLocked(baseDirectory)
            if let data = try? Self.makeEncoder().encode(records) {
                try? coordinatedWrite(data, to: trafficHistoryURL)
            }
        }
    }

    public func clearTrafficHistory() {
        lock.withLock {
            coordinatedRemove(at: trafficHistoryURL)
        }
    }

    private func loadTrafficHistoryLocked() -> [DailyTrafficRecord] {
        guard let data = coordinatedRead(from: trafficHistoryURL),
              let records = try? Self.makeDecoder().decode([DailyTrafficRecord].self, from: data)
        else {
            return []
        }
        return records.sorted { $0.dateKey < $1.dateKey }
    }

    private static func formatDateKey(for date: Date) -> String {
        let comps = gregorianCalendar.dateComponents([.year, .month, .day], from: date)
        let year = comps.year ?? 1970
        let month = comps.month ?? 1
        let day = comps.day ?? 1
        return String(format: "%04d-%02d-%02d", year, month, day)
    }

    private static func parseDateKey(_ key: String) -> Date? {
        let parts = key.split(separator: "-")
        guard parts.count == 3,
              let year = Int(parts[0]),
              let month = Int(parts[1]),
              let day = Int(parts[2])
        else {
            return nil
        }
        var comps = DateComponents()
        comps.year = year
        comps.month = month
        comps.day = day
        comps.hour = 12
        return gregorianCalendar.date(from: comps)
    }

    // MARK: - At-Rest AES-256-GCM Key & Envelope Helpers

    private func encryptAtRestLocked(_ plaintext: Data) throws -> Data {
        let key = try loadOrCreateAtRestKeyLocked()
        let sealedBox = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealedBox.combined else {
            throw NSError(domain: "SharedContainerStore", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Failed to seal at-rest encrypted payload.",
            ])
        }
        let envelope = AtRestEncryptedEnvelope(xenz_enc_v1: combined.base64EncodedString())
        return try Self.makeEncoder(pretty: false).encode(envelope)
    }

    private func decryptAtRestLocked(_ rawData: Data) -> Data? {
        guard let envelope = try? JSONDecoder().decode(AtRestEncryptedEnvelope.self, from: rawData),
              !envelope.xenz_enc_v1.isEmpty
        else {
            // Transparent legacy plaintext backward compatibility (reject empty xenz_enc_v1 envelope)
            if (try? JSONDecoder().decode(AtRestEncryptedEnvelope.self, from: rawData)) != nil {
                return nil
            }
            return rawData
        }
        guard let key = loadExistingAtRestKeyLocked().key,
              let combined = Data(base64Encoded: envelope.xenz_enc_v1),
              let sealedBox = try? AES.GCM.SealedBox(combined: combined),
              let plaintext = try? AES.GCM.open(sealedBox, using: key)
        else {
            return nil
        }
        return plaintext
    }

    private func loadExistingAtRestKeyLocked() -> (key: SymmetricKey?, keychainUnavailable: Int32?) {
        let kcResult = readSharedKeychainItemLocked(service: atRestKeychainService, account: "v1")
        switch kcResult {
        case .found(let keychainData) where keychainData.count == 32:
            return (SymmetricKey(data: keychainData), nil)
        case .unavailable(let status):
            if let fileData = coordinatedRead(from: atRestKeyURL),
               let keyData = Self.extract32ByteKey(from: fileData)
            {
                return (SymmetricKey(data: keyData), nil)
            }
            return (nil, status)
        case .found, .notFound:
            break
        }
        if let fileData = coordinatedRead(from: atRestKeyURL),
           let keyData = Self.extract32ByteKey(from: fileData)
        {
            if writeSharedKeychainItemLocked(keyData, service: atRestKeychainService, account: "v1") {
                coordinatedRemove(at: atRestKeyURL)
            }
            return (SymmetricKey(data: keyData), nil)
        }
        return (nil, nil)
    }

    private func loadOrCreateAtRestKeyLocked() throws -> SymmetricKey {
        let existing = loadExistingAtRestKeyLocked()
        if let key = existing.key {
            return key
        }
        // Refuse to generate a brand-new key if Keychain is temporarily unavailable (prevents permanent data loss!).
        if let status = existing.keychainUnavailable {
            throw NSError(domain: "SharedContainerStore", code: Int(status), userInfo: [
                NSLocalizedDescriptionKey: "Keychain is temporarily unavailable (OSStatus \(status)). Refusing to overwrite existing encryption key.",
            ])
        }
        let keyData = Data(Self.randomBytes(count: 32))
        if writeSharedKeychainItemLocked(keyData, service: atRestKeychainService, account: "v1") {
            coordinatedRemove(at: atRestKeyURL)
        } else {
            try ensureDirectoryLocked(baseDirectory)
            try coordinatedWrite(keyData, to: atRestKeyURL)
        }
        return SymmetricKey(data: keyData)
    }

    private static func extract32ByteKey(from data: Data) -> Data? {
        if data.count == 32 {
            return data
        }
        if let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           let decoded = Data(base64Encoded: text),
           decoded.count == 32
        {
            return decoded
        }
        return nil
    }

    // MARK: - Shared Keychain Access Group Helpers (App Store + TrollStore Safe)

    /// Resolved shared Keychain access group from the embedded provisioning profile, or `nil`
    /// on App Store (stripped profile) / TrollStore / unsigned builds where callers fall back to default access group.
    public var sharedKeychainAccessGroup: String? {
        explicitSharedKeychainAccessGroup
    }

    private var explicitSharedKeychainAccessGroup: String? {
        let candidates = provisioningProfile.keychainAccessGroups
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.contains("$(") && !$0.contains("*") }
        if let exactShared = candidates.first(where: { $0.hasSuffix(".\(baseBundleIdentifier).shared") }) {
            return exactShared
        }
        if let anyShared = candidates.first(where: { $0.hasSuffix(".shared") }) {
            return anyShared
        }
        return candidates.first
    }

    private func isExpectedSharedKeychainGroup(_ rawGroup: String?) -> Bool {
        guard let group = rawGroup?.trimmingCharacters(in: .whitespacesAndNewlines), !group.isEmpty else {
            return false
        }
        if let explicit = explicitSharedKeychainAccessGroup {
            return group == explicit
        }
        return group.hasSuffix(".\(baseBundleIdentifier).shared") || group.hasSuffix(".shared")
    }

    private func readSharedKeychainItemLocked(service: String, account: String) -> KeychainReadResult {
        #if os(iOS) && canImport(Security)
        guard !usesOverrideDirectory else { return .notFound }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let accessGroup = explicitSharedKeychainAccessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return .notFound
        }
        guard status == errSecSuccess else {
            return .unavailable(status)
        }
        guard let dict = result as? [String: Any],
              let data = dict[kSecValueData as String] as? Data
        else {
            return .notFound
        }
        if explicitSharedKeychainAccessGroup == nil {
            let resolvedGroup = dict[kSecAttrAccessGroup as String] as? String
            guard isExpectedSharedKeychainGroup(resolvedGroup) else {
                return .notFound
            }
        }
        return .found(data)
        #else
        return .notFound
        #endif
    }

    private func writeSharedKeychainItemLocked(_ data: Data, service: String, account: String) -> Bool {
        #if os(iOS) && canImport(Security)
        guard !usesOverrideDirectory else { return false }

        var matchQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup = explicitSharedKeychainAccessGroup {
            matchQuery[kSecAttrAccessGroup as String] = accessGroup
        }

        // Prefer SecItemUpdate so existing secrets are never deleted before the new write succeeds.
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return true
        }
        if updateStatus != errSecItemNotFound {
            return false
        }

        var addQuery = matchQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        addQuery[kSecReturnAttributes as String] = true

        var result: CFTypeRef?
        let status = SecItemAdd(addQuery as CFDictionary, &result)
        guard status == errSecSuccess else {
            return false
        }

        // On unsigned / TrollStore builds without keychain-access-groups, iOS assigns the app's private bundle-ID group,
        // which cannot be shared with the PacketTunnel extension. Detect and roll back so all targets use the shared App Group file.
        if explicitSharedKeychainAccessGroup == nil {
            let assignedGroup = (result as? [String: Any])?[kSecAttrAccessGroup as String] as? String
            if !isExpectedSharedKeychainGroup(assignedGroup) {
                _ = SecItemDelete(matchQuery as CFDictionary)
                return false
            }
        }
        return true
        #else
        return false
        #endif
    }

    private func deleteSharedKeychainItemLocked(service: String, account: String) -> Bool {
        #if os(iOS) && canImport(Security)
        guard !usesOverrideDirectory else { return true }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup = explicitSharedKeychainAccessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
        #else
        return true
        #endif
    }

    // MARK: - Coordinated File I/O

    private func coordinatedRead(from url: URL) -> Data? {
        var coordinatorError: NSError?
        var readData: Data?
        var didRunAccessor = false
        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(readingItemAt: url, options: [], error: &coordinatorError) { coordinatedURL in
            didRunAccessor = true
            readData = try? Data(contentsOf: coordinatedURL)
        }
        if !didRunAccessor {
            return try? Data(contentsOf: url)
        }
        return readData
    }

    private func coordinatedWrite(_ data: Data, to url: URL) throws {
        var coordinatorError: NSError?
        var writeError: Error?
        var didRunAccessor = false
        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(writingItemAt: url, options: [.forReplacing], error: &coordinatorError) { coordinatedURL in
            didRunAccessor = true
            do {
                try writeProtectedData(data, to: coordinatedURL)
            } catch {
                writeError = error
            }
        }
        if let writeError {
            throw writeError
        }
        if let coordinatorError {
            if !didRunAccessor {
                try writeProtectedData(data, to: url)
                return
            }
            throw coordinatorError
        }
    }

    private func coordinatedRemove(at url: URL) {
        var coordinatorError: NSError?
        var didRunAccessor = false
        let fileManager = FileManager.default
        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(writingItemAt: url, options: [.forDeleting], error: &coordinatorError) { coordinatedURL in
            didRunAccessor = true
            try? fileManager.removeItem(at: coordinatedURL)
        }
        if !didRunAccessor {
            try? fileManager.removeItem(at: url)
        }
    }

    private func writeProtectedData(_ data: Data, to url: URL) throws {
        #if os(iOS)
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try data.write(to: url, options: [.atomic])
        #endif
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func excludeFromBackup(_ url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    private func ensureDirectoryLocked(_ dir: URL) throws {
        let fileManager = FileManager.default
        if !fileManager.fileExists(atPath: dir.path) {
            try fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
            excludeFromBackup(dir)
        }
    }

    // MARK: - Provisioning & Extension Discovery

    public static func inspectProvisioningProfile(in bundle: Bundle = .main) -> ProvisioningProfileInfo {
        guard let url = bundle.url(forResource: "embedded", withExtension: "mobileprovision"),
              let rawData = try? Data(contentsOf: url),
              let startRange = rawData.range(of: Data("<?xml".utf8)),
              let endRange = rawData.range(of: Data("</plist>".utf8), in: startRange.lowerBound..<rawData.endIndex)
        else {
            return ProvisioningProfileInfo()
        }

        let plistData = rawData[startRange.lowerBound..<endRange.upperBound]
        guard let dict = (try? PropertyListSerialization.propertyList(from: plistData, options: [], format: nil)) as? [String: Any] else {
            return ProvisioningProfileInfo(isPresent: true)
        }

        let entitlements = dict["Entitlements"] as? [String: Any]
        let groups = (entitlements?["com.apple.security.application-groups"] as? [String]) ?? []
        let neCaps = (entitlements?["com.apple.developer.networking.networkextension"] as? [String]) ?? []
        let keychainGroups = (entitlements?["keychain-access-groups"] as? [String]) ?? []
        let kvsID = entitlements?["com.apple.developer.ubiquity-kvstore-identifier"] as? String
        let iCloudServices = (entitlements?["com.apple.developer.icloud-services"] as? [String]) ?? []
        let iCloudContainers = (entitlements?["com.apple.developer.icloud-container-identifiers"] as? [String]) ?? []
        let hasCloudKit = iCloudServices.contains { $0.caseInsensitiveCompare("CloudKit") == .orderedSame }
            || iCloudContainers.contains {
                let trimmed = $0.trimmingCharacters(in: .whitespacesAndNewlines)
                return !trimmed.isEmpty && !trimmed.contains("$(")
            }

        return ProvisioningProfileInfo(
            isPresent: true,
            name: dict["Name"] as? String,
            teamName: dict["TeamName"] as? String,
            expirationDate: dict["ExpirationDate"] as? Date,
            applicationGroups: groups,
            networkExtensionCapabilities: neCaps,
            keychainAccessGroups: keychainGroups,
            iCloudKVStoreIdentifier: kvsID,
            hasCloudKitEntitlement: hasCloudKit
        )
    }

    private static func discoverPacketTunnelBundleID(isExtension: Bool, fallbackMainID: String) -> (bundleID: String, isBundled: Bool) {
        if isExtension {
            let ext = Bundle.main.infoDictionary?["NSExtension"] as? [String: Any]
            let pointID = ext?["NSExtensionPointIdentifier"] as? String
            if pointID == "com.apple.networkextension.packet-tunnel",
               let bundleID = Bundle.main.bundleIdentifier,
               !bundleID.isEmpty
            {
                return (bundleID, true)
            }
        }

        let plugInsURL: URL? = isExtension
            ? Bundle.main.bundleURL.deletingLastPathComponent()
            : Bundle.main.builtInPlugInsURL

        if let plugInsURL,
           let entries = try? FileManager.default.contentsOfDirectory(
               at: plugInsURL,
               includingPropertiesForKeys: nil,
               options: [.skipsHiddenFiles]
           )
        {
            for entry in entries where entry.pathExtension == "appex" {
                let infoURL = entry.appendingPathComponent("Info.plist")
                guard let data = try? Data(contentsOf: infoURL),
                      let plist = (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) as? [String: Any]
                else {
                    continue
                }
                let ext = plist["NSExtension"] as? [String: Any]
                let pointID = ext?["NSExtensionPointIdentifier"] as? String
                if pointID == "com.apple.networkextension.packet-tunnel",
                   let bundleID = plist["CFBundleIdentifier"] as? String,
                   !bundleID.isEmpty,
                   !bundleID.contains("$(")
                {
                    return (bundleID, true)
                }
            }
        }

        return ("\(fallbackMainID).tunnel", false)
    }

    // MARK: - Geo Asset Inspection & Protobuf Validation

    private static func fileStat(at url: URL, fileManager: FileManager) -> (size: Int64, mtime: Date?)? {
        guard fileManager.fileExists(atPath: url.path),
              let attrs = try? fileManager.attributesOfItem(atPath: url.path),
              let size = attrs[.size] as? NSNumber
        else {
            return nil
        }
        return (size: size.int64Value, mtime: attrs[.modificationDate] as? Date)
    }

    /// Bounds-checked protobuf structural validator for Xray `geoip.dat` (`GeoIPList`) and `geosite.dat` (`GeoSiteList`).
    /// Rejects truncated, corrupted, or non-protobuf files (such as HTML error pages or empty downloads).
    public static func validateGeoDataFile(
        at url: URL,
        minEntries: Int = 5,
        requiredAnyOf: Set<String> = []
    ) -> Bool {
        guard let scan = scanGeoProtobuf(at: url, strict: true) else {
            return false
        }
        guard scan.entryCount >= max(1, minEntries) else {
            return false
        }
        if !requiredAnyOf.isEmpty {
            let normalizedRequired = Set(requiredAnyOf.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
            if scan.codes.isDisjoint(with: normalizedRequired) {
                return false
            }
        }
        return true
    }

    /// Scans Xray `geoip.dat` (`GeoIPList`) protobuf entries for available country/category codes.
    /// Returns `nil` when the file is not a valid `GeoIPList` protobuf (e.g. unit test fixtures).
    private static func scanGeoIPCountryCodes(at url: URL) -> Set<String>? {
        guard let scan = scanGeoProtobuf(at: url, strict: false), !scan.codes.isEmpty else {
            return nil
        }
        return scan.codes
    }

    private static func scanGeoProtobuf(at url: URL, strict: Bool) -> (codes: Set<String>, entryCount: Int)? {
        guard let data = try? Data(contentsOf: url, options: [.mappedIfSafe]), !data.isEmpty else {
            return nil
        }
        return data.withUnsafeBytes { rawBuffer -> (Set<String>, Int)? in
            let count = rawBuffer.count
            guard count > 0 else { return nil }

            func readVarint(_ idx: inout Int, limit: Int) -> UInt64? {
                var value: UInt64 = 0
                var shift: UInt64 = 0
                while idx < limit {
                    let byte = rawBuffer[idx]
                    idx += 1
                    if shift == 63 && byte > 1 {
                        return nil
                    }
                    value |= UInt64(byte & 0x7F) << shift
                    if (byte & 0x80) == 0 {
                        return value
                    }
                    shift += 7
                    if shift >= 64 {
                        return nil
                    }
                }
                return nil
            }

            func skipField(wireType: UInt64, idx: inout Int, limit: Int) -> Bool {
                switch wireType {
                case 0:
                    return readVarint(&idx, limit: limit) != nil
                case 1:
                    guard limit - idx >= 8 else { return false }
                    idx += 8
                    return true
                case 2:
                    guard let len = readVarint(&idx, limit: limit),
                          len <= UInt64(limit - idx)
                    else {
                        return false
                    }
                    idx += Int(len)
                    return true
                case 5:
                    guard limit - idx >= 4 else { return false }
                    idx += 4
                    return true
                default:
                    return false
                }
            }

            func isValidCodeByte(_ b: UInt8) -> Bool {
                (b >= 0x30 && b <= 0x39) // 0-9
                    || (b >= 0x41 && b <= 0x5A) // A-Z
                    || (b >= 0x61 && b <= 0x7A) // a-z
                    || b == 0x2D // -
                    || b == 0x5F // _
                    || b == 0x40 // @
                    || b == 0x21 // ! (e.g. geolocation-!cn)
                    || b == 0x2E // .
            }

            var codes: Set<String> = []
            var entryCount = 0
            var offset = 0
            while offset < count {
                guard let tag = readVarint(&offset, limit: count), tag > 0 else { return nil }
                let fieldNumber = tag >> 3
                let wireType = tag & 0x07
                guard fieldNumber > 0 else { return nil }

                if fieldNumber == 1 && wireType == 2 {
                    guard let entryLen = readVarint(&offset, limit: count),
                          entryLen > 0,
                          entryLen <= UInt64(count - offset)
                    else {
                        return nil
                    }
                    let entryEnd = offset + Int(entryLen)
                    var sub = offset
                    var foundCode = false
                    while sub < entryEnd {
                        guard let subTag = readVarint(&sub, limit: entryEnd), subTag > 0 else {
                            return nil
                        }
                        let subField = subTag >> 3
                        let subWire = subTag & 0x07
                        guard subField > 0 else { return nil }

                        if subField == 1 && subWire == 2 {
                            guard let strLen = readVarint(&sub, limit: entryEnd),
                                  strLen <= UInt64(entryEnd - sub)
                            else {
                                return nil
                            }
                            let len = Int(strLen)
                            if (1...128).contains(len) {
                                let slice = UnsafeRawBufferPointer(rebasing: rawBuffer[sub..<(sub + len)])
                                if slice.allSatisfy(isValidCodeByte) {
                                    let code = String(decoding: slice, as: UTF8.self).lowercased()
                                    codes.insert(code)
                                    foundCode = true
                                } else if strict {
                                    return nil
                                }
                            } else if strict {
                                return nil
                            }
                            sub += len
                            if !strict {
                                break
                            }
                        } else if !skipField(wireType: subWire, idx: &sub, limit: entryEnd) {
                            return nil
                        }
                    }
                    if foundCode {
                        entryCount += 1
                    } else if strict {
                        return nil
                    }
                    offset = entryEnd
                } else if !skipField(wireType: wireType, idx: &offset, limit: count) {
                    return nil
                }
            }
            return entryCount > 0 ? (codes, entryCount) : nil
        }
    }
}
