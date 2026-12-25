import Foundation
import Security

public struct ProvisioningProfileInfo: Sendable {
    public let isPresent: Bool
    public let name: String?
    public let teamName: String?
    public let expirationDate: Date?
    public let applicationGroups: [String]
    public let networkExtensionCapabilities: [String]

    public var hasPacketTunnelEntitlement: Bool {
        networkExtensionCapabilities.contains("packet-tunnel-provider")
    }

    public init(
        isPresent: Bool = false,
        name: String? = nil,
        teamName: String? = nil,
        expirationDate: Date? = nil,
        applicationGroups: [String] = [],
        networkExtensionCapabilities: [String] = []
    ) {
        self.isPresent = isPresent
        self.name = name
        self.teamName = teamName
        self.expirationDate = expirationDate
        self.applicationGroups = applicationGroups
        self.networkExtensionCapabilities = networkExtensionCapabilities
    }
}

public final class SharedContainerStore: @unchecked Sendable {
    public static let defaultBaseBundleIdentifier = "com.xenzvpn.ios"
    public static let defaultAppGroupIdentifier = "group.com.xenzvpn.ios"
    public static let loopbackCommandPort: Int32 = 18976

    public static let shared = SharedContainerStore()

    public let baseBundleIdentifier: String
    public let appGroupIdentifier: String
    public let tunnelBundleIdentifier: String
    public let isTunnelExtensionBundled: Bool
    public let baseDirectory: URL
    public let isUsingAppGroup: Bool
    public let provisioningProfile: ProvisioningProfileInfo

    private let fileManager = FileManager.default
    private let lock = NSLock()
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(
        baseBundleIdentifier: String? = nil,
        appGroupIdentifier: String? = nil,
        overrideBaseDirectory: URL? = nil
    ) {
        let info = Bundle.main.infoDictionary
        let isExtension = Bundle.main.bundlePath.hasSuffix(".appex")
        let profile = Self.inspectProvisioningProfile()
        self.provisioningProfile = profile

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

        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        self.encoder = enc

        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        self.decoder = dec

        ensureDirectories()
    }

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
        lock.lock()
        defer { lock.unlock() }
        let hasGeoIP = Self.nonEmptyFileExists(at: geoIPURL, fileManager: fileManager)
        let hasGeoSite = Self.nonEmptyFileExists(at: geoSiteURL, fileManager: fileManager)
        let codes = hasGeoIP ? Self.scanGeoIPCountryCodes(at: geoIPURL) : nil
        return XrayConfigGenerator.GeoAssetAvailability(
            hasGeoIP: hasGeoIP,
            hasGeoSite: hasGeoSite,
            geoIPCountryCodes: codes
        )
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

    public var widgetStatusURL: URL {
        baseDirectory.appendingPathComponent("widget_status.json")
    }

    public static func generateRandomSecret(byteCount: Int = 32) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        if status == errSecSuccess {
            return bytes.map { String(format: "%02x", $0) }.joined()
        }
        return (UUID().uuidString + UUID().uuidString).replacingOccurrences(of: "-", with: "").lowercased()
    }

    public func ensureDirectories() {
        lock.lock()
        defer { lock.unlock() }
        for dir in [baseDirectory, workingDirectory, tempDirectory] {
            try? fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        excludeFromBackup(baseDirectory)
    }

    public func loadOrCreateIPCSecret() -> String {
        lock.lock()
        defer { lock.unlock() }
        if let data = coordinatedRead(from: ipcSecretURL),
           let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           text.count >= 32
        {
            return text
        }
        let generated = Self.generateRandomSecret()
        if let data = generated.data(using: .utf8) {
            try? ensureDirectoryLocked(baseDirectory)
            try? coordinatedWrite(data, to: ipcSecretURL)
        }
        return generated
    }

    public func saveIPCSecret(_ secret: String) {
        lock.lock()
        defer { lock.unlock() }
        guard let data = secret.data(using: .utf8) else { return }
        try? ensureDirectoryLocked(baseDirectory)
        try? coordinatedWrite(data, to: ipcSecretURL)
    }

    public func loadAppState() -> PersistedAppState {
        lock.lock()
        defer { lock.unlock() }
        guard let data = coordinatedRead(from: subscriptionsURL),
              let state = try? decoder.decode(PersistedAppState.self, from: data)
        else {
            return PersistedAppState(settings: loadSettingsUnlocked())
        }
        return state
    }

    public func saveAppState(_ state: PersistedAppState) throws {
        lock.lock()
        defer { lock.unlock() }
        try ensureDirectoryLocked(baseDirectory)
        let data = try encoder.encode(state)
        try coordinatedWrite(data, to: subscriptionsURL)
        let settingsData = try encoder.encode(state.settings)
        try coordinatedWrite(settingsData, to: settingsURL)
    }

    public func loadSettings() -> VPNSettings {
        lock.lock()
        defer { lock.unlock() }
        return loadSettingsUnlocked()
    }

    private func loadSettingsUnlocked() -> VPNSettings {
        guard let data = coordinatedRead(from: settingsURL),
              let settings = try? decoder.decode(VPNSettings.self, from: data)
        else {
            return VPNSettings()
        }
        return settings
    }

    public func saveSettings(_ settings: VPNSettings) throws {
        lock.lock()
        defer { lock.unlock() }
        try ensureDirectoryLocked(baseDirectory)
        let data = try encoder.encode(settings)
        try coordinatedWrite(data, to: settingsURL)
    }

    public func saveActiveConfig(_ jsonContent: String) throws {
        lock.lock()
        defer { lock.unlock() }
        try ensureDirectoryLocked(baseDirectory)
        guard let data = jsonContent.data(using: .utf8) else {
            throw NSError(domain: "SharedContainerStore", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Failed to encode active config as UTF-8.",
            ])
        }
        try coordinatedWrite(data, to: activeConfigURL)
    }

    public func loadActiveConfig() -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = coordinatedRead(from: activeConfigURL) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    public func clearActiveConfig() {
        lock.lock()
        defer { lock.unlock() }
        coordinatedRemove(at: activeConfigURL)
    }

    public func saveLastTunnelError(_ message: String) {
        lock.lock()
        defer { lock.unlock() }
        try? ensureDirectoryLocked(baseDirectory)
        let stamped = "[\(ISO8601DateFormatter().string(from: Date()))] \(message)"
        if let data = stamped.data(using: .utf8) {
            try? coordinatedWrite(data, to: lastTunnelErrorURL)
        }
    }

    public func loadLastTunnelError() -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = coordinatedRead(from: lastTunnelErrorURL),
              let text = String(data: data, encoding: .utf8)
        else {
            return nil
        }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    public func clearLastTunnelError() {
        lock.lock()
        defer { lock.unlock() }
        coordinatedRemove(at: lastTunnelErrorURL)
    }

    public func loadCrashReportTail(maxBytes: Int = 8192) -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = coordinatedRead(from: tunnelCrashLogURL), !data.isEmpty else {
            return nil
        }
        let slice = data.count > maxBytes ? data.suffix(maxBytes) : data[...]
        let text = String(decoding: slice, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : text
    }

    public func saveWidgetStatus(_ status: WidgetVPNStatus) {
        lock.lock()
        defer { lock.unlock() }
        try? ensureDirectoryLocked(baseDirectory)
        guard let data = try? encoder.encode(status) else { return }
        try? coordinatedWrite(data, to: widgetStatusURL)
    }

    public func loadWidgetStatus() -> WidgetVPNStatus? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = coordinatedRead(from: widgetStatusURL),
              let status = try? decoder.decode(WidgetVPNStatus.self, from: data)
        else {
            return nil
        }
        return status
    }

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
        try? fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    private func excludeFromBackup(_ url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
    }

    private func ensureDirectoryLocked(_ dir: URL) throws {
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

        return ProvisioningProfileInfo(
            isPresent: true,
            name: dict["Name"] as? String,
            teamName: dict["TeamName"] as? String,
            expirationDate: dict["ExpirationDate"] as? Date,
            applicationGroups: groups,
            networkExtensionCapabilities: neCaps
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

    // MARK: - Geo Asset Inspection

    private static func nonEmptyFileExists(at url: URL, fileManager: FileManager) -> Bool {
        guard fileManager.fileExists(atPath: url.path),
              let attrs = try? fileManager.attributesOfItem(atPath: url.path),
              let size = attrs[.size] as? NSNumber
        else {
            return false
        }
        return size.int64Value > 0
    }

    /// Scans Xray `geoip.dat` (`GeoIPList`) protobuf entries for available country/category codes.
    /// Returns `nil` when the file is not a valid `GeoIPList` protobuf (e.g. unit test fixtures).
    private static func scanGeoIPCountryCodes(at url: URL) -> Set<String>? {
        guard let data = try? Data(contentsOf: url, options: [.mappedIfSafe]), !data.isEmpty else {
            return nil
        }
        return data.withUnsafeBytes { rawBuffer -> Set<String>? in
            guard let base = rawBuffer.bindMemory(to: UInt8.self).baseAddress else { return nil }
            let count = rawBuffer.count

            func readVarint(_ idx: inout Int, limit: Int) -> UInt64? {
                var value: UInt64 = 0
                var shift: UInt64 = 0
                while idx < limit {
                    let byte = base[idx]
                    idx += 1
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

            var codes: Set<String> = []
            var offset = 0
            while offset < count {
                guard let tag = readVarint(&offset, limit: count) else { return nil }
                let fieldNumber = tag >> 3
                let wireType = tag & 0x07
                if fieldNumber == 1 && wireType == 2 {
                    guard let entryLen = readVarint(&offset, limit: count),
                          entryLen <= UInt64(count - offset)
                    else {
                        return nil
                    }
                    let entryEnd = offset + Int(entryLen)
                    var sub = offset
                    while sub < entryEnd {
                        guard let subTag = readVarint(&sub, limit: entryEnd) else { break }
                        let subField = subTag >> 3
                        let subWire = subTag & 0x07
                        if subField == 1 && subWire == 2 {
                            guard let strLen = readVarint(&sub, limit: entryEnd),
                                  strLen <= UInt64(entryEnd - sub)
                            else {
                                break
                            }
                            let len = Int(strLen)
                            if (1...32).contains(len) {
                                let slice = UnsafeBufferPointer(start: base.advanced(by: sub), count: len)
                                if slice.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x2D || $0 == 0x5F || $0 == 0x40 }) {
                                    let code = String(decoding: slice, as: UTF8.self).lowercased()
                                    codes.insert(code)
                                }
                            }
                            break
                        } else if !skipField(wireType: subWire, idx: &sub, limit: entryEnd) {
                            break
                        }
                    }
                    offset = entryEnd
                } else if !skipField(wireType: wireType, idx: &offset, limit: count) {
                    return nil
                }
            }
            return codes.isEmpty ? nil : codes
        }
    }
}
