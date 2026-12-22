import Foundation

public final class SharedContainerStore: @unchecked Sendable {
    public static let defaultBaseBundleIdentifier = "com.xenzvpn.ios"
    public static let defaultAppGroupIdentifier = "group.com.xenzvpn.ios"

    public static let shared = SharedContainerStore()

    public let baseBundleIdentifier: String
    public let appGroupIdentifier: String
    public let tunnelBundleIdentifier: String
    public let baseDirectory: URL
    public let isUsingAppGroup: Bool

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
        let resolvedBase = baseBundleIdentifier
            ?? (info?["BasePackageIdentifier"] as? String).flatMap { $0.contains("$(") ? nil : $0 }
            ?? Self.defaultBaseBundleIdentifier
        let resolvedGroup = appGroupIdentifier
            ?? (info?["AppGroupIdentifier"] as? String).flatMap { $0.contains("$(") ? nil : $0 }
            ?? "group.\(resolvedBase)"

        self.baseBundleIdentifier = resolvedBase
        self.appGroupIdentifier = resolvedGroup
        self.tunnelBundleIdentifier = "\(resolvedBase).tunnel"

        if let overrideBaseDirectory {
            self.baseDirectory = overrideBaseDirectory
            self.isUsingAppGroup = false
        } else if let groupURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: resolvedGroup) {
            self.baseDirectory = groupURL
            self.isUsingAppGroup = true
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            self.baseDirectory = appSupport.appendingPathComponent("XenZVPNShared", isDirectory: true)
            self.isUsingAppGroup = false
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

    public func ensureDirectories() {
        lock.lock()
        defer { lock.unlock() }
        for dir in [baseDirectory, workingDirectory, tempDirectory] {
            try? fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
        }
    }

    public func loadAppState() -> PersistedAppState {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: subscriptionsURL),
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
        try data.write(to: subscriptionsURL, options: .atomic)
        let settingsData = try encoder.encode(state.settings)
        try settingsData.write(to: settingsURL, options: .atomic)
    }

    public func loadSettings() -> VPNSettings {
        lock.lock()
        defer { lock.unlock() }
        return loadSettingsUnlocked()
    }

    private func loadSettingsUnlocked() -> VPNSettings {
        guard let data = try? Data(contentsOf: settingsURL),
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
        try data.write(to: settingsURL, options: .atomic)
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
        try data.write(to: activeConfigURL, options: .atomic)
    }

    public func loadActiveConfig() -> String? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: activeConfigURL) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    public func clearActiveConfig() {
        lock.lock()
        defer { lock.unlock() }
        try? fileManager.removeItem(at: activeConfigURL)
    }

    private func ensureDirectoryLocked(_ dir: URL) throws {
        if !fileManager.fileExists(atPath: dir.path) {
            try fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
        }
    }
}
