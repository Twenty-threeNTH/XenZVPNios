import Combine
import CryptoKit
import Foundation
@preconcurrency import LibXray
import Network
@preconcurrency import NetworkExtension
import os
import UIKit
import WidgetKit
import XenZCore

struct ExternalIPInfo: Equatable, Sendable {
    let ip: String
    let country: String
    let isp: String
    let isError: Bool
    let checkedAt: Date
    let city: String?
    let countryCode: String?
    let latitude: Double?
    let longitude: Double?
    let isWARPExit: Bool

    init(
        ip: String,
        country: String,
        isp: String,
        isError: Bool = false,
        checkedAt: Date = Date(),
        city: String? = nil,
        countryCode: String? = nil,
        latitude: Double? = nil,
        longitude: Double? = nil,
        isWARPExit: Bool = false
    ) {
        self.ip = ip
        self.country = country
        self.isp = isp
        self.isError = isError
        self.checkedAt = checkedAt
        self.city = city
        self.countryCode = countryCode
        self.latitude = latitude
        self.longitude = longitude
        self.isWARPExit = isWARPExit
    }
}

/// Centralized tactile feedback helper respecting `VPNSettings.hapticFeedbackEnabled` (Section 2.11).
@MainActor
enum HapticsManager {
    static var isEnabled: Bool = true

    static func connectSuccess(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let generator = UINotificationFeedbackGenerator()
        generator.prepare()
        generator.notificationOccurred(.success)
    }

    static func disconnect(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let generator = UIImpactFeedbackGenerator(style: .medium)
        generator.prepare()
        generator.impactOccurred()
    }

    static func nodeSwitched(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let generator = UIImpactFeedbackGenerator(style: .light)
        generator.prepare()
        generator.impactOccurred()
    }

    static func error(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let generator = UINotificationFeedbackGenerator()
        generator.prepare()
        generator.notificationOccurred(.error)
    }

    static func warning(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let generator = UINotificationFeedbackGenerator()
        generator.prepare()
        generator.notificationOccurred(.warning)
    }

    static func selection(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let generator = UISelectionFeedbackGenerator()
        generator.prepare()
        generator.selectionChanged()
    }
}

@MainActor
final class VPNConnectionManager: ObservableObject {
    /// Returns true only on non-App-Store builds with >= 2 GiB physical RAM (matching TrollStore eligibility).
    /// `PacketTunnelProvider` independently enforces its runtime Jetsam budget check before starting any sidecar.
    /// Never references private Jetsam control APIs so App Store binary audits stay clean.
    static var isHighMemoryProfile: Bool {
        #if APP_STORE
        return false
        #else
        return ProcessInfo.processInfo.physicalMemory >= 2 * 1024 * 1024 * 1024
        #endif
    }

    @Published private(set) var status: NEVPNStatus = .disconnected
    @Published private(set) var connectedDate: Date?
    @Published private(set) var lastError: String?
    @Published private(set) var lastDisconnectDetail: String?
    @Published private(set) var stageText: String?
    @Published private(set) var activeConfigJSON: String = ""
    @Published private(set) var isBusy = false
    @Published private(set) var isPreparingConnection = false
    @Published private(set) var hasInstalledProfile = false
    let exitIPDiagnostics = NetworkDiagnosticsService()
    let captivePortalMonitor = CaptivePortalMonitor()
    let quarantineStore = NodeQuarantineStore(store: .shared)
    private let failoverWatchdog = FailoverWatchdog()
    @Published private(set) var exitIPState: ExitIPState = .idle
    @Published private(set) var ipInfo: ExternalIPInfo?
    @Published private(set) var isCheckingIP = false
    @Published private(set) var exitNodeLabel: String?
    @Published private(set) var isWARPExitActive = false
    @Published private(set) var quarantinedNodeIDs: Set<UUID> = []
    @Published private(set) var isPowerSavingActive = false
    @Published var captivePortalDetected = false {
        didSet {
            if captivePortalMonitor.captivePortalDetected != captivePortalDetected {
                captivePortalMonitor.captivePortalDetected = captivePortalDetected
            }
        }
    }
    @Published private(set) var captivePauseEndDate: Date?
    @Published private(set) var timedPauseEndDate: Date?
    @Published private(set) var activeCoreEngine: ActiveCoreEngine = .xray
    @Published private(set) var geoAssetFallbackBannerMessage: String?
    @Published private(set) var isCrashLoopTripped = false
    @Published var shouldPresentPrivacyConsent = false

    var verifiedExitIP: ExternalIPInfo? {
        guard case .verified = exitIPState, let info = ipInfo, !info.isError else { return nil }
        return info
    }

    static let exitIPCooldownSeconds: TimeInterval = 15.0
    static let exitIPSettleDelayMs: UInt64 = 1500
    static let quarantineFailureThreshold = NodeQuarantineStore.failureThreshold
    static let quarantineDurationSeconds: TimeInterval = NodeQuarantineStore.durationSeconds
    static let failoverSwapCooldownSeconds: TimeInterval = FailoverWatchdog.failoverSwapCooldownSeconds

    private enum PendingTunnelUpdate {
        case reload(
            generation: UInt64,
            nodes: [VPNNode],
            activeNodeID: UUID?,
            activeSubscription: SubscriptionProfile?,
            settings: VPNSettings
        )
        case switchNode(
            generation: UInt64,
            targetNode: VPNNode?,
            nodes: [VPNNode],
            activeNodeID: UUID?,
            activeSubscription: SubscriptionProfile?,
            settings: VPNSettings,
            commandClient: TunnelCommandClient,
            quotaSummary: String?
        )

        var generation: UInt64 {
            switch self {
            case .reload(let gen, _, _, _, _): return gen
            case .switchNode(let gen, _, _, _, _, _, _, _): return gen
            }
        }
    }

    private struct NEProfileFingerprint: Equatable {
        let providerBundleIdentifier: String
        let serverAddress: String
        let disconnectOnSleep: Bool
        let includeAllNetworks: Bool
        let excludeLocalNetworks: Bool
        let excludeAPNs: Bool
        let excludeCellularServices: Bool
        let excludeDeviceCommunication: Bool
        let enforceRoutes: Bool
        let isOnDemandEnabled: Bool
        let onDemandRulesSignature: String
        let useLoopbackIPC: Bool
        let ipcSecret: String
    }

    private final class DNSCacheBox: Sendable {
        private struct Entry: Sendable {
            let addresses: [String]
            let cachedAt: CFAbsoluteTime
        }

        private let cache = OSAllocatedUnfairLock(initialState: [String: Entry]())
        private let ttlSeconds: CFAbsoluteTime = 60.0

        func get(_ host: String) -> [String]? {
            let now = CFAbsoluteTimeGetCurrent()
            return cache.withLock { store in
                guard let entry = store[host] else { return nil }
                if now - entry.cachedAt > ttlSeconds {
                    store.removeValue(forKey: host)
                    return nil
                }
                return entry.addresses
            }
        }

        func set(_ host: String, addresses: [String]) {
            guard !addresses.isEmpty else { return }
            let now = CFAbsoluteTimeGetCurrent()
            cache.withLock { store in
                if store.count > 64 {
                    store = store.filter { now - $0.value.cachedAt <= ttlSeconds }
                }
                store[host] = Entry(addresses: addresses, cachedAt: now)
            }
        }
    }

    private static let clearDNSCacheMessage = Data("CLEAR_DNS_CACHE".utf8)
    private static let resetNetworkMessage = Data("RESET_NETWORK".utf8)
    private static let lastDNSFingerprintKey = "xenzvpn.lastDNSFingerprint"

    private let store = SharedContainerStore.shared
    private let dnsCache = DNSCacheBox()
    private var manager: NETunnelProviderManager?
    private var activeEnvelopeJSON: String = ""
    nonisolated(unsafe) private var statusObserver: NSObjectProtocol?
    nonisolated(unsafe) private var powerObservers: [NSObjectProtocol] = []
    nonisolated(unsafe) private var pathMonitor: NWPathMonitor?
    nonisolated(unsafe) private var pathHandoffDebounceTask: Task<Void, Never>?
    private var lastObservedPathKind: String?
    private var lastObservedPathFingerprint: String?
    private var lastWiFiPathFingerprint: String?
    private var lastAppliedAutoProfileKey: String?
    private var hasEnabledAutoProfiles = false
    private var previousStatus: NEVPNStatus = .disconnected
    private var lastObservedStatus: NEVPNStatus?
    private var lastObservedConnectedDate: Date?
    private var hasCompletedInitialStatusHydration = false
    private var armedForConnectVerification = false
    private var userInitiatedStop = false
    nonisolated(unsafe) private var connectTask: Task<Void, Never>?
    private var connectGeneration: UInt64 = 0
    private var connectionGeneration: UInt64 = 0
    private var restartBusyToken: UInt64 = 0
    nonisolated(unsafe) private var watchdogTask: Task<Void, Never>?
    nonisolated(unsafe) private var scheduledExitIPTask: Task<Void, Never>?
    nonisolated(unsafe) private var exitIPObservationCancellables: Set<AnyCancellable> = []
    nonisolated(unsafe) private var timedPauseTask: Task<Void, Never>?
    nonisolated(unsafe) private var timedPauseOnDemandTask: Task<Void, Never>?
    private var timedPauseReconnectContext: CaptivePortalMonitor.ReconnectContext?
    private var restoreOnDemandAfterTimedPause = false
    nonisolated(unsafe) private var lanSharingAutoOffTask: Task<Void, Never>?
    private var lanSharingAutoOffEndDate: Date?
    private var lanSharingAutoOffActiveMode: LANSharingAutoOffMode?
    private var scheduledExitIPToken: UInt64 = 0
    private(set) var loadedSubscriptionID: UUID?
    private(set) var loadedActiveNodeID: UUID?
    private var loadedNodeTagMap: [UUID: String] = [:]
    private var loadedAutoSelectFastest: Bool?
    private var lastAppliedIPCSecret: String = ""

    private var isApplyingTunnelUpdate = false
    private var pendingTunnelUpdate: PendingTunnelUpdate?
    private var pendingTunnelUpdateWaiters: [CheckedContinuation<Bool, Never>] = []
    private var tunnelUpdateGeneration: UInt64 = 0

    init() {
        quarantinedNodeIDs = quarantineStore.quarantinedNodeIDs
        refreshCrashLoopState()
        refreshGeoAssetFallbackBanner()
        syncActiveCoreFromStore()
        refreshPowerSavingState(triggerTrimIfElevated: false)
        bindExitIPDiagnostics()
        bindModularStores()
        let center = NotificationCenter.default
        let names: [Notification.Name] = [
            ProcessInfo.thermalStateDidChangeNotification,
            Notification.Name.NSProcessInfoPowerStateDidChange,
        ]
        for name in names {
            let observer = center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.refreshPowerSavingState(triggerTrimIfElevated: true)
                }
            }
            powerObservers.append(observer)
        }
        let fgObserver = center.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.pruneExpiredQuarantines()
                self?.refreshCaptiveCountdownOnForeground()
                self?.refreshTimedPauseOnForeground()
                self?.refreshLANSharingAutoOffOnForeground()
                self?.refreshGeoAssetFallbackBanner()
            }
        }
        powerObservers.append(fgObserver)
        Task {
            await loadManager()
        }
    }

    deinit {
        connectTask?.cancel()
        watchdogTask?.cancel()
        scheduledExitIPTask?.cancel()
        for cancellable in exitIPObservationCancellables {
            cancellable.cancel()
        }
        exitIPObservationCancellables.removeAll()
        timedPauseTask?.cancel()
        timedPauseOnDemandTask?.cancel()
        lanSharingAutoOffTask?.cancel()
        pathHandoffDebounceTask?.cancel()
        pathMonitor?.pathUpdateHandler = nil
        pathMonitor?.cancel()
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        for observer in powerObservers {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    var isConnected: Bool {
        status == .connected
    }

    var isTransitioning: Bool {
        isPreparingConnection || status == .connecting || status == .disconnecting || status == .reasserting
    }

    var statusText: String {
        if isPreparingConnection && (status == .disconnected || status == .invalid) {
            return "Connecting…"
        }
        switch status {
        case .invalid: return "Not Configured"
        case .disconnected: return "Disconnected"
        case .connecting: return "Connecting…"
        case .connected: return "Connected"
        case .reasserting: return "Reconnecting…"
        case .disconnecting: return "Disconnecting…"
        @unknown default: return "Unknown"
        }
    }

    private func refreshPowerSavingState(triggerTrimIfElevated: Bool) {
        let thermal = ProcessInfo.processInfo.thermalState
        let active = ProcessInfo.processInfo.isLowPowerModeEnabled
            || thermal == .serious
            || thermal == .critical
        let becameActive = active && !isPowerSavingActive
        isPowerSavingActive = active
        if triggerTrimIfElevated && becameActive {
            Task.detached(priority: .utility) {
                LibXrayFreeMemory()
            }
        }
    }

    // MARK: - IPC Secret Synchronization (Section 1.2 & 4.12)

    /// Applies `LibXraySetup` off `@MainActor` with a guaranteed non-empty `ipcSecret`
    /// for BOTH Unix domain socket and loopback TCP modes.
    private func applyAppBridgeSetupOffMain(secret: String) async {
        let cleanSecret = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanSecret.isEmpty else { return }
        if lastAppliedIPCSecret == cleanSecret { return }
        lastAppliedIPCSecret = cleanSecret

        let basePath = store.baseDirectory.path
        let workingPath = store.workingDirectory.path
        let tempPath = store.tempDirectory.path
        let useLoopback = store.usesLoopbackIPC
        let socketPath = useLoopback ? "" : store.commandSocketURL.path
        let listenPort: Int32 = useLoopback ? SharedContainerStore.loopbackCommandPort : 0

        await Task.detached(priority: .userInitiated) {
            let setupOptions = LibXraySetupOptions()
            setupOptions.basePath = basePath
            setupOptions.workingPath = workingPath
            setupOptions.tempPath = tempPath
            setupOptions.assetPath = workingPath
            setupOptions.logMaxLines = 350
            setupOptions.memoryLimitMB = 28
            setupOptions.gcPercent = 25
            setupOptions.crashReportSource = "app"
            setupOptions.ipcSocketPath = socketPath
            setupOptions.ipcListenPort = listenPort
            setupOptions.ipcSecret = cleanSecret
            var setupErr: NSError?
            _ = LibXraySetup(setupOptions, &setupErr)
        }.value
    }

    /// Reads the active `ipcSecret` from `NETunnelProviderProtocol.providerConfiguration`
    /// (falling back to Keychain/App Group `loadOrCreateIPCSecret`) and re-syncs the Go IPC client.
    @discardableResult
    func resyncIPCSecretFromProfile() async -> Bool {
        if let mgr = manager {
            try? await mgr.loadFromPreferences()
            observe(mgr)
        }
        let proto = manager?.protocolConfiguration as? NETunnelProviderProtocol
        let profileSecret = (proto?.providerConfiguration?["ipcSecret"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let resolvedSecret: String
        if let profileSecret, !profileSecret.isEmpty {
            resolvedSecret = profileSecret
            store.saveIPCSecret(profileSecret)
        } else {
            resolvedSecret = store.loadOrCreateIPCSecret()
        }
        guard !resolvedSecret.isEmpty else { return false }
        lastAppliedIPCSecret = ""
        await applyAppBridgeSetupOffMain(secret: resolvedSecret)
        return true
    }

    func loadManager() async {
        refreshGeoAssetFallbackBanner()
        syncActiveCoreFromStore()
        let persistedSettings = store.loadSettings()
        hasEnabledAutoProfiles = persistedSettings.networkAutoProfiles.contains(where: \.enabled)
        if hasEnabledAutoProfiles {
            startPathHandoffMonitor()
        }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = findMatchingManager(in: managers) {
                manager = existing
                hasInstalledProfile = true
                let hydratedStatus = existing.connection.status
                let hydratedConnectedDate = existing.connection.connectedDate
                status = hydratedStatus
                previousStatus = hydratedStatus
                lastObservedStatus = hydratedStatus
                connectedDate = hydratedConnectedDate
                lastObservedConnectedDate = (hydratedStatus == .connected) ? hydratedConnectedDate : nil
                observe(existing)
                if status == .connected {
                    syncLoadedStateFromStore()
                    startPathHandoffMonitor()
                    _ = await resyncIPCSecretFromProfile()
                    if status == .connected, exitIPState == .idle {
                        restoreCachedExitIPIfMatching()
                    }
                } else if status == .disconnected || status == .invalid || status == .reasserting || status == .disconnecting || status == .connecting {
                    cancelIPCheck(clearCache: status == .disconnected || status == .invalid)
                }
            } else {
                hasInstalledProfile = false
            }
            if let saved = store.loadActiveConfig() {
                activeConfigJSON = saved
            }
            if let savedTunnelErr = store.loadLastTunnelError(), lastDisconnectDetail == nil {
                lastDisconnectDetail = savedTunnelErr
            }
            refreshCrashLoopState()
        } catch {
            lastError = describeError(error, context: "Failed to load VPN profile")
            refreshCrashLoopState()
        }
        await Task.yield()
        hasCompletedInitialStatusHydration = true
    }

    func refreshGeoAssetFallbackBanner() {
        let message: String? = store.geoAssetFallbackNotice
            ? "GeoIP/GeoSite assets unavailable — running in safe non-Geo fallback mode."
            : nil
        if geoAssetFallbackBannerMessage != message {
            geoAssetFallbackBannerMessage = message
        }
    }

    func dismissGeoAssetFallbackBanner() {
        store.geoAssetFallbackNotice = false
        if geoAssetFallbackBannerMessage != nil {
            geoAssetFallbackBannerMessage = nil
        }
    }

    private func syncActiveCoreFromStore() {
        let badge = store.activeCoreBadge.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let resolved: ActiveCoreEngine
        switch badge {
        case ActiveCoreEngine.singbox.shortTag:
            resolved = .singbox
        case ActiveCoreEngine.dual.shortTag:
            resolved = .dual
        default:
            resolved = .xray
        }
        if activeCoreEngine != resolved {
            activeCoreEngine = resolved
        }
    }

    private func bindModularStores() {
        quarantineStore.$quarantinedNodeIDs
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] updated in
                guard let self else { return }
                if self.quarantinedNodeIDs != updated {
                    self.quarantinedNodeIDs = updated
                }
            }
            .store(in: &exitIPObservationCancellables)

        captivePortalMonitor.$captivePortalDetected
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] detected in
                guard let self else { return }
                if self.captivePortalDetected != detected {
                    self.captivePortalDetected = detected
                }
            }
            .store(in: &exitIPObservationCancellables)

        captivePortalMonitor.$captivePauseEndDate
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] endDate in
                guard let self else { return }
                if self.captivePauseEndDate != endDate {
                    self.captivePauseEndDate = endDate
                }
            }
            .store(in: &exitIPObservationCancellables)
    }

    func refreshCrashLoopState() {
        let tripped = store.isCrashLoopTripped
        if isCrashLoopTripped != tripped {
            isCrashLoopTripped = tripped
        }
    }

    func clearCrashLoopAndDisableOnDemand() async {
        if manager == nil {
            await loadManager()
        }
        if let manager {
            do {
                try await manager.loadFromPreferences()
                if manager.isOnDemandEnabled || manager.onDemandRules?.isEmpty == false {
                    manager.isOnDemandEnabled = false
                    manager.onDemandRules = nil
                    try await manager.saveToPreferences()
                }
            } catch {
                lastError = describeError(error, context: "Failed to disable On-Demand")
            }
        }
        var persistedSettings = store.loadSettings()
        if persistedSettings.onDemandEnabled {
            persistedSettings.onDemandEnabled = false
            try? store.saveSettings(persistedSettings)
        }
        store.clearCrashLoopState()
        isCrashLoopTripped = false
    }

    func buildDualCorePlan(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings,
        preResolvedHosts: [String: [String]] = [:]
    ) throws -> DualCorePlan {
        let networkHasIPv4 = NetworkInterfaceProbe.hasActiveIPv4()
        return try DualCorePlanner.buildPlan(
            nodes: nodes,
            activeNodeID: activeNodeID,
            activeSubscription: activeSubscription,
            settings: settings,
            geoAssets: store.geoAssetAvailability,
            networkHasIPv4: networkHasIPv4,
            highMemoryProfile: Self.isHighMemoryProfile,
            quarantinedNodeIDs: store.activeQuarantinedNodeIDs(),
            preResolvedHosts: preResolvedHosts
        )
    }

    func generateConfig(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings,
        preResolvedHosts: [String: [String]] = [:]
    ) throws -> String {
        let plan = try buildDualCorePlan(
            nodes: nodes,
            activeNodeID: activeNodeID,
            activeSubscription: activeSubscription,
            settings: settings,
            preResolvedHosts: preResolvedHosts
        )
        return plan.primaryConfigJSON
    }

    private struct ManagerListBox: @unchecked Sendable {
        let managers: [NETunnelProviderManager]
    }

    nonisolated private static func preloadManagersIfNeeded(_ needed: Bool) async -> ManagerListBox? {
        guard needed else { return nil }
        guard let managers = try? await NETunnelProviderManager.loadAllFromPreferences() else {
            return nil
        }
        return ManagerListBox(managers: managers)
    }

    private static func configSHA256Hex(for plan: DualCorePlan) -> String {
        var hasher = SHA256()
        hasher.update(data: Data(plan.primaryCore.rawValue.utf8))
        hasher.update(data: Data("|".utf8))
        hasher.update(data: Data(plan.primaryConfigJSON.utf8))
        hasher.update(data: Data("|".utf8))
        if let sidecar = plan.sidecarConfigJSON {
            hasher.update(data: Data(sidecar.utf8))
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private static func isRawSingBoxJSON(_ json: String) -> Bool {
        guard let data = json.data(using: .utf8),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            return false
        }
        if root["endpoints"] is [[String: Any]] {
            return true
        }
        if let outbounds = root["outbounds"] as? [[String: Any]],
           outbounds.contains(where: { $0["type"] is String && $0["protocol"] == nil })
        {
            return true
        }
        if let route = root["route"] as? [String: Any], route["rules"] != nil {
            return true
        }
        return false
    }

    func validateConfigAsync(_ json: String, core: ActiveCoreEngine? = nil) async throws {
        let resolvedCore = core ?? (Self.isRawSingBoxJSON(json) ? .singbox : .xray)
        try await Task.detached(priority: .userInitiated) {
            var error: NSError?
            let ok: Bool
            if resolvedCore == .singbox {
                ok = LibXrayCheckSingBoxConfig(json, &error)
            } else {
                ok = LibXrayCheckConfig(json, &error)
            }
            if !ok || error != nil {
                let directDetail = error?.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let engineDetail = LibXrayLastError().trimmingCharacters(in: .whitespacesAndNewlines)
                let message: String
                if !directDetail.isEmpty {
                    message = directDetail
                } else if !engineDetail.isEmpty {
                    message = engineDetail
                } else {
                    message = "Configuration validation failed."
                }
                SharedContainerStore.shared.saveLastTunnelError(message)
                throw NSError(domain: "XenZVPNConfig", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: message,
                ])
            }
        }.value
    }

    private func validatePlanIfNeeded(_ plan: DualCorePlan, isRawConfig: Bool) async throws {
        let hash = Self.configSHA256Hex(for: plan)
        // Skip redundant Go dry-run validation when freshly app-generated config matches cached SHA-256.
        // Raw/user-edited configs are always validated (with LibXrayCheckSingBoxConfig for sing-box JSON).
        if !isRawConfig,
           !hash.isEmpty,
           store.lastGeneratedConfigSHA256 == hash
        {
            return
        }
        try await validateConfigAsync(plan.primaryConfigJSON, core: plan.primaryCore)
        if let sidecarJSON = plan.sidecarConfigJSON, !sidecarJSON.isEmpty {
            try await validateConfigAsync(sidecarJSON, core: .singbox)
        }
        if !isRawConfig, !hash.isEmpty {
            store.lastGeneratedConfigSHA256 = hash
        }
    }

    private func dnsSettingsFingerprint(for settings: VPNSettings) -> String {
        let remote = settings.effectiveRemoteDNS.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let direct = settings.directDNS.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return "\(remote)|\(direct)|fakeip=\(settings.enableFakeIP)|ipv6=\(settings.enableIPv6)|blockv6=\(settings.blockIPv6Leaks)"
    }

    func connect(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) async {
        // Coalesce rapid double-taps onto the active in-flight connection task.
        if let existingTask = connectTask {
            await existingTask.value
            return
        }
        if status == .connected || status == .connecting || status == .reasserting {
            return
        }
        guard !isBusy else { return }

        cancelCaptivePauseTimer(clearBanner: false)
        cancelTimedPause()

        connectGeneration &+= 1
        let gen = connectGeneration
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            self.isBusy = true
            self.isPreparingConnection = true
            self.userInitiatedStop = false
            self.lastError = nil
            self.lastDisconnectDetail = nil
            self.armedForConnectVerification = true
            self.cancelIPCheck(clearCache: true)
            self.store.clearLastTunnelError()
            self.store.clearCrashLoopState()
            if self.isCrashLoopTripped {
                self.isCrashLoopTripped = false
            }
            var didInvokeStartTunnel = false
            defer {
                if self.connectGeneration == gen {
                    if !didInvokeStartTunnel && self.status != .connecting && self.status != .connected {
                        self.armedForConnectVerification = false
                    }
                    self.isBusy = false
                    self.isPreparingConnection = false
                    self.stageText = nil
                    self.connectTask = nil
                }
            }

            // If a disconnect just began, wait briefly for teardown instead of failing or silently dropping.
            if self.status == .disconnecting {
                self.stageText = "Waiting for previous tunnel to stop…"
                for _ in 0..<25 {
                    if Task.isCancelled || self.connectGeneration != gen { return }
                    if self.status != .disconnecting { break }
                    try? await Task.sleep(nanoseconds: 100 * NSEC_PER_MSEC)
                }
                if Task.isCancelled || self.connectGeneration != gen { return }
            }

            do {
                if activeSubscription?.useRawConfig != true && !settings.autoSelectFastest {
                    let selectedNode = activeNodeID.flatMap { id in nodes.first(where: { $0.id == id }) } ?? nodes.first
                    if let selectedNode {
                        if selectedNode.hasMissingWARPReservedBytes {
                            self.lastError = "This Cloudflare WARP server is missing its 3-byte reserved header (client_id). Open Subscriptions → Cloudflare WARP to re-register and replace it."
                            return
                        }
                        if selectedNode.protocol == .wireguard,
                           let detourID = selectedNode.detourNodeID,
                           let entry = nodes.first(where: { $0.id == detourID }),
                           entry.protocol == .http
                        {
                            self.lastError = selectedNode.warpDetourCompatibilityWarning(entryNode: entry)
                            return
                        }
                    }
                }

                // Sub-400ms Cold Connect: pre-warm DNS in parallel with IPC bridge setup & NE manager preload.
                self.stageText = "Preparing tunnel…"
                let sharedSecret = self.store.loadOrCreateIPCSecret()
                let needsManagerPreload = (self.manager == nil)
                async let dnsWarmupTask = self.preResolveNodes(
                    nodes: nodes,
                    activeNodeID: activeNodeID,
                    settings: settings,
                    activeSubscription: activeSubscription
                )
                async let bridgeSetupTask: Void = self.applyAppBridgeSetupOffMain(secret: sharedSecret)
                async let preloadedManagersTask = Self.preloadManagersIfNeeded(needsManagerPreload)

                let (preResolvedHosts, _, preloadedManagersBox) = await (dnsWarmupTask, bridgeSetupTask, preloadedManagersTask)
                guard !Task.isCancelled, self.connectGeneration == gen else { return }

                if self.manager == nil,
                   let preloadedManagers = preloadedManagersBox?.managers,
                   let existing = self.findMatchingManager(in: preloadedManagers)
                {
                    self.manager = existing
                    self.hasInstalledProfile = true
                    self.observe(existing)
                }

                self.stageText = "Generating config…"
                let plan = try self.buildDualCorePlan(
                    nodes: nodes,
                    activeNodeID: activeNodeID,
                    activeSubscription: activeSubscription,
                    settings: settings,
                    preResolvedHosts: preResolvedHosts
                )
                let envelopeJSON = try plan.encodedEnvelopeJSON(allowSidecar: Self.isHighMemoryProfile)

                self.stageText = "Validating config…"
                try await self.validatePlanIfNeeded(plan, isRawConfig: activeSubscription?.useRawConfig == true)
                guard !Task.isCancelled, self.connectGeneration == gen else { return }

                try? self.store.saveActiveConfig(plan.primaryConfigJSON)
                self.activeConfigJSON = plan.primaryConfigJSON
                self.activeEnvelopeJSON = envelopeJSON
                self.activeCoreEngine = plan.effectiveCoreBadge
                self.store.activeCoreBadge = plan.effectiveCoreBadge.shortTag
                self.loadedSubscriptionID = activeSubscription?.id
                self.loadedActiveNodeID = activeNodeID
                self.loadedNodeTagMap = Self.outboundTagMap(for: nodes, core: plan.primaryCore)
                self.loadedAutoSelectFastest = settings.autoSelectFastest
                self.hasEnabledAutoProfiles = settings.networkAutoProfiles.contains(where: \.enabled)
                self.updateWARPExitMetadata(nodes: nodes, activeNodeID: activeNodeID, settings: settings)

                // Clean up any stale pre-v2.0 cache.db files safely while stopped when DNS settings change.
                let fingerprint = self.dnsSettingsFingerprint(for: settings)
                let previousFingerprint = UserDefaults.standard.string(forKey: Self.lastDNSFingerprintKey)
                if (!settings.adBlockEnabled && settings.regionalBypass == .none) || previousFingerprint != fingerprint {
                    self.clearStaleDNSCacheFilesIfStopped()
                }
                UserDefaults.standard.set(fingerprint, forKey: Self.lastDNSFingerprintKey)

                self.stageText = "Configuring iOS VPN profile…"
                let tunnelManager = try await self.ensureManagerWithRetry(
                    configJSON: envelopeJSON,
                    ipcSecret: sharedSecret,
                    settings: settings
                )
                guard !Task.isCancelled, self.connectGeneration == gen else { return }

                let transport = self.store.usesLoopbackIPC ? "loopback" : "unix"
                if self.store.lastWorkingIPCTransport != transport {
                    self.store.lastWorkingIPCTransport = transport
                }

                self.stageText = "Starting tunnel…"
                let options: [String: NSObject] = [
                    "configContent": envelopeJSON as NSString,
                    "ipcSecret": sharedSecret as NSString,
                ]
                didInvokeStartTunnel = true
                do {
                    try tunnelManager.connection.startVPNTunnel(options: options)
                } catch let neErr as NEVPNError where neErr.code == .configurationStale {
                    self.manager = nil
                    didInvokeStartTunnel = false
                    let refreshed = try await self.ensureManagerWithRetry(
                        configJSON: envelopeJSON,
                        ipcSecret: sharedSecret,
                        settings: settings,
                        forceSave: true
                    )
                    guard !Task.isCancelled, self.connectGeneration == gen else { return }
                    didInvokeStartTunnel = true
                    try refreshed.connection.startVPNTunnel(options: options)
                }
                self.scheduleLANSharingAutoOffIfNeeded(settings: settings)
                self.refreshGeoAssetFallbackBanner()
                self.startWatchdog()
            } catch {
                if self.connectGeneration == gen && self.status != .connecting && self.status != .connected {
                    self.armedForConnectVerification = false
                }
                if !Task.isCancelled && self.connectGeneration == gen {
                    self.lastError = self.describeError(error, context: "Could not start VPN")
                    self.lastDisconnectDetail = self.lastError
                    HapticsManager.error()
                }
            }
        }
        connectTask = task
        await task.value
    }

    func disconnect() {
        disconnectInternal(cancelTimedPause: true)
    }

    private func disconnectInternal(cancelTimedPause shouldCancelTimedPause: Bool) {
        if shouldCancelTimedPause {
            cancelTimedPause()
        }
        cancelLANSharingAutoOffTimer()
        userInitiatedStop = true
        armedForConnectVerification = false
        connectGeneration &+= 1
        connectionGeneration &+= 1
        connectTask?.cancel()
        connectTask = nil
        isPreparingConnection = false
        isBusy = false
        cancelPendingTunnelUpdates()
        cancelIPCheck(clearCache: true)
        stopPathHandoffMonitor()
        watchdogTask?.cancel()
        watchdogTask = nil
        stopFailoverMonitor()
        lastError = nil
        stageText = nil
        exitNodeLabel = nil
        isWARPExitActive = false
        loadedSubscriptionID = nil
        loadedActiveNodeID = nil
        loadedNodeTagMap.removeAll()
        loadedAutoSelectFastest = nil
        manager?.connection.stopVPNTunnel()
    }

    /// Emergency disconnect & instant trace wipe: stops tunnel immediately, disables On-Demand temporarily,
    /// clears `TunnelCommandClient` logs/DNS/connections, wipes cached Exit IP, `last_xray_error.txt`,
    /// sensitive pasteboard contents, and temporary files, then shows a confirmation toast.
    func panicDisconnectAndWipe(
        commandClient: TunnelCommandClient,
        subscriptionService: SubscriptionService
    ) async {
        cancelCaptivePauseTimer(clearBanner: true)
        cancelTimedPause()
        cancelLANSharingAutoOffTimer()

        if commandClient.isConnected {
            Task.detached(priority: .userInitiated) {
                _ = try? TunnelCommandClient.performIPCRequest(method: "POST", path: "/v1/logs/clear", bodyJSON: "{}")
                _ = try? TunnelCommandClient.performIPCRequest(method: "POST", path: "/v1/dns-queries/clear", bodyJSON: "{}")
                _ = try? TunnelCommandClient.performIPCRequest(method: "POST", path: "/v1/connections/close-all", bodyJSON: "{}")
            }
        }
        commandClient.wipeLocalStateAndDisconnect()
        store.clearCachedExitIPSession()
        store.clearLastTunnelError()
        store.lastGeneratedConfigSHA256 = nil
        dismissGeoAssetFallbackBanner()

        if manager == nil,
           let managers = try? await NETunnelProviderManager.loadAllFromPreferences(),
           let existing = findMatchingManager(in: managers)
        {
            manager = existing
            hasInstalledProfile = true
            observe(existing)
        }
        if let mgr = manager {
            do {
                try await mgr.loadFromPreferences()
                if mgr.isOnDemandEnabled || mgr.onDemandRules?.isEmpty == false {
                    mgr.isOnDemandEnabled = false
                    mgr.onDemandRules = nil
                    try await mgr.saveToPreferences()
                }
            } catch {
                lastError = describeError(error, context: "Failed to disable On-Demand")
            }
        }

        disconnectInternal(cancelTimedPause: true)
        stopPathHandoffMonitor(force: true)
        activeConfigJSON = ""
        activeEnvelopeJSON = ""

        let workingDir = store.workingDirectory
        let tempDir = store.tempDirectory
        let systemTempDir = FileManager.default.temporaryDirectory
        await Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            let xrayErrURL = workingDir.appendingPathComponent("last_xray_error.txt")
            try? fm.removeItem(at: xrayErrURL)
            for dir in [tempDir, systemTempDir] {
                guard let items = try? fm.contentsOfDirectory(
                    at: dir,
                    includingPropertiesForKeys: nil,
                    options: []
                ) else {
                    continue
                }
                for item in items {
                    try? fm.removeItem(at: item)
                }
            }
        }.value

        UIPasteboard.general.items = []
        HapticsManager.warning(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        subscriptionService.showToast(String(localized: "VPN disconnected & local traces wiped."))
    }

    @discardableResult
    func hotReload(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) async -> Bool {
        await enqueueTunnelUpdate(
            .reload(
                generation: tunnelUpdateGeneration,
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
        )
    }

    /// Switches routing mode via fast zero-teardown `hotReload` (~35ms via `F_DUPFD_CLOEXEC`)
    /// so DNS, FakeIP, APNs, split-tunnel rules, `active_config.json`, Widget status, and Exit IP stay 100% consistent.
    @discardableResult
    func switchRoutingMode(
        _ mode: RoutingMode,
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings,
        quotaSummary: String? = nil
    ) async -> Bool {
        var effectiveSettings = settings
        effectiveSettings.routingMode = mode

        let activeNode = activeNodeID.flatMap { id in nodes.first(where: { $0.id == id }) } ?? nodes.first
        let serverName = effectiveSettings.autoSelectFastest ? "Auto (Fastest)" : (activeNode?.displayName ?? "XenZVPN")
        let protocolTag = effectiveSettings.autoSelectFastest ? "AUTO" : (activeNode?.protocol.shortTag ?? "")

        let resolvedQuota: String? = quotaSummary ?? activeSubscription?.userInfo.map { info in
            if info.total > 0 {
                return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
            }
            return SubscriptionUserInfo.formatBytes(info.usedBytes)
        }
        syncWidgetStatus(
            activeServerName: serverName,
            activeProtocol: protocolTag,
            routingMode: mode,
            quotaSummary: resolvedQuota,
            appearanceMode: effectiveSettings.appearanceMode,
            accentTheme: effectiveSettings.accentTheme,
            preserveExistingQuota: activeSubscription == nil && quotaSummary == nil
        )

        guard status == .connected else { return true }
        let reloaded = await hotReload(
            nodes: nodes,
            activeNodeID: activeNodeID,
            activeSubscription: activeSubscription,
            settings: effectiveSettings
        )
        if reloaded {
            HapticsManager.selection(enabled: effectiveSettings.hapticFeedbackEnabled)
        }
        return reloaded
    }

    /// Switches outbound in-place via Xray-core without dropping active connections when possible;
    /// falls back to hotReload when changing subscriptions, toggling Auto-Select, switching cores, or using raw JSON.
    func switchNodeOrReload(
        targetNode: VPNNode?,
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings,
        commandClient: TunnelCommandClient,
        quotaSummary: String? = nil
    ) async {
        _ = await enqueueTunnelUpdate(
            .switchNode(
                generation: tunnelUpdateGeneration,
                targetNode: targetNode,
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings,
                commandClient: commandClient,
                quotaSummary: quotaSummary
            )
        )
    }

    private func enqueueTunnelUpdate(_ update: PendingTunnelUpdate) async -> Bool {
        guard status == .connected else { return false }

        if isApplyingTunnelUpdate {
            // Coalesce rapid/overlapping switches and reloads so only the latest request executes next.
            // Preserve a pending full reload (same generation) if a settings change was queued before a node switch.
            if let existing = pendingTunnelUpdate,
               existing.generation == update.generation,
               case .reload = existing,
               case .switchNode(let gen, _, let nodes, let activeNodeID, let activeSubscription, let settings, _, _) = update
            {
                pendingTunnelUpdate = .reload(
                    generation: gen,
                    nodes: nodes,
                    activeNodeID: activeNodeID,
                    activeSubscription: activeSubscription,
                    settings: settings
                )
            } else {
                pendingTunnelUpdate = update
            }
            return await withCheckedContinuation { continuation in
                pendingTunnelUpdateWaiters.append(continuation)
            }
        }

        isApplyingTunnelUpdate = true
        let primaryResult = await executeTunnelUpdate(update, generation: update.generation)

        // Drain queued updates belonging to the *current* generation so a disconnect/reconnect
        // during a stalled reload never silently drops a brand-new generation's update.
        while status == .connected,
              let nextUpdate = pendingTunnelUpdate,
              nextUpdate.generation == tunnelUpdateGeneration
        {
            pendingTunnelUpdate = nil
            let batchWaiters = pendingTunnelUpdateWaiters
            pendingTunnelUpdateWaiters.removeAll()

            let batchResult = await executeTunnelUpdate(nextUpdate, generation: nextUpdate.generation)
            for waiter in batchWaiters {
                waiter.resume(returning: batchResult)
            }
        }

        if !pendingTunnelUpdateWaiters.isEmpty {
            let remaining = pendingTunnelUpdateWaiters
            pendingTunnelUpdateWaiters.removeAll()
            pendingTunnelUpdate = nil
            for waiter in remaining {
                waiter.resume(returning: false)
            }
        }

        isApplyingTunnelUpdate = false
        return primaryResult
    }

    private func cancelPendingTunnelUpdates() {
        tunnelUpdateGeneration &+= 1
        pendingTunnelUpdate = nil
        let waiters = pendingTunnelUpdateWaiters
        pendingTunnelUpdateWaiters.removeAll()
        for waiter in waiters {
            waiter.resume(returning: false)
        }
    }

    private func updateWARPExitMetadata(nodes: [VPNNode], activeNodeID: UUID?, settings: VPNSettings) {
        if settings.routingMode == .direct {
            isWARPExitActive = false
            exitNodeLabel = String(localized: "Direct Mode (Local ISP)")
            return
        }
        let activeNode = activeNodeID.flatMap { id in nodes.first(where: { $0.id == id }) } ?? nodes.first
        let nodesByID = Dictionary(nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        if settings.warpSelectiveMode,
           let warp = nodes.first(where: { $0.isCloudflareWARPNode })
        {
            isWARPExitActive = true
            let entryName = activeNode?.name ?? "Proxy"
            exitNodeLabel = "Entry: \(entryName) • Selective WARP: \(warp.name)"
        } else if let activeNode, activeNode.protocol == .wireguard, let detourID = activeNode.detourNodeID, let entry = nodesByID[detourID] {
            isWARPExitActive = true
            exitNodeLabel = "Entry: \(entry.name) → Exit: \(activeNode.name)"
        } else if let activeNode, activeNode.protocol == .wireguard {
            isWARPExitActive = true
            exitNodeLabel = "WARP Exit: \(activeNode.name)"
        } else {
            isWARPExitActive = false
            exitNodeLabel = activeNode?.name
        }
    }

    private func executeTunnelUpdate(_ update: PendingTunnelUpdate, generation: UInt64) async -> Bool {
        guard tunnelUpdateGeneration == generation, status == .connected else { return false }
        switch update {
        case .reload(_, let nodes, let activeNodeID, let activeSubscription, let settings):
            return await performHotReload(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings,
                generation: generation
            )

        case .switchNode(_, let targetNode, let nodes, let activeNodeID, let activeSubscription, let settings, let commandClient, let quotaSummary):
            let resolvedTargetID = activeNodeID ?? targetNode?.id
            let planned = try? buildDualCorePlan(
                nodes: nodes,
                activeNodeID: resolvedTargetID,
                activeSubscription: activeSubscription,
                settings: settings
            )
            let coreChanged = planned.map { $0.effectiveCoreBadge != activeCoreEngine } ?? false
            if !coreChanged,
               activeCoreEngine == .xray,
               activeSubscription?.useRawConfig != true,
               loadedSubscriptionID == activeSubscription?.id,
               loadedAutoSelectFastest == settings.autoSelectFastest
            {
                let tagMap = loadedNodeTagMap.isEmpty ? XrayConfigGenerator.outboundTagMap(for: nodes) : loadedNodeTagMap
                let desiredTag: String? = settings.autoSelectFastest
                    ? "auto"
                    : targetNode.flatMap { tagMap[$0.id] }
                if let desiredTag {
                    let switched = await commandClient.selectOutbound(groupTag: "proxy", outboundTag: desiredTag)
                    guard tunnelUpdateGeneration == generation, status == .connected else { return false }
                    if switched {
                        failoverWatchdog.resetFailureCounter()
                        let prevNodeID = loadedActiveNodeID
                        let prevWARP = isWARPExitActive
                        loadedActiveNodeID = resolvedTargetID
                        updateWARPExitMetadata(nodes: nodes, activeNodeID: resolvedTargetID, settings: settings)
                        let nodeOrWARPChanged = (prevNodeID != resolvedTargetID || prevWARP != isWARPExitActive)
                        if nodeOrWARPChanged {
                            connectionGeneration &+= 1
                        }
                        if let updatedPlan = planned,
                           let updatedEnvelope = try? updatedPlan.encodedEnvelopeJSON(allowSidecar: Self.isHighMemoryProfile)
                        {
                            try? store.saveActiveConfig(updatedPlan.primaryConfigJSON)
                            activeConfigJSON = updatedPlan.primaryConfigJSON
                            activeEnvelopeJSON = updatedEnvelope
                            activeCoreEngine = updatedPlan.effectiveCoreBadge
                            store.activeCoreBadge = updatedPlan.effectiveCoreBadge.shortTag
                            if let mgr = manager, mgr.isOnDemandEnabled {
                                await syncPersistedConfigToProfileIfNeeded(mgr: mgr, configJSON: updatedEnvelope)
                            }
                        }
                        guard tunnelUpdateGeneration == generation, status == .connected else { return false }
                        if nodeOrWARPChanged {
                            store.clearCachedExitIPSession()
                            exitIPDiagnostics.resetExitIPCooldown()
                            ipInfo = nil
                        }
                        if let id = targetNode?.id {
                            recordNodeSuccess(id)
                        }
                        HapticsManager.nodeSwitched(enabled: settings.hapticFeedbackEnabled)
                        let name = settings.autoSelectFastest ? "Auto (Fastest)" : (targetNode?.displayName ?? "XenZVPN")
                        let proto = settings.autoSelectFastest ? "AUTO" : (targetNode?.protocol.shortTag ?? "")
                        let resolvedQuota: String? = quotaSummary ?? activeSubscription?.userInfo.map { info in
                            if info.total > 0 {
                                return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
                            }
                            return SubscriptionUserInfo.formatBytes(info.usedBytes)
                        }
                        syncWidgetStatus(
                            activeServerName: name,
                            activeProtocol: proto,
                            routingMode: settings.routingMode,
                            quotaSummary: resolvedQuota,
                            appearanceMode: settings.appearanceMode,
                            accentTheme: settings.accentTheme,
                            preserveExistingQuota: activeSubscription == nil && quotaSummary == nil
                        )
                        if nodeOrWARPChanged {
                            scheduleExitIPVerification(trigger: .liveNodeOrWarpSwitch, force: true)
                        }
                        return true
                    }
                }
            }
            let reloaded = await performHotReload(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings,
                generation: generation
            )
            if reloaded {
                HapticsManager.nodeSwitched(enabled: settings.hapticFeedbackEnabled)
                if !commandClient.isConnected {
                    commandClient.reconnect()
                }
            }
            return reloaded
        }
    }

    private func performHotReload(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings,
        generation: UInt64
    ) async -> Bool {
        guard tunnelUpdateGeneration == generation,
              status == .connected,
              let session = manager?.connection as? NETunnelProviderSession
        else {
            return false
        }
        do {
            let resolvedActiveNodeID: UUID?
            if let activeNodeID, nodes.contains(where: { $0.id == activeNodeID }) {
                resolvedActiveNodeID = activeNodeID
            } else if settings.coreEnginePreference == .preferXray {
                resolvedActiveNodeID = nodes.first(where: \.isXraySupported)?.id ?? nodes.first?.id
            } else {
                resolvedActiveNodeID = nodes.first?.id
            }

            let preResolvedHosts = await preResolveNodes(
                nodes: nodes,
                activeNodeID: resolvedActiveNodeID,
                settings: settings,
                activeSubscription: activeSubscription
            )
            guard tunnelUpdateGeneration == generation, status == .connected else { return false }

            let plan = try buildDualCorePlan(
                nodes: nodes,
                activeNodeID: resolvedActiveNodeID,
                activeSubscription: activeSubscription,
                settings: settings,
                preResolvedHosts: preResolvedHosts
            )
            let envelopeJSON = try plan.encodedEnvelopeJSON(allowSidecar: Self.isHighMemoryProfile)
            try await validatePlanIfNeeded(plan, isRawConfig: activeSubscription?.useRawConfig == true)
            guard tunnelUpdateGeneration == generation, status == .connected else { return false }

            guard let data = envelopeJSON.data(using: .utf8) else { return false }
            try await Self.sendProviderMessageWithTimeout(session: session, data: data, timeoutSeconds: 12)
            guard tunnelUpdateGeneration == generation, status == .connected else { return false }

            let prevNodeID = loadedActiveNodeID
            let prevWARP = isWARPExitActive
            try? store.saveActiveConfig(plan.primaryConfigJSON)
            activeConfigJSON = plan.primaryConfigJSON
            activeEnvelopeJSON = envelopeJSON
            activeCoreEngine = plan.effectiveCoreBadge
            store.activeCoreBadge = plan.effectiveCoreBadge.shortTag
            loadedSubscriptionID = activeSubscription?.id
            loadedActiveNodeID = resolvedActiveNodeID
            loadedNodeTagMap = Self.outboundTagMap(for: nodes, core: plan.primaryCore)
            loadedAutoSelectFastest = settings.autoSelectFastest
            hasEnabledAutoProfiles = settings.networkAutoProfiles.contains(where: \.enabled)
            connectionGeneration &+= 1
            updateWARPExitMetadata(nodes: nodes, activeNodeID: resolvedActiveNodeID, settings: settings)
            scheduleLANSharingAutoOffIfNeeded(settings: settings)
            refreshGeoAssetFallbackBanner()
            if let mgr = manager, mgr.isOnDemandEnabled {
                await syncPersistedConfigToProfileIfNeeded(mgr: mgr, configJSON: envelopeJSON)
            }
            if tunnelUpdateGeneration == generation,
               status == .connected,
               (prevNodeID != resolvedActiveNodeID || prevWARP != isWARPExitActive)
            {
                store.clearCachedExitIPSession()
                exitIPDiagnostics.resetExitIPCooldown()
                ipInfo = nil
                scheduleExitIPVerification(trigger: .liveNodeOrWarpSwitch, force: true)
            }
            return true
        } catch is CancellationError {
            return false
        } catch {
            if tunnelUpdateGeneration == generation {
                lastError = "Reload failed: \(error.localizedDescription)"
            }
            return false
        }
    }

    private func syncPersistedConfigToProfileIfNeeded(mgr: NETunnelProviderManager, configJSON: String) async {
        guard !configJSON.isEmpty,
              let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol
        else {
            return
        }
        var cfg = proto.providerConfiguration ?? [:]
        guard (cfg["configContent"] as? String) != configJSON else { return }
        cfg["configContent"] = configJSON
        cfg["useLoopbackIPC"] = store.usesLoopbackIPC
        cfg["ipcSecret"] = store.loadOrCreateIPCSecret()
        proto.providerConfiguration = cfg
        mgr.protocolConfiguration = proto
        try? await mgr.saveToPreferences()
    }

    private final class OneShotContinuationGuard: Sendable {
        private struct State: Sendable {
            var resumed = false
            var cancelledBeforeAttach = false
            var continuation: CheckedContinuation<Void, Error>?
            var timeoutTask: Task<Void, Never>?
        }

        private let state = OSAllocatedUnfairLock(initialState: State())

        func attach(_ continuation: CheckedContinuation<Void, Error>) -> Bool {
            state.withLock { s in
                if s.resumed || s.cancelledBeforeAttach || Task.isCancelled {
                    s.resumed = true
                    return false
                }
                s.continuation = continuation
                return true
            }
        }

        func setTimeoutTask(_ task: Task<Void, Never>) {
            let cancelImmediately: Bool = state.withLock { s in
                if s.resumed || s.cancelledBeforeAttach {
                    return true
                }
                s.timeoutTask = task
                return false
            }
            if cancelImmediately {
                task.cancel()
            }
        }

        func cancel() {
            state.withLock { s in s.cancelledBeforeAttach = true }
            resume(throwing: CancellationError())
        }

        func resume(throwing error: Error? = nil) {
            let pending: (CheckedContinuation<Void, Error>?, Task<Void, Never>?) = state.withLock { s in
                guard !s.resumed else { return (nil, nil) }
                s.resumed = true
                let cont = s.continuation
                s.continuation = nil
                let timer = s.timeoutTask
                s.timeoutTask = nil
                return (cont, timer)
            }
            pending.1?.cancel()
            guard let cont = pending.0 else { return }
            if let error {
                cont.resume(throwing: error)
            } else {
                cont.resume()
            }
        }
    }

    private static func sendProviderMessageWithTimeout(
        session: NETunnelProviderSession,
        data: Data,
        timeoutSeconds: TimeInterval
    ) async throws {
        let guardBox = OneShotContinuationGuard()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                guard guardBox.attach(continuation) else {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                let timeoutTask = Task.detached {
                    try? await Task.sleep(nanoseconds: UInt64(timeoutSeconds * Double(NSEC_PER_SEC)))
                    if Task.isCancelled { return }
                    guardBox.resume(throwing: NSError(domain: "XenZVPNReload", code: 2, userInfo: [
                        NSLocalizedDescriptionKey: "Tunnel reload timed out after \(Int(timeoutSeconds))s.",
                    ]))
                }
                guardBox.setTimeoutTask(timeoutTask)
                do {
                    try session.sendProviderMessage(data) { response in
                        if let response, !response.isEmpty, let errText = String(data: response, encoding: .utf8) {
                            guardBox.resume(throwing: NSError(domain: "XenZVPNReload", code: 1, userInfo: [
                                NSLocalizedDescriptionKey: errText,
                            ]))
                        } else {
                            guardBox.resume()
                        }
                    }
                } catch {
                    guardBox.resume(throwing: error)
                }
            }
        } onCancel: {
            guardBox.cancel()
        }
    }

    // MARK: - Safe Auto-Flush DNS Cache & Socket Reset

    /// Safely unlinks legacy SQLite cache files ONLY while the tunnel is stopped/pre-start.
    @discardableResult
    func clearStaleDNSCacheFilesIfStopped() -> Bool {
        let liveStatus = manager?.connection.status ?? status
        guard liveStatus == .disconnected || liveStatus == .invalid else {
            return false
        }
        let dir = store.workingDirectory
        var removedAny = false
        for name in ["cache.db", "cache.db-wal", "cache.db-shm"] {
            let fileURL = dir.appendingPathComponent(name)
            if FileManager.default.fileExists(atPath: fileURL.path) {
                if (try? FileManager.default.removeItem(at: fileURL)) != nil {
                    removedAny = true
                }
            }
        }
        return removedAny
    }

    /// Triggers an in-process async DNS cache flush inside the live tunnel.
    @discardableResult
    func flushLiveDNSCache() async -> Bool {
        guard status == .connected,
              let session = manager?.connection as? NETunnelProviderSession
        else {
            return false
        }
        do {
            try await Self.sendProviderMessageWithTimeout(
                session: session,
                data: Self.clearDNSCacheMessage,
                timeoutSeconds: 5
            )
            return true
        } catch {
            return false
        }
    }

    /// Flushes stale outbound TCP/UDP sockets inside the tunnel without tearing down `utun0`.
    @discardableResult
    func resetTunnelNetworkSockets() async -> Bool {
        guard status == .connected,
              let session = manager?.connection as? NETunnelProviderSession
        else {
            return false
        }
        do {
            try await Self.sendProviderMessageWithTimeout(
                session: session,
                data: Self.resetNetworkMessage,
                timeoutSeconds: 5
            )
            return true
        } catch {
            return false
        }
    }

    func restartTunnel(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) async {
        guard !isBusy else { return }
        if status == .connected {
            restartBusyToken &+= 1
            let token = restartBusyToken
            let gen = connectGeneration
            isBusy = true
            stageText = "Restarting tunnel…"
            defer {
                if self.restartBusyToken == token && self.connectGeneration == gen {
                    self.isBusy = false
                    self.stageText = nil
                }
            }
            await hotReload(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
        } else {
            await connect(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
        }
    }

    // MARK: - Captive Portal Auto-Pause (Section 2.8)

    /// Probes Apple's captive portal canary (`http://captive.apple.com/hotspot-detect.html`).
    /// Sets `captivePortalDetected = true` only when an active HTTP redirect or non-Success portal page is returned.
    func checkCaptivePortal() async {
        let detected = await captivePortalMonitor.checkCaptivePortal()
        if captivePortalDetected != detected {
            captivePortalDetected = detected
        }
    }

    func dismissCaptivePortalBanner() {
        captivePortalMonitor.dismissBanner()
        captivePortalDetected = false
        captivePauseEndDate = nil
    }

    /// Temporarily disconnects the VPN for `seconds` (default 120s) so the user can complete
    /// hotel/airport/cafe Wi-Fi login, counting down via wall-clock `endDate` and automatically reconnecting.
    func pauseForCaptivePortal(
        seconds: Int = 120,
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) {
        cancelTimedPause()
        let context = CaptivePortalMonitor.ReconnectContext(
            nodes: nodes,
            activeNodeID: activeNodeID,
            activeSubscription: activeSubscription,
            settings: settings
        )
        captivePortalMonitor.beginPause(
            seconds: seconds,
            context: context,
            manager: manager,
            isTunnelActive: { [weak self] in
                guard let self else { return false }
                return self.isConnected || self.isTransitioning
            },
            disconnect: { [weak self] in
                self?.disconnectInternal(cancelTimedPause: true)
            },
            onResume: { [weak self] in
                await self?.resumeFromCaptivePause()
            }
        )
        captivePortalDetected = captivePortalMonitor.captivePortalDetected
        captivePauseEndDate = captivePortalMonitor.captivePauseEndDate
        HapticsManager.selection(enabled: settings.hapticFeedbackEnabled)
    }

    private func refreshCaptiveCountdownOnForeground() {
        captivePortalMonitor.refreshCountdownOnForeground { [weak self] in
            await self?.resumeFromCaptivePause()
        }
    }

    /// Immediately ends the captive portal pause countdown and reconnects the VPN.
    func resumeFromCaptivePause() async {
        let consumed = captivePortalMonitor.consumeForResume()
        captivePortalDetected = false
        captivePauseEndDate = nil
        await consumed.pendingOnDemandTask?.value
        if consumed.restoreOnDemand, let mgr = manager {
            do {
                try await mgr.loadFromPreferences()
                if !mgr.isOnDemandEnabled {
                    mgr.isOnDemandEnabled = true
                    try await mgr.saveToPreferences()
                }
            } catch {
                lastError = describeError(error, context: "Failed to restore On-Demand")
            }
        }
        guard let context = consumed.context else { return }
        if status == .connected && userInitiatedStop {
            for _ in 0..<15 {
                if status != .connected { break }
                try? await Task.sleep(nanoseconds: 100 * NSEC_PER_MSEC)
            }
        }
        await connect(
            nodes: context.nodes,
            activeNodeID: context.activeNodeID,
            activeSubscription: context.activeSubscription,
            settings: context.settings
        )
    }

    private func cancelCaptivePauseTimer(clearBanner: Bool) {
        captivePortalMonitor.cancelPause(clearBanner: clearBanner)
        captivePauseEndDate = nil
        if clearBanner {
            captivePortalDetected = false
        }
    }

    // MARK: - Timed Pause (5m / 15m / 30m)

    /// Disconnects the tunnel cleanly for `minutes` and automatically reconnects when the timer expires.
    func pauseTunnel(
        forMinutes minutes: Int,
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) {
        let clampedMinutes = max(1, min(240, minutes))
        cancelCaptivePauseTimer(clearBanner: true)
        timedPauseTask?.cancel()
        timedPauseOnDemandTask?.cancel()

        let endDate = Date().addingTimeInterval(TimeInterval(clampedMinutes * 60))
        timedPauseEndDate = endDate
        timedPauseReconnectContext = CaptivePortalMonitor.ReconnectContext(
            nodes: nodes,
            activeNodeID: activeNodeID,
            activeSubscription: activeSubscription,
            settings: settings
        )

        let previousOnDemand = manager?.isOnDemandEnabled == true
        if previousOnDemand {
            restoreOnDemandAfterTimedPause = true
        }
        if previousOnDemand, let mgr = manager {
            timedPauseOnDemandTask = Task { @MainActor [weak self] in
                defer {
                    if let self, self.timedPauseEndDate == endDate {
                        self.timedPauseOnDemandTask = nil
                    }
                }
                guard let self, self.timedPauseEndDate == endDate, !Task.isCancelled else { return }
                var didMutate = false
                do {
                    try await mgr.loadFromPreferences()
                    guard self.timedPauseEndDate == endDate, !Task.isCancelled else { return }
                    if mgr.isOnDemandEnabled {
                        mgr.isOnDemandEnabled = false
                        didMutate = true
                        try await mgr.saveToPreferences()
                    }
                } catch {
                    if didMutate {
                        mgr.isOnDemandEnabled = true
                    }
                }
                guard self.timedPauseEndDate == endDate, !Task.isCancelled else { return }
                if self.isConnected || self.isTransitioning {
                    self.disconnectInternal(cancelTimedPause: false)
                }
            }
        } else if isConnected || isTransitioning {
            disconnectInternal(cancelTimedPause: false)
        }

        HapticsManager.selection(enabled: settings.hapticFeedbackEnabled)
        scheduleTimedPauseTimer(until: endDate)
    }

    private func scheduleTimedPauseTimer(until targetEnd: Date) {
        timedPauseTask?.cancel()
        timedPauseTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                let remaining = targetEnd.timeIntervalSinceNow
                if remaining <= 0 {
                    break
                }
                let sleepNs = UInt64(min(remaining, 3600) * 1_000_000_000)
                try? await Task.sleep(nanoseconds: max(1, sleepNs))
            }
            guard let self, !Task.isCancelled, self.timedPauseEndDate == targetEnd else { return }
            await self.resumeFromTimedPauseNow()
        }
    }

    private func refreshTimedPauseOnForeground() {
        guard let targetEnd = timedPauseEndDate else { return }
        if targetEnd.timeIntervalSinceNow <= 0 {
            Task { @MainActor [weak self] in
                await self?.resumeFromTimedPauseNow()
            }
        } else {
            scheduleTimedPauseTimer(until: targetEnd)
        }
    }

    func resumeFromTimedPauseNow() async {
        let context = timedPauseReconnectContext
        let shouldRestoreOnDemand = restoreOnDemandAfterTimedPause
        let pendingOnDemandTask = timedPauseOnDemandTask
        cancelTimedPause()
        await pendingOnDemandTask?.value
        if shouldRestoreOnDemand, let mgr = manager {
            do {
                try await mgr.loadFromPreferences()
                if !mgr.isOnDemandEnabled {
                    mgr.isOnDemandEnabled = true
                    try await mgr.saveToPreferences()
                }
            } catch {
                lastError = describeError(error, context: "Failed to restore On-Demand")
            }
        }
        guard let context else { return }
        if status == .connected && userInitiatedStop {
            for _ in 0..<15 {
                if status != .connected { break }
                try? await Task.sleep(nanoseconds: 100 * NSEC_PER_MSEC)
            }
        }
        await connect(
            nodes: context.nodes,
            activeNodeID: context.activeNodeID,
            activeSubscription: context.activeSubscription,
            settings: context.settings
        )
    }

    func cancelTimedPause() {
        timedPauseTask?.cancel()
        timedPauseTask = nil
        timedPauseOnDemandTask?.cancel()
        timedPauseOnDemandTask = nil
        timedPauseEndDate = nil
        timedPauseReconnectContext = nil
        restoreOnDemandAfterTimedPause = false
    }

    // MARK: - Dead-Node Quarantine (30 min after 3 consecutive failures or failover trip)

    func refreshQuarantinedNodeIDs() {
        let active = quarantineStore.refresh()
        if quarantinedNodeIDs != active {
            quarantinedNodeIDs = active
        }
    }

    func isNodeQuarantined(_ nodeID: UUID, now: Date = Date()) -> Bool {
        quarantineStore.isQuarantined(nodeID, now: now)
    }

    func quarantineNode(_ nodeID: UUID, now: Date = Date()) {
        quarantineStore.quarantine(nodeID, now: now)
        quarantinedNodeIDs = quarantineStore.quarantinedNodeIDs
    }

    func recordNodeFailure(_ nodeID: UUID) {
        _ = quarantineStore.recordFailure(nodeID)
        quarantinedNodeIDs = quarantineStore.quarantinedNodeIDs
    }

    func recordNodeSuccess(_ nodeID: UUID) {
        quarantineStore.recordSuccess(nodeID)
        quarantinedNodeIDs = quarantineStore.quarantinedNodeIDs
    }

    func clearQuarantine(for nodeID: UUID? = nil) {
        quarantineStore.clear(for: nodeID)
        quarantinedNodeIDs = quarantineStore.quarantinedNodeIDs
    }

    func clearQuarantine(for nodeIDs: Set<UUID>) {
        guard !nodeIDs.isEmpty else { return }
        quarantineStore.clear(for: nodeIDs)
        quarantinedNodeIDs = quarantineStore.quarantinedNodeIDs
    }

    private func pruneExpiredQuarantines(now: Date = Date()) {
        let active = quarantineStore.pruneExpired(now: now)
        if quarantinedNodeIDs != active {
            quarantinedNodeIDs = active
        }
    }

    // MARK: - LAN Sharing Auto-Off Timer (1h / 4h)

    /// Schedules automatic shutoff when `settings.lanSharingEnabled` and `lanSharingAutoOffMode` specifies a duration.
    func scheduleLANSharingAutoOffIfNeeded(
        settings: VPNSettings,
        onAutoOff: (@MainActor () -> Void)? = nil
    ) {
        guard settings.lanSharingEnabled,
              let duration = settings.lanSharingAutoOffMode.durationSeconds,
              duration > 0
        else {
            cancelLANSharingAutoOffTimer()
            return
        }
        if lanSharingAutoOffTask != nil,
           lanSharingAutoOffActiveMode == settings.lanSharingAutoOffMode,
           let existingEnd = lanSharingAutoOffEndDate,
           existingEnd.timeIntervalSinceNow > 0
        {
            return
        }
        cancelLANSharingAutoOffTimer()
        let targetEnd = Date().addingTimeInterval(duration)
        lanSharingAutoOffEndDate = targetEnd
        lanSharingAutoOffActiveMode = settings.lanSharingAutoOffMode
        scheduleLANSharingAutoOffTask(until: targetEnd, onAutoOff: onAutoOff)
    }

    private func scheduleLANSharingAutoOffTask(
        until targetEnd: Date,
        onAutoOff: (@MainActor () -> Void)? = nil
    ) {
        lanSharingAutoOffTask?.cancel()
        lanSharingAutoOffTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                let remaining = targetEnd.timeIntervalSinceNow
                if remaining <= 0 {
                    break
                }
                let sleepNs = UInt64(min(remaining, 3600) * Double(NSEC_PER_SEC))
                try? await Task.sleep(nanoseconds: max(1, sleepNs))
            }
            guard let self, !Task.isCancelled, self.lanSharingAutoOffEndDate == targetEnd else { return }
            self.lanSharingAutoOffEndDate = nil
            self.lanSharingAutoOffActiveMode = nil
            self.lanSharingAutoOffTask = nil
            await self.disableLANSharingForAutoOff(onAutoOff: onAutoOff)
        }
    }

    private func refreshLANSharingAutoOffOnForeground() {
        guard let targetEnd = lanSharingAutoOffEndDate else { return }
        if targetEnd.timeIntervalSinceNow <= 0 {
            lanSharingAutoOffEndDate = nil
            lanSharingAutoOffActiveMode = nil
            lanSharingAutoOffTask?.cancel()
            lanSharingAutoOffTask = nil
            Task { @MainActor [weak self] in
                await self?.disableLANSharingForAutoOff()
            }
        } else {
            scheduleLANSharingAutoOffTask(until: targetEnd)
        }
    }

    func cancelLANSharingAutoOffTimer() {
        lanSharingAutoOffTask?.cancel()
        lanSharingAutoOffTask = nil
        lanSharingAutoOffEndDate = nil
        lanSharingAutoOffActiveMode = nil
    }

    private func disableLANSharingForAutoOff(onAutoOff: (@MainActor () -> Void)? = nil) async {
        var appState = store.loadAppState()
        guard appState.settings.lanSharingEnabled,
              appState.settings.lanSharingAutoOffMode.durationSeconds != nil
        else {
            return
        }
        appState.settings.lanSharingEnabled = false
        try? store.saveAppState(appState)
        NotificationCenter.default.post(name: Notification.Name("XenZVPN.LANSharingDidAutoDisable"), object: nil)
        onAutoOff?()
        guard status == .connected else { return }
        let targetSubID = loadedSubscriptionID ?? appState.activeSubscriptionID
        let activeSub = targetSubID.flatMap { id in
            appState.subscriptions.first(where: { $0.id == id })
        } ?? appState.subscriptions.first
        var reloadState = appState
        reloadState.activeSubscriptionID = activeSub?.id
        let activeNodes = reloadState.activeNodesForConfig
        guard !activeNodes.isEmpty else { return }
        _ = await hotReload(
            nodes: activeNodes,
            activeNodeID: loadedActiveNodeID ?? appState.activeNodeID,
            activeSubscription: activeSub,
            settings: appState.settings
        )
    }

    // MARK: - Wi-Fi <-> Cellular Handoff Monitor & Per-Network Auto-Profiles

    /// Starts (or stops when disconnected with zero enabled profiles) the path monitor for per-network auto-profiles.
    func startAutoProfileMonitorIfNeeded(settings: VPNSettings) {
        let enabled = settings.networkAutoProfiles.contains(where: \.enabled)
        hasEnabledAutoProfiles = enabled
        if enabled || status == .connected {
            startPathHandoffMonitor()
        } else {
            stopPathHandoffMonitor(force: true)
        }
    }

    private func startPathHandoffMonitor() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor(prohibitedInterfaceTypes: [.other, .loopback])
        let queue = DispatchQueue(label: "com.xenzvpn.ios.pathhandoff", qos: .utility)
        monitor.pathUpdateHandler = { [weak self] path in
            let kind: String
            if path.status != .satisfied {
                kind = "offline"
            } else if path.usesInterfaceType(.wifi) {
                kind = "wifi"
            } else if path.usesInterfaceType(.cellular) {
                kind = "cellular"
            } else if path.usesInterfaceType(.wiredEthernet) {
                kind = "wired"
            } else {
                kind = "other"
            }
            let fingerprint: String
            if kind == "offline" || kind == "other" {
                fingerprint = kind
            } else {
                let interfaces = path.availableInterfaces
                    .filter { $0.type != .other && $0.type != .loopback && path.usesInterfaceType($0.type) }
                    .map(\.name)
                    .sorted()
                    .joined(separator: ",")
                let gateways = path.gateways
                    .map(\.debugDescription)
                    .sorted()
                    .joined(separator: ",")
                fingerprint = "\(kind)|if=\(interfaces)|gw=\(gateways)"
            }
            Task { @MainActor [weak self] in
                self?.handleNetworkPathChange(kind: kind, fingerprint: fingerprint)
            }
        }
        pathMonitor = monitor
        monitor.start(queue: queue)
    }

    private func stopPathHandoffMonitor(force: Bool = false) {
        pathHandoffDebounceTask?.cancel()
        pathHandoffDebounceTask = nil
        if !force && hasEnabledAutoProfiles {
            lastWiFiPathFingerprint = nil
            return
        }
        pathMonitor?.pathUpdateHandler = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        lastObservedPathKind = nil
        lastObservedPathFingerprint = nil
        lastWiFiPathFingerprint = nil
        lastAppliedAutoProfileKey = nil
    }

    private func handleNetworkPathChange(kind: String, fingerprint: String) {
        guard kind != "other" else { return }
        let previousKind = lastObservedPathKind
        let previous = lastObservedPathFingerprint
        lastObservedPathKind = kind
        lastObservedPathFingerprint = fingerprint

        if status != .connected {
            lastWiFiPathFingerprint = (kind == "wifi") ? fingerprint : nil
            if kind != "offline" && previous != fingerprint {
                pathHandoffDebounceTask?.cancel()
                pathHandoffDebounceTask = Task { @MainActor [weak self] in
                    try? await Task.sleep(nanoseconds: 450 * NSEC_PER_MSEC)
                    guard let self, !Task.isCancelled else { return }
                    self.pathHandoffDebounceTask = nil
                    await self.evaluateNetworkAutoProfiles(pathKind: kind, fingerprint: fingerprint)
                }
            }
            return
        }

        guard let previousKind, let previous else {
            if kind == "wifi" {
                lastWiFiPathFingerprint = fingerprint
            }
            return
        }
        guard previous != fingerprint || previousKind != kind else { return }

        let leftWiFi = (previousKind == "wifi" && kind != "wifi")
        let wifiGatewayChanged: Bool
        if kind == "wifi" {
            let priorWiFiFP = lastWiFiPathFingerprint
            wifiGatewayChanged = (priorWiFiFP != nil && priorWiFiFP != fingerprint)
            if priorWiFiFP == nil {
                lastWiFiPathFingerprint = fingerprint
            } else if priorWiFiFP == fingerprint {
                pathHandoffDebounceTask?.cancel()
                pathHandoffDebounceTask = nil
                return
            }
        } else {
            wifiGatewayChanged = false
        }

        let originWiFiFP = lastWiFiPathFingerprint
        if kind == "wifi" {
            lastWiFiPathFingerprint = fingerprint
        }

        // Debounce real network changes for LAN Proxy Gateway auto-shutoff and per-network auto-profiles.
        // Path changes NEVER trigger Exit IP verification (Build 23 one-shot latch preserved).
        pathHandoffDebounceTask?.cancel()
        pathHandoffDebounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 450 * NSEC_PER_MSEC)
            guard let self, !Task.isCancelled else { return }
            self.pathHandoffDebounceTask = nil
            if self.status == .connected && (leftWiFi || wifiGatewayChanged) {
                if !(self.lastObservedPathKind == "wifi" && originWiFiFP != nil && self.lastObservedPathFingerprint == originWiFiFP) {
                    await self.disableLANSharingOnWiFiChangeIfNeeded()
                }
            }
            if kind != "offline" {
                await self.evaluateNetworkAutoProfiles(pathKind: kind, fingerprint: fingerprint)
            }
        }
    }

    nonisolated private static func fetchCurrentWiFiSSID() async -> String? {
        await withCheckedContinuation { continuation in
            NEHotspotNetwork.fetchCurrent { network in
                let trimmed = network?.ssid.trimmingCharacters(in: .whitespacesAndNewlines)
                continuation.resume(returning: (trimmed?.isEmpty == false) ? trimmed : nil)
            }
        }
    }

    private func evaluateNetworkAutoProfiles(pathKind: String, fingerprint: String) async {
        let appState = store.loadAppState()
        let enabledProfiles = appState.settings.networkAutoProfiles.filter(\.enabled)
        guard !enabledProfiles.isEmpty else { return }

        let currentSSID: String? = (pathKind == "wifi") ? await Self.fetchCurrentWiFiSSID() : nil
        guard let matched = enabledProfiles.first(where: { profile in
            switch profile.matchType {
            case .cellular:
                return pathKind == "cellular"
            case .wifiSSID:
                guard pathKind == "wifi", let ssid = currentSSID else { return false }
                let expected = profile.ssid.trimmingCharacters(in: .whitespacesAndNewlines)
                return !expected.isEmpty && ssid.caseInsensitiveCompare(expected) == .orderedSame
            }
        }) else {
            return
        }

        let applyKey = "\(matched.id.uuidString)|\(fingerprint)"
        guard lastAppliedAutoProfileKey != applyKey else { return }
        lastAppliedAutoProfileKey = applyKey

        let targetSubID = loadedSubscriptionID ?? appState.activeSubscriptionID
        let activeSub = targetSubID.flatMap { id in
            appState.subscriptions.first(where: { $0.id == id })
        } ?? appState.subscriptions.first
        var stateCopy = appState
        stateCopy.activeSubscriptionID = activeSub?.id
        let activeNodes = stateCopy.activeNodesForConfig
        let resolvedNodeID = matched.nodeID ?? loadedActiveNodeID ?? appState.activeNodeID
        var effectiveSettings = appState.settings
        if let mode = matched.routingMode {
            effectiveSettings.routingMode = mode
        }

        switch matched.action {
        case .disconnect:
            if status == .connected || isTransitioning {
                disconnect()
            }
        case .connect:
            guard !activeNodes.isEmpty, status == .disconnected || status == .invalid else { return }
            await connect(
                nodes: activeNodes,
                activeNodeID: resolvedNodeID,
                activeSubscription: activeSub,
                settings: effectiveSettings
            )
        case .switchMode:
            guard let mode = matched.routingMode, !activeNodes.isEmpty, status == .connected else { return }
            _ = await switchRoutingMode(
                mode,
                nodes: activeNodes,
                activeNodeID: resolvedNodeID,
                activeSubscription: activeSub,
                settings: effectiveSettings
            )
        }
    }

    private func disableLANSharingOnWiFiChangeIfNeeded() async {
        var appState = store.loadAppState()
        guard appState.settings.lanSharingEnabled,
              appState.settings.lanSharingAutoOffMode == .onWiFiChange
        else {
            return
        }
        appState.settings.lanSharingEnabled = false
        try? store.saveAppState(appState)
        NotificationCenter.default.post(name: Notification.Name("XenZVPN.LANSharingDidAutoDisable"), object: nil)
        let targetSubID = loadedSubscriptionID ?? appState.activeSubscriptionID
        let activeSub = targetSubID.flatMap { id in
            appState.subscriptions.first(where: { $0.id == id })
        } ?? appState.subscriptions.first
        var reloadState = appState
        reloadState.activeSubscriptionID = activeSub?.id
        let activeNodes = reloadState.activeNodesForConfig
        guard !activeNodes.isEmpty else { return }
        _ = await hotReload(
            nodes: activeNodes,
            activeNodeID: loadedActiveNodeID ?? appState.activeNodeID,
            activeSubscription: activeSub,
            settings: appState.settings
        )
    }

    // MARK: - Idle-Aware Active-Screen Watchdog & Failover (Section 3.5 & 3.8)

    func startFailoverMonitor(
        commandClient: TunnelCommandClient,
        nodesProvider: @MainActor @escaping () -> [VPNNode],
        activeNodeIDProvider: @MainActor @escaping () -> UUID?,
        settingsProvider: @MainActor @escaping () -> VPNSettings,
        onFailover: @MainActor @escaping (UUID, String, String) -> Void
    ) {
        commandClient.onAuthFailure = { [weak self] in
            guard let self else { return false }
            return await self.resyncIPCSecretFromProfile()
        }

        failoverWatchdog.start(
            commandClient: commandClient,
            quarantineStore: quarantineStore,
            isTunnelConnected: { [weak self] in
                self?.status == .connected
            },
            isPowerSavingActive: { [weak self] in
                self?.isPowerSavingActive ?? false
            },
            loadedNodeTagMapProvider: { [weak self] in
                self?.loadedNodeTagMap ?? [:]
            },
            nodesProvider: nodesProvider,
            activeNodeIDProvider: activeNodeIDProvider,
            settingsProvider: settingsProvider,
            resetTunnelNetworkSockets: { [weak self] in
                await self?.resetTunnelNetworkSockets() ?? false
            },
            onFailoverCommitted: { [weak self] replacement, _ in
                guard let self else { return }
                self.connectionGeneration &+= 1
                self.loadedActiveNodeID = replacement.id
                self.quarantinedNodeIDs = self.quarantineStore.quarantinedNodeIDs
                self.updateWARPExitMetadata(
                    nodes: nodesProvider(),
                    activeNodeID: replacement.id,
                    settings: settingsProvider()
                )
                self.cancelIPCheck(clearCache: true)
            },
            onFailoverUI: onFailover
        )
    }

    func stopFailoverMonitor() {
        failoverWatchdog.stop()
    }

    func buildOnDemandRules(settings: VPNSettings) -> [NEOnDemandRule]? {
        guard settings.onDemandEnabled else { return nil }
        let probeURL = settings.captivePortalBypassEnabled ? URL(string: "http://captive.apple.com") : nil
        let ssids = settings.trustedWiFiSSIDs
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        switch settings.onDemandPolicy {
        case .always:
            let connect = NEOnDemandRuleConnect()
            connect.interfaceTypeMatch = .any
            connect.probeURL = probeURL
            return [connect]

        case .untrustedWiFi:
            var rules: [NEOnDemandRule] = []
            if !ssids.isEmpty {
                let trustDisconnect = NEOnDemandRuleDisconnect()
                trustDisconnect.interfaceTypeMatch = .wiFi
                trustDisconnect.ssidMatch = ssids
                rules.append(trustDisconnect)
            }
            let connect = NEOnDemandRuleConnect()
            connect.interfaceTypeMatch = .any
            connect.probeURL = probeURL
            rules.append(connect)
            return rules

        case .wifiOnly:
            let disconnectCellular = NEOnDemandRuleDisconnect()
            disconnectCellular.interfaceTypeMatch = .cellular
            let connectWiFi = NEOnDemandRuleConnect()
            connectWiFi.interfaceTypeMatch = .wiFi
            connectWiFi.probeURL = probeURL
            return [disconnectCellular, connectWiFi]

        case .cellularOnly:
            let disconnectWiFi = NEOnDemandRuleDisconnect()
            disconnectWiFi.interfaceTypeMatch = .wiFi
            let connectCellular = NEOnDemandRuleConnect()
            connectCellular.interfaceTypeMatch = .cellular
            connectCellular.probeURL = probeURL
            return [disconnectWiFi, connectCellular]
        }
    }

    @discardableResult
    func updateOnDemand(settings: VPNSettings) async -> Bool {
        if manager == nil {
            await loadManager()
        }
        guard let manager else { return false }
        do {
            try await manager.loadFromPreferences()
            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = store.tunnelBundleIdentifier
            proto.serverAddress = "XenZVPN"
            proto.disconnectOnSleep = false
            proto.includeAllNetworks = settings.killSwitchEnabled
            proto.excludeLocalNetworks = settings.bypassLAN
            proto.enforceRoutes = settings.enforceRoutes && !settings.killSwitchEnabled
            if #available(iOS 16.4, *) {
                proto.excludeAPNs = settings.bypassAPNs
                proto.excludeCellularServices = true
            }
            if #available(iOS 17.4, *) {
                proto.excludeDeviceCommunication = true
            }
            var providerConfig = proto.providerConfiguration ?? [:]
            let latestConfig = activeEnvelopeJSON.isEmpty
                ? (activeConfigJSON.isEmpty ? (store.loadActiveConfig() ?? "") : activeConfigJSON)
                : activeEnvelopeJSON
            if !latestConfig.isEmpty {
                providerConfig["configContent"] = latestConfig
            }
            providerConfig["useLoopbackIPC"] = store.usesLoopbackIPC
            providerConfig["ipcSecret"] = store.loadOrCreateIPCSecret()
            proto.providerConfiguration = providerConfig
            manager.protocolConfiguration = proto
            manager.isOnDemandEnabled = settings.onDemandEnabled
            manager.onDemandRules = buildOnDemandRules(settings: settings)
            try await manager.saveToPreferences()
            return true
        } catch {
            lastError = describeError(error, context: "Failed to update On-Demand setting")
            return false
        }
    }

    func refreshStatus() async {
        refreshCrashLoopState()
        refreshGeoAssetFallbackBanner()
        syncActiveCoreFromStore()
        guard let manager else {
            await loadManager()
            return
        }
        try? await manager.loadFromPreferences()
        observe(manager)
        let liveStatus = manager.connection.status
        let liveConnectedDate = manager.connection.connectedDate
        let wasConnected = (previousStatus == .connected)
        let prevConnectedDate = lastObservedConnectedDate
        lastObservedStatus = liveStatus
        previousStatus = liveStatus
        status = liveStatus
        connectedDate = liveConnectedDate
        if liveStatus == .connected {
            let connectedDateChanged = (prevConnectedDate != liveConnectedDate)
            let sessionRestarted: Bool = {
                guard let prev = prevConnectedDate, let live = liveConnectedDate else { return false }
                return abs(prev.timeIntervalSince(live)) >= 2.0
            }()
            lastObservedConnectedDate = liveConnectedDate
            startPathHandoffMonitor()
            if !wasConnected || connectedDateChanged || loadedSubscriptionID == nil || loadedNodeTagMap.isEmpty {
                syncLoadedStateFromStore()
            }
            _ = await resyncIPCSecretFromProfile()
            guard status == .connected else { return }
            if sessionRestarted {
                connectionGeneration &+= 1
                cancelIPCheck(clearCache: true)
            }
            if exitIPState == .idle {
                restoreCachedExitIPIfMatching()
            }
        } else if liveStatus == .reasserting || liveStatus == .disconnecting || liveStatus == .connecting {
            lastObservedConnectedDate = nil
            cancelIPCheck(clearCache: false)
        } else if liveStatus == .disconnected || liveStatus == .invalid {
            armedForConnectVerification = false
            lastObservedConnectedDate = nil
            cancelLANSharingAutoOffTimer()
            stopPathHandoffMonitor()
            cancelIPCheck(clearCache: true)
            loadedSubscriptionID = nil
            loadedActiveNodeID = nil
            loadedNodeTagMap.removeAll()
            loadedAutoSelectFastest = nil
            exitNodeLabel = nil
            isWARPExitActive = false
        }
    }

    func syncWidgetStatus(
        activeServerName: String,
        activeProtocol: String,
        routingMode: RoutingMode,
        quotaSummary: String? = nil,
        appearanceMode: AppAppearanceMode? = nil,
        accentTheme: AppAccentTheme? = nil,
        preserveExistingQuota: Bool = false
    ) {
        let existing = store.loadWidgetStatus()
        let newIsConnected = (status == .connected)
        let newStatusText = statusText
        let resolvedQuota = preserveExistingQuota ? (quotaSummary ?? existing?.quotaSummary) : quotaSummary
        let resolvedAppearance = appearanceMode ?? existing?.appearanceMode ?? .system
        let resolvedAccent = accentTheme ?? existing?.accentTheme ?? .cyan
        if let existing,
           existing.isConnected == newIsConnected,
           existing.statusText == newStatusText,
           existing.activeServerName == activeServerName,
           existing.activeProtocol == activeProtocol,
           existing.routingMode == routingMode,
           existing.quotaSummary == resolvedQuota,
           existing.appearanceMode == resolvedAppearance,
           existing.accentTheme == resolvedAccent
        {
            return
        }
        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: newIsConnected,
            statusText: newStatusText,
            activeServerName: activeServerName,
            activeProtocol: activeProtocol,
            routingMode: routingMode,
            quotaSummary: resolvedQuota,
            updatedAt: Date(),
            appearanceMode: resolvedAppearance,
            accentTheme: resolvedAccent
        ))
        WidgetCenter.shared.reloadAllTimelines()
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadAllControls()
        }
    }

    func installOrRepairProfile(settings: VPNSettings = VPNSettings()) async -> Result<String, Error> {
        do {
            let savedConfig = activeEnvelopeJSON.isEmpty
                ? (activeConfigJSON.isEmpty ? (store.loadActiveConfig() ?? "") : activeConfigJSON)
                : activeEnvelopeJSON
            let ipcSecret = store.loadOrCreateIPCSecret()
            await applyAppBridgeSetupOffMain(secret: ipcSecret)
            _ = try await ensureManagerWithRetry(
                configJSON: savedConfig,
                ipcSecret: ipcSecret,
                settings: settings,
                forceSave: true
            )
            return .success("VPN profile installed for \(store.tunnelBundleIdentifier).")
        } catch {
            let message = describeError(error, context: "Profile install failed")
            lastError = message
            return .failure(NSError(domain: "XenZVPNProfile", code: 1, userInfo: [
                NSLocalizedDescriptionKey: message,
            ]))
        }
    }

    func removeVPNProfile() async {
        guard let existing = manager else {
            await loadManager()
            return
        }
        do {
            connectGeneration &+= 1
            connectionGeneration &+= 1
            connectTask?.cancel()
            connectTask = nil
            watchdogTask?.cancel()
            watchdogTask = nil
            stopFailoverMonitor()
            stopPathHandoffMonitor(force: true)
            cancelPendingTunnelUpdates()
            armedForConnectVerification = false
            cancelIPCheck(clearCache: true)
            cancelCaptivePauseTimer(clearBanner: true)
            cancelTimedPause()
            cancelLANSharingAutoOffTimer()
            activeEnvelopeJSON = ""
            isBusy = false
            isPreparingConnection = false
            stageText = nil
            existing.connection.stopVPNTunnel()
            try await existing.removeFromPreferences()
            manager = nil
            hasInstalledProfile = false
            status = .disconnected
            previousStatus = .disconnected
            lastObservedStatus = .disconnected
            connectedDate = nil
            lastObservedConnectedDate = nil
            lastError = nil
            lastDisconnectDetail = nil
            cancelIPCheck(clearCache: true)
            exitNodeLabel = nil
            isWARPExitActive = false
            loadedSubscriptionID = nil
            loadedActiveNodeID = nil
            loadedNodeTagMap.removeAll()
            loadedAutoSelectFastest = nil
        } catch {
            lastError = describeError(error, context: "Failed to remove VPN profile")
        }
    }

    // MARK: - Single-Flight Sequential Exit IP Verification ([0.1])

    private func bindExitIPDiagnostics() {
        exitIPDiagnostics.$exitIPState
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] newState in
                guard let strongSelf = self else { return }
                if Thread.isMainThread {
                    MainActor.assumeIsolated {
                        strongSelf.applyExitIPState(newState)
                    }
                } else {
                    Task { @MainActor [weak strongSelf] in
                        strongSelf?.applyExitIPState(newState)
                    }
                }
            }
            .store(in: &exitIPObservationCancellables)
    }

    private func applyExitIPState(_ state: ExitIPState) {
        if exitIPState != state {
            exitIPState = state
        }
        switch state {
        case .idle:
            if isCheckingIP { isCheckingIP = false }
            if ipInfo != nil { ipInfo = nil }
        case .verifying:
            if !isCheckingIP { isCheckingIP = true }
            if ipInfo?.isError == true {
                ipInfo = nil
            }
        case .verified(let res):
            if isCheckingIP { isCheckingIP = false }
            let nextInfo = ExternalIPInfo(
                ip: res.ip,
                country: res.country ?? "",
                isp: res.isp ?? "",
                isError: false,
                checkedAt: res.checkedAt,
                city: res.city,
                countryCode: res.countryCode,
                latitude: res.latitude,
                longitude: res.longitude,
                isWARPExit: res.isWARPExit
            )
            if ipInfo != nextInfo {
                ipInfo = nextInfo
            }
            let session = CachedExitIPSession(
                ip: res.ip,
                country: res.country,
                countryCode: res.countryCode,
                city: res.city,
                isp: res.isp,
                latitude: res.latitude,
                longitude: res.longitude,
                isWARPExit: res.isWARPExit,
                checkedAt: res.checkedAt,
                connectedDate: manager?.connection.connectedDate ?? connectedDate,
                activeNodeID: loadedActiveNodeID,
                isWARPChained: isWARPExitActive
            )
            if store.loadCachedExitIPSession() != session {
                store.saveCachedExitIPSession(session)
            }
        case .failed(let msg):
            if isCheckingIP { isCheckingIP = false }
            ipInfo = ExternalIPInfo(
                ip: "Unavailable",
                country: "Verification failed",
                isp: msg,
                isError: true,
                checkedAt: Date(),
                isWARPExit: false
            )
        }
    }

    /// Sole public Exit IP verification entrypoint. Delegates to `exitIPDiagnostics`'s single-flight
    /// state machine (`speed.cloudflare.com/meta` -> `api.ip.sb/geoip` -> `ipwho.is` -> `api4.ipify.org`
    /// -> safety-net `ipinfo.io` -> `checkip.amazonaws.com`).
    func verifyExitIP(
        trigger: ExitIPTrigger,
        force: Bool = false,
        fileID: String = #fileID,
        line: Int = #line
    ) async {
        guard status == .connected else {
            cancelIPCheck(clearCache: false)
            return
        }
        let effectiveForce = force || trigger == .manualRefresh
        if effectiveForce {
            scheduledExitIPToken &+= 1
            scheduledExitIPTask?.cancel()
            scheduledExitIPTask = nil
        } else if let pending = scheduledExitIPTask {
            await pending.value
            return
        }
        await runExitIPVerification(
            trigger: trigger,
            force: effectiveForce,
            fileID: fileID,
            line: line
        )
    }

    private func scheduleExitIPVerification(
        trigger: ExitIPTrigger,
        force: Bool = false,
        fileID: String = #fileID,
        line: Int = #line
    ) {
        guard status == .connected else { return }
        let effectiveForce = force || trigger == .manualRefresh
        if !effectiveForce && (scheduledExitIPTask != nil || exitIPState == .verifying) {
            return
        }
        scheduledExitIPToken &+= 1
        scheduledExitIPTask?.cancel()
        if effectiveForce {
            exitIPDiagnostics.cancelAndReset()
        }
        let token = scheduledExitIPToken
        scheduledExitIPTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.scheduledExitIPToken == token {
                    self.scheduledExitIPTask = nil
                }
            }
            guard !Task.isCancelled, self.scheduledExitIPToken == token else { return }
            await self.runExitIPVerification(
                trigger: trigger,
                force: effectiveForce,
                fileID: fileID,
                line: line
            )
        }
    }

    private func runExitIPVerification(
        trigger: ExitIPTrigger,
        force: Bool,
        fileID: String,
        line: Int
    ) async {
        let expectedConnGen = connectionGeneration
        await exitIPDiagnostics.verifyExitIP(
            trigger: trigger,
            force: force,
            nodeID: loadedActiveNodeID,
            isWARPExit: isWARPExitActive,
            isTunnelConnected: { [weak self] in
                self?.status == .connected && self?.connectionGeneration == expectedConnGen
            },
            fileID: fileID,
            line: line
        )
    }

    /// Restores a previously verified Exit IP session from disk with zero network requests
    /// when `connectedDate` (within 2.0s), `activeNodeID`, and `isWARPChained` still match.
    private func restoreCachedExitIPIfMatching() {
        guard status == .connected else { return }
        if loadedSubscriptionID == nil || loadedNodeTagMap.isEmpty {
            syncLoadedStateFromStore()
        }
        let liveConnectedDate = manager?.connection.connectedDate ?? connectedDate
        guard let cached = store.loadCachedExitIPSession(),
              cached.matches(
                  connectedDate: liveConnectedDate,
                  activeNodeID: loadedActiveNodeID,
                  isWARPChained: isWARPExitActive
              )
        else {
            return
        }
        let result = ExitIPResult(
            ip: cached.ip,
            country: cached.country,
            countryCode: cached.countryCode,
            city: cached.city,
            isp: cached.isp,
            latitude: cached.latitude,
            longitude: cached.longitude,
            isWARPExit: cached.isWARPExit,
            checkedAt: cached.checkedAt
        )
        exitIPDiagnostics.restoreVerifiedExitIP(result, nodeID: cached.activeNodeID)
    }

    func clearIPInfo() {
        cancelIPCheck(clearCache: true)
    }

    private func cancelIPCheck(clearCache: Bool = false) {
        scheduledExitIPToken &+= 1
        scheduledExitIPTask?.cancel()
        scheduledExitIPTask = nil
        exitIPDiagnostics.cancelAndReset()
        if isCheckingIP { isCheckingIP = false }
        if ipInfo != nil { ipInfo = nil }
        if clearCache {
            store.clearCachedExitIPSession()
        }
    }

    func previewConfig(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) -> String {
        do {
            return try generateConfig(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
        } catch {
            return "// Unable to generate config: \(error.localizedDescription)"
        }
    }

    func clearError() {
        lastError = nil
    }

    // MARK: - Private Helpers

    private func syncLoadedStateFromStore() {
        let appState = store.loadAppState()
        let activeSub = appState.activeSubscriptionID.flatMap { id in
            appState.subscriptions.first(where: { $0.id == id })
        } ?? appState.subscriptions.first
        let activeNodes = appState.activeNodesForConfig
        loadedSubscriptionID = activeSub?.id
        loadedActiveNodeID = appState.activeNodeID
        loadedAutoSelectFastest = appState.settings.autoSelectFastest
        hasEnabledAutoProfiles = appState.settings.networkAutoProfiles.contains(where: \.enabled)
        syncActiveCoreFromStore()
        loadedNodeTagMap = Self.outboundTagMap(for: activeNodes, core: activeCoreEngine)
        refreshGeoAssetFallbackBanner()
        updateWARPExitMetadata(nodes: activeNodes, activeNodeID: appState.activeNodeID, settings: appState.settings)
    }

    private static func outboundTagMap(for nodes: [VPNNode], core: ActiveCoreEngine) -> [UUID: String] {
        if core == .singbox {
            return SingBoxConfigGenerator.outboundTagMap(for: nodes)
        }
        return XrayConfigGenerator.outboundTagMap(for: nodes)
    }

    /// Mirrors `XrayConfigGenerator.wellKnownDNSBootstrapHosts` (which is `internal` to `XenZCore`)
    /// so offline-pinned DoH hosts are skipped during the 500ms pre-resolve pass.
    private static let wellKnownDNSHosts: Set<String> = [
        "dns.google",
        "cloudflare-dns.com",
        "one.one.one.one",
        "security.cloudflare-dns.com",
        "family.cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "dns.adguard-dns.com",
        "family.adguard-dns.com",
        "unfiltered.adguard-dns.com",
        "d.adguard-dns.com",
        "dns.adguard.com",
        "dns.nextdns.io",
        "freedns.controld.com",
        "doh.dns.sb",
        "dns.mullvad.net",
        "doh.opendns.com",
        "dns.alidns.com",
        "doh.pub",
        "doh.cleanbrowsing.org",
    ]

    /// Resolves ONLY priority hosts (active node + detour chain in manual mode; top 4-5 in Auto mode)
    /// plus custom non-well-known DoH hostnames under a hard 500ms wall-clock budget backed by a 60s
    /// lock-protected in-memory DNS cache.
    private func preResolveNodes(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        settings: VPNSettings,
        activeSubscription: SubscriptionProfile? = nil
    ) async -> [String: [String]] {
        let hasRawConfig = activeSubscription?.useRawConfig == true
            && !(activeSubscription?.rawXrayConfig?.isEmpty ?? true)
        guard !nodes.isEmpty || hasRawConfig else { return [:] }

        let networkHasIPv4 = NetworkInterfaceProbe.hasActiveIPv4()
        let ipv4Only = !settings.enableIPv6 && networkHasIPv4

        var rawDNSHostCandidates: [String] = []
        if let remoteHost = XrayConfigGenerator.normalizeDNSAddress(
            settings.effectiveRemoteDNS,
            isDirect: false,
            fallback: VPNSettings.defaultRemoteDNS,
            networkHasIPv4: networkHasIPv4
        ).host {
            rawDNSHostCandidates.append(remoteHost)
        }
        if let directHost = XrayConfigGenerator.normalizeDNSAddress(
            settings.directDNS,
            isDirect: true,
            fallback: "local",
            networkHasIPv4: networkHasIPv4
        ).host {
            rawDNSHostCandidates.append(directHost)
        }
        if hasRawConfig,
           let raw = activeSubscription?.rawXrayConfig,
           let data = raw.data(using: .utf8),
           let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
           let dns = root["dns"] as? [String: Any],
           let rawServers = dns["servers"] as? [Any]
        {
            for entry in rawServers {
                if let str = entry as? String {
                    let lower = str.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !lower.isEmpty, lower != "fakedns" else { continue }
                    let isDirect = lower == "local" || lower == "localhost"
                    if let host = XrayConfigGenerator.normalizeDNSAddress(
                        str,
                        isDirect: isDirect,
                        fallback: isDirect ? "local" : VPNSettings.defaultRemoteDNS,
                        networkHasIPv4: networkHasIPv4
                    ).host {
                        rawDNSHostCandidates.append(host)
                    }
                } else if let dict = entry as? [String: Any], let addr = dict["address"] as? String {
                    let lower = addr.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    guard !lower.isEmpty, lower != "fakedns" else { continue }
                    let tagLower = (dict["tag"] as? String)?.lowercased() ?? ""
                    let isDirect = tagLower.contains("direct")
                        || tagLower.contains("bootstrap")
                        || lower == "local"
                        || lower == "localhost"
                    if let host = XrayConfigGenerator.normalizeDNSAddress(
                        addr,
                        isDirect: isDirect,
                        fallback: isDirect ? "local" : VPNSettings.defaultRemoteDNS,
                        networkHasIPv4: networkHasIPv4
                    ).host {
                        rawDNSHostCandidates.append(host)
                    }
                }
            }
        }

        var customDNSHosts: [String] = []
        for rawHost in rawDNSHostCandidates {
            let trimmed = VPNNode.normalizeHost(rawHost)
            let key = trimmed.lowercased()
            guard !key.isEmpty,
                  !Self.wellKnownDNSHosts.contains(key),
                  XrayConfigGenerator.extractEmbeddedIP(from: key) == nil,
                  !VPNNode.isIPLiteral(trimmed),
                  !customDNSHosts.contains(key)
            else {
                continue
            }
            customDNSHosts.append(key)
        }

        var priorityRoots: [VPNNode] = []
        if settings.autoSelectFastest {
            let activeQuarantined = store.activeQuarantinedNodeIDs()
            if quarantinedNodeIDs != activeQuarantined {
                quarantinedNodeIDs = activeQuarantined
            }
            priorityRoots = Array(nodes.filter { !activeQuarantined.contains($0.id) }.prefix(5))
            if priorityRoots.isEmpty {
                priorityRoots = Array(nodes.prefix(5))
            }
        } else if let activeNodeID, let match = nodes.first(where: { $0.id == activeNodeID }) {
            priorityRoots = [match]
        } else if let first = nodes.first {
            priorityRoots = [first]
        }

        let nodesByID = Dictionary(nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var orderedTargets: [VPNNode] = []
        var visited = Set<UUID>()
        func appendWithDetours(_ root: VPNNode) {
            var current: VPNNode? = root
            while let node = current, visited.insert(node.id).inserted {
                orderedTargets.append(node)
                current = node.detourNodeID.flatMap { nodesByID[$0] }
            }
        }
        for root in priorityRoots {
            appendWithDetours(root)
        }

        let baseMaxHosts = settings.autoSelectFastest ? 5 : 4
        let maxHosts = customDNSHosts.isEmpty ? baseMaxHosts : min(6, baseMaxHosts + 2)
        var result: [String: [String]] = [:]
        var uncachedHosts: [String] = []

        // Queue up to 2 custom non-well-known DoH hosts first so bootstrap IPs are never starved by node entries.
        for key in customDNSHosts.prefix(2) {
            if uncachedHosts.count + result.count >= maxHosts { break }
            guard result[key] == nil, !uncachedHosts.contains(key) else { continue }
            if let cached = dnsCache.get(key), !cached.isEmpty {
                result[key] = cached
            } else {
                uncachedHosts.append(key)
            }
        }

        for node in orderedTargets {
            if uncachedHosts.count + result.count >= maxHosts { break }
            guard node.isXraySupported else { continue }
            let trimmed = VPNNode.normalizeHost(node.server)
            let key = trimmed.lowercased()
            guard !key.isEmpty,
                  XrayConfigGenerator.extractEmbeddedIP(from: key) == nil,
                  result[key] == nil,
                  !uncachedHosts.contains(key)
            else {
                continue
            }
            if VPNNode.isIPLiteral(trimmed) {
                continue
            }
            if let cached = dnsCache.get(key), !cached.isEmpty {
                result[key] = cached
            } else {
                uncachedHosts.append(key)
            }
        }

        guard !uncachedHosts.isEmpty else { return result }

        let cacheBox = dnsCache
        let resolvedFresh: [String: [String]] = await withTaskGroup(of: (String, [String])?.self) { group in
            for host in uncachedHosts {
                group.addTask {
                    let addrs = await LatencyTester.resolveHost(host, ipv4Only: ipv4Only, timeout: 0.45)
                    if !addrs.isEmpty {
                        cacheBox.set(host, addresses: addrs)
                    }
                    return (host, addrs)
                }
            }
            // Hard 500ms wall-clock deadline so slow DNS never stalls connect/hotReload.
            group.addTask {
                try? await Task.sleep(nanoseconds: 500 * NSEC_PER_MSEC)
                return nil
            }

            var map: [String: [String]] = [:]
            var completedHosts = 0
            while let outcome = await group.next() {
                guard let (host, addrs) = outcome else {
                    group.cancelAll()
                    break
                }
                if !addrs.isEmpty {
                    map[host] = addrs
                }
                completedHosts += 1
                if completedHosts >= uncachedHosts.count || Task.isCancelled {
                    group.cancelAll()
                    break
                }
            }
            return map
        }

        for (host, addrs) in resolvedFresh {
            result[host] = addrs
        }
        return result
    }

    private func findMatchingManager(in managers: [NETunnelProviderManager]) -> NETunnelProviderManager? {
        if let exact = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == store.tunnelBundleIdentifier
        }) {
            return exact
        }
        return managers.first(where: {
            $0.localizedDescription == "XenZVPN"
        })
    }

    private func onDemandSignature(for rules: [NEOnDemandRule]?, enabled: Bool) -> String {
        guard enabled else { return "off" }
        guard let rules, !rules.isEmpty else { return "on|empty" }
        return rules.map { rule in
            let kind: String
            switch rule.action {
            case .connect: kind = "connect"
            case .disconnect: kind = "disconnect"
            case .evaluateConnection: kind = "eval"
            case .ignore: kind = "ignore"
            @unknown default: kind = "other"
            }
            let iface = rule.interfaceTypeMatch.rawValue
            let ssidsJSON = (try? JSONEncoder().encode((rule.ssidMatch ?? []).sorted())).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
            let dnsSearchJSON = (try? JSONEncoder().encode((rule.dnsSearchDomainMatch ?? []).sorted())).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
            let dnsServerJSON = (try? JSONEncoder().encode((rule.dnsServerAddressMatch ?? []).sorted())).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
            let probe = rule.probeURL?.absoluteString ?? ""
            return "\(kind):\(iface):\(ssidsJSON):\(dnsSearchJSON):\(dnsServerJSON):\(probe)"
        }.joined(separator: ";")
    }

    private func desiredFingerprint(ipcSecret: String, settings: VPNSettings, desiredRules: [NEOnDemandRule]?) -> NEProfileFingerprint {
        let excludeAPNs: Bool
        let excludeCellular: Bool
        if #available(iOS 16.4, *) {
            excludeAPNs = settings.bypassAPNs
            excludeCellular = true
        } else {
            excludeAPNs = false
            excludeCellular = false
        }
        let excludeDeviceComm: Bool
        if #available(iOS 17.4, *) {
            excludeDeviceComm = true
        } else {
            excludeDeviceComm = false
        }

        return NEProfileFingerprint(
            providerBundleIdentifier: store.tunnelBundleIdentifier,
            serverAddress: "XenZVPN",
            disconnectOnSleep: false,
            includeAllNetworks: settings.killSwitchEnabled,
            excludeLocalNetworks: settings.bypassLAN,
            excludeAPNs: excludeAPNs,
            excludeCellularServices: excludeCellular,
            excludeDeviceCommunication: excludeDeviceComm,
            enforceRoutes: settings.enforceRoutes && !settings.killSwitchEnabled,
            isOnDemandEnabled: settings.onDemandEnabled,
            onDemandRulesSignature: onDemandSignature(for: desiredRules, enabled: settings.onDemandEnabled),
            useLoopbackIPC: store.usesLoopbackIPC,
            ipcSecret: ipcSecret
        )
    }

    private func currentFingerprint(of target: NETunnelProviderManager) -> NEProfileFingerprint? {
        guard let proto = target.protocolConfiguration as? NETunnelProviderProtocol,
              let bundleID = proto.providerBundleIdentifier
        else {
            return nil
        }
        let excludeAPNs: Bool
        let excludeCellular: Bool
        if #available(iOS 16.4, *) {
            excludeAPNs = proto.excludeAPNs
            excludeCellular = proto.excludeCellularServices
        } else {
            excludeAPNs = false
            excludeCellular = false
        }
        let excludeDeviceComm: Bool
        if #available(iOS 17.4, *) {
            excludeDeviceComm = proto.excludeDeviceCommunication
        } else {
            excludeDeviceComm = false
        }
        let cfg = proto.providerConfiguration ?? [:]
        let useLoopback = (cfg["useLoopbackIPC"] as? Bool) ?? false
        let secret = (cfg["ipcSecret"] as? String) ?? ""

        return NEProfileFingerprint(
            providerBundleIdentifier: bundleID,
            serverAddress: proto.serverAddress ?? "",
            disconnectOnSleep: proto.disconnectOnSleep,
            includeAllNetworks: proto.includeAllNetworks,
            excludeLocalNetworks: proto.excludeLocalNetworks,
            excludeAPNs: excludeAPNs,
            excludeCellularServices: excludeCellular,
            excludeDeviceCommunication: excludeDeviceComm,
            enforceRoutes: proto.enforceRoutes,
            isOnDemandEnabled: target.isOnDemandEnabled,
            onDemandRulesSignature: onDemandSignature(for: target.onDemandRules, enabled: target.isOnDemandEnabled),
            useLoopbackIPC: useLoopback,
            ipcSecret: secret
        )
    }

    private func ensureManagerWithRetry(
        configJSON: String,
        ipcSecret: String,
        settings: VPNSettings,
        forceSave: Bool = false
    ) async throws -> NETunnelProviderManager {
        do {
            return try await ensureManager(
                configJSON: configJSON,
                ipcSecret: ipcSecret,
                settings: settings,
                forceSave: forceSave
            )
        } catch let err as NEVPNError where err.code == .configurationStale {
            manager = nil
            return try await ensureManager(
                configJSON: configJSON,
                ipcSecret: ipcSecret,
                settings: settings,
                forceSave: true
            )
        }
    }

    private func ensureManager(
        configJSON: String,
        ipcSecret: String,
        settings: VPNSettings,
        forceSave: Bool = false
    ) async throws -> NETunnelProviderManager {
        let isFreshInstall = (manager == nil)
        let target: NETunnelProviderManager
        if let existing = manager {
            target = existing
        } else {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            target = findMatchingManager(in: managers) ?? NETunnelProviderManager()
        }

        let desiredRules = buildOnDemandRules(settings: settings)
        let desiredFP = desiredFingerprint(ipcSecret: ipcSecret, settings: settings, desiredRules: desiredRules)

        // Fast path: skip redundant nehelper load/save/load XPC round-trips when the saved NE profile already matches.
        if !forceSave,
           !isFreshInstall,
           target.isEnabled,
           let loadedFP = currentFingerprint(of: target),
           loadedFP == desiredFP
        {
            let persistedConfigMatches: Bool = {
                guard settings.onDemandEnabled, !configJSON.isEmpty else { return true }
                let existingCfg = (target.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerConfiguration?["configContent"] as? String
                return existingCfg == configJSON
            }()
            if persistedConfigMatches {
                hasInstalledProfile = true
                return target
            }
        }

        if !isFreshInstall {
            try? await target.loadFromPreferences()
        }

        let proto = (target.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = store.tunnelBundleIdentifier
        proto.serverAddress = "XenZVPN"
        proto.disconnectOnSleep = false
        proto.excludeLocalNetworks = settings.bypassLAN
        proto.includeAllNetworks = settings.killSwitchEnabled
        proto.enforceRoutes = settings.enforceRoutes && !settings.killSwitchEnabled
        if #available(iOS 16.4, *) {
            proto.excludeAPNs = settings.bypassAPNs
            proto.excludeCellularServices = true
        }
        if #available(iOS 17.4, *) {
            proto.excludeDeviceCommunication = true
        }

        var providerConfig = proto.providerConfiguration ?? [:]
        if !configJSON.isEmpty {
            providerConfig["configContent"] = configJSON
        }
        providerConfig["useLoopbackIPC"] = store.usesLoopbackIPC
        providerConfig["ipcSecret"] = ipcSecret
        proto.providerConfiguration = providerConfig

        target.protocolConfiguration = proto
        target.localizedDescription = "XenZVPN"
        target.isEnabled = true
        target.isOnDemandEnabled = settings.onDemandEnabled
        target.onDemandRules = desiredRules

        try await target.saveToPreferences()
        if isFreshInstall {
            try? await Task.sleep(nanoseconds: 150 * NSEC_PER_MSEC)
        }
        try await target.loadFromPreferences()
        if !target.isEnabled {
            target.isEnabled = true
            try await target.saveToPreferences()
            try await target.loadFromPreferences()
        }

        manager = target
        hasInstalledProfile = true
        observe(target)
        return target
    }

    private func observe(_ target: NETunnelProviderManager) {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: target.connection,
            queue: .main
        ) { [weak self] notification in
            guard let connection = notification.object as? NEVPNConnection else { return }
            let newStatus = connection.status
            let newConnectedDate = connection.connectedDate
            MainActor.assumeIsolated {
                guard let self else { return }
                if self.lastObservedStatus == newStatus && ((newStatus != .connected) || self.lastObservedConnectedDate == newConnectedDate) {
                    return
                }
                let oldStatus = self.previousStatus
                let prevConnectedDate = self.lastObservedConnectedDate
                self.lastObservedStatus = newStatus
                self.previousStatus = newStatus
                self.status = newStatus
                self.connectedDate = newConnectedDate

                if newStatus == .connected {
                    self.lastObservedConnectedDate = newConnectedDate
                    self.watchdogTask?.cancel()
                    self.watchdogTask = nil
                    self.lastError = nil
                    self.stageText = nil
                    self.refreshGeoAssetFallbackBanner()
                    self.syncActiveCoreFromStore()
                    self.startPathHandoffMonitor()
                    if oldStatus != .connected || self.loadedSubscriptionID == nil || self.loadedNodeTagMap.isEmpty || (self.loadedActiveNodeID == nil && self.exitNodeLabel == nil) {
                        self.syncLoadedStateFromStore()
                    }
                    if oldStatus != .connected {
                        self.connectionGeneration &+= 1
                        HapticsManager.connectSuccess()
                    }
                    if self.armedForConnectVerification {
                        self.armedForConnectVerification = false
                        self.exitIPDiagnostics.resetExitIPCooldown()
                        self.ipInfo = nil
                        self.scheduleExitIPVerification(trigger: .freshTunnelConnect, force: true)
                    } else {
                        if oldStatus == .connected,
                           let prev = prevConnectedDate,
                           let live = newConnectedDate,
                           abs(prev.timeIntervalSince(live)) >= 2.0
                        {
                            self.connectionGeneration &+= 1
                            self.cancelIPCheck(clearCache: true)
                        }
                        if self.exitIPState == .idle {
                            self.restoreCachedExitIPIfMatching()
                        }
                    }
                } else if newStatus == .connecting {
                    self.lastObservedConnectedDate = nil
                    self.cancelIPCheck(clearCache: false)
                    if self.hasCompletedInitialStatusHydration {
                        self.armedForConnectVerification = true
                    }
                } else if newStatus == .reasserting || newStatus == .disconnecting {
                    self.lastObservedConnectedDate = nil
                    self.cancelIPCheck(clearCache: false)
                } else if newStatus == .disconnected || newStatus == .invalid {
                    let wasArmed = self.armedForConnectVerification
                    self.armedForConnectVerification = false
                    self.lastObservedConnectedDate = nil
                    let wasUserStop = self.userInitiatedStop
                    self.userInitiatedStop = false
                    let capturedConnectGen = self.connectGeneration
                    self.connectionGeneration &+= 1
                    self.watchdogTask?.cancel()
                    self.watchdogTask = nil
                    self.cancelPendingTunnelUpdates()
                    self.cancelIPCheck(clearCache: true)
                    self.cancelLANSharingAutoOffTimer()
                    self.stopFailoverMonitor()
                    self.stopPathHandoffMonitor()
                    self.exitNodeLabel = nil
                    self.isWARPExitActive = false
                    self.loadedSubscriptionID = nil
                    self.loadedActiveNodeID = nil
                    self.loadedNodeTagMap.removeAll()
                    self.loadedAutoSelectFastest = nil
                    self.refreshCrashLoopState()
                    if !wasUserStop,
                       (wasArmed || oldStatus == .connecting || oldStatus == .reasserting || oldStatus == .connected),
                       let liveConnection = self.manager?.connection
                    {
                        Task { @MainActor [weak self] in
                            await self?.captureDisconnectError(from: liveConnection, expectedConnectGen: capturedConnectGen)
                        }
                    }
                }
            }
        }
    }

    private static func isGenericNEDisconnectWrapper(_ message: String) -> Bool {
        let lower = message.lowercased()
        return lower.contains("internal error occurred")
            || lower.contains("vpn session failed")
            || lower.contains("connection failed")
    }

    private func loadFallbackXrayError() -> String? {
        let xrayErrURL = store.workingDirectory.appendingPathComponent("last_xray_error.txt")
        guard let data = try? Data(contentsOf: xrayErrURL),
              let raw = String(data: data, encoding: .utf8)
        else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return trimmed.count > 2048 ? String(trimmed.prefix(2045)) + "..." : trimmed
    }

    private func captureDisconnectError(from connection: NEVPNConnection, expectedConnectGen: UInt64) async {
        var tunnelErr = store.loadLastTunnelError()?.trimmingCharacters(in: .whitespacesAndNewlines)
        if tunnelErr?.isEmpty ?? true {
            try? await Task.sleep(nanoseconds: 150 * NSEC_PER_MSEC)
            guard connectGeneration == expectedConnectGen,
                  status == .disconnected || status == .invalid
            else {
                return
            }
            tunnelErr = store.loadLastTunnelError()?.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if tunnelErr?.isEmpty ?? true {
            tunnelErr = loadFallbackXrayError()
        }

        var neErrorDetail: String?
        do {
            try await connection.fetchLastDisconnectError()
        } catch {
            neErrorDetail = describeError(error, context: "Tunnel disconnected")
        }
        guard connectGeneration == expectedConnectGen,
              status == .disconnected || status == .invalid
        else {
            return
        }
        if tunnelErr?.isEmpty ?? true {
            let rechecked = store.loadLastTunnelError()?.trimmingCharacters(in: .whitespacesAndNewlines)
            tunnelErr = (rechecked?.isEmpty == false) ? rechecked : loadFallbackXrayError()
        }
        refreshCrashLoopState()

        var details: [String] = []
        if let primary = tunnelErr, !primary.isEmpty {
            details.append(primary)
            if let ne = neErrorDetail, !Self.isGenericNEDisconnectWrapper(ne) {
                details.append(ne)
            }
        } else if let ne = neErrorDetail {
            details.append(ne)
        }
        if details.isEmpty {
            details.append("Tunnel disconnected before becoming ready. Open Diagnostics for signing/entitlement details.")
        }
        let combined = details.joined(separator: "\n")
        lastDisconnectDetail = combined
        lastError = combined
        HapticsManager.error()
    }

    private func startWatchdog() {
        watchdogTask?.cancel()
        watchdogTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 15_000_000_000)
            guard let self, !Task.isCancelled else { return }
            if self.status == .connecting || self.status == .reasserting {
                self.lastError = "Connection is taking longer than expected. Tap the button to cancel or open Diagnostics to check logs & signing."
            }
        }
    }

    private func describeError(_ error: Error, context: String) -> String {
        if let neError = error as? NEVPNError {
            switch neError.code {
            case .configurationReadWriteFailed:
                let ns = neError as NSError
                if ns.localizedDescription.lowercased().contains("permission") {
                    return "\(context): Permission denied. This build is missing a valid NetworkExtension (packet-tunnel-provider) signature — install via TrollStore or re-sign with a paid Apple Developer certificate."
                }
                return "\(context): \(neError.localizedDescription) (configurationReadWriteFailed)"
            case .configurationInvalid:
                return "\(context): VPN configuration is invalid. Ensure the embedded tunnel extension (\(store.tunnelBundleIdentifier)) matches the signing entitlements."
            case .configurationDisabled:
                return "\(context): VPN profile is disabled in iOS Settings → VPN."
            case .configurationStale:
                return "\(context): VPN profile was stale. Please tap Connect again."
            case .configurationUnknown:
                return "\(context): Unknown VPN error. Check Diagnostics."
            case .connectionFailed:
                return "\(context): Connection failed (\(neError.localizedDescription))."
            @unknown default:
                return "\(context): \(neError.localizedDescription)"
            }
        }
        let lower = error.localizedDescription.lowercased()
        if lower.contains("missing entitlement") || lower.contains("permission denied") {
            return "\(context): Missing packet-tunnel-provider entitlement. Free Apple IDs cannot sign VPN Network Extensions — use TrollStore or a paid Apple Developer certificate."
        }
        return "\(context): \(error.localizedDescription)"
    }
}
