import Combine
import Darwin
import Foundation
@preconcurrency import LibXray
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

    init(
        ip: String,
        country: String,
        isp: String,
        isError: Bool = false,
        checkedAt: Date = Date(),
        city: String? = nil,
        countryCode: String? = nil,
        latitude: Double? = nil,
        longitude: Double? = nil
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

private final class CaptivePortalRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    private let redirected = OSAllocatedUnfairLock(initialState: false)

    var didObserveRedirect: Bool {
        redirected.withLock { $0 }
    }

    func urlSession(
        _: URLSession,
        task _: URLSessionTask,
        willPerformHTTPRedirection _: HTTPURLResponse,
        newRequest _: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        redirected.withLock { $0 = true }
        completionHandler(nil)
    }
}

@MainActor
final class VPNConnectionManager: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .disconnected
    @Published private(set) var connectedDate: Date?
    @Published private(set) var lastError: String?
    @Published private(set) var lastDisconnectDetail: String?
    @Published private(set) var stageText: String?
    @Published private(set) var activeConfigJSON: String = ""
    @Published private(set) var isBusy = false
    @Published private(set) var isPreparingConnection = false
    @Published private(set) var hasInstalledProfile = false
    @Published private(set) var ipInfo: ExternalIPInfo?
    @Published private(set) var isCheckingIP = false
    @Published private(set) var isPowerSavingActive = false
    @Published var captivePortalDetected = false
    @Published var captivePauseRemainingSeconds = 0

    private enum PendingTunnelUpdate {
        case reload(
            nodes: [VPNNode],
            activeNodeID: UUID?,
            activeSubscription: SubscriptionProfile?,
            settings: VPNSettings
        )
        case switchNode(
            targetNode: VPNNode?,
            nodes: [VPNNode],
            activeNodeID: UUID?,
            activeSubscription: SubscriptionProfile?,
            settings: VPNSettings,
            commandClient: TunnelCommandClient,
            quotaSummary: String?
        )
    }

    private struct CaptiveReconnectContext {
        let nodes: [VPNNode]
        let activeNodeID: UUID?
        let activeSubscription: SubscriptionProfile?
        let settings: VPNSettings
    }

    private struct NEProfileFingerprint: Equatable {
        let providerBundleIdentifier: String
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
    nonisolated(unsafe) private var statusObserver: NSObjectProtocol?
    nonisolated(unsafe) private var powerObservers: [NSObjectProtocol] = []
    private var previousStatus: NEVPNStatus = .disconnected
    private var userInitiatedStop = false
    nonisolated(unsafe) private var connectTask: Task<Void, Never>?
    private var connectGeneration: UInt64 = 0
    nonisolated(unsafe) private var watchdogTask: Task<Void, Never>?
    nonisolated(unsafe) private var failoverTask: Task<Void, Never>?
    nonisolated(unsafe) private var ipCheckTask: Task<Void, Never>?
    nonisolated(unsafe) private var captivePauseTask: Task<Void, Never>?
    private var captiveReconnectContext: CaptiveReconnectContext?
    private var ipCheckToken: UInt64 = 0
    private var consecutiveFailures = 0
    private var loadedSubscriptionID: UUID?
    private var loadedNodeTagMap: [UUID: String] = [:]
    private var loadedAutoSelectFastest: Bool?
    private var lastAppliedIPCSecret: String = ""

    private var isApplyingTunnelUpdate = false
    private var pendingTunnelUpdate: PendingTunnelUpdate?
    private var pendingTunnelUpdateWaiters: [CheckedContinuation<Bool, Never>] = []
    private var tunnelUpdateGeneration: UInt64 = 0

    init() {
        refreshPowerSavingState(triggerTrimIfElevated: false)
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
        Task {
            await loadManager()
        }
    }

    deinit {
        connectTask?.cancel()
        watchdogTask?.cancel()
        failoverTask?.cancel()
        ipCheckTask?.cancel()
        captivePauseTask?.cancel()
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
            setupOptions.memoryLimitMB = 0
            setupOptions.gcPercent = 50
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
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = findMatchingManager(in: managers) {
                manager = existing
                hasInstalledProfile = true
                observe(existing)
                status = existing.connection.status
                previousStatus = status
                connectedDate = existing.connection.connectedDate
                if status == .connected {
                    syncLoadedStateFromStore()
                    _ = await resyncIPCSecretFromProfile()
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
        } catch {
            lastError = describeError(error, context: "Failed to load VPN profile")
        }
    }

    func generateConfig(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings,
        preResolvedHosts: [String: [String]] = [:]
    ) throws -> String {
        if let activeSubscription, activeSubscription.useRawConfig, let raw = activeSubscription.rawXrayConfig, !raw.isEmpty {
            return try XrayConfigGenerator.normalizeRawXrayConfig(raw, settings: settings, geoAssets: store.geoAssetAvailability)
        }
        return try XrayConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: activeNodeID,
            settings: settings,
            preResolvedHosts: preResolvedHosts,
            geoAssets: store.geoAssetAvailability
        )
    }

    func validateConfigAsync(_ json: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            var error: NSError?
            let ok = LibXrayCheckConfig(json, &error)
            if !ok || error != nil {
                throw NSError(domain: "XenZVPNConfig", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: error?.localizedDescription ?? "Configuration validation failed.",
                ])
            }
        }.value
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

        connectGeneration &+= 1
        let gen = connectGeneration
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            self.isBusy = true
            self.isPreparingConnection = true
            self.userInitiatedStop = false
            self.lastError = nil
            self.lastDisconnectDetail = nil
            self.ipInfo = nil
            self.cancelIPCheck()
            self.store.clearLastTunnelError()
            defer {
                if self.connectGeneration == gen {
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
                self.stageText = "Resolving server…"
                let preResolvedHosts = await self.preResolveNodes(nodes: nodes, activeNodeID: activeNodeID, settings: settings)
                guard !Task.isCancelled, self.connectGeneration == gen else { return }

                self.stageText = "Generating config…"
                let configJSON = try self.generateConfig(
                    nodes: nodes,
                    activeNodeID: activeNodeID,
                    activeSubscription: activeSubscription,
                    settings: settings,
                    preResolvedHosts: preResolvedHosts
                )

                // Only run pre-flight LibXrayCheckConfig for raw user-supplied Xray JSON;
                // deterministic XrayConfigGenerator output is validated atomically inside PacketTunnelProvider.
                if activeSubscription?.useRawConfig == true {
                    self.stageText = "Validating config…"
                    try await self.validateConfigAsync(configJSON)
                    guard !Task.isCancelled, self.connectGeneration == gen else { return }
                }

                try? self.store.saveActiveConfig(configJSON)
                self.activeConfigJSON = configJSON
                self.loadedSubscriptionID = activeSubscription?.id
                self.loadedNodeTagMap = XrayConfigGenerator.outboundTagMap(for: nodes)
                self.loadedAutoSelectFastest = settings.autoSelectFastest

                // Clean up any stale pre-v2.0 cache.db files safely while stopped when DNS settings change.
                let fingerprint = self.dnsSettingsFingerprint(for: settings)
                let previousFingerprint = UserDefaults.standard.string(forKey: Self.lastDNSFingerprintKey)
                if (!settings.adBlockEnabled && settings.regionalBypass == .none) || previousFingerprint != fingerprint {
                    self.clearStaleDNSCacheFilesIfStopped()
                }
                UserDefaults.standard.set(fingerprint, forKey: Self.lastDNSFingerprintKey)

                self.stageText = "Configuring iOS VPN profile…"
                // Always share a stable, non-empty IPC secret across app & extension for BOTH Unix socket & loopback TCP.
                let sharedSecret = self.store.loadOrCreateIPCSecret()
                await self.applyAppBridgeSetupOffMain(secret: sharedSecret)
                guard !Task.isCancelled, self.connectGeneration == gen else { return }

                let tunnelManager = try await self.ensureManagerWithRetry(
                    configJSON: configJSON,
                    ipcSecret: sharedSecret,
                    settings: settings
                )
                guard !Task.isCancelled, self.connectGeneration == gen else { return }

                self.stageText = "Starting tunnel…"
                let options: [String: NSObject] = [
                    "configContent": configJSON as NSString,
                    "ipcSecret": sharedSecret as NSString,
                ]
                try tunnelManager.connection.startVPNTunnel(options: options)
                self.startWatchdog()
            } catch {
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
        userInitiatedStop = true
        connectGeneration &+= 1
        connectTask?.cancel()
        connectTask = nil
        isPreparingConnection = false
        isBusy = false
        cancelPendingTunnelUpdates()
        cancelIPCheck()
        watchdogTask?.cancel()
        watchdogTask = nil
        stopFailoverMonitor()
        lastError = nil
        stageText = nil
        ipInfo = nil
        loadedSubscriptionID = nil
        loadedNodeTagMap.removeAll()
        loadedAutoSelectFastest = nil
        manager?.connection.stopVPNTunnel()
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
        let serverName = effectiveSettings.autoSelectFastest ? "Auto (Fastest)" : (activeNode?.name ?? "XenZVPN")
        let protocolTag = effectiveSettings.autoSelectFastest ? "AUTO" : (activeNode?.protocol.shortTag ?? "")

        syncWidgetStatus(
            activeServerName: serverName,
            activeProtocol: protocolTag,
            routingMode: mode,
            quotaSummary: quotaSummary,
            appearanceMode: effectiveSettings.appearanceMode,
            accentTheme: effectiveSettings.accentTheme
        )

        guard status == .connected else { return true }
        ipInfo = nil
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
    /// falls back to hotReload when changing subscriptions, toggling Auto-Select, or using raw Xray JSON.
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
            // Preserve a pending full reload if a settings change was queued before a node switch.
            if case .reload = pendingTunnelUpdate,
               case .switchNode(_, let nodes, let activeNodeID, let activeSubscription, let settings, _, _) = update
            {
                pendingTunnelUpdate = .reload(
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
        let generation = tunnelUpdateGeneration
        let primaryResult = await executeTunnelUpdate(update, generation: generation)

        while tunnelUpdateGeneration == generation, status == .connected, let nextUpdate = pendingTunnelUpdate {
            pendingTunnelUpdate = nil
            let batchWaiters = pendingTunnelUpdateWaiters
            pendingTunnelUpdateWaiters.removeAll()

            let batchResult = await executeTunnelUpdate(nextUpdate, generation: generation)
            for waiter in batchWaiters {
                waiter.resume(returning: batchResult)
            }
        }

        // Release any leftover waiters if disconnected mid-flight.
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

    private func executeTunnelUpdate(_ update: PendingTunnelUpdate, generation: UInt64) async -> Bool {
        guard tunnelUpdateGeneration == generation, status == .connected else { return false }
        switch update {
        case .reload(let nodes, let activeNodeID, let activeSubscription, let settings):
            return await performHotReload(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings,
                generation: generation
            )

        case .switchNode(let targetNode, let nodes, let activeNodeID, let activeSubscription, let settings, let commandClient, let quotaSummary):
            if activeSubscription?.useRawConfig != true,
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
                        consecutiveFailures = 0
                        ipInfo = nil
                        HapticsManager.nodeSwitched(enabled: settings.hapticFeedbackEnabled)
                        let name = settings.autoSelectFastest ? "Auto (Fastest)" : (targetNode?.name ?? "XenZVPN")
                        let proto = settings.autoSelectFastest ? "AUTO" : (targetNode?.protocol.shortTag ?? "")
                        syncWidgetStatus(
                            activeServerName: name,
                            activeProtocol: proto,
                            routingMode: settings.routingMode,
                            quotaSummary: quotaSummary,
                            appearanceMode: settings.appearanceMode,
                            accentTheme: settings.accentTheme
                        )
                        scheduleAutoVerifyIP(delayMs: 400, force: true)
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
            let preResolvedHosts = await preResolveNodes(nodes: nodes, activeNodeID: activeNodeID, settings: settings)
            guard tunnelUpdateGeneration == generation, status == .connected else { return false }

            let configJSON = try generateConfig(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings,
                preResolvedHosts: preResolvedHosts
            )
            if activeSubscription?.useRawConfig == true {
                try await validateConfigAsync(configJSON)
                guard tunnelUpdateGeneration == generation, status == .connected else { return false }
            }

            guard let data = configJSON.data(using: .utf8) else { return false }
            try await Self.sendProviderMessageWithTimeout(session: session, data: data, timeoutSeconds: 12)
            guard tunnelUpdateGeneration == generation, status == .connected else { return false }

            try? store.saveActiveConfig(configJSON)
            activeConfigJSON = configJSON
            loadedSubscriptionID = activeSubscription?.id
            loadedNodeTagMap = XrayConfigGenerator.outboundTagMap(for: nodes)
            loadedAutoSelectFastest = settings.autoSelectFastest
            ipInfo = nil
            scheduleAutoVerifyIP(delayMs: 400, force: true)
            return true
        } catch {
            if tunnelUpdateGeneration == generation {
                lastError = "Reload failed: \(error.localizedDescription)"
            }
            return false
        }
    }

    private final class OneShotContinuationGuard: Sendable {
        private struct State: Sendable {
            var resumed = false
            var continuation: CheckedContinuation<Void, Error>?
        }

        private let state: OSAllocatedUnfairLock<State>

        init(_ continuation: CheckedContinuation<Void, Error>) {
            self.state = OSAllocatedUnfairLock(initialState: State(resumed: false, continuation: continuation))
        }

        func resume(throwing error: Error? = nil) {
            let cont: CheckedContinuation<Void, Error>? = state.withLock { s in
                guard !s.resumed, let existing = s.continuation else { return nil }
                s.resumed = true
                s.continuation = nil
                return existing
            }
            guard let cont else { return }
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
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let guardBox = OneShotContinuationGuard(continuation)
            let timeoutTask = Task.detached {
                try? await Task.sleep(nanoseconds: UInt64(timeoutSeconds * Double(NSEC_PER_SEC)))
                guardBox.resume(throwing: NSError(domain: "XenZVPNReload", code: 2, userInfo: [
                    NSLocalizedDescriptionKey: "Tunnel reload timed out after \(Int(timeoutSeconds))s.",
                ]))
            }
            do {
                try session.sendProviderMessage(data) { response in
                    timeoutTask.cancel()
                    if let response, !response.isEmpty, let errText = String(data: response, encoding: .utf8) {
                        guardBox.resume(throwing: NSError(domain: "XenZVPNReload", code: 1, userInfo: [
                            NSLocalizedDescriptionKey: errText,
                        ]))
                    } else {
                        guardBox.resume()
                    }
                }
            } catch {
                timeoutTask.cancel()
                guardBox.resume(throwing: error)
            }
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
            isBusy = true
            stageText = "Restarting tunnel…"
            defer {
                isBusy = false
                stageText = nil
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
        let detected = await Task.detached(priority: .utility) {
            await Self.probeCaptivePortalNow()
        }.value
        captivePortalDetected = detected
    }

    func dismissCaptivePortalBanner() {
        captivePortalDetected = false
    }

    /// Temporarily disconnects the VPN for `seconds` (default 120s) so the user can complete
    /// hotel/airport/cafe Wi-Fi login, counting down and automatically reconnecting when complete.
    func pauseForCaptivePortal(
        seconds: Int = 120,
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) {
        let clamped = max(15, min(600, seconds))
        captiveReconnectContext = CaptiveReconnectContext(
            nodes: nodes,
            activeNodeID: activeNodeID,
            activeSubscription: activeSubscription,
            settings: settings
        )
        captivePortalDetected = true
        captivePauseRemainingSeconds = clamped
        if isConnected || isTransitioning {
            disconnect()
        }
        HapticsManager.selection(enabled: settings.hapticFeedbackEnabled)

        captivePauseTask?.cancel()
        captivePauseTask = Task { @MainActor [weak self] in
            guard let self else { return }
            while !Task.isCancelled && self.captivePauseRemainingSeconds > 0 {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                if Task.isCancelled { return }
                self.captivePauseRemainingSeconds = max(0, self.captivePauseRemainingSeconds - 1)
            }
            guard !Task.isCancelled else { return }
            await self.resumeFromCaptivePause()
        }
    }

    /// Immediately ends the captive portal pause countdown and reconnects the VPN.
    func resumeFromCaptivePause() async {
        let context = captiveReconnectContext
        cancelCaptivePauseTimer(clearBanner: true)
        guard let context else { return }
        await connect(
            nodes: context.nodes,
            activeNodeID: context.activeNodeID,
            activeSubscription: context.activeSubscription,
            settings: context.settings
        )
    }

    private func cancelCaptivePauseTimer(clearBanner: Bool) {
        captivePauseTask?.cancel()
        captivePauseTask = nil
        captivePauseRemainingSeconds = 0
        captiveReconnectContext = nil
        if clearBanner {
            captivePortalDetected = false
        }
    }

    nonisolated private static func probeCaptivePortalNow() async -> Bool {
        guard let url = URL(string: "http://captive.apple.com/hotspot-detect.html") else { return false }
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 5
        let delegate = CaptivePortalRedirectDelegate()
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 4)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("CaptiveNetworkSupport-450 wispr", forHTTPHeaderField: "User-Agent")

        do {
            let (data, response) = try await session.data(for: request)
            if delegate.didObserveRedirect {
                return true
            }
            guard let http = response as? HTTPURLResponse else { return false }
            if (300...399).contains(http.statusCode) {
                return true
            }
            if http.statusCode == 200 {
                let body = String(data: data.prefix(2048), encoding: .utf8) ?? ""
                return !body.localizedCaseInsensitiveContains("success")
            }
            return false
        } catch {
            // When delegate rejects a redirect, URLSession may either return the 3xx or throw cancelled.
            return delegate.didObserveRedirect
        }
    }

    // MARK: - Idle-Aware Failover & Zombie Tunnel Auto-Healing (Section 3.5 & 3.8)

    func startFailoverMonitor(
        commandClient: TunnelCommandClient,
        nodesProvider: @MainActor @escaping () -> [VPNNode],
        activeNodeIDProvider: @MainActor @escaping () -> UUID?,
        settingsProvider: @MainActor @escaping () -> VPNSettings,
        onFailover: @MainActor @escaping (UUID, String, String) -> Void
    ) {
        stopFailoverMonitor()
        consecutiveFailures = 0

        // Wire automatic 401 IPC secret resync whenever the tunnel command client hits auth drift.
        commandClient.onAuthFailure = { [weak self] in
            guard let self else { return false }
            return await self.resyncIPCSecretFromProfile()
        }

        failoverTask = Task { @MainActor [weak self] in
            var lastDownlinkTotal: Int64 = commandClient.downlinkTotal
            var didAttemptSocketHealForCurrentStall = false

            while let self, !Task.isCancelled {
                // Adaptive battery & thermal saver: slow monitor cadence under Low Power or elevated thermals.
                let intervalSeconds: UInt64 = self.isPowerSavingActive ? 120 : 45
                try? await Task.sleep(nanoseconds: intervalSeconds * NSEC_PER_SEC)
                guard !Task.isCancelled, self.status == .connected else { break }

                // Zero idle drain when app is backgrounded or IPC paused.
                guard commandClient.isConnected,
                      UIApplication.shared.applicationState == .active
                else {
                    continue
                }

                let currentDownlink = commandClient.downlinkTotal
                if currentDownlink > lastDownlinkTotal {
                    lastDownlinkTotal = currentDownlink
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }

                let settings = settingsProvider()
                let nodes = nodesProvider()
                guard settings.autoFailoverEnabled,
                      settings.routingMode != .direct,
                      !settings.autoSelectFastest,
                      let activeID = activeNodeIDProvider(),
                      let activeNode = nodes.first(where: { $0.id == activeID })
                else {
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }

                // Pause background health probes while thermal saver is critical.
                if self.isPowerSavingActive && ProcessInfo.processInfo.thermalState == .critical {
                    continue
                }

                let probeURL = XrayConfigGenerator.validatedHTTPURL(settings.urlTestURL)
                let isHealthy = await Self.probeActiveTunnel(urlString: probeURL)
                guard !Task.isCancelled, self.status == .connected else { break }

                if isHealthy {
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }

                self.consecutiveFailures += 1

                // Stage 1 Zombie Tunnel Auto-Heal: flush stale outbound sockets (e.g. 4G/5G handoff) before switching nodes.
                if !didAttemptSocketHealForCurrentStall {
                    didAttemptSocketHealForCurrentStall = true
                    _ = await self.resetTunnelNetworkSockets()
                    try? await Task.sleep(nanoseconds: 1_500 * NSEC_PER_MSEC)
                    guard !Task.isCancelled, self.status == .connected else { break }
                    if await Self.probeActiveTunnel(urlString: probeURL) {
                        lastDownlinkTotal = commandClient.downlinkTotal
                        self.consecutiveFailures = 0
                        didAttemptSocketHealForCurrentStall = false
                        continue
                    }
                }

                let threshold = max(2, settings.failoverThreshold)
                guard self.consecutiveFailures >= threshold, nodes.count >= 2 else { continue }

                // Skip heavy multi-node URLTest under thermal/battery saver; resume once nominal.
                if self.isPowerSavingActive { continue }

                let tagMap = self.loadedNodeTagMap.isEmpty ? XrayConfigGenerator.outboundTagMap(for: nodes) : self.loadedNodeTagMap
                guard let activeTag = tagMap[activeID] else { continue }

                let delays = await commandClient.runURLTest(groupTag: "auto", url: probeURL)
                guard !Task.isCancelled, self.status == .connected else { break }

                if let activeDelay = delays[activeTag],
                   activeDelay > 0,
                   activeDelay <= TunnelCommandClient.maxValidDelayMs
                {
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }

                // Prefer highest-quality healthy node (qualityScore when available, breaking ties by lowest RTT).
                let best = nodes.compactMap { candidate -> (VPNNode, String, Int, Double)? in
                    guard candidate.id != activeID,
                          let tag = tagMap[candidate.id],
                          let ms = delays[tag],
                          ms > 0,
                          ms <= TunnelCommandClient.maxValidDelayMs
                    else {
                        return nil
                    }
                    let composite = candidate.quality?.qualityScore ?? max(0.0, 100.0 - Double(ms) / 10.0)
                    return (candidate, tag, ms, composite)
                }.max { lhs, rhs in
                    if abs(lhs.3 - rhs.3) >= 4.0 {
                        return lhs.3 < rhs.3
                    }
                    return lhs.2 > rhs.2
                }

                guard let (replacement, replacementTag, _, _) = best else { continue }
                let switched = await commandClient.selectOutbound(groupTag: "proxy", outboundTag: replacementTag)
                if switched {
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    self.ipInfo = nil
                    HapticsManager.nodeSwitched(enabled: settings.hapticFeedbackEnabled)
                    onFailover(replacement.id, activeNode.name, replacement.name)
                    self.scheduleAutoVerifyIP(delayMs: 400, force: true)
                    await SubscriptionAlertService.shared.notifyFailover(from: activeNode.name, to: replacement.name)
                }
            }
        }
    }

    nonisolated private static func probeActiveTunnel(urlString: String) async -> Bool {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        let upgraded: String
        if trimmed.lowercased().hasPrefix("http://") {
            upgraded = "https://" + trimmed.dropFirst("http://".count)
        } else {
            upgraded = trimmed
        }
        let fallbackURL = "https://www.gstatic.com/generate_204"
        let candidates = (upgraded.lowercased() == fallbackURL.lowercased()) ? [upgraded] : [upgraded, fallbackURL]

        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 5
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        for candidate in candidates {
            guard let url = URL(string: candidate) else { continue }
            var request = URLRequest(url: url, timeoutInterval: 4)
            request.httpMethod = "HEAD"
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            if let (_, response) = try? await session.data(for: request),
               let http = response as? HTTPURLResponse,
               (200...399).contains(http.statusCode)
            {
                return true
            }
        }
        return false
    }

    func stopFailoverMonitor() {
        failoverTask?.cancel()
        failoverTask = nil
        consecutiveFailures = 0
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
            if let proto = manager.protocolConfiguration as? NETunnelProviderProtocol {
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
                manager.protocolConfiguration = proto
            }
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
        guard let manager else {
            await loadManager()
            return
        }
        try? await manager.loadFromPreferences()
        let liveStatus = manager.connection.status
        let wasConnected = (previousStatus == .connected)
        previousStatus = liveStatus
        status = liveStatus
        connectedDate = manager.connection.connectedDate
        if liveStatus == .connected {
            if !wasConnected || loadedSubscriptionID == nil || loadedNodeTagMap.isEmpty {
                syncLoadedStateFromStore()
            }
            _ = await resyncIPCSecretFromProfile()
        } else if liveStatus == .disconnected || liveStatus == .invalid {
            loadedSubscriptionID = nil
            loadedNodeTagMap.removeAll()
            loadedAutoSelectFastest = nil
        }
    }

    func syncWidgetStatus(
        activeServerName: String,
        activeProtocol: String,
        routingMode: RoutingMode,
        quotaSummary: String? = nil,
        appearanceMode: AppAppearanceMode? = nil,
        accentTheme: AppAccentTheme? = nil
    ) {
        let existing = store.loadWidgetStatus()
        let newIsConnected = (status == .connected)
        let newStatusText = statusText
        let resolvedQuota = quotaSummary ?? existing?.quotaSummary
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
            let savedConfig = activeConfigJSON.isEmpty ? (store.loadActiveConfig() ?? "") : activeConfigJSON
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
            cancelPendingTunnelUpdates()
            cancelIPCheck()
            cancelCaptivePauseTimer(clearBanner: true)
            existing.connection.stopVPNTunnel()
            try await existing.removeFromPreferences()
            manager = nil
            hasInstalledProfile = false
            status = .disconnected
            connectedDate = nil
            lastError = nil
            lastDisconnectDetail = nil
            loadedSubscriptionID = nil
            loadedNodeTagMap.removeAll()
            loadedAutoSelectFastest = nil
        } catch {
            lastError = describeError(error, context: "Failed to remove VPN profile")
        }
    }

    // MARK: - Always-Automatic Exit IP Verification (Section 2.2)

    /// Unconditionally schedules an Exit IP verification whenever the VPN is connected.
    func scheduleAutoVerifyIP(enabled _: Bool = true, delayMs: UInt64 = 400, force: Bool = false) {
        guard status == .connected else { return }
        if !force && isCheckingIP { return }
        ipCheckTask?.cancel()
        ipCheckToken &+= 1
        let token = ipCheckToken
        ipCheckTask = Task { @MainActor [weak self] in
            if delayMs > 0 {
                try? await Task.sleep(nanoseconds: delayMs * NSEC_PER_MSEC)
            }
            guard let self, !Task.isCancelled, self.ipCheckToken == token, self.status == .connected else {
                return
            }
            await self.performExternalIPCheck(token: token)
        }
    }

    /// Re-verifies Exit IP on foreground return whenever `ipInfo` is missing, errored, or >= 30s stale.
    func reverifyIPOnForegroundIfNeeded(delayMs: UInt64 = 400) {
        guard status == .connected else { return }
        if let info = ipInfo,
           !info.isError,
           Date().timeIntervalSince(info.checkedAt) < 30.0
        {
            return
        }
        scheduleAutoVerifyIP(delayMs: delayMs, force: true)
    }

    func clearIPInfo() {
        ipInfo = nil
    }

    func checkExternalIP(force: Bool = true) async {
        if !force && isCheckingIP { return }
        ipCheckTask?.cancel()
        ipCheckToken &+= 1
        let token = ipCheckToken
        let task = Task { @MainActor [weak self] in
            guard let self, !Task.isCancelled, self.ipCheckToken == token else { return }
            await self.performExternalIPCheck(token: token)
        }
        ipCheckTask = task
        await task.value
    }

    private func cancelIPCheck() {
        ipCheckToken &+= 1
        ipCheckTask?.cancel()
        ipCheckTask = nil
        isCheckingIP = false
    }

    private func performExternalIPCheck(token: UInt64) async {
        isCheckingIP = true
        defer {
            if ipCheckToken == token {
                isCheckingIP = false
                ipCheckTask = nil
            }
        }
        let info = await Self.resolveExternalIPWithFallback()
        guard !Task.isCancelled, ipCheckToken == token else { return }
        if let info {
            ipInfo = info
        } else {
            ipInfo = ExternalIPInfo(
                ip: "Unavailable",
                country: "Verification failed",
                isp: "Tap Refresh to retry",
                isError: true,
                checkedAt: Date()
            )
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
        let activeNodes = (activeSub?.nodes.isEmpty == false)
            ? activeSub!.nodes
            : appState.subscriptions.flatMap(\.nodes)
        loadedSubscriptionID = activeSub?.id
        loadedNodeTagMap = XrayConfigGenerator.outboundTagMap(for: activeNodes)
        loadedAutoSelectFastest = appState.settings.autoSelectFastest
    }

    /// Resolves ONLY priority hosts (active node + detour chain in manual mode; top 4-5 in Auto mode)
    /// under a hard 500ms wall-clock budget backed by a 60s lock-protected in-memory DNS cache.
    private func preResolveNodes(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        settings: VPNSettings
    ) async -> [String: [String]] {
        guard !nodes.isEmpty else { return [:] }

        var priorityRoots: [VPNNode] = []
        if settings.autoSelectFastest {
            priorityRoots = Array(nodes.prefix(5))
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

        let maxHosts = settings.autoSelectFastest ? 5 : 4
        var result: [String: [String]] = [:]
        var uncachedHosts: [String] = []

        for node in orderedTargets {
            if uncachedHosts.count + result.count >= maxHosts { break }
            guard node.isXraySupported else { continue }
            let trimmed = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
            let key = trimmed.lowercased()
            guard !key.isEmpty,
                  XrayConfigGenerator.extractEmbeddedIP(from: key) == nil,
                  result[key] == nil,
                  !uncachedHosts.contains(key)
            else {
                continue
            }
            var ipv4 = in_addr()
            var ipv6 = in6_addr()
            if inet_pton(AF_INET, trimmed, &ipv4) == 1 || inet_pton(AF_INET6, trimmed, &ipv6) == 1 {
                continue
            }
            if let cached = dnsCache.get(key), !cached.isEmpty {
                result[key] = cached
            } else {
                uncachedHosts.append(key)
            }
        }

        guard !uncachedHosts.isEmpty else { return result }

        let ipv4Only = !settings.enableIPv6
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
                    // Wall-clock deadline elapsed; cancel remaining lookups and proceed with what we have.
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
            let ssids = (rule.ssidMatch ?? []).joined(separator: ",")
            let probe = rule.probeURL?.absoluteString ?? ""
            return "\(kind):\(iface):\(ssids):\(probe)"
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
            Task { @MainActor [weak self] in
                guard let self else { return }
                let oldStatus = self.previousStatus
                self.previousStatus = newStatus
                self.status = newStatus
                self.connectedDate = newConnectedDate

                if newStatus == .connected {
                    self.watchdogTask?.cancel()
                    self.watchdogTask = nil
                    self.lastError = nil
                    self.stageText = nil
                    if oldStatus != .connected {
                        HapticsManager.connectSuccess()
                    }
                    if self.loadedSubscriptionID == nil || self.loadedNodeTagMap.isEmpty {
                        self.syncLoadedStateFromStore()
                    }
                } else if newStatus == .disconnected || newStatus == .invalid {
                    self.watchdogTask?.cancel()
                    self.watchdogTask = nil
                    self.cancelPendingTunnelUpdates()
                    self.cancelIPCheck()
                    self.stopFailoverMonitor()
                    self.loadedSubscriptionID = nil
                    self.loadedNodeTagMap.removeAll()
                    self.loadedAutoSelectFastest = nil
                    if !self.userInitiatedStop,
                       (oldStatus == .connecting || oldStatus == .reasserting || oldStatus == .connected),
                       let liveConnection = self.manager?.connection
                    {
                        await self.captureDisconnectError(from: liveConnection)
                    }
                    self.userInitiatedStop = false
                }
            }
        }
    }

    private func captureDisconnectError(from connection: NEVPNConnection) async {
        var details: [String] = []
        do {
            try await connection.fetchLastDisconnectError()
        } catch {
            details.append(describeError(error, context: "Tunnel disconnected"))
        }
        if let tunnelErr = store.loadLastTunnelError(), !tunnelErr.isEmpty {
            details.append(tunnelErr)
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

    // MARK: - Multi-Endpoint Exit IP Resolution

    nonisolated private static func isValidIPAddress(_ candidate: String) -> Bool {
        let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        var ipv4 = in_addr()
        if inet_pton(AF_INET, trimmed, &ipv4) == 1 { return true }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, trimmed, &ipv6) == 1 { return true }
        return false
    }

    nonisolated private static func makeIPCheckSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 5
        config.timeoutIntervalForResource = 5
        return URLSession(configuration: config)
    }

    nonisolated private static func resolveExternalIPWithFallback() async -> ExternalIPInfo? {
        // Tier 1: Race rich GeoIP endpoints first for Country + ISP + City + Coordinates metadata.
        let tier1 = await raceIPProbes([
            { await fetchIPSB() },
            { await fetchIPWhois() },
        ])
        if let tier1 { return tier1 }
        guard !Task.isCancelled else { return nil }

        // Tier 2: Race high-availability fallback endpoints (Cloudflare trace + ipify).
        return await raceIPProbes([
            { await fetchCloudflareTrace() },
            { await fetchIpify() },
        ])
    }

    nonisolated private static func raceIPProbes(_ probes: [@Sendable () async -> ExternalIPInfo?]) async -> ExternalIPInfo? {
        await withTaskGroup(of: ExternalIPInfo?.self) { group in
            for probe in probes {
                group.addTask {
                    await probe()
                }
            }
            for await result in group {
                if let valid = result {
                    group.cancelAll()
                    return valid
                }
            }
            return nil
        }
    }

    nonisolated private static func numericDouble(_ value: Any?) -> Double? {
        if let d = value as? Double { return d }
        if let n = value as? NSNumber { return n.doubleValue }
        if let s = value as? String { return Double(s) }
        return nil
    }

    nonisolated private static func fetchIPSB() async -> ExternalIPInfo? {
        guard let url = URL(string: "https://api.ip.sb/geoip") else { return nil }
        let session = makeIPCheckSession()
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 5)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        guard let (data, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let ip = (json["ip"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              isValidIPAddress(ip)
        else {
            return nil
        }

        let country = (json["country"] as? String)
            ?? (json["country_code"] as? String)
            ?? "Unknown"
        let isp = (json["isp"] as? String)
            ?? (json["organization"] as? String)
            ?? (json["asn_organization"] as? String)
            ?? "-"
        let city = (json["city"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let countryCode = (json["country_code"] as? String).flatMap { $0.isEmpty ? nil : $0.uppercased() }
        let lat = numericDouble(json["latitude"])
        let lon = numericDouble(json["longitude"])
        return ExternalIPInfo(
            ip: ip,
            country: country,
            isp: isp,
            isError: false,
            checkedAt: Date(),
            city: city,
            countryCode: countryCode,
            latitude: lat,
            longitude: lon
        )
    }

    nonisolated private static func fetchIPWhois() async -> ExternalIPInfo? {
        guard let url = URL(string: "https://ipwho.is/") else { return nil }
        let session = makeIPCheckSession()
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 5)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        guard let (data, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              (json["success"] as? Bool) != false,
              let ip = (json["ip"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              isValidIPAddress(ip)
        else {
            return nil
        }

        let country = (json["country"] as? String)
            ?? (json["country_code"] as? String)
            ?? "Unknown"
        let conn = json["connection"] as? [String: Any]
        let isp = (conn?["isp"] as? String)
            ?? (conn?["org"] as? String)
            ?? (json["isp"] as? String)
            ?? "-"
        let city = (json["city"] as? String).flatMap { $0.isEmpty ? nil : $0 }
        let countryCode = (json["country_code"] as? String).flatMap { $0.isEmpty ? nil : $0.uppercased() }
        let lat = numericDouble(json["latitude"])
        let lon = numericDouble(json["longitude"])
        return ExternalIPInfo(
            ip: ip,
            country: country,
            isp: isp,
            isError: false,
            checkedAt: Date(),
            city: city,
            countryCode: countryCode,
            latitude: lat,
            longitude: lon
        )
    }

    nonisolated private static func fetchCloudflareTrace() async -> ExternalIPInfo? {
        guard let url = URL(string: "https://1.1.1.1/cdn-cgi/trace") else { return nil }
        let session = makeIPCheckSession()
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 5)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        guard let (data, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let text = String(data: data, encoding: .utf8)
        else {
            return nil
        }

        var fields: [String: String] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let val = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            fields[key] = val
        }

        guard let ip = fields["ip"], isValidIPAddress(ip) else {
            return nil
        }
        let loc = fields["loc"].flatMap { $0.isEmpty ? nil : $0.uppercased() }
        let colo = fields["colo"].flatMap { $0.isEmpty ? nil : $0 }
        let isp = colo.map { "Cloudflare Edge (\($0))" } ?? "Cloudflare Edge"
        return ExternalIPInfo(
            ip: ip,
            country: loc ?? "Verified",
            isp: isp,
            isError: false,
            checkedAt: Date(),
            city: nil,
            countryCode: loc,
            latitude: nil,
            longitude: nil
        )
    }

    nonisolated private static func fetchIpify() async -> ExternalIPInfo? {
        guard let url = URL(string: "https://api4.ipify.org?format=json") else { return nil }
        let session = makeIPCheckSession()
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 5)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        guard let (data, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let ip = (json["ip"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              isValidIPAddress(ip)
        else {
            return nil
        }

        return ExternalIPInfo(ip: ip, country: "Verified", isp: "ipify", isError: false, checkedAt: Date())
    }
}
