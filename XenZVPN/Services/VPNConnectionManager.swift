import Combine
import Foundation
import LibXray
import NetworkExtension
import WidgetKit
import XenZCore

struct ExternalIPInfo: Equatable, Sendable {
    let ip: String
    let country: String
    let isp: String
    let isError: Bool
    let checkedAt: Date

    init(
        ip: String,
        country: String,
        isp: String,
        isError: Bool = false,
        checkedAt: Date = Date()
    ) {
        self.ip = ip
        self.country = country
        self.isp = isp
        self.isError = isError
        self.checkedAt = checkedAt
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

    private static let clearDNSCacheMessage = Data("CLEAR_DNS_CACHE".utf8)
    private static let lastDNSFingerprintKey = "xenzvpn.lastDNSFingerprint"

    private let store = SharedContainerStore.shared
    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var previousStatus: NEVPNStatus = .disconnected
    private var userInitiatedStop = false
    private var connectTask: Task<Void, Never>?
    private var connectGeneration: UInt64 = 0
    private var watchdogTask: Task<Void, Never>?
    private var failoverTask: Task<Void, Never>?
    private var ipCheckTask: Task<Void, Never>?
    private var ipCheckToken: UInt64 = 0
    private var consecutiveFailures = 0
    private var loadedSubscriptionID: UUID?
    private var loadedNodeTagMap: [UUID: String] = [:]
    private var loadedAutoSelectFastest: Bool?

    private var isApplyingTunnelUpdate = false
    private var pendingTunnelUpdate: PendingTunnelUpdate?
    private var pendingTunnelUpdateWaiters: [CheckedContinuation<Bool, Never>] = []
    private var tunnelUpdateGeneration: UInt64 = 0

    init() {
        Task {
            await loadManager()
        }
    }

    deinit {
        connectTask?.cancel()
        watchdogTask?.cancel()
        failoverTask?.cancel()
        ipCheckTask?.cancel()
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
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
        let remote = settings.remoteDNS.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let direct = settings.directDNS.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return "\(remote)|\(direct)|fakeip=\(settings.enableFakeIP)|ipv6=\(settings.enableIPv6)"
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

                self.stageText = "Validating config…"
                try await self.validateConfigAsync(configJSON)
                guard !Task.isCancelled, self.connectGeneration == gen else { return }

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
                let sessionSecret: String?
                if self.store.usesLoopbackIPC {
                    let freshSecret = SharedContainerStore.generateRandomSecret()
                    self.store.saveIPCSecret(freshSecret)
                    let setupOptions = LibXraySetupOptions()
                    setupOptions.basePath = self.store.baseDirectory.path
                    setupOptions.workingPath = self.store.workingDirectory.path
                    setupOptions.tempPath = self.store.tempDirectory.path
                    setupOptions.assetPath = self.store.workingDirectory.path
                    setupOptions.logMaxLines = 350
                    setupOptions.memoryLimitMB = 0
                    setupOptions.gcPercent = 50
                    setupOptions.crashReportSource = "app"
                    setupOptions.ipcSocketPath = ""
                    setupOptions.ipcListenPort = SharedContainerStore.loopbackCommandPort
                    setupOptions.ipcSecret = freshSecret
                    var setupErr: NSError?
                    _ = LibXraySetup(setupOptions, &setupErr)
                    sessionSecret = freshSecret
                } else {
                    sessionSecret = nil
                }

                let tunnelManager = try await self.ensureManagerWithRetry(configJSON: configJSON, ipcSecret: sessionSecret, settings: settings)
                guard !Task.isCancelled, self.connectGeneration == gen else { return }

                self.stageText = "Starting tunnel…"
                var options: [String: NSObject] = [
                    "configContent": configJSON as NSString,
                ]
                if let sessionSecret {
                    options["ipcSecret"] = sessionSecret as NSString
                }
                try tunnelManager.connection.startVPNTunnel(options: options)
                self.startWatchdog()
            } catch {
                if !Task.isCancelled && self.connectGeneration == gen {
                    self.lastError = self.describeError(error, context: "Could not start VPN")
                    self.lastDisconnectDetail = self.lastError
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
                        let name = settings.autoSelectFastest ? "Auto (Fastest)" : (targetNode?.name ?? "XenZVPN")
                        let proto = settings.autoSelectFastest ? "AUTO" : (targetNode?.protocol.shortTag ?? "")
                        syncWidgetStatus(
                            activeServerName: name,
                            activeProtocol: proto,
                            routingMode: settings.routingMode,
                            quotaSummary: quotaSummary
                        )
                        scheduleAutoVerifyIP(enabled: settings.autoVerifyIP, delayMs: 800, force: true)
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
            if reloaded && !commandClient.isConnected {
                commandClient.reconnect()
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
            try await validateConfigAsync(configJSON)
            guard tunnelUpdateGeneration == generation, status == .connected else { return false }

            guard let data = configJSON.data(using: .utf8) else { return false }
            try await Self.sendProviderMessageWithTimeout(session: session, data: data, timeoutSeconds: 12)
            guard tunnelUpdateGeneration == generation, status == .connected else { return false }

            try? store.saveActiveConfig(configJSON)
            activeConfigJSON = configJSON
            loadedSubscriptionID = activeSubscription?.id
            loadedNodeTagMap = XrayConfigGenerator.outboundTagMap(for: nodes)
            loadedAutoSelectFastest = settings.autoSelectFastest
            ipInfo = nil
            scheduleAutoVerifyIP(enabled: settings.autoVerifyIP, delayMs: 800, force: true)
            return true
        } catch {
            if tunnelUpdateGeneration == generation {
                lastError = "Reload failed: \(error.localizedDescription)"
            }
            return false
        }
    }

    private final class OneShotContinuationGuard: @unchecked Sendable {
        private let lock = NSLock()
        private var resumed = false
        private let continuation: CheckedContinuation<Void, Error>

        init(_ continuation: CheckedContinuation<Void, Error>) {
            self.continuation = continuation
        }

        func resume(throwing error: Error? = nil) {
            lock.lock()
            guard !resumed else {
                lock.unlock()
                return
            }
            resumed = true
            lock.unlock()
            if let error {
                continuation.resume(throwing: error)
            } else {
                continuation.resume()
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

    // MARK: - Safe Auto-Flush DNS Cache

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

    func startFailoverMonitor(
        commandClient: TunnelCommandClient,
        nodesProvider: @MainActor @escaping () -> [VPNNode],
        activeNodeIDProvider: @MainActor @escaping () -> UUID?,
        settingsProvider: @MainActor @escaping () -> VPNSettings,
        onFailover: @MainActor @escaping (UUID, String, String) -> Void
    ) {
        stopFailoverMonitor()
        consecutiveFailures = 0
        failoverTask = Task { @MainActor [weak self] in
            var lastDownlinkTotal: Int64 = commandClient.downlinkTotal
            while let self, !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 60 * NSEC_PER_SEC)
                guard !Task.isCancelled, self.status == .connected else { break }

                guard commandClient.isConnected else { continue }

                let currentDownlink = commandClient.downlinkTotal
                if currentDownlink > lastDownlinkTotal {
                    lastDownlinkTotal = currentDownlink
                    self.consecutiveFailures = 0
                    continue
                }

                let settings = settingsProvider()
                let nodes = nodesProvider()
                guard settings.autoFailoverEnabled,
                      settings.routingMode != .direct,
                      !settings.autoSelectFastest,
                      nodes.count >= 2,
                      let activeID = activeNodeIDProvider(),
                      let activeNode = nodes.first(where: { $0.id == activeID })
                else {
                    self.consecutiveFailures = 0
                    continue
                }

                let tagMap = self.loadedNodeTagMap.isEmpty ? XrayConfigGenerator.outboundTagMap(for: nodes) : self.loadedNodeTagMap
                guard let activeTag = tagMap[activeID] else { continue }

                let probeURL = XrayConfigGenerator.validatedHTTPURL(settings.urlTestURL)
                let isHealthy = await Self.probeActiveTunnel(urlString: probeURL)
                guard !Task.isCancelled, self.status == .connected else { break }

                if isHealthy {
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    continue
                }

                self.consecutiveFailures += 1
                guard self.consecutiveFailures >= max(1, settings.failoverThreshold) else { continue }

                let delays = await commandClient.runURLTest(groupTag: "auto", url: probeURL)
                guard !Task.isCancelled, self.status == .connected else { break }

                if let activeDelay = delays[activeTag],
                   activeDelay > 0,
                   activeDelay <= TunnelCommandClient.maxValidDelayMs
                {
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    continue
                }

                let best = nodes.compactMap { candidate -> (VPNNode, String, Int)? in
                    guard candidate.id != activeID,
                          let tag = tagMap[candidate.id],
                          let ms = delays[tag],
                          ms > 0,
                          ms <= TunnelCommandClient.maxValidDelayMs
                    else {
                        return nil
                    }
                    return (candidate, tag, ms)
                }.min(by: { $0.2 < $1.2 })

                guard let (replacement, replacementTag, _) = best else { continue }
                let switched = await commandClient.selectOutbound(groupTag: "proxy", outboundTag: replacementTag)
                if switched {
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    self.ipInfo = nil
                    onFailover(replacement.id, activeNode.name, replacement.name)
                    self.scheduleAutoVerifyIP(enabled: settings.autoVerifyIP, delayMs: 800, force: true)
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
        quotaSummary: String? = nil
    ) {
        let existing = store.loadWidgetStatus()
        let newIsConnected = (status == .connected)
        let newStatusText = statusText
        let resolvedQuota = quotaSummary ?? existing?.quotaSummary
        if let existing,
           existing.isConnected == newIsConnected,
           existing.statusText == newStatusText,
           existing.activeServerName == activeServerName,
           existing.activeProtocol == activeProtocol,
           existing.routingMode == routingMode,
           existing.quotaSummary == resolvedQuota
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
            updatedAt: Date()
        ))
        WidgetCenter.shared.reloadAllTimelines()
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadAllControls()
        }
    }

    func installOrRepairProfile(settings: VPNSettings) async -> Result<String, Error> {
        do {
            let savedConfig = activeConfigJSON.isEmpty ? (store.loadActiveConfig() ?? "") : activeConfigJSON
            let ipcSecret: String? = store.usesLoopbackIPC ? store.loadOrCreateIPCSecret() : nil
            _ = try await ensureManagerWithRetry(configJSON: savedConfig, ipcSecret: ipcSecret, settings: settings)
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

    // MARK: - Auto Verify Exit IP

    func scheduleAutoVerifyIP(enabled: Bool, delayMs: UInt64 = 800, force: Bool = true) {
        guard enabled, status == .connected else { return }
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
        for node in nodes {
            appendWithDetours(node)
        }

        let maxHosts = 12
        var uniqueHosts: [String] = []
        for node in orderedTargets {
            if uniqueHosts.count >= maxHosts { break }
            guard node.isXraySupported else { continue }
            let trimmed = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
            let key = trimmed.lowercased()
            guard !key.isEmpty,
                  XrayConfigGenerator.extractEmbeddedIP(from: key) == nil,
                  !uniqueHosts.contains(key)
            else {
                continue
            }
            var ipv4 = in_addr()
            var ipv6 = in6_addr()
            if inet_pton(AF_INET, trimmed, &ipv4) == 1 || inet_pton(AF_INET6, trimmed, &ipv6) == 1 {
                continue
            }
            uniqueHosts.append(key)
        }
        guard !uniqueHosts.isEmpty else { return [:] }

        let ipv4Only = !settings.enableIPv6
        let maxConcurrency = 8
        var iterator = uniqueHosts.makeIterator()
        return await withTaskGroup(of: (String, [String]).self) { group in
            for _ in 0..<min(maxConcurrency, uniqueHosts.count) {
                if let host = iterator.next() {
                    group.addTask {
                        let addrs = await LatencyTester.resolveHost(host, ipv4Only: ipv4Only, timeout: 0.9)
                        return (host, addrs)
                    }
                }
            }
            var map: [String: [String]] = [:]
            while let (host, addrs) = await group.next() {
                if !addrs.isEmpty {
                    map[host] = addrs
                }
                if Task.isCancelled {
                    group.cancelAll()
                    break
                }
                if let nextHost = iterator.next() {
                    group.addTask {
                        let addrs = await LatencyTester.resolveHost(nextHost, ipv4Only: ipv4Only, timeout: 0.9)
                        return (nextHost, addrs)
                    }
                }
            }
            return map
        }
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

    private func ensureManagerWithRetry(
        configJSON: String,
        ipcSecret: String?,
        settings: VPNSettings
    ) async throws -> NETunnelProviderManager {
        do {
            return try await ensureManager(configJSON: configJSON, ipcSecret: ipcSecret, settings: settings)
        } catch let err as NEVPNError where err.code == .configurationStale {
            manager = nil
            return try await ensureManager(configJSON: configJSON, ipcSecret: ipcSecret, settings: settings)
        }
    }

    private func ensureManager(
        configJSON: String,
        ipcSecret: String?,
        settings: VPNSettings
    ) async throws -> NETunnelProviderManager {
        let isFreshInstall = (manager == nil)
        let target: NETunnelProviderManager
        if let existing = manager {
            target = existing
            try? await target.loadFromPreferences()
        } else {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            target = findMatchingManager(in: managers) ?? NETunnelProviderManager()
        }

        let proto = (target.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = store.tunnelBundleIdentifier
        proto.serverAddress = "XenZVPN"
        proto.disconnectOnSleep = false
        proto.excludeLocalNetworks = settings.bypassLAN
        proto.includeAllNetworks = settings.killSwitchEnabled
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
        if let ipcSecret {
            providerConfig["ipcSecret"] = ipcSecret
        } else {
            providerConfig.removeValue(forKey: "ipcSecret")
        }
        proto.providerConfiguration = providerConfig

        target.protocolConfiguration = proto
        target.localizedDescription = "XenZVPN"
        target.isEnabled = true
        target.isOnDemandEnabled = settings.onDemandEnabled
        target.onDemandRules = buildOnDemandRules(settings: settings)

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
        // Tier 1: Race rich GeoIP endpoints first for Country + ISP metadata.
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
        return ExternalIPInfo(ip: ip, country: country, isp: isp, isError: false, checkedAt: Date())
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
        return ExternalIPInfo(ip: ip, country: country, isp: isp, isError: false, checkedAt: Date())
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
        let loc = fields["loc"].flatMap { $0.isEmpty ? nil : $0 } ?? "Verified"
        let colo = fields["colo"].flatMap { $0.isEmpty ? nil : $0 }
        let isp = colo.map { "Cloudflare Edge (\($0))" } ?? "Cloudflare Edge"
        return ExternalIPInfo(ip: ip, country: loc, isp: isp, isError: false, checkedAt: Date())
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
