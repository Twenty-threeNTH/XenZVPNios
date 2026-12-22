import Combine
import Foundation
import Libbox
import NetworkExtension
import WidgetKit
import XenZCore

struct ExternalIPInfo: Sendable {
    let ip: String
    let country: String
    let isp: String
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
    @Published private(set) var hasInstalledProfile = false
    @Published private(set) var ipInfo: ExternalIPInfo?
    @Published private(set) var isCheckingIP = false

    private let store = SharedContainerStore.shared
    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var previousStatus: NEVPNStatus = .disconnected
    private var userInitiatedStop = false
    private var watchdogTask: Task<Void, Never>?
    private var failoverTask: Task<Void, Never>?
    private var consecutiveFailures = 0
    private var loadedSubscriptionID: UUID?
    private var loadedNodeTagMap: [UUID: String] = [:]

    init() {
        Task {
            await loadManager()
        }
    }

    deinit {
        watchdogTask?.cancel()
        failoverTask?.cancel()
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
    }

    var isConnected: Bool {
        status == .connected
    }

    var isTransitioning: Bool {
        status == .connecting || status == .disconnecting || status == .reasserting
    }

    var statusText: String {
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
                    let appState = store.loadAppState()
                    let activeSub = appState.activeSubscriptionID.flatMap { id in
                        appState.subscriptions.first(where: { $0.id == id })
                    } ?? appState.subscriptions.first
                    let activeNodes = (activeSub?.nodes.isEmpty == false)
                        ? activeSub!.nodes
                        : appState.subscriptions.flatMap(\.nodes)
                    loadedSubscriptionID = activeSub?.id
                    loadedNodeTagMap = SingBoxConfigGenerator.outboundTagMap(for: activeNodes)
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
        if let activeSubscription, activeSubscription.useRawConfig, let raw = activeSubscription.rawSingBoxConfig, !raw.isEmpty {
            return try SingBoxConfigGenerator.normalizeRawSingBoxConfig(raw, settings: settings)
        }
        return try SingBoxConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: activeNodeID,
            settings: settings,
            preResolvedHosts: preResolvedHosts
        )
    }

    func validateConfigAsync(_ json: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            var error: NSError?
            let ok = LibboxCheckConfig(json, &error)
            if !ok || error != nil {
                throw NSError(domain: "XenZVPNConfig", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: error?.localizedDescription ?? "Configuration validation failed.",
                ])
            }
        }.value
    }

    func connect(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) async {
        guard !isBusy else { return }
        isBusy = true
        userInitiatedStop = false
        lastError = nil
        lastDisconnectDetail = nil
        ipInfo = nil
        store.clearLastTunnelError()
        defer {
            isBusy = false
            stageText = nil
        }

        do {
            stageText = "Resolving server…"
            let preResolvedHosts = await preResolveNodes(nodes: nodes, activeNodeID: activeNodeID, settings: settings)

            stageText = "Generating config…"
            let configJSON = try generateConfig(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings,
                preResolvedHosts: preResolvedHosts
            )

            stageText = "Validating config…"
            try await validateConfigAsync(configJSON)
            try? store.saveActiveConfig(configJSON)
            activeConfigJSON = configJSON
            loadedSubscriptionID = activeSubscription?.id
            loadedNodeTagMap = SingBoxConfigGenerator.outboundTagMap(for: nodes)

            stageText = "Configuring iOS VPN profile…"
            let sessionSecret: String?
            if store.usesLoopbackIPC {
                let freshSecret = SharedContainerStore.generateRandomSecret()
                store.saveIPCSecret(freshSecret)
                let setupOptions = LibboxSetupOptions()
                setupOptions.basePath = store.baseDirectory.path
                setupOptions.workingPath = store.workingDirectory.path
                setupOptions.tempPath = store.tempDirectory.path
                setupOptions.logMaxLines = 300
                setupOptions.crashReportSource = "app"
                setupOptions.commandServerListenPort = SharedContainerStore.loopbackCommandPort
                setupOptions.commandServerSecret = freshSecret
                var setupErr: NSError?
                LibboxSetup(setupOptions, &setupErr)
                sessionSecret = freshSecret
            } else {
                sessionSecret = nil
            }

            let tunnelManager = try await ensureManagerWithRetry(configJSON: configJSON, ipcSecret: sessionSecret, settings: settings)

            stageText = "Starting tunnel…"
            var options: [String: NSObject] = [
                "configContent": configJSON as NSString,
            ]
            if let sessionSecret {
                options["ipcSecret"] = sessionSecret as NSString
            }
            try tunnelManager.connection.startVPNTunnel(options: options)
            startWatchdog()
        } catch {
            lastError = describeError(error, context: "Could not start VPN")
            lastDisconnectDetail = lastError
        }
    }

    func disconnect() {
        userInitiatedStop = true
        watchdogTask?.cancel()
        watchdogTask = nil
        stopFailoverMonitor()
        lastError = nil
        stageText = nil
        ipInfo = nil
        manager?.connection.stopVPNTunnel()
    }

    @discardableResult
    func hotReload(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) async -> Bool {
        guard status == .connected, let session = manager?.connection as? NETunnelProviderSession else {
            return false
        }
        do {
            let preResolvedHosts = await preResolveNodes(nodes: nodes, activeNodeID: activeNodeID, settings: settings)
            let configJSON = try generateConfig(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings,
                preResolvedHosts: preResolvedHosts
            )
            try await validateConfigAsync(configJSON)

            guard let data = configJSON.data(using: .utf8) else { return false }
            try await Self.sendProviderMessageWithTimeout(session: session, data: data, timeoutSeconds: 12)
            try? store.saveActiveConfig(configJSON)
            activeConfigJSON = configJSON
            loadedSubscriptionID = activeSubscription?.id
            loadedNodeTagMap = SingBoxConfigGenerator.outboundTagMap(for: nodes)
            ipInfo = nil
            return true
        } catch {
            lastError = "Reload failed: \(error.localizedDescription)"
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

    /// Switches outbound in-place via Libbox without dropping active connections when possible;
    /// falls back to hotReload when changing subscriptions or using raw sing-box JSON.
    func switchNodeOrReload(
        targetNode: VPNNode?,
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings,
        commandClient: TunnelCommandClient,
        quotaSummary: String? = nil
    ) async {
        guard status == .connected else { return }
        if activeSubscription?.useRawConfig != true,
           loadedSubscriptionID == activeSubscription?.id
        {
            let tagMap = loadedNodeTagMap.isEmpty ? SingBoxConfigGenerator.outboundTagMap(for: nodes) : loadedNodeTagMap
            let desiredTag: String? = settings.autoSelectFastest
                ? "auto"
                : targetNode.flatMap { tagMap[$0.id] }
            if let desiredTag {
                let switched = await commandClient.selectOutbound(groupTag: "proxy", outboundTag: desiredTag)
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
                    return
                }
            }
        }
        await hotReload(
            nodes: nodes,
            activeNodeID: activeNodeID,
            activeSubscription: activeSubscription,
            settings: settings
        )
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
        nodesProvider: @escaping () -> [VPNNode],
        activeNodeIDProvider: @escaping () -> UUID?,
        settingsProvider: @escaping () -> VPNSettings,
        onFailover: @escaping (UUID, String, String) -> Void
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
                      !settings.autoSelectFastest,
                      nodes.count >= 2,
                      let activeID = activeNodeIDProvider(),
                      let activeNode = nodes.first(where: { $0.id == activeID })
                else {
                    self.consecutiveFailures = 0
                    continue
                }

                let tagMap = self.loadedNodeTagMap.isEmpty ? SingBoxConfigGenerator.outboundTagMap(for: nodes) : self.loadedNodeTagMap
                guard let activeTag = tagMap[activeID] else { continue }

                let probeURL = SingBoxConfigGenerator.validatedHTTPURL(settings.urlTestURL)
                let isHealthy = await Self.probeActiveTunnel(urlString: probeURL)
                guard !Task.isCancelled, self.status == .connected else { break }

                if isHealthy {
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    continue
                }

                self.consecutiveFailures += 1
                guard self.consecutiveFailures >= max(1, settings.failoverThreshold) else { continue }

                let delays = await commandClient.runURLTest(groupTag: "auto")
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
                    await SubscriptionAlertService.shared.notifyFailover(from: activeNode.name, to: replacement.name)
                }
            }
        }
    }

    private static func probeActiveTunnel(urlString: String) async -> Bool {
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

    func updateOnDemand(settings: VPNSettings) async {
        if manager == nil {
            await loadManager()
        }
        guard let manager else { return }
        do {
            try await manager.loadFromPreferences()
            if let proto = manager.protocolConfiguration as? NETunnelProviderProtocol {
                proto.includeAllNetworks = settings.killSwitchEnabled
                proto.excludeLocalNetworks = settings.bypassLAN
                manager.protocolConfiguration = proto
            }
            manager.isOnDemandEnabled = settings.onDemandEnabled
            manager.onDemandRules = buildOnDemandRules(settings: settings)
            try await manager.saveToPreferences()
        } catch {
            lastError = describeError(error, context: "Failed to update On-Demand setting")
        }
    }

    func refreshStatus() async {
        guard let manager else {
            await loadManager()
            return
        }
        try? await manager.loadFromPreferences()
        let liveStatus = manager.connection.status
        previousStatus = liveStatus
        status = liveStatus
        connectedDate = manager.connection.connectedDate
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
            existing.connection.stopVPNTunnel()
            try await existing.removeFromPreferences()
            manager = nil
            hasInstalledProfile = false
            status = .disconnected
            connectedDate = nil
            lastError = nil
            lastDisconnectDetail = nil
        } catch {
            lastError = describeError(error, context: "Failed to remove VPN profile")
        }
    }

    func checkExternalIP() async {
        guard !isCheckingIP else { return }
        isCheckingIP = true
        defer { isCheckingIP = false }

        if let info = await fetchGeoIP(from: "https://api.ip.sb/geoip") {
            ipInfo = info
            return
        }
        if let info = await fetchGeoIP(from: "https://ipwho.is/") {
            ipInfo = info
            return
        }
        ipInfo = ExternalIPInfo(ip: "Unavailable", country: "Check connection", isp: "-")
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

        let maxHosts = 24
        var uniqueHosts: [String] = []
        for node in orderedTargets {
            if uniqueHosts.count >= maxHosts { break }
            let trimmed = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
            let key = trimmed.lowercased()
            guard !key.isEmpty,
                  SingBoxConfigGenerator.extractEmbeddedIP(from: key) == nil,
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
                        let addrs = await LatencyTester.resolveHost(host, ipv4Only: ipv4Only, timeout: 1.5)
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
                        let addrs = await LatencyTester.resolveHost(nextHost, ipv4Only: ipv4Only, timeout: 1.5)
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
            proto.excludeAPNs = true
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
            Task { @MainActor [weak self] in
                guard let self else { return }
                let oldStatus = self.previousStatus
                let newStatus = connection.status
                self.previousStatus = newStatus
                self.status = newStatus
                self.connectedDate = connection.connectedDate

                if newStatus == .connected {
                    self.watchdogTask?.cancel()
                    self.watchdogTask = nil
                    self.lastError = nil
                    self.stageText = nil
                } else if newStatus == .disconnected || newStatus == .invalid {
                    self.watchdogTask?.cancel()
                    self.watchdogTask = nil
                    self.stopFailoverMonitor()
                    if !self.userInitiatedStop,
                       (oldStatus == .connecting || oldStatus == .reasserting || oldStatus == .connected)
                    {
                        await self.captureDisconnectError(from: connection)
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

    private func fetchGeoIP(from urlString: String) async -> ExternalIPInfo? {
        guard let url = URL(string: urlString) else { return nil }
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 8
        config.timeoutIntervalForResource = 10
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 8)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        guard let (data, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            return nil
        }

        let ip = (json["ip"] as? String) ?? "Unknown"
        let country = (json["country"] as? String) ?? (json["country_code"] as? String) ?? "Unknown"
        let isp = (json["isp"] as? String)
            ?? (json["organization"] as? String)
            ?? ((json["connection"] as? [String: Any])?["isp"] as? String)
            ?? "-"
        return ExternalIPInfo(ip: ip, country: country, isp: isp)
    }
}
