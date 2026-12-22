import Combine
import Foundation
import Libbox
import NetworkExtension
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

    init() {
        Task {
            await loadManager()
        }
    }

    deinit {
        watchdogTask?.cancel()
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
        lastError = nil
        stageText = nil
        ipInfo = nil
        manager?.connection.stopVPNTunnel()
    }

    func hotReload(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) async {
        guard status == .connected, let session = manager?.connection as? NETunnelProviderSession else {
            return
        }
        do {
            let preResolved = await preResolveNodes(nodes: nodes, activeNodeID: activeNodeID, settings: settings)
            let configJSON = try generateConfig(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings,
                preResolvedHosts: preResolved
            )
            try await validateConfigAsync(configJSON)
            try? store.saveActiveConfig(configJSON)
            activeConfigJSON = configJSON
            ipInfo = nil

            guard let data = configJSON.data(using: .utf8) else { return }
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                do {
                    try session.sendProviderMessage(data) { response in
                        if let response, !response.isEmpty, let errText = String(data: response, encoding: .utf8) {
                            continuation.resume(throwing: NSError(domain: "XenZVPNReload", code: 1, userInfo: [
                                NSLocalizedDescriptionKey: errText,
                            ]))
                        } else {
                            continuation.resume()
                        }
                    }
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        } catch {
            lastError = "Reload failed: \(error.localizedDescription)"
        }
    }

    /// Builds On-Demand rules: trusted SSIDs disconnect, Wi-Fi / cellular connect, everything else ignored.
    static func onDemandRules(for settings: VPNSettings) -> [NEOnDemandRule] {
        var rules: [NEOnDemandRule] = []
        let ssids = settings.trustedSSIDs.filter { !$0.isEmpty }
        if !ssids.isEmpty {
            let trusted = NEOnDemandRuleDisconnect()
            trusted.interfaceTypeMatch = .wiFi
            trusted.ssidMatch = ssids
            rules.append(trusted)
        }
        let probe = URL(string: "http://captive.apple.com")
        if settings.onDemandWiFi {
            let wifi = NEOnDemandRuleConnect()
            wifi.interfaceTypeMatch = .wiFi
            wifi.probeURL = probe
            rules.append(wifi)
        }
        if settings.onDemandCellular {
            let cell = NEOnDemandRuleConnect()
            cell.interfaceTypeMatch = .cellular
            cell.probeURL = probe
            rules.append(cell)
        }
        rules.append(NEOnDemandRuleIgnore())
        return rules
    }

    func updateOnDemand(enabled: Bool, settings: VPNSettings) async {
        guard let manager else { return }
        do {
            try await manager.loadFromPreferences()
            manager.isOnDemandEnabled = enabled
            if enabled {
                manager.onDemandRules = Self.onDemandRules(for: settings)
            } else {
                manager.onDemandRules = nil
            }
            try await manager.saveToPreferences()
        } catch {
            lastError = describeError(error, context: "Failed to update On-Demand setting")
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
        let targets: [VPNNode]
        if settings.autoSelectFastest {
            targets = Array(nodes.prefix(5))
        } else if let activeNodeID, let match = nodes.first(where: { $0.id == activeNodeID }) {
            targets = [match]
        } else if let first = nodes.first {
            targets = [first]
        } else {
            return [:]
        }

        var uniqueHosts: [String] = []
        for node in targets {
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
        return await withTaskGroup(of: (String, [String]).self) { group in
            for host in uniqueHosts {
                group.addTask {
                    let addrs = await LatencyTester.resolveHost(host, ipv4Only: ipv4Only, timeout: 1.8)
                    return (host, addrs)
                }
            }
            var map: [String: [String]] = [:]
            for await (host, addrs) in group {
                if !addrs.isEmpty {
                    map[host] = addrs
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
        if settings.onDemandEnabled {
            target.onDemandRules = Self.onDemandRules(for: settings)
        } else {
            target.onDemandRules = nil
        }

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
