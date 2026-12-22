import Foundation
import Libbox
import XenZCore

private final class SubscriptionSessionDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _: URLSession,
        task _: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        // Block HTTPS -> HTTP downgrade redirects
        if let fromScheme = response.url?.scheme?.lowercased(),
           let toScheme = request.url?.scheme?.lowercased(),
           fromScheme == "https",
           toScheme == "http"
        {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }
}

@MainActor
final class SubscriptionService: ObservableObject {
    private static let maxPayloadBytes = 10 * 1024 * 1024 // 10 MB hard safety cap

    @Published var subscriptions: [SubscriptionProfile] = [] {
        didSet { recomputeActiveTagMap() }
    }
    @Published var activeSubscriptionID: UUID? {
        didSet { recomputeActiveTagMap() }
    }
    @Published var activeNodeID: UUID?
    @Published var settings: VPNSettings = VPNSettings()
    @Published var isRefreshing = false
    @Published var isTestingLatency = false
    @Published var toastMessage: String?
    @Published var pendingBackupImportData: Data?
    private(set) var activeOutboundTagMap: [UUID: String] = [:]

    private let store = SharedContainerStore.shared
    private let session: URLSession
    private let sessionDelegate = SubscriptionSessionDelegate()
    private let persistenceQueue = DispatchQueue(label: "com.xenzvpn.ios.persistence", qos: .utility)
    private var toastTask: Task<Void, Never>?
    private var debouncedSaveTask: Task<Void, Never>?

    init() {
        let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.4.3"
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 35
        config.httpAdditionalHeaders = [
            "User-Agent": "XenZVPN/\(appVersion) (iOS; sing-box \(LibboxVersion()))",
        ]
        session = URLSession(configuration: config, delegate: sessionDelegate, delegateQueue: nil)
        load()
    }

    var allNodes: [VPNNode] {
        subscriptions.flatMap(\.nodes)
    }

    var activeSubscription: SubscriptionProfile? {
        guard let activeSubscriptionID else {
            return subscriptions.first
        }
        return subscriptions.first(where: { $0.id == activeSubscriptionID }) ?? subscriptions.first
    }

    var activeNode: VPNNode? {
        guard let activeNodeID else { return allNodes.first }
        return allNodes.first(where: { $0.id == activeNodeID }) ?? allNodes.first
    }

    var activeNodesForConfig: [VPNNode] {
        if let sub = activeSubscription, !sub.nodes.isEmpty {
            return sub.nodes
        }
        return allNodes
    }

    private func recomputeActiveTagMap() {
        activeOutboundTagMap = SingBoxConfigGenerator.outboundTagMap(for: activeNodesForConfig)
    }

    func load() {
        let state = store.loadAppState()
        subscriptions = state.subscriptions
        settings = state.settings
        activeSubscriptionID = state.activeSubscriptionID
        activeNodeID = state.activeNodeID
        normalizeSelection()
    }

    func save() {
        debouncedSaveTask?.cancel()
        debouncedSaveTask = nil
        let snapshot = PersistedAppState(
            subscriptions: subscriptions,
            activeNodeID: activeNodeID,
            activeSubscriptionID: activeSubscriptionID,
            settings: settings
        )
        let storeRef = store
        persistenceQueue.async {
            try? storeRef.saveAppState(snapshot)
        }
    }

    func scheduleDebouncedSave() {
        debouncedSaveTask?.cancel()
        debouncedSaveTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 350_000_000)
            guard !Task.isCancelled else { return }
            self?.debouncedSaveTask = nil
            self?.save()
        }
    }

    func updateSettings(_ update: (inout VPNSettings) -> Void) {
        update(&settings)
        save()
    }

    func updateSettingsDebounced(_ update: (inout VPNSettings) -> Void) {
        update(&settings)
        scheduleDebouncedSave()
    }

    func selectNode(_ node: VPNNode) {
        activeNodeID = node.id
        if let subID = node.subscriptionID {
            activeSubscriptionID = subID
        } else if let owner = subscriptions.first(where: { $0.nodes.contains(where: { $0.id == node.id }) }) {
            activeSubscriptionID = owner.id
        }
        settings.autoSelectFastest = false
        save()
    }

    func selectSubscription(_ subscription: SubscriptionProfile) {
        activeSubscriptionID = subscription.id
        if let first = subscription.nodes.first {
            activeNodeID = first.id
        }
        save()
    }

    func addRemoteSubscription(urlString: String, customName: String?) async throws {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = validateSubscriptionURL(trimmed, allowLocalHost: true) else {
            throw NSError(domain: "SubscriptionService", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Please enter a valid http:// or https:// subscription URL.",
            ])
        }

        isRefreshing = true
        defer { isRefreshing = false }

        let (data, response) = try await session.data(from: url)
        guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            let code = (response as? HTTPURLResponse)?.statusCode ?? -1
            throw NSError(domain: "SubscriptionService", code: code, userInfo: [
                NSLocalizedDescriptionKey: "Subscription server returned HTTP \(code).",
            ])
        }
        guard data.count <= Self.maxPayloadBytes else {
            throw NSError(domain: "SubscriptionService", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Subscription payload exceeds the 10 MB safety limit.",
            ])
        }
        guard let payload = String(data: data, encoding: .utf8), !payload.isEmpty else {
            throw NSError(domain: "SubscriptionService", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Received an empty or non-UTF8 response from the subscription URL.",
            ])
        }

        let headers = SubscriptionHeaderParser.parse(headers: http.allHeaderFields)
        let subID = UUID()
        let fallbackName = customName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
            ?? headers.title
            ?? url.host
            ?? "Subscription"
        let parsed = try await Task.detached(priority: .userInitiated) {
            try SubscriptionParser.parse(rawPayload: payload, fallbackName: fallbackName, subscriptionID: subID)
        }.value

        let profile = SubscriptionProfile(
            id: subID,
            name: customName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty ?? headers.title ?? fallbackName,
            url: trimmed,
            autoUpdateIntervalHours: headers.updateIntervalHours ?? 24,
            lastUpdated: Date(),
            userInfo: headers.userInfo,
            nodes: parsed.nodes,
            rawSingBoxConfig: parsed.rawSingBoxConfig,
            useRawConfig: false,
            webPageURL: headers.webPageURL,
            supportURL: headers.supportURL
        )

        subscriptions.insert(profile, at: 0)
        activeSubscriptionID = profile.id
        activeNodeID = profile.nodes.first?.id
        save()
        showToast("Added \"\(profile.name)\" (\(profile.nodes.count) nodes)")
    }

    func refreshSubscription(_ profileID: UUID) async {
        guard let initialIdx = subscriptions.firstIndex(where: { $0.id == profileID }),
              let urlString = subscriptions[initialIdx].url,
              let url = validateSubscriptionURL(urlString, allowLocalHost: true)
        else {
            return
        }
        let fallbackName = subscriptions[initialIdx].name

        isRefreshing = true
        defer { isRefreshing = false }

        do {
            let (data, response) = try await session.data(from: url)
            guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
                let code = (response as? HTTPURLResponse)?.statusCode ?? -1
                throw NSError(domain: "SubscriptionService", code: code, userInfo: [
                    NSLocalizedDescriptionKey: "HTTP \(code)",
                ])
            }
            guard data.count <= Self.maxPayloadBytes else {
                throw NSError(domain: "SubscriptionService", code: 413, userInfo: [
                    NSLocalizedDescriptionKey: "Payload exceeds 10 MB limit",
                ])
            }
            guard let payload = String(data: data, encoding: .utf8) else {
                throw NSError(domain: "SubscriptionService", code: 2, userInfo: [
                    NSLocalizedDescriptionKey: "Invalid UTF-8 response",
                ])
            }

            let headers = SubscriptionHeaderParser.parse(headers: http.allHeaderFields)
            let parsed = try await Task.detached(priority: .userInitiated) {
                try SubscriptionParser.parse(
                    rawPayload: payload,
                    fallbackName: fallbackName,
                    subscriptionID: profileID
                )
            }.value

            // Re-resolve index after await so concurrent add/delete never causes stale index crashes
            guard let idx = subscriptions.firstIndex(where: { $0.id == profileID }) else { return }

            // Preserve previous latency safely even when duplicate server:port:name nodes exist
            let previousLatencies = Dictionary(
                subscriptions[idx].nodes.compactMap { node in
                    node.latencyMs.map { ("\(node.server):\(node.port):\(node.name)", $0) }
                },
                uniquingKeysWith: { first, _ in first }
            )
            let updatedNodes = parsed.nodes.map { node -> VPNNode in
                var copy = node
                copy.latencyMs = previousLatencies["\(node.server):\(node.port):\(node.name)"]
                return copy
            }

            let previousActiveKey = activeNode.map { "\($0.server):\($0.port):\($0.name)" }
            subscriptions[idx].nodes = updatedNodes
            subscriptions[idx].rawSingBoxConfig = parsed.rawSingBoxConfig
            subscriptions[idx].lastUpdated = Date()
            subscriptions[idx].lastError = nil
            if let userInfo = headers.userInfo {
                subscriptions[idx].userInfo = userInfo
            }
            if let interval = headers.updateIntervalHours {
                subscriptions[idx].autoUpdateIntervalHours = interval
            }
            if let web = headers.webPageURL {
                subscriptions[idx].webPageURL = web
            }
            if let support = headers.supportURL {
                subscriptions[idx].supportURL = support
            }

            if activeSubscriptionID == profileID {
                if let previousActiveKey,
                   let match = updatedNodes.first(where: { "\($0.server):\($0.port):\($0.name)" == previousActiveKey })
                {
                    activeNodeID = match.id
                } else {
                    activeNodeID = updatedNodes.first?.id
                }
            }
            save()
            showToast("Updated \"\(subscriptions[idx].name)\" (\(updatedNodes.count) nodes)")
            Task {
                await SubscriptionAlertService.shared.evaluateAlerts(
                    subscriptions: subscriptions,
                    enabled: settings.usageAlertsEnabled
                )
            }
        } catch {
            if let idx = subscriptions.firstIndex(where: { $0.id == profileID }) {
                subscriptions[idx].lastError = error.localizedDescription
                save()
            }
            showToast("Refresh failed: \(error.localizedDescription)")
        }
    }

    func refreshAllSubscriptions(onlyDue: Bool = false) async {
        let targetIDs = subscriptions
            .filter { $0.isRemote && (!onlyDue || $0.needsAutoUpdate) }
            .map(\.id)
        for targetID in targetIDs {
            await refreshSubscription(targetID)
        }
    }

    func importPayload(_ payload: String, name: String = "Imported Profile") throws {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.utf8.count <= Self.maxPayloadBytes else {
            throw NSError(domain: "SubscriptionService", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Imported configuration exceeds the 10 MB safety limit.",
            ])
        }
        let subID = UUID()
        let parsed = try SubscriptionParser.parse(rawPayload: trimmed, fallbackName: name, subscriptionID: subID)

        if parsed.nodes.count == 1 && parsed.format == .uriList {
            appendManualNodes(parsed.nodes, groupName: name)
            showToast("Imported \(parsed.nodes[0].name)")
            return
        }

        let profile = SubscriptionProfile(
            id: subID,
            name: name,
            url: nil,
            autoUpdateIntervalHours: nil,
            lastUpdated: Date(),
            userInfo: nil,
            nodes: parsed.nodes,
            rawSingBoxConfig: parsed.rawSingBoxConfig
        )
        subscriptions.insert(profile, at: 0)
        activeSubscriptionID = profile.id
        activeNodeID = profile.nodes.first?.id
        save()
        showToast("Imported \"\(name)\" (\(parsed.nodes.count) nodes)")
    }

    func importFromFile(url: URL) throws {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }
        if let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size > Self.maxPayloadBytes {
            throw NSError(domain: "SubscriptionService", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Configuration file exceeds the 10 MB safety limit.",
            ])
        }
        let data = try Data(contentsOf: url)
        guard data.count <= Self.maxPayloadBytes else {
            throw NSError(domain: "SubscriptionService", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Configuration file exceeds the 10 MB safety limit.",
            ])
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw NSError(domain: "SubscriptionService", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Unable to read file as UTF-8 text.",
            ])
        }
        let name = url.deletingPathExtension().lastPathComponent
        try importPayload(text, name: name.isEmpty ? "Imported File" : name)
    }

    func addManualNode(_ node: VPNNode) {
        appendManualNodes([node], groupName: "Manual Servers")
        showToast("Added \"\(node.name)\"")
    }

    func updateNode(_ updated: VPNNode, in subscriptionID: UUID) {
        guard let sIdx = subscriptions.firstIndex(where: { $0.id == subscriptionID }),
              let nIdx = subscriptions[sIdx].nodes.firstIndex(where: { $0.id == updated.id })
        else {
            return
        }
        var copy = updated
        copy.subscriptionID = subscriptionID
        // Clear originalURI so QR/URI export reflects the edited fields.
        copy.originalURI = nil
        subscriptions[sIdx].nodes[nIdx] = copy
        subscriptions[sIdx].lastUpdated = Date()
        save()
        showToast("Updated \"\(copy.name)\"")
    }

    func duplicateNode(_ node: VPNNode, in subscriptionID: UUID) {
        guard let sIdx = subscriptions.firstIndex(where: { $0.id == subscriptionID }) else { return }
        var copy = node
        copy.id = UUID()
        copy.name = "\(node.name) Copy"
        copy.subscriptionID = subscriptionID
        copy.latencyMs = nil
        copy.originalURI = nil
        if let nIdx = subscriptions[sIdx].nodes.firstIndex(where: { $0.id == node.id }) {
            subscriptions[sIdx].nodes.insert(copy, at: nIdx + 1)
        } else {
            subscriptions[sIdx].nodes.append(copy)
        }
        save()
        showToast("Duplicated \"\(node.name)\"")
    }

    func addCustomRule(_ rule: CustomRoutingRule) {
        let trimmed = rule.value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var normalized = rule
        normalized.value = trimmed
        settings.customRules.removeAll {
            $0.matchType == normalized.matchType &&
                $0.value.caseInsensitiveCompare(normalized.value) == .orderedSame
        }
        settings.customRules.insert(normalized, at: 0)
        save()
        showToast("Rule added: \(normalized.action.displayName) \(normalized.value)")
    }

    func removeCustomRule(_ id: UUID) {
        settings.customRules.removeAll { $0.id == id }
        save()
    }

    func toggleCustomRule(_ id: UUID) {
        guard let idx = settings.customRules.firstIndex(where: { $0.id == id }) else { return }
        settings.customRules[idx].enabled.toggle()
        save()
    }

    func exportEncryptedBackup(password: String) throws -> Data {
        let state = PersistedAppState(
            subscriptions: subscriptions,
            activeNodeID: activeNodeID,
            activeSubscriptionID: activeSubscriptionID,
            settings: settings
        )
        return try BackupCrypto.encrypt(state: state, password: password)
    }

    func importEncryptedBackup(data: Data, password: String) throws {
        let restored = try BackupCrypto.decrypt(data: data, password: password)
        applyRestoredState(restored)
    }

    func applyRestoredState(_ restored: PersistedAppState) {
        subscriptions = restored.subscriptions
        activeSubscriptionID = restored.activeSubscriptionID
        activeNodeID = restored.activeNodeID
        settings = restored.settings
        normalizeSelection()
        save()
        showToast("Restored \(subscriptions.count) profile(s)")
    }

    func iCloudBackupURL() -> URL? {
        guard let root = FileManager.default.url(forUbiquityContainerIdentifier: nil) else {
            return nil
        }
        let dir = root.appendingPathComponent("Documents", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("XenZVPN.xenzbackup")
    }

    func saveBackupToiCloud(password: String) throws -> URL {
        guard let url = iCloudBackupURL() else {
            throw NSError(domain: "SubscriptionService", code: 404, userInfo: [
                NSLocalizedDescriptionKey: "iCloud container is unavailable on this build. Use Export Backup to save directly to iCloud Drive in Files.",
            ])
        }
        let encrypted = try exportEncryptedBackup(password: password)
        try encrypted.write(to: url, options: [.atomic])
        return url
    }

    func deleteSubscription(_ id: UUID) {
        let removedNodeIDs = Set(
            subscriptions.filter { $0.id == id }.flatMap(\.nodes).map(\.id)
        )
        subscriptions.removeAll { $0.id == id }
        clearDanglingDetours(removedIDs: removedNodeIDs)
        normalizeSelection()
        save()
    }

    func deleteNode(_ nodeID: UUID, from subscriptionID: UUID) {
        guard let idx = subscriptions.firstIndex(where: { $0.id == subscriptionID }) else { return }
        subscriptions[idx].nodes.removeAll { $0.id == nodeID }
        clearDanglingDetours(removedIDs: [nodeID])
        if activeNodeID == nodeID {
            activeNodeID = subscriptions[idx].nodes.first?.id ?? allNodes.first?.id
        }
        save()
    }

    private func clearDanglingDetours(removedIDs: Set<UUID>) {
        guard !removedIDs.isEmpty else { return }
        for sIdx in subscriptions.indices {
            for nIdx in subscriptions[sIdx].nodes.indices {
                if let detourID = subscriptions[sIdx].nodes[nIdx].detourNodeID,
                   removedIDs.contains(detourID)
                {
                    subscriptions[sIdx].nodes[nIdx].detourNodeID = nil
                }
            }
        }
    }

    func sortNodesByLatency(in subscriptionID: UUID) {
        guard let idx = subscriptions.firstIndex(where: { $0.id == subscriptionID }) else { return }
        subscriptions[idx].nodes.sort { lhs, rhs in
            let lVal = (lhs.latencyMs ?? -1) > 0 ? (lhs.latencyMs ?? Int.max) : Int.max
            let rVal = (rhs.latencyMs ?? -1) > 0 ? (rhs.latencyMs ?? Int.max) : Int.max
            if lVal != rVal { return lVal < rVal }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
        save()
    }

    func testLatency(
        for subscriptionID: UUID? = nil,
        commandClient: TunnelCommandClient? = nil,
        vpnConnected: Bool = false
    ) async {
        guard !isTestingLatency else { return }
        isTestingLatency = true
        defer { isTestingLatency = false }

        let targetNodes: [VPNNode]
        if let subscriptionID, let sub = subscriptions.first(where: { $0.id == subscriptionID }) {
            targetNodes = sub.nodes
        } else {
            targetNodes = allNodes
        }
        guard !targetNodes.isEmpty else { return }

        // Prefer real in-tunnel sing-box URLTest for the active subscription when connected.
        var usedInTunnelURLTest = false
        if vpnConnected,
           let commandClient,
           let activeSub = activeSubscription,
           !activeSub.useRawConfig,
           (subscriptionID == nil || subscriptionID == activeSub.id)
        {
            let tagMap = activeOutboundTagMap
            let delays = await commandClient.runURLTest(groupTag: "auto")
            if !delays.isEmpty {
                usedInTunnelURLTest = true
                var updated = subscriptions
                for sIdx in updated.indices where updated[sIdx].id == activeSub.id {
                    for nIdx in updated[sIdx].nodes.indices {
                        let nodeID = updated[sIdx].nodes[nIdx].id
                        if let tag = tagMap[nodeID],
                           let ms = delays[tag],
                           ms > 0,
                           ms <= TunnelCommandClient.maxValidDelayMs
                        {
                            updated[sIdx].nodes[nIdx].latencyMs = ms
                        } else {
                            updated[sIdx].nodes[nIdx].latencyMs = -1
                        }
                    }
                }
                subscriptions = updated
                save()
                if subscriptionID == activeSub.id {
                    return
                }
            }
        }

        let probeNodes: [VPNNode]
        if usedInTunnelURLTest, let activeSub = activeSubscription, subscriptionID == nil {
            let activeNodeIDs = Set(activeSub.nodes.map(\.id))
            probeNodes = targetNodes.filter { !activeNodeIDs.contains($0.id) }
        } else {
            probeNodes = targetNodes
        }
        guard !probeNodes.isEmpty else { return }

        if vpnConnected && settings.killSwitchEnabled {
            showToast(
                usedInTunnelURLTest
                    ? "Tested active profile (Kill Switch blocks direct probes for other profiles)"
                    : "Disconnect or disable Kill Switch to test inactive profiles."
            )
            return
        }

        let (results, probedIDs) = await LatencyTester.measureAll(
            nodes: probeNodes,
            ipv4Only: !settings.enableIPv6,
            bypassVPN: true
        )
        guard !probedIDs.isEmpty else { return }
        if vpnConnected && results.isEmpty {
            showToast(
                usedInTunnelURLTest
                    ? "Tested active profile via tunnel (switch profile to URLTest others)"
                    : "Switch to this profile or disconnect VPN to test latency"
            )
            return
        }
        var updated = subscriptions
        for sIdx in updated.indices {
            if let subscriptionID, updated[sIdx].id != subscriptionID { continue }
            for nIdx in updated[sIdx].nodes.indices {
                let id = updated[sIdx].nodes[nIdx].id
                guard probedIDs.contains(id) else { continue }
                updated[sIdx].nodes[nIdx].latencyMs = results[id] ?? -1
            }
        }
        subscriptions = updated
        save()
    }

    @discardableResult
    func selectFastestNode(in subscriptionID: UUID? = nil) -> VPNNode? {
        let candidates: [VPNNode]
        if let subscriptionID, let sub = subscriptions.first(where: { $0.id == subscriptionID }) {
            candidates = sub.nodes
        } else {
            candidates = allNodes
        }
        let reachable = candidates.filter { ($0.latencyMs ?? -1) > 0 }
        guard let fastest = reachable.min(by: { ($0.latencyMs ?? .max) < ($1.latencyMs ?? .max) }) else {
            return nil
        }
        selectNode(fastest)
        showToast("Fastest: \(fastest.name) (\(fastest.latencyMs ?? 0) ms)")
        return fastest
    }

    func handleDeepLink(_ url: URL) async {
        let scheme = url.scheme?.lowercased() ?? ""
        if url.isFileURL {
            do {
                try importFromFile(url: url)
            } catch {
                showToast("Import failed: \(error.localizedDescription)")
            }
            return
        }

        if scheme == "xenzvpn" || scheme == "sing-box" {
            let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
            if let subURL = comps?.queryItems?.first(where: { $0.name.lowercased() == "url" })?.value {
                // Guard deep-link imports against SSRF to loopback / link-local hosts
                guard validateSubscriptionURL(subURL, allowLocalHost: false) != nil else {
                    showToast("Blocked unsafe subscription link")
                    return
                }
                let name = comps?.queryItems?.first(where: { $0.name.lowercased() == "name" })?.value
                do {
                    try await addRemoteSubscription(urlString: subURL, customName: name)
                } catch {
                    showToast("Subscription import failed: \(error.localizedDescription)")
                }
            }
        }
    }

    private func validateSubscriptionURL(_ raw: String, allowLocalHost: Bool) -> URL? {
        guard let url = URL(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = url.host?.lowercased(),
              !host.isEmpty
        else {
            return nil
        }

        if !allowLocalHost {
            if host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "0.0.0.0"
                || host.hasPrefix("169.254.") || host.hasPrefix("fe80:")
            {
                return nil
            }
        }
        return url
    }

    private func appendManualNodes(_ nodes: [VPNNode], groupName: String) {
        if let idx = subscriptions.firstIndex(where: { !$0.isRemote && $0.name == groupName }) {
            let subID = subscriptions[idx].id
            let tagged = nodes.map { node -> VPNNode in
                var copy = node
                copy.subscriptionID = subID
                return copy
            }
            subscriptions[idx].nodes.append(contentsOf: tagged)
            subscriptions[idx].lastUpdated = Date()
            activeSubscriptionID = subID
            activeNodeID = tagged.first?.id
        } else {
            let subID = UUID()
            let tagged = nodes.map { node -> VPNNode in
                var copy = node
                copy.subscriptionID = subID
                return copy
            }
            let profile = SubscriptionProfile(
                id: subID,
                name: groupName,
                url: nil,
                autoUpdateIntervalHours: nil,
                lastUpdated: Date(),
                nodes: tagged
            )
            subscriptions.insert(profile, at: 0)
            activeSubscriptionID = subID
            activeNodeID = tagged.first?.id
        }
        save()
    }

    private func normalizeSelection() {
        if let activeSubscriptionID, !subscriptions.contains(where: { $0.id == activeSubscriptionID }) {
            self.activeSubscriptionID = subscriptions.first?.id
        } else if activeSubscriptionID == nil {
            activeSubscriptionID = subscriptions.first?.id
        }

        if let activeNodeID, !allNodes.contains(where: { $0.id == activeNodeID }) {
            self.activeNodeID = allNodes.first?.id
        } else if activeNodeID == nil {
            activeNodeID = allNodes.first?.id
        }
    }

    func showToast(_ message: String) {
        toastTask?.cancel()
        toastMessage = message
        toastTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard !Task.isCancelled else { return }
            if self?.toastMessage == message {
                self?.toastMessage = nil
            }
        }
    }
}

private extension String {
    var nonEmpty: String? {
        isEmpty ? nil : self
    }
}
