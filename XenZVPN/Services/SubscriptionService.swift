import Foundation
import LibXray
import Security
import XenZCore

public enum ImportSource: String, Sendable {
    case deepLink
    case qrCode
    case clipboard
    case manualURL
    case manualText
    case file
}

private final class FetchRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let allowLocalHost: Bool
    private let lock = NSLock()
    private var storedPermanentRedirectURL: String?
    private var storedSecurityBlockReason: String?

    init(allowLocalHost: Bool) {
        self.allowLocalHost = allowLocalHost
    }

    var permanentRedirectURL: String? {
        lock.lock()
        defer { lock.unlock() }
        return storedPermanentRedirectURL
    }

    var securityBlockReason: String? {
        lock.lock()
        defer { lock.unlock() }
        return storedSecurityBlockReason
    }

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
            lock.lock()
            storedSecurityBlockReason = "Blocked insecure HTTPS → HTTP redirect."
            lock.unlock()
            completionHandler(nil)
            return
        }

        if let nextURL = request.url {
            if !allowLocalHost && UniversalLinkResolver.isBlockedLocalHost(nextURL) {
                lock.lock()
                storedSecurityBlockReason = "Blocked redirect to unsafe local/loopback address."
                lock.unlock()
                completionHandler(nil)
                return
            }

            if response.statusCode == 301 || response.statusCode == 308 {
                let scheme = nextURL.scheme?.lowercased()
                if scheme == "https" || scheme == "http" {
                    lock.lock()
                    storedPermanentRedirectURL = nextURL.absoluteString
                    lock.unlock()
                }
            }
        }

        completionHandler(request)
    }
}

private final class SubscriptionSessionDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _: URLSession,
        task _: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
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

private struct SubscriptionFetchOutcome {
    let payload: String
    let parsed: ImportResult
    let metadata: SubscriptionHeaderMetadata
    let permanentRedirectURL: String?
}

private struct SubscriptionFetchAttemptError: Error, LocalizedError {
    let message: String
    let discoveredFallbackURL: String?

    var errorDescription: String? { message }
}

@MainActor
final class SubscriptionService: ObservableObject {
    private static let maxPayloadBytes = 10 * 1024 * 1024 // 10 MB hard safety cap
    nonisolated private static let maxGeoAssetBytes = 25 * 1024 * 1024 // 25 MB hard safety cap per .dat file
    nonisolated private static let minGeoAssetBytes = 64 * 1024 // Reject tiny HTML/error pages
    private static let hwidKeychainService = "com.xenzvpn.ios.hwid"
    private static let hwidKeychainAccount = "device_hwid_v1"
    private static let fallbackURLDefaultsPrefix = "xenz.sub.fallback."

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
    @Published private(set) var isDownloadingGeoAssets = false
    @Published private(set) var geoAssetsUpdatedAt: Date?
    @Published var toastMessage: String?
    @Published var pendingBackupImportData: Data?
    private(set) var activeOutboundTagMap: [UUID: String] = [:]

    private let store = SharedContainerStore.shared
    private let session: URLSession
    private let sessionDelegate = SubscriptionSessionDelegate()
    private let persistenceQueue = DispatchQueue(label: "com.xenzvpn.ios.persistence", qos: .utility)
    private let appVersion: String
    private var toastTask: Task<Void, Never>?
    private var debouncedSaveTask: Task<Void, Never>?

    init() {
        let resolvedVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "2.0.0"
        self.appVersion = resolvedVersion
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 35
        config.httpAdditionalHeaders = [
            "User-Agent": "XenZVPN/\(resolvedVersion) (iOS; Xray \(Self.xrayCoreVersionString()))",
        ]
        session = URLSession(configuration: config, delegate: sessionDelegate, delegateQueue: nil)
        load()
    }

    nonisolated private static func xrayCoreVersionString() -> String {
        let version = LibXrayVersion().trimmingCharacters(in: .whitespacesAndNewlines)
        return version.isEmpty ? "2.0.0" : version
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
        guard let sub = activeSubscription, !sub.nodes.isEmpty else {
            return allNodes
        }
        var result = sub.nodes
        var includedIDs = Set(result.map(\.id))
        let allByID = Dictionary(allNodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var pendingDetours = result.compactMap(\.detourNodeID)
        while let targetID = pendingDetours.popLast() {
            guard !includedIDs.contains(targetID), let targetNode = allByID[targetID] else {
                continue
            }
            includedIDs.insert(targetID)
            result.append(targetNode)
            if let chainedID = targetNode.detourNodeID {
                pendingDetours.append(chainedID)
            }
        }
        return result
    }

    private func recomputeActiveTagMap() {
        activeOutboundTagMap = XrayConfigGenerator.outboundTagMap(for: activeNodesForConfig)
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

    // MARK: - Universal Import

    func importUniversalInput(_ raw: String, customName: String? = nil, source: ImportSource) async throws {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let err = makeError("Import input is empty.", code: 400)
            showToast(err.localizedDescription)
            throw err
        }

        let target = UniversalLinkResolver.resolve(trimmed, enforceSSRFGuard: source == .deepLink)
        let overrideName = customName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty

        switch target {
        case .remoteSubscription(let urlString, let resolvedName):
            try await addRemoteSubscription(
                urlString: urlString,
                customName: overrideName ?? resolvedName,
                allowLocalHost: source != .deepLink
            )

        case .directPayload(let payload, let resolvedName):
            let name = overrideName ?? resolvedName ?? defaultImportName(for: source)
            try importPayload(payload, name: name)

        case .warpImport(let endpoint, let resolvedName, let detourTag):
            isRefreshing = true
            defer { isRefreshing = false }

            let credentials = try await WARPRegistrationService.shared.loadOrRegisterAccount()
            let parsedEndpoint = WARPRegistrationService.parseEndpoint(endpoint)
            let detourNodeID = resolveDetourNodeID(forTag: detourTag)
            let node = WARPRegistrationService.shared.makeNode(
                from: credentials,
                endpoint: parsedEndpoint.host,
                port: parsedEndpoint.port,
                name: overrideName ?? resolvedName,
                detourNodeID: detourNodeID
            )
            appendManualNodes([node], groupName: "Cloudflare WARP")
            showToast("Added \"\(node.name)\"")

        case .unsupported(let message):
            showToast(message)
            throw makeError(message, code: 422)
        }
    }

    func addRemoteSubscription(
        urlString: String,
        customName: String?,
        allowLocalHost: Bool = true
    ) async throws {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = validateSubscriptionURL(trimmed, allowLocalHost: allowLocalHost) else {
            throw makeError(
                allowLocalHost
                    ? "Please enter a valid http:// or https:// subscription URL."
                    : "Blocked unsafe local/loopback subscription link.",
                code: 1
            )
        }

        isRefreshing = true
        defer { isRefreshing = false }

        let subID = UUID()
        let initialFallbackName = customName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
            ?? url.host
            ?? "Subscription"

        let outcome = try await fetchWithFallback(
            primaryURL: url,
            cachedFallbackURLString: nil,
            fallbackName: initialFallbackName,
            subscriptionID: subID,
            allowLocalHost: allowLocalHost
        )

        let resolvedName = customName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
            ?? outcome.metadata.title
            ?? initialFallbackName
        let persistedURL = outcome.permanentRedirectURL ?? trimmed

        let profile = SubscriptionProfile(
            id: subID,
            name: resolvedName,
            url: persistedURL,
            autoUpdateIntervalHours: outcome.metadata.updateIntervalHours ?? 24,
            lastUpdated: Date(),
            userInfo: outcome.metadata.userInfo,
            nodes: outcome.parsed.nodes,
            rawXrayConfig: outcome.parsed.rawXrayConfig,
            useRawConfig: false,
            webPageURL: outcome.metadata.webPageURL,
            supportURL: outcome.metadata.supportURL
        )

        persistFallbackURL(outcome.metadata.fallbackURL, for: subID)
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
        let cachedFallback = loadFallbackURL(for: profileID)

        isRefreshing = true
        defer { isRefreshing = false }

        do {
            let outcome = try await fetchWithFallback(
                primaryURL: url,
                cachedFallbackURLString: cachedFallback,
                fallbackName: fallbackName,
                subscriptionID: profileID,
                allowLocalHost: true
            )

            // Re-resolve index after await so concurrent add/delete never causes stale index crashes
            guard let idx = subscriptions.firstIndex(where: { $0.id == profileID }) else { return }

            // Preserve previous latency safely even when duplicate server:port:name nodes exist
            let previousLatencies = Dictionary(
                subscriptions[idx].nodes.compactMap { node in
                    node.latencyMs.map { ("\(node.server):\(node.port):\(node.name)", $0) }
                },
                uniquingKeysWith: { first, _ in first }
            )
            let updatedNodes = outcome.parsed.nodes.map { node -> VPNNode in
                var copy = node
                copy.latencyMs = previousLatencies["\(node.server):\(node.port):\(node.name)"]
                return copy
            }

            let previousActiveKey = activeNode.map { "\($0.server):\($0.port):\($0.name)" }
            subscriptions[idx].nodes = updatedNodes
            subscriptions[idx].rawXrayConfig = outcome.parsed.rawXrayConfig
            subscriptions[idx].lastUpdated = Date()
            subscriptions[idx].lastError = nil
            if let permanentRedirect = outcome.permanentRedirectURL {
                subscriptions[idx].url = permanentRedirect
            }
            if let userInfo = outcome.metadata.userInfo {
                subscriptions[idx].userInfo = userInfo
            }
            if let interval = outcome.metadata.updateIntervalHours {
                subscriptions[idx].autoUpdateIntervalHours = interval
            }
            if let web = outcome.metadata.webPageURL {
                subscriptions[idx].webPageURL = web
            }
            if let support = outcome.metadata.supportURL {
                subscriptions[idx].supportURL = support
            }
            persistFallbackURL(outcome.metadata.fallbackURL, for: profileID)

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
            throw makeError("Imported configuration exceeds the 10 MB safety limit.", code: 413)
        }

        let bodyMeta = SubscriptionHeaderParser.parseBodyMetadata(from: trimmed)
        let effectiveName: String = {
            if let metaTitle = bodyMeta.title?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty,
               name == "Imported Profile" || name == "Clipboard Import" || name == "QR Import" || name == "Manual Import"
            {
                return metaTitle
            }
            return name
        }()

        let subID = UUID()
        let parsed = try SubscriptionParser.parse(rawPayload: trimmed, fallbackName: effectiveName, subscriptionID: subID)

        if parsed.nodes.count == 1 && parsed.format == .uriList && bodyMeta.userInfo == nil {
            appendManualNodes(parsed.nodes, groupName: effectiveName)
            showToast("Imported \(parsed.nodes[0].name)")
            return
        }

        let profile = SubscriptionProfile(
            id: subID,
            name: effectiveName,
            url: nil,
            autoUpdateIntervalHours: bodyMeta.updateIntervalHours,
            lastUpdated: Date(),
            userInfo: bodyMeta.userInfo,
            nodes: parsed.nodes,
            rawXrayConfig: parsed.rawXrayConfig,
            webPageURL: bodyMeta.webPageURL,
            supportURL: bodyMeta.supportURL
        )
        persistFallbackURL(bodyMeta.fallbackURL, for: subID)
        subscriptions.insert(profile, at: 0)
        activeSubscriptionID = profile.id
        activeNodeID = profile.nodes.first?.id
        save()
        showToast("Imported \"\(effectiveName)\" (\(parsed.nodes.count) nodes)")
    }

    func importFromFile(url: URL) throws {
        let (text, fallbackName) = try readValidatedImportFile(url: url)
        let resolved = UniversalLinkResolver.resolve(text, enforceSSRFGuard: false)
        switch resolved {
        case .directPayload(let payload, let resolvedName):
            try importPayload(payload, name: resolvedName ?? fallbackName)
        case .unsupported(let message):
            throw makeError(message, code: 422)
        case .remoteSubscription, .warpImport:
            Task { @MainActor [weak self] in
                guard let self else { return }
                do {
                    try await self.importUniversalInput(text, customName: fallbackName, source: .file)
                } catch {
                    self.showToast("Import failed: \(error.localizedDescription)")
                }
            }
        }
    }

    func importFromFileAsync(url: URL) async throws {
        let (text, fallbackName) = try readValidatedImportFile(url: url)
        try await importUniversalInput(text, customName: fallbackName, source: .file)
    }

    private func readValidatedImportFile(url: URL) throws -> (text: String, fallbackName: String) {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }
        if let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size > Self.maxPayloadBytes {
            throw makeError("Configuration file exceeds the 10 MB safety limit.", code: 413)
        }
        let data = try Data(contentsOf: url)
        guard data.count <= Self.maxPayloadBytes else {
            throw makeError("Configuration file exceeds the 10 MB safety limit.", code: 413)
        }
        if UniversalLinkResolver.isEncryptedV2BoxFile(url: url, data: data) {
            throw makeError(
                "Encrypted .v2box backups cannot be decrypted by third-party apps. Export as a standard subscription URL, URI list, or Xray JSON instead.",
                code: 422
            )
        }
        guard let text = String(data: data, encoding: .utf8), !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw makeError("Unable to read file as UTF-8 text.", code: 3)
        }
        let name = url.deletingPathExtension().lastPathComponent
        return (text, name.isEmpty ? "Imported File" : name)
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
            throw makeError(
                "iCloud container is unavailable on this build. Use Export Backup to save directly to iCloud Drive in Files.",
                code: 404
            )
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
        UserDefaults.standard.removeObject(forKey: Self.fallbackURLDefaultsPrefix + id.uuidString)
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

        // Prefer real in-tunnel Xray-core URLTest for the active subscription when connected.
        var usedInTunnelURLTest = false
        if vpnConnected,
           let commandClient,
           let activeSub = activeSubscription,
           !activeSub.useRawConfig,
           (subscriptionID == nil || subscriptionID == activeSub.id)
        {
            let tagMap = activeOutboundTagMap
            let testURL = XrayConfigGenerator.validatedHTTPURL(settings.urlTestURL)
            let delays = await commandClient.runURLTest(groupTag: "auto", url: testURL)
            if !delays.isEmpty {
                usedInTunnelURLTest = true
                var updated = subscriptions
                for sIdx in updated.indices where updated[sIdx].id == activeSub.id {
                    for nIdx in updated[sIdx].nodes.indices {
                        let nodeID = updated[sIdx].nodes[nIdx].id
                        if let tag = tagMap[nodeID], let ms = delays[tag] {
                            if ms > 0 && ms <= TunnelCommandClient.maxValidDelayMs {
                                updated[sIdx].nodes[nIdx].latencyMs = ms
                            } else {
                                updated[sIdx].nodes[nIdx].latencyMs = -1
                            }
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
        let reachable = candidates.filter { $0.isXraySupported && ($0.latencyMs ?? -1) > 0 }
        guard let fastest = reachable.min(by: { ($0.latencyMs ?? .max) < ($1.latencyMs ?? .max) }) else {
            return nil
        }
        selectNode(fastest)
        showToast("Fastest: \(fastest.name) (\(fastest.latencyMs ?? 0) ms)")
        return fastest
    }

    // MARK: - GeoIP / GeoSite Asset Downloader

    @discardableResult
    func downloadGeoAssets() async -> Result<String, Error> {
        guard !isDownloadingGeoAssets else {
            return .failure(makeError("Geo database download is already in progress.", code: 409))
        }
        isDownloadingGeoAssets = true
        defer { isDownloadingGeoAssets = false }

        store.ensureDirectories()
        let geoIPDest = store.geoIPURL
        let geoSiteDest = store.geoSiteURL
        let userAgent = "XenZVPN/\(appVersion) (iOS; Xray \(Self.xrayCoreVersionString()))"

        let geoIPMirrors = [
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
            "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
            "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
        ]
        let geoSiteMirrors = [
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
            "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
            "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
        ]

        do {
            let ipBytes = try await Self.downloadGeoFileAtomically(
                fileName: "geoip.dat",
                mirrors: geoIPMirrors,
                destinationURL: geoIPDest,
                userAgent: userAgent
            )
            let siteBytes = try await Self.downloadGeoFileAtomically(
                fileName: "geosite.dat",
                mirrors: geoSiteMirrors,
                destinationURL: geoSiteDest,
                userAgent: userAgent
            )
            geoAssetsUpdatedAt = Date()
            let ipMB = String(format: "%.1f", Double(ipBytes) / (1024.0 * 1024.0))
            let siteMB = String(format: "%.1f", Double(siteBytes) / (1024.0 * 1024.0))
            let summary = "Updated geoip.dat (\(ipMB) MB) & geosite.dat (\(siteMB) MB)"
            showToast(summary)
            return .success(summary)
        } catch {
            showToast("Geo update failed: \(error.localizedDescription)")
            return .failure(error)
        }
    }

    nonisolated private static func downloadGeoFileAtomically(
        fileName: String,
        mirrors: [String],
        destinationURL: URL,
        userAgent: String
    ) async throws -> Int64 {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 45
        config.timeoutIntervalForResource = 120

        let delegate = SubscriptionSessionDelegate()
        let downloadSession = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { downloadSession.finishTasksAndInvalidate() }

        var lastError: Error = NSError(domain: "GeoAssetDownloader", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Failed to download \(fileName) from all mirrors.",
        ])

        for mirror in mirrors {
            guard let url = URL(string: mirror) else { continue }
            var request = URLRequest(url: url, timeoutInterval: 45)
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            request.setValue(userAgent, forHTTPHeaderField: "User-Agent")

            do {
                let (tempURL, response) = try await downloadSession.download(for: request)
                let fm = FileManager.default
                defer { try? fm.removeItem(at: tempURL) }

                guard let http = response as? HTTPURLResponse else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: 2, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName): invalid HTTP response.",
                    ])
                    continue
                }
                guard (200...299).contains(http.statusCode) else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: http.statusCode, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName): mirror returned HTTP \(http.statusCode).",
                    ])
                    continue
                }

                if response.expectedContentLength > Int64(maxGeoAssetBytes) {
                    lastError = NSError(domain: "GeoAssetDownloader", code: 413, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName) exceeds the 25 MB safety limit.",
                    ])
                    continue
                }

                let attrs = try fm.attributesOfItem(atPath: tempURL.path)
                let byteSize = (attrs[.size] as? NSNumber)?.int64Value ?? 0
                guard byteSize >= Int64(minGeoAssetBytes), byteSize <= Int64(maxGeoAssetBytes) else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: 422, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName) size (\(byteSize) B) is outside valid range.",
                    ])
                    continue
                }

                // Reject HTML error pages mistakenly returned with HTTP 200.
                if let handle = try? FileHandle(forReadingFrom: tempURL) {
                    let prefixData = (try? handle.read(upToCount: 64)) ?? Data()
                    try? handle.close()
                    if let prefixText = String(data: prefixData, encoding: .utf8)?
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased(),
                        prefixText.hasPrefix("<!doctype") || prefixText.hasPrefix("<html") || prefixText.hasPrefix("<?xml")
                    {
                        lastError = NSError(domain: "GeoAssetDownloader", code: 422, userInfo: [
                            NSLocalizedDescriptionKey: "\(fileName) mirror returned HTML instead of binary database.",
                        ])
                        continue
                    }
                }

                let parentDir = destinationURL.deletingLastPathComponent()
                try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)
                let stagedURL = parentDir.appendingPathComponent(".\(fileName).tmp.\(UUID().uuidString)")
                defer { try? fm.removeItem(at: stagedURL) }
                try fm.copyItem(at: tempURL, to: stagedURL)

                if fm.fileExists(atPath: destinationURL.path) {
                    _ = try fm.replaceItemAt(destinationURL, withItemAt: stagedURL)
                } else {
                    try fm.moveItem(at: stagedURL, to: destinationURL)
                }
                return byteSize
            } catch {
                lastError = error
            }
        }

        throw lastError
    }

    func handleDeepLink(_ url: URL) async {
        if url.isFileURL {
            do {
                try await importFromFileAsync(url: url)
            } catch {
                showToast("Import failed: \(error.localizedDescription)")
            }
            return
        }
        do {
            try await importUniversalInput(url.absoluteString, source: .deepLink)
        } catch {
            showToast("Import failed: \(error.localizedDescription)")
        }
    }

    // MARK: - Remote Fetch Pipeline (UA Fallback, Redirect Persistence, HWID, Fallback URL)

    private func userAgentFallbackChain() -> [String] {
        [
            "XenZVPN/\(appVersion) (iOS; Xray \(Self.xrayCoreVersionString()))",
            "Happ/3.0",
            "V2Box/10.2.0",
            "v2rayNG/1.9.0",
            "Shadowrocket/2100",
            "clash-verge/v2.0.0",
        ]
    }

    private func fetchWithFallback(
        primaryURL: URL,
        cachedFallbackURLString: String?,
        fallbackName: String,
        subscriptionID: UUID,
        allowLocalHost: Bool
    ) async throws -> SubscriptionFetchOutcome {
        do {
            return try await fetchAndParseSingleURL(
                url: primaryURL,
                fallbackName: fallbackName,
                subscriptionID: subscriptionID,
                allowLocalHost: allowLocalHost
            )
        } catch {
            let discoveredFallback = (error as? SubscriptionFetchAttemptError)?.discoveredFallbackURL
            let candidateFallback = discoveredFallback ?? cachedFallbackURLString
            if let candidateFallback,
               let fallbackURL = validateSubscriptionURL(candidateFallback, allowLocalHost: allowLocalHost),
               fallbackURL.absoluteString.caseInsensitiveCompare(primaryURL.absoluteString) != .orderedSame
            {
                // Block HTTPS -> HTTP downgrade when jumping to a fallback URL
                let isDowngrade = (primaryURL.scheme?.lowercased() == "https" && fallbackURL.scheme?.lowercased() == "http")
                if !isDowngrade {
                    return try await fetchAndParseSingleURL(
                        url: fallbackURL,
                        fallbackName: fallbackName,
                        subscriptionID: subscriptionID,
                        allowLocalHost: allowLocalHost
                    )
                }
            }
            throw error
        }
    }

    private func fetchAndParseSingleURL(
        url: URL,
        fallbackName: String,
        subscriptionID: UUID,
        allowLocalHost: Bool
    ) async throws -> SubscriptionFetchOutcome {
        let userAgents = userAgentFallbackChain()
        let sendHWID = settings.sendDeviceHWID
        let hwidValue = sendHWID ? loadOrCreateDeviceHWID() : nil
        let osVersion = Self.osVersionString()
        let deviceModel = DeviceHardwareInfo.machineIdentifier()

        var discoveredFallbackURL: String?
        var lastErrorMessage = "Failed to fetch subscription."

        for userAgent in userAgents {
            var request = URLRequest(url: url, timeoutInterval: 20)
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
            request.setValue("*/*", forHTTPHeaderField: "Accept")
            if let hwidValue {
                request.setValue(hwidValue, forHTTPHeaderField: "x-hwid")
                request.setValue("iOS", forHTTPHeaderField: "x-device-os")
                request.setValue(osVersion, forHTTPHeaderField: "x-ver-os")
                request.setValue(deviceModel, forHTTPHeaderField: "x-device-model")
            }

            let redirectDelegate = FetchRedirectDelegate(allowLocalHost: allowLocalHost)
            let data: Data
            let response: URLResponse
            do {
                (data, response) = try await session.data(for: request, delegate: redirectDelegate)
            } catch {
                if let blockReason = redirectDelegate.securityBlockReason {
                    throw makeError(blockReason, code: 403)
                }
                throw SubscriptionFetchAttemptError(
                    message: error.localizedDescription,
                    discoveredFallbackURL: discoveredFallbackURL
                )
            }

            if let blockReason = redirectDelegate.securityBlockReason {
                throw makeError(blockReason, code: 403)
            }

            guard let http = response as? HTTPURLResponse else {
                throw SubscriptionFetchAttemptError(
                    message: "Received an invalid HTTP response from the subscription server.",
                    discoveredFallbackURL: discoveredFallbackURL
                )
            }

            let headerOnlyMeta = SubscriptionHeaderParser.parse(headers: http.allHeaderFields)
            if let fb = headerOnlyMeta.fallbackURL, !fb.isEmpty {
                discoveredFallbackURL = fb
            }

            if http.statusCode == 403 || http.statusCode == 406 {
                lastErrorMessage = "Subscription server returned HTTP \(http.statusCode)."
                continue
            }

            guard (200...299).contains(http.statusCode) else {
                throw SubscriptionFetchAttemptError(
                    message: "Subscription server returned HTTP \(http.statusCode).",
                    discoveredFallbackURL: discoveredFallbackURL
                )
            }

            guard data.count <= Self.maxPayloadBytes else {
                throw makeError("Subscription payload exceeds the 10 MB safety limit.", code: 413)
            }

            if UniversalLinkResolver.isEncryptedV2BoxFile(url: url, data: data) {
                throw makeError(
                    "Encrypted .v2box payloads cannot be decrypted by third-party apps. Use a standard subscription URL instead.",
                    code: 422
                )
            }

            guard let payload = String(data: data, encoding: .utf8),
                  !payload.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            else {
                lastErrorMessage = "Received an empty or non-UTF8 response from the subscription URL."
                continue
            }

            let contentType = (http.value(forHTTPHeaderField: "Content-Type") ?? "").lowercased()
            let leading = payload.trimmingCharacters(in: .whitespacesAndNewlines).prefix(80).lowercased()
            let isHTML = contentType.contains("text/html")
                || leading.hasPrefix("<!doctype html")
                || leading.hasPrefix("<html")
            if isHTML {
                lastErrorMessage = "Subscription server returned an HTML page instead of VPN profiles."
                continue
            }

            let mergedMeta = SubscriptionHeaderParser.parse(headers: http.allHeaderFields, bodyPayload: payload)
            if let fb = mergedMeta.fallbackURL, !fb.isEmpty {
                discoveredFallbackURL = fb
            }

            let parseName = mergedMeta.title ?? fallbackName
            do {
                let parsed = try await Task.detached(priority: .userInitiated) {
                    try SubscriptionParser.parse(rawPayload: payload, fallbackName: parseName, subscriptionID: subscriptionID)
                }.value

                if !parsed.nodes.isEmpty || parsed.rawXrayConfig != nil {
                    return SubscriptionFetchOutcome(
                        payload: payload,
                        parsed: parsed,
                        metadata: mergedMeta,
                        permanentRedirectURL: redirectDelegate.permanentRedirectURL
                    )
                }
                lastErrorMessage = "Subscription returned 0 valid VPN nodes."
            } catch {
                lastErrorMessage = error.localizedDescription
            }
        }

        throw SubscriptionFetchAttemptError(
            message: lastErrorMessage,
            discoveredFallbackURL: discoveredFallbackURL
        )
    }

    private func loadOrCreateDeviceHWID() -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.hwidKeychainService,
            kSecAttrAccount as String: Self.hwidKeychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
           let data = item as? Data,
           let existing = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !existing.isEmpty
        {
            return existing
        }

        let generated = UUID().uuidString.lowercased()
        if let data = generated.data(using: .utf8) {
            let base: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: Self.hwidKeychainService,
                kSecAttrAccount as String: Self.hwidKeychainAccount,
            ]
            SecItemDelete(base as CFDictionary)
            var addQuery = base
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            SecItemAdd(addQuery as CFDictionary, nil)
        }
        return generated
    }

    private static func osVersionString() -> String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        if v.patchVersion > 0 {
            return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
        }
        return "\(v.majorVersion).\(v.minorVersion)"
    }

    private func persistFallbackURL(_ urlString: String?, for subscriptionID: UUID) {
        let key = Self.fallbackURLDefaultsPrefix + subscriptionID.uuidString
        if let trimmed = urlString?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty {
            UserDefaults.standard.set(trimmed, forKey: key)
        }
    }

    private func loadFallbackURL(for subscriptionID: UUID) -> String? {
        UserDefaults.standard.string(forKey: Self.fallbackURLDefaultsPrefix + subscriptionID.uuidString)
    }

    private func resolveDetourNodeID(forTag detourTag: String?) -> UUID? {
        guard let raw = detourTag?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return nil
        }
        let lower = raw.lowercased()
        if lower == "active" || lower == "proxy" || lower == "current" {
            return activeNode?.id
        }
        if let tagMatch = activeOutboundTagMap.first(where: { $0.value.caseInsensitiveCompare(raw) == .orderedSame })?.key {
            return tagMatch
        }
        return allNodes.first(where: { $0.name.caseInsensitiveCompare(raw) == .orderedSame })?.id
    }

    private func defaultImportName(for source: ImportSource) -> String {
        switch source {
        case .deepLink: return "Imported Link"
        case .qrCode: return "QR Import"
        case .clipboard: return "Clipboard Import"
        case .manualURL: return "Subscription"
        case .manualText: return "Manual Import"
        case .file: return "Imported File"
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

        if !allowLocalHost && UniversalLinkResolver.isBlockedLocalHost(url) {
            return nil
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

    private func makeError(_ message: String, code: Int) -> NSError {
        NSError(domain: "SubscriptionService", code: code, userInfo: [
            NSLocalizedDescriptionKey: message,
        ])
    }
}

private extension String {
    var nonEmpty: String? {
        isEmpty ? nil : self
    }
}
