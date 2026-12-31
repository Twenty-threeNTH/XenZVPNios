import CryptoKit
import Darwin
import Foundation
@preconcurrency import LibXray
import os
import Security
import UIKit
import XenZCore

public enum ImportSource: String, Sendable {
    case deepLink
    case qrCode
    case clipboard
    case manualURL
    case manualText
    case file
    case shareExtension
}

enum SubscriptionSecurityError: LocalizedError, Equatable, Sendable {
    case insecureCleartextHTTP(url: String)

    var errorDescription: String? {
        switch self {
        case .insecureCleartextHTTP(let url):
            return "This subscription link uses unencrypted HTTP (\(url)), which can expose your VPN credentials to network interception. Confirm explicitly if you still want to add it."
        }
    }
}

private final class FetchRedirectDelegate: NSObject, URLSessionTaskDelegate, Sendable {
    private struct State: Sendable {
        var permanentRedirectURL: String?
        var securityBlockReason: String?
    }

    private let initialHost: String?
    private let allowLocalHost: Bool
    private let state = OSAllocatedUnfairLock(initialState: State())

    init(initialHost: String? = nil, allowLocalHost: Bool) {
        self.initialHost = initialHost?.lowercased()
        self.allowLocalHost = allowLocalHost
    }

    var permanentRedirectURL: String? {
        state.withLock { $0.permanentRedirectURL }
    }

    var securityBlockReason: String? {
        state.withLock { $0.securityBlockReason }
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
            state.withLock { $0.securityBlockReason = "Blocked insecure HTTPS → HTTP redirect." }
            completionHandler(nil)
            return
        }

        var nextRequest = request
        if let nextURL = request.url {
            if !allowLocalHost && UniversalLinkResolver.isBlockedLocalHost(nextURL) {
                state.withLock { $0.securityBlockReason = "Blocked redirect to unsafe local/loopback address." }
                completionHandler(nil)
                return
            }

            // Strip device HWID headers when redirected to a different host.
            if let initialHost,
               let nextHost = nextURL.host?.lowercased(),
               nextHost != initialHost
            {
                nextRequest.setValue(nil, forHTTPHeaderField: "x-hwid")
                nextRequest.setValue(nil, forHTTPHeaderField: "x-device-os")
                nextRequest.setValue(nil, forHTTPHeaderField: "x-ver-os")
                nextRequest.setValue(nil, forHTTPHeaderField: "x-device-model")
            }

            if response.statusCode == 301 || response.statusCode == 308 {
                let scheme = nextURL.scheme?.lowercased()
                if scheme == "https" || scheme == "http" {
                    let nextStr = nextURL.absoluteString
                    state.withLock { $0.permanentRedirectURL = nextStr }
                }
            }
        }

        completionHandler(nextRequest)
    }
}

private final class BoundedGeoDownloadDelegate: NSObject, URLSessionDownloadDelegate, URLSessionTaskDelegate, Sendable {
    private struct State {
        var task: URLSessionDownloadTask?
        var continuation: CheckedContinuation<(URL, HTTPURLResponse), Error>?
        var finished = false
        var exceededLimit = false
        var downloadedURL: URL?
    }

    private let maxBytes: Int64
    private let destinationTempURL: URL
    private let state = OSAllocatedUnfairLock(uncheckedState: State())

    init(maxBytes: Int64, destinationTempURL: URL) {
        self.maxBytes = maxBytes
        self.destinationTempURL = destinationTempURL
    }

    func download(session: URLSession, request: URLRequest) async throws -> (URL, HTTPURLResponse) {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let taskToResume: URLSessionDownloadTask? = state.withLockUnchecked { s in
                    if s.finished || Task.isCancelled {
                        s.finished = true
                        return nil
                    }
                    s.continuation = continuation
                    let task = session.downloadTask(with: request)
                    s.task = task
                    return task
                }
                if let taskToResume {
                    taskToResume.resume()
                } else {
                    continuation.resume(throwing: CancellationError())
                }
            }
        } onCancel: {
            self.cancel()
        }
    }

    private func cancel() {
        let task: URLSessionDownloadTask? = state.withLockUnchecked { $0.task }
        task?.cancel()
        finish(.failure(CancellationError()))
    }

    private func finish(_ result: Result<(URL, HTTPURLResponse), Error>) {
        let cont: CheckedContinuation<(URL, HTTPURLResponse), Error>? = state.withLockUnchecked { s in
            guard !s.finished, let existing = s.continuation else { return nil }
            s.finished = true
            s.continuation = nil
            s.task = nil
            return existing
        }
        cont?.resume(with: result)
    }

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

    func urlSession(
        _: URLSession,
        downloadTask: URLSessionDownloadTask,
        didWriteData _: Int64,
        totalBytesWritten: Int64,
        totalBytesExpectedToWrite: Int64
    ) {
        if totalBytesWritten > maxBytes || (totalBytesExpectedToWrite > 0 && totalBytesExpectedToWrite > maxBytes) {
            state.withLockUnchecked { $0.exceededLimit = true }
            downloadTask.cancel()
        }
    }

    func urlSession(
        _: URLSession,
        downloadTask _: URLSessionDownloadTask,
        didFinishDownloadingTo location: URL
    ) {
        let fm = FileManager.default
        try? fm.removeItem(at: destinationTempURL)
        do {
            try fm.moveItem(at: location, to: destinationTempURL)
            state.withLockUnchecked { $0.downloadedURL = destinationTempURL }
        } catch {
            // Fallback to copy across volumes if moveItem fails.
            do {
                try fm.copyItem(at: location, to: destinationTempURL)
                state.withLockUnchecked { $0.downloadedURL = destinationTempURL }
            } catch {
                finish(.failure(error))
            }
        }
    }

    func urlSession(_: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let snap = state.withLockUnchecked { s in
            (exceeded: s.exceededLimit, url: s.downloadedURL, response: task.response as? HTTPURLResponse)
        }
        if snap.exceeded {
            try? FileManager.default.removeItem(at: destinationTempURL)
            finish(.failure(NSError(domain: "GeoAssetDownloader", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Geo asset exceeds the 25 MB safety limit.",
            ])))
            return
        }
        if let error {
            try? FileManager.default.removeItem(at: destinationTempURL)
            finish(.failure(error))
            return
        }
        guard let http = snap.response else {
            try? FileManager.default.removeItem(at: destinationTempURL)
            finish(.failure(NSError(domain: "GeoAssetDownloader", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Invalid HTTP response.",
            ])))
            return
        }
        guard let fileURL = snap.url else {
            finish(.failure(NSError(domain: "GeoAssetDownloader", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Download completed without output file.",
            ])))
            return
        }
        finish(.success((fileURL, http)))
    }
}

private final class BoundedDataDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, Sendable {
    private struct State {
        var buffer = Data()
        var task: URLSessionDataTask?
        var continuation: CheckedContinuation<(Data, URLResponse), Error>?
        var finished = false
        var exceededLimit = false
    }

    private let maxBytes: Int
    private let redirectDelegate: FetchRedirectDelegate?
    private let state = OSAllocatedUnfairLock(uncheckedState: State())

    init(maxBytes: Int, redirectDelegate: FetchRedirectDelegate? = nil) {
        self.maxBytes = maxBytes
        self.redirectDelegate = redirectDelegate
    }

    func fetch(session: URLSession, request: URLRequest) async throws -> (Data, URLResponse) {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let taskToResume: URLSessionDataTask? = state.withLockUnchecked { s in
                    if s.finished || Task.isCancelled {
                        s.finished = true
                        return nil
                    }
                    s.continuation = continuation
                    let task = session.dataTask(with: request)
                    s.task = task
                    return task
                }
                if let taskToResume {
                    taskToResume.resume()
                } else {
                    continuation.resume(throwing: CancellationError())
                }
            }
        } onCancel: {
            self.cancel()
        }
    }

    private func cancel() {
        let task: URLSessionDataTask? = state.withLockUnchecked { $0.task }
        task?.cancel()
        finish(.failure(CancellationError()))
    }

    private func finish(_ result: Result<(Data, URLResponse), Error>) {
        let cont: CheckedContinuation<(Data, URLResponse), Error>? = state.withLockUnchecked { s in
            guard !s.finished, let existing = s.continuation else { return nil }
            s.finished = true
            s.continuation = nil
            s.task = nil
            return existing
        }
        cont?.resume(with: result)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        if let redirectDelegate {
            redirectDelegate.urlSession(
                session,
                task: task,
                willPerformHTTPRedirection: response,
                newRequest: request,
                completionHandler: completionHandler
            )
            return
        }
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

    func urlSession(
        _: URLSession,
        dataTask _: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        if response.expectedContentLength > Int64(maxBytes) {
            state.withLockUnchecked { $0.exceededLimit = true }
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let exceeded: Bool = state.withLockUnchecked { s in
            if s.buffer.count + data.count > maxBytes {
                s.exceededLimit = true
                s.buffer.removeAll(keepingCapacity: false)
                return true
            }
            s.buffer.append(data)
            return false
        }
        if exceeded {
            dataTask.cancel()
        }
    }

    func urlSession(_: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let snap: (exceeded: Bool, data: Data) = state.withLockUnchecked { s in
            let out = s.buffer
            s.buffer = Data()
            return (s.exceededLimit, out)
        }
        if snap.exceeded {
            finish(.failure(NSError(domain: "SubscriptionService", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Response exceeds the safety size limit (\(maxBytes / 1024) KB).",
            ])))
            return
        }
        if let error {
            finish(.failure(error))
            return
        }
        guard let response = task.response else {
            finish(.failure(NSError(domain: "SubscriptionService", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Invalid HTTP response.",
            ])))
            return
        }
        finish(.success((snap.data, response)))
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
    nonisolated private static let maxPayloadBytes = 10 * 1024 * 1024 // 10 MB hard safety cap
    nonisolated private static let maxRuleSetBytes = 5 * 1024 * 1024 // 5 MB hard safety cap for remote rule-sets
    nonisolated private static let maxGeoAssetBytes = 25 * 1024 * 1024 // 25 MB hard safety cap per .dat file
    nonisolated private static let minGeoAssetBytes = 64 * 1024 // Reject tiny HTML/error pages
    private static let hwidKeychainService = "com.xenzvpn.ios.hwid"
    private static let hwidKeychainAccount = "device_hwid_v1"
    private static let fallbackURLKeychainService = "com.xenzvpn.ios.sub.fallback"
    private static let fallbackURLDefaultsPrefix = "xenz.sub.fallback."

    static let quarantineDidChangeNotification = Notification.Name("XenZVPN.QuarantineDidChange")

    nonisolated static func isCleartextHTTP(_ urlString: String) -> Bool {
        let sanitized = UniversalLinkResolver.sanitizeInput(urlString)
        guard !sanitized.isEmpty else { return false }
        let candidate: String
        switch UniversalLinkResolver.resolve(sanitized, enforceSSRFGuard: false) {
        case .remoteSubscription(let resolvedURL, _):
            candidate = resolvedURL
        default:
            candidate = sanitized
        }
        if let url = URL(string: candidate), let scheme = url.scheme?.lowercased() {
            return scheme == "http"
        }
        return candidate.lowercased().hasPrefix("http://")
    }

    nonisolated static func endpointDedupKey(for node: VPNNode) -> String {
        node.deduplicationKey
    }

    nonisolated static func deduplicateNodes(_ nodes: [VPNNode]) -> [VPNNode] {
        SubscriptionParser.deduplicateNodes(nodes)
    }

    @Published var subscriptions: [SubscriptionProfile] = [] {
        didSet { recomputeActiveTagMap() }
    }
    @Published var activeSubscriptionID: UUID? {
        didSet { recomputeActiveTagMap() }
    }
    @Published var activeNodeID: UUID?
    @Published var settings: VPNSettings = VPNSettings() {
        didSet {
            if oldValue.warpSelectiveMode != settings.warpSelectiveMode {
                recomputeActiveTagMap()
            }
        }
    }
    @Published var dataRevision: Int = 0
    @Published var pendingShareImportTrigger: Int = 0
    @Published var pendingInsecureImport: (raw: String, url: String, source: ImportSource)?
    @Published var isRefreshing = false
    @Published var isTestingLatency = false
    @Published private(set) var isDownloadingGeoAssets = false
    @Published private(set) var geoAssetsUpdatedAt: Date?
    @Published var toastMessage: String?
    @Published var pendingBackupImportData: Data?
    private(set) var activeOutboundTagMap: [UUID: String] = [:]

    private let store = SharedContainerStore.shared
    private let persistenceQueue = DispatchQueue(label: "com.xenzvpn.ios.persistence", qos: .utility)
    private let appVersion: String
    private var activeRefreshCount = 0
    private var refreshingProfileIDs: Set<UUID> = []
    nonisolated(unsafe) private var toastTask: Task<Void, Never>?
    nonisolated(unsafe) private var debouncedSaveTask: Task<Void, Never>?

    init() {
        self.appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "2.1.1"
        load()
    }

    deinit {
        toastTask?.cancel()
        debouncedSaveTask?.cancel()
    }

    private func beginRefreshActivity() {
        activeRefreshCount += 1
        isRefreshing = true
    }

    private func endRefreshActivity() {
        activeRefreshCount = max(0, activeRefreshCount - 1)
        isRefreshing = activeRefreshCount > 0
    }

    nonisolated private static func xrayCoreVersionString() -> String {
        let version = LibXrayVersion().trimmingCharacters(in: .whitespacesAndNewlines)
        return version.isEmpty ? "26.12.22" : version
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
        currentAppStateSnapshot().activeNodesForConfig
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
        HapticsManager.isEnabled = settings.hapticFeedbackEnabled
        normalizeSelection()
    }

    func currentAppStateSnapshot() -> PersistedAppState {
        PersistedAppState(
            subscriptions: subscriptions,
            activeNodeID: activeNodeID,
            activeSubscriptionID: activeSubscriptionID,
            settings: settings
        )
    }

    func save() {
        debouncedSaveTask?.cancel()
        debouncedSaveTask = nil
        dataRevision &+= 1
        HapticsManager.isEnabled = settings.hapticFeedbackEnabled
        let snapshot = currentAppStateSnapshot()
        let storeRef = store
        let idBox = OSAllocatedUnfairLock<UIBackgroundTaskIdentifier>(initialState: .invalid)
        let endTaskIfNeeded: @Sendable () -> Void = {
            let idToEnd = idBox.withLock { current -> UIBackgroundTaskIdentifier in
                let old = current
                current = .invalid
                return old
            }
            if idToEnd != .invalid {
                Task { @MainActor in
                    UIApplication.shared.endBackgroundTask(idToEnd)
                }
            }
        }
        let bgTaskID = UIApplication.shared.beginBackgroundTask(withName: "com.xenzvpn.ios.saveAppState") {
            endTaskIfNeeded()
        }
        idBox.withLock { $0 = bgTaskID }
        persistenceQueue.async {
            try? storeRef.saveAppState(snapshot)
            endTaskIfNeeded()
        }
    }

    func flushPendingSave() {
        guard debouncedSaveTask != nil else { return }
        save()
    }

    func scheduleDebouncedSave() {
        HapticsManager.isEnabled = settings.hapticFeedbackEnabled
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
        HapticsManager.isEnabled = settings.hapticFeedbackEnabled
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

    func toggleFavorite(nodeID: UUID) {
        var updated = subscriptions
        var toggled = false
        for sIdx in updated.indices {
            for nIdx in updated[sIdx].nodes.indices where updated[sIdx].nodes[nIdx].id == nodeID {
                updated[sIdx].nodes[nIdx].isFavorite.toggle()
                toggled = true
            }
        }
        if toggled {
            subscriptions = updated
            save()
        }
    }

    func updateNodeCustomName(nodeID: UUID, name: String?) {
        let cleaned = name?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
        var updated = subscriptions
        var changed = false
        for sIdx in updated.indices {
            for nIdx in updated[sIdx].nodes.indices where updated[sIdx].nodes[nIdx].id == nodeID {
                updated[sIdx].nodes[nIdx].customDisplayName = cleaned
                changed = true
            }
        }
        if changed {
            subscriptions = updated
            save()
        }
    }

    func selectSubscription(_ subscription: SubscriptionProfile) {
        activeSubscriptionID = subscription.id
        if let first = subscription.nodes.first {
            activeNodeID = first.id
        }
        save()
    }

    // MARK: - Universal Import

    func importUniversalInput(
        _ raw: String,
        customName: String? = nil,
        source: ImportSource = .clipboard,
        allowInsecureHTTP: Bool = false,
        suppressErrorToast: Bool = false
    ) async throws {
        let trimmed = UniversalLinkResolver.sanitizeInput(raw)
        guard !trimmed.isEmpty else {
            let err = makeError("Import input is empty.", code: 400)
            if !suppressErrorToast {
                showToast(err.localizedDescription)
            }
            throw err
        }

        let target = UniversalLinkResolver.resolve(trimmed, enforceSSRFGuard: source == .deepLink)
        let overrideName = customName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty

        switch target {
        case .remoteSubscription(let urlString, let resolvedName):
            try await addRemoteSubscription(
                urlString: urlString,
                customName: overrideName ?? resolvedName,
                allowLocalHost: source != .deepLink,
                allowInsecureHTTP: allowInsecureHTTP
            )

        case .directPayload(let payload, let resolvedName):
            let name = overrideName ?? resolvedName ?? defaultImportName(for: source)
            try importPayload(payload, name: name)

        case .warpImport(let endpoint, let resolvedName, let detourTag):
            beginRefreshActivity()
            defer { endRefreshActivity() }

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
            let result = addOrMergeManualNodes([node], groupName: "Cloudflare WARP")
            if result.added > 0 {
                showToast("Added \"\(node.name)\"")
            } else {
                showToast("Skipped duplicate: \"\(node.name)\" already exists")
            }

        case .unsupported(let message):
            if !suppressErrorToast {
                showToast(message)
            }
            throw makeError(message, code: 422)
        }
    }

    nonisolated private static func normalizedRemoteURLKey(_ raw: String) -> String {
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else { return "" }
        guard var components = URLComponents(string: sanitized),
              let scheme = components.scheme?.lowercased(),
              let rawHost = components.host
        else {
            return sanitized.lowercased()
        }
        var host = VPNNode.normalizeHost(rawHost).lowercased()
        while host.hasSuffix(".") {
            host.removeLast()
        }
        components.scheme = scheme
        components.host = host.contains(":") ? "[\(host)]" : host
        if let port = components.port,
           (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
        {
            components.port = nil
        }
        if components.path == "/" {
            components.path = ""
        }
        components.fragment = nil
        return components.string ?? sanitized.lowercased()
    }

    func addRemoteSubscription(
        urlString: String,
        customName: String?,
        allowLocalHost: Bool = true,
        allowInsecureHTTP: Bool = false
    ) async throws {
        let trimmed = UniversalLinkResolver.sanitizeInput(urlString)
        if Self.isCleartextHTTP(trimmed) && !allowInsecureHTTP {
            throw SubscriptionSecurityError.insecureCleartextHTTP(url: trimmed)
        }
        guard let url = validateSubscriptionURL(trimmed, allowLocalHost: allowLocalHost) else {
            throw makeError(
                allowLocalHost
                    ? "Please enter a valid http:// or https:// subscription URL."
                    : "Blocked unsafe local/loopback subscription link.",
                code: 1
            )
        }

        let incomingURLKey = Self.normalizedRemoteURLKey(trimmed)
        if let existing = subscriptions.first(where: {
            guard let existingURL = $0.url else { return false }
            return Self.normalizedRemoteURLKey(existingURL) == incomingURLKey
        }) {
            let overrideName = customName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
            if let overrideName, let idx = subscriptions.firstIndex(where: { $0.id == existing.id }) {
                subscriptions[idx].name = overrideName
            }
            await refreshSubscription(existing.id)
            if let idx = subscriptions.firstIndex(where: { $0.id == existing.id }) {
                let needsSelectionUpdate = activeSubscriptionID != existing.id
                    || activeNodeID == nil
                    || !subscriptions[idx].nodes.contains(where: { $0.id == activeNodeID })
                if needsSelectionUpdate {
                    activeSubscriptionID = existing.id
                    if !subscriptions[idx].nodes.contains(where: { $0.id == activeNodeID }) {
                        activeNodeID = subscriptions[idx].nodes.first(where: \.isXraySupported)?.id
                            ?? subscriptions[idx].nodes.first?.id
                    }
                    normalizeSelection()
                    save()
                }
            }
            return
        }

        beginRefreshActivity()
        defer { endRefreshActivity() }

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

        let persistedURL = outcome.permanentRedirectURL ?? trimmed
        let persistedKey = Self.normalizedRemoteURLKey(persistedURL)
        if let existing = subscriptions.first(where: {
            guard let existingURL = $0.url else { return false }
            return Self.normalizedRemoteURLKey(existingURL) == persistedKey
        }) {
            let overrideName = customName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
            applyFetchedOutcome(outcome, to: existing.id, overrideName: overrideName)
            if let idx = subscriptions.firstIndex(where: { $0.id == existing.id }) {
                activeSubscriptionID = existing.id
                if !subscriptions[idx].nodes.contains(where: { $0.id == activeNodeID }) {
                    activeNodeID = subscriptions[idx].nodes.first(where: \.isXraySupported)?.id
                        ?? subscriptions[idx].nodes.first?.id
                }
                normalizeSelection()
                save()
            }
            return
        }

        let resolvedName = customName?.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
            ?? outcome.metadata.title
            ?? initialFallbackName
        let dedupedNodes = Self.deduplicateNodes(outcome.parsed.nodes)
        let skippedDuplicates = max(0, outcome.parsed.nodes.count - dedupedNodes.count)

        let profile = SubscriptionProfile(
            id: subID,
            name: resolvedName,
            url: persistedURL,
            autoUpdateIntervalHours: outcome.metadata.updateIntervalHours ?? 24,
            lastUpdated: Date(),
            userInfo: outcome.metadata.userInfo,
            nodes: dedupedNodes,
            rawXrayConfig: outcome.parsed.rawXrayConfig,
            useRawConfig: false,
            webPageURL: outcome.metadata.webPageURL,
            supportURL: outcome.metadata.supportURL
        )

        persistFallbackURL(outcome.metadata.fallbackURL, for: subID)
        subscriptions.insert(profile, at: 0)
        activeSubscriptionID = profile.id
        activeNodeID = profile.nodes.first(where: \.isXraySupported)?.id ?? profile.nodes.first?.id
        normalizeSelection()
        save()
        if skippedDuplicates > 0 {
            showToast("Added \"\(profile.name)\" (\(profile.nodes.count) nodes, \(skippedDuplicates) duplicate(s) skipped)")
        } else {
            showToast("Added \"\(profile.name)\" (\(profile.nodes.count) nodes)")
        }
    }

    private func applyFetchedOutcome(_ outcome: SubscriptionFetchOutcome, to profileID: UUID, overrideName: String? = nil) {
        // Re-resolve index after await so concurrent add/delete never causes stale index crashes
        guard let idx = subscriptions.firstIndex(where: { $0.id == profileID }) else { return }

        let previousNodes = subscriptions[idx].nodes
        let previousByEndpoint = Dictionary(
            previousNodes.map { (Self.endpointDedupKey(for: $0), $0) },
            uniquingKeysWith: { first, _ in first }
        )
        let previousByLegacyKey = Dictionary(
            previousNodes.map { ("\($0.server):\($0.port):\($0.name)", $0) },
            uniquingKeysWith: { first, _ in first }
        )

        let dedupedIncoming = Self.deduplicateNodes(outcome.parsed.nodes)
        var usedPriorIDs = Set<UUID>()
        let updatedNodes = dedupedIncoming.map { node -> VPNNode in
            var copy = node
            copy.subscriptionID = profileID
            let candidate = previousByEndpoint[Self.endpointDedupKey(for: node)]
                ?? previousByLegacyKey["\(node.server):\(node.port):\(node.name)"]
            if let prior = candidate, usedPriorIDs.insert(prior.id).inserted {
                copy.id = prior.id
                copy.detourNodeID = prior.detourNodeID
                copy.latencyMs = prior.latencyMs
                copy.quality = prior.quality
                copy.isFavorite = prior.isFavorite
                copy.customDisplayName = prior.customDisplayName
            }
            return copy
        }

        let oldKeys = Set(previousNodes.map { Self.endpointDedupKey(for: $0) })
        let newKeys = Set(updatedNodes.map { Self.endpointDedupKey(for: $0) })
        let addedCount = newKeys.subtracting(oldKeys).count
        let removedCount = oldKeys.subtracting(newKeys).count

        let previousActiveID = activeNodeID
        let activeBelongedToProfile = previousActiveID.map { id in
            previousNodes.contains(where: { $0.id == id })
        } ?? false
        let previousActiveEndpointKey = previousActiveID.flatMap { id in
            previousNodes.first(where: { $0.id == id }).map { Self.endpointDedupKey(for: $0) }
        }
        let previousActiveLegacyKey = previousActiveID.flatMap { id in
            previousNodes.first(where: { $0.id == id }).map { "\($0.server):\($0.port):\($0.name)" }
        }

        if let overrideName {
            subscriptions[idx].name = overrideName
        }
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

        let removedNodeIDs = Set(previousNodes.map(\.id)).subtracting(updatedNodes.map(\.id))
        if !removedNodeIDs.isEmpty {
            clearDanglingDetours(removedIDs: removedNodeIDs)
            store.clearQuarantine(for: removedNodeIDs)
            NotificationCenter.default.post(name: Self.quarantineDidChangeNotification, object: nil)
        }

        if activeBelongedToProfile || activeSubscriptionID == profileID {
            if let previousActiveID,
               updatedNodes.contains(where: { $0.id == previousActiveID })
            {
                activeNodeID = previousActiveID
            } else if let previousActiveEndpointKey,
                      let match = updatedNodes.first(where: { Self.endpointDedupKey(for: $0) == previousActiveEndpointKey })
            {
                activeNodeID = match.id
            } else if let previousActiveLegacyKey,
                      let match = updatedNodes.first(where: { "\($0.server):\($0.port):\($0.name)" == previousActiveLegacyKey })
            {
                activeNodeID = match.id
            } else if activeBelongedToProfile {
                activeNodeID = updatedNodes.first(where: \.isXraySupported)?.id
                    ?? updatedNodes.first?.id
                    ?? allNodes.first(where: \.isXraySupported)?.id
                    ?? allNodes.first?.id
            } else {
                activeNodeID = updatedNodes.first(where: \.isXraySupported)?.id
                    ?? updatedNodes.first?.id
            }
            normalizeSelection()
        }
        if allNodes.isEmpty {
            activeNodeID = nil
            store.clearActiveConfig()
        }
        save()
        if addedCount > 0 || removedCount > 0 {
            showToast("Updated \"\(subscriptions[idx].name)\": +\(addedCount) added, -\(removedCount) removed")
        } else {
            showToast("Updated \"\(subscriptions[idx].name)\" (\(updatedNodes.count) nodes)")
        }
        Task {
            await SubscriptionAlertService.shared.evaluateAlerts(
                subscriptions: subscriptions,
                enabled: settings.usageAlertsEnabled
            )
        }
    }

    func refreshSubscription(_ profileID: UUID) async {
        guard !refreshingProfileIDs.contains(profileID),
              let initialIdx = subscriptions.firstIndex(where: { $0.id == profileID }),
              let urlString = subscriptions[initialIdx].url,
              let url = validateSubscriptionURL(urlString, allowLocalHost: true)
        else {
            return
        }
        let fallbackName = subscriptions[initialIdx].name
        let cachedFallback = loadFallbackURL(for: profileID)

        refreshingProfileIDs.insert(profileID)
        beginRefreshActivity()
        defer {
            refreshingProfileIDs.remove(profileID)
            endRefreshActivity()
        }

        do {
            let outcome = try await fetchWithFallback(
                primaryURL: url,
                cachedFallbackURLString: cachedFallback,
                fallbackName: fallbackName,
                subscriptionID: profileID,
                allowLocalHost: true
            )

            guard !Task.isCancelled else { return }
            applyFetchedOutcome(outcome, to: profileID)
        } catch is CancellationError {
            return
        } catch {
            if let urlErr = error as? URLError, urlErr.code == .cancelled {
                return
            }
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
            if Task.isCancelled { break }
            await refreshSubscription(targetID)
        }
    }

    func importPayload(_ payload: String, name: String = "Imported Profile") throws {
        let trimmed = UniversalLinkResolver.sanitizeInput(payload)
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
        let dedupedNodes = Self.deduplicateNodes(parsed.nodes)

        if !dedupedNodes.isEmpty && parsed.rawXrayConfig == nil && bodyMeta.userInfo == nil && (parsed.format == .uriList || dedupedNodes.count == 1) {
            let result = addOrMergeManualNodes(parsed.nodes, groupName: effectiveName)
            if result.added == 1 && result.skippedDuplicates == 0 {
                showToast("Imported \"\(dedupedNodes[0].name)\"")
            } else if result.added > 0 && result.skippedDuplicates > 0 {
                showToast("Added \(result.added) node(s) to \"\(effectiveName)\" (\(result.skippedDuplicates) duplicate(s) skipped)")
            } else if result.added > 0 {
                showToast("Added \(result.added) node(s) to \"\(effectiveName)\"")
            } else {
                showToast("Skipped \(result.skippedDuplicates) duplicate(s) — already exists")
            }
            return
        }

        let skippedDuplicates = max(0, parsed.nodes.count - dedupedNodes.count)
        let profile = SubscriptionProfile(
            id: subID,
            name: effectiveName,
            url: nil,
            autoUpdateIntervalHours: bodyMeta.updateIntervalHours,
            lastUpdated: Date(),
            userInfo: bodyMeta.userInfo,
            nodes: dedupedNodes,
            rawXrayConfig: parsed.rawXrayConfig,
            webPageURL: bodyMeta.webPageURL,
            supportURL: bodyMeta.supportURL
        )
        persistFallbackURL(bodyMeta.fallbackURL, for: subID)
        subscriptions.insert(profile, at: 0)
        activeSubscriptionID = profile.id
        activeNodeID = profile.nodes.first(where: \.isXraySupported)?.id ?? profile.nodes.first?.id
        normalizeSelection()
        save()
        if skippedDuplicates > 0 {
            showToast("Imported \"\(effectiveName)\" (\(dedupedNodes.count) nodes, \(skippedDuplicates) duplicate(s) skipped)")
        } else {
            showToast("Imported \"\(effectiveName)\" (\(dedupedNodes.count) nodes)")
        }
    }

    func importFromFile(url: URL) throws {
        let (text, fallbackName) = try Self.readValidatedImportFile(url: url)
        let resolved = UniversalLinkResolver.resolve(text, enforceSSRFGuard: false)
        switch resolved {
        case .directPayload(let payload, let resolvedName):
            try importPayload(payload, name: resolvedName ?? fallbackName)
        case .unsupported(let message):
            throw makeError(message, code: 422)
        case .remoteSubscription(let urlString, _):
            if Self.isCleartextHTTP(urlString) {
                throw SubscriptionSecurityError.insecureCleartextHTTP(url: urlString)
            }
            Task { @MainActor [weak self] in
                guard let self else { return }
                do {
                    try await self.importUniversalInput(text, customName: fallbackName, source: .file)
                } catch {
                    self.showToast("Import failed: \(error.localizedDescription)")
                }
            }
        case .warpImport:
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

    func importFromFileAsync(url: URL, allowInsecureHTTP: Bool = false) async throws {
        let (text, fallbackName) = try await Task.detached(priority: .userInitiated) {
            try Self.readValidatedImportFile(url: url)
        }.value
        try await importUniversalInput(text, customName: fallbackName, source: .file, allowInsecureHTTP: allowInsecureHTTP)
    }

    nonisolated private static func readValidatedImportFile(url: URL) throws -> (text: String, fallbackName: String) {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }
        if let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size > maxPayloadBytes {
            throw NSError(domain: "SubscriptionService", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Configuration file exceeds the 10 MB safety limit.",
            ])
        }
        let data = try Data(contentsOf: url)
        guard data.count <= maxPayloadBytes else {
            throw NSError(domain: "SubscriptionService", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Configuration file exceeds the 10 MB safety limit.",
            ])
        }
        if UniversalLinkResolver.isEncryptedV2BoxFile(url: url, data: data) {
            throw NSError(domain: "SubscriptionService", code: 422, userInfo: [
                NSLocalizedDescriptionKey: "Encrypted .v2box backups cannot be decrypted by third-party apps. Export as a standard subscription URL, URI list, or Xray JSON instead.",
            ])
        }
        guard let text = String(data: data, encoding: .utf8), !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw NSError(domain: "SubscriptionService", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Unable to read file as UTF-8 text.",
            ])
        }
        let name = url.deletingPathExtension().lastPathComponent
        return (text, name.isEmpty ? "Imported File" : name)
    }

    func addManualNode(_ node: VPNNode) {
        let result = addOrMergeManualNodes([node], groupName: "Manual Servers")
        if result.added > 0 {
            showToast("Added \"\(node.name)\"")
        } else {
            showToast("Skipped duplicate: \"\(node.name)\" already exists")
        }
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
        let state = currentAppStateSnapshot()
        return try BackupCrypto.encrypt(state: state, password: password)
    }

    func exportEncryptedBackupAsync(password: String) async throws -> Data {
        let state = currentAppStateSnapshot()
        return try await Task.detached(priority: .userInitiated) {
            try BackupCrypto.encrypt(state: state, password: password)
        }.value
    }

    func importEncryptedBackup(data: Data, password: String) throws {
        let restored = try BackupCrypto.decrypt(data: data, password: password)
        applyRestoredState(restored)
    }

    func importEncryptedBackupAsync(data: Data, password: String) async throws {
        let restored = try await Task.detached(priority: .userInitiated) {
            try BackupCrypto.decrypt(data: data, password: password)
        }.value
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

    nonisolated func iCloudBackupURL() -> URL? {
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
        Self.deleteKeychainData(service: Self.fallbackURLKeychainService, account: id.uuidString)
        clearDanglingDetours(removedIDs: removedNodeIDs)
        if !removedNodeIDs.isEmpty {
            store.clearQuarantine(for: removedNodeIDs)
            NotificationCenter.default.post(name: Self.quarantineDidChangeNotification, object: nil)
        }
        normalizeSelection()
        if allNodes.isEmpty {
            activeNodeID = nil
            store.clearActiveConfig()
        }
        save()
    }

    @discardableResult
    func deleteNode(_ nodeID: UUID, from subscriptionID: UUID) -> Bool {
        guard let idx = subscriptions.firstIndex(where: { $0.id == subscriptionID }) else { return false }
        let wasActiveNode = (activeNodeID == nodeID)
        subscriptions[idx].nodes.removeAll { $0.id == nodeID }
        let subscriptionNowEmpty = subscriptions[idx].nodes.isEmpty
        clearDanglingDetours(removedIDs: [nodeID])
        store.clearQuarantine(for: [nodeID])
        NotificationCenter.default.post(name: Self.quarantineDidChangeNotification, object: nil)
        if wasActiveNode {
            if let sameSubFallback = subscriptions[idx].nodes.first(where: \.isXraySupported) ?? subscriptions[idx].nodes.first {
                activeNodeID = sameSubFallback.id
                activeSubscriptionID = subscriptions[idx].id
            } else if let other = allNodes.first(where: \.isXraySupported) ?? allNodes.first {
                activeNodeID = other.id
                activeSubscriptionID = ownerSubscriptionID(for: other.id)
            } else {
                activeNodeID = nil
                activeSubscriptionID = subscriptions.first?.id
                store.clearActiveConfig()
            }
        }
        normalizeSelection()
        if allNodes.isEmpty {
            activeNodeID = nil
            store.clearActiveConfig()
        }
        save()
        return wasActiveNode || subscriptionNowEmpty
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

    private func recordProbeResult(nodeID: UUID, latencyMs: Int?) {
        recordProbeResults([(nodeID, latencyMs)])
    }

    private func recordProbeResults(_ results: [(UUID, Int?)]) {
        guard !results.isEmpty else { return }
        var didRecord = false
        for (nodeID, ms) in results {
            if let ms, ms > 0 {
                store.recordNodeSuccess(nodeID)
                didRecord = true
            } else if ms == nil || (ms ?? 0) < 0 {
                _ = store.recordNodeFailure(nodeID)
                didRecord = true
            }
        }
        if didRecord {
            NotificationCenter.default.post(name: Self.quarantineDidChangeNotification, object: nil)
        }
    }

    @discardableResult
    func testNode(
        _ node: VPNNode,
        commandClient: TunnelCommandClient? = nil,
        isVPNConnected: Bool = false
    ) async -> Int? {
        guard node.isXraySupported else {
            showToast(node.xrayCompatibilityWarning ?? "Protocol unsupported by Xray-core.")
            return nil
        }

        // Prefer fresh in-tunnel URLTest when connected and node is loaded in the active Xray instance.
        if isVPNConnected,
           let commandClient,
           commandClient.isConnected,
           let activeSub = activeSubscription,
           !activeSub.useRawConfig,
           let tag = activeOutboundTagMap[node.id]
        {
            let testURL = XrayConfigGenerator.validatedHTTPURL(settings.urlTestURL)
            let previousDelays = commandClient.groupItemDelays
            let delays = await commandClient.runURLTest(groupTag: "auto", url: testURL, tags: [tag])
            guard !Task.isCancelled else { return nil }
            let isFreshIPC = commandClient.isConnected && !delays.isEmpty
            let tagChangedOrNew = isFreshIPC && (previousDelays[tag] == nil || delays[tag] != previousDelays[tag] || delays != previousDelays)
            if let ms = delays[tag], ms > 0, ms <= TunnelCommandClient.maxValidDelayMs {
                updateNodeLatency(nodeID: node.id, latencyMs: ms)
                if isFreshIPC {
                    recordProbeResult(nodeID: node.id, latencyMs: ms)
                }
                return ms
            }
            updateNodeLatency(nodeID: node.id, latencyMs: -1)
            if tagChangedOrNew {
                recordProbeResult(nodeID: node.id, latencyMs: nil)
            }
            return nil
        }

        if isVPNConnected && settings.killSwitchEnabled {
            showToast("Disconnect or disable Kill Switch to test nodes outside the active tunnel.")
            return nil
        }

        let ipv4Only = !settings.enableIPv6 && NetworkInterfaceProbe.hasActiveIPv4()
        let kind = LatencyTester.offlineProbeKind(for: node)
        let measured: Int?
        switch kind {
        case .silentUDP:
            let probe = await LatencyTester.measureSilentUDP(
                node: node,
                allNodes: allNodes,
                settings: settings,
                timeoutMs: 5500
            )
            measured = probe.latencyMs
            if measured == nil, let err = probe.error, !err.isEmpty {
                showToast("\(node.name): \(err)")
            }
        case .quic:
            measured = await LatencyTester.measureQUICProbe(
                host: node.server,
                port: node.port,
                ipv4Only: ipv4Only,
                bypassVPN: true
            )
        case .tcp:
            measured = await LatencyTester.measureTCP(
                host: node.server,
                port: node.port,
                ipv4Only: ipv4Only,
                bypassVPN: true
            )
        }

        guard !Task.isCancelled else { return nil }
        updateNodeLatency(nodeID: node.id, latencyMs: measured ?? -1)
        recordProbeResult(nodeID: node.id, latencyMs: measured)
        return measured
    }

    @discardableResult
    func testNodeQuality(_ node: VPNNode) async -> NodeQualityMetrics {
        let metrics = await LatencyTester.measureQuality(
            for: node,
            allNodes: allNodes,
            settings: settings,
            probes: 4,
            ipv4Only: !settings.enableIPv6 && NetworkInterfaceProbe.hasActiveIPv4(),
            bypassVPN: true
        )
        var updated = subscriptions
        var found = false
        for sIdx in updated.indices {
            for nIdx in updated[sIdx].nodes.indices where updated[sIdx].nodes[nIdx].id == node.id {
                updated[sIdx].nodes[nIdx].quality = metrics
                updated[sIdx].nodes[nIdx].latencyMs = metrics.medianLatencyMs ?? -1
                found = true
            }
        }
        if found {
            subscriptions = updated
            save()
            if !Task.isCancelled {
                recordProbeResult(nodeID: node.id, latencyMs: metrics.medianLatencyMs)
            }
        }
        return metrics
    }

    private func updateNodeLatency(nodeID: UUID, latencyMs: Int) {
        var updated = subscriptions
        var changed = false
        for sIdx in updated.indices {
            for nIdx in updated[sIdx].nodes.indices where updated[sIdx].nodes[nIdx].id == nodeID {
                updated[sIdx].nodes[nIdx].latencyMs = latencyMs
                changed = true
            }
        }
        if changed {
            subscriptions = updated
            save()
        }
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
           commandClient.isConnected,
           let activeSub = activeSubscription,
           !activeSub.useRawConfig,
           (subscriptionID == nil || subscriptionID == activeSub.id)
        {
            let tagMap = activeOutboundTagMap
            let testURL = XrayConfigGenerator.validatedHTTPURL(settings.urlTestURL)
            let previousDelays = commandClient.groupItemDelays
            let delays = await commandClient.runURLTest(groupTag: "auto", url: testURL)
            if !Task.isCancelled, commandClient.isConnected, !delays.isEmpty {
                usedInTunnelURLTest = true
                let didReceiveFreshMap = (delays != previousDelays)
                var updated = subscriptions
                var probeResults: [(UUID, Int?)] = []
                for sIdx in updated.indices where updated[sIdx].id == activeSub.id {
                    for nIdx in updated[sIdx].nodes.indices {
                        let nodeID = updated[sIdx].nodes[nIdx].id
                        if let tag = tagMap[nodeID], let ms = delays[tag] {
                            let isFreshEntry = didReceiveFreshMap || previousDelays[tag] == nil || previousDelays[tag] != ms
                            if ms > 0 && ms <= TunnelCommandClient.maxValidDelayMs {
                                updated[sIdx].nodes[nIdx].latencyMs = ms
                                if isFreshEntry {
                                    probeResults.append((nodeID, ms))
                                }
                            } else {
                                updated[sIdx].nodes[nIdx].latencyMs = -1
                                if isFreshEntry {
                                    probeResults.append((nodeID, nil))
                                }
                            }
                        }
                    }
                }
                subscriptions = updated
                save()
                recordProbeResults(probeResults)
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
            allNodes: allNodes,
            settings: settings,
            ipv4Only: !settings.enableIPv6 && NetworkInterfaceProbe.hasActiveIPv4(),
            bypassVPN: true
        )
        guard !Task.isCancelled, !probedIDs.isEmpty else { return }
        if vpnConnected && results.isEmpty {
            showToast(
                usedInTunnelURLTest
                    ? "Tested active profile via tunnel (switch profile to URLTest others)"
                    : "Switch to this profile or disconnect VPN to test latency"
            )
            return
        }
        var updated = subscriptions
        var probeResults: [(UUID, Int?)] = []
        for sIdx in updated.indices {
            if let subscriptionID, updated[sIdx].id != subscriptionID { continue }
            for nIdx in updated[sIdx].nodes.indices {
                let id = updated[sIdx].nodes[nIdx].id
                guard probedIDs.contains(id) else { continue }
                let ms = results[id]
                updated[sIdx].nodes[nIdx].latencyMs = ms ?? -1
                probeResults.append((id, ms))
            }
        }
        subscriptions = updated
        save()
        recordProbeResults(probeResults)
    }

    @discardableResult
    func selectFastestNode(
        in subscriptionID: UUID? = nil,
        excluding excludedNodeIDs: Set<UUID>? = nil
    ) -> VPNNode? {
        let candidates: [VPNNode]
        if let subscriptionID, let sub = subscriptions.first(where: { $0.id == subscriptionID }) {
            candidates = sub.nodes
        } else {
            candidates = allNodes
        }
        let reachable = candidates.filter { $0.isXraySupported && ($0.latencyMs ?? -1) > 0 }
        let quarantined = excludedNodeIDs ?? store.activeQuarantinedNodeIDs()
        let nonQuarantined = quarantined.isEmpty ? reachable : reachable.filter { !quarantined.contains($0.id) }
        let pool = nonQuarantined.isEmpty ? reachable : nonQuarantined
        guard let fastest = pool.min(by: { lhs, rhs in
            if let lq = lhs.quality?.qualityScore, let rq = rhs.quality?.qualityScore, abs(lq - rq) >= 5.0 {
                return lq > rq
            }
            return (lhs.latencyMs ?? .max) < (rhs.latencyMs ?? .max)
        }) else {
            return nil
        }
        selectNode(fastest)
        showToast("Fastest: \(fastest.name) (\(fastest.latencyMs ?? 0) ms)")
        return fastest
    }

    // MARK: - Remote Rule-Set Subscriptions (Section 6.5)

    func addRemoteRuleSet(
        name: String,
        url: String,
        action: CustomRuleAction,
        allowInsecureHTTP: Bool = false
    ) async throws {
        let trimmedURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if Self.isCleartextHTTP(trimmedURL) && !allowInsecureHTTP {
            throw SubscriptionSecurityError.insecureCleartextHTTP(url: trimmedURL)
        }
        guard let parsedURL = validateSubscriptionURL(trimmedURL, allowLocalHost: false) else {
            throw makeError("Please enter a valid https:// rule-set URL.", code: 400)
        }

        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines).nonEmpty
            ?? parsedURL.deletingPathExtension().lastPathComponent.nonEmpty
            ?? parsedURL.host
            ?? "Rule-Set"

        let (domains, cidrs) = try await Self.fetchAndParseRemoteRuleSet(
            url: parsedURL,
            userAgent: "XenZVPN/\(appVersion) (iOS; Xray \(Self.xrayCoreVersionString()))"
        )
        let ruleSet = RemoteRuleSet(
            id: UUID(),
            name: trimmedName,
            url: trimmedURL,
            action: action,
            enabled: true,
            lastUpdated: Date(),
            ruleCount: domains.count + cidrs.count,
            cachedDomains: domains,
            cachedCIDRs: cidrs
        )
        settings.remoteRuleSets.insert(ruleSet, at: 0)
        save()
        showToast("Added rule-set \"\(trimmedName)\" (\(ruleSet.ruleCount) rules)")
    }

    func refreshRemoteRuleSet(id: UUID) async {
        guard let initialIdx = settings.remoteRuleSets.firstIndex(where: { $0.id == id }) else { return }
        let target = settings.remoteRuleSets[initialIdx]
        guard let parsedURL = validateSubscriptionURL(target.url, allowLocalHost: false) else {
            showToast("Invalid rule-set URL for \"\(target.name)\"")
            return
        }

        do {
            let (domains, cidrs) = try await Self.fetchAndParseRemoteRuleSet(
                url: parsedURL,
                userAgent: "XenZVPN/\(appVersion) (iOS; Xray \(Self.xrayCoreVersionString()))"
            )
            guard let idx = settings.remoteRuleSets.firstIndex(where: { $0.id == id }) else { return }
            settings.remoteRuleSets[idx].cachedDomains = domains
            settings.remoteRuleSets[idx].cachedCIDRs = cidrs
            settings.remoteRuleSets[idx].ruleCount = domains.count + cidrs.count
            settings.remoteRuleSets[idx].lastUpdated = Date()
            save()
            showToast("Updated \"\(settings.remoteRuleSets[idx].name)\" (\(domains.count + cidrs.count) rules)")
        } catch {
            showToast("Rule-set refresh failed: \(error.localizedDescription)")
        }
    }

    func refreshAllRemoteRuleSets() async {
        let enabledIDs = settings.remoteRuleSets.filter(\.enabled).map(\.id)
        for id in enabledIDs {
            await refreshRemoteRuleSet(id: id)
        }
    }

    func toggleRemoteRuleSet(id: UUID) {
        guard let idx = settings.remoteRuleSets.firstIndex(where: { $0.id == id }) else { return }
        settings.remoteRuleSets[idx].enabled.toggle()
        save()
    }

    func removeRemoteRuleSet(id: UUID) {
        settings.remoteRuleSets.removeAll { $0.id == id }
        save()
    }

    nonisolated private static func fetchAndParseRemoteRuleSet(
        url: URL,
        userAgent: String
    ) async throws -> (domains: [String], cidrs: [String]) {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 35
        let redirectDelegate = FetchRedirectDelegate(initialHost: url.host, allowLocalHost: false)
        let boundedDelegate = BoundedDataDelegate(maxBytes: maxRuleSetBytes, redirectDelegate: redirectDelegate)
        let ruleSession = URLSession(configuration: config, delegate: boundedDelegate, delegateQueue: nil)
        defer { ruleSession.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 20)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("text/plain, text/yaml, */*", forHTTPHeaderField: "Accept")

        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await boundedDelegate.fetch(session: ruleSession, request: request)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if let blockReason = redirectDelegate.securityBlockReason {
                throw NSError(domain: "RemoteRuleSet", code: 403, userInfo: [NSLocalizedDescriptionKey: blockReason])
            }
            throw error
        }
        if let blockReason = redirectDelegate.securityBlockReason {
            throw NSError(domain: "RemoteRuleSet", code: 403, userInfo: [NSLocalizedDescriptionKey: blockReason])
        }
        guard let http = response as? HTTPURLResponse else {
            throw NSError(domain: "RemoteRuleSet", code: 2, userInfo: [NSLocalizedDescriptionKey: "Invalid HTTP response."])
        }
        guard (200...299).contains(http.statusCode) else {
            throw NSError(domain: "RemoteRuleSet", code: http.statusCode, userInfo: [
                NSLocalizedDescriptionKey: "Rule-set server returned HTTP \(http.statusCode).",
            ])
        }
        guard data.count <= maxRuleSetBytes else {
            throw NSError(domain: "RemoteRuleSet", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Rule-set exceeds the 5 MB safety limit.",
            ])
        }
        guard let text = String(data: data, encoding: .utf8), !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw NSError(domain: "RemoteRuleSet", code: 422, userInfo: [
                NSLocalizedDescriptionKey: "Rule-set payload is empty or non-UTF8.",
            ])
        }
        let parsed = parseRuleSetContent(text)
        guard !parsed.domains.isEmpty || !parsed.cidrs.isEmpty else {
            throw NSError(domain: "RemoteRuleSet", code: 422, userInfo: [
                NSLocalizedDescriptionKey: "No valid domain or IP CIDR rules found in rule-set.",
            ])
        }
        return parsed
    }

    /// Parses plain text, Clash rule-provider YAML (`payload:` list), Surge (`DOMAIN-SUFFIX,...`, `IP-CIDR,...`),
    /// and AdGuard (`||example.com^`) lists into normalized Xray `domain` and `ip` entries.
    nonisolated static func parseRuleSetContent(_ text: String) -> (domains: [String], cidrs: [String]) {
        let maxTotalRules = 25_000
        var domains: [String] = []
        var cidrs: [String] = []
        var seenDomains = Set<String>()
        var seenCIDRs = Set<String>()

        func addDomain(_ value: String) {
            guard domains.count + cidrs.count < maxTotalRules else { return }
            let clean = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !clean.isEmpty, clean.count <= 255, !clean.contains(" ") else { return }
            if seenDomains.insert(clean).inserted {
                domains.append(clean)
            }
        }

        func addCIDR(_ value: String) {
            guard domains.count + cidrs.count < maxTotalRules else { return }
            let clean = value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !clean.isEmpty, isValidIPOrCIDR(clean) else { return }
            if seenCIDRs.insert(clean).inserted {
                cidrs.append(clean)
            }
        }

        for rawLine in text.split(whereSeparator: \.isNewline) {
            if domains.count + cidrs.count >= maxTotalRules { break }
            var line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") || line.hasPrefix("!") || line.hasPrefix(";") {
                continue
            }
            if line.lowercased() == "payload:" { continue }

            // Strip Clash YAML list bullet + quotes: `- 'DOMAIN-SUFFIX,example.com'` or `- '+.example.com'`
            if line.hasPrefix("- ") {
                line = String(line.dropFirst(2)).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if (line.hasPrefix("'") && line.hasSuffix("'")) || (line.hasPrefix("\"") && line.hasSuffix("\"")) {
                line = String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if line.isEmpty { continue }

            // AdGuard / hosts syntax: `||example.com^` (skip exception rules `@@...`)
            if line.hasPrefix("@@") { continue }
            if line.hasPrefix("||") {
                var host = String(line.dropFirst(2))
                if let caret = host.firstIndex(of: "^") {
                    host = String(host[..<caret])
                }
                if let dollar = host.firstIndex(of: "$") {
                    host = String(host[..<dollar])
                }
                if host.contains(".") && !host.contains("/") && !host.contains("*") {
                    addDomain("domain:\(host)")
                }
                continue
            }

            // Surge / Clash rule-provider CSV syntax: `TYPE,VALUE[,no-resolve]`
            if line.contains(",") {
                let parts = line.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
                guard parts.count >= 2 else { continue }
                let ruleType = parts[0].uppercased()
                let value = parts[1]
                switch ruleType {
                case "DOMAIN":
                    addDomain("full:\(value)")
                case "DOMAIN-SUFFIX":
                    addDomain("domain:\(value)")
                case "DOMAIN-KEYWORD":
                    addDomain("keyword:\(value)")
                case "IP-CIDR", "IP-CIDR6":
                    addCIDR(value)
                default:
                    break
                }
                continue
            }

            // Clash domain-behavior wildcard prefixes: `+.example.com`, `.example.com`
            if line.hasPrefix("+.") {
                let suffix = String(line.dropFirst(2))
                if suffix.contains(".") { addDomain("domain:\(suffix)") }
                continue
            }
            if line.hasPrefix(".") {
                let suffix = String(line.dropFirst())
                if suffix.contains(".") { addDomain("domain:\(suffix)") }
                continue
            }

            // Already Xray-prefixed rules
            if line.hasPrefix("domain:") || line.hasPrefix("full:") || line.hasPrefix("keyword:") || line.hasPrefix("geosite:") {
                addDomain(line)
                continue
            }

            // Plain IP / CIDR or plain domain / hosts line (`0.0.0.0 ad.example.com`)
            if isValidIPOrCIDR(line) {
                addCIDR(line)
                continue
            }

            let tokens = line.split(whereSeparator: \.isWhitespace)
            if tokens.count >= 2 && (tokens[0] == "0.0.0.0" || tokens[0] == "127.0.0.1") {
                let host = String(tokens[1])
                if host.contains(".") && host != "localhost" {
                    addDomain("domain:\(host)")
                }
            } else if tokens.count == 1 && line.contains(".") && !line.contains("/") && !line.contains(":") {
                addDomain("domain:\(line)")
            }
        }

        return (domains, cidrs)
    }

    nonisolated private static func isValidIPOrCIDR(_ candidate: String) -> Bool {
        let parts = candidate.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        let ipPart = String(parts[0])
        guard !ipPart.isEmpty else { return false }
        var v4 = in_addr()
        if inet_pton(AF_INET, ipPart, &v4) == 1 {
            if parts.count == 2 {
                guard !parts[1].isEmpty, let prefix = Int(parts[1]), (0...32).contains(prefix) else { return false }
            }
            return true
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, ipPart, &v6) == 1 {
            if parts.count == 2 {
                guard !parts[1].isEmpty, let prefix = Int(parts[1]), (0...128).contains(prefix) else { return false }
            }
            return true
        }
        return false
    }

    // MARK: - GeoIP / GeoSite Asset Downloader (SHA-256 + Protobuf Validated, Section 4.4)

    func downloadGeoAssetsIfDue(maxAgeDays: Int = 7) async {
        guard !Task.isCancelled else { return }
        let clampedDays = max(1, maxAgeDays)
        let maxAgeSeconds = TimeInterval(clampedDays) * 86_400
        let needIP = geoAssetNeedsUpdate(at: store.geoIPURL, maxAgeSeconds: maxAgeSeconds)
        let needSite = geoAssetNeedsUpdate(at: store.geoSiteURL, maxAgeSeconds: maxAgeSeconds)
        if needIP || needSite {
            _ = await downloadGeoAssets(downloadIP: needIP, downloadSite: needSite)
        }
    }

    private func geoAssetNeedsUpdate(at url: URL, maxAgeSeconds: TimeInterval) -> Bool {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path),
              let attrs = try? fm.attributesOfItem(atPath: url.path),
              let modDate = attrs[.modificationDate] as? Date,
              let size = (attrs[.size] as? NSNumber)?.int64Value,
              size >= Int64(Self.minGeoAssetBytes)
        else {
            return true
        }
        return Date().timeIntervalSince(modDate) >= maxAgeSeconds
    }

    @discardableResult
    func downloadGeoAssets(downloadIP: Bool = true, downloadSite: Bool = true) async -> Result<String, Error> {
        guard downloadIP || downloadSite else {
            return .success("Geo databases are already up to date.")
        }
        guard !isDownloadingGeoAssets else {
            return .failure(makeError("Geo database download is already in progress.", code: 409))
        }
        isDownloadingGeoAssets = true
        defer { isDownloadingGeoAssets = false }

        store.ensureDirectories()
        let geoIPDest = store.geoIPURL
        let geoSiteDest = store.geoSiteURL
        let tempDir = store.tempDirectory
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
            var parts: [String] = []
            if downloadIP {
                let ipBytes = try await Self.downloadGeoFileAtomically(
                    fileName: "geoip.dat",
                    mirrors: geoIPMirrors,
                    destinationURL: geoIPDest,
                    tempDirectory: tempDir,
                    requiredEntries: ["us", "cn", "private"],
                    userAgent: userAgent
                )
                parts.append(String(format: "geoip.dat (%.1f MB)", Double(ipBytes) / (1024.0 * 1024.0)))
            }
            if Task.isCancelled { throw CancellationError() }
            if downloadSite {
                let siteBytes = try await Self.downloadGeoFileAtomically(
                    fileName: "geosite.dat",
                    mirrors: geoSiteMirrors,
                    destinationURL: geoSiteDest,
                    tempDirectory: tempDir,
                    requiredEntries: ["google", "cn"],
                    userAgent: userAgent
                )
                parts.append(String(format: "geosite.dat (%.1f MB)", Double(siteBytes) / (1024.0 * 1024.0)))
            }
            geoAssetsUpdatedAt = Date()
            let summary = "Updated & verified " + parts.joined(separator: " & ")
            showToast(summary)
            return .success(summary)
        } catch is CancellationError {
            return .failure(CancellationError())
        } catch {
            if let urlErr = error as? URLError, urlErr.code == .cancelled {
                return .failure(CancellationError())
            }
            showToast("Geo update failed: \(error.localizedDescription)")
            return .failure(error)
        }
    }

    nonisolated private static func fetchExpectedSHA256(
        checksumURLString: String,
        userAgent: String
    ) async -> String? {
        guard let url = URL(string: checksumURLString) else { return nil }
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 20
        let bounded = BoundedDataDelegate(maxBytes: 16 * 1024)
        let session = URLSession(configuration: config, delegate: bounded, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 15)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")

        guard let (data, response) = try? await bounded.fetch(session: session, request: request),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let text = String(data: data, encoding: .utf8)
        else {
            return nil
        }
        let firstToken = text
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: \.isWhitespace)
            .first
            .map { String($0).lowercased() } ?? ""
        guard firstToken.count == 64,
              firstToken.allSatisfy({ $0.isHexDigit })
        else {
            return nil
        }
        return firstToken
    }

    nonisolated private static func streamSHA256Hex(of fileURL: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var hasher = SHA256()
        let chunkSize = 64 * 1024
        while true {
            let chunk = try handle.read(upToCount: chunkSize) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    nonisolated private static func downloadGeoFileAtomically(
        fileName: String,
        mirrors: [String],
        destinationURL: URL,
        tempDirectory: URL,
        requiredEntries: Set<String>,
        userAgent: String
    ) async throws -> Int64 {
        let fm = FileManager.default
        try fm.createDirectory(at: tempDirectory, withIntermediateDirectories: true)

        var lastError: Error = NSError(domain: "GeoAssetDownloader", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Failed to download and verify \(fileName) from all mirrors.",
        ])

        for mirror in mirrors {
            if Task.isCancelled { throw CancellationError() }
            guard let url = URL(string: mirror) else { continue }
            let checksumURL = mirror + ".sha256sum"
            guard let expectedSHA256 = await fetchExpectedSHA256(
                checksumURLString: checksumURL,
                userAgent: userAgent
            ) else {
                if Task.isCancelled { throw CancellationError() }
                lastError = NSError(domain: "GeoAssetDownloader", code: 424, userInfo: [
                    NSLocalizedDescriptionKey: "\(fileName): failed to fetch valid SHA-256 checksum from mirror.",
                ])
                continue
            }

            let config = URLSessionConfiguration.ephemeral
            config.urlCache = nil
            config.httpCookieStorage = nil
            config.httpShouldSetCookies = false
            config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            config.tlsMinimumSupportedProtocolVersion = .TLSv12
            config.timeoutIntervalForRequest = 45
            config.timeoutIntervalForResource = 120

            let verifiedTempURL = tempDirectory.appendingPathComponent(".\(fileName).verify.\(UUID().uuidString)")
            defer { try? fm.removeItem(at: verifiedTempURL) }
            let delegate = BoundedGeoDownloadDelegate(
                maxBytes: Int64(maxGeoAssetBytes),
                destinationTempURL: verifiedTempURL
            )
            let downloadSession = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
            defer { downloadSession.finishTasksAndInvalidate() }

            var request = URLRequest(url: url, timeoutInterval: 45)
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            request.setValue(userAgent, forHTTPHeaderField: "User-Agent")

            do {
                let (downloadedURL, http) = try await delegate.download(session: downloadSession, request: request)

                guard (200...299).contains(http.statusCode) else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: http.statusCode, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName): mirror returned HTTP \(http.statusCode).",
                    ])
                    continue
                }

                let attrs = try fm.attributesOfItem(atPath: downloadedURL.path)
                let byteSize = (attrs[.size] as? NSNumber)?.int64Value ?? 0
                guard byteSize >= Int64(minGeoAssetBytes), byteSize <= Int64(maxGeoAssetBytes) else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: 422, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName) size (\(byteSize) B) is outside valid range.",
                    ])
                    continue
                }

                // Reject HTML error pages mistakenly returned with HTTP 200.
                if let handle = try? FileHandle(forReadingFrom: downloadedURL) {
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

                // Verify SHA-256 stream digest AND protobuf structure directly on downloaded file before atomic swap.
                let actualSHA256 = try streamSHA256Hex(of: downloadedURL)
                guard actualSHA256 == expectedSHA256 else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: 409, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName) SHA-256 verification failed on mirror.",
                    ])
                    continue
                }

                guard SharedContainerStore.validateGeoDataFile(
                    at: downloadedURL,
                    minEntries: 5,
                    requiredAnyOf: requiredEntries
                ) else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: 422, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName) failed protobuf structural validation.",
                    ])
                    continue
                }

                let parentDir = destinationURL.deletingLastPathComponent()
                try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)
                let stagedURL = parentDir.appendingPathComponent(".\(fileName).tmp.\(UUID().uuidString)")
                defer { try? fm.removeItem(at: stagedURL) }
                try fm.moveItem(at: downloadedURL, to: stagedURL)

                if fm.fileExists(atPath: destinationURL.path) {
                    _ = try fm.replaceItemAt(destinationURL, withItemAt: stagedURL)
                } else {
                    try fm.moveItem(at: stagedURL, to: destinationURL)
                }
                return byteSize
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                if let urlErr = error as? URLError, urlErr.code == .cancelled {
                    throw CancellationError()
                }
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
        let sanitized = UniversalLinkResolver.sanitizeInput(url.absoluteString)
        do {
            try await importUniversalInput(sanitized, source: .deepLink)
        } catch SubscriptionSecurityError.insecureCleartextHTTP(let detectedURL) {
            pendingInsecureImport = (raw: sanitized, url: detectedURL, source: .deepLink)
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
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            if let urlErr = error as? URLError, urlErr.code == .cancelled {
                throw CancellationError()
            }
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
            if Task.isCancelled { throw CancellationError() }
            var request = URLRequest(url: url, timeoutInterval: 20)
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
            request.setValue("*/*", forHTTPHeaderField: "Accept")
            if let hwidValue, !hwidValue.isEmpty {
                request.setValue(hwidValue, forHTTPHeaderField: "x-hwid")
                request.setValue("iOS", forHTTPHeaderField: "x-device-os")
                request.setValue(osVersion, forHTTPHeaderField: "x-ver-os")
                request.setValue(deviceModel, forHTTPHeaderField: "x-device-model")
            }

            let redirectDelegate = FetchRedirectDelegate(initialHost: url.host, allowLocalHost: allowLocalHost)
            let boundedDelegate = BoundedDataDelegate(maxBytes: Self.maxPayloadBytes, redirectDelegate: redirectDelegate)
            let reqConfig = URLSessionConfiguration.ephemeral
            reqConfig.urlCache = nil
            reqConfig.httpCookieStorage = nil
            reqConfig.httpShouldSetCookies = false
            reqConfig.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            reqConfig.tlsMinimumSupportedProtocolVersion = .TLSv12
            reqConfig.timeoutIntervalForRequest = 20
            reqConfig.timeoutIntervalForResource = 35
            let reqSession = URLSession(configuration: reqConfig, delegate: boundedDelegate, delegateQueue: nil)
            defer { reqSession.finishTasksAndInvalidate() }

            let data: Data
            let response: URLResponse
            do {
                (data, response) = try await boundedDelegate.fetch(session: reqSession, request: request)
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                if let urlErr = error as? URLError, urlErr.code == .cancelled {
                    throw CancellationError()
                }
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

    private static var sharedKeychainAccessGroup: String? {
        SharedContainerStore.shared.sharedKeychainAccessGroup
    }

    private static func isAccessGroupFallbackStatus(_ status: OSStatus) -> Bool {
        status == errSecMissingEntitlement || status == errSecParam || status == errSecNotAvailable
    }

    private static func baseKeychainQuery(service: String, account: String, accessGroup: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private static func upsertKeychainData(
        _ data: Data,
        service: String,
        account: String,
        accessGroup: String?
    ) -> OSStatus {
        let query = baseKeychainQuery(service: service, account: account, accessGroup: accessGroup)
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(addQuery as CFDictionary, nil)
        }
        return updateStatus
    }

    private static func readKeychainDataWithMigration(service: String, account: String) -> Data? {
        let accessGroup = sharedKeychainAccessGroup
        if let accessGroup {
            var groupQuery = baseKeychainQuery(service: service, account: account, accessGroup: accessGroup)
            groupQuery[kSecReturnData as String] = true
            groupQuery[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let groupStatus = SecItemCopyMatching(groupQuery as CFDictionary, &item)
            if groupStatus == errSecSuccess, let found = item as? Data {
                return found
            }
            if groupStatus != errSecItemNotFound && !isAccessGroupFallbackStatus(groupStatus) {
                return nil
            }
        }

        // Fallback lookup for ungrouped / legacy items (TrollStore, unsigned, or pre-migration installs).
        var legacyQuery = baseKeychainQuery(service: service, account: account, accessGroup: nil)
        legacyQuery[kSecReturnData as String] = true
        legacyQuery[kSecReturnAttributes as String] = true
        legacyQuery[kSecMatchLimit as String] = kSecMatchLimitOne
        var legacyItem: CFTypeRef?
        let legacyStatus = SecItemCopyMatching(legacyQuery as CFDictionary, &legacyItem)
        guard legacyStatus == errSecSuccess,
              let dict = legacyItem as? [String: Any],
              let found = dict[kSecValueData as String] as? Data
        else {
            return nil
        }

        if let accessGroup {
            let legacyGroup = dict[kSecAttrAccessGroup as String] as? String
            if legacyGroup != accessGroup,
               upsertKeychainData(found, service: service, account: account, accessGroup: accessGroup) == errSecSuccess,
               let legacyGroup,
               !legacyGroup.isEmpty
            {
                SecItemDelete(baseKeychainQuery(service: service, account: account, accessGroup: legacyGroup) as CFDictionary)
            }
        }
        return found
    }

    private static func writeKeychainData(_ data: Data, service: String, account: String) -> OSStatus {
        if let accessGroup = sharedKeychainAccessGroup {
            let groupStatus = upsertKeychainData(data, service: service, account: account, accessGroup: accessGroup)
            if groupStatus == errSecSuccess || !isAccessGroupFallbackStatus(groupStatus) {
                return groupStatus
            }
        }
        return upsertKeychainData(data, service: service, account: account, accessGroup: nil)
    }

    private static func deleteKeychainData(service: String, account: String) {
        if let accessGroup = sharedKeychainAccessGroup {
            SecItemDelete(baseKeychainQuery(service: service, account: account, accessGroup: accessGroup) as CFDictionary)
        }
        SecItemDelete(baseKeychainQuery(service: service, account: account, accessGroup: nil) as CFDictionary)
    }

    private func loadOrCreateDeviceHWID() -> String? {
        if let data = Self.readKeychainDataWithMigration(
            service: Self.hwidKeychainService,
            account: Self.hwidKeychainAccount
        ),
           let existing = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !existing.isEmpty
        {
            return existing
        }

        let generated = UUID().uuidString.lowercased()
        guard let data = generated.data(using: .utf8) else {
            return nil
        }
        let status = Self.writeKeychainData(
            data,
            service: Self.hwidKeychainService,
            account: Self.hwidKeychainAccount
        )
        guard status == errSecSuccess else {
            return nil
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
        guard let trimmed = urlString?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              let data = trimmed.data(using: .utf8)
        else {
            return
        }
        let legacyKey = Self.fallbackURLDefaultsPrefix + subscriptionID.uuidString
        let status = Self.writeKeychainData(
            data,
            service: Self.fallbackURLKeychainService,
            account: subscriptionID.uuidString
        )
        if status == errSecSuccess {
            UserDefaults.standard.removeObject(forKey: legacyKey)
        }
    }

    private func loadFallbackURL(for subscriptionID: UUID) -> String? {
        let legacyKey = Self.fallbackURLDefaultsPrefix + subscriptionID.uuidString
        if let data = Self.readKeychainDataWithMigration(
            service: Self.fallbackURLKeychainService,
            account: subscriptionID.uuidString
        ),
           let stored = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !stored.isEmpty
        {
            UserDefaults.standard.removeObject(forKey: legacyKey)
            return stored
        }
        guard let legacy = UserDefaults.standard.string(forKey: legacyKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !legacy.isEmpty
        else {
            return nil
        }
        if let data = legacy.data(using: .utf8),
           Self.writeKeychainData(
               data,
               service: Self.fallbackURLKeychainService,
               account: subscriptionID.uuidString
           ) == errSecSuccess
        {
            UserDefaults.standard.removeObject(forKey: legacyKey)
        }
        return legacy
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
        case .shareExtension: return "Shared Import"
        }
    }

    private func validateSubscriptionURL(_ raw: String, allowLocalHost: Bool) -> URL? {
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard let url = URL(string: sanitized),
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

    @discardableResult
    func addOrMergeManualNodes(
        _ nodes: [VPNNode],
        groupName: String,
        targetSubscriptionID: UUID? = nil
    ) -> (added: Int, skippedDuplicates: Int) {
        guard !nodes.isEmpty else { return (0, 0) }
        let uniqueIncoming = Self.deduplicateNodes(nodes)
        let targetIdx: Int? = {
            if let targetSubscriptionID,
               let exactIdx = subscriptions.firstIndex(where: { !$0.isRemote && $0.id == targetSubscriptionID })
            {
                return exactIdx
            }
            return subscriptions.firstIndex(where: { !$0.isRemote && $0.name == groupName })
        }()

        if uniqueIncoming.count == 1, let single = uniqueIncoming.first {
            let key = single.deduplicationKey
            // Check target local profile first, then any other local profile so pasting the same URI twice never duplicates.
            if let targetIdx,
               let existing = subscriptions[targetIdx].nodes.first(where: { $0.deduplicationKey == key })
            {
                activeSubscriptionID = subscriptions[targetIdx].id
                activeNodeID = existing.id
                normalizeSelection()
                save()
                return (0, nodes.count)
            }
            if let otherSub = subscriptions.first(where: { !$0.isRemote && $0.nodes.contains(where: { $0.deduplicationKey == key }) }),
               let existing = otherSub.nodes.first(where: { $0.deduplicationKey == key })
            {
                activeSubscriptionID = otherSub.id
                activeNodeID = existing.id
                normalizeSelection()
                save()
                return (0, nodes.count)
            }
        }

        if let idx = targetIdx {
            let subID = subscriptions[idx].id
            var existingKeys = Set(subscriptions[idx].nodes.map(\.deduplicationKey))
            var toAppend: [VPNNode] = []
            toAppend.reserveCapacity(uniqueIncoming.count)
            for node in uniqueIncoming {
                let key = node.deduplicationKey
                if existingKeys.insert(key).inserted {
                    var copy = node
                    copy.subscriptionID = subID
                    toAppend.append(copy)
                }
            }
            let skipped = max(0, nodes.count - toAppend.count)
            if !toAppend.isEmpty {
                subscriptions[idx].nodes.append(contentsOf: toAppend)
                subscriptions[idx].lastUpdated = Date()
                activeSubscriptionID = subID
                activeNodeID = toAppend.first(where: \.isXraySupported)?.id ?? toAppend.first?.id
            } else if let firstKey = uniqueIncoming.first?.deduplicationKey,
                      let existingMatch = subscriptions[idx].nodes.first(where: { $0.deduplicationKey == firstKey })
            {
                activeSubscriptionID = subID
                activeNodeID = existingMatch.id
            } else {
                activeSubscriptionID = subID
                activeNodeID = subscriptions[idx].nodes.first(where: \.isXraySupported)?.id ?? subscriptions[idx].nodes.first?.id
            }
            normalizeSelection()
            save()
            return (toAppend.count, skipped)
        } else {
            let subID = UUID()
            let tagged = uniqueIncoming.map { node -> VPNNode in
                var copy = node
                copy.subscriptionID = subID
                return copy
            }
            let skipped = max(0, nodes.count - tagged.count)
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
            activeNodeID = tagged.first(where: \.isXraySupported)?.id ?? tagged.first?.id
            normalizeSelection()
            save()
            return (tagged.count, skipped)
        }
    }

    private func appendManualNodes(_ nodes: [VPNNode], groupName: String) {
        _ = addOrMergeManualNodes(nodes, groupName: groupName)
    }

    private func ownerSubscriptionID(for nodeID: UUID) -> UUID? {
        subscriptions.first(where: { $0.nodes.contains(where: { $0.id == nodeID }) })?.id
    }

    private func normalizeSelection() {
        let nodes = allNodes
        guard !nodes.isEmpty else {
            activeNodeID = nil
            if let activeSubscriptionID, !subscriptions.contains(where: { $0.id == activeSubscriptionID }) {
                self.activeSubscriptionID = subscriptions.first?.id
            } else if activeSubscriptionID == nil {
                activeSubscriptionID = subscriptions.first?.id
            }
            return
        }

        if let activeNodeID, let ownerID = ownerSubscriptionID(for: activeNodeID) {
            activeSubscriptionID = ownerID
        } else {
            let fallbackNode = nodes.first(where: \.isXraySupported) ?? nodes.first
            activeNodeID = fallbackNode?.id
            activeSubscriptionID = fallbackNode.flatMap { ownerSubscriptionID(for: $0.id) } ?? subscriptions.first?.id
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
