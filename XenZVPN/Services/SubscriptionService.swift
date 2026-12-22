import Foundation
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

    @Published var subscriptions: [SubscriptionProfile] = []
    @Published var activeSubscriptionID: UUID?
    @Published var activeNodeID: UUID?
    @Published var settings: VPNSettings = VPNSettings()
    @Published var isRefreshing = false
    @Published var isTestingLatency = false
    @Published var toastMessage: String?

    private var toastTask: Task<Void, Never>?
    private let store = SharedContainerStore.shared
    private let session: URLSession
    private let sessionDelegate = SubscriptionSessionDelegate()
    private let persistenceQueue = DispatchQueue(label: "com.xenzvpn.ios.persistence", qos: .utility)

    init() {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 35
        config.httpAdditionalHeaders = [
            "User-Agent": "XenZVPN/\(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.3") (iOS; sing-box 1.14.10)",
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

    func load() {
        let state = store.loadAppState()
        subscriptions = state.subscriptions
        settings = state.settings
        activeSubscriptionID = state.activeSubscriptionID
        activeNodeID = state.activeNodeID
        normalizeSelection()
    }

    func save() {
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

    func updateSettings(_ update: (inout VPNSettings) -> Void) {
        update(&settings)
        save()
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
                UsageAlerts.check(subscriptions[idx])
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

    func deleteSubscription(_ id: UUID) {
        subscriptions.removeAll { $0.id == id }
        normalizeSelection()
        save()
    }

    func deleteNode(_ nodeID: UUID, from subscriptionID: UUID) {
        guard let idx = subscriptions.firstIndex(where: { $0.id == subscriptionID }) else { return }
        subscriptions[idx].nodes.removeAll { $0.id == nodeID }
        if activeNodeID == nodeID {
            activeNodeID = subscriptions[idx].nodes.first?.id ?? allNodes.first?.id
        }
        save()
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

    func testLatency(for subscriptionID: UUID? = nil) async {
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

        let results = await LatencyTester.measureAll(nodes: targetNodes)
        for sIdx in subscriptions.indices {
            if let subscriptionID, subscriptions[sIdx].id != subscriptionID { continue }
            for nIdx in subscriptions[sIdx].nodes.indices {
                let id = subscriptions[sIdx].nodes[nIdx].id
                if let ms = results[id] {
                    subscriptions[sIdx].nodes[nIdx].latencyMs = ms
                } else {
                    subscriptions[sIdx].nodes[nIdx].latencyMs = -1
                }
            }
        }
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
        toastMessage = message
        toastTask?.cancel()
        toastTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard !Task.isCancelled else { return }
            self?.toastMessage = nil
        }
    }
}

private extension String {
    var nonEmpty: String? {
        isEmpty ? nil : self
    }
}

extension SubscriptionService {
    func updateNode(_ node: VPNNode) {
        for s in subscriptions.indices {
            if let n = subscriptions[s].nodes.firstIndex(where: { $0.id == node.id }) {
                subscriptions[s].nodes[n] = node
                save()
                showToast("Saved \"\(node.name)\"")
                return
            }
        }
    }

    func duplicateNode(_ node: VPNNode, in subscriptionID: UUID) {
        guard let s = subscriptions.firstIndex(where: { $0.id == subscriptionID }),
              let n = subscriptions[s].nodes.firstIndex(where: { $0.id == node.id }) else { return }
        var copy = node
        copy.id = UUID()
        copy.name = node.name + " Copy"
        copy.latencyMs = nil
        subscriptions[s].nodes.insert(copy, at: n + 1)
        save()
        showToast("Duplicated \"\(node.name)\"")
    }

    // MARK: - Backup

    func exportBackupData() -> Data? {
        let state = PersistedAppState(
            subscriptions: subscriptions,
            activeNodeID: activeNodeID,
            activeSubscriptionID: activeSubscriptionID,
            settings: settings
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try? encoder.encode(state)
    }

    func importBackup(_ data: Data) {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let state = try? decoder.decode(PersistedAppState.self, from: data) else {
            showToast("Invalid backup file")
            return
        }
        subscriptions = state.subscriptions
        settings = state.settings
        activeSubscriptionID = state.activeSubscriptionID
        activeNodeID = state.activeNodeID
        normalizeSelection()
        save()
        showToast("Backup restored (\(state.subscriptions.count) subscriptions)")
    }
}
