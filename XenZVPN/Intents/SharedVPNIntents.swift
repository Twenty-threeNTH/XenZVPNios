import AppIntents
import Darwin
import Foundation
@preconcurrency import NetworkExtension
import os
import WidgetKit
import XenZCore

public enum RoutingModeAppEnum: String, AppEnum {
    case rule
    case global
    case direct

    public static var typeDisplayRepresentation: TypeDisplayRepresentation {
        "Routing Mode"
    }

    public static var caseDisplayRepresentations: [RoutingModeAppEnum: DisplayRepresentation] {
        [
            .rule: "Smart (Auto)",
            .global: "All Traffic",
            .direct: "Bypass All",
        ]
    }

    public var routingMode: RoutingMode {
        switch self {
        case .rule: return .rule
        case .global: return .global
        case .direct: return .direct
        }
    }
}

public enum CoreEngineAppEnum: String, AppEnum {
    case auto
    case preferXray
    case preferSingBox

    public static var typeDisplayRepresentation: TypeDisplayRepresentation {
        "Core Engine"
    }

    public static var caseDisplayRepresentations: [CoreEngineAppEnum: DisplayRepresentation] {
        [
            .auto: "Auto (Smart Select)",
            .preferXray: "Prefer Xray-core",
            .preferSingBox: "Prefer sing-box",
        ]
    }

    public var corePreference: CoreEnginePreference {
        switch self {
        case .auto: return .auto
        case .preferXray: return .preferXray
        case .preferSingBox: return .preferSingBox
        }
    }
}

public enum VPNIntentController {
    private static let tcpProbeQueue = DispatchQueue(label: "com.xenzvpn.ios.intents.tcpprobe", qos: .utility)

    private struct BuiltEnvelope: Sendable {
        let configJSON: String
        let activeCore: ActiveCoreEngine
    }

    private static func loadManager() async throws -> NETunnelProviderManager {
        let store = SharedContainerStore.shared
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        if let exact = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == store.tunnelBundleIdentifier
        }) {
            return exact
        }
        if let byName = managers.first(where: { $0.localizedDescription == "XenZVPN" }) {
            return byName
        }
        throw NSError(domain: "XenZVPNIntents", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Open XenZVPN once to install the VPN profile first.",
        ])
    }

    private static func statusSnapshot(for status: NEVPNStatus) -> (isConnected: Bool, text: String) {
        switch status {
        case .connected:
            return (true, "Connected")
        case .connecting, .reasserting:
            return (true, "Connecting…")
        default:
            return (false, "Disconnected")
        }
    }

    public static func currentConnectedState() async -> Bool {
        guard let manager = try? await loadManager() else {
            return SharedContainerStore.shared.loadWidgetStatus()?.isConnected ?? false
        }
        return statusSnapshot(for: manager.connection.status).isConnected
    }

    private static func buildFreshPlan(from state: PersistedAppState, store: SharedContainerStore) throws -> BuiltEnvelope {
        let activeSub = state.activeSubscriptionID.flatMap { id in
            state.subscriptions.first(where: { $0.id == id })
        } ?? state.subscriptions.first
        let networkHasIPv4 = NetworkInterfaceProbe.hasActiveIPv4()
        let nodes = state.activeNodesForConfig
        let plan = try DualCorePlanner.buildPlan(
            nodes: nodes,
            activeNodeID: state.activeNodeID,
            activeSubscription: activeSub,
            settings: state.settings,
            geoAssets: store.geoAssetAvailability,
            networkHasIPv4: networkHasIPv4,
            highMemoryProfile: false,
            quarantinedNodeIDs: store.activeQuarantinedNodeIDs()
        )
        let envelopeJSON = try plan.encodedEnvelopeJSON(allowSidecar: false)
        return BuiltEnvelope(configJSON: envelopeJSON, activeCore: plan.effectiveCoreBadge)
    }

    private static func buildFreshConfig(from state: PersistedAppState, store: SharedContainerStore) throws -> String {
        try buildFreshPlan(from: state, store: store).configJSON
    }

    private static func reloadSystemSurfaces() {
        WidgetCenter.shared.reloadAllTimelines()
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadAllControls()
        }
    }

    public static func connect() async throws {
        let store = SharedContainerStore.shared
        let manager = try await loadManager()
        let state = store.loadAppState()
        let built = try buildFreshPlan(from: state, store: store)

        store.clearCrashLoopState()
        let options: [String: NSObject] = [
            "configContent": built.configJSON as NSString,
            "ipcSecret": store.loadOrCreateIPCSecret() as NSString,
        ]
        try manager.connection.startVPNTunnel(options: options)
        try? store.saveActiveConfig(built.configJSON)
        store.activeCoreBadge = built.activeCore.shortTag
        persistStatus(isConnected: true, statusText: "Connecting…")
    }

    public static func disconnect() async throws {
        let manager = try await loadManager()
        manager.connection.stopVPNTunnel()
        persistStatus(isConnected: false, statusText: "Disconnected")
    }

    public static func toggle() async throws -> Bool {
        let connected = await currentConnectedState()
        if connected {
            try await disconnect()
            return false
        } else {
            try await connect()
            return true
        }
    }

    public static func restart() async throws {
        let manager = try await loadManager()
        let store = SharedContainerStore.shared
        let state = store.loadAppState()
        // Validate config generation before stopping a live tunnel.
        let built = try buildFreshPlan(from: state, store: store)

        if manager.connection.status == .connected,
           let session = manager.connection as? NETunnelProviderSession,
           let data = built.configJSON.data(using: .utf8)
        {
            try await sendProviderMessageWithTimeout(session: session, data: data, timeoutSeconds: 12)
            try? store.saveActiveConfig(built.configJSON)
            store.activeCoreBadge = built.activeCore.shortTag
            persistStatus(isConnected: true, statusText: "Connected")
            return
        }
        manager.connection.stopVPNTunnel()
        try? await Task.sleep(nanoseconds: 600 * NSEC_PER_MSEC)
        try await connect()
    }

    private final class OneShotIntentGuard: Sendable {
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
        let guardBox = OneShotIntentGuard()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                guard guardBox.attach(continuation) else {
                    continuation.resume(throwing: CancellationError())
                    return
                }
                let timeoutTask = Task.detached {
                    try? await Task.sleep(nanoseconds: UInt64(timeoutSeconds * Double(NSEC_PER_SEC)))
                    guard !Task.isCancelled else { return }
                    guardBox.resume(throwing: NSError(domain: "XenZVPNIntent", code: 2, userInfo: [
                        NSLocalizedDescriptionKey: "Tunnel update timed out.",
                    ]))
                }
                guardBox.setTimeoutTask(timeoutTask)
                do {
                    try session.sendProviderMessage(data) { response in
                        if let response, !response.isEmpty {
                            let errText = String(data: response, encoding: .utf8)
                                ?? "Tunnel returned an unreadable error response."
                            guardBox.resume(throwing: NSError(domain: "XenZVPNIntent", code: 1, userInfo: [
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

    @discardableResult
    private static func hotReloadIfConnected(state: PersistedAppState, store: SharedContainerStore) async throws -> NEVPNStatus? {
        guard let manager = try? await loadManager() else {
            return nil
        }
        let status = manager.connection.status
        if status == .connected,
           let session = manager.connection as? NETunnelProviderSession
        {
            let built = try buildFreshPlan(from: state, store: store)
            guard let data = built.configJSON.data(using: .utf8) else {
                throw NSError(domain: "XenZVPNIntent", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "Failed to encode updated VPN configuration.",
                ])
            }
            try await sendProviderMessageWithTimeout(session: session, data: data, timeoutSeconds: 10)
            try? store.saveActiveConfig(built.configJSON)
            store.activeCoreBadge = built.activeCore.shortTag
        }
        return status
    }

    public static func pause(durationMinutes: Int) async throws -> Int {
        let clampedMinutes = max(1, min(240, durationMinutes))
        let manager = try await loadManager()
        manager.connection.stopVPNTunnel()
        if manager.isOnDemandEnabled {
            manager.isOnDemandEnabled = false
            try? await manager.saveToPreferences()
        }
        persistStatus(isConnected: false, statusText: "Paused (\(clampedMinutes)m)")
        return clampedMinutes
    }

    public static func cycleRoutingMode() async throws -> RoutingMode {
        let current = SharedContainerStore.shared.loadAppState().settings.routingMode
        let next: RoutingMode
        switch current {
        case .rule: next = .global
        case .global: next = .direct
        case .direct: next = .rule
        }
        try await setRoutingMode(next)
        return next
    }

    @discardableResult
    public static func selectFastestNode() async throws -> Bool {
        let store = SharedContainerStore.shared
        var state = store.loadAppState()
        guard !state.subscriptions.flatMap(\.nodes).isEmpty else {
            throw NSError(domain: "XenZVPNIntents", code: 404, userInfo: [
                NSLocalizedDescriptionKey: "No VPN servers configured. Import a subscription in XenZVPN first.",
            ])
        }
        state.settings.autoSelectFastest = true
        let liveStatus = try await hotReloadIfConnected(state: state, store: store)
        try? store.saveAppState(state)
        if let liveStatus {
            let snapshot = statusSnapshot(for: liveStatus)
            persistStatus(isConnected: snapshot.isConnected, statusText: snapshot.text)
        } else {
            let connected = await currentConnectedState()
            persistStatus(isConnected: connected, statusText: connected ? "Connected" : "Disconnected")
        }
        return liveStatus == .connected
    }

    @discardableResult
    public static func switchCoreEngine(_ preference: CoreEnginePreference) async throws -> Bool {
        let store = SharedContainerStore.shared
        var state = store.loadAppState()
        state.settings.coreEnginePreference = preference
        let liveStatus = try await hotReloadIfConnected(state: state, store: store)
        try? store.saveAppState(state)
        if let liveStatus {
            let snapshot = statusSnapshot(for: liveStatus)
            persistStatus(isConnected: snapshot.isConnected, statusText: snapshot.text)
        } else {
            reloadSystemSurfaces()
        }
        return liveStatus == .connected
    }

    public static func panicWipe() async throws {
        let store = SharedContainerStore.shared
        if let manager = try? await loadManager() {
            manager.connection.stopVPNTunnel()
            if manager.isOnDemandEnabled || !(manager.onDemandRules?.isEmpty ?? true) {
                manager.isOnDemandEnabled = false
                manager.onDemandRules = nil
                try? await manager.saveToPreferences()
            }
        }
        var state = store.loadAppState()
        if state.settings.onDemandEnabled {
            state.settings.onDemandEnabled = false
            try? store.saveAppState(state)
        }
        store.clearCrashLoopState()
        store.clearLastTunnelError()
        store.clearCachedExitIPSession()
        store.clearActiveConfig()
        store.geoAssetFallbackNotice = false
        store.activeCoreBadge = ActiveCoreEngine.xray.shortTag
        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: false,
            statusText: "Disconnected",
            activeServerName: "Not Selected",
            activeProtocol: "",
            routingMode: state.settings.routingMode,
            quotaSummary: nil,
            updatedAt: Date(),
            appearanceMode: state.settings.appearanceMode,
            accentTheme: state.settings.accentTheme
        ))
        reloadSystemSurfaces()
    }

    public static func setRoutingMode(_ mode: RoutingMode) async throws {
        let store = SharedContainerStore.shared
        var state = store.loadAppState()
        state.settings.routingMode = mode

        let liveStatus = try await hotReloadIfConnected(state: state, store: store)
        try? store.saveAppState(state)

        let existing = store.loadWidgetStatus() ?? WidgetVPNStatus()
        let snapshot = liveStatus.map(statusSnapshot(for:))
        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: snapshot?.isConnected ?? existing.isConnected,
            statusText: snapshot?.text ?? existing.statusText,
            activeServerName: existing.activeServerName,
            activeProtocol: existing.activeProtocol,
            routingMode: mode,
            quotaSummary: existing.quotaSummary,
            updatedAt: Date(),
            appearanceMode: state.settings.appearanceMode,
            accentTheme: state.settings.accentTheme
        ))
        reloadSystemSurfaces()
    }

    public static func selectServerByCountry(_ countryQuery: String) async throws -> String {
        let trimmed = countryQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw NSError(domain: "XenZVPNIntents", code: 400, userInfo: [
                NSLocalizedDescriptionKey: "Please specify a country name or region code (e.g., Japan, Singapore, US).",
            ])
        }

        let store = SharedContainerStore.shared
        var state = store.loadAppState()
        let allNodes = state.subscriptions.flatMap(\.nodes)
        guard !allNodes.isEmpty else {
            throw NSError(domain: "XenZVPNIntents", code: 404, userInfo: [
                NSLocalizedDescriptionKey: "No VPN servers configured. Import a subscription in XenZVPN first.",
            ])
        }

        let queryLower = trimmed.lowercased()
        let matches = allNodes.filter { node in
            guard node.isXraySupported else { return false }
            let group = NodeCountryResolver.resolve(for: node)
            if group.code.lowercased() == queryLower || group.name.lowercased().contains(queryLower) {
                return true
            }
            return node.displayName.lowercased().contains(queryLower)
                || node.name.lowercased().contains(queryLower)
        }

        guard let best = matches.min(by: { lhs, rhs in
            if lhs.isFavorite != rhs.isFavorite {
                return lhs.isFavorite && !rhs.isFavorite
            }
            let lMs = (lhs.latencyMs ?? -1) > 0 ? (lhs.latencyMs ?? Int.max) : Int.max
            let rMs = (rhs.latencyMs ?? -1) > 0 ? (rhs.latencyMs ?? Int.max) : Int.max
            if lMs != rMs { return lMs < rMs }
            return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
        }) else {
            throw NSError(domain: "XenZVPNIntents", code: 404, userInfo: [
                NSLocalizedDescriptionKey: "No server found matching \"\(trimmed)\".",
            ])
        }

        state.activeNodeID = best.id
        if let subID = best.subscriptionID {
            state.activeSubscriptionID = subID
        } else if let owner = state.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == best.id }) }) {
            state.activeSubscriptionID = owner.id
        }
        state.settings.autoSelectFastest = false

        let liveStatus = try await hotReloadIfConnected(state: state, store: store)
        try? store.saveAppState(state)

        if let liveStatus {
            let snapshot = statusSnapshot(for: liveStatus)
            persistStatus(isConnected: snapshot.isConnected, statusText: snapshot.text)
        } else {
            let connected = await currentConnectedState()
            persistStatus(isConnected: connected, statusText: connected ? "Connected" : "Disconnected")
        }
        return best.displayName
    }

    public static func setAdBlock(enabled: Bool?) async throws -> Bool {
        let store = SharedContainerStore.shared
        var state = store.loadAppState()
        let nextValue = enabled ?? !state.settings.adBlockEnabled
        state.settings.adBlockEnabled = nextValue

        let liveStatus = try await hotReloadIfConnected(state: state, store: store)
        try? store.saveAppState(state)
        if liveStatus == .connected,
           let manager = try? await loadManager(),
           manager.connection.status == .connected,
           let session = manager.connection as? NETunnelProviderSession
        {
            try? await sendProviderMessageWithTimeout(
                session: session,
                data: Data("CLEAR_DNS_CACHE".utf8),
                timeoutSeconds: 5
            )
        }
        reloadSystemSurfaces()
        return nextValue
    }

    public static func runQuickLatencyProbe() async -> String {
        let store = SharedContainerStore.shared
        let initialState = store.loadAppState()
        let connected = await currentConnectedState()

        if connected {
            let probeURL = XrayConfigGenerator.validatedHTTPURL(initialState.settings.urlTestURL)
            if let ms = await probeHTTPMillis(urlString: probeURL) {
                return "Active VPN tunnel latency is \(ms) ms."
            }
            return "VPN is connected, but the latency check failed or timed out."
        }

        let allNodes = initialState.subscriptions.flatMap(\.nodes)
        let targetNode = initialState.activeNodeID.flatMap { id in
            allNodes.first(where: { $0.id == id })
        } ?? allNodes.first

        guard let node = targetNode else {
            return "No VPN server configured in XenZVPN."
        }

        if let ms = await probeTCPMillis(host: node.server, port: node.port, timeoutSeconds: 2.5) {
            // Re-load right before saving so concurrent edits made during the probe are never clobbered.
            var freshState = store.loadAppState()
            var didUpdate = false
            for sIdx in freshState.subscriptions.indices {
                for nIdx in freshState.subscriptions[sIdx].nodes.indices where freshState.subscriptions[sIdx].nodes[nIdx].id == node.id {
                    freshState.subscriptions[sIdx].nodes[nIdx].latencyMs = ms
                    didUpdate = true
                }
            }
            if didUpdate {
                try? store.saveAppState(freshState)
            }
            return "\(node.displayName) responded in \(ms) ms."
        }
        return "\(node.displayName) did not respond to TCP probe (connect VPN or open XenZVPN for UDP/WARP tests)."
    }

    private static func elapsedMillis(since start: ContinuousClock.Instant, clock: ContinuousClock) -> Int {
        let elapsed = start.duration(to: clock.now)
        let ms = Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15
        return max(1, Int(ms))
    }

    private static func probeHTTPMillis(urlString: String) async -> Int? {
        guard let url = URL(string: urlString) else { return nil }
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

        let clock = ContinuousClock()
        var request = URLRequest(url: url, timeoutInterval: 4)
        request.httpMethod = "HEAD"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData

        let headStart = clock.now
        guard let (_, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse
        else {
            return nil
        }
        if (200...399).contains(http.statusCode) {
            return elapsedMillis(since: headStart, clock: clock)
        }
        guard http.statusCode == 405 else {
            return nil
        }

        // Fall back to a 1-byte GET when custom test endpoints reject HEAD.
        var getRequest = URLRequest(url: url, timeoutInterval: 4)
        getRequest.httpMethod = "GET"
        getRequest.setValue("bytes=0-0", forHTTPHeaderField: "Range")
        getRequest.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let getStart = clock.now
        guard let (_, getResponse) = try? await session.data(for: getRequest),
              let getHTTP = getResponse as? HTTPURLResponse,
              (200...399).contains(getHTTP.statusCode)
        else {
            return nil
        }
        return elapsedMillis(since: getStart, clock: clock)
    }

    private static func probeTCPMillis(host: String, port: Int, timeoutSeconds: Double) async -> Int? {
        guard (1...65535).contains(port) else { return nil }
        let clampedMs = max(200, min(5000, Int(timeoutSeconds * 1000)))
        let totalBudget = Duration.milliseconds(clampedMs)

        return await withCheckedContinuation { (continuation: CheckedContinuation<Int?, Never>) in
            tcpProbeQueue.async {
                let clock = ContinuousClock()
                let deadline = clock.now.advanced(by: totalBudget)
                var hints = addrinfo()
                hints.ai_family = AF_UNSPEC
                hints.ai_socktype = SOCK_STREAM
                var resPtr: UnsafeMutablePointer<addrinfo>?
                let portStr = String(port)
                guard getaddrinfo(host, portStr, &hints, &resPtr) == 0, let first = resPtr else {
                    continuation.resume(returning: nil)
                    return
                }
                defer { freeaddrinfo(first) }

                var cursor: UnsafeMutablePointer<addrinfo>? = first
                var attempts = 0
                let maxAttempts = 4

                func remainingMillis(until end: ContinuousClock.Instant) -> Int32 {
                    let rem = clock.now.duration(to: end)
                    let ms = Double(rem.components.seconds) * 1000.0 + Double(rem.components.attoseconds) / 1e15
                    return ms > 0 ? Int32(max(1, Int(ms))) : 0
                }

                while let current = cursor, attempts < maxAttempts {
                    cursor = current.pointee.ai_next
                    attempts += 1

                    let remainingMs = remainingMillis(until: deadline)
                    guard remainingMs > 0 else { break }

                    let fd = Darwin.socket(current.pointee.ai_family, current.pointee.ai_socktype, current.pointee.ai_protocol)
                    guard fd >= 0 else { continue }

                    let flags = fcntl(fd, F_GETFL, 0)
                    guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0 else {
                        Darwin.close(fd)
                        continue
                    }

                    let started = clock.now
                    let rc = Darwin.connect(fd, current.pointee.ai_addr, current.pointee.ai_addrlen)
                    if rc == 0 {
                        let elapsedMs = elapsedMillis(since: started, clock: clock)
                        Darwin.close(fd)
                        continuation.resume(returning: elapsedMs)
                        return
                    }
                    guard errno == EINPROGRESS else {
                        Darwin.close(fd)
                        continue
                    }

                    var pollRC: Int32 = -1
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    var pollDeadlineMs = remainingMs
                    while pollDeadlineMs > 0 {
                        pfd.revents = 0
                        pollRC = Darwin.poll(&pfd, 1, pollDeadlineMs)
                        if pollRC < 0 && errno == EINTR {
                            pollDeadlineMs = remainingMillis(until: deadline)
                            if pollDeadlineMs <= 0 {
                                pollRC = 0
                                break
                            }
                            continue
                        }
                        break
                    }

                    guard pollRC > 0, (pfd.revents & Int16(POLLOUT)) != 0 else {
                        Darwin.close(fd)
                        continue
                    }

                    var soError: Int32 = 0
                    var soLen = socklen_t(MemoryLayout<Int32>.size)
                    let ok = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soLen) == 0 && soError == 0
                    let elapsedMs = elapsedMillis(since: started, clock: clock)
                    Darwin.close(fd)
                    if ok {
                        continuation.resume(returning: elapsedMs)
                        return
                    }
                }

                continuation.resume(returning: nil)
            }
        }
    }

    private static func persistStatus(isConnected: Bool, statusText: String) {
        let store = SharedContainerStore.shared
        let state = store.loadAppState()
        let allNodes = state.subscriptions.flatMap(\.nodes)
        let serverName: String
        let protocolTag: String
        let quotaSummary: String?

        if allNodes.isEmpty {
            serverName = "No Server Selected"
            protocolTag = ""
            quotaSummary = nil
        } else {
            let activeNode = state.activeNodeID.flatMap { id in
                allNodes.first(where: { $0.id == id })
            } ?? allNodes.first
            let owningSub = activeNode.flatMap { node in
                state.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == node.id }) })
            } ?? state.activeSubscriptionID.flatMap { id in
                state.subscriptions.first(where: { $0.id == id })
            } ?? state.subscriptions.first
            quotaSummary = owningSub?.userInfo.map { info in
                if info.total > 0 {
                    return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
                }
                return SubscriptionUserInfo.formatBytes(info.usedBytes)
            }
            if state.settings.autoSelectFastest {
                serverName = "Auto (Fastest)"
                protocolTag = "AUTO"
            } else {
                serverName = activeNode?.displayName ?? "No Server Selected"
                protocolTag = activeNode?.protocol.shortTag ?? ""
            }
        }

        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: isConnected,
            statusText: statusText,
            activeServerName: serverName,
            activeProtocol: protocolTag,
            routingMode: state.settings.routingMode,
            quotaSummary: quotaSummary,
            updatedAt: Date(),
            appearanceMode: state.settings.appearanceMode,
            accentTheme: state.settings.accentTheme
        ))
        reloadSystemSurfaces()
    }
}

public struct ToggleVPNIntent: AppIntent {
    public static let title: LocalizedStringResource = "Toggle XenZVPN"
    public static let description = IntentDescription("Connects or disconnects XenZVPN.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult {
        _ = try await VPNIntentController.toggle()
        return .result()
    }
}

public struct ConnectVPNIntent: AppIntent {
    public static let title: LocalizedStringResource = "Connect XenZVPN"
    public static let description = IntentDescription("Starts the XenZVPN tunnel.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult {
        try await VPNIntentController.connect()
        return .result()
    }
}

public struct DisconnectVPNIntent: AppIntent {
    public static let title: LocalizedStringResource = "Disconnect XenZVPN"
    public static let description = IntentDescription("Stops the XenZVPN tunnel.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult {
        try await VPNIntentController.disconnect()
        return .result()
    }
}

public struct RestartVPNIntent: AppIntent {
    public static let title: LocalizedStringResource = "Restart XenZVPN"
    public static let description = IntentDescription("Reloads or reconnects the XenZVPN tunnel.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult {
        try await VPNIntentController.restart()
        return .result()
    }
}

public struct SetRoutingModeIntent: AppIntent {
    public static let title: LocalizedStringResource = "Set XenZVPN Routing Mode"
    public static let description = IntentDescription("Switches XenZVPN between Rule, Global, and Direct routing modes.")
    public static let openAppWhenRun: Bool = false

    @Parameter(title: "Routing Mode")
    public var mode: RoutingModeAppEnum

    public init() {
        self.mode = .rule
    }

    public init(mode: RoutingModeAppEnum) {
        self.mode = mode
    }

    public func perform() async throws -> some IntentResult {
        try await VPNIntentController.setRoutingMode(mode.routingMode)
        return .result()
    }
}

public struct SwitchRoutingModeIntent: AppIntent {
    public static let title: LocalizedStringResource = "Switch Routing Mode"
    public static let description = IntentDescription("Switches XenZVPN between Rule, Global, and Direct routing modes.")
    public static let openAppWhenRun: Bool = false

    @Parameter(title: "Routing Mode")
    public var mode: RoutingModeAppEnum

    public init() {
        self.mode = .rule
    }

    public init(mode: RoutingModeAppEnum) {
        self.mode = mode
    }

    public func perform() async throws -> some IntentResult & ProvidesDialog {
        try await VPNIntentController.setRoutingMode(mode.routingMode)
        return .result(dialog: "Switched XenZVPN to \(mode.routingMode.displayName) mode.")
    }
}

public struct SelectServerByCountryIntent: AppIntent {
    public static let title: LocalizedStringResource = "Select Server by Country"
    public static let description = IntentDescription("Selects the fastest XenZVPN server matching a country or region code.")
    public static let openAppWhenRun: Bool = false

    @Parameter(title: "Country")
    public var country: String

    public init() {
        self.country = ""
    }

    public init(country: String) {
        self.country = country
    }

    public func perform() async throws -> some IntentResult & ProvidesDialog {
        let selected = try await VPNIntentController.selectServerByCountry(country)
        return .result(dialog: "Selected \(selected).")
    }
}

public struct ToggleAdBlockIntent: AppIntent {
    public static let title: LocalizedStringResource = "Toggle Ad Block"
    public static let description = IntentDescription("Enables or disables XenZVPN Ad & Tracker blocking.")
    public static let openAppWhenRun: Bool = false

    @Parameter(title: "Enable Ad Block")
    public var enabled: Bool?

    public init() {
        self.enabled = nil
    }

    public init(enabled: Bool?) {
        self.enabled = enabled
    }

    public func perform() async throws -> some IntentResult & ProvidesDialog {
        let state = try await VPNIntentController.setAdBlock(enabled: enabled)
        return .result(dialog: state ? "XenZVPN Ad Block enabled." : "XenZVPN Ad Block disabled.")
    }
}

public struct RunLatencyTestIntent: AppIntent {
    public static let title: LocalizedStringResource = "Run Latency Test"
    public static let description = IntentDescription("Measures latency to the active XenZVPN server or tunnel.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult & ProvidesDialog {
        let summary = await VPNIntentController.runQuickLatencyProbe()
        return .result(dialog: "\(summary)")
    }
}

public enum PauseDurationAppEnum: String, AppEnum, Sendable {
    case fiveMinutes = "5"
    case fifteenMinutes = "15"
    case thirtyMinutes = "30"

    public static var typeDisplayRepresentation: TypeDisplayRepresentation {
        "Pause Duration"
    }

    public static var caseDisplayRepresentations: [PauseDurationAppEnum: DisplayRepresentation] {
        [
            .fiveMinutes: "5 Minutes",
            .fifteenMinutes: "15 Minutes",
            .thirtyMinutes: "30 Minutes",
        ]
    }

    public var minutes: Int {
        switch self {
        case .fiveMinutes: return 5
        case .fifteenMinutes: return 15
        case .thirtyMinutes: return 30
        }
    }
}

public struct PauseVPNIntent: AppIntent {
    public static let title: LocalizedStringResource = "Pause XenZVPN"
    public static let description = IntentDescription("Temporarily disconnects XenZVPN and pauses On-Demand for the chosen duration.")
    public static let openAppWhenRun: Bool = false

    @Parameter(title: "Duration", default: .fifteenMinutes)
    public var duration: PauseDurationAppEnum

    public init() {
        self.duration = .fifteenMinutes
    }

    public init(duration: PauseDurationAppEnum) {
        self.duration = duration
    }

    public func perform() async throws -> some IntentResult & ProvidesDialog {
        let minutes = try await VPNIntentController.pause(durationMinutes: duration.minutes)
        return .result(dialog: "Paused XenZVPN for \(minutes) minutes. On-Demand stays paused until you reconnect.")
    }
}

public struct CycleRoutingModeIntent: AppIntent {
    public static let title: LocalizedStringResource = "Cycle Routing Mode"
    public static let description = IntentDescription("Cycles XenZVPN routing mode through Rule, Global, and Direct.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult & ProvidesDialog {
        let next = try await VPNIntentController.cycleRoutingMode()
        return .result(dialog: "Switched XenZVPN to \(next.displayName) mode.")
    }
}

public struct SelectFastestNodeIntent: AppIntent {
    public static let title: LocalizedStringResource = "Select Fastest Node"
    public static let description = IntentDescription("Enables automatic fastest server selection and hot-reloads if connected.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult & ProvidesDialog {
        let reloaded = try await VPNIntentController.selectFastestNode()
        if reloaded {
            return .result(dialog: "Enabled Auto (Fastest) and reloaded XenZVPN.")
        }
        return .result(dialog: "Enabled Auto (Fastest) server selection.")
    }
}

public struct SwitchCoreEngineIntent: AppIntent {
    public static let title: LocalizedStringResource = "Switch Core Engine"
    public static let description = IntentDescription("Switches XenZVPN preferred proxy core between Auto, Xray-core, and sing-box.")
    public static let openAppWhenRun: Bool = false

    @Parameter(title: "Core Engine", default: .auto)
    public var engine: CoreEngineAppEnum

    public init() {
        self.engine = .auto
    }

    public init(engine: CoreEngineAppEnum) {
        self.engine = engine
    }

    public func perform() async throws -> some IntentResult & ProvidesDialog {
        let reloaded = try await VPNIntentController.switchCoreEngine(engine.corePreference)
        if reloaded {
            return .result(dialog: "Switched XenZVPN core to \(engine.corePreference.displayName) and reloaded the tunnel.")
        }
        return .result(dialog: "Set XenZVPN core preference to \(engine.corePreference.displayName).")
    }
}

public struct PanicWipeIntent: AppIntent {
    public static let title: LocalizedStringResource = "Panic Wipe XenZVPN"
    public static let description = IntentDescription("Immediately disconnects XenZVPN, disables On-Demand, and clears cached widget, Exit IP, and temporary error state.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult & ProvidesDialog {
        try await VPNIntentController.panicWipe()
        return .result(dialog: "XenZVPN disconnected, On-Demand disabled, and cached session state cleared.")
    }
}
