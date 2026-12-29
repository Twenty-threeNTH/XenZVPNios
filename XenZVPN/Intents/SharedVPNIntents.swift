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
            .rule: "Rule",
            .global: "Global",
            .direct: "Direct",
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

public enum VPNIntentController {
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

    public static func currentConnectedState() async -> Bool {
        guard let manager = try? await loadManager() else {
            return SharedContainerStore.shared.loadWidgetStatus()?.isConnected ?? false
        }
        let s = manager.connection.status
        return s == .connected || s == .connecting || s == .reasserting
    }

    private static func buildFreshConfig(from state: PersistedAppState, store: SharedContainerStore) throws -> String {
        let activeSub = state.activeSubscriptionID.flatMap { id in
            state.subscriptions.first(where: { $0.id == id })
        } ?? state.subscriptions.first
        if let activeSub, activeSub.useRawConfig, let raw = activeSub.rawXrayConfig, !raw.isEmpty {
            return try XrayConfigGenerator.normalizeRawXrayConfig(raw, settings: state.settings, geoAssets: store.geoAssetAvailability)
        }
        let allNodes = state.subscriptions.flatMap(\.nodes)
        var nodes = (activeSub?.nodes.isEmpty == false) ? activeSub!.nodes : allNodes
        if activeSub?.nodes.isEmpty == false {
            var includedIDs = Set(nodes.map(\.id))
            let allByID = Dictionary(allNodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            var pendingDetours = nodes.compactMap(\.detourNodeID)
            while let targetID = pendingDetours.popLast() {
                guard !includedIDs.contains(targetID), let targetNode = allByID[targetID] else {
                    continue
                }
                includedIDs.insert(targetID)
                nodes.append(targetNode)
                if let chainedID = targetNode.detourNodeID {
                    pendingDetours.append(chainedID)
                }
            }
        }
        if !nodes.isEmpty {
            return try XrayConfigGenerator.generate(
                nodes: nodes,
                activeNodeID: state.activeNodeID,
                settings: state.settings,
                geoAssets: store.geoAssetAvailability
            )
        }
        if let saved = store.loadActiveConfig(), !saved.isEmpty {
            return saved
        }
        throw XrayConfigGenerator.GeneratorError.noNodes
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
        let configJSON = try buildFreshConfig(from: state, store: store)
        try? store.saveActiveConfig(configJSON)

        let options: [String: NSObject] = [
            "configContent": configJSON as NSString,
            "ipcSecret": store.loadOrCreateIPCSecret() as NSString,
        ]
        try manager.connection.startVPNTunnel(options: options)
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
        if manager.connection.status == .connected,
           let session = manager.connection as? NETunnelProviderSession,
           let configJSON = try? buildFreshConfig(from: state, store: store),
           let data = configJSON.data(using: .utf8)
        {
            try? store.saveActiveConfig(configJSON)
            try await sendProviderMessageWithTimeout(session: session, data: data, timeoutSeconds: 12)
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
            let guardBox = OneShotIntentGuard(continuation)
            let timeoutTask = Task.detached {
                try? await Task.sleep(nanoseconds: UInt64(timeoutSeconds * Double(NSEC_PER_SEC)))
                guardBox.resume(throwing: NSError(domain: "XenZVPNIntent", code: 2, userInfo: [
                    NSLocalizedDescriptionKey: "Tunnel update timed out.",
                ]))
            }
            do {
                try session.sendProviderMessage(data) { response in
                    timeoutTask.cancel()
                    if let response, !response.isEmpty, let errText = String(data: response, encoding: .utf8) {
                        guardBox.resume(throwing: NSError(domain: "XenZVPNIntent", code: 1, userInfo: [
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

    private static func hotReloadIfConnected(state: PersistedAppState, store: SharedContainerStore) async throws {
        if let manager = try? await loadManager(),
           manager.connection.status == .connected,
           let session = manager.connection as? NETunnelProviderSession,
           let configJSON = try? buildFreshConfig(from: state, store: store),
           let data = configJSON.data(using: .utf8)
        {
            try? store.saveActiveConfig(configJSON)
            try await sendProviderMessageWithTimeout(session: session, data: data, timeoutSeconds: 10)
        }
    }

    public static func setRoutingMode(_ mode: RoutingMode) async throws {
        let store = SharedContainerStore.shared
        var state = store.loadAppState()
        state.settings.routingMode = mode
        try? store.saveAppState(state)

        let existing = store.loadWidgetStatus() ?? WidgetVPNStatus()
        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: existing.isConnected,
            statusText: existing.statusText,
            activeServerName: existing.activeServerName,
            activeProtocol: existing.activeProtocol,
            routingMode: mode,
            quotaSummary: existing.quotaSummary,
            updatedAt: Date(),
            appearanceMode: state.settings.appearanceMode,
            accentTheme: state.settings.accentTheme
        ))

        try await hotReloadIfConnected(state: state, store: store)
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
        try? store.saveAppState(state)

        let connected = await currentConnectedState()
        persistStatus(
            isConnected: connected,
            statusText: connected ? "Connected" : "Disconnected"
        )
        try await hotReloadIfConnected(state: state, store: store)
        return best.displayName
    }

    public static func setAdBlock(enabled: Bool?) async throws -> Bool {
        let store = SharedContainerStore.shared
        var state = store.loadAppState()
        let nextValue = enabled ?? !state.settings.adBlockEnabled
        state.settings.adBlockEnabled = nextValue
        try? store.saveAppState(state)
        try await hotReloadIfConnected(state: state, store: store)
        reloadSystemSurfaces()
        return nextValue
    }

    public static func runQuickLatencyProbe() async -> String {
        let store = SharedContainerStore.shared
        var state = store.loadAppState()
        let connected = await currentConnectedState()

        if connected {
            let probeURL = XrayConfigGenerator.validatedHTTPURL(state.settings.urlTestURL)
            if let ms = await probeHTTPMillis(urlString: probeURL) {
                return "Active VPN tunnel latency is \(ms) ms."
            }
            return "VPN is connected, but the latency check timed out."
        }

        let allNodes = state.subscriptions.flatMap(\.nodes)
        let targetNode = state.activeNodeID.flatMap { id in
            allNodes.first(where: { $0.id == id })
        } ?? allNodes.first

        guard let node = targetNode else {
            return "No VPN server configured in XenZVPN."
        }

        if let ms = await probeTCPMillis(host: node.server, port: node.port, timeoutSeconds: 2.5) {
            for sIdx in state.subscriptions.indices {
                for nIdx in state.subscriptions[sIdx].nodes.indices where state.subscriptions[sIdx].nodes[nIdx].id == node.id {
                    state.subscriptions[sIdx].nodes[nIdx].latencyMs = ms
                }
            }
            try? store.saveAppState(state)
            return "\(node.displayName) responded in \(ms) ms."
        }
        return "\(node.displayName) did not respond to TCP probe (connect VPN or open XenZVPN for UDP/WARP tests)."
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

        var request = URLRequest(url: url, timeoutInterval: 4)
        request.httpMethod = "HEAD"
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let start = CFAbsoluteTimeGetCurrent()
        guard let (_, response) = try? await session.data(for: request),
              let http = response as? HTTPURLResponse,
              (200...399).contains(http.statusCode)
        else {
            return nil
        }
        return max(1, Int((CFAbsoluteTimeGetCurrent() - start) * 1000))
    }

    private static func probeTCPMillis(host: String, port: Int, timeoutSeconds: Double) async -> Int? {
        guard (1...65535).contains(port) else { return nil }
        return await Task.detached(priority: .utility) {
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_STREAM
            var resPtr: UnsafeMutablePointer<addrinfo>?
            let portStr = String(port)
            guard getaddrinfo(host, portStr, &hints, &resPtr) == 0, let first = resPtr else {
                return nil
            }
            defer { freeaddrinfo(first) }

            let fd = Darwin.socket(first.pointee.ai_family, first.pointee.ai_socktype, first.pointee.ai_protocol)
            guard fd >= 0 else { return nil }
            defer { Darwin.close(fd) }

            let flags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

            let started = CFAbsoluteTimeGetCurrent()
            let rc = Darwin.connect(fd, first.pointee.ai_addr, first.pointee.ai_addrlen)
            if rc == 0 {
                return max(1, Int((CFAbsoluteTimeGetCurrent() - started) * 1000))
            }
            guard errno == EINPROGRESS else { return nil }

            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let timeoutMs = Int32(max(200, min(5000, timeoutSeconds * 1000)))
            let pollRC = Darwin.poll(&pfd, 1, timeoutMs)
            guard pollRC > 0, (pfd.revents & Int16(POLLOUT)) != 0 else { return nil }

            var soError: Int32 = 0
            var soLen = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soLen) == 0, soError == 0 else {
                return nil
            }
            return max(1, Int((CFAbsoluteTimeGetCurrent() - started) * 1000))
        }.value
    }

    private static func persistStatus(isConnected: Bool, statusText: String) {
        let store = SharedContainerStore.shared
        let existing = store.loadWidgetStatus()
        let state = store.loadAppState()
        let activeNode = state.activeNodeID.flatMap { id in
            state.subscriptions.flatMap(\.nodes).first(where: { $0.id == id })
        }
        let serverName = state.settings.autoSelectFastest
            ? "Auto (Fastest)"
            : (activeNode?.displayName ?? existing?.activeServerName ?? "XenZVPN")
        let protocolTag = state.settings.autoSelectFastest
            ? "AUTO"
            : (activeNode?.protocol.shortTag ?? existing?.activeProtocol ?? "")
        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: isConnected,
            statusText: statusText,
            activeServerName: serverName,
            activeProtocol: protocolTag,
            routingMode: state.settings.routingMode,
            quotaSummary: existing?.quotaSummary,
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
