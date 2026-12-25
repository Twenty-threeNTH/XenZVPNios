import AppIntents
import Foundation
import NetworkExtension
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

        var options: [String: NSObject] = [
            "configContent": configJSON as NSString,
        ]
        if store.usesLoopbackIPC {
            options["ipcSecret"] = store.loadOrCreateIPCSecret() as NSString
        }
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

    private final class OneShotIntentGuard: @unchecked Sendable {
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
            updatedAt: Date()
        ))

        if let manager = try? await loadManager(),
           manager.connection.status == .connected,
           let session = manager.connection as? NETunnelProviderSession,
           let configJSON = try? buildFreshConfig(from: state, store: store)
        {
            try? store.saveActiveConfig(configJSON)
            if let data = configJSON.data(using: .utf8) {
                try await sendProviderMessageWithTimeout(session: session, data: data, timeoutSeconds: 10)
            }
        }
        reloadSystemSurfaces()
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
            : (activeNode?.name ?? existing?.activeServerName ?? "XenZVPN")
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
            updatedAt: Date()
        ))
        reloadSystemSurfaces()
    }
}

public struct ToggleVPNIntent: AppIntent {
    public static var title: LocalizedStringResource = "Toggle XenZVPN"
    public static var description = IntentDescription("Connects or disconnects XenZVPN.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult {
        _ = try await VPNIntentController.toggle()
        return .result()
    }
}

public struct ConnectVPNIntent: AppIntent {
    public static var title: LocalizedStringResource = "Connect XenZVPN"
    public static var description = IntentDescription("Starts the XenZVPN tunnel.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult {
        try await VPNIntentController.connect()
        return .result()
    }
}

public struct DisconnectVPNIntent: AppIntent {
    public static var title: LocalizedStringResource = "Disconnect XenZVPN"
    public static var description = IntentDescription("Stops the XenZVPN tunnel.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult {
        try await VPNIntentController.disconnect()
        return .result()
    }
}

public struct RestartVPNIntent: AppIntent {
    public static var title: LocalizedStringResource = "Restart XenZVPN"
    public static var description = IntentDescription("Reloads or reconnects the XenZVPN tunnel.")
    public static let openAppWhenRun: Bool = false

    public init() {}

    public func perform() async throws -> some IntentResult {
        try await VPNIntentController.restart()
        return .result()
    }
}

public struct SetRoutingModeIntent: AppIntent {
    public static var title: LocalizedStringResource = "Set XenZVPN Routing Mode"
    public static var description = IntentDescription("Switches XenZVPN between Rule, Global, and Direct routing modes.")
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
