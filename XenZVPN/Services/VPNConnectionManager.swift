import Combine
import Foundation
import Libbox
import NetworkExtension
import XenZCore

@MainActor
final class VPNConnectionManager: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .disconnected
    @Published private(set) var connectedDate: Date?
    @Published private(set) var lastError: String?
    @Published private(set) var activeConfigJSON: String = ""
    @Published private(set) var isBusy = false

    private let store = SharedContainerStore.shared
    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    init() {
        Task {
            await loadManager()
        }
    }

    deinit {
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
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == store.tunnelBundleIdentifier
            }) ?? managers.first {
                manager = existing
                observe(existing)
                status = existing.connection.status
                connectedDate = existing.connection.connectedDate
            }
            if let saved = store.loadActiveConfig() {
                activeConfigJSON = saved
            }
        } catch {
            lastError = "Failed to load VPN profile: \(error.localizedDescription)"
        }
    }

    func generateConfig(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) throws -> String {
        if let activeSubscription, activeSubscription.useRawConfig, let raw = activeSubscription.rawSingBoxConfig, !raw.isEmpty {
            return try SingBoxConfigGenerator.normalizeRawSingBoxConfig(raw, settings: settings)
        }
        return try SingBoxConfigGenerator.generate(nodes: nodes, activeNodeID: activeNodeID, settings: settings)
    }

    func validateConfig(_ json: String) throws {
        var error: NSError?
        let ok = LibboxCheckConfig(json, &error)
        if !ok || error != nil {
            throw NSError(domain: "XenZVPNConfig", code: 1, userInfo: [
                NSLocalizedDescriptionKey: error?.localizedDescription ?? "Configuration validation failed.",
            ])
        }
    }

    func connect(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile?,
        settings: VPNSettings
    ) async {
        guard !isBusy else { return }
        isBusy = true
        lastError = nil
        defer { isBusy = false }

        do {
            let configJSON = try generateConfig(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
            try validateConfig(configJSON)
            try store.saveActiveConfig(configJSON)
            activeConfigJSON = configJSON

            let tunnelManager = try await ensureManager(onDemandEnabled: settings.onDemandEnabled)
            try await tunnelManager.loadFromPreferences()

            let options: [String: NSObject] = [
                "configContent": configJSON as NSString,
            ]
            try tunnelManager.connection.startVPNTunnel(options: options)
        } catch {
            lastError = error.localizedDescription
        }
    }

    func disconnect() {
        lastError = nil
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
            let configJSON = try generateConfig(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
            try validateConfig(configJSON)
            try store.saveActiveConfig(configJSON)
            activeConfigJSON = configJSON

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

    func updateOnDemand(enabled: Bool) async {
        guard let manager else { return }
        do {
            try await manager.loadFromPreferences()
            manager.isOnDemandEnabled = enabled
            if enabled {
                let rule = NEOnDemandRuleConnect()
                rule.interfaceTypeMatch = .any
                rule.probeURL = URL(string: "http://captive.apple.com")
                manager.onDemandRules = [rule]
            } else {
                manager.onDemandRules = nil
            }
            try await manager.saveToPreferences()
        } catch {
            lastError = "Failed to update On-Demand setting: \(error.localizedDescription)"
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

    private func ensureManager(onDemandEnabled: Bool) async throws -> NETunnelProviderManager {
        let target: NETunnelProviderManager
        if let existing = manager {
            target = existing
        } else {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            target = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == store.tunnelBundleIdentifier
            }) ?? NETunnelProviderManager()
        }

        let proto = (target.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = store.tunnelBundleIdentifier
        proto.serverAddress = "XenZVPN"
        proto.disconnectOnSleep = false
        target.protocolConfiguration = proto
        target.localizedDescription = "XenZVPN"
        target.isEnabled = true
        target.isOnDemandEnabled = onDemandEnabled
        if onDemandEnabled {
            let rule = NEOnDemandRuleConnect()
            rule.interfaceTypeMatch = .any
            rule.probeURL = URL(string: "http://captive.apple.com")
            target.onDemandRules = [rule]
        } else {
            target.onDemandRules = nil
        }

        try await target.saveToPreferences()
        manager = target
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
                self.status = connection.status
                self.connectedDate = connection.connectedDate
            }
        }
    }
}
