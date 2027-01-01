import Foundation
@preconcurrency import NetworkExtension
import SwiftUI
import XenZCore
#if canImport(AppKit)
import AppKit
#endif

private enum MacSidebarSection: String, CaseIterable, Identifiable {
    case overview
    case servers
    case routing
    case settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "Overview"
        case .servers: return "Servers"
        case .routing: return "Routing & Core"
        case .settings: return "Settings"
        }
    }

    var systemImage: String {
        switch self {
        case .overview: return "bolt.shield.fill"
        case .servers: return "globe.asia.australia.fill"
        case .routing: return "point.3.connected.trianglepath.dotted"
        case .settings: return "gearshape.fill"
        }
    }
}

@MainActor
final class MacVPNController: ObservableObject {
    @Published private(set) var state: PersistedAppState
    @Published private(set) var isConnected: Bool = false
    @Published private(set) var statusText: String = "Disconnected"
    @Published private(set) var activeCoreBadge: String = ActiveCoreEngine.xray.shortTag
    @Published private(set) var plannedCoreSummary: String = "Xray-core"
    @Published private(set) var plannedUsesSidecar: Bool = false
    @Published private(set) var lastErrorMessage: String?

    private let store = SharedContainerStore.shared

    init() {
        let loaded = store.loadAppState()
        self.state = loaded
        self.activeCoreBadge = store.activeCoreBadge
        self.refreshPlanPreview()
    }

    var allNodes: [VPNNode] {
        state.subscriptions.flatMap(\.nodes)
    }

    var favoriteNodes: [VPNNode] {
        allNodes.filter(\.isFavorite)
    }

    var activeSubscription: SubscriptionProfile? {
        if let id = state.activeSubscriptionID,
           let exact = state.subscriptions.first(where: { $0.id == id })
        {
            return exact
        }
        return state.subscriptions.first
    }

    var activeNode: VPNNode? {
        guard let id = state.activeNodeID else { return allNodes.first }
        return allNodes.first(where: { $0.id == id }) ?? allNodes.first
    }

    var activeServerLabel: String {
        if state.settings.autoSelectFastest {
            return "Auto (Fastest)"
        }
        return activeNode?.displayName ?? "No Server Selected"
    }

    var quotaSummary: String? {
        guard let info = activeSubscription?.userInfo else { return nil }
        if info.total > 0 {
            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
        }
        return SubscriptionUserInfo.formatBytes(info.usedBytes)
    }

    func reload() {
        state = store.loadAppState()
        activeCoreBadge = store.activeCoreBadge
        refreshPlanPreview()
        Task { await refreshTunnelStatus() }
    }

    func refreshTunnelStatus() async {
        do {
            let manager = try await loadTunnelManager()
            applyStatus(manager.connection.status)
        } catch {
            if let widget = store.loadWidgetStatus() {
                isConnected = widget.isConnected
                statusText = widget.statusText
            } else {
                isConnected = false
                statusText = "Disconnected"
            }
        }
    }

    func toggleConnection() {
        Task {
            if isConnected {
                await disconnect()
            } else {
                await connect()
            }
        }
    }

    func connect() async {
        lastErrorMessage = nil
        do {
            let plan = try buildPlan()
            let envelopeJSON = try plan.encodedEnvelopeJSON(allowSidecar: true)
            let manager = try await loadTunnelManager()
            store.clearCrashLoopState()
            let options: [String: NSObject] = [
                "configContent": envelopeJSON as NSString,
                "ipcSecret": store.loadOrCreateIPCSecret() as NSString,
            ]
            try manager.connection.startVPNTunnel(options: options)
            try? store.saveActiveConfig(envelopeJSON)
            store.activeCoreBadge = plan.effectiveCoreBadge.shortTag
            activeCoreBadge = plan.effectiveCoreBadge.shortTag
            isConnected = true
            statusText = "Connecting…"
            saveWidgetSnapshot(isConnected: true, statusText: "Connecting…")
        } catch {
            lastErrorMessage = error.localizedDescription
            isConnected = false
            statusText = "Error"
        }
    }

    func disconnect() async {
        lastErrorMessage = nil
        do {
            let manager = try await loadTunnelManager()
            manager.connection.stopVPNTunnel()
            isConnected = false
            statusText = "Disconnected"
            saveWidgetSnapshot(isConnected: false, statusText: "Disconnected")
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    func setRoutingMode(_ mode: RoutingMode) {
        state.settings.routingMode = mode
        persistAndRefresh()
    }

    func setCorePreference(_ preference: CoreEnginePreference) {
        state.settings.coreEnginePreference = preference
        persistAndRefresh()
    }

    func setAutoSelectFastest(_ enabled: Bool) {
        state.settings.autoSelectFastest = enabled
        persistAndRefresh()
    }

    func setAdBlockEnabled(_ enabled: Bool) {
        state.settings.adBlockEnabled = enabled
        persistAndRefresh()
    }

    func setGamingModeEnabled(_ enabled: Bool) {
        state.settings.gamingModeEnabled = enabled
        persistAndRefresh()
    }

    func selectNode(_ node: VPNNode) {
        state.activeNodeID = node.id
        if let subID = node.subscriptionID {
            state.activeSubscriptionID = subID
        } else if let owner = state.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == node.id }) }) {
            state.activeSubscriptionID = owner.id
        }
        state.settings.autoSelectFastest = false
        persistAndRefresh()
    }

    private func persistAndRefresh() {
        do {
            try store.saveAppState(state)
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = error.localizedDescription
        }
        refreshPlanPreview()
        saveWidgetSnapshot(isConnected: isConnected, statusText: statusText)
    }

    private func buildPlan() throws -> DualCorePlan {
        try DualCorePlanner.buildPlan(
            nodes: state.activeNodesForConfig,
            activeNodeID: state.activeNodeID,
            activeSubscription: activeSubscription,
            settings: state.settings,
            geoAssets: store.geoAssetAvailability,
            networkHasIPv4: NetworkInterfaceProbe.hasActiveIPv4(),
            highMemoryProfile: true,
            quarantinedNodeIDs: store.activeQuarantinedNodeIDs()
        )
    }

    private func refreshPlanPreview() {
        if let plan = try? buildPlan() {
            plannedCoreSummary = plan.effectiveCoreBadge.displayName
            plannedUsesSidecar = plan.usesSidecar
        } else {
            plannedCoreSummary = state.settings.coreEnginePreference.displayName
            plannedUsesSidecar = false
        }
    }

    private func applyStatus(_ status: NEVPNStatus) {
        switch status {
        case .connected:
            isConnected = true
            statusText = "Connected"
        case .connecting, .reasserting:
            isConnected = true
            statusText = "Connecting…"
        case .disconnecting:
            isConnected = false
            statusText = "Disconnecting…"
        default:
            isConnected = false
            statusText = "Disconnected"
        }
    }

    private func loadTunnelManager() async throws -> NETunnelProviderManager {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        if let exact = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == store.tunnelBundleIdentifier
        }) {
            return exact
        }
        if let byName = managers.first(where: { $0.localizedDescription == "XenZVPN" }) {
            return byName
        }
        throw NSError(domain: "XenZVPNMac", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "VPN profile not installed. Install the XenZVPN macOS Packet Tunnel extension to connect.",
        ])
    }

    private func saveWidgetSnapshot(isConnected: Bool, statusText: String) {
        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: isConnected,
            statusText: statusText,
            activeServerName: activeServerLabel,
            activeProtocol: state.settings.autoSelectFastest ? "AUTO" : (activeNode?.protocol.shortTag ?? ""),
            routingMode: state.settings.routingMode,
            quotaSummary: quotaSummary,
            updatedAt: Date(),
            appearanceMode: state.settings.appearanceMode,
            accentTheme: state.settings.accentTheme
        ))
    }

    func resolvedCoreTag(for node: VPNNode) -> String {
        node.resolvedCore(
            preference: state.settings.coreEnginePreference,
            antiDPI: state.settings.antiDPI,
            gamingMode: state.settings.gamingModeEnabled
        ).shortTag
    }

    var containerPathDescription: String {
        store.baseDirectory.path
    }
}

@main
struct XenZVPNMacApp: App {
    @StateObject private var controller = MacVPNController()

    var body: some Scene {
        MenuBarExtra {
            MacMenuBarContent(controller: controller)
        } label: {
            Label("XenZVPN", systemImage: controller.isConnected ? "bolt.shield.fill" : "shield")
        }
        .menuBarExtraStyle(.menu)

        WindowGroup("XenZVPN", id: "main") {
            MacMainWindowView(controller: controller)
                .frame(minWidth: 780, minHeight: 520)
                .onAppear {
                    controller.reload()
                }
        }
        .defaultSize(width: 960, height: 640)
    }
}

private struct MacMenuBarContent: View {
    @ObservedObject var controller: MacVPNController
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text("\(controller.statusText) • \(controller.activeCoreBadge)")
        Text(controller.activeServerLabel)
            .font(.caption)

        Button(controller.isConnected ? "Disconnect" : "Connect") {
            controller.toggleConnection()
        }

        Divider()

        Picker(
            "Routing Mode",
            selection: Binding(
                get: { controller.state.settings.routingMode },
                set: { controller.setRoutingMode($0) }
            )
        ) {
            ForEach(RoutingMode.allCases) { mode in
                Text(mode.displayName).tag(mode)
            }
        }

        Picker(
            "Core Engine",
            selection: Binding(
                get: { controller.state.settings.coreEnginePreference },
                set: { controller.setCorePreference($0) }
            )
        ) {
            ForEach(CoreEnginePreference.allCases) { pref in
                Text(pref.displayName).tag(pref)
            }
        }

        if !controller.favoriteNodes.isEmpty {
            Menu("Favorite Nodes") {
                ForEach(controller.favoriteNodes) { node in
                    Button {
                        controller.selectNode(node)
                    } label: {
                        let prefix = (node.id == controller.state.activeNodeID && !controller.state.settings.autoSelectFastest) ? "✓ " : ""
                        let group = NodeCountryResolver.resolve(for: node)
                        Text("\(prefix)\(group.flag) \(node.displayName)")
                    }
                }
            }
        }

        Divider()

        Button("Open XenZVPN Window") {
            openWindow(id: "main")
            #if canImport(AppKit)
            NSApp.activate(ignoringOtherApps: true)
            #endif
        }

        Button("Quit XenZVPN") {
            #if canImport(AppKit)
            NSApplication.shared.terminate(nil)
            #endif
        }
        .keyboardShortcut("q")
    }
}

private struct MacMainWindowView: View {
    @ObservedObject var controller: MacVPNController
    @State private var selection: MacSidebarSection? = .overview
    @State private var searchQuery = ""
    @State private var favoritesOnly = false

    private var filteredNodes: [VPNNode] {
        controller.allNodes.filter { node in
            if favoritesOnly && !node.isFavorite { return false }
            let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return true }
            let group = NodeCountryResolver.resolve(for: node)
            return node.displayName.localizedCaseInsensitiveContains(trimmed)
                || node.server.localizedCaseInsensitiveContains(trimmed)
                || node.protocol.displayName.localizedCaseInsensitiveContains(trimmed)
                || group.name.localizedCaseInsensitiveContains(trimmed)
        }
    }

    var body: some View {
        NavigationSplitView {
            List(MacSidebarSection.allCases, selection: $selection) { section in
                Label(section.title, systemImage: section.systemImage)
                    .tag(section)
            }
            .navigationTitle("XenZVPN")
            .listStyle(.sidebar)
        } detail: {
            switch selection ?? .overview {
            case .overview:
                overviewPane
            case .servers:
                serversPane
            case .routing:
                routingPane
            case .settings:
                settingsPane
            }
        }
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button {
                    controller.reload()
                } label: {
                    Label("Reload", systemImage: "arrow.clockwise")
                }
            }
        }
    }

    private var overviewPane: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 16) {
                    Image(systemName: controller.isConnected ? "bolt.shield.fill" : "shield")
                        .font(.system(size: 44))
                        .foregroundStyle(controller.isConnected ? Color.green : Color.accentColor)

                    VStack(alignment: .leading, spacing: 4) {
                        Text(controller.statusText)
                            .font(.title.bold())
                        Text(controller.activeServerLabel)
                            .font(.headline)
                            .foregroundStyle(.secondary)
                        HStack(spacing: 8) {
                            Text(controller.activeCoreBadge)
                                .font(.caption.bold())
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2)
                                .background(Color.accentColor.opacity(0.15), in: Capsule())
                            Text(controller.state.settings.routingMode.displayName)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            if let quota = controller.quotaSummary {
                                Text("• \(quota)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }

                    Spacer()

                    Button(controller.isConnected ? "Disconnect" : "Connect") {
                        controller.toggleConnection()
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                }
                .padding(20)
                .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

                if let error = controller.lastErrorMessage {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }

                GroupBox("Quick Controls") {
                    VStack(alignment: .leading, spacing: 12) {
                        Picker(
                            "Routing Mode",
                            selection: Binding(
                                get: { controller.state.settings.routingMode },
                                set: { controller.setRoutingMode($0) }
                            )
                        ) {
                            ForEach(RoutingMode.allCases) { mode in
                                Text(mode.displayName).tag(mode)
                            }
                        }
                        .pickerStyle(.segmented)

                        Picker(
                            "Core Engine",
                            selection: Binding(
                                get: { controller.state.settings.coreEnginePreference },
                                set: { controller.setCorePreference($0) }
                            )
                        ) {
                            ForEach(CoreEnginePreference.allCases) { pref in
                                Text(pref.displayName).tag(pref)
                            }
                        }
                    }
                    .padding(8)
                }

                if !controller.favoriteNodes.isEmpty {
                    GroupBox("Favorites") {
                        VStack(spacing: 6) {
                            ForEach(controller.favoriteNodes) { node in
                                HStack {
                                    Text(NodeCountryResolver.resolve(for: node).flag)
                                    Text(node.displayName)
                                        .fontWeight(.medium)
                                    Spacer()
                                    Text(node.protocol.shortTag)
                                        .font(.caption.bold())
                                        .foregroundStyle(.secondary)
                                    Button(node.id == controller.state.activeNodeID ? "Active" : "Select") {
                                        controller.selectNode(node)
                                    }
                                    .disabled(node.id == controller.state.activeNodeID && !controller.state.settings.autoSelectFastest)
                                }
                            }
                        }
                        .padding(8)
                    }
                }
            }
            .padding(24)
        }
        .navigationTitle("Overview")
    }

    private var serversPane: some View {
        VStack(spacing: 0) {
            HStack {
                Toggle("Favorites Only", isOn: $favoritesOnly)
                    .toggleStyle(.checkbox)
                Spacer()
                Text("\(filteredNodes.count) nodes")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)

            if filteredNodes.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "server.rack")
                        .font(.largeTitle)
                        .foregroundStyle(.secondary)
                    Text("No Servers Available")
                        .font(.headline)
                    Text("Sync or import a subscription in XenZVPN to populate servers.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(filteredNodes) { node in
                    HStack(spacing: 12) {
                        Text(NodeCountryResolver.resolve(for: node).flag)
                            .font(.title3)
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(node.displayName)
                                    .fontWeight(.medium)
                                if node.isFavorite {
                                    Image(systemName: "star.fill")
                                        .font(.caption2)
                                        .foregroundStyle(.yellow)
                                }
                            }
                            Text("\(node.protocol.displayName) • \(node.server):\(node.port)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(controller.resolvedCoreTag(for: node))
                            .font(.caption2.bold())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.accentColor.opacity(0.14), in: Capsule())
                        if let ms = node.latencyMs, ms > 0 {
                            Text("\(ms) ms")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        Button(node.id == controller.state.activeNodeID && !controller.state.settings.autoSelectFastest ? "Selected" : "Use") {
                            controller.selectNode(node)
                        }
                        .disabled(node.id == controller.state.activeNodeID && !controller.state.settings.autoSelectFastest)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
        .searchable(text: $searchQuery, prompt: "Search servers, country, or protocol")
        .navigationTitle("Servers")
    }

    private var routingPane: some View {
        Form {
            Section("Routing Mode") {
                Picker(
                    "Mode",
                    selection: Binding(
                        get: { controller.state.settings.routingMode },
                        set: { controller.setRoutingMode($0) }
                    )
                ) {
                    ForEach(RoutingMode.allCases) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                Text(controller.state.settings.routingMode.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("Dual-Core Engine (macOS High-Memory Profile)") {
                Picker(
                    "Preferred Core",
                    selection: Binding(
                        get: { controller.state.settings.coreEnginePreference },
                        set: { controller.setCorePreference($0) }
                    )
                ) {
                    ForEach(CoreEnginePreference.allCases) { pref in
                        Text(pref.displayName).tag(pref)
                    }
                }
                Text(controller.state.settings.coreEnginePreference.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                LabeledContent("Planned Topology", value: controller.plannedCoreSummary)
                LabeledContent("Sidecar Enabled", value: controller.plannedUsesSidecar ? "Yes" : "No")
            }

            Section("Selection & Protection") {
                Toggle(
                    "Auto-Select Fastest Node",
                    isOn: Binding(
                        get: { controller.state.settings.autoSelectFastest },
                        set: { controller.setAutoSelectFastest($0) }
                    )
                )
                Toggle(
                    "Ad & Tracker Blocking",
                    isOn: Binding(
                        get: { controller.state.settings.adBlockEnabled },
                        set: { controller.setAdBlockEnabled($0) }
                    )
                )
                Toggle(
                    "Gaming Mode (UDP Priority)",
                    isOn: Binding(
                        get: { controller.state.settings.gamingModeEnabled },
                        set: { controller.setGamingModeEnabled($0) }
                    )
                )
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Routing & Core")
    }

    private var settingsPane: some View {
        Form {
            Section("Shared Core Storage") {
                LabeledContent("Subscriptions", value: "\(controller.state.subscriptions.count)")
                LabeledContent("Total Nodes", value: "\(controller.allNodes.count)")
                LabeledContent("Active Core Badge", value: controller.activeCoreBadge)
                LabeledContent("Container Path") {
                    Text(controller.containerPathDescription)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                }
            }

            Section("Version") {
                LabeledContent("App Target", value: "XenZVPN for macOS (Swift 6.0)")
                LabeledContent("Core Package", value: "XenZCore (shared)")
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Settings")
    }
}
