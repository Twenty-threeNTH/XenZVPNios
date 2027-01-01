import CoreImage
import CoreImage.CIFilterBuiltins
import Foundation
@preconcurrency import NetworkExtension
import SwiftUI
import UIKit
import XenZCore

@MainActor
final class TVVPNController: ObservableObject {
    @Published private(set) var state: PersistedAppState
    @Published private(set) var isConnected: Bool = false
    @Published private(set) var statusText: String = "Disconnected"
    @Published private(set) var activeCoreBadge: String = ActiveCoreEngine.xray.shortTag
    @Published private(set) var pairingCode: String = ""
    @Published private(set) var feedbackMessage: String?

    private let store = SharedContainerStore.shared

    init() {
        self.state = store.loadAppState()
        self.activeCoreBadge = store.activeCoreBadge
        self.pairingCode = Self.generatePairingCode()
    }

    var allNodes: [VPNNode] {
        state.subscriptions.flatMap(\.nodes).sorted { lhs, rhs in
            if lhs.isFavorite != rhs.isFavorite {
                return lhs.isFavorite && !rhs.isFavorite
            }
            let lMs = (lhs.latencyMs ?? -1) > 0 ? (lhs.latencyMs ?? Int.max) : Int.max
            let rMs = (rhs.latencyMs ?? -1) > 0 ? (rhs.latencyMs ?? Int.max) : Int.max
            if lMs != rMs { return lMs < rMs }
            return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
        }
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

    var pairingURLString: String {
        "xenzvpn://pair?v=1&device=tvos&code=\(pairingCode)"
    }

    func reload() {
        state = store.loadAppState()
        activeCoreBadge = store.activeCoreBadge
        Task { await refreshTunnelStatus() }
    }

    func regeneratePairingCode() {
        pairingCode = Self.generatePairingCode()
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
        feedbackMessage = nil
        do {
            let activeSub = state.activeSubscriptionID.flatMap { id in
                state.subscriptions.first(where: { $0.id == id })
            } ?? state.subscriptions.first
            let plan = try DualCorePlanner.buildPlan(
                nodes: state.activeNodesForConfig,
                activeNodeID: state.activeNodeID,
                activeSubscription: activeSub,
                settings: state.settings,
                geoAssets: store.geoAssetAvailability,
                networkHasIPv4: NetworkInterfaceProbe.hasActiveIPv4(),
                highMemoryProfile: false,
                quarantinedNodeIDs: store.activeQuarantinedNodeIDs()
            )
            let envelopeJSON = try plan.encodedEnvelopeJSON(allowSidecar: false)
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
        } catch {
            feedbackMessage = error.localizedDescription
            isConnected = false
            statusText = "Disconnected"
        }
    }

    func disconnect() async {
        feedbackMessage = nil
        do {
            let manager = try await loadTunnelManager()
            manager.connection.stopVPNTunnel()
            isConnected = false
            statusText = "Disconnected"
        } catch {
            feedbackMessage = error.localizedDescription
        }
    }

    func setRoutingMode(_ mode: RoutingMode) {
        state.settings.routingMode = mode
        persist()
    }

    func setCorePreference(_ preference: CoreEnginePreference) {
        state.settings.coreEnginePreference = preference
        persist()
    }

    func selectFastestAuto() {
        state.settings.autoSelectFastest = true
        persist()
        feedbackMessage = "Auto (Fastest) enabled."
    }

    func selectNode(_ node: VPNNode) {
        state.activeNodeID = node.id
        if let subID = node.subscriptionID {
            state.activeSubscriptionID = subID
        } else if let owner = state.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == node.id }) }) {
            state.activeSubscriptionID = owner.id
        }
        state.settings.autoSelectFastest = false
        persist()
        feedbackMessage = "Selected \(node.displayName)."
    }

    func importPayload(_ raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            feedbackMessage = "Enter a node URI or configuration payload first."
            return
        }
        do {
            let subID = UUID()
            let parsed = try SubscriptionParser.parse(
                rawPayload: trimmed,
                fallbackName: "Apple TV Import",
                subscriptionID: subID
            )
            guard !parsed.nodes.isEmpty || !(parsed.rawXrayConfig?.isEmpty ?? true) else {
                feedbackMessage = "No valid nodes found in payload."
                return
            }
            let profile = SubscriptionProfile(
                id: subID,
                name: "Apple TV Import",
                nodes: parsed.nodes,
                rawXrayConfig: parsed.rawXrayConfig,
                useRawConfig: parsed.nodes.isEmpty && !(parsed.rawXrayConfig?.isEmpty ?? true)
            )
            state.subscriptions.append(profile)
            state.activeSubscriptionID = profile.id
            state.activeNodeID = parsed.nodes.first?.id
            persist()
            feedbackMessage = "Imported \(parsed.nodes.count) node(s)."
        } catch {
            feedbackMessage = error.localizedDescription
        }
    }

    private func persist() {
        do {
            try store.saveAppState(state)
        } catch {
            feedbackMessage = error.localizedDescription
        }
    }

    private func refreshTunnelStatus() async {
        guard let manager = try? await loadTunnelManager() else {
            isConnected = false
            statusText = "Disconnected"
            return
        }
        switch manager.connection.status {
        case .connected:
            isConnected = true
            statusText = "Connected"
        case .connecting, .reasserting:
            isConnected = true
            statusText = "Connecting…"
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
        throw NSError(domain: "XenZVPNTV", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Install the XenZVPN tvOS tunnel profile before connecting.",
        ])
    }

    private static func generatePairingCode() -> String {
        let number = Int.random(in: 100_000...999_999)
        return String(number)
    }

    static func makeQRCodeImage(from payload: String) -> UIImage? {
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(payload.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}

@main
struct XenZVPNTVApp: App {
    @StateObject private var controller = TVVPNController()

    var body: some Scene {
        WindowGroup {
            TabView {
                TVConnectView(controller: controller)
                    .tabItem {
                        Label("Connect", systemImage: "bolt.shield.fill")
                    }

                TVServersView(controller: controller)
                    .tabItem {
                        Label("Servers", systemImage: "globe.asia.australia.fill")
                    }

                TVSyncPairingView(controller: controller)
                    .tabItem {
                        Label("Sync / QR Pairing", systemImage: "qrcode")
                    }
            }
            .onAppear {
                controller.reload()
            }
        }
    }
}

private struct TVConnectView: View {
    @ObservedObject var controller: TVVPNController

    var body: some View {
        ScrollView {
            VStack(spacing: 36) {
                HStack(spacing: 48) {
                    VStack(alignment: .leading, spacing: 14) {
                        HStack(spacing: 14) {
                            Image(systemName: controller.isConnected ? "bolt.shield.fill" : "shield")
                                .font(.system(size: 56))
                                .foregroundStyle(controller.isConnected ? Color.green : Color.cyan)
                            Text(controller.statusText.uppercased())
                                .font(.title2.weight(.heavy))
                                .foregroundStyle(controller.isConnected ? Color.green : Color.white)
                        }
                        Text(controller.activeServerLabel)
                            .font(.largeTitle.bold())
                            .lineLimit(1)
                        HStack(spacing: 16) {
                            Text(controller.activeCoreBadge)
                                .font(.headline.weight(.bold))
                                .padding(.horizontal, 18)
                                .padding(.vertical, 6)
                                .background(Color.cyan.opacity(0.22), in: Capsule())
                            Text(controller.state.settings.routingMode.displayName)
                                .font(.headline)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button {
                        controller.toggleConnection()
                    } label: {
                        Label(
                            controller.isConnected ? "Disconnect" : "Connect",
                            systemImage: "power"
                        )
                        .font(.title2.bold())
                        .padding(.horizontal, 36)
                        .padding(.vertical, 20)
                    }
                    .buttonStyle(.borderedProminent)
                }
                .padding(44)
                .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 28, style: .continuous))

                VStack(alignment: .leading, spacing: 18) {
                    Text("Routing Mode")
                        .font(.title3.bold())
                    HStack(spacing: 24) {
                        ForEach(RoutingMode.allCases) { mode in
                            let selected = controller.state.settings.routingMode == mode
                            Button {
                                controller.setRoutingMode(mode)
                            } label: {
                                VStack(spacing: 8) {
                                    Text(mode.displayName)
                                        .font(.headline.bold())
                                    Text(selected ? "Active" : "Select")
                                        .font(.caption)
                                        .foregroundStyle(selected ? Color.green : .secondary)
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 18)
                            }
                            .buttonStyle(.card)
                        }
                    }
                }

                VStack(alignment: .leading, spacing: 18) {
                    Text("Core Engine")
                        .font(.title3.bold())
                    HStack(spacing: 24) {
                        ForEach(CoreEnginePreference.allCases) { pref in
                            let selected = controller.state.settings.coreEnginePreference == pref
                            Button {
                                controller.setCorePreference(pref)
                            } label: {
                                VStack(spacing: 8) {
                                    Text(pref.displayName)
                                        .font(.headline.bold())
                                    Text(selected ? "Active" : "Select")
                                        .font(.caption)
                                        .foregroundStyle(selected ? Color.cyan : .secondary)
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 18)
                            }
                            .buttonStyle(.card)
                        }
                    }
                }

                if let feedback = controller.feedbackMessage {
                    Text(feedback)
                        .font(.callout)
                        .foregroundStyle(.yellow)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(60)
        }
    }
}

private struct TVServersView: View {
    @ObservedObject var controller: TVVPNController

    private let columns = [
        GridItem(.adaptive(minimum: 380, maximum: 540), spacing: 28),
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                HStack {
                    Text("Servers")
                        .font(.largeTitle.bold())
                    Spacer()
                    Button {
                        controller.selectFastestAuto()
                    } label: {
                        Label("Auto (Fastest)", systemImage: "hare.fill")
                    }
                    .buttonStyle(.borderedProminent)
                }

                if controller.allNodes.isEmpty {
                    VStack(spacing: 16) {
                        Image(systemName: "qrcode.viewfinder")
                            .font(.system(size: 64))
                            .foregroundStyle(.secondary)
                        Text("No Servers Synced")
                            .font(.title2.bold())
                        Text("Open the Sync / QR Pairing tab to pair with XenZVPN on iPhone or import a node URI.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 80)
                } else {
                    LazyVGrid(columns: columns, spacing: 28) {
                        ForEach(controller.allNodes) { node in
                            let group = NodeCountryResolver.resolve(for: node)
                            let isSelected = !controller.state.settings.autoSelectFastest && controller.state.activeNodeID == node.id
                            Button {
                                controller.selectNode(node)
                            } label: {
                                HStack(spacing: 18) {
                                    Text(group.flag)
                                        .font(.system(size: 40))
                                    VStack(alignment: .leading, spacing: 6) {
                                        Text(node.displayName)
                                            .font(.headline.bold())
                                            .lineLimit(1)
                                        HStack(spacing: 10) {
                                            Text(node.protocol.shortTag)
                                                .font(.caption.bold())
                                                .foregroundStyle(.cyan)
                                            if let ms = node.latencyMs, ms > 0 {
                                                Text("\(ms) ms")
                                                    .font(.caption.monospacedDigit())
                                                    .foregroundStyle(.secondary)
                                            }
                                        }
                                    }
                                    Spacer()
                                    if isSelected {
                                        Image(systemName: "checkmark.circle.fill")
                                            .font(.title2)
                                            .foregroundStyle(.green)
                                    }
                                }
                                .padding(24)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .buttonStyle(.card)
                        }
                    }
                }
            }
            .padding(60)
        }
    }
}

private struct TVSyncPairingView: View {
    @ObservedObject var controller: TVVPNController
    @State private var importText = ""

    var body: some View {
        ScrollView {
            HStack(alignment: .top, spacing: 60) {
                VStack(spacing: 24) {
                    if let qr = TVVPNController.makeQRCodeImage(from: controller.pairingURLString) {
                        Image(uiImage: qr)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 300, height: 300)
                            .padding(20)
                            .background(Color.white, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
                    }
                    Text(controller.pairingCode)
                        .font(.system(size: 48, weight: .heavy, design: .monospaced))
                        .tracking(8)
                    Button {
                        controller.regeneratePairingCode()
                    } label: {
                        Label("New Pairing Code", systemImage: "arrow.clockwise")
                    }
                }

                VStack(alignment: .leading, spacing: 24) {
                    Text("Pair with iPhone or Mac")
                        .font(.largeTitle.bold())
                    Text("Scan this QR code in XenZVPN on your iPhone, iPad, or Mac to sync your active servers and routing profile to Apple TV.")
                        .font(.body)
                        .foregroundStyle(.secondary)

                    Button {
                        controller.reload()
                    } label: {
                        Label("Refresh Synced Profile", systemImage: "icloud.and.arrow.down")
                    }
                    .buttonStyle(.borderedProminent)

                    Divider()
                        .padding(.vertical, 8)

                    Text("Manual URI Import")
                        .font(.title3.bold())
                    TextField("Paste VLESS / VMess / Trojan / SS / HY2 / WG URI", text: $importText)
                    Button {
                        controller.importPayload(importText)
                        importText = ""
                    } label: {
                        Label("Import Node", systemImage: "plus.circle.fill")
                    }

                    if let feedback = controller.feedbackMessage {
                        Text(feedback)
                            .font(.callout)
                            .foregroundStyle(.yellow)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(60)
        }
    }
}
