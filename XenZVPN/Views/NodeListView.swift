import CoreImage
import SwiftUI
import UIKit
import XenZCore

struct NodeListView: View {
    let subscriptionID: UUID

    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @State private var inspectedNode: VPNNode?
    @State private var editingNode: VPNNode?
    @State private var showWARPGenerator = false
    @State private var searchText = ""
    @State private var selectedProtocol: VPNProtocol?

    private var subscription: SubscriptionProfile? {
        subscriptionService.subscriptions.first(where: { $0.id == subscriptionID })
    }

    private func filteredNodes(in sub: SubscriptionProfile) -> [VPNNode] {
        sub.nodes.filter { node in
            if let selectedProtocol, node.protocol != selectedProtocol {
                return false
            }
            if searchText.isEmpty {
                return true
            }
            return node.name.localizedCaseInsensitiveContains(searchText) ||
                node.server.localizedCaseInsensitiveContains(searchText) ||
                node.protocol.displayName.localizedCaseInsensitiveContains(searchText)
        }
    }

    private func detourName(for node: VPNNode, in sub: SubscriptionProfile) -> String? {
        guard let detourID = node.detourNodeID else { return nil }
        return sub.nodes.first(where: { $0.id == detourID })?.name
    }

    private var quotaSummary: String? {
        guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
        if info.total > 0 {
            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
        }
        return SubscriptionUserInfo.formatBytes(info.usedBytes)
    }

    private var activeTagMap: [UUID: String] {
        guard vpnManager.isConnected,
              subscriptionService.activeSubscription?.id == subscriptionID
        else {
            return [:]
        }
        return subscriptionService.activeOutboundTagMap
    }

    private func displayedLatency(for node: VPNNode, tagMap: [UUID: String]) -> Int? {
        if let tag = tagMap[node.id], let live = commandClient.groupItemDelays[tag] {
            if live > 0 && live <= TunnelCommandClient.maxValidDelayMs {
                return live
            }
            if live < 0 {
                return -1
            }
        }
        return node.latencyMs
    }

    var body: some View {
        let tagMap = activeTagMap
        List {
            if let sub = subscription {
                if let raw = sub.rawXrayConfig, !raw.isEmpty {
                    Section("Config Mode") {
                        Toggle(
                            "Use Raw Xray JSON",
                            isOn: Binding(
                                get: { sub.useRawConfig },
                                set: { value in
                                    if let idx = subscriptionService.subscriptions.firstIndex(where: { $0.id == subscriptionID }) {
                                        subscriptionService.subscriptions[idx].useRawConfig = value
                                        subscriptionService.save()
                                    }
                                }
                            )
                        )
                    }
                    .listRowBackground(XenZTheme.card)
                }

                Section {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            protocolFilterPill(title: "All", protocolValue: nil)
                            ForEach(VPNProtocol.allCases) { proto in
                                protocolFilterPill(title: proto.shortTag, protocolValue: proto)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                    .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                }
                .listRowBackground(Color.clear)

                let displayedNodes = filteredNodes(in: sub)
                Section("Nodes (\(displayedNodes.count)/\(sub.nodes.count))") {
                    if displayedNodes.isEmpty {
                        Text("No matching nodes")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .listRowBackground(XenZTheme.card)
                    } else {
                        ForEach(displayedNodes) { node in
                            Button {
                                subscriptionService.selectNode(node)
                                if vpnManager.isConnected {
                                    Task {
                                        await vpnManager.switchNodeOrReload(
                                            targetNode: node,
                                            nodes: subscriptionService.activeNodesForConfig,
                                            activeNodeID: subscriptionService.activeNodeID,
                                            activeSubscription: subscriptionService.activeSubscription,
                                            settings: subscriptionService.settings,
                                            commandClient: commandClient,
                                            quotaSummary: quotaSummary
                                        )
                                    }
                                }
                            } label: {
                                HStack(spacing: 12) {
                                    VStack(alignment: .leading, spacing: 4) {
                                        HStack(spacing: 6) {
                                            Text(node.protocol.shortTag)
                                                .font(.caption2.weight(.bold))
                                                .foregroundStyle(.black)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 2)
                                                .background(protocolColor(node.protocol), in: RoundedRectangle(cornerRadius: 5))
                                            Text(node.name)
                                                .font(.subheadline.weight(.medium))
                                                .foregroundStyle(node.isXraySupported ? .white : .secondary)
                                                .lineLimit(1)
                                            if !node.isXraySupported {
                                                Text("UNSUPPORTED")
                                                    .font(.system(size: 8, weight: .bold))
                                                    .foregroundStyle(.white)
                                                    .padding(.horizontal, 5)
                                                    .padding(.vertical, 1.5)
                                                    .background(XenZTheme.rose, in: Capsule())
                                            } else if node.xrayCompatibilityWarning != nil {
                                                Image(systemName: "exclamationmark.triangle.fill")
                                                    .font(.caption2)
                                                    .foregroundStyle(XenZTheme.amber)
                                            }
                                        }
                                        HStack(spacing: 6) {
                                            Text(node.endpointDescription)
                                                .font(.caption2.monospaced())
                                                .foregroundStyle(.secondary)
                                            if let transport = node.transport, transport.type == .xhttp || transport.type == .kcp {
                                                Text(transport.type == .xhttp ? "XHTTP" : "mKCP")
                                                    .font(.system(size: 9, weight: .semibold, design: .monospaced))
                                                    .foregroundStyle(XenZTheme.cyan)
                                            }
                                            if let hop = detourName(for: node, in: sub) {
                                                Text("↳ via \(hop)")
                                                    .font(.caption2)
                                                    .foregroundStyle(XenZTheme.cyan)
                                                    .lineLimit(1)
                                            }
                                        }
                                        if !node.isXraySupported, let compatWarning = node.xrayCompatibilityWarning {
                                            Text(compatWarning)
                                                .font(.caption2)
                                                .foregroundStyle(XenZTheme.rose.opacity(0.9))
                                                .lineLimit(2)
                                        }
                                    }
                                    Spacer()
                                    latencyBadge(displayedLatency(for: node, tagMap: tagMap))
                                    if !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNodeID == node.id {
                                        Image(systemName: "checkmark.circle.fill")
                                            .foregroundStyle(XenZTheme.cyan)
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                            .listRowBackground(XenZTheme.card)
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    subscriptionService.deleteNode(node.id, from: subscriptionID)
                                } label: {
                                    Label("Delete", systemImage: "trash")
                                }
                                Button {
                                    editingNode = node
                                } label: {
                                    Label("Edit", systemImage: "pencil")
                                }
                                .tint(XenZTheme.amber)
                                Button {
                                    inspectedNode = node
                                } label: {
                                    Label("Details", systemImage: "info.circle")
                                }
                                .tint(XenZTheme.cyan)
                            }
                            .swipeActions(edge: .leading) {
                                Button {
                                    subscriptionService.duplicateNode(node, in: subscriptionID)
                                } label: {
                                    Label("Duplicate", systemImage: "plus.square.on.square")
                                }
                                .tint(XenZTheme.emerald)
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(XenZTheme.background)
        .navigationTitle(subscription?.name ?? "Nodes")
        .searchable(text: $searchText, prompt: "Search nodes")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                HStack(spacing: 12) {
                    Button {
                        showWARPGenerator = true
                    } label: {
                        Image(systemName: "bolt.shield")
                    }
                    .accessibilityLabel("Generate Cloudflare WARP")

                    Button {
                        subscriptionService.sortNodesByLatency(in: subscriptionID)
                        subscriptionService.showToast("Sorted nodes by latency")
                    } label: {
                        Image(systemName: "arrow.up.arrow.down")
                    }
                    .accessibilityLabel("Sort by Latency")

                    if let sub = subscription, sub.isRemote {
                        Button {
                            Task { await subscriptionService.refreshSubscription(subscriptionID) }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    Button {
                        Task {
                            await subscriptionService.testLatency(
                                for: subscriptionID,
                                commandClient: commandClient,
                                vpnConnected: vpnManager.isConnected
                            )
                            if let sub = subscriptionService.subscriptions.first(where: { $0.id == subscriptionID }),
                               let fastest = sub.nodes
                                .filter({ ($0.latencyMs ?? -1) > 0 })
                                .min(by: { ($0.latencyMs ?? .max) < ($1.latencyMs ?? .max) })
                            {
                                subscriptionService.showToast("Fastest: \(fastest.name) (\(fastest.latencyMs ?? 0) ms)")
                            }
                        }
                    } label: {
                        if subscriptionService.isTestingLatency {
                            ProgressView()
                        } else {
                            Image(systemName: "speedometer")
                        }
                    }
                }
            }
        }
        .sheet(item: $inspectedNode) { node in
            NodeDetailSheet(node: node, subscriptionID: subscriptionID) {
                editingNode = node
            }
        }
        .sheet(item: $editingNode) { node in
            NodeEditorSheet(editingNode: node, subscriptionID: subscriptionID)
        }
        .sheet(isPresented: $showWARPGenerator) {
            WARPGeneratorSheet(targetSubscriptionID: subscriptionID)
        }
    }

    private func protocolFilterPill(title: String, protocolValue: VPNProtocol?) -> some View {
        let isSelected = selectedProtocol == protocolValue
        return Button {
            selectedProtocol = protocolValue
        } label: {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(isSelected ? .black : .white.opacity(0.88))
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(isSelected ? XenZTheme.cyan : XenZTheme.card, in: Capsule())
                .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: isSelected ? 0 : 1))
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private func latencyBadge(_ ms: Int?) -> some View {
        if let ms {
            if ms < 0 {
                Text("Timeout")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(XenZTheme.rose)
            } else {
                let color = ms < 150 ? XenZTheme.emerald : (ms < 350 ? XenZTheme.amber : XenZTheme.rose)
                Text("\(ms) ms")
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .foregroundStyle(color)
            }
        }
    }

    private func protocolColor(_ proto: VPNProtocol) -> Color {
        switch proto {
        case .vless: return XenZTheme.cyan
        case .vmess: return Color.purple.opacity(0.9)
        case .trojan: return XenZTheme.amber
        case .shadowsocks: return XenZTheme.emerald
        case .hysteria2: return Color.orange
        case .wireguard: return Color.mint
        case .tuic: return Color.indigo
        case .anytls: return Color.teal
        case .shadowtls: return Color.pink
        case .socks: return Color.gray
        case .http: return Color.blue
        case .ssh: return Color.yellow
        }
    }
}

private struct NodeDetailSheet: View {
    private static let qrContext = CIContext()

    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var authManager: BiometricAuthManager
    let node: VPNNode
    let subscriptionID: UUID
    let onEdit: () -> Void

    @State private var qrImage: UIImage?
    @State private var secretsUnlocked = false

    private var needsSecretAuth: Bool {
        (subscriptionService.settings.appLockEnabled || subscriptionService.settings.lockSecretsOnly) && !secretsUnlocked
    }

    private var shareURI: String {
        XrayConfigGenerator.buildURI(for: node)
    }

    private var detourLabel: String? {
        guard let detourID = node.detourNodeID,
              let sub = subscriptionService.subscriptions.first(where: { $0.id == subscriptionID }),
              let hop = sub.nodes.first(where: { $0.id == detourID })
        else {
            return nil
        }
        return "\(hop.name) (\(hop.protocol.shortTag))"
    }

    var body: some View {
        NavigationStack {
            List {
                Section("Share QR Code & URI") {
                    if needsSecretAuth {
                        Button {
                            Task {
                                let ok = await authManager.authenticate(reason: "Authenticate to reveal node URI and QR code.")
                                if ok {
                                    secretsUnlocked = true
                                    qrImage = Self.makeQRCodeImage(from: shareURI)
                                }
                            }
                        } label: {
                            Label("Unlock with \(authManager.biometryDisplayName)", systemImage: authManager.biometryIcon)
                                .foregroundStyle(XenZTheme.cyan)
                        }
                    } else if let qrImage {
                        HStack {
                            Spacer()
                            Image(uiImage: qrImage)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 180, height: 180)
                                .padding(10)
                                .background(Color.white, in: RoundedRectangle(cornerRadius: 12))
                            Spacer()
                        }
                        .padding(.vertical, 6)
                        Button {
                            UIPasteboard.general.string = shareURI
                            subscriptionService.showToast("Node URI copied")
                        } label: {
                            Label("Copy Node URI", systemImage: "doc.on.doc")
                                .foregroundStyle(XenZTheme.cyan)
                        }
                    }
                }
                .listRowBackground(XenZTheme.card)

                if let compatWarning = node.xrayCompatibilityWarning {
                    Section(node.isXraySupported ? "Compatibility Notice" : "Unsupported on Xray-core") {
                        Label(compatWarning, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(node.isXraySupported ? XenZTheme.amber : XenZTheme.rose)
                    }
                    .listRowBackground(XenZTheme.card)
                }

                Section("Server") {
                    detailRow("Name", node.name)
                    detailRow("Protocol", node.protocol.displayName)
                    detailRow("Host", node.server)
                    if let embeddedIP = XrayConfigGenerator.extractEmbeddedIP(from: node.server) {
                        detailRow("Embedded IP", embeddedIP)
                    }
                    detailRow("Port", "\(node.port)")
                    if let latency = node.latencyMs, latency > 0 {
                        detailRow("Latency", "\(latency) ms")
                    }
                    if node.protocol == .vless,
                       let enc = node.vlessEncryption?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !enc.isEmpty,
                       enc.lowercased() != "none"
                    {
                        detailRow("VLESS Encryption", needsSecretAuth ? "••••••••" : enc)
                    }
                    if let hop = detourLabel {
                        detailRow("Detour Hop", hop)
                    }
                    if let cc = node.congestionControl, !cc.isEmpty {
                        detailRow("Congestion", cc)
                    }
                    if let relay = node.udpRelayMode, !relay.isEmpty {
                        detailRow("UDP Relay", relay)
                    }
                    if let stlsVer = node.shadowTLSVersion {
                        detailRow("ShadowTLS", "v\(stlsVer)")
                    }
                    if let up = node.upMbps, up > 0 {
                        detailRow("Up Mbps", "\(up)")
                    }
                    if let down = node.downMbps, down > 0 {
                        detailRow("Down Mbps", "\(down)")
                    }
                }
                if let tls = node.tls, tls.enabled {
                    Section("TLS / REALITY") {
                        detailRow("SNI", tls.serverName ?? "-")
                        if tls.insecure {
                            detailRow("Legacy Insecure", "Ignored by Xray v26")
                        }
                        if let pcs = tls.pinnedPeerCertSha256, !pcs.isEmpty {
                            detailRow("Cert Pin (SHA-256)", pcs)
                        }
                        if let vcn = tls.verifyPeerCertByName, !vcn.isEmpty {
                            detailRow("Verify Cert Name", vcn)
                        }
                        if let fp = tls.fingerprint { detailRow("uTLS", fp) }
                        if !tls.alpn.isEmpty { detailRow("ALPN", tls.alpn.joined(separator: ", ")) }
                        if tls.realityPublicKey != nil { detailRow("REALITY", "Enabled") }
                        if let spx = tls.realitySpiderX, !spx.isEmpty {
                            detailRow("SpiderX", spx)
                        }
                        if let pqv = tls.realityMldsa65Verify, !pqv.isEmpty {
                            detailRow("ML-DSA-65 Verify", "Enabled")
                        }
                    }
                }
                if let transport = node.transport {
                    Section("Transport") {
                        detailRow("Type", transport.type.rawValue.uppercased())
                        if let mode = transport.xhttpMode, !mode.isEmpty {
                            detailRow("XHTTP Mode", mode)
                        }
                        if let host = transport.host { detailRow("Host", host) }
                        if let path = transport.path { detailRow("Path", path) }
                        if let extra = transport.xhttpExtra, !extra.isEmpty {
                            detailRow("XHTTP Extra", extra)
                        }
                        if let svc = transport.serviceName { detailRow("Service", svc) }
                        if let headerType = transport.kcpHeaderType, !headerType.isEmpty {
                            detailRow("mKCP Header", headerType)
                        }
                        if let seed = transport.kcpSeed, !seed.isEmpty {
                            detailRow("mKCP Seed", needsSecretAuth ? "••••••••" : seed)
                        }
                        if let ed = transport.maxEarlyData, ed > 0 {
                            detailRow("Early Data", "\(ed) bytes")
                        }
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Node Details")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                if !needsSecretAuth && qrImage == nil {
                    qrImage = Self.makeQRCodeImage(from: shareURI)
                }
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Edit") {
                        dismiss()
                        Task { @MainActor in
                            try? await Task.sleep(nanoseconds: 150_000_000)
                            onEdit()
                        }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private func detailRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).foregroundStyle(.secondary)
            Spacer()
            Text(value).foregroundStyle(.white).font(.subheadline.monospaced())
        }
        .listRowBackground(XenZTheme.card)
    }

    private static func makeQRCodeImage(from string: String) -> UIImage? {
        guard let data = string.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator")
        else {
            return nil
        }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = qrContext.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
