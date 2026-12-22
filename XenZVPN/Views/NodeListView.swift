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

    var body: some View {
        List {
            if let sub = subscription {
                if let raw = sub.rawSingBoxConfig, !raw.isEmpty {
                    Section("Config Mode") {
                        Toggle(
                            "Use Raw sing-box JSON",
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
                                if vpnManager.isConnected,
                                   !commandClient.switchNodeInPlace(nodes: subscriptionService.activeNodesForConfig, nodeID: node.id) {
                                    Task {
                                        await vpnManager.hotReload(
                                            nodes: subscriptionService.activeNodesForConfig,
                                            activeNodeID: subscriptionService.activeNodeID,
                                            activeSubscription: subscriptionService.activeSubscription,
                                            settings: subscriptionService.settings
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
                                                .foregroundStyle(.white)
                                                .lineLimit(1)
                                        }
                                        Text(node.endpointDescription)
                                            .font(.caption2.monospaced())
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    latencyBadge(liveDelay(for: node) ?? node.latencyMs)
                                    if subscriptionService.activeNodeID == node.id {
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
                                    inspectedNode = node
                                } label: {
                                    Label("Details", systemImage: "info.circle")
                                }
                                .tint(XenZTheme.cyan)
                                Button {
                                    editingNode = node
                                } label: {
                                    Label("Edit", systemImage: "pencil")
                                }
                                .tint(XenZTheme.amber)
                                Button {
                                    subscriptionService.duplicateNode(node, in: subscriptionID)
                                } label: {
                                    Label("Duplicate", systemImage: "plus.square.on.square")
                                }
                                .tint(.indigo)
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
                        if commandClient.isConnected {
                            commandClient.runURLTest()
                            subscriptionService.showToast("Testing through the tunnel…")
                            return
                        }
                        Task {
                            await subscriptionService.testLatency(for: subscriptionID)
                            subscriptionService.selectFastestNode(in: subscriptionID)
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
        .sheet(item: $editingNode) { node in
            NodeEditSheet(node: node)
        }
        .sheet(item: $inspectedNode) { node in
            NodeDetailSheet(node: node)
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

    /// In-tunnel URL-test delay (ms) for a node while connected; -1 on failure.
    private func liveDelay(for node: VPNNode) -> Int? {
        guard commandClient.isConnected,
              let tag = SingBoxConfigGenerator.outboundTags(for: subscriptionService.activeNodesForConfig)[node.id],
              let delay = commandClient.nodeDelays[tag] else { return nil }
        if delay >= TunnelCommandClient.delayFailure { return -1 }
        return delay > 0 ? Int(delay) : nil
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
        }
    }
}

private struct NodeDetailSheet: View {
    private static let qrContext = CIContext()

    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService
    let node: VPNNode

    @State private var qrImage: UIImage?

    private var shareURI: String {
        SingBoxConfigGenerator.buildURI(for: node)
    }

    var body: some View {
        NavigationStack {
            List {
                if let qrImage {
                    Section("Share QR Code") {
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
                    .listRowBackground(XenZTheme.card)
                }

                if let compatWarning = node.singBoxCompatibilityWarning {
                    Section("Compatibility Notice") {
                        Label(compatWarning, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.amber)
                    }
                    .listRowBackground(XenZTheme.card)
                }

                Section("Server") {
                    detailRow("Name", node.name)
                    detailRow("Protocol", node.protocol.displayName)
                    detailRow("Host", node.server)
                    if let embeddedIP = SingBoxConfigGenerator.extractEmbeddedIP(from: node.server) {
                        detailRow("Embedded IP", embeddedIP)
                    }
                    detailRow("Port", "\(node.port)")
                    if let latency = node.latencyMs, latency > 0 {
                        detailRow("Latency", "\(latency) ms")
                    }
                }
                if let tls = node.tls, tls.enabled {
                    Section("TLS") {
                        detailRow("SNI", tls.serverName ?? "-")
                        detailRow("Insecure", tls.insecure ? "Yes" : "No")
                        if let fp = tls.fingerprint { detailRow("uTLS", fp) }
                        if !tls.alpn.isEmpty { detailRow("ALPN", tls.alpn.joined(separator: ", ")) }
                        if tls.realityPublicKey != nil { detailRow("Reality", "Enabled") }
                    }
                }
                if let transport = node.transport {
                    Section("Transport") {
                        detailRow("Type", transport.type.rawValue.uppercased())
                        if let host = transport.host { detailRow("Host", host) }
                        if let path = transport.path { detailRow("Path", path) }
                        if let svc = transport.serviceName { detailRow("Service", svc) }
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
                if qrImage == nil {
                    qrImage = Self.makeQRCodeImage(from: shareURI)
                }
            }
            .toolbar {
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
