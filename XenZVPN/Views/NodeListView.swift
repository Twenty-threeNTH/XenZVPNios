import CoreImage
import SwiftUI
import UIKit
import XenZCore

struct NodeListView: View {
    let subscriptionID: UUID

    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @State private var inspectedNode: VPNNode?

    private var subscription: SubscriptionProfile? {
        subscriptionService.subscriptions.first(where: { $0.id == subscriptionID })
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

                Section("Nodes (\(sub.nodes.count))") {
                    ForEach(sub.nodes) { node in
                        Button {
                            subscriptionService.selectNode(node)
                            if vpnManager.isConnected {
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
                                latencyBadge(node.latencyMs)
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
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(XenZTheme.background)
        .navigationTitle(subscription?.name ?? "Nodes")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                HStack(spacing: 12) {
                    if let sub = subscription, sub.isRemote {
                        Button {
                            Task { await subscriptionService.refreshSubscription(subscriptionID) }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    Button {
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
        .sheet(item: $inspectedNode) { node in
            NodeDetailSheet(node: node)
        }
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
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService
    let node: VPNNode

    private var shareURI: String {
        SingBoxConfigGenerator.buildURI(for: node)
    }

    var body: some View {
        NavigationStack {
            List {
                if let qrImage = makeQRCodeImage(from: shareURI) {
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

                Section("Server") {
                    detailRow("Name", node.name)
                    detailRow("Protocol", node.protocol.displayName)
                    detailRow("Host", node.server)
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
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Node Details")
            .navigationBarTitleDisplayMode(.inline)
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

    private func makeQRCodeImage(from string: String) -> UIImage? {
        guard let data = string.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator")
        else {
            return nil
        }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        let context = CIContext()
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
