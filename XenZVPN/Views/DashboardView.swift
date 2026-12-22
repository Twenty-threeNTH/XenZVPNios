import NetworkExtension
import SwiftUI
import XenZCore

struct DashboardView: View {
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var storeKitManager: StoreKitManager

    @State private var showNodePicker = false
    @State private var showProSheet = false
    @State private var now = Date()
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    headerStatusPill
                    powerButton
                    uptimeAndStatusText

                    if let error = vpnManager.lastError {
                        errorBanner(error)
                    }

                    activeServerCard
                    routingModeCard
                    liveTelemetryCard

                    if let sub = subscriptionService.activeSubscription, let userInfo = sub.userInfo {
                        subscriptionUsageCard(subName: sub.name, userInfo: userInfo)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(
                LinearGradient(
                    colors: [XenZTheme.background, Color(red: 0.03, green: 0.05, blue: 0.10)],
                    startPoint: .top,
                    endPoint: .bottom
                )
                .ignoresSafeArea()
            )
            .navigationTitle("XenZVPN")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    if storeKitManager.isPro {
                        Button {
                            showProSheet = true
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "crown.fill")
                                    .font(.caption2.weight(.bold))
                                Text("PRO")
                                    .font(.caption2.weight(.bold))
                            }
                            .foregroundStyle(.black)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(XenZTheme.amber, in: Capsule())
                        }
                    }
                }
            }
            .sheet(isPresented: $showNodePicker) {
                QuickNodePickerSheet()
            }
            .sheet(isPresented: $showProSheet) {
                PaywallView()
            }
            .onReceive(timer) { tick in
                now = tick
            }
        }
    }

    private var headerStatusPill: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(statusColor)
                .frame(width: 8, height: 8)
                .shadow(color: statusColor.opacity(0.8), radius: 4)
            Text(vpnManager.statusText.uppercased())
                .font(.caption.weight(.semibold))
                .tracking(1.1)
                .foregroundStyle(.white.opacity(0.9))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
        .background(XenZTheme.card, in: Capsule())
        .overlay(Capsule().stroke(statusColor.opacity(0.35), lineWidth: 1))
    }

    private var powerButton: some View {
        Button {
            toggleConnection()
        } label: {
            ZStack {
                Circle()
                    .fill(statusColor.opacity(vpnManager.isConnected ? 0.18 : 0.08))
                    .frame(width: 196, height: 196)
                    .blur(radius: vpnManager.isConnected ? 18 : 8)

                Circle()
                    .stroke(
                        AngularGradient(
                            colors: [statusColor.opacity(0.25), statusColor, statusColor.opacity(0.25)],
                            center: .center
                        ),
                        lineWidth: vpnManager.isTransitioning ? 4 : 3
                    )
                    .frame(width: 170, height: 170)

                Circle()
                    .fill(
                        RadialGradient(
                            colors: [XenZTheme.card.opacity(0.95), XenZTheme.background],
                            center: .top,
                            startRadius: 10,
                            endRadius: 110
                        )
                    )
                    .frame(width: 152, height: 152)
                    .overlay(Circle().stroke(XenZTheme.cardBorder, lineWidth: 1))

                VStack(spacing: 10) {
                    if vpnManager.isBusy || vpnManager.isTransitioning {
                        ProgressView()
                            .tint(statusColor)
                            .scaleEffect(1.3)
                    } else {
                        Image(systemName: "power")
                            .font(.system(size: 46, weight: .light))
                            .foregroundStyle(statusColor)
                            .shadow(color: statusColor.opacity(0.6), radius: 8)
                    }
                    Text(vpnManager.isConnected ? "TAP TO STOP" : "TAP TO CONNECT")
                        .font(.caption2.weight(.bold))
                        .tracking(1.0)
                        .foregroundStyle(.white.opacity(0.75))
                }
            }
        }
        .buttonStyle(.plain)
        .disabled(vpnManager.isBusy)
        .padding(.vertical, 6)
    }

    private var uptimeAndStatusText: some View {
        VStack(spacing: 4) {
            if vpnManager.isConnected, let connectedDate = vpnManager.connectedDate {
                Text(formatDuration(since: connectedDate))
                    .font(.system(.title3, design: .monospaced).weight(.semibold))
                    .foregroundStyle(.white)
            } else {
                Text(subscriptionService.activeNode == nil ? "Import a subscription to begin" : "Ready to connect")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func errorBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(XenZTheme.rose)
            Text(message)
                .font(.footnote)
                .foregroundStyle(.white.opacity(0.92))
                .frame(maxWidth: .infinity, alignment: .leading)
            Button {
                vpnManager.clearError()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.secondary)
            }
        }
        .padding(12)
        .background(XenZTheme.rose.opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.rose.opacity(0.45), lineWidth: 1))
    }

    private var activeServerCard: some View {
        Button {
            showNodePicker = true
        } label: {
            HStack(spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12)
                        .fill(XenZTheme.cyan.opacity(0.15))
                        .frame(width: 44, height: 44)
                    Image(systemName: subscriptionService.settings.autoSelectFastest ? "bolt.fill" : "globe.asia.australia.fill")
                        .font(.title3)
                        .foregroundStyle(XenZTheme.cyan)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(activeServerTitle)
                        .font(.headline)
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Text(activeServerSubtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer()

                if let ms = subscriptionService.activeNode?.latencyMs, ms > 0, !subscriptionService.settings.autoSelectFastest {
                    Text("\(ms) ms")
                        .font(.caption.monospacedDigit().weight(.semibold))
                        .foregroundStyle(latencyColor(ms))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(latencyColor(ms).opacity(0.15), in: Capsule())
                }

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(14)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private var routingModeCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Routing Mode")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Spacer()
                Text(subscriptionService.settings.routingMode.summary)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Picker("Routing Mode", selection: Binding(
                get: { subscriptionService.settings.routingMode },
                set: { mode in
                    subscriptionService.updateSettings { $0.routingMode = mode }
                    if vpnManager.isConnected {
                        commandClient.setClashMode(mode)
                    }
                }
            )) {
                ForEach(RoutingMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            .pickerStyle(.segmented)
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var liveTelemetryCard: some View {
        VStack(spacing: 12) {
            HStack(spacing: 12) {
                telemetryMetric(
                    title: "Download",
                    value: SubscriptionUserInfo.formatRate(commandClient.downlinkBps),
                    total: SubscriptionUserInfo.formatBytes(commandClient.downlinkTotal),
                    color: XenZTheme.cyan,
                    icon: "arrow.down"
                )
                Divider()
                    .frame(height: 44)
                    .overlay(XenZTheme.cardBorder)
                telemetryMetric(
                    title: "Upload",
                    value: SubscriptionUserInfo.formatRate(commandClient.uplinkBps),
                    total: SubscriptionUserInfo.formatBytes(commandClient.uplinkTotal),
                    color: XenZTheme.emerald,
                    icon: "arrow.up"
                )
            }

            SparklineView(downlink: commandClient.downlinkHistory, uplink: commandClient.uplinkHistory)
                .frame(height: 54)

            HStack {
                Label("\(commandClient.connectionsOut) conns", systemImage: "point.3.connected.trianglepath.dotted")
                Spacer()
                Label(
                    commandClient.memoryBytes > 0 ? SubscriptionUserInfo.formatBytes(commandClient.memoryBytes) : "Idle",
                    systemImage: "memorychip"
                )
            }
            .font(.caption2.monospacedDigit())
            .foregroundStyle(.secondary)
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private func telemetryMetric(title: String, value: String, total: String, color: Color, icon: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(color)
                Text(title)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Text(value)
                .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                .foregroundStyle(.white)
            Text("Total \(total)")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func subscriptionUsageCard(subName: String, userInfo: SubscriptionUserInfo) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(subName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                Spacer()
                if let days = userInfo.daysRemaining {
                    Text(userInfo.isExpired ? "Expired" : "\(days)d left")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(userInfo.isExpired ? XenZTheme.rose : XenZTheme.cyan)
                }
            }
            if let progress = userInfo.usageProgress {
                ProgressView(value: progress)
                    .tint(progress > 0.9 ? XenZTheme.rose : XenZTheme.cyan)
            }
            HStack {
                Text("Used: \(SubscriptionUserInfo.formatBytes(userInfo.usedBytes))")
                Spacer()
                if userInfo.total > 0 {
                    Text("Total: \(SubscriptionUserInfo.formatBytes(userInfo.total))")
                } else {
                    Text("Unlimited")
                }
            }
            .font(.caption2.monospacedDigit())
            .foregroundStyle(.secondary)
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var statusColor: Color {
        switch vpnManager.status {
        case .connected: return XenZTheme.emerald
        case .connecting, .reasserting, .disconnecting: return XenZTheme.amber
        default: return XenZTheme.cyan
        }
    }

    private var activeServerTitle: String {
        if subscriptionService.settings.autoSelectFastest {
            return "Auto (Fastest Server)"
        }
        return subscriptionService.activeNode?.name ?? "Select Server"
    }

    private var activeServerSubtitle: String {
        if subscriptionService.settings.autoSelectFastest {
            return "urltest across \(subscriptionService.activeNodesForConfig.count) nodes"
        }
        if let node = subscriptionService.activeNode {
            return "\(node.protocol.displayName) • \(node.endpointDescription)"
        }
        return "Tap Subscriptions tab to import configs"
    }

    private func toggleConnection() {
        if vpnManager.isConnected || vpnManager.isTransitioning {
            vpnManager.disconnect()
        } else {
            Task {
                await vpnManager.connect(
                    nodes: subscriptionService.activeNodesForConfig,
                    activeNodeID: subscriptionService.activeNodeID,
                    activeSubscription: subscriptionService.activeSubscription,
                    settings: subscriptionService.settings
                )
            }
        }
    }

    private func formatDuration(since start: Date) -> String {
        let elapsed = max(0, Int(now.timeIntervalSince(start)))
        let h = elapsed / 3600
        let m = (elapsed % 3600) / 60
        let s = elapsed % 60
        return String(format: "%02d:%02d:%02d", h, m, s)
    }

    private func latencyColor(_ ms: Int) -> Color {
        if ms < 150 { return XenZTheme.emerald }
        if ms < 350 { return XenZTheme.amber }
        return XenZTheme.rose
    }
}

private struct SparklineView: View {
    let downlink: [Double]
    let uplink: [Double]

    var body: some View {
        GeometryReader { geo in
            let maxVal = max(downlink.max() ?? 1, uplink.max() ?? 1, 1024)
            ZStack {
                RoundedRectangle(cornerRadius: 10)
                    .fill(Color.black.opacity(0.22))
                drawPath(values: downlink, maxVal: maxVal, size: geo.size)
                    .stroke(XenZTheme.cyan, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                drawPath(values: uplink, maxVal: maxVal, size: geo.size)
                    .stroke(XenZTheme.emerald.opacity(0.85), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
            }
        }
    }

    private func drawPath(values: [Double], maxVal: Double, size: CGSize) -> Path {
        Path { path in
            guard values.count > 1 else { return }
            let stepX = size.width / CGFloat(values.count - 1)
            for (index, val) in values.enumerated() {
                let x = CGFloat(index) * stepX
                let ratio = min(1.0, max(0.0, val / maxVal))
                let y = size.height - (CGFloat(ratio) * (size.height - 8)) - 4
                if index == 0 {
                    path.move(to: CGPoint(x: x, y: y))
                } else {
                    path.addLine(to: CGPoint(x: x, y: y))
                }
            }
        }
    }
}

private struct QuickNodePickerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        subscriptionService.updateSettings { $0.autoSelectFastest = true }
                        reloadIfConnected()
                        dismiss()
                    } label: {
                        HStack {
                            Label("Auto (Fastest Server)", systemImage: "bolt.fill")
                                .foregroundStyle(.white)
                            Spacer()
                            if subscriptionService.settings.autoSelectFastest {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(XenZTheme.cyan)
                            }
                        }
                    }
                }

                ForEach(subscriptionService.subscriptions) { sub in
                    Section(sub.name) {
                        ForEach(sub.nodes) { node in
                            Button {
                                subscriptionService.selectNode(node)
                                reloadIfConnected()
                                dismiss()
                            } label: {
                                HStack {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(node.name)
                                            .font(.subheadline.weight(.medium))
                                            .foregroundStyle(.white)
                                        Text("\(node.protocol.shortTag) • \(node.endpointDescription)")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    if let ms = node.latencyMs, ms > 0 {
                                        Text("\(ms) ms")
                                            .font(.caption2.monospacedDigit())
                                            .foregroundStyle(.secondary)
                                    }
                                    if !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNodeID == node.id {
                                        Image(systemName: "checkmark")
                                            .foregroundStyle(XenZTheme.cyan)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Select Server")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task { await subscriptionService.testLatency() }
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
    }

    private func reloadIfConnected() {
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
    }
}
