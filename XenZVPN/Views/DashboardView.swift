import LibXray
import NetworkExtension
import SwiftUI
import UIKit
import XenZCore

struct DashboardView: View {
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var storeKitManager: StoreKitManager

    @State private var showNodePicker = false
    @State private var showProSheet = false
    @State private var showDiagnostics = false
    @State private var showQuickSetup = false
    @State private var showConnections = false
    @State private var showNetworkTools = false
    @State private var showRoutingRules = false
    @State private var pulseExpanded = false
    @State private var spinDegrees: Double = 0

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

                    quickToolsBar

                    if vpnManager.isConnected {
                        ipVerifyCard
                    }

                    activeServerCard

                    if !subscriptionService.settings.autoSelectFastest,
                       let node = subscriptionService.activeNode,
                       let compatWarning = node.xrayCompatibilityWarning
                    {
                        let tint: Color = node.isXraySupported ? XenZTheme.amber : XenZTheme.rose
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(tint)
                            Text(compatWarning)
                                .font(.caption)
                                .foregroundStyle(.white.opacity(0.9))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding(12)
                        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(tint.opacity(0.45), lineWidth: 1))
                    }

                    routingModeCard
                    LiveTelemetryCardView(telemetryStore: commandClient.telemetryStore) {
                        showConnections = true
                    }

                    if let sub = subscriptionService.activeSubscription, let userInfo = sub.userInfo {
                        subscriptionUsageCard(subName: sub.name, userInfo: userInfo)
                    }

                    HStack(spacing: 6) {
                        Image(systemName: "cpu")
                            .font(.caption2)
                        Text("Xray-core \(LibXrayVersion())")
                            .font(.caption2.monospaced())
                    }
                    .foregroundStyle(.secondary.opacity(0.75))
                    .padding(.top, 2)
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
                ToolbarItem(placement: .navigationBarLeading) {
                    Button {
                        showDiagnostics = true
                    } label: {
                        Image(systemName: "stethoscope")
                            .foregroundStyle(XenZTheme.cyan)
                    }
                }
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
            .sheet(isPresented: $showDiagnostics) {
                DiagnosticsView()
            }
            .sheet(isPresented: $showQuickSetup) {
                QuickSetupSheet()
            }
            .sheet(isPresented: $showConnections) {
                ConnectionsView()
            }
            .sheet(isPresented: $showNetworkTools) {
                NetworkToolsView()
            }
            .sheet(isPresented: $showRoutingRules) {
                NavigationStack {
                    RoutingRulesView()
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) {
                                Button("Close") { showRoutingRules = false }
                            }
                        }
                }
            }
            .onAppear {
                updateAnimations(for: vpnManager.status)
            }
            .onChange(of: vpnManager.status) { newStatus in
                updateAnimations(for: newStatus)
            }
        }
    }

    private func updateAnimations(for status: NEVPNStatus) {
        if status == .connected {
            withAnimation(.easeInOut(duration: 1.6).repeatForever(autoreverses: true)) {
                pulseExpanded = true
            }
            spinDegrees = 0
        } else if status == .connecting || status == .reasserting || status == .disconnecting {
            pulseExpanded = false
            withAnimation(.linear(duration: 1.2).repeatForever(autoreverses: false)) {
                spinDegrees = 360
            }
        } else {
            withAnimation(.easeOut(duration: 0.3)) {
                pulseExpanded = false
            }
            spinDegrees = 0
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
                    .fill(statusColor.opacity(vpnManager.isConnected ? 0.22 : 0.08))
                    .frame(width: 196, height: 196)
                    .scaleEffect(pulseExpanded ? 1.07 : 0.96)
                    .blur(radius: vpnManager.isConnected ? 20 : 8)

                Circle()
                    .stroke(
                        AngularGradient(
                            colors: [statusColor.opacity(0.2), statusColor, statusColor.opacity(0.2)],
                            center: .center
                        ),
                        lineWidth: vpnManager.isTransitioning ? 4 : 3
                    )
                    .frame(width: 170, height: 170)
                    .rotationEffect(.degrees(vpnManager.isTransitioning ? spinDegrees : 0))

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
                            .scaleEffect(1.25)
                    } else {
                        Image(systemName: "power")
                            .font(.system(size: 46, weight: .light))
                            .foregroundStyle(statusColor)
                            .shadow(color: statusColor.opacity(0.6), radius: 8)
                    }
                    Text(powerButtonLabel)
                        .font(.caption2.weight(.bold))
                        .tracking(1.0)
                        .foregroundStyle(.white.opacity(0.78))
                }
            }
            .frame(width: 196, height: 196)
            .contentShape(Circle())
        }
        .buttonStyle(PowerButtonStyle())
        .disabled(vpnManager.isBusy)
        .padding(.vertical, 6)
    }

    private var powerButtonLabel: String {
        if vpnManager.isConnected { return "TAP TO STOP" }
        if vpnManager.isTransitioning { return "TAP TO CANCEL" }
        if subscriptionService.activeNodesForConfig.isEmpty { return "SETUP VPN" }
        return "TAP TO CONNECT"
    }

    private var uptimeAndStatusText: some View {
        VStack(spacing: 4) {
            if let stage = vpnManager.stageText {
                Text(stage)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(XenZTheme.amber)
            } else if vpnManager.isConnected, let connectedDate = vpnManager.connectedDate {
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    Text(formatDuration(since: connectedDate, now: context.date))
                        .font(.system(.title3, design: .monospaced).weight(.semibold))
                        .foregroundStyle(.white)
                }
            } else if subscriptionService.activeNodesForConfig.isEmpty {
                Text("Tap above to import a subscription or add a server")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                Text("Ready to connect")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func errorBanner(_ message: String) -> some View {
        VStack(alignment: .leading, spacing: 10) {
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
            HStack {
                Button {
                    showDiagnostics = true
                } label: {
                    Label("Open Diagnostics", systemImage: "stethoscope")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(XenZTheme.cyan, in: Capsule())
                }
                Spacer()
            }
        }
        .padding(12)
        .background(XenZTheme.rose.opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.rose.opacity(0.45), lineWidth: 1))
    }

    private var quickToolsBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 10) {
                quickToolButton(title: "Quality", icon: "gauge.with.dots.needle.67percent", color: XenZTheme.cyan) {
                    showNetworkTools = true
                }
                quickToolButton(title: "Rules", icon: "line.3.horizontal.decrease.circle", color: XenZTheme.emerald) {
                    showRoutingRules = true
                }
                quickToolButton(title: subscriptionService.settings.routingMode.displayName, icon: "point.3.connected.trianglepath.dotted", color: XenZTheme.amber) {
                    cycleRoutingMode()
                }
                QuickConnsToolButton(commandClient: commandClient, telemetryStore: commandClient.telemetryStore) {
                    showConnections = true
                }
                quickToolButton(
                    title: vpnManager.isBusy ? "Restarting…" : "Restart",
                    icon: "arrow.clockwise",
                    color: XenZTheme.rose,
                    disabled: vpnManager.isBusy
                ) {
                    Task {
                        await vpnManager.restartTunnel(
                            nodes: subscriptionService.activeNodesForConfig,
                            activeNodeID: subscriptionService.activeNodeID,
                            activeSubscription: subscriptionService.activeSubscription,
                            settings: subscriptionService.settings
                        )
                    }
                }
            }
            .padding(.horizontal, 2)
        }
    }

    private func quickToolButton(
        title: String,
        icon: String,
        color: Color,
        disabled: Bool = false,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(color)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(XenZTheme.card, in: Capsule())
            .overlay(Capsule().stroke(color.opacity(0.35), lineWidth: 1))
            .opacity(disabled ? 0.55 : 1.0)
        }
        .buttonStyle(.plain)
        .disabled(disabled)
    }

    private func cycleRoutingMode() {
        let modes = RoutingMode.allCases
        let currentIdx = modes.firstIndex(of: subscriptionService.settings.routingMode) ?? 0
        let next = modes[(currentIdx + 1) % modes.count]
        subscriptionService.updateSettings { $0.routingMode = next }
        if vpnManager.isConnected {
            commandClient.setRoutingMode(next)
        }
        subscriptionService.showToast("Mode: \(next.displayName)")
    }

    private var ipVerifyCard: some View {
        let isChecking = vpnManager.isCheckingIP
        let info = vpnManager.ipInfo
        let isErrorState = !isChecking && (info?.isError == true)
        let isVerifiedState = !isChecking && info != nil && info?.isError == false
        let accentColor: Color = isChecking
            ? XenZTheme.cyan
            : (isErrorState ? XenZTheme.amber : XenZTheme.emerald)

        return HStack(spacing: 12) {
            Image(systemName: isErrorState ? "exclamationmark.triangle.fill" : "network.badge.shield.half.filled")
                .font(.title3)
                .foregroundStyle(accentColor)

            VStack(alignment: .leading, spacing: 2) {
                if isChecking {
                    Text("Verifying Exit IP…")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                    if let info, !info.isError {
                        Text("\(info.ip) • \(info.country)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else {
                        Text("Checking public IP & route through active tunnel")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                } else if let info, info.isError {
                    Text(info.ip.isEmpty ? "Exit IP Unverified" : info.ip)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.amber)
                        .lineLimit(1)
                    Text(info.isp.isEmpty ? "Could not reach IP verification servers. Tap Retry." : info.isp)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                } else if let info, isVerifiedState {
                    Text(info.country.isEmpty ? info.ip : "\(info.ip) • \(info.country)")
                        .font(.subheadline.monospaced().weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Text(info.isp.isEmpty ? "Exit IP verified" : info.isp)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                } else {
                    Text("Tunnel Active")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                    Text("Verify exit IP or run DNS leak & RPM test")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            Button {
                showNetworkTools = true
            } label: {
                Image(systemName: "gauge.with.dots.needle.67percent")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.cyan)
                    .padding(7)
                    .background(XenZTheme.cyan.opacity(0.15), in: Circle())
            }

            Button {
                Task { await vpnManager.checkExternalIP(force: true) }
            } label: {
                if isChecking {
                    ProgressView().tint(XenZTheme.cyan)
                } else {
                    Text(isErrorState ? "Retry" : (isVerifiedState ? "Refresh" : "Verify IP"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(isErrorState ? XenZTheme.amber : XenZTheme.emerald, in: Capsule())
                }
            }
            .disabled(isChecking)
        }
        .padding(12)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(accentColor.opacity(isErrorState ? 0.5 : 0.35), lineWidth: 1))
    }

    private var activeServerCard: some View {
        Button {
            if subscriptionService.activeNodesForConfig.isEmpty {
                showQuickSetup = true
            } else {
                showNodePicker = true
            }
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

                if let ms = displayedLatencyMs, ms > 0 {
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

    private var displayedLatencyMs: Int? {
        if subscriptionService.settings.autoSelectFastest {
            let tag = commandClient.autoSelectedNodeTag
            if !tag.isEmpty,
               let delay = commandClient.groupItemDelays[tag],
               delay > 0,
               delay <= TunnelCommandClient.maxValidDelayMs
            {
                return delay
            }
            return nil
        }
        if vpnManager.isConnected,
           let node = subscriptionService.activeNode,
           let tag = subscriptionService.activeOutboundTagMap[node.id],
           let live = commandClient.groupItemDelays[tag],
           live > 0,
           live <= TunnelCommandClient.maxValidDelayMs
        {
            return live
        }
        return subscriptionService.activeNode?.latencyMs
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
                        commandClient.setRoutingMode(mode)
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
            if !commandClient.autoSelectedNodeTag.isEmpty && vpnManager.isConnected {
                return "Auto → \(commandClient.autoSelectedNodeTag)"
            }
            return "Auto (Fastest Server)"
        }
        return subscriptionService.activeNode?.name ?? "Add or Select Server"
    }

    private var activeServerSubtitle: String {
        if subscriptionService.settings.autoSelectFastest {
            return "urltest across \(subscriptionService.activeNodesForConfig.count) nodes"
        }
        if let node = subscriptionService.activeNode {
            return "\(node.protocol.displayName) • \(node.endpointDescription)"
        }
        return "Tap to import a subscription or add a server"
    }

    private func toggleConnection() {
        let impact = UIImpactFeedbackGenerator(style: .medium)
        impact.impactOccurred()

        if vpnManager.isConnected || vpnManager.isTransitioning {
            vpnManager.disconnect()
            return
        }

        if subscriptionService.activeNodesForConfig.isEmpty {
            let warn = UINotificationFeedbackGenerator()
            warn.notificationOccurred(.warning)
            showQuickSetup = true
            return
        }

        Task {
            await vpnManager.connect(
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: subscriptionService.settings
            )
        }
    }

    private func formatDuration(since start: Date, now: Date) -> String {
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

struct LiveTelemetryCardView: View {
    @ObservedObject var telemetryStore: TunnelTelemetryStore
    let onOpenConnections: () -> Void

    var body: some View {
        let usedBytes = max(0, telemetryStore.memoryBytes)
        let usedMB = Double(usedBytes) / (1024.0 * 1024.0)
        let memoryColor: Color = usedMB > 42.0 ? XenZTheme.rose : (usedMB >= 32.0 ? XenZTheme.amber : XenZTheme.emerald)

        VStack(spacing: 12) {
            HStack(spacing: 12) {
                telemetryMetric(
                    title: "Download",
                    value: SubscriptionUserInfo.formatRate(telemetryStore.downlinkBps),
                    total: SubscriptionUserInfo.formatBytes(telemetryStore.downlinkTotal),
                    color: XenZTheme.cyan,
                    icon: "arrow.down"
                )
                Divider()
                    .frame(height: 44)
                    .overlay(XenZTheme.cardBorder)
                telemetryMetric(
                    title: "Upload",
                    value: SubscriptionUserInfo.formatRate(telemetryStore.uplinkBps),
                    total: SubscriptionUserInfo.formatBytes(telemetryStore.uplinkTotal),
                    color: XenZTheme.emerald,
                    icon: "arrow.up"
                )
            }

            SparklineView(downlink: telemetryStore.downlinkHistory, uplink: telemetryStore.uplinkHistory)
                .frame(height: 54)

            HStack {
                Button(action: onOpenConnections) {
                    Label("\(telemetryStore.connectionsOut) conns", systemImage: "point.3.connected.trianglepath.dotted")
                        .foregroundStyle(XenZTheme.cyan)
                }
                .buttonStyle(.plain)
                Spacer()
                Label(
                    usedBytes > 0 ? String(format: "%.1f MB / 50 MB", usedMB) : "Idle / 50 MB",
                    systemImage: "memorychip"
                )
                .foregroundStyle(usedBytes > 0 ? memoryColor : .secondary)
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
}

private struct QuickConnsToolButton: View {
    @ObservedObject var commandClient: TunnelCommandClient
    @ObservedObject var telemetryStore: TunnelTelemetryStore
    let action: () -> Void

    var body: some View {
        let _ = telemetryStore.connectionsOut
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: "network")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.purple)
                Text("Conns (\(commandClient.displayedConnectionCount))")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(XenZTheme.card, in: Capsule())
            .overlay(Capsule().stroke(Color.purple.opacity(0.35), lineWidth: 1))
        }
        .buttonStyle(.plain)
    }
}

private struct PowerButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.93 : 1.0)
            .opacity(configuration.isPressed ? 0.9 : 1.0)
            .animation(.spring(response: 0.25, dampingFraction: 0.7), value: configuration.isPressed)
    }
}

private struct QuickSetupSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var subURL = ""
    @State private var isLoading = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            List {
                Section("Quick Import Link or Subscription") {
                    TextField("https://…, xray://, v2box://, happ://, warp://", text: $subURL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                    Button {
                        importURL()
                    } label: {
                        HStack {
                            Label("Import Link / Subscription", systemImage: "link.badge.plus")
                                .foregroundStyle(XenZTheme.cyan)
                            Spacer()
                            if isLoading { ProgressView() }
                        }
                    }
                    .disabled(subURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isLoading)
                }
                .listRowBackground(XenZTheme.card)

                Section("Other Options") {
                    Button {
                        pasteClipboard()
                    } label: {
                        Label("Import from Clipboard", systemImage: "doc.on.clipboard")
                            .foregroundStyle(.white)
                    }
                    .disabled(isLoading)
                    Text("Supports subscription URLs, Xray JSON, Happ, V2Box, AJK, Shadowrocket, Hiddify, WARP, and direct node URIs. Open Subscriptions to scan a QR code, pick a QR photo, or generate Cloudflare WARP.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .listRowBackground(XenZTheme.card)

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(XenZTheme.rose)
                    }
                    .listRowBackground(XenZTheme.card)
                }
            }
            .listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Quick Setup")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    @MainActor
    private func importURL() {
        isLoading = true
        errorMessage = nil
        Task {
            do {
                try await subscriptionService.importUniversalInput(subURL, customName: nil, source: .manualURL)
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                isLoading = false
            }
        }
    }

    @MainActor
    private func pasteClipboard() {
        guard let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else {
            errorMessage = "Clipboard is empty."
            return
        }
        isLoading = true
        errorMessage = nil
        Task {
            do {
                try await subscriptionService.importUniversalInput(text, customName: nil, source: .clipboard)
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                isLoading = false
            }
        }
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
    @EnvironmentObject private var commandClient: TunnelCommandClient

    private var autoLiveLatency: Int? {
        guard vpnManager.isConnected else { return nil }
        let tag = commandClient.autoSelectedNodeTag
        guard !tag.isEmpty, let live = commandClient.groupItemDelays[tag] else { return nil }
        if live > 0 && live <= TunnelCommandClient.maxValidDelayMs {
            return live
        }
        return live < 0 ? -1 : nil
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        subscriptionService.updateSettings { $0.autoSelectFastest = true }
                        switchIfConnected(targetNode: nil)
                        dismiss()
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "bolt.fill")
                                .font(.body.weight(.semibold))
                                .foregroundStyle(XenZTheme.cyan)
                                .frame(width: 24)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(
                                    commandClient.autoSelectedNodeTag.isEmpty
                                        ? "Auto (Fastest Server)"
                                        : "Auto → \(commandClient.autoSelectedNodeTag)"
                                )
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                                if let activeSub = subscriptionService.activeSubscription {
                                    Text(activeSub.name)
                                        .font(.caption2)
                                        .foregroundStyle(Color.white.opacity(0.6))
                                        .lineLimit(1)
                                }
                            }
                            Spacer()
                            latencyBadge(autoLiveLatency)
                            if subscriptionService.settings.autoSelectFastest {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(XenZTheme.cyan)
                            }
                        }
                        .padding(.vertical, 2)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .listRowBackground(XenZTheme.card)
                }

                let activeTagMap: [UUID: String] = vpnManager.isConnected
                    ? subscriptionService.activeOutboundTagMap
                    : [:]
                ForEach(subscriptionService.subscriptions) { sub in
                    let isActiveSub = subscriptionService.activeSubscription?.id == sub.id
                    Section {
                        ForEach(sub.nodes) { node in
                            let liveMs: Int? = {
                                if isActiveSub,
                                   let tag = activeTagMap[node.id],
                                   let live = commandClient.groupItemDelays[tag]
                                {
                                    if live > 0 && live <= TunnelCommandClient.maxValidDelayMs {
                                        return live
                                    }
                                    if live < 0 {
                                        return -1
                                    }
                                }
                                return node.latencyMs
                            }()
                            Button {
                                subscriptionService.selectNode(node)
                                switchIfConnected(targetNode: node)
                                dismiss()
                            } label: {
                                HStack(spacing: 12) {
                                    VStack(alignment: .leading, spacing: 4) {
                                        HStack(spacing: 6) {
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
                                            Text(node.protocol.shortTag)
                                                .font(.system(size: 10, weight: .bold))
                                                .foregroundStyle(.black)
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 1.5)
                                                .background(protocolColor(node.protocol), in: RoundedRectangle(cornerRadius: 4))
                                            Text(node.endpointDescription)
                                                .font(.caption2.monospaced())
                                                .foregroundStyle(Color.white.opacity(0.6))
                                                .lineLimit(1)
                                        }
                                    }
                                    Spacer()
                                    latencyBadge(liveMs)
                                    if !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNodeID == node.id {
                                        Image(systemName: "checkmark")
                                            .foregroundStyle(XenZTheme.cyan)
                                    }
                                }
                                .padding(.vertical, 2)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .listRowBackground(XenZTheme.card)
                        }
                    } header: {
                        HStack(spacing: 6) {
                            Text(sub.name)
                            if isActiveSub {
                                Text("ACTIVE")
                                    .font(.system(size: 9, weight: .bold))
                                    .foregroundStyle(.black)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(XenZTheme.cyan, in: Capsule())
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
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
                        Task {
                            await subscriptionService.testLatency(
                                commandClient: commandClient,
                                vpnConnected: vpnManager.isConnected
                            )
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
    }

    @ViewBuilder
    private func latencyBadge(_ ms: Int?) -> some View {
        if let ms {
            if ms < 0 {
                Text("Timeout")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(XenZTheme.rose)
            } else {
                let color: Color = ms < 150 ? XenZTheme.emerald : (ms < 350 ? XenZTheme.amber : XenZTheme.rose)
                Text("\(ms) ms")
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .foregroundStyle(color)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2.5)
                    .background(color.opacity(0.14), in: Capsule())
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

    private func switchIfConnected(targetNode: VPNNode?) {
        guard vpnManager.isConnected else { return }
        let quota: String? = {
            guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
            if info.total > 0 {
                return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
            }
            return SubscriptionUserInfo.formatBytes(info.usedBytes)
        }()
        Task {
            await vpnManager.switchNodeOrReload(
                targetNode: targetNode,
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: subscriptionService.settings,
                commandClient: commandClient,
                quotaSummary: quota
            )
        }
    }
}
