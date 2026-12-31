@preconcurrency import LibXray
import MapKit
import NetworkExtension
import SwiftUI
import UIKit
import XenZCore

private enum DashboardSheet: String, Identifiable {
    case nodePicker
    case proSheet
    case diagnostics
    case quickSetup
    case connections
    case networkTools
    case routingRules
    case trafficAnalytics
    case dnsInspector
    case vpnPrivacyConsent

    var id: String { rawValue }
}

struct DashboardView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var storeKitManager: StoreKitManager

    @State private var activeSheet: DashboardSheet?
    @State private var isClearingCrashLoop = false
    @State private var detectedWS1008Failure = false
    @State private var pulseExpanded = false
    @State private var spinDegrees: Double = 0

    private var qualityGaugeSymbolName: String {
        if #available(iOS 17.0, *) {
            return "gauge.with.dots.needle.67percent"
        }
        return "gauge.medium"
    }

    private var currentQuotaSummary: String? {
        guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
        if info.total > 0 {
            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
        }
        return SubscriptionUserInfo.formatBytes(info.usedBytes)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 20) {
                    headerStatusPill
                    powerButton
                    uptimeAndStatusText

                    if vpnManager.isCrashLoopTripped {
                        crashLoopBanner
                    }

                    if vpnManager.captivePortalDetected || vpnManager.captivePauseEndDate != nil {
                        captivePortalBanner
                    }

                    if let error = vpnManager.lastError {
                        errorBanner(error)
                    }

                    quickToolsBar

                    if vpnManager.isConnected {
                        ipVerifyCard

                        if case .verified(let result) = vpnManager.exitIPState,
                           result.country != nil || result.latitude != nil || result.longitude != nil,
                           let resolved = ExitLocationCoordinateResolver.resolve(from: result)
                        {
                            ExitLocationMapCard(
                                result: result,
                                coordinate: resolved.coordinate,
                                placeLabel: resolved.label,
                                accent: accent,
                                isPowerSaving: vpnManager.isPowerSavingActive
                            )
                        }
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
                                .foregroundStyle(XenZTheme.textPrimary.opacity(0.9))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding(12)
                        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(tint.opacity(0.45), lineWidth: 1))
                    }

                    routingModeCard
                    LiveTelemetryCardView(
                        telemetryStore: commandClient.telemetryStore,
                        isPowerSaving: vpnManager.isPowerSavingActive
                    ) {
                        activeSheet = .connections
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
                    .foregroundStyle(.secondary.opacity(0.8))
                    .padding(.top, 2)
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 28)
            }
            .background(
                LinearGradient(
                    colors: [XenZTheme.background, XenZTheme.backgroundSecondary],
                    startPoint: .top,
                    endPoint: .bottom
                )
                .ignoresSafeArea()
            )
            .navigationTitle("XenZVPN")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .principal) {
                    HStack(spacing: 8) {
                        Image("AppLogo")
                            .resizable()
                            .scaledToFit()
                            .frame(width: 26, height: 26)
                            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                        Text("XenZVPN")
                            .font(.headline.weight(.bold))
                            .foregroundStyle(XenZTheme.textPrimary)
                    }
                }
                ToolbarItem(placement: .navigationBarLeading) {
                    Button {
                        activeSheet = .diagnostics
                    } label: {
                        Image(systemName: "stethoscope")
                            .foregroundStyle(accent)
                    }
                    .accessibilityLabel(String(localized: "Diagnostics"))
                    .accessibilityHint(String(localized: "Opens connection diagnostics and health checks."))
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    if storeKitManager.isPro {
                        Button {
                            activeSheet = .proSheet
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "crown.fill")
                                    .font(.caption2.weight(.bold))
                                Text("PRO")
                                    .font(.caption2.weight(.bold))
                            }
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(XenZTheme.amber, in: Capsule())
                        }
                        .accessibilityLabel(String(localized: "XenZVPN Pro"))
                    }
                }
            }
            .sheet(item: $activeSheet) { sheet in
                switch sheet {
                case .nodePicker:
                    QuickNodePickerSheet()
                case .proSheet:
                    PaywallView()
                case .diagnostics:
                    DiagnosticsView()
                case .quickSetup:
                    QuickSetupSheet()
                case .connections:
                    ConnectionsView()
                case .networkTools:
                    NetworkToolsView()
                case .routingRules:
                    NavigationStack {
                        RoutingRulesView()
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button("Close") { activeSheet = nil }
                                }
                            }
                    }
                case .trafficAnalytics:
                    NavigationStack {
                        TrafficAnalyticsView()
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button("Close") { activeSheet = nil }
                                }
                            }
                    }
                case .dnsInspector:
                    NavigationStack {
                        DNSInspectorView()
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button("Close") { activeSheet = nil }
                                }
                            }
                    }
                case .vpnPrivacyConsent:
                    VPNPrivacyConsentSheet {
                        subscriptionService.updateSettings { $0.hasAcceptedVPNPrivacyConsent = true }
                        Task {
                            await vpnManager.connect(
                                nodes: subscriptionService.activeNodesForConfig,
                                activeNodeID: subscriptionService.activeNodeID,
                                activeSubscription: subscriptionService.activeSubscription,
                                settings: subscriptionService.settings
                            )
                            if vpnManager.lastError != nil {
                                HapticsManager.error()
                            }
                        }
                    }
                }
            }
            .onAppear {
                updateAnimations(for: vpnManager.status)
                consumePrivacyConsentRequestIfNeeded()
            }
            .onChange(of: vpnManager.status) { newStatus in
                updateAnimations(for: newStatus)
            }
            .onChange(of: vpnManager.isPowerSavingActive) { _ in
                updateAnimations(for: vpnManager.status)
            }
            .onChange(of: vpnManager.shouldPresentPrivacyConsent) { _ in
                Task { @MainActor in
                    await Task.yield()
                    consumePrivacyConsentRequestIfNeeded()
                }
            }
            .task(id: vpnManager.exitIPState) {
                guard case .failed = vpnManager.exitIPState else {
                    detectedWS1008Failure = false
                    return
                }
                let logs = await commandClient.fetchRecentLogs()
                guard !Task.isCancelled else { return }
                detectedWS1008Failure = logs.suffix(60).contains { entry in
                    let lowered = entry.message.lowercased()
                    return lowered.contains("websocket: close 1008")
                        || lowered.contains("policy violation")
                        || lowered.contains("failed to read response version")
                }
            }
        }
    }

    private func consumePrivacyConsentRequestIfNeeded() {
        guard vpnManager.shouldPresentPrivacyConsent else { return }
        vpnManager.shouldPresentPrivacyConsent = false
        activeSheet = .vpnPrivacyConsent
    }

    private func updateAnimations(for status: NEVPNStatus) {
        if vpnManager.isPowerSavingActive {
            withAnimation(.easeOut(duration: 0.2)) {
                pulseExpanded = false
                spinDegrees = 0
            }
            return
        }
        if status == .connected {
            withAnimation(.easeInOut(duration: 1.6).repeatForever(autoreverses: true)) {
                pulseExpanded = true
            }
            withAnimation(.easeOut(duration: 0.2)) {
                spinDegrees = 0
            }
        } else if status == .connecting || status == .reasserting || status == .disconnecting {
            withAnimation(.easeOut(duration: 0.2)) {
                pulseExpanded = false
            }
            withAnimation(.linear(duration: 1.2).repeatForever(autoreverses: false)) {
                spinDegrees = 360
            }
        } else {
            withAnimation(.easeOut(duration: 0.3)) {
                pulseExpanded = false
                spinDegrees = 0
            }
        }
    }

    private var headerStatusPill: some View {
        HStack(spacing: 8) {
            HStack(spacing: 8) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 8, height: 8)
                    .shadow(color: statusColor.opacity(0.75), radius: 4)
                Text(vpnManager.statusText.uppercased())
                    .font(.caption.weight(.semibold))
                    .tracking(1.1)
                    .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 6)
            .background(XenZTheme.card, in: Capsule())
            .overlay(Capsule().stroke(statusColor.opacity(0.4), lineWidth: 1))

            if vpnManager.isPowerSavingActive {
                HStack(spacing: 4) {
                    Image(systemName: "leaf.fill")
                        .font(.caption2)
                    Text("Power Saver")
                        .font(.caption2.weight(.semibold))
                }
                .foregroundStyle(XenZTheme.amber)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(XenZTheme.amber.opacity(0.14), in: Capsule())
                .overlay(Capsule().stroke(XenZTheme.amber.opacity(0.4), lineWidth: 1))
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(String(localized: "VPN Status"))
        .accessibilityValue(vpnManager.statusText)
    }

    private var powerButton: some View {
        Button {
            toggleConnection()
        } label: {
            ZStack {
                Circle()
                    .fill(statusColor.opacity(vpnManager.isConnected ? 0.22 : 0.08))
                    .frame(width: 196, height: 196)
                    .scaleEffect(pulseExpanded && !vpnManager.isPowerSavingActive ? 1.07 : 0.96)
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
                    .rotationEffect(.degrees(vpnManager.isTransitioning && !vpnManager.isPowerSavingActive ? spinDegrees : 0))

                Circle()
                    .fill(
                        RadialGradient(
                            colors: [XenZTheme.card, XenZTheme.surfaceInset],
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
                            .shadow(color: statusColor.opacity(0.55), radius: 8)
                    }
                    Text(powerButtonLabel)
                        .font(.caption2.weight(.bold))
                        .tracking(1.0)
                        .foregroundStyle(XenZTheme.textPrimary.opacity(0.8))
                        .minimumScaleFactor(0.75)
                        .lineLimit(1)
                }
                .padding(.horizontal, 12)
            }
            .frame(width: 196, height: 196)
            .contentShape(Circle())
        }
        .buttonStyle(PowerButtonStyle())
        .disabled(vpnManager.isBusy)
        .padding(.vertical, 6)
        .accessibilityLabel(powerButtonAccessibilityLabel)
        .accessibilityValue(vpnManager.statusText)
        .accessibilityHint(powerButtonAccessibilityHint)
    }

    private var powerButtonAccessibilityLabel: String {
        if vpnManager.isConnected { return String(localized: "Disconnect VPN") }
        if vpnManager.isTransitioning { return String(localized: "Cancel VPN Connection") }
        if subscriptionService.activeNodesForConfig.isEmpty { return String(localized: "Set Up VPN") }
        return String(localized: "Connect VPN")
    }

    private var powerButtonAccessibilityHint: String {
        if vpnManager.isConnected {
            return String(localized: "Double tap to stop the encrypted VPN tunnel.")
        }
        if subscriptionService.activeNodesForConfig.isEmpty {
            return String(localized: "Double tap to import a subscription or add your first server.")
        }
        return String(localized: "Double tap to connect to \(activeServerTitle).")
    }

    private var powerButtonLabel: String {
        if vpnManager.isConnected { return String(localized: "TAP TO STOP") }
        if vpnManager.isTransitioning { return String(localized: "TAP TO CANCEL") }
        if subscriptionService.activeNodesForConfig.isEmpty { return String(localized: "SETUP VPN") }
        return String(localized: "TAP TO CONNECT")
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
                        .foregroundStyle(XenZTheme.textPrimary)
                }
            } else if subscriptionService.activeNodesForConfig.isEmpty {
                Text("Tap above to import a subscription or add a server")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            } else {
                Text("Ready to connect")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var crashLoopBanner: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.title3)
                    .foregroundStyle(XenZTheme.rose)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Automatic Reconnect Paused")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("The VPN tunnel exited repeatedly and crash-loop protection tripped. Reset protection and disable On-Demand to recover safely.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            HStack {
                Button {
                    guard !isClearingCrashLoop else { return }
                    isClearingCrashLoop = true
                    HapticsManager.selection()
                    Task {
                        defer { isClearingCrashLoop = false }
                        await vpnManager.clearCrashLoopAndDisableOnDemand()
                        subscriptionService.updateSettings { $0.onDemandEnabled = false }
                    }
                } label: {
                    HStack(spacing: 6) {
                        if isClearingCrashLoop {
                            ProgressView()
                                .tint(XenZTheme.onAccent)
                        } else {
                            Image(systemName: "arrow.counterclockwise.circle.fill")
                        }
                        Text("Reset & Disable On-Demand")
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.onAccent)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(XenZTheme.rose, in: Capsule())
                }
                .disabled(isClearingCrashLoop)
                Spacer()
            }
        }
        .padding(12)
        .background(XenZTheme.rose.opacity(0.14), in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(XenZTheme.rose.opacity(0.45), lineWidth: 1))
        .accessibilityElement(children: .contain)
    }

    private var captivePortalBanner: some View {
        let pauseEndDate = vpnManager.captivePauseEndDate
        let isPaused = pauseEndDate != nil
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "wifi.exclamationmark")
                    .font(.title3)
                    .foregroundStyle(XenZTheme.amber)
                VStack(alignment: .leading, spacing: 3) {
                    if let pauseEndDate {
                        Text("VPN Paused for Wi-Fi Login")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        CaptivePauseCountdownView(endDate: pauseEndDate)
                    } else {
                        Text("Wi-Fi login required — Pause VPN for 2 min")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        Text("Temporarily pause the tunnel to sign in on this Wi-Fi captive portal.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if !isPaused {
                    Button {
                        vpnManager.dismissCaptivePortalBanner()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityLabel(String(localized: "Dismiss captive portal notice"))
                }
            }

            HStack {
                if isPaused {
                    Button {
                        HapticsManager.selection()
                        Task { await vpnManager.resumeFromCaptivePause() }
                    } label: {
                        Label("Reconnect Now", systemImage: "bolt.shield.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .background(XenZTheme.emerald, in: Capsule())
                    }
                } else {
                    Button {
                        HapticsManager.selection()
                        vpnManager.pauseForCaptivePortal(
                            seconds: 120,
                            nodes: subscriptionService.activeNodesForConfig,
                            activeNodeID: subscriptionService.activeNodeID,
                            activeSubscription: subscriptionService.activeSubscription,
                            settings: subscriptionService.settings
                        )
                    } label: {
                        Label("Pause 2 min", systemImage: "pause.circle.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .background(XenZTheme.amber, in: Capsule())
                    }
                }
                Spacer()
            }
        }
        .padding(12)
        .background(XenZTheme.amber.opacity(0.14), in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(XenZTheme.amber.opacity(0.45), lineWidth: 1))
        .accessibilityElement(children: .contain)
    }

    private func errorBanner(_ message: String) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(XenZTheme.rose)
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
                    .frame(maxWidth: .infinity, alignment: .leading)
                Button {
                    vpnManager.clearError()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.secondary)
                }
                .accessibilityLabel(String(localized: "Dismiss error"))
            }
            HStack {
                Button {
                    activeSheet = .diagnostics
                } label: {
                    Label("Open Diagnostics", systemImage: "stethoscope")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(accent, in: Capsule())
                }
                Spacer()
            }
        }
        .padding(12)
        .background(XenZTheme.rose.opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.rose.opacity(0.45), lineWidth: 1))
    }

    private var quickToolsBar: some View {
        let isGaming = subscriptionService.settings.gamingModeEnabled
        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 10) {
                quickToolButton(
                    title: String(localized: "Quality"),
                    icon: qualityGaugeSymbolName,
                    color: accent,
                    accessibilityHint: String(localized: "Run DNS leak, streaming unlock, MTU, and speed tests.")
                ) {
                    activeSheet = .networkTools
                }
                quickToolButton(
                    title: String(localized: "Rules"),
                    icon: "line.3.horizontal.decrease.circle",
                    color: XenZTheme.emerald,
                    accessibilityHint: String(localized: "Manage smart routing, service groups, and custom rules.")
                ) {
                    activeSheet = .routingRules
                }
                quickToolButton(
                    title: isGaming ? String(localized: "Gaming ON") : String(localized: "Gaming"),
                    icon: "gamecontroller.fill",
                    color: isGaming ? XenZTheme.emerald : XenZTheme.violet,
                    isHighlighted: isGaming,
                    accessibilityHint: String(localized: "Toggle one-tap low-latency gaming mode.")
                ) {
                    toggleGamingMode()
                }
                quickToolButton(
                    title: String(localized: "Analytics"),
                    icon: "chart.bar.fill",
                    color: accent,
                    accessibilityHint: String(localized: "View 7-day and 30-day VPN traffic analytics.")
                ) {
                    activeSheet = .trafficAnalytics
                }
                quickToolButton(
                    title: String(localized: "DNS"),
                    icon: "magnifyingglass.circle.fill",
                    color: XenZTheme.amber,
                    accessibilityHint: String(localized: "Inspect live DNS queries and FakeDNS mappings.")
                ) {
                    activeSheet = .dnsInspector
                }
                quickToolButton(
                    title: subscriptionService.settings.routingMode.displayName,
                    icon: "point.3.connected.trianglepath.dotted",
                    color: XenZTheme.amber,
                    accessibilityHint: String(localized: "Switch between Rule, Global, and Direct routing modes.")
                ) {
                    cycleRoutingMode()
                }
                QuickConnsToolButton(
                    connectionsStore: commandClient.connectionsStore
                ) {
                    activeSheet = .connections
                }
                quickToolButton(
                    title: vpnManager.isBusy ? String(localized: "Restarting…") : String(localized: "Restart"),
                    icon: "arrow.clockwise",
                    color: XenZTheme.rose,
                    disabled: vpnManager.isBusy,
                    accessibilityHint: String(localized: "Restart the active VPN tunnel.")
                ) {
                    HapticsManager.selection()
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
        isHighlighted: Bool = false,
        disabled: Bool = false,
        accessibilityHint: String = "",
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(isHighlighted ? XenZTheme.onAccent : color)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(isHighlighted ? XenZTheme.onAccent : XenZTheme.textPrimary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(isHighlighted ? color : XenZTheme.card, in: Capsule())
            .overlay(Capsule().stroke(color.opacity(isHighlighted ? 0.0 : 0.38), lineWidth: 1))
            .opacity(disabled ? 0.55 : 1.0)
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .accessibilityLabel(title)
        .accessibilityHint(accessibilityHint)
    }

    private func toggleGamingMode() {
        HapticsManager.selection()
        let next = !subscriptionService.settings.gamingModeEnabled
        subscriptionService.updateSettings { s in
            s.gamingModeEnabled = next
            if next {
                s.enableMultiplex = false
            }
        }
        subscriptionService.showToast(
            next
                ? String(localized: "Gaming Mode enabled (Mux disabled)")
                : String(localized: "Gaming Mode disabled")
        )
        guard vpnManager.isConnected else { return }
        Task {
            _ = await vpnManager.hotReload(
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: subscriptionService.settings
            )
        }
    }

    private func cycleRoutingMode() {
        let modes = RoutingMode.allCases
        let currentIdx = modes.firstIndex(of: subscriptionService.settings.routingMode) ?? 0
        let next = modes[(currentIdx + 1) % modes.count]
        applyRoutingMode(next)
        subscriptionService.showToast("Mode: \(next.displayName)")
    }

    private func applyRoutingMode(_ mode: RoutingMode) {
        HapticsManager.selection()
        subscriptionService.updateSettings { $0.routingMode = mode }
        guard vpnManager.isConnected else { return }
        let quota = currentQuotaSummary
        Task {
            _ = await vpnManager.switchRoutingMode(
                mode,
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: subscriptionService.settings,
                quotaSummary: quota
            )
        }
    }

    private var ipVerifyCard: some View {
        let exitState = vpnManager.exitIPState
        let isFailed: Bool = {
            if case .failed = exitState { return true }
            return false
        }()
        let statusAccent: Color = {
            switch exitState {
            case .verifying:
                return accent
            case .failed:
                return XenZTheme.amber
            case .verified, .idle:
                return XenZTheme.emerald
            }
        }()

        let ws1008FailureMessage: String? = {
            guard isFailed, detectedWS1008Failure else { return nil }
            return String(localized: "Server rejected tunnel (WebSocket 1008: Unavailable). Check UUID, server quota/status, or switch node.")
        }()

        let accessibilitySummary: String = {
            switch exitState {
            case .verifying:
                return String(localized: "Verifying exit IP address")
            case .verified(let result):
                let exitTag: String = {
                    if let label = vpnManager.exitNodeLabel, !label.isEmpty {
                        return label
                    }
                    return result.isWARPExit ? String(localized: "WARP Exit") : ""
                }()
                let parts = [result.ip, result.country ?? "", result.isp ?? "", exitTag].filter { !$0.isEmpty }
                return parts.joined(separator: ", ")
            case .failed(let message):
                if let ws1008FailureMessage {
                    return ws1008FailureMessage
                }
                return message.isEmpty ? String(localized: "Exit IP verification failed") : message
            case .idle:
                return String(localized: "Tunnel active")
            }
        }()

        let manualButtonAccessibilityLabel: String = {
            switch exitState {
            case .verifying:
                return String(localized: "Verifying Exit IP")
            case .verified:
                return String(localized: "Refresh Exit IP")
            case .failed:
                return String(localized: "Retry Exit IP Verification")
            case .idle:
                return String(localized: "Verify Exit IP")
            }
        }()

        return HStack(spacing: 12) {
            Image(systemName: isFailed ? "exclamationmark.triangle.fill" : "network.badge.shield.half.filled")
                .font(.title3)
                .foregroundStyle(statusAccent)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 2) {
                switch exitState {
                case .verifying:
                    Text("Verifying Exit IP…")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    if let info = vpnManager.ipInfo, !info.isError, !info.ip.isEmpty {
                        Text(info.country.isEmpty ? info.ip : "\(info.ip) • \(info.country)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else if let exitLabel = vpnManager.exitNodeLabel, !exitLabel.isEmpty {
                        Text(exitLabel)
                            .font(.caption2)
                            .foregroundStyle(vpnManager.isWARPExitActive ? accent : .secondary)
                            .lineLimit(1)
                    } else {
                        Text("Checking public IP & route through active tunnel")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                case .verified(let result):
                    if let country = result.country, !country.isEmpty {
                        Text("\(result.ip) • \(country)")
                            .font(.subheadline.monospaced().weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .lineLimit(1)
                    } else {
                        Text(result.ip)
                            .font(.subheadline.monospaced().weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .lineLimit(1)
                    }
                    if let isp = result.isp, !isp.isEmpty {
                        Text(isp)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else if (result.country ?? "").isEmpty {
                        Text(String(localized: "Exit IP verified (location unavailable)"))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else {
                        Text(String(localized: "Exit IP verified"))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    let resolvedExitLabel: String? = {
                        if let exitLabel = vpnManager.exitNodeLabel, !exitLabel.isEmpty {
                            return exitLabel
                        }
                        if result.isWARPExit {
                            return String(localized: "WARP Exit")
                        }
                        return nil
                    }()
                    if let exitLabel = resolvedExitLabel {
                        let isWARP = result.isWARPExit || vpnManager.isWARPExitActive
                        HStack(spacing: 4) {
                            Image(systemName: isWARP ? "bolt.shield.fill" : "arrow.triangle.branch")
                                .font(.caption2)
                                .accessibilityHidden(true)
                            Text(exitLabel)
                                .font(.caption2.weight(.medium))
                                .lineLimit(1)
                        }
                        .foregroundStyle(isWARP ? accent : .secondary)
                    }
                case .failed(let message):
                    Text(String(localized: "Unavailable"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.amber)
                        .lineLimit(1)
                    Text(ws1008FailureMessage ?? (message.isEmpty ? String(localized: "Could not reach IP verification servers. Tap Retry.") : message))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                case .idle:
                    Text("Tunnel Active")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Verify exit IP or run DNS leak & RPM test")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            Button {
                activeSheet = .networkTools
            } label: {
                Image(systemName: qualityGaugeSymbolName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(accent)
                    .padding(7)
                    .background(accent.opacity(0.15), in: Circle())
            }
            .accessibilityLabel(String(localized: "Network Quality & Leaks"))
            .accessibilityHint(String(localized: "Opens network quality, DNS leak, and streaming unlock tests."))

            Button {
                HapticsManager.selection()
                Task { await vpnManager.verifyExitIP(force: true, waitForTunnelSettle: false) }
            } label: {
                switch exitState {
                case .verifying:
                    ProgressView().tint(accent)
                case .verified:
                    Text("Refresh")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(XenZTheme.emerald, in: Capsule())
                case .failed:
                    Text("Retry")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(XenZTheme.amber, in: Capsule())
                case .idle:
                    Text("Verify IP")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(XenZTheme.emerald, in: Capsule())
                }
            }
            .disabled(vpnManager.exitIPState == .verifying)
            .accessibilityLabel(manualButtonAccessibilityLabel)
        }
        .padding(12)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(statusAccent.opacity(isFailed ? 0.5 : 0.35), lineWidth: 1))
        .accessibilityElement(children: .contain)
        .accessibilityLabel(String(localized: "Exit IP Verification"))
        .accessibilityValue(accessibilitySummary)
    }

    private var activeServerCard: some View {
        Button {
            if subscriptionService.activeNodesForConfig.isEmpty {
                activeSheet = .quickSetup
            } else {
                activeSheet = .nodePicker
            }
        } label: {
            HStack(spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12)
                        .fill(accent.opacity(0.15))
                        .frame(width: 44, height: 44)
                    Image(systemName: subscriptionService.settings.autoSelectFastest ? "bolt.fill" : "globe.asia.australia.fill")
                        .font(.title3)
                        .foregroundStyle(accent)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(activeServerTitle)
                        .font(.headline)
                        .foregroundStyle(XenZTheme.textPrimary)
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
        .accessibilityLabel(String(localized: "Active Server"))
        .accessibilityValue(activeServerTitle)
        .accessibilityHint(String(localized: "Double tap to choose another server or subscription."))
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
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text(subscriptionService.settings.routingMode.summary)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Picker("Routing Mode", selection: Binding(
                get: { subscriptionService.settings.routingMode },
                set: { mode in
                    guard mode != subscriptionService.settings.routingMode else { return }
                    applyRoutingMode(mode)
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
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                if let days = userInfo.daysRemaining {
                    Text(userInfo.isExpired ? String(localized: "Expired") : "\(days)d left")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(userInfo.isExpired ? XenZTheme.rose : accent)
                }
            }
            if let progress = userInfo.usageProgress {
                ProgressView(value: progress)
                    .tint(progress > 0.9 ? XenZTheme.rose : accent)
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
        default: return accent
        }
    }

    private var activeServerTitle: String {
        guard !subscriptionService.activeNodesForConfig.isEmpty else {
            return String(localized: "Add or Select Server")
        }
        if subscriptionService.settings.autoSelectFastest {
            if !commandClient.autoSelectedNodeTag.isEmpty && vpnManager.isConnected {
                return "Auto → \(commandClient.autoSelectedNodeTag)"
            }
            return String(localized: "Auto (Fastest Server)")
        }
        return subscriptionService.activeNode?.displayName ?? String(localized: "Add or Select Server")
    }

    private var activeServerSubtitle: String {
        guard !subscriptionService.activeNodesForConfig.isEmpty else {
            return String(localized: "Tap to import a subscription or add a server")
        }
        if subscriptionService.settings.autoSelectFastest {
            return "urltest across \(subscriptionService.activeNodesForConfig.count) nodes"
        }
        if let node = subscriptionService.activeNode {
            if let detourID = node.detourNodeID,
               let entry = subscriptionService.activeNodesForConfig.first(where: { $0.id == detourID })
            {
                return "\(entry.displayName) → \(node.protocol.displayName) Exit"
            }
            return "\(node.protocol.displayName) • \(node.endpointDescription)"
        }
        return String(localized: "Tap to import a subscription or add a server")
    }

    private func toggleConnection() {
        if vpnManager.isConnected || vpnManager.isTransitioning {
            HapticsManager.disconnect()
            vpnManager.disconnect()
            return
        }

        if subscriptionService.activeNodesForConfig.isEmpty {
            HapticsManager.warning()
            activeSheet = .quickSetup
            return
        }

        if !vpnManager.hasInstalledProfile && !subscriptionService.settings.hasAcceptedVPNPrivacyConsent {
            activeSheet = .vpnPrivacyConsent
            return
        }

        HapticsManager.selection()
        Task {
            await vpnManager.connect(
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: subscriptionService.settings
            )
            if vpnManager.lastError != nil {
                HapticsManager.error()
            }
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

// MARK: - Dark-Mode Exit Location Map Card (iOS 16+ MapKit)

private struct ExitMapPin: Identifiable {
    let id: String
    let coordinate: CLLocationCoordinate2D
}

@MainActor
private enum ExitLocationCoordinateResolver {
    static func resolve(from result: ExitIPResult) -> (coordinate: CLLocationCoordinate2D, label: String)? {
        let city = result.city?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let country = result.country?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        let locationLabel: String = {
            if !city.isEmpty && !country.isEmpty && city.caseInsensitiveCompare(country) != .orderedSame {
                return "\(city), \(country)"
            }
            if !country.isEmpty { return country }
            if !city.isEmpty { return city }
            return result.ip
        }()

        if let lat = result.latitude,
           let lon = result.longitude,
           lat.isFinite,
           lon.isFinite,
           (-90.0...90.0).contains(lat),
           (-180.0...180.0).contains(lon),
           (abs(lat) > 0.001 || abs(lon) > 0.001)
        {
            return (CLLocationCoordinate2D(latitude: lat, longitude: lon), locationLabel)
        }

        if let rawCode = result.countryCode {
            let code = rawCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
            if !code.isEmpty, let pair = fallbackByCode[code] {
                return (CLLocationCoordinate2D(latitude: pair.0, longitude: pair.1), locationLabel)
            }
        }

        let normalizedCountry = country.lowercased()
        if !normalizedCountry.isEmpty,
           let pair = fallbackByName.first(where: { normalizedCountry.contains($0.key) })?.value
        {
            return (CLLocationCoordinate2D(latitude: pair.0, longitude: pair.1), locationLabel)
        }

        return nil
    }

    private static let fallbackByCode: [String: (Double, Double)] = [
        "SG": (1.3521, 103.8198),
        "JP": (35.6762, 139.6503),
        "HK": (22.3193, 114.1694),
        "TW": (25.0330, 121.5654),
        "KR": (37.5665, 126.9780),
        "KH": (11.5564, 104.9282),
        "VN": (10.8231, 106.6297),
        "TH": (13.7563, 100.5018),
        "MY": (3.1390, 101.6869),
        "ID": (-6.2088, 106.8456),
        "PH": (14.5995, 120.9842),
        "US": (37.7749, -122.4194),
        "CA": (43.6532, -79.3832),
        "GB": (51.5074, -0.1278),
        "UK": (51.5074, -0.1278),
        "DE": (50.1109, 8.6821),
        "NL": (52.3676, 4.9041),
        "FR": (48.8566, 2.3522),
        "CH": (47.3769, 8.5417),
        "SE": (59.3293, 18.0686),
        "FI": (60.1699, 24.9384),
        "AU": (-33.8688, 151.2093),
        "IN": (19.0760, 72.8777),
        "AE": (25.2048, 55.2708),
        "TR": (41.0082, 28.9784),
        "RU": (55.7558, 37.6173),
        "BR": (-23.5505, -46.6333),
        "PL": (52.2297, 21.0122),
        "IT": (45.4642, 9.1900),
        "ES": (40.4168, -3.7038),
        "IE": (53.3498, -6.2603),
    ]

    private static let fallbackByName: [(key: String, value: (Double, Double))] = [
        ("singapore", (1.3521, 103.8198)),
        ("japan", (35.6762, 139.6503)),
        ("hong kong", (22.3193, 114.1694)),
        ("taiwan", (25.0330, 121.5654)),
        ("korea", (37.5665, 126.9780)),
        ("cambodia", (11.5564, 104.9282)),
        ("vietnam", (10.8231, 106.6297)),
        ("thailand", (13.7563, 100.5018)),
        ("malaysia", (3.1390, 101.6869)),
        ("indonesia", (-6.2088, 106.8456)),
        ("united states", (37.7749, -122.4194)),
        ("canada", (43.6532, -79.3832)),
        ("united kingdom", (51.5074, -0.1278)),
        ("germany", (50.1109, 8.6821)),
        ("netherlands", (52.3676, 4.9041)),
        ("france", (48.8566, 2.3522)),
        ("switzerland", (47.3769, 8.5417)),
        ("australia", (-33.8688, 151.2093)),
        ("india", (19.0760, 72.8777)),
        ("emirates", (25.2048, 55.2708)),
    ]
}

private struct ExitLocationMapCard: View {
    let result: ExitIPResult
    let coordinate: CLLocationCoordinate2D
    let placeLabel: String
    let accent: Color
    let isPowerSaving: Bool

    @State private var region: MKCoordinateRegion
    @State private var pulseActive = false

    private var coordinateKey: String {
        String(format: "%.3f,%.3f", coordinate.latitude, coordinate.longitude)
    }

    init(
        result: ExitIPResult,
        coordinate: CLLocationCoordinate2D,
        placeLabel: String,
        accent: Color,
        isPowerSaving: Bool
    ) {
        self.result = result
        self.coordinate = coordinate
        self.placeLabel = placeLabel
        self.accent = accent
        self.isPowerSaving = isPowerSaving
        _region = State(initialValue: MKCoordinateRegion(
            center: coordinate,
            span: MKCoordinateSpan(latitudeDelta: 6.5, longitudeDelta: 6.5)
        ))
    }

    var body: some View {
        let pin = ExitMapPin(id: coordinateKey, coordinate: coordinate)
        let pulseCyan = Color(red: 0.145, green: 0.788, blue: 0.973)

        ZStack(alignment: .bottomLeading) {
            Map(coordinateRegion: $region, interactionModes: [], annotationItems: [pin]) { item in
                MapAnnotation(coordinate: item.coordinate) {
                    ZStack {
                        Circle()
                            .fill(pulseCyan.opacity(pulseActive ? 0.12 : 0.34))
                            .frame(width: pulseActive ? 42 : 20, height: pulseActive ? 42 : 20)
                        Circle()
                            .fill(pulseCyan)
                            .frame(width: 11, height: 11)
                            .overlay(Circle().stroke(Color.white, lineWidth: 2))
                            .shadow(color: pulseCyan, radius: 6)
                    }
                }
            }
            .environment(\.colorScheme, .dark)
            .allowsHitTesting(false)
            .frame(height: 132)

            LinearGradient(
                colors: [Color.black.opacity(0.0), Color.black.opacity(0.72)],
                startPoint: .top,
                endPoint: .bottom
            )
            .frame(height: 64)
            .allowsHitTesting(false)

            HStack(spacing: 8) {
                Circle()
                    .fill(pulseCyan)
                    .frame(width: 7, height: 7)
                    .shadow(color: pulseCyan, radius: 4)
                VStack(alignment: .leading, spacing: 1) {
                    Text(placeLabel)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color.white)
                        .lineLimit(1)
                    if let isp = result.isp, !isp.isEmpty {
                        Text(isp)
                            .font(.caption2)
                            .foregroundStyle(Color.white.opacity(0.78))
                            .lineLimit(1)
                    }
                }
                Spacer()
                Text("Exit Location")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(pulseCyan)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.black.opacity(0.55), in: Capsule())
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
        }
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(accent.opacity(0.35), lineWidth: 1)
        )
        .onAppear {
            updatePulse()
        }
        .onChange(of: isPowerSaving) { _ in
            updatePulse()
        }
        .onChange(of: coordinateKey) { _ in
            withAnimation(.easeInOut(duration: 0.35)) {
                region = MKCoordinateRegion(
                    center: coordinate,
                    span: MKCoordinateSpan(latitudeDelta: 6.5, longitudeDelta: 6.5)
                )
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(String(localized: "Exit Location"))
        .accessibilityValue("\(placeLabel), \(result.ip)")
    }

    private func updatePulse() {
        if isPowerSaving {
            withAnimation(.easeOut(duration: 0.2)) {
                pulseActive = false
            }
        } else {
            withAnimation(.easeInOut(duration: 1.5).repeatForever(autoreverses: true)) {
                pulseActive = true
            }
        }
    }
}

struct LiveTelemetryCardView: View {
    @Environment(\.xenZAccent) private var accent
    @ObservedObject var telemetryStore: TunnelTelemetryStore
    let isPowerSaving: Bool
    let onOpenConnections: () -> Void

    @State private var sparkPulse = false

    init(
        telemetryStore: TunnelTelemetryStore,
        isPowerSaving: Bool = false,
        onOpenConnections: @escaping () -> Void
    ) {
        self.telemetryStore = telemetryStore
        self.isPowerSaving = isPowerSaving
        self.onOpenConnections = onOpenConnections
    }

    var body: some View {
        let usedBytes = max(0, telemetryStore.memoryBytes)
        let usedMB = Double(usedBytes) / (1024.0 * 1024.0)
        let memoryColor: Color = usedMB > 42.0 ? XenZTheme.rose : (usedMB >= 32.0 ? XenZTheme.amber : XenZTheme.emerald)
        let dlRate = SubscriptionUserInfo.formatRate(telemetryStore.downlinkBps)
        let ulRate = SubscriptionUserInfo.formatRate(telemetryStore.uplinkBps)

        VStack(spacing: 12) {
            HStack(spacing: 12) {
                telemetryMetric(
                    title: String(localized: "Download"),
                    value: dlRate,
                    total: SubscriptionUserInfo.formatBytes(telemetryStore.downlinkTotal),
                    color: accent,
                    icon: "arrow.down"
                )
                Divider()
                    .frame(height: 44)
                    .overlay(XenZTheme.cardBorder)
                telemetryMetric(
                    title: String(localized: "Upload"),
                    value: ulRate,
                    total: SubscriptionUserInfo.formatBytes(telemetryStore.uplinkTotal),
                    color: XenZTheme.emerald,
                    icon: "arrow.up"
                )
            }

            ZStack(alignment: .topTrailing) {
                SparklineView(
                    downlink: telemetryStore.downlinkHistory,
                    uplink: telemetryStore.uplinkHistory,
                    downlinkColor: accent
                )
                .frame(height: 54)

                Circle()
                    .fill(isPowerSaving ? XenZTheme.amber : accent)
                    .frame(width: 6, height: 6)
                    .opacity(isPowerSaving ? 0.65 : (sparkPulse ? 1.0 : 0.35))
                    .padding(7)
            }

            HStack {
                Button(action: onOpenConnections) {
                    Label("\(telemetryStore.connectionsOut) conns", systemImage: "point.3.connected.trianglepath.dotted")
                        .foregroundStyle(accent)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(String(localized: "Connections"))
                .accessibilityValue("\(telemetryStore.connectionsOut)")
                .accessibilityHint(String(localized: "Double tap to inspect active tunnel connections."))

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
        .onAppear {
            updateSparkPulse()
        }
        .onChange(of: isPowerSaving) { _ in
            updateSparkPulse()
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(String(localized: "Live Traffic Telemetry"))
        .accessibilityValue("Download \(dlRate), Upload \(ulRate), \(telemetryStore.connectionsOut) active connections")
    }

    private func updateSparkPulse() {
        if isPowerSaving {
            withAnimation(.easeOut(duration: 0.2)) {
                sparkPulse = false
            }
        } else {
            withAnimation(.easeInOut(duration: 1.2).repeatForever(autoreverses: true)) {
                sparkPulse = true
            }
        }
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
                .foregroundStyle(XenZTheme.textPrimary)
            Text("Total \(total)")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct CaptivePauseCountdownView: View {
    let endDate: Date

    var body: some View {
        let now = Date()
        Text("Auto-reconnecting in \(Text(timerInterval: now...max(now, endDate), countsDown: true, showsHours: false).monospacedDigit())")
            .font(.caption.monospacedDigit())
            .foregroundStyle(.secondary)
    }
}

private struct QuickConnsToolButton: View {
    @ObservedObject var connectionsStore: TunnelConnectionsStore
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: "network")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.violet)
                Text("Conns (\(connectionsStore.displayedConnectionCount))")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(XenZTheme.card, in: Capsule())
            .overlay(Capsule().stroke(XenZTheme.violet.opacity(0.38), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(String(localized: "Connections"))
        .accessibilityValue("\(connectionsStore.displayedConnectionCount)")
        .accessibilityHint(String(localized: "Double tap to inspect and manage live connections."))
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
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var subURL = ""
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var pendingInsecureImport: (raw: String, source: ImportSource, url: String)?
    @FocusState private var isURLFieldFocused: Bool

    var body: some View {
        NavigationStack {
            List {
                Section("Quick Import Link or Subscription") {
                    TextField("https://…, xray://, v2box://, happ://, warp://", text: $subURL, axis: .vertical)
                        .lineLimit(1...4)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .focused($isURLFieldFocused)
                        .disabled(isLoading)
                        .submitLabel(.go)
                        .onSubmit {
                            importURL()
                        }
                    Button {
                        importURL()
                    } label: {
                        HStack {
                            Label("Import Link / Subscription", systemImage: "link.badge.plus")
                                .foregroundStyle(accent)
                            Spacer()
                            if isLoading { ProgressView() }
                        }
                    }
                    .disabled(UniversalLinkResolver.sanitizeInput(subURL).isEmpty || isLoading)
                }
                .listRowBackground(XenZTheme.card)

                Section("Other Options") {
                    PasteButton(payloadType: PasteableClipboardText.self) { items in
                        let text = items.map(\.text).joined(separator: "\n")
                        Task { @MainActor in
                            importPastedText(text)
                        }
                    }
                    .labelStyle(.titleAndIcon)
                    .tint(accent)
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
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Quick Setup")
            .navigationBarTitleDisplayMode(.inline)
            .onDisappear {
                isURLFieldFocused = false
            }
            .onChange(of: scenePhase) { newPhase in
                if newPhase != .active {
                    isURLFieldFocused = false
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") {
                        isURLFieldFocused = false
                        dismiss()
                    }
                }
            }
            .alert(
                "Unencrypted HTTP Subscription",
                isPresented: Binding(
                    get: { pendingInsecureImport != nil },
                    set: { if !$0 { pendingInsecureImport = nil } }
                )
            ) {
                Button("Cancel", role: .cancel) {
                    pendingInsecureImport = nil
                }
                Button("Proceed Over HTTP", role: .destructive) {
                    guard let pending = pendingInsecureImport else { return }
                    pendingInsecureImport = nil
                    performImport(pending.raw, source: pending.source, allowInsecureHTTP: true)
                }
            } message: {
                Text("This subscription uses cleartext http:// (\(pendingInsecureImport?.url ?? "http://")), which could be intercepted or modified in transit. Continue anyway?")
            }
        }
    }

    @MainActor
    private func importURL() {
        isURLFieldFocused = false
        let sanitized = UniversalLinkResolver.sanitizeInput(subURL)
        guard !sanitized.isEmpty, !isLoading else { return }
        performImport(sanitized, source: .manualURL, allowInsecureHTTP: false)
    }

    @MainActor
    private func importPastedText(_ raw: String) {
        isURLFieldFocused = false
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else {
            errorMessage = String(localized: "Clipboard is empty.")
            return
        }
        subURL = sanitized
        performImport(sanitized, source: .clipboard, allowInsecureHTTP: false)
    }

    @MainActor
    private func performImport(_ raw: String, source: ImportSource, allowInsecureHTTP: Bool) {
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else {
            errorMessage = String(localized: "Clipboard is empty.")
            return
        }
        isURLFieldFocused = false
        isLoading = true
        errorMessage = nil
        Task {
            do {
                try await subscriptionService.importUniversalInput(
                    sanitized,
                    customName: nil,
                    source: source,
                    allowInsecureHTTP: allowInsecureHTTP
                )
                isURLFieldFocused = false
                dismiss()
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let detectedURL):
                    pendingInsecureImport = (raw: sanitized, source: source, url: detectedURL)
                }
                isLoading = false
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
    let downlinkColor: Color

    var body: some View {
        GeometryReader { geo in
            let maxVal = max(downlink.max() ?? 1, uplink.max() ?? 1, 1024)
            ZStack {
                RoundedRectangle(cornerRadius: 10)
                    .fill(XenZTheme.surfaceInset)
                drawPath(values: downlink, maxVal: maxVal, size: geo.size)
                    .stroke(downlinkColor, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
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
    @Environment(\.xenZAccent) private var accent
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

    private func liveLatency(for node: VPNNode, isActiveSub: Bool, activeTagMap: [UUID: String]) -> Int? {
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
    }

    private func sortedNodes(_ nodes: [VPNNode], isActiveSub: Bool, activeTagMap: [UUID: String]) -> [VPNNode] {
        switch subscriptionService.settings.nodeSortOrder {
        case .default:
            return nodes
        case .name:
            return nodes.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
        case .latency:
            return nodes.sorted { lhs, rhs in
                let l = liveLatency(for: lhs, isActiveSub: isActiveSub, activeTagMap: activeTagMap)
                let r = liveLatency(for: rhs, isActiveSub: isActiveSub, activeTagMap: activeTagMap)
                let lRank = latencyRank(l)
                let rRank = latencyRank(r)
                if lRank != rRank { return lRank < rRank }
                return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
            }
        }
    }

    private func latencyRank(_ ms: Int?) -> Int {
        guard let ms else { return 1_000_000 }
        if ms > 0 { return ms }
        return 2_000_000
    }

    var body: some View {
        let activeTagMap: [UUID: String] = vpnManager.isConnected
            ? subscriptionService.activeOutboundTagMap
            : [:]
        let favoriteEntries: [(sub: SubscriptionProfile, node: VPNNode)] = subscriptionService.subscriptions.flatMap { sub in
            let isActiveSub = subscriptionService.activeSubscription?.id == sub.id
            return sortedNodes(sub.nodes.filter(\.isFavorite), isActiveSub: isActiveSub, activeTagMap: activeTagMap)
                .map { (sub: sub, node: $0) }
        }

        NavigationStack {
            List {
                Section {
                    Button {
                        HapticsManager.nodeSwitched()
                        subscriptionService.updateSettings { $0.autoSelectFastest = true }
                        switchIfConnected(targetNode: nil)
                        dismiss()
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "bolt.fill")
                                .font(.body.weight(.semibold))
                                .foregroundStyle(accent)
                                .frame(width: 24)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(
                                    commandClient.autoSelectedNodeTag.isEmpty
                                        ? String(localized: "Auto (Fastest Server)")
                                        : "Auto → \(commandClient.autoSelectedNodeTag)"
                                )
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(XenZTheme.textPrimary)
                                .lineLimit(1)
                                if let activeSub = subscriptionService.activeSubscription {
                                    Text(activeSub.name)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                            Spacer()
                            latencyBadge(autoLiveLatency)
                            if subscriptionService.settings.autoSelectFastest {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(accent)
                            }
                        }
                        .padding(.vertical, 2)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .listRowBackground(XenZTheme.card)
                }

                if !favoriteEntries.isEmpty {
                    Section {
                        ForEach(favoriteEntries, id: \.node.id) { entry in
                            let isActiveSub = subscriptionService.activeSubscription?.id == entry.sub.id
                            let liveMs = liveLatency(for: entry.node, isActiveSub: isActiveSub, activeTagMap: activeTagMap)
                            quickNodeRow(node: entry.node, liveMs: liveMs, subtitlePrefix: entry.sub.name)
                        }
                    } header: {
                        Label("Favorites", systemImage: "star.fill")
                            .foregroundStyle(XenZTheme.amber)
                    }
                }

                ForEach(subscriptionService.subscriptions) { sub in
                    let isActiveSub = subscriptionService.activeSubscription?.id == sub.id
                    let orderedNodes = sortedNodes(sub.nodes, isActiveSub: isActiveSub, activeTagMap: activeTagMap)
                    Section {
                        ForEach(orderedNodes) { node in
                            let liveMs = liveLatency(for: node, isActiveSub: isActiveSub, activeTagMap: activeTagMap)
                            quickNodeRow(node: node, liveMs: liveMs, subtitlePrefix: nil)
                        }
                    } header: {
                        HStack(spacing: 6) {
                            Text(sub.name)
                            if isActiveSub {
                                Text("ACTIVE")
                                    .font(.system(size: 9, weight: .bold))
                                    .foregroundStyle(XenZTheme.onAccent)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(accent, in: Capsule())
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
                ToolbarItemGroup(placement: .primaryAction) {
                    Menu {
                        ForEach(NodeSortOrder.allCases) { order in
                            Button {
                                HapticsManager.selection()
                                subscriptionService.updateSettings { $0.nodeSortOrder = order }
                            } label: {
                                if subscriptionService.settings.nodeSortOrder == order {
                                    Label(order.displayName, systemImage: "checkmark")
                                } else {
                                    Text(order.displayName)
                                }
                            }
                        }
                    } label: {
                        Image(systemName: "arrow.up.arrow.down")
                    }
                    .accessibilityLabel("Sort Nodes")

                    Button {
                        HapticsManager.selection()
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
                    .accessibilityLabel(String(localized: "Test Latency"))
                }
            }
        }
    }

    private func quickNodeRow(node: VPNNode, liveMs: Int?, subtitlePrefix: String?) -> some View {
        let isQuarantined = vpnManager.quarantinedNodeIDs.contains(node.id)
        return Button {
            HapticsManager.nodeSwitched()
            subscriptionService.selectNode(node)
            switchIfConnected(targetNode: node)
            dismiss()
        } label: {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        if node.isFavorite {
                            Image(systemName: "star.fill")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.amber)
                        }
                        Text(node.displayName)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(node.isXraySupported ? XenZTheme.textPrimary : .secondary)
                            .lineLimit(1)
                        if isQuarantined {
                            Text("Quarantined")
                                .font(.system(size: 8, weight: .bold))
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background(XenZTheme.rose, in: Capsule())
                        }
                        if !node.isXraySupported {
                            Text("UNSUPPORTED")
                                .font(.system(size: 8, weight: .bold))
                                .foregroundStyle(XenZTheme.onAccent)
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
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1.5)
                            .background(XenZTheme.protocolColor(node.protocol), in: RoundedRectangle(cornerRadius: 4))
                        if let subtitlePrefix {
                            Text("\(subtitlePrefix) • \(node.endpointDescription)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else {
                            Text(node.endpointDescription)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                }
                Spacer()
                latencyBadge(liveMs)
                if !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNode?.id == node.id {
                    Image(systemName: "checkmark")
                        .foregroundStyle(accent)
                }
            }
            .padding(.vertical, 2)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .listRowBackground(XenZTheme.card)
        .swipeActions(edge: .leading) {
            Button {
                HapticsManager.selection()
                subscriptionService.toggleFavorite(nodeID: node.id)
            } label: {
                Label(node.isFavorite ? "Unfavorite" : "Favorite", systemImage: node.isFavorite ? "star.slash" : "star.fill")
            }
            .tint(XenZTheme.amber)
        }
        .swipeActions(edge: .trailing) {
            if isQuarantined {
                Button {
                    vpnManager.clearQuarantine(for: node.id)
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.showToast("Quarantine cleared for \(node.displayName)")
                } label: {
                    Label("Clear Quarantine", systemImage: "arrow.uturn.backward.circle")
                }
                .tint(XenZTheme.emerald)
            }
        }
        .contextMenu {
            if isQuarantined {
                Button {
                    vpnManager.clearQuarantine(for: node.id)
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.showToast("Quarantine cleared for \(node.displayName)")
                } label: {
                    Label("Clear Quarantine", systemImage: "arrow.uturn.backward.circle")
                }
            }
            Button {
                HapticsManager.selection()
                subscriptionService.toggleFavorite(nodeID: node.id)
            } label: {
                Label(node.isFavorite ? "Unfavorite" : "Favorite", systemImage: node.isFavorite ? "star.slash" : "star.fill")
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
