import CoreLocation
@preconcurrency import LibXray
import NetworkExtension
import SwiftUI
import UIKit
import XenZCore

private enum DashboardSheet: String, Identifiable {
    case nodePicker
    case qrScanner
    case proSheet
    case diagnostics
    case quickSetup
    case connections
    case networkTools
    case privacyAudit
    case routingRules
    case securityScanner
    case trafficAnalytics
    case rawConfigEditor
    case vpnPrivacyConsent

    var id: String { rawValue }
}

struct DashboardView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var storeKitManager: StoreKitManager

    @Namespace private var routingNamespace
    @State private var activeSheet: DashboardSheet?
    @State private var isClearingCrashLoop = false
    @State private var detectedWS1008Failure = false
    @State private var isExitMapExpanded = false
    @State private var timedPauseTotalSeconds: TimeInterval = 300
    @State private var showPanicWipeConfirmation = false
    @State private var pendingScannedCode: String?
    @State private var pendingInsecureImport: (raw: String, source: ImportSource, url: String)?

    private var activeCoreEngine: ActiveCoreEngine {
        vpnManager.isConnected ? commandClient.activeCore : vpnManager.activeCoreEngine
    }

    private var activeCoreColor: Color {
        XenZTheme.coreBadgeColor(activeCoreEngine)
    }

    private var isTimedPaused: Bool {
        guard let end = vpnManager.timedPauseEndDate else { return false }
        return end > Date()
    }

    private var currentQuotaSummary: String? {
        guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
        if info.total > 0 {
            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
        }
        return SubscriptionUserInfo.formatBytes(info.usedBytes)
    }

    private var resolvedExitMapLocation: (result: ExitIPResult, coordinate: ExitMapResolvedLocation)? {
        guard vpnManager.isConnected,
              case .verified(let result) = vpnManager.exitIPState,
              result.country != nil || result.latitude != nil || result.longitude != nil,
              let resolved = ExitLocationCoordinateResolver.resolve(from: result)
        else {
            return nil
        }
        return (result: result, coordinate: ExitMapResolvedLocation(coordinate: resolved.coordinate, label: resolved.label))
    }

    var body: some View {
        let mapData = resolvedExitMapLocation

        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    // Above-the-fold Hero Power Ring
                    VStack(spacing: 10) {
                        headerStatusPill

                        DashboardPowerRingView(
                            telemetryStore: commandClient.telemetryStore,
                            status: vpnManager.status,
                            isBusy: vpnManager.isBusy,
                            isPowerSaving: vpnManager.isPowerSavingActive,
                            hasServers: !subscriptionService.activeNodesForConfig.isEmpty,
                            timedPauseEndDate: vpnManager.timedPauseEndDate,
                            timedPauseTotalSeconds: timedPauseTotalSeconds,
                            stageText: vpnManager.stageText,
                            onTap: { handlePowerRingTap() },
                            onPauseMinutes: { minutes in
                                timedPauseTotalSeconds = TimeInterval(minutes * 60)
                                vpnManager.pauseTunnel(
                                    forMinutes: minutes,
                                    nodes: subscriptionService.activeNodesForConfig,
                                    activeNodeID: subscriptionService.activeNodeID,
                                    activeSubscription: subscriptionService.activeSubscription,
                                    settings: subscriptionService.settings
                                )
                                subscriptionService.showToast("Paused VPN for \(minutes) min")
                            },
                            onResumePauseNow: {
                                Task { await vpnManager.resumeFromTimedPauseNow() }
                            },
                            onCancelPause: {
                                vpnManager.cancelTimedPause()
                                subscriptionService.showToast("Timed pause cancelled")
                            },
                            onResetSockets: {
                                Task {
                                    let ok = await vpnManager.resetTunnelNetworkSockets()
                                    subscriptionService.showToast(
                                        ok
                                            ? String(localized: "Tunnel sockets reset")
                                            : String(localized: "Could not reset sockets right now")
                                    )
                                }
                            },
                            onRequestPanicWipe: {
                                showPanicWipeConfirmation = true
                            }
                        )

                        uptimeAndStatusText
                    }
                    .padding(.top, 2)

                    // Contextual Status & Self-Healing Banners
                    if vpnManager.isCrashLoopTripped {
                        crashLoopBanner
                    }

                    if vpnManager.captivePortalDetected || vpnManager.captivePauseEndDate != nil {
                        captivePortalBanner
                    }

                    if let geoMessage = vpnManager.geoAssetFallbackBannerMessage {
                        geoAssetFallbackBanner(geoMessage)
                    }

                    if let error = vpnManager.lastError {
                        errorBanner(error)
                    }

                    // Active Server Quick-Switch Card
                    activeServerCard

                    // Compatibility / Stealth / WARP Detour Inline Notices
                    nodeWarningsStack

                    // Spring-animated Rule / Global / Direct Segmented Pill
                    routingModeSegmentedPill

                    // Unified Live Speed + Exit IP Card
                    DashboardLiveSpeedAndExitCard(
                        telemetryStore: commandClient.telemetryStore,
                        isConnected: vpnManager.isConnected,
                        isPowerSaving: vpnManager.isPowerSavingActive,
                        exitIPState: vpnManager.exitIPState,
                        ipInfo: vpnManager.ipInfo,
                        exitNodeLabel: vpnManager.exitNodeLabel,
                        isWARPExitActive: vpnManager.isWARPExitActive,
                        detectedWS1008Failure: detectedWS1008Failure,
                        screenshotRedactionEnabled: subscriptionService.settings.screenshotRedactionEnabled,
                        canExpandMap: mapData != nil,
                        isMapExpanded: $isExitMapExpanded,
                        onVerifyExitIP: {
                            Task { await vpnManager.verifyExitIP(trigger: .manualRefresh) }
                        },
                        onOpenConnections: {
                            activeSheet = .connections
                        },
                        onOpenNetworkTools: {
                            activeSheet = .networkTools
                        }
                    )

                    if isExitMapExpanded, let mapData {
                        ExitLocationMapCard(
                            result: mapData.result,
                            coordinate: mapData.coordinate.coordinate,
                            placeLabel: mapData.coordinate.label,
                            accent: accent,
                            isPowerSaving: vpnManager.isPowerSavingActive
                        )
                        .blur(radius: subscriptionService.settings.screenshotRedactionEnabled ? 8 : 0)
                        .transition(.opacity.combined(with: .scale(scale: 0.98)))
                    }

                    if let sub = subscriptionService.activeSubscription, let userInfo = sub.userInfo {
                        subscriptionUsageCard(subName: sub.name, userInfo: userInfo)
                    }

                    // Below-the-fold 2-Column Bento Grid
                    bentoSection

                    // Core version footer
                    coreFooter
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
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
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    HStack(spacing: 8) {
                        Image("AppLogo")
                            .resizable()
                            .scaledToFit()
                            .frame(width: 26, height: 26)
                            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))

                        Button {
                            HapticsManager.selection()
                            activeSheet = .proSheet
                        } label: {
                            HStack(spacing: 3.5) {
                                Image(systemName: "crown.fill")
                                    .font(.system(size: 9.5, weight: .bold))
                                Text("PRO")
                                    .font(.system(size: 10.5, weight: .heavy))
                            }
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(XenZTheme.amber, in: Capsule())
                        }
                        .accessibilityLabel(String(localized: "XenZVPN Pro"))
                    }
                }

                ToolbarItem(placement: .principal) {
                    Button {
                        HapticsManager.selection()
                        let sbSuffix = (!commandClient.singBoxVersion.isEmpty && commandClient.singBoxVersion != "unknown")
                            ? " • sing-box \(commandClient.singBoxVersion)"
                            : ""
                        subscriptionService.showToast("Active core: \(activeCoreEngine.displayName)\(sbSuffix)")
                    } label: {
                        HStack(spacing: 5) {
                            Circle()
                                .fill(commandClient.sidecarActive ? XenZTheme.emerald : activeCoreColor)
                                .frame(width: 6, height: 6)
                            Text("[\(activeCoreEngine.shortTag)]")
                                .font(.system(size: 10.5, weight: .bold, design: .monospaced))
                                .foregroundStyle(activeCoreColor)
                                .lineLimit(1)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(activeCoreColor.opacity(0.14), in: Capsule())
                        .overlay(Capsule().stroke(activeCoreColor.opacity(0.38), lineWidth: 0.85))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(String(localized: "Active Proxy Core"))
                    .accessibilityValue(activeCoreEngine.displayName)
                }

                ToolbarItem(placement: .navigationBarTrailing) {
                    HStack(spacing: 12) {
                        Button {
                            HapticsManager.selection()
                            activeSheet = .diagnostics
                        } label: {
                            Image(systemName: "stethoscope")
                                .foregroundStyle(XenZTheme.textSecondary)
                        }
                        .accessibilityLabel(String(localized: "Diagnostics"))

                        Button {
                            HapticsManager.selection()
                            activeSheet = .qrScanner
                        } label: {
                            Image(systemName: "qrcode.viewfinder")
                                .foregroundStyle(accent)
                        }
                        .accessibilityLabel(String(localized: "Scan QR Code"))
                    }
                }
            }
            .confirmationDialog(
                "Panic Disconnect & Wipe?",
                isPresented: $showPanicWipeConfirmation,
                titleVisibility: .visible
            ) {
                Button("Disconnect & Wipe Traces", role: .destructive) {
                    HapticsManager.warning()
                    Task {
                        await vpnManager.panicDisconnectAndWipe(
                            commandClient: commandClient,
                            subscriptionService: subscriptionService
                        )
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Immediately stops the tunnel, disables On-Demand, clears logs, DNS history, cached Exit IP, and temporary session files.")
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
                    importScannedCode(pending.raw, allowInsecureHTTP: true)
                }
            } message: {
                Text("This subscription uses cleartext http:// (\(pendingInsecureImport?.url ?? "http://")), which could be intercepted or modified in transit. Continue anyway?")
            }
            .sheet(item: $activeSheet, onDismiss: {
                if let code = pendingScannedCode {
                    pendingScannedCode = nil
                    importScannedCode(code, allowInsecureHTTP: false)
                }
            }) { sheet in
                switch sheet {
                case .nodePicker:
                    QuickNodePickerSheet()
                case .qrScanner:
                    QRScannerSheet { code in
                        pendingScannedCode = code
                    }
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
                case .privacyAudit:
                    NavigationStack {
                        PrivacyLeakAuditView()
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button("Close") { activeSheet = nil }
                                }
                            }
                    }
                case .routingRules:
                    NavigationStack {
                        RoutingRulesView()
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button("Close") { activeSheet = nil }
                                }
                            }
                    }
                case .securityScanner:
                    NavigationStack {
                        NodeSecurityScannerView()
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
                case .rawConfigEditor:
                    RawConfigEditorSheet()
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
                vpnManager.refreshGeoAssetFallbackBanner()
                consumePrivacyConsentRequestIfNeeded()
                if let end = vpnManager.timedPauseEndDate, end > Date() {
                    let remaining = end.timeIntervalSinceNow
                    timedPauseTotalSeconds = max(timedPauseTotalSeconds, remaining)
                }
            }
            .onChange(of: vpnManager.timedPauseEndDate) { newEnd in
                if let newEnd, newEnd > Date() {
                    let remaining = newEnd.timeIntervalSinceNow
                    timedPauseTotalSeconds = max(60, remaining)
                }
            }
            .onChange(of: vpnManager.isConnected) { connected in
                if !connected {
                    isExitMapExpanded = false
                }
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

    // MARK: - Header Status & Uptime

    private var headerStatusPill: some View {
        HStack(spacing: 8) {
            HStack(spacing: 7) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 8, height: 8)
                    .shadow(color: statusColor.opacity(0.75), radius: 4)
                Text(isTimedPaused ? String(localized: "PAUSED") : vpnManager.statusText.uppercased())
                    .font(.caption.weight(.semibold))
                    .tracking(1.1)
                    .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
            }
            .padding(.horizontal, 13)
            .padding(.vertical, 5.5)
            .background(XenZTheme.card, in: Capsule())
            .overlay(Capsule().stroke(statusColor.opacity(isAMOLED ? 0.55 : 0.4), lineWidth: 1))

            if vpnManager.isPowerSavingActive {
                HStack(spacing: 4) {
                    Image(systemName: "leaf.fill")
                        .font(.caption2)
                    Text("Power Saver")
                        .font(.caption2.weight(.semibold))
                }
                .foregroundStyle(XenZTheme.amber)
                .padding(.horizontal, 10)
                .padding(.vertical, 5.5)
                .background(XenZTheme.amber.opacity(0.14), in: Capsule())
                .overlay(Capsule().stroke(XenZTheme.amber.opacity(0.4), lineWidth: 1))
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(String(localized: "VPN Status"))
        .accessibilityValue(isTimedPaused ? String(localized: "Paused") : vpnManager.statusText)
    }

    private var uptimeAndStatusText: some View {
        VStack(spacing: 3) {
            if let stage = vpnManager.stageText {
                Text(stage)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(XenZTheme.amber)
            } else if isTimedPaused, let endDate = vpnManager.timedPauseEndDate {
                Text("Resuming in \(Text(timerInterval: Date()...max(Date(), endDate), countsDown: true, showsHours: false).monospacedDigit())")
                    .font(.subheadline.monospacedDigit().weight(.medium))
                    .foregroundStyle(XenZTheme.amber)
            } else if vpnManager.isConnected, let connectedDate = vpnManager.connectedDate {
                DashboardUptimeTickerView(
                    connectedDate: connectedDate,
                    isPowerSaving: vpnManager.isPowerSavingActive
                )
            } else if subscriptionService.activeNodesForConfig.isEmpty {
                Text("Tap above to import a subscription or add a server")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .xenZLineSpacing(compact: true)
            } else {
                Text("Ready • Long-press ring for Pause & Panic Wipe")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - Banners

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
                            ProgressView().tint(XenZTheme.onAccent)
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
        .background(XenZTheme.rose.opacity(0.14), in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius + 2, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: XenZTheme.tileRadius + 2, style: .continuous).stroke(XenZTheme.rose.opacity(0.45), lineWidth: 1))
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
                            .frame(width: 28, height: 28)
                    }
                    .accessibilityLabel(String(localized: "Dismiss captive portal notice"))
                }
            }

            HStack {
                if isPaused {
                    Button {
                        HapticsManager.connectTap()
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
                        HapticsManager.longPressPause()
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
        .background(XenZTheme.amber.opacity(0.14), in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius + 2, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: XenZTheme.tileRadius + 2, style: .continuous).stroke(XenZTheme.amber.opacity(0.45), lineWidth: 1))
    }

    private func geoAssetFallbackBanner(_ message: String) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "externaldrive.badge.exclamationmark")
                    .font(.title3)
                    .foregroundStyle(XenZTheme.amber)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Geo Assets Fallback Active")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text(message)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .xenZLineSpacing(compact: true)
                }
                Spacer()
                Button {
                    vpnManager.dismissGeoAssetFallbackBanner()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.secondary)
                        .frame(width: 28, height: 28)
                }
                .accessibilityLabel(String(localized: "Dismiss Geo Assets Banner"))
            }

            HStack(spacing: 10) {
                Button {
                    HapticsManager.selection()
                    Task {
                        let result = await subscriptionService.downloadGeoAssets()
                        if case .success = result {
                            vpnManager.dismissGeoAssetFallbackBanner()
                        }
                    }
                } label: {
                    HStack(spacing: 6) {
                        if subscriptionService.isDownloadingGeoAssets {
                            ProgressView()
                                .tint(XenZTheme.onAccent)
                                .scaleEffect(0.8)
                        } else {
                            Image(systemName: "arrow.down.circle.fill")
                        }
                        Text(subscriptionService.isDownloadingGeoAssets ? "Downloading…" : "Re-Download")
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.onAccent)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(XenZTheme.amber, in: Capsule())
                }
                .disabled(subscriptionService.isDownloadingGeoAssets)

                Button {
                    vpnManager.dismissGeoAssetFallbackBanner()
                } label: {
                    Text("Dismiss")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.textSecondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                }
                Spacer()
            }
        }
        .padding(12)
        .background(XenZTheme.amber.opacity(0.14), in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius + 2, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: XenZTheme.tileRadius + 2, style: .continuous).stroke(XenZTheme.amber.opacity(0.45), lineWidth: 1))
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
                        .frame(width: 28, height: 28)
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
        .background(XenZTheme.rose.opacity(0.14), in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous).stroke(XenZTheme.rose.opacity(0.45), lineWidth: 1))
    }

    // MARK: - Active Server Quick-Switch Card

    private var activeServerCard: some View {
        let redact = subscriptionService.settings.screenshotRedactionEnabled
        let resolvedNodeCore: ActiveCoreEngine? = {
            if subscriptionService.settings.autoSelectFastest { return activeCoreEngine }
            return subscriptionService.activeNode?.resolvedCore(
                preference: subscriptionService.settings.coreEnginePreference,
                antiDPI: subscriptionService.settings.antiDPI,
                gamingMode: subscriptionService.settings.gamingModeEnabled
            )
        }()
        let flagText: String = {
            if subscriptionService.settings.autoSelectFastest { return "⚡️" }
            guard let node = subscriptionService.activeNode else { return "🌐" }
            let flag = NodeCountryResolver.resolve(for: node).flag
            return flag.isEmpty ? "🌐" : flag
        }()

        return Button {
            HapticsManager.selection()
            if subscriptionService.activeNodesForConfig.isEmpty {
                activeSheet = .quickSetup
            } else {
                activeSheet = .nodePicker
            }
        } label: {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous)
                        .fill(accent.opacity(0.14))
                        .frame(width: 44, height: 44)
                    Text(flagText)
                        .font(.title3)
                }

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(activeServerTitle)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .lineLimit(1)
                        if let core = resolvedNodeCore, !subscriptionService.activeNodesForConfig.isEmpty {
                            let c = XenZTheme.coreBadgeColor(core)
                            Text(core.shortTag)
                                .font(.system(size: 8.5, weight: .bold, design: .monospaced))
                                .foregroundStyle(c)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background(c.opacity(0.14), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                        }
                    }

                    Group {
                        if redact && !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNode != nil {
                            Text(activeServerSubtitle)
                                .redacted(reason: .privacy)
                                .blur(radius: 5)
                        } else {
                            Text(activeServerSubtitle)
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                }

                Spacer(minLength: 4)

                if let ms = displayedLatencyMs, ms > 0 {
                    let lColor = latencyColor(ms)
                    if #available(iOS 17.0, *) {
                        Text("\(ms) ms")
                            .font(.caption.monospacedDigit().weight(.semibold))
                            .contentTransition(.numericText())
                            .foregroundStyle(lColor)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(lColor.opacity(0.15), in: Capsule())
                    } else {
                        Text("\(ms) ms")
                            .font(.caption.monospacedDigit().weight(.semibold))
                            .foregroundStyle(lColor)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(lColor.opacity(0.15), in: Capsule())
                    }
                }

                Image(systemName: "chevron.up.chevron.down")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(12)
            .frame(minHeight: 62)
            .xenZCard(cornerRadius: XenZTheme.cardRadius)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(String(localized: "Active Server"))
        .accessibilityValue(activeServerTitle)
        .accessibilityHint(String(localized: "Opens quick server switcher."))
    }

    @ViewBuilder
    private var nodeWarningsStack: some View {
        if !subscriptionService.settings.autoSelectFastest,
           let node = subscriptionService.activeNode
        {
            if let compatWarning = node.xrayCompatibilityWarning {
                let tint: Color = node.isXraySupported ? XenZTheme.amber : XenZTheme.rose
                inlineWarningCard(icon: "exclamationmark.triangle.fill", text: compatWarning, tint: tint)
            }

            if let stealthWarning = node.preConnectStealthWarning,
               stealthWarning != node.xrayCompatibilityWarning
            {
                let tint: Color = stealthWarning.lowercased().contains("allowinsecure")
                    ? XenZTheme.rose
                    : XenZTheme.amber
                inlineWarningCard(icon: "shield.slash.fill", text: stealthWarning, tint: tint)
            }

            if node.protocol == .wireguard,
               let detourID = node.detourNodeID,
               let entryNode = subscriptionService.allNodes.first(where: { $0.id == detourID }),
               let warpChainWarning = node.warpDetourCompatibilityWarning(entryNode: entryNode)
            {
                let tint: Color = (entryNode.protocol == .http || entryNode.isLikelyCloudflareWorkerOrCDN)
                    ? XenZTheme.rose
                    : XenZTheme.amber
                inlineWarningCard(icon: "exclamationmark.triangle.fill", text: warpChainWarning, tint: tint)
            }
        }
    }

    private func inlineWarningCard(icon: String, text: String, tint: Color) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .foregroundStyle(tint)
            Text(text)
                .font(.caption)
                .foregroundStyle(XenZTheme.textPrimary.opacity(0.9))
                .frame(maxWidth: .infinity, alignment: .leading)
                .xenZLineSpacing(compact: true)
        }
        .padding(12)
        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous).stroke(tint.opacity(0.45), lineWidth: 1))
    }

    // MARK: - Spring-Animated Routing Mode Segmented Pill

    private var routingModeSegmentedPill: some View {
        VStack(spacing: 6) {
            HStack(spacing: 4) {
                ForEach(RoutingMode.allCases) { mode in
                    let isSelected = subscriptionService.settings.routingMode == mode
                    Button {
                        guard !isSelected else { return }
                        applyRoutingMode(mode)
                    } label: {
                        Text(mode.displayName)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(isSelected ? XenZTheme.onAccent : XenZTheme.textSecondary)
                            .frame(maxWidth: .infinity, minHeight: 38)
                            .contentShape(Capsule())
                            .background {
                                if isSelected {
                                    Capsule()
                                        .fill(mode == .global ? XenZTheme.amber : (mode == .direct ? XenZTheme.emerald : accent))
                                        .matchedGeometryEffect(id: "dashboard_routing_pill", in: routingNamespace)
                                }
                            }
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(mode.displayName)
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
            }
            .padding(4)
            .background(XenZTheme.surfaceInset, in: Capsule())
            .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: 0.9))

            Text(subscriptionService.settings.routingMode.summary)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - Subscription Quota Card

    private func subscriptionUsageCard(subName: String, userInfo: SubscriptionUserInfo) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(subName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .lineLimit(1)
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
        .xenZCard(cornerRadius: XenZTheme.cardRadius)
    }

    // MARK: - Below-the-Fold 2-Column Bento Grid

    private var bentoSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Tools & Control")
                .font(.footnote.weight(.bold))
                .foregroundStyle(XenZTheme.textSecondary)
                .padding(.leading, 4)

            LazyVGrid(
                columns: [
                    GridItem(.flexible(), spacing: 12),
                    GridItem(.flexible(), spacing: 12),
                ],
                spacing: 12
            ) {
                bentoTile(
                    title: String(localized: "Network Tools"),
                    subtitle: String(localized: "Speed, MTU & Unlock"),
                    icon: "speedometer",
                    color: accent
                ) {
                    activeSheet = .networkTools
                }

                bentoTile(
                    title: String(localized: "Privacy & Leak Audit"),
                    subtitle: String(localized: "DNS, IPv6 & Geo score"),
                    icon: "lock.shield.fill",
                    color: XenZTheme.emerald
                ) {
                    activeSheet = .privacyAudit
                }

                bentoTile(
                    title: String(localized: "Smart Routing"),
                    subtitle: String(localized: "Groups, KH & Split DNS"),
                    icon: "point.3.connected.trianglepath.dotted",
                    color: XenZTheme.amber
                ) {
                    activeSheet = .routingRules
                }

                bentoTile(
                    title: String(localized: "Security Scanner"),
                    subtitle: String(localized: "Audit TLS & ciphers"),
                    icon: "checkmark.shield.fill",
                    color: XenZTheme.rose
                ) {
                    activeSheet = .securityScanner
                }

                bentoTile(
                    title: String(localized: "Traffic Analytics"),
                    subtitle: String(localized: "7d & 30d usage trends"),
                    icon: "chart.bar.fill",
                    color: XenZTheme.violet
                ) {
                    activeSheet = .trafficAnalytics
                }

                bentoTile(
                    title: String(localized: "Raw JSON Editor"),
                    subtitle: String(localized: "Xray & sing-box config"),
                    icon: "curlybraces",
                    color: accent
                ) {
                    activeSheet = .rawConfigEditor
                }
            }

            // Compact secondary utilities row
            HStack(spacing: 10) {
                let isGaming = subscriptionService.settings.gamingModeEnabled
                utilityPill(
                    title: isGaming ? String(localized: "Gaming ON") : String(localized: "Gaming"),
                    icon: "gamecontroller.fill",
                    color: isGaming ? XenZTheme.emerald : XenZTheme.violet,
                    isActive: isGaming
                ) {
                    toggleGamingMode()
                }

                utilityPill(
                    title: vpnManager.isBusy ? String(localized: "Restarting…") : String(localized: "Restart"),
                    icon: "arrow.clockwise",
                    color: XenZTheme.amber,
                    isActive: false
                ) {
                    guard !vpnManager.isBusy else { return }
                    HapticsManager.nodeOrCoreHotSwitch()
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
            .padding(.top, 2)
        }
    }

    private func bentoTile(
        title: String,
        subtitle: String,
        icon: String,
        color: Color,
        action: @escaping () -> Void
    ) -> some View {
        Button {
            HapticsManager.selection()
            action()
        } label: {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    ZStack {
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .fill(color.opacity(0.16))
                            .frame(width: 34, height: 34)
                        Image(systemName: icon)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(color)
                    }
                    Spacer()
                    Image(systemName: "arrow.up.right")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(XenZTheme.textSecondary.opacity(0.65))
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.88)
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, minHeight: 96, alignment: .topLeading)
            .xenZCard(cornerRadius: XenZTheme.cardRadius)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
        .accessibilityHint(subtitle)
    }

    private func utilityPill(
        title: String,
        icon: String,
        color: Color,
        isActive: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.caption.weight(.semibold))
                Text(title)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
            }
            .foregroundStyle(isActive ? XenZTheme.onAccent : XenZTheme.textPrimary)
            .frame(maxWidth: .infinity, minHeight: 40)
            .background {
                if isActive {
                    RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous).fill(color)
                } else {
                    RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous).fill(XenZTheme.card)
                }
            }
            .overlay(
                RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous)
                    .stroke(isActive ? color : XenZTheme.cardBorder, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    private var coreFooter: some View {
        HStack(spacing: 6) {
            Image(systemName: "cpu")
                .font(.caption2)
            if !commandClient.singBoxVersion.isEmpty && commandClient.singBoxVersion != "unknown" {
                Text("Xray-core \(LibXrayVersion()) • sing-box \(commandClient.singBoxVersion)")
                    .font(.caption2.monospaced())
            } else {
                Text("Xray-core \(LibXrayVersion())")
                    .font(.caption2.monospaced())
            }
        }
        .foregroundStyle(.secondary.opacity(0.8))
        .padding(.top, 4)
    }

    // MARK: - Helpers & Actions

    private func consumePrivacyConsentRequestIfNeeded() {
        guard vpnManager.shouldPresentPrivacyConsent else { return }
        vpnManager.shouldPresentPrivacyConsent = false
        activeSheet = .vpnPrivacyConsent
    }

    private func toggleGamingMode() {
        HapticsManager.nodeOrCoreHotSwitch()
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

    private func applyRoutingMode(_ mode: RoutingMode) {
        HapticsManager.selection()
        XenZTheme.withMotion(XenZTheme.springInteractive, reduceMotion: reduceMotion) {
            subscriptionService.updateSettings { $0.routingMode = mode }
        }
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

    private func importScannedCode(_ raw: String, allowInsecureHTTP: Bool) {
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else { return }
        Task { @MainActor in
            do {
                try await subscriptionService.importUniversalInput(
                    sanitized,
                    customName: nil,
                    source: .qrCode,
                    allowInsecureHTTP: allowInsecureHTTP
                )
                HapticsManager.connectSuccess()
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let detectedURL):
                    pendingInsecureImport = (raw: sanitized, source: .qrCode, url: detectedURL)
                }
            } catch {
                subscriptionService.showToast(error.localizedDescription)
                HapticsManager.error()
            }
        }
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

    private var statusColor: Color {
        if isTimedPaused { return XenZTheme.amber }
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
        return subscriptionService.activeNode?.autoCleanedDisplayName ?? String(localized: "Add or Select Server")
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
                return "\(entry.autoCleanedDisplayName) → \(node.protocol.displayName) Exit"
            }
            return "\(node.protocol.displayName) • \(node.endpointDescription)"
        }
        return String(localized: "Tap to import a subscription or add a server")
    }

    private func handlePowerRingTap() {
        if isTimedPaused {
            HapticsManager.connectTap()
            Task { await vpnManager.resumeFromTimedPauseNow() }
            return
        }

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

        HapticsManager.connectTap()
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

    private func latencyColor(_ ms: Int) -> Color {
        if ms < 150 { return XenZTheme.emerald }
        if ms < 350 { return XenZTheme.amber }
        return XenZTheme.rose
    }
}

private struct ExitMapResolvedLocation {
    let coordinate: CLLocationCoordinate2D
    let label: String
}

// MARK: - Quick Setup Sheet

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
                    Text("Supports subscription URLs, Xray JSON, Happ, V2Box, AJK, Shadowrocket, Hiddify, WARP, and direct node URIs. Open Servers to scan a QR code, pick a QR photo, or generate Cloudflare WARP.")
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
