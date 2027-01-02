import NetworkExtension
import SwiftUI
import UIKit
import XenZCore

private enum RootTab: Hashable {
    case connect
    case servers
    case inspect
    case settings
}

struct RootTabView: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var authManager: BiometricAuthManager
    @EnvironmentObject private var liveActivityManager: LiveActivityManager

    @AppStorage(RecentNodesStorage.defaultsKey) private var recentNodeIDsRaw = ""
    @State private var selectedTab: RootTab = .connect
    @State private var hasAutoPromptedLock = false
    @State private var showPendingBackupRestore = false
    @State private var showOnboarding = false
    @State private var didOfferOnboardingThisLaunch = false
    @State private var previousVPNStatus: NEVPNStatus = .disconnected
    @State private var wasVerifyingExitIP = false
    @State private var widgetSyncTask: Task<Void, Never>?

    private var isAMOLED: Bool {
        subscriptionService.settings.appearanceMode == .amoled
    }

    private var currentAccent: Color {
        XenZTheme.accentColor(for: subscriptionService.settings.accentTheme)
    }

    private var activeCoreEngine: ActiveCoreEngine {
        vpnManager.isConnected ? commandClient.activeCore : vpnManager.activeCoreEngine
    }

    private var activeCountryFlag: String {
        if subscriptionService.settings.autoSelectFastest {
            return "⚡️"
        }
        guard let node = subscriptionService.activeNode else {
            return "🌐"
        }
        let flag = NodeCountryResolver.resolve(for: node).flag
        return flag.isEmpty ? "🌐" : flag
    }

    private var currentServerName: String {
        guard !subscriptionService.activeNodesForConfig.isEmpty else {
            return "No Server Selected"
        }
        if subscriptionService.settings.autoSelectFastest {
            if !commandClient.autoSelectedNodeTag.isEmpty && vpnManager.isConnected {
                return "Auto → \(commandClient.autoSelectedNodeTag)"
            }
            return "Auto (Fastest)"
        }
        return subscriptionService.activeNode?.autoCleanedDisplayName ?? "No Server Selected"
    }

    private var currentProtocolTag: String {
        guard !subscriptionService.activeNodesForConfig.isEmpty else {
            return ""
        }
        if subscriptionService.settings.autoSelectFastest {
            return "AUTO"
        }
        return subscriptionService.activeNode?.protocol.shortTag ?? ""
    }

    private var currentQuotaSummary: String? {
        guard !subscriptionService.activeNodesForConfig.isEmpty else { return nil }
        if !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNode == nil {
            return nil
        }
        guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
        if info.total > 0 {
            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
        }
        return SubscriptionUserInfo.formatBytes(info.usedBytes)
    }

    private var floatingMiniBar: some View {
        FloatingMiniStatusBar(
            telemetryStore: commandClient.telemetryStore,
            flag: activeCountryFlag,
            serverName: currentServerName,
            coreEngine: activeCoreEngine,
            status: vpnManager.status,
            isBusy: vpnManager.isBusy,
            timedPauseEndDate: vpnManager.timedPauseEndDate,
            accent: currentAccent,
            onTapBar: {
                HapticsManager.selection()
                selectedTab = .connect
            },
            onTapPower: {
                handleQuickPowerToggle()
            }
        )
        .padding(.horizontal, 12)
        .padding(.bottom, 8)
    }

    var body: some View {
        ZStack {
            TabView(selection: $selectedTab) {
                DashboardView()
                    .tabItem {
                        Label("Connect", systemImage: "bolt.shield.fill")
                    }
                    .tag(RootTab.connect)

                SubscriptionsView()
                    .safeAreaInset(edge: .bottom, spacing: 0) {
                        if subscriptionService.settings.showFloatingStatusBar {
                            floatingMiniBar
                        }
                    }
                    .tabItem {
                        Label("Servers", systemImage: "server.rack")
                    }
                    .tag(RootTab.servers)

                InspectHubView()
                    .safeAreaInset(edge: .bottom, spacing: 0) {
                        if subscriptionService.settings.showFloatingStatusBar {
                            floatingMiniBar
                        }
                    }
                    .tabItem {
                        Label("Inspect", systemImage: "waveform.path.ecg")
                    }
                    .tag(RootTab.inspect)

                SettingsView()
                    .safeAreaInset(edge: .bottom, spacing: 0) {
                        if subscriptionService.settings.showFloatingStatusBar {
                            floatingMiniBar
                        }
                    }
                    .tabItem {
                        Label("Settings", systemImage: "slider.horizontal.3")
                    }
                    .tag(RootTab.settings)
            }
            .tint(currentAccent)
            .onChange(of: selectedTab) { newTab in
                UIApplication.shared.sendAction(
                    #selector(UIResponder.resignFirstResponder),
                    to: nil,
                    from: nil,
                    for: nil
                )
                commandClient.setActiveSurface(newTab == .connect ? .dashboard : .otherTab)
            }

            if authManager.isLocked {
                lockOverlay
                    .transition(.opacity)
                    .zIndex(10)
            }
        }
        .environment(\.xenZAccent, currentAccent)
        .environment(\.xenZIsAMOLED, isAMOLED)
        .onChange(of: vpnManager.status) { newStatus in
            let wasConnected = previousVPNStatus == .connected
            previousVPNStatus = newStatus
            commandClient.shouldAutoReconnect = (newStatus == .connected)
            if newStatus == .connected {
                if !wasConnected {
                    HapticsManager.connectSuccess()
                }
                commandClient.connect()
                startFailover()
                liveActivityManager.start(
                    serverName: currentServerName,
                    protocolTag: currentProtocolTag,
                    routingMode: subscriptionService.settings.routingMode,
                    connectedDate: vpnManager.connectedDate ?? Date(),
                    accentTheme: subscriptionService.settings.accentTheme,
                    enabled: subscriptionService.settings.liveActivityEnabled
                )
            } else if newStatus == .disconnected || newStatus == .invalid {
                if wasConnected {
                    HapticsManager.disconnect()
                }
                commandClient.disconnect()
                vpnManager.stopFailoverMonitor()
                liveActivityManager.end()
            }
            syncWidget()
        }
        .onChange(of: vpnManager.exitIPState) { newState in
            switch newState {
            case .verifying:
                wasVerifyingExitIP = true
            case .verified:
                if wasVerifyingExitIP {
                    wasVerifyingExitIP = false
                    HapticsManager.exitIPVerified()
                }
            default:
                wasVerifyingExitIP = false
            }
        }
        .onReceive(commandClient.telemetryStore.$telemetry) { telemetry in
            guard vpnManager.isConnected, scenePhase == .active else { return }
            liveActivityManager.update(
                serverName: currentServerName,
                protocolTag: currentProtocolTag,
                routingMode: subscriptionService.settings.routingMode,
                connectedDate: vpnManager.connectedDate ?? Date(),
                downlinkBps: telemetry.downlinkBps,
                uplinkBps: telemetry.uplinkBps,
                isConnected: true,
                showLiveSpeeds: scenePhase == .active,
                accentTheme: subscriptionService.settings.accentTheme,
                enabled: subscriptionService.settings.liveActivityEnabled
            )
        }
        .onChange(of: subscriptionService.settings.liveActivityEnabled) { enabled in
            if enabled && vpnManager.isConnected {
                liveActivityManager.start(
                    serverName: currentServerName,
                    protocolTag: currentProtocolTag,
                    routingMode: subscriptionService.settings.routingMode,
                    connectedDate: vpnManager.connectedDate ?? Date(),
                    accentTheme: subscriptionService.settings.accentTheme,
                    enabled: true
                )
            } else {
                liveActivityManager.end()
            }
        }
        .onChange(of: subscriptionService.settings.hapticFeedbackEnabled) { enabled in
            HapticsManager.isEnabled = enabled
        }
        .onChange(of: subscriptionService.activeNodeID) { newID in
            if let newID {
                recentNodeIDsRaw = RecentNodesStorage.record(nodeID: newID, currentRaw: recentNodeIDsRaw)
            }
            syncWidget()
            pushLiveActivityMetadataIfConnected()
        }
        .onChange(of: subscriptionService.activeSubscriptionID) { _ in
            syncWidget()
            pushLiveActivityMetadataIfConnected()
        }
        .onChange(of: subscriptionService.dataRevision) { _ in
            scheduleWidgetSync()
        }
        .onChange(of: subscriptionService.pendingShareImportTrigger) { _ in
            consumePendingShareImportIfNeeded()
        }
        .onChange(of: subscriptionService.settings.routingMode) { _ in
            syncWidget()
            pushLiveActivityMetadataIfConnected()
        }
        .onChange(of: subscriptionService.settings.autoSelectFastest) { _ in
            syncWidget()
            pushLiveActivityMetadataIfConnected()
        }
        .onChange(of: subscriptionService.settings.accentTheme) { _ in
            syncWidget()
            pushLiveActivityMetadataIfConnected()
        }
        .onChange(of: subscriptionService.settings.appearanceMode) { mode in
            XenZTheme.isAMOLED = (mode == .amoled)
            syncWidget()
        }
        .onChange(of: commandClient.autoSelectedNodeTag) { _ in
            syncWidget()
            pushLiveActivityMetadataIfConnected()
        }
        .onChange(of: authManager.isLocked) { locked in
            if locked {
                hasAutoPromptedLock = false
                if scenePhase == .active {
                    promptUnlockIfNeeded()
                }
            } else {
                if subscriptionService.pendingBackupImportData != nil {
                    showPendingBackupRestore = true
                }
                offerOnboardingIfNeeded()
                consumePendingShareImportIfNeeded()
            }
        }
        .onChange(of: subscriptionService.pendingBackupImportData) { incoming in
            if incoming != nil && !authManager.isLocked {
                showPendingBackupRestore = true
            }
        }
        .onChange(of: vpnManager.shouldPresentPrivacyConsent) { shouldPresent in
            if shouldPresent {
                selectedTab = .connect
            }
        }
        .onChange(of: scenePhase) { newPhase in
            switch newPhase {
            case .background:
                commandClient.pauseForBackground()
                if vpnManager.isConnected {
                    liveActivityManager.markBackgrounded(
                        serverName: currentServerName,
                        protocolTag: currentProtocolTag,
                        routingMode: subscriptionService.settings.routingMode,
                        connectedDate: vpnManager.connectedDate ?? Date(),
                        accentTheme: subscriptionService.settings.accentTheme,
                        enabled: subscriptionService.settings.liveActivityEnabled
                    )
                }
                hasAutoPromptedLock = false
                authManager.lockIfNeeded(
                    appLockEnabled: subscriptionService.settings.appLockEnabled,
                    timeout: subscriptionService.settings.appLockTimeout
                )
            case .active:
                promptUnlockIfNeeded()
                consumePendingShareImportIfNeeded()
                Task { @MainActor in
                    await vpnManager.refreshStatus()
                    vpnManager.refreshGeoAssetFallbackBanner()
                    commandClient.shouldAutoReconnect = vpnManager.isConnected
                    if vpnManager.isConnected {
                        commandClient.reconnect()
                        liveActivityManager.reconcileForeground(
                            isConnected: true,
                            serverName: currentServerName,
                            protocolTag: currentProtocolTag,
                            routingMode: subscriptionService.settings.routingMode,
                            connectedDate: vpnManager.connectedDate ?? Date(),
                            accentTheme: subscriptionService.settings.accentTheme,
                            enabled: subscriptionService.settings.liveActivityEnabled
                        )
                        if subscriptionService.settings.captivePortalBypassEnabled {
                            await vpnManager.checkCaptivePortal()
                        }
                    } else {
                        commandClient.disconnect()
                        liveActivityManager.end()
                    }
                    syncWidget()
                }
            default:
                break
            }
        }
        .onAppear {
            XenZTheme.isAMOLED = (subscriptionService.settings.appearanceMode == .amoled)
            commandClient.setActiveSurface(selectedTab == .connect ? .dashboard : .otherTab)
            vpnManager.refreshGeoAssetFallbackBanner()
            previousVPNStatus = vpnManager.status
            HapticsManager.isEnabled = subscriptionService.settings.hapticFeedbackEnabled
            let managerRef = vpnManager
            commandClient.onAuthFailure = { [weak managerRef] in
                guard let managerRef else { return false }
                return await managerRef.resyncIPCSecretFromProfile()
            }
            commandClient.shouldAutoReconnect = (vpnManager.status == .connected)
            if vpnManager.status == .connected {
                commandClient.connect()
                startFailover()
                liveActivityManager.reconcileForeground(
                    isConnected: true,
                    serverName: currentServerName,
                    protocolTag: currentProtocolTag,
                    routingMode: subscriptionService.settings.routingMode,
                    connectedDate: vpnManager.connectedDate ?? Date(),
                    accentTheme: subscriptionService.settings.accentTheme,
                    enabled: subscriptionService.settings.liveActivityEnabled
                )
            } else {
                liveActivityManager.end()
            }
            if let activeID = subscriptionService.activeNodeID, recentNodeIDsRaw.isEmpty {
                recentNodeIDsRaw = RecentNodesStorage.record(nodeID: activeID, currentRaw: recentNodeIDsRaw)
            }
            syncWidget()
            consumePendingShareImportIfNeeded()
            if authManager.isLocked {
                promptUnlockIfNeeded()
            } else {
                offerOnboardingIfNeeded()
            }
        }
        .onDisappear {
            widgetSyncTask?.cancel()
        }
        .sheet(isPresented: $showPendingBackupRestore) {
            BackupRestoreSheet()
        }
        .fullScreenCover(isPresented: $showOnboarding) {
            OnboardingView()
        }
        .alert(
            "Unencrypted HTTP Subscription",
            isPresented: Binding(
                get: { subscriptionService.pendingInsecureImport != nil },
                set: { if !$0 { subscriptionService.pendingInsecureImport = nil } }
            )
        ) {
            Button("Cancel", role: .cancel) {
                subscriptionService.pendingInsecureImport = nil
            }
            Button("Proceed Over HTTP", role: .destructive) {
                guard let pending = subscriptionService.pendingInsecureImport else { return }
                subscriptionService.pendingInsecureImport = nil
                Task { @MainActor in
                    do {
                        try await subscriptionService.importUniversalInput(
                            pending.raw,
                            customName: nil,
                            source: pending.source,
                            allowInsecureHTTP: true
                        )
                        HapticsManager.connectSuccess()
                    } catch {
                        subscriptionService.showToast(error.localizedDescription)
                        HapticsManager.error()
                    }
                }
            }
        } message: {
            Text("This subscription uses cleartext http:// (\(subscriptionService.pendingInsecureImport?.url ?? "http://")), which could be intercepted or modified in transit. Continue anyway?")
        }
        .overlay(alignment: .top) {
            if let toast = subscriptionService.toastMessage {
                FloatingTopToastBanner(
                    message: toast,
                    accent: currentAccent,
                    isAMOLED: isAMOLED
                ) {
                    subscriptionService.toastMessage = nil
                }
                .padding(.top, 10)
                .padding(.horizontal, 16)
                .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .task(id: subscriptionService.toastMessage) {
            guard let activeToast = subscriptionService.toastMessage else { return }
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            guard !Task.isCancelled else { return }
            if subscriptionService.toastMessage == activeToast {
                subscriptionService.toastMessage = nil
            }
        }
        .animation(
            XenZTheme.animation(.spring(response: 0.35, dampingFraction: 0.8), reduceMotion: reduceMotion),
            value: subscriptionService.toastMessage
        )
        .animation(
            XenZTheme.animation(.easeInOut(duration: 0.2), reduceMotion: reduceMotion),
            value: authManager.isLocked
        )
    }

    private func handleQuickPowerToggle() {
        if vpnManager.isConnected || vpnManager.isTransitioning {
            HapticsManager.disconnect()
            vpnManager.disconnect()
            return
        }
        if let end = vpnManager.timedPauseEndDate, end > Date() {
            HapticsManager.connectTap()
            Task { await vpnManager.resumeFromTimedPauseNow() }
            return
        }
        if subscriptionService.activeNodesForConfig.isEmpty {
            HapticsManager.warning()
            selectedTab = .connect
            subscriptionService.showToast("Add or import a server first")
            return
        }
        if !vpnManager.hasInstalledProfile && !subscriptionService.settings.hasAcceptedVPNPrivacyConsent {
            selectedTab = .connect
            vpnManager.shouldPresentPrivacyConsent = true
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

    private func offerOnboardingIfNeeded() {
        guard !didOfferOnboardingThisLaunch,
              !authManager.isLocked,
              !showPendingBackupRestore,
              subscriptionService.pendingBackupImportData == nil,
              !subscriptionService.settings.hasCompletedOnboarding,
              subscriptionService.allNodes.isEmpty
        else {
            return
        }
        didOfferOnboardingThisLaunch = true
        showOnboarding = true
    }

    private func consumePendingShareImportIfNeeded() {
        guard !authManager.isLocked else { return }
        guard let pending = SharedContainerStore.shared.consumePendingShareImport() else { return }
        let sanitized = UniversalLinkResolver.sanitizeInput(pending.text)
        guard !sanitized.isEmpty else { return }
        Task { @MainActor in
            do {
                try await subscriptionService.importUniversalInput(sanitized, customName: nil, source: .shareExtension)
                HapticsManager.connectSuccess()
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let detectedURL):
                    subscriptionService.pendingInsecureImport = (raw: sanitized, url: detectedURL, source: .shareExtension)
                }
            } catch {
                subscriptionService.showToast(error.localizedDescription)
                HapticsManager.error()
            }
        }
    }

    private func pushLiveActivityMetadataIfConnected() {
        guard vpnManager.isConnected else { return }
        liveActivityManager.update(
            serverName: currentServerName,
            protocolTag: currentProtocolTag,
            routingMode: subscriptionService.settings.routingMode,
            connectedDate: vpnManager.connectedDate ?? Date(),
            downlinkBps: commandClient.telemetryStore.downlinkBps,
            uplinkBps: commandClient.telemetryStore.uplinkBps,
            isConnected: true,
            showLiveSpeeds: scenePhase == .active,
            accentTheme: subscriptionService.settings.accentTheme,
            enabled: subscriptionService.settings.liveActivityEnabled,
            force: true
        )
    }

    private func promptUnlockIfNeeded() {
        guard authManager.isLocked, !hasAutoPromptedLock else { return }
        hasAutoPromptedLock = true
        Task { await authManager.unlock() }
    }

    private var lockOverlay: some View {
        ZStack {
            XenZTheme.background.ignoresSafeArea()
            VStack(spacing: 18) {
                Image("AppLogo")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 72, height: 72)
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .shadow(color: currentAccent.opacity(0.35), radius: 14)

                Image(systemName: authManager.biometryIcon)
                    .font(.system(size: 36))
                    .foregroundStyle(currentAccent)

                Text("XenZVPN Locked")
                    .font(.title2.weight(.bold))
                    .foregroundStyle(XenZTheme.textPrimary)

                Text("Authenticate with \(authManager.biometryDisplayName) to continue.")
                    .font(.subheadline)
                    .foregroundStyle(XenZTheme.textSecondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)

                if let err = authManager.lastError {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.rose)
                        .padding(.horizontal, 24)
                        .multilineTextAlignment(.center)
                }

                Button {
                    Task { await authManager.unlock() }
                } label: {
                    Label("Unlock", systemImage: authManager.biometryIcon)
                        .font(.headline)
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 28)
                        .padding(.vertical, 12)
                        .background(currentAccent, in: Capsule())
                }
            }
        }
    }

    private func startFailover() {
        vpnManager.startFailoverMonitor(
            commandClient: commandClient,
            nodesProvider: { subscriptionService.activeNodesForConfig },
            activeNodeIDProvider: { subscriptionService.activeNodeID },
            settingsProvider: { subscriptionService.settings },
            onFailover: { newNodeID, oldName, newName in
                if let match = subscriptionService.activeNodesForConfig.first(where: { $0.id == newNodeID }) {
                    subscriptionService.selectNode(match)
                }
                HapticsManager.failoverAlert()
                subscriptionService.showToast("Failover: \(oldName) → \(newName)")
            }
        )
    }

    private func scheduleWidgetSync() {
        widgetSyncTask?.cancel()
        widgetSyncTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            guard !Task.isCancelled else { return }
            syncWidget()
            pushLiveActivityMetadataIfConnected()
        }
    }

    private func syncWidget() {
        vpnManager.syncWidgetStatus(
            activeServerName: currentServerName,
            activeProtocol: currentProtocolTag,
            routingMode: subscriptionService.settings.routingMode,
            quotaSummary: currentQuotaSummary,
            appearanceMode: subscriptionService.settings.appearanceMode,
            accentTheme: subscriptionService.settings.accentTheme,
            preserveExistingQuota: false
        )
    }
}

// MARK: - Floating Mini-Status Bar (Non-Connect Tabs)

private struct FloatingMiniStatusBar: View {
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @ObservedObject var telemetryStore: TunnelTelemetryStore
    let flag: String
    let serverName: String
    let coreEngine: ActiveCoreEngine
    let status: NEVPNStatus
    let isBusy: Bool
    let timedPauseEndDate: Date?
    let accent: Color
    let onTapBar: () -> Void
    let onTapPower: () -> Void

    private var isConnected: Bool { status == .connected }
    private var isTransitioning: Bool {
        status == .connecting || status == .reasserting || status == .disconnecting
    }
    private var isTimedPaused: Bool {
        guard let end = timedPauseEndDate else { return false }
        return end > Date()
    }

    private var stateColor: Color {
        if isConnected { return XenZTheme.emerald }
        if isTimedPaused || isTransitioning { return XenZTheme.amber }
        return accent
    }

    private var coreColor: Color {
        XenZTheme.coreBadgeColor(coreEngine)
    }

    var body: some View {
        let _ = isAMOLED
        HStack(spacing: 10) {
            Button(action: onTapBar) {
                HStack(spacing: 9) {
                    ZStack(alignment: .bottomTrailing) {
                        Text(flag)
                            .font(.title3)
                            .frame(width: 28, height: 28)
                        Circle()
                            .fill(stateColor)
                            .frame(width: 8, height: 8)
                            .overlay(Circle().stroke(XenZTheme.card, lineWidth: 1.5))
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 5) {
                            Text(serverName)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(XenZTheme.textPrimary)
                                .lineLimit(1)

                            Text(coreEngine.shortTag)
                                .font(.system(size: 8.5, weight: .bold, design: .monospaced))
                                .foregroundStyle(coreColor)
                                .padding(.horizontal, 4.5)
                                .padding(.vertical, 1.5)
                                .background(coreColor.opacity(0.15), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                        }

                        if isConnected {
                            let dlText = SubscriptionUserInfo.formatRate(telemetryStore.downlinkBps)
                            HStack(spacing: 4) {
                                Image(systemName: "arrow.down")
                                    .font(.system(size: 8.5, weight: .bold))
                                    .foregroundStyle(accent)
                                if #available(iOS 17.0, *) {
                                    Text(dlText)
                                        .font(.caption2.monospacedDigit().weight(.medium))
                                        .contentTransition(.numericText())
                                        .foregroundStyle(XenZTheme.textSecondary)
                                } else {
                                    Text(dlText)
                                        .font(.caption2.monospacedDigit().weight(.medium))
                                        .foregroundStyle(XenZTheme.textSecondary)
                                }
                            }
                        } else if isTimedPaused, let endDate = timedPauseEndDate {
                            Text("Paused • \(Text(timerInterval: Date()...max(Date(), endDate), countsDown: true, showsHours: false).monospacedDigit())")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(XenZTheme.amber)
                                .lineLimit(1)
                        } else if isTransitioning {
                            Text("Connecting…")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.amber)
                        } else {
                            Text("Disconnected • Tap to manage")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.textSecondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer(minLength: 0)
                }
                .frame(minHeight: 44)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(String(localized: "Return to Connect tab"))
            .accessibilityValue(serverName)

            Button(action: onTapPower) {
                ZStack {
                    Circle()
                        .fill(stateColor.opacity(isConnected ? 0.18 : 0.14))
                        .frame(width: 36, height: 36)
                        .overlay(Circle().stroke(stateColor.opacity(0.45), lineWidth: 1))
                    if isBusy || isTransitioning {
                        ProgressView()
                            .tint(stateColor)
                            .scaleEffect(0.75)
                    } else {
                        Image(systemName: isConnected ? "stop.fill" : (isTimedPaused ? "play.fill" : "power"))
                            .font(.system(size: isConnected ? 13 : 15, weight: .bold))
                            .foregroundStyle(stateColor)
                    }
                }
                .frame(width: 44, height: 44)
                .contentShape(Circle())
            }
            .buttonStyle(.plain)
            .disabled(isBusy)
            .accessibilityLabel(isConnected ? String(localized: "Disconnect VPN") : String(localized: "Connect VPN"))
        }
        .padding(.leading, 12)
        .padding(.trailing, 4)
        .padding(.vertical, 4)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: XenZTheme.cardRadius, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: XenZTheme.cardRadius, style: .continuous)
                .stroke(isConnected ? stateColor.opacity(0.35) : XenZTheme.cardBorder, lineWidth: 1)
        )
        .shadow(color: Color.black.opacity(0.18), radius: 10, x: 0, y: 4)
    }
}

// MARK: - Non-Blocking 2.5s Top Toast Banner

private struct FloatingTopToastBanner: View {
    let message: String
    let accent: Color
    let isAMOLED: Bool
    let onDismiss: () -> Void

    var body: some View {
        Button(action: onDismiss) {
            HStack(spacing: 8) {
                Image(systemName: "info.circle.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(accent)
                Text(message)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .lineLimit(2)
                    .multilineTextAlignment(.leading)
                    .xenZLineSpacing(compact: true)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .background {
                if isAMOLED {
                    Capsule().fill(XenZTheme.card)
                } else {
                    Capsule().fill(.ultraThinMaterial)
                }
            }
            .overlay(Capsule().stroke(accent.opacity(0.5), lineWidth: 1))
            .shadow(color: Color.black.opacity(0.22), radius: 12, x: 0, y: 4)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(message)
        .accessibilityHint(String(localized: "Tap to dismiss"))
    }
}
