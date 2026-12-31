import NetworkExtension
import SwiftUI
import UIKit
import XenZCore

private enum RootTab: Hashable {
    case connect
    case subscriptions
    case logs
    case settings
}

struct RootTabView: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var authManager: BiometricAuthManager
    @EnvironmentObject private var liveActivityManager: LiveActivityManager

    @State private var selectedTab: RootTab = .connect
    @State private var hasAutoPromptedLock = false
    @State private var showPendingBackupRestore = false
    @State private var showOnboarding = false
    @State private var didOfferOnboardingThisLaunch = false
    @State private var previousVPNStatus: NEVPNStatus = .disconnected
    @State private var lastAutoSelectedNodeTag = ""

    private var currentAccent: Color {
        XenZTheme.accentColor(for: subscriptionService.settings.accentTheme)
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
        return subscriptionService.activeNode?.displayName ?? "No Server Selected"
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

    var body: some View {
        ZStack {
            TabView(selection: $selectedTab) {
                DashboardView()
                    .tabItem {
                        Label("Connect", systemImage: "bolt.shield.fill")
                    }
                    .tag(RootTab.connect)

                SubscriptionsView()
                    .tabItem {
                        Label("Subscriptions", systemImage: "rectangle.stack.fill")
                    }
                    .tag(RootTab.subscriptions)

                LogsView()
                    .tabItem {
                        Label("Logs", systemImage: "terminal.fill")
                    }
                    .tag(RootTab.logs)

                SettingsView()
                    .tabItem {
                        Label("Settings", systemImage: "slider.horizontal.3")
                    }
                    .tag(RootTab.settings)
            }
            .tint(currentAccent)
            .onChange(of: selectedTab) { _ in
                UIApplication.shared.sendAction(
                    #selector(UIResponder.resignFirstResponder),
                    to: nil,
                    from: nil,
                    for: nil
                )
            }

            if authManager.isLocked {
                lockOverlay
                    .transition(.opacity)
                    .zIndex(10)
            }
        }
        .environment(\.xenZAccent, currentAccent)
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
        .onReceive(commandClient.telemetryStore.$telemetry) { telemetry in
            guard vpnManager.isConnected else { return }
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
        .onChange(of: subscriptionService.activeNodeID) { _ in
            syncWidget()
            pushLiveActivityMetadataIfConnected()
        }
        .onChange(of: subscriptionService.activeSubscriptionID) { _ in
            syncWidget()
            pushLiveActivityMetadataIfConnected()
        }
        .onChange(of: subscriptionService.dataRevision) { _ in
            syncWidget()
            pushLiveActivityMetadataIfConnected()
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
        .onChange(of: subscriptionService.settings.appearanceMode) { _ in
            syncWidget()
        }
        .onChange(of: commandClient.autoSelectedNodeTag) { newTag in
            syncWidget()
            pushLiveActivityMetadataIfConnected()
            let trimmed = newTag.trimmingCharacters(in: .whitespacesAndNewlines)
            guard trimmed != lastAutoSelectedNodeTag else { return }
            lastAutoSelectedNodeTag = trimmed
            guard !trimmed.isEmpty,
                  vpnManager.status == .connected,
                  subscriptionService.settings.autoSelectFastest
            else {
                return
            }
            vpnManager.onAutoSelectedNodeChanged()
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
                authManager.lockIfNeeded(appLockEnabled: subscriptionService.settings.appLockEnabled)
            case .active:
                promptUnlockIfNeeded()
                consumePendingShareImportIfNeeded()
                Task { @MainActor in
                    await vpnManager.refreshStatus()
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
            previousVPNStatus = vpnManager.status
            lastAutoSelectedNodeTag = commandClient.autoSelectedNodeTag.trimmingCharacters(in: .whitespacesAndNewlines)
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
            syncWidget()
            consumePendingShareImportIfNeeded()
            if authManager.isLocked {
                promptUnlockIfNeeded()
            } else {
                offerOnboardingIfNeeded()
            }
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
                Text(toast)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(.ultraThinMaterial, in: Capsule())
                    .overlay(Capsule().stroke(currentAccent.opacity(0.45), lineWidth: 1))
                    .shadow(radius: 10)
                    .padding(.top, 12)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(.spring(response: 0.35, dampingFraction: 0.8), value: subscriptionService.toastMessage)
        .animation(.easeInOut(duration: 0.2), value: authManager.isLocked)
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
                    .foregroundStyle(.secondary)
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
                HapticsManager.nodeSwitched()
                subscriptionService.showToast("Failover: \(oldName) → \(newName)")
            }
        )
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
