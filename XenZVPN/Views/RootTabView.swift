import NetworkExtension
import SwiftUI
import XenZCore

struct RootTabView: View {
    @Environment(\.scenePhase) private var scenePhase
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var authManager: BiometricAuthManager
    @EnvironmentObject private var liveActivityManager: LiveActivityManager

    @State private var hasAutoPromptedLock = false
    @State private var showPendingBackupRestore = false

    private var currentServerName: String {
        if subscriptionService.settings.autoSelectFastest {
            if !commandClient.autoSelectedNodeTag.isEmpty {
                return "Auto → \(commandClient.autoSelectedNodeTag)"
            }
            return "Auto (Fastest)"
        }
        return subscriptionService.activeNode?.name ?? "XenZVPN"
    }

    private var currentProtocolTag: String {
        if subscriptionService.settings.autoSelectFastest {
            return "AUTO"
        }
        return subscriptionService.activeNode?.protocol.shortTag ?? ""
    }

    private var currentQuotaSummary: String? {
        guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
        if info.total > 0 {
            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
        }
        return SubscriptionUserInfo.formatBytes(info.usedBytes)
    }

    var body: some View {
        ZStack {
            TabView {
                DashboardView()
                    .tabItem {
                        Label("Connect", systemImage: "bolt.shield.fill")
                    }

                SubscriptionsView()
                    .tabItem {
                        Label("Subscriptions", systemImage: "rectangle.stack.fill")
                    }

                LogsView()
                    .tabItem {
                        Label("Logs", systemImage: "terminal.fill")
                    }

                SettingsView()
                    .tabItem {
                        Label("Settings", systemImage: "slider.horizontal.3")
                    }
            }
            .tint(Color("AccentColor"))

            if authManager.isLocked {
                lockOverlay
                    .transition(.opacity)
                    .zIndex(10)
            }
        }
        .onChange(of: vpnManager.status) { newStatus in
            commandClient.shouldAutoReconnect = (newStatus == .connected)
            if newStatus == .connected {
                commandClient.connect()
                startFailover()
                vpnManager.scheduleAutoVerifyIP(
                    enabled: subscriptionService.settings.autoVerifyIP,
                    delayMs: 800
                )
                liveActivityManager.start(
                    serverName: currentServerName,
                    protocolTag: currentProtocolTag,
                    routingMode: subscriptionService.settings.routingMode,
                    connectedDate: vpnManager.connectedDate ?? Date(),
                    enabled: subscriptionService.settings.liveActivityEnabled
                )
            } else if newStatus == .disconnected || newStatus == .invalid {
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
                routingMode: subscriptionService.settings.routingMode,
                downlinkBps: telemetry.downlinkBps,
                uplinkBps: telemetry.uplinkBps,
                isConnected: true,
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
                    enabled: true
                )
            } else {
                liveActivityManager.end()
            }
        }
        .onChange(of: subscriptionService.activeNodeID) { _ in syncWidget() }
        .onChange(of: subscriptionService.settings.routingMode) { _ in syncWidget() }
        .onChange(of: subscriptionService.settings.autoSelectFastest) { _ in syncWidget() }
        .onChange(of: commandClient.autoSelectedNodeTag) { newTag in
            syncWidget()
            if vpnManager.isConnected && !newTag.isEmpty {
                vpnManager.scheduleAutoVerifyIP(
                    enabled: subscriptionService.settings.autoVerifyIP,
                    delayMs: 800
                )
            }
        }
        .onChange(of: authManager.isLocked) { locked in
            if locked {
                hasAutoPromptedLock = false
                if scenePhase == .active {
                    promptUnlockIfNeeded()
                }
            } else if subscriptionService.pendingBackupImportData != nil {
                showPendingBackupRestore = true
            }
        }
        .onChange(of: subscriptionService.pendingBackupImportData) { incoming in
            if incoming != nil && !authManager.isLocked {
                showPendingBackupRestore = true
            }
        }
        .onChange(of: scenePhase) { newPhase in
            switch newPhase {
            case .background:
                commandClient.pauseForBackground()
                hasAutoPromptedLock = false
                authManager.lockIfNeeded(appLockEnabled: subscriptionService.settings.appLockEnabled)
            case .active:
                promptUnlockIfNeeded()
                Task { @MainActor in
                    await vpnManager.refreshStatus()
                    commandClient.shouldAutoReconnect = vpnManager.isConnected
                    if vpnManager.isConnected {
                        commandClient.reconnect()
                        if vpnManager.ipInfo == nil {
                            vpnManager.scheduleAutoVerifyIP(
                                enabled: subscriptionService.settings.autoVerifyIP,
                                delayMs: 800
                            )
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
            commandClient.shouldAutoReconnect = (vpnManager.status == .connected)
            if vpnManager.status == .connected {
                commandClient.connect()
                startFailover()
                if vpnManager.ipInfo == nil {
                    vpnManager.scheduleAutoVerifyIP(
                        enabled: subscriptionService.settings.autoVerifyIP,
                        delayMs: 800
                    )
                }
                liveActivityManager.start(
                    serverName: currentServerName,
                    protocolTag: currentProtocolTag,
                    routingMode: subscriptionService.settings.routingMode,
                    connectedDate: vpnManager.connectedDate ?? Date(),
                    enabled: subscriptionService.settings.liveActivityEnabled
                )
            } else {
                liveActivityManager.end()
            }
            syncWidget()
            if authManager.isLocked {
                promptUnlockIfNeeded()
            }
        }
        .sheet(isPresented: $showPendingBackupRestore) {
            BackupRestoreSheet()
        }
        .overlay(alignment: .top) {
            if let toast = subscriptionService.toastMessage {
                Text(toast)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.white)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(.ultraThinMaterial, in: Capsule())
                    .overlay(Capsule().stroke(Color.cyan.opacity(0.45), lineWidth: 1))
                    .shadow(radius: 10)
                    .padding(.top, 12)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(.spring(response: 0.35, dampingFraction: 0.8), value: subscriptionService.toastMessage)
        .animation(.easeInOut(duration: 0.2), value: authManager.isLocked)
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
                Image(systemName: authManager.biometryIcon)
                    .font(.system(size: 54))
                    .foregroundStyle(XenZTheme.cyan)
                Text("XenZVPN Locked")
                    .font(.title2.weight(.bold))
                    .foregroundStyle(.white)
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
                        .foregroundStyle(.black)
                        .padding(.horizontal, 28)
                        .padding(.vertical, 12)
                        .background(XenZTheme.cyan, in: Capsule())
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
                subscriptionService.showToast("Failover: \(oldName) → \(newName)")
            }
        )
    }

    private func syncWidget() {
        vpnManager.syncWidgetStatus(
            activeServerName: currentServerName,
            activeProtocol: currentProtocolTag,
            routingMode: subscriptionService.settings.routingMode,
            quotaSummary: currentQuotaSummary
        )
    }
}

enum XenZTheme {
    static let background = Color(red: 0.043, green: 0.067, blue: 0.125)
    static let card = Color(red: 0.075, green: 0.114, blue: 0.196)
    static let cardBorder = Color(red: 0.16, green: 0.27, blue: 0.42).opacity(0.6)
    static let cyan = Color(red: 0.145, green: 0.788, blue: 0.973)
    static let emerald = Color(red: 0.16, green: 0.86, blue: 0.59)
    static let amber = Color(red: 0.98, green: 0.74, blue: 0.22)
    static let rose = Color(red: 0.96, green: 0.33, blue: 0.44)
}
