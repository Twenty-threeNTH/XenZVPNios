import BackgroundTasks
@preconcurrency import LibXray
import SwiftUI
import UIKit
import XenZCore

@main
struct XenZVPNApp: App {
    @Environment(\.scenePhase) private var scenePhase

    @StateObject private var subscriptionService = SubscriptionService()
    @StateObject private var vpnManager = VPNConnectionManager()
    @StateObject private var commandClient = TunnelCommandClient()
    @StateObject private var storeKitManager = StoreKitManager()
    @StateObject private var authManager = BiometricAuthManager()
    @StateObject private var liveActivityManager = LiveActivityManager()
    @StateObject private var iCloudSyncService = ICloudSyncService()
    @State private var pendingDeepLinkURL: URL?

    private static var backgroundRefreshIdentifier: String {
        let bundleID = Bundle.main.bundleIdentifier ?? SharedContainerStore.shared.baseBundleIdentifier
        return "\(bundleID).refresh"
    }

    init() {
        let store = SharedContainerStore.shared
        store.ensureDirectories()
        _ = store.migrateSecretsToKeychainIfNeeded()
        MetricKitDiagnosticsService.shared.start()
        let setupOptions = LibXraySetupOptions()
        setupOptions.basePath = store.baseDirectory.path
        setupOptions.workingPath = store.workingDirectory.path
        setupOptions.tempPath = store.tempDirectory.path
        setupOptions.assetPath = store.workingDirectory.path
        setupOptions.logMaxLines = 350
        setupOptions.memoryLimitMB = 28
        setupOptions.gcPercent = 25
        setupOptions.crashReportSource = "app"
        if store.usesLoopbackIPC {
            setupOptions.ipcSocketPath = ""
            setupOptions.ipcListenPort = SharedContainerStore.loopbackCommandPort
        } else {
            setupOptions.ipcSocketPath = store.commandSocketURL.path
            setupOptions.ipcListenPort = 0
        }
        // Always enforce Bearer IPC secret on BOTH Unix domain socket and loopback TCP (Section 4.12).
        setupOptions.ipcSecret = store.loadOrCreateIPCSecret()

        var setupError: NSError?
        _ = LibXraySetup(setupOptions, &setupError)
        SubscriptionAlertService.shared.configureForegroundPresentation()
    }

    private var resolvedLocale: Locale {
        if let id = subscriptionService.settings.appLanguage.localeIdentifier {
            return Locale(identifier: id)
        }
        return Locale.autoupdatingCurrent
    }

    private var shouldShowPrivacyShield: Bool {
        let lockConfigured = subscriptionService.settings.appLockEnabled
            || subscriptionService.settings.lockSecretsOnly
        return lockConfigured && !authManager.isLocked && (scenePhase == .inactive || scenePhase == .background)
    }

    var body: some Scene {
        let accentColor = XenZTheme.accentColor(for: subscriptionService.settings.accentTheme)
        WindowGroup {
            ZStack {
                RootTabView()
                    .environmentObject(subscriptionService)
                    .environmentObject(vpnManager)
                    .environmentObject(commandClient)
                    .environmentObject(storeKitManager)
                    .environmentObject(authManager)
                    .environmentObject(liveActivityManager)
                    .environmentObject(iCloudSyncService)

                if shouldShowPrivacyShield {
                    privacyShieldOverlay(accent: accentColor)
                        .transition(.opacity)
                        .zIndex(100)
                }
            }
            .tint(accentColor)
            .environment(\.xenZAccent, accentColor)
            .environment(\.locale, resolvedLocale)
            .preferredColorScheme(XenZTheme.preferredColorScheme(for: subscriptionService.settings.appearanceMode))
            .onOpenURL { url in
                Task {
                    await handleIncomingURL(url)
                }
            }
            .onChange(of: authManager.isLocked) { locked in
                guard !locked else { return }
                Task {
                    await drainDeferredImportsAndLinks()
                }
            }
            .onChange(of: scenePhase) { newPhase in
                switch newPhase {
                case .inactive:
                    authManager.noteInactive()
                case .active:
                    vpnManager.refreshCrashLoopState()
                    MetricKitDiagnosticsService.shared.refreshCounts()
                    authManager.lockIfInactiveTooLong(
                        appLockEnabled: subscriptionService.settings.appLockEnabled,
                        timeout: subscriptionService.settings.appLockTimeout
                    )
                    if !authManager.isLocked {
                        Task {
                            await drainDeferredImportsAndLinks()
                        }
                    }
                case .background:
                    subscriptionService.flushPendingSave()
                    ClipboardPrivacyHelper.clearSensitiveOnBackgroundIfNeeded(
                        appLockEnabled: subscriptionService.settings.appLockEnabled
                    )
                    authManager.lockIfNeeded(
                        appLockEnabled: subscriptionService.settings.appLockEnabled,
                        timeout: subscriptionService.settings.appLockTimeout
                    )
                    scheduleNextBackgroundRefresh()
                default:
                    break
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)) { _ in
                if subscriptionService.settings.screenshotRedactionEnabled {
                    subscriptionService.showToast("Screenshot detected — sensitive hosts, keys, and Exit IP are redacted.")
                }
            }
            .task {
                let manager = vpnManager
                commandClient.onAuthFailure = { [weak manager] in
                    guard let manager else { return false }
                    return await manager.resyncIPCSecretFromProfile()
                }
                authManager.lockIfNeeded(
                    appLockEnabled: subscriptionService.settings.appLockEnabled,
                    timeout: subscriptionService.settings.appLockTimeout
                )
                if subscriptionService.settings.usageAlertsEnabled {
                    _ = await SubscriptionAlertService.shared.requestPermissionIfNeeded()
                }
                if subscriptionService.settings.autoUpdateOnLaunch {
                    await subscriptionService.refreshAllSubscriptions(onlyDue: true)
                }
                await SubscriptionAlertService.shared.evaluateAlerts(
                    subscriptions: subscriptionService.subscriptions,
                    enabled: subscriptionService.settings.usageAlertsEnabled
                )
                scheduleNextBackgroundRefresh()
            }
        }
        .backgroundTask(.appRefresh(Self.backgroundRefreshIdentifier)) {
            await performBackgroundRefresh()
        }
    }

    private func privacyShieldOverlay(accent: Color) -> some View {
        ZStack {
            XenZTheme.background.ignoresSafeArea()
            Rectangle()
                .fill(.ultraThinMaterial)
                .ignoresSafeArea()
            VStack(spacing: 16) {
                Image("AppLogo")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 84, height: 84)
                    .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                    .shadow(color: accent.opacity(0.35), radius: 16)

                Text("XenZVPN Protected")
                    .font(.title3.weight(.bold))
                    .foregroundStyle(XenZTheme.textPrimary)

                Text("Privacy shield active")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("XenZVPN Privacy Shield Active")
    }

    // MARK: - Background App Refresh (Section 2.6)

    @MainActor
    private func scheduleNextBackgroundRefresh() {
        let remoteSubs = subscriptionService.subscriptions.filter(\.isRemote)
        let minIntervalHours = remoteSubs
            .compactMap(\.autoUpdateIntervalHours)
            .filter { $0 > 0 }
            .min() ?? 6
        let clampedSeconds = TimeInterval(max(1, minIntervalHours) * 3600)

        let request = BGAppRefreshTaskRequest(identifier: Self.backgroundRefreshIdentifier)
        request.earliestBeginDate = Date(timeIntervalSinceNow: clampedSeconds)
        try? BGTaskScheduler.shared.submit(request)
    }

    @MainActor
    private func performBackgroundRefresh() async {
        scheduleNextBackgroundRefresh()
        guard !Task.isCancelled else { return }
        await subscriptionService.refreshAllSubscriptions(onlyDue: true)
        guard !Task.isCancelled else { return }
        await subscriptionService.downloadGeoAssetsIfDue(maxAgeDays: 7)
        guard !Task.isCancelled else { return }
        await SubscriptionAlertService.shared.evaluateAlerts(
            subscriptions: subscriptionService.subscriptions,
            enabled: subscriptionService.settings.usageAlertsEnabled
        )
    }

    // MARK: - Share Extension & Deep-Link Handling (Section 2.13)

    @MainActor
    private func drainDeferredImportsAndLinks() async {
        guard !authManager.isLocked else { return }
        if let deferred = pendingDeepLinkURL {
            pendingDeepLinkURL = nil
            await handleIncomingURL(deferred)
        }
    }

    @MainActor
    private func handleIncomingURL(_ url: URL) async {
        if authManager.isLocked {
            pendingDeepLinkURL = url
            return
        }

        if url.scheme?.lowercased() == "xenzvpn" {
            let action = (url.host ?? url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))).lowercased()
            switch action {
            case "import-pending":
                subscriptionService.pendingShareImportTrigger += 1
                return
            case "toggle":
                if !vpnManager.hasInstalledProfile {
                    await vpnManager.loadManager()
                }
                if vpnManager.isConnected || vpnManager.isTransitioning {
                    vpnManager.disconnect()
                } else if !vpnManager.hasInstalledProfile && !subscriptionService.settings.hasAcceptedVPNPrivacyConsent {
                    vpnManager.shouldPresentPrivacyConsent = true
                    subscriptionService.showToast("Review and accept the VPN privacy notice to connect.")
                } else {
                    await vpnManager.connect(
                        nodes: subscriptionService.activeNodesForConfig,
                        activeNodeID: subscriptionService.activeNodeID,
                        activeSubscription: subscriptionService.activeSubscription,
                        settings: subscriptionService.settings
                    )
                }
                return
            case "connect":
                if !vpnManager.hasInstalledProfile {
                    await vpnManager.loadManager()
                }
                if !vpnManager.hasInstalledProfile && !subscriptionService.settings.hasAcceptedVPNPrivacyConsent {
                    vpnManager.shouldPresentPrivacyConsent = true
                    subscriptionService.showToast("Review and accept the VPN privacy notice to connect.")
                    return
                }
                await vpnManager.connect(
                    nodes: subscriptionService.activeNodesForConfig,
                    activeNodeID: subscriptionService.activeNodeID,
                    activeSubscription: subscriptionService.activeSubscription,
                    settings: subscriptionService.settings
                )
                return
            case "disconnect":
                vpnManager.disconnect()
                return
            case "restart":
                if !vpnManager.hasInstalledProfile {
                    await vpnManager.loadManager()
                }
                if !vpnManager.hasInstalledProfile && !subscriptionService.settings.hasAcceptedVPNPrivacyConsent {
                    vpnManager.shouldPresentPrivacyConsent = true
                    subscriptionService.showToast("Review and accept the VPN privacy notice to connect.")
                    return
                }
                await vpnManager.restartTunnel(
                    nodes: subscriptionService.activeNodesForConfig,
                    activeNodeID: subscriptionService.activeNodeID,
                    activeSubscription: subscriptionService.activeSubscription,
                    settings: subscriptionService.settings
                )
                return
            default:
                break
            }
        }
        if url.isFileURL {
            let maxBytes = 20 * 1024 * 1024
            let backupData: Data? = await Task.detached(priority: .userInitiated) {
                let accessed = url.startAccessingSecurityScopedResource()
                defer {
                    if accessed { url.stopAccessingSecurityScopedResource() }
                }
                if let fileSize = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, fileSize > maxBytes {
                    return nil
                }
                let isBackupExt = url.pathExtension.lowercased() == "xenzbackup"
                guard let data = try? Data(contentsOf: url), data.count <= maxBytes else {
                    return nil
                }
                if isBackupExt {
                    return data
                }
                let leading = data.prefix(64).drop(while: { $0 == 0x20 || $0 == 0x09 || $0 == 0x0A || $0 == 0x0D })
                guard leading.first == UInt8(ascii: "{") else {
                    return nil
                }
                let dec = JSONDecoder()
                dec.dateDecodingStrategy = .iso8601
                let isBackupJSON = (try? dec.decode(EncryptedBackupEnvelope.self, from: data)) != nil
                return isBackupJSON ? data : nil
            }.value
            if let backupData {
                subscriptionService.pendingBackupImportData = backupData
                return
            }
            do {
                try await subscriptionService.importFromFileAsync(url: url)
            } catch {
                subscriptionService.showToast("Import failed: \(error.localizedDescription)")
            }
            return
        }

        let sanitized = UniversalLinkResolver.sanitizeInput(url.absoluteString)
        guard !sanitized.isEmpty else { return }
        do {
            try await subscriptionService.importUniversalInput(sanitized, source: .deepLink)
        } catch let secErr as SubscriptionSecurityError {
            switch secErr {
            case .insecureCleartextHTTP(let detectedURL):
                subscriptionService.pendingInsecureImport = (raw: sanitized, url: detectedURL, source: .deepLink)
            }
        } catch {
            subscriptionService.showToast(error.localizedDescription)
        }
    }
}
