import Libbox
import SwiftUI
import XenZCore

@main
struct XenZVPNApp: App {
    @StateObject private var subscriptionService = SubscriptionService()
    @StateObject private var vpnManager = VPNConnectionManager()
    @StateObject private var commandClient = TunnelCommandClient()
    @StateObject private var storeKitManager = StoreKitManager()
    @StateObject private var authManager = BiometricAuthManager()
    @StateObject private var liveActivityManager = LiveActivityManager()

    init() {
        let store = SharedContainerStore.shared
        store.ensureDirectories()
        let setupOptions = LibboxSetupOptions()
        setupOptions.basePath = store.baseDirectory.path
        setupOptions.workingPath = store.workingDirectory.path
        setupOptions.tempPath = store.tempDirectory.path
        setupOptions.logMaxLines = 1000
        setupOptions.crashReportSource = "app"
        setupOptions.debug = false
        setupOptions.appVersion = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "11"
        setupOptions.appMarketingVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.4.2"
        setupOptions.platformMetadata = DeviceHardwareInfo.platformMetadataJSON()
        if store.usesLoopbackIPC {
            setupOptions.commandServerListenPort = SharedContainerStore.loopbackCommandPort
            setupOptions.commandServerSecret = store.loadOrCreateIPCSecret()
        }
        var setupError: NSError?
        LibboxSetup(setupOptions, &setupError)
    }

    var body: some Scene {
        WindowGroup {
            RootTabView()
                .environmentObject(subscriptionService)
                .environmentObject(vpnManager)
                .environmentObject(commandClient)
                .environmentObject(storeKitManager)
                .environmentObject(authManager)
                .environmentObject(liveActivityManager)
                .preferredColorScheme(.dark)
                .onOpenURL { url in
                    Task {
                        await handleIncomingURL(url)
                    }
                }
                .task {
                    authManager.lockIfNeeded(appLockEnabled: subscriptionService.settings.appLockEnabled)
                    if subscriptionService.settings.autoUpdateOnLaunch {
                        await subscriptionService.refreshAllSubscriptions(onlyDue: true)
                    }
                    await SubscriptionAlertService.shared.evaluateAlerts(
                        subscriptions: subscriptionService.subscriptions,
                        enabled: subscriptionService.settings.usageAlertsEnabled
                    )
                }
        }
    }

    @MainActor
    private func handleIncomingURL(_ url: URL) async {
        if url.scheme?.lowercased() == "xenzvpn" {
            let action = (url.host ?? url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))).lowercased()
            switch action {
            case "toggle":
                if vpnManager.isConnected || vpnManager.isTransitioning {
                    vpnManager.disconnect()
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
            let accessed = url.startAccessingSecurityScopedResource()
            defer {
                if accessed { url.stopAccessingSecurityScopedResource() }
            }
            if let data = try? Data(contentsOf: url), data.count <= 20 * 1024 * 1024 {
                let isBackupExt = url.pathExtension.lowercased() == "xenzbackup"
                let dec = JSONDecoder()
                dec.dateDecodingStrategy = .iso8601
                let isBackupJSON = (try? dec.decode(EncryptedBackupEnvelope.self, from: data)) != nil
                if isBackupExt || isBackupJSON {
                    subscriptionService.pendingBackupImportData = data
                    return
                }
            }
        }
        await subscriptionService.handleDeepLink(url)
    }
}
