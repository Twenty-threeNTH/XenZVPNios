import Libbox
import SwiftUI
import XenZCore

@main
struct XenZVPNApp: App {
    @StateObject private var subscriptionService = SubscriptionService()
    @StateObject private var vpnManager = VPNConnectionManager()
    @StateObject private var commandClient = TunnelCommandClient()
    @StateObject private var storeKitManager = StoreKitManager()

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
        if store.usesLoopbackIPC {
            setupOptions.commandServerListenPort = SharedContainerStore.loopbackCommandPort
            setupOptions.commandServerSecret = SharedContainerStore.loopbackCommandSecret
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
                .preferredColorScheme(.dark)
                .onOpenURL { url in
                    Task {
                        await subscriptionService.handleDeepLink(url)
                    }
                }
                .task {
                    if subscriptionService.settings.autoUpdateOnLaunch {
                        await subscriptionService.refreshAllSubscriptions(onlyDue: true)
                    }
                }
        }
    }
}
