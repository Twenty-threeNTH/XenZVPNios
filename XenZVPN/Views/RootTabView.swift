import NetworkExtension
import SwiftUI
import XenZCore

struct RootTabView: View {
    @Environment(\.scenePhase) private var scenePhase
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient

    var body: some View {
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
        .onChange(of: vpnManager.status) { newStatus in
            if newStatus == .connected {
                commandClient.connect()
            } else if newStatus == .disconnected || newStatus == .invalid {
                commandClient.disconnect()
            }
        }
        .onChange(of: scenePhase) { newPhase in
            switch newPhase {
            case .background:
                commandClient.pauseForBackground()
            case .active:
                commandClient.resumeFromBackground(vpnConnected: vpnManager.isConnected)
            default:
                break
            }
        }
        .onAppear {
            if vpnManager.status == .connected {
                commandClient.connect()
            }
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
