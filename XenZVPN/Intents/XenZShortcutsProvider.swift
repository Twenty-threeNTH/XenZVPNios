import AppIntents

struct XenZShortcutsProvider: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: ToggleVPNIntent(),
            phrases: [
                "Toggle \(.applicationName)",
                "Switch \(.applicationName)",
            ],
            shortTitle: "Toggle VPN",
            systemImageName: "bolt.shield.fill"
        )
        AppShortcut(
            intent: ConnectVPNIntent(),
            phrases: [
                "Connect \(.applicationName)",
                "Turn on \(.applicationName)",
            ],
            shortTitle: "Connect VPN",
            systemImageName: "shield.checkered"
        )
        AppShortcut(
            intent: DisconnectVPNIntent(),
            phrases: [
                "Disconnect \(.applicationName)",
                "Turn off \(.applicationName)",
            ],
            shortTitle: "Disconnect VPN",
            systemImageName: "shield.slash"
        )
        AppShortcut(
            intent: RestartVPNIntent(),
            phrases: [
                "Restart \(.applicationName)",
            ],
            shortTitle: "Restart VPN",
            systemImageName: "arrow.clockwise.circle"
        )
        AppShortcut(
            intent: SetRoutingModeIntent(),
            phrases: [
                "Set \(.applicationName) mode",
            ],
            shortTitle: "Routing Mode",
            systemImageName: "point.3.connected.trianglepath.dotted"
        )
    }
}
