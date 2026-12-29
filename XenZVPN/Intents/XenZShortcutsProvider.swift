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
            intent: SwitchRoutingModeIntent(),
            phrases: [
                "Switch \(.applicationName) routing mode",
                "Set \(.applicationName) mode",
            ],
            shortTitle: "Routing Mode",
            systemImageName: "point.3.connected.trianglepath.dotted"
        )
        AppShortcut(
            intent: SelectServerByCountryIntent(),
            phrases: [
                "Select \(.applicationName) server by country",
                "Switch \(.applicationName) server location",
            ],
            shortTitle: "Select Country",
            systemImageName: "globe.asia.australia.fill"
        )
        AppShortcut(
            intent: ToggleAdBlockIntent(),
            phrases: [
                "Toggle \(.applicationName) ad block",
                "Switch \(.applicationName) ad blocker",
            ],
            shortTitle: "Toggle Ad Block",
            systemImageName: "hand.raised.shield.fill"
        )
        AppShortcut(
            intent: RunLatencyTestIntent(),
            phrases: [
                "Run \(.applicationName) latency test",
                "Ping \(.applicationName) server",
            ],
            shortTitle: "Latency Test",
            systemImageName: "gauge.with.dots.needle.67percent"
        )
    }
}
