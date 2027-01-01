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
            intent: PauseVPNIntent(),
            phrases: [
                "Pause \(.applicationName)",
                "Snooze \(.applicationName)",
            ],
            shortTitle: "Pause VPN",
            systemImageName: "pause.circle.fill"
        )
        AppShortcut(
            intent: CycleRoutingModeIntent(),
            phrases: [
                "Cycle \(.applicationName) routing mode",
                "Next \(.applicationName) mode",
            ],
            shortTitle: "Cycle Mode",
            systemImageName: "arrow.triangle.2.circlepath.circle"
        )
        AppShortcut(
            intent: SelectFastestNodeIntent(),
            phrases: [
                "Select fastest \(.applicationName) server",
                "Use fastest node in \(.applicationName)",
            ],
            shortTitle: "Fastest Node",
            systemImageName: "hare.fill"
        )
        AppShortcut(
            intent: SwitchCoreEngineIntent(),
            phrases: [
                "Switch \(.applicationName) core engine",
                "Change \(.applicationName) engine",
            ],
            shortTitle: "Switch Core",
            systemImageName: "cpu.fill"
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
            intent: PanicWipeIntent(),
            phrases: [
                "Panic wipe \(.applicationName)",
                "Emergency stop \(.applicationName)",
            ],
            shortTitle: "Panic Wipe",
            systemImageName: "exclamationmark.shield.fill"
        )
    }
}
