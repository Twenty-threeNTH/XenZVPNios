import SwiftUI
import XenZCore

// MARK: - Shared Settings Coordination & Helpers

@MainActor
final class SettingsApplyCoordinator: ObservableObject {
    @Published private(set) var isApplyingChanges = false

    private var lastAppliedRemoteDNS = ""
    private var lastAppliedDirectDNS = ""
    private var lastAppliedFakeIP = false
    private var lastAppliedAdBlockEnabled = false
    private var lastAppliedDNSPreset: DNSPreset = .cloudflare

    func snapshotIfNeeded(from settings: VPNSettings) {
        if lastAppliedRemoteDNS.isEmpty {
            snapshot(from: settings)
        }
    }

    func snapshot(from settings: VPNSettings) {
        lastAppliedRemoteDNS = settings.remoteDNS
        lastAppliedDirectDNS = settings.directDNS
        lastAppliedFakeIP = settings.enableFakeIP
        lastAppliedAdBlockEnabled = settings.adBlockEnabled
        lastAppliedDNSPreset = settings.dnsPreset
    }

    func hasUnsyncedDNSSettings(for settings: VPNSettings) -> Bool {
        settings.remoteDNS != lastAppliedRemoteDNS ||
            settings.directDNS != lastAppliedDirectDNS ||
            settings.enableFakeIP != lastAppliedFakeIP ||
            settings.adBlockEnabled != lastAppliedAdBlockEnabled ||
            settings.dnsPreset != lastAppliedDNSPreset
    }

    func applyChangesToActiveTunnel(
        subscriptionService: SubscriptionService,
        vpnManager: VPNConnectionManager
    ) {
        guard !isApplyingChanges else { return }
        isApplyingChanges = true
        HapticsManager.selection()
        let settings = subscriptionService.settings
        let dnsChanged = hasUnsyncedDNSSettings(for: settings)

        Task {
            defer { isApplyingChanges = false }
            _ = await vpnManager.updateOnDemand(settings: settings)
            let ok = await vpnManager.hotReload(
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: settings
            )
            if ok && dnsChanged {
                _ = await vpnManager.flushLiveDNSCache()
                snapshot(from: settings)
            } else if ok {
                snapshot(from: settings)
            }
            if ok {
                HapticsManager.connectSuccess()
            } else {
                HapticsManager.error()
            }
            subscriptionService.showToast(
                ok
                    ? (dnsChanged ? String(localized: "Settings applied & DNS cache flushed") : String(localized: "Settings applied to active tunnel"))
                    : (vpnManager.lastError ?? String(localized: "Reload failed"))
            )
        }
    }

    func hotReloadActiveTunnel(
        subscriptionService: SubscriptionService,
        vpnManager: VPNConnectionManager,
        successToast: String
    ) {
        let settings = subscriptionService.settings
        let nodes = subscriptionService.activeNodesForConfig
        let activeNodeID = subscriptionService.activeNodeID
        let activeSubscription = subscriptionService.activeSubscription
        let dnsChanged = hasUnsyncedDNSSettings(for: settings)
        Task {
            let ok = await vpnManager.hotReload(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
            if ok && dnsChanged {
                _ = await vpnManager.flushLiveDNSCache()
                snapshot(from: settings)
            } else if ok {
                snapshot(from: settings)
            }
            if ok {
                HapticsManager.connectSuccess()
            } else {
                HapticsManager.error()
            }
            subscriptionService.showToast(
                ok ? successToast : (vpnManager.lastError ?? String(localized: "Reload failed"))
            )
        }
    }
}

struct SettingsApplyChangesRow: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @ObservedObject var applyCoordinator: SettingsApplyCoordinator

    var body: some View {
        Button {
            applyCoordinator.applyChangesToActiveTunnel(
                subscriptionService: subscriptionService,
                vpnManager: vpnManager
            )
        } label: {
            HStack {
                if applyCoordinator.isApplyingChanges {
                    ProgressView()
                        .tint(accent)
                    Text("Applying Changes…")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(accent)
                } else {
                    Label("Apply Changes to Active Tunnel", systemImage: "arrow.triangle.2.circlepath")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(accent)
                }
                Spacer()
                if !applyCoordinator.isApplyingChanges {
                    Image(systemName: "bolt.fill")
                        .font(.caption)
                        .foregroundStyle(accent)
                }
            }
        }
        .disabled(applyCoordinator.isApplyingChanges)
    }
}

struct SettingsApplyChangesBanner: View {
    @ObservedObject var applyCoordinator: SettingsApplyCoordinator

    var body: some View {
        Section {
            SettingsApplyChangesRow(applyCoordinator: applyCoordinator)
        }
        .listRowBackground(XenZTheme.card)
    }
}

@MainActor
enum SettingsSharedHelpers {
    static func binding<Value>(
        for subscriptionService: SubscriptionService,
        _ keyPath: WritableKeyPath<VPNSettings, Value>
    ) -> Binding<Value> {
        Binding(
            get: { subscriptionService.settings[keyPath: keyPath] },
            set: { newValue in
                subscriptionService.updateSettings { $0[keyPath: keyPath] = newValue }
            }
        )
    }

    static func dnsSettingBinding<Value: Equatable>(
        for subscriptionService: SubscriptionService,
        vpnManager: VPNConnectionManager,
        _ keyPath: WritableKeyPath<VPNSettings, Value>
    ) -> Binding<Value> {
        Binding(
            get: { subscriptionService.settings[keyPath: keyPath] },
            set: { newValue in
                if newValue != subscriptionService.settings[keyPath: keyPath] {
                    subscriptionService.updateSettings { $0[keyPath: keyPath] = newValue }
                    if !vpnManager.isConnected {
                        _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                    }
                }
            }
        )
    }

    static func debouncedBinding<Value: Equatable>(
        for subscriptionService: SubscriptionService,
        _ keyPath: WritableKeyPath<VPNSettings, Value>
    ) -> Binding<Value> {
        Binding(
            get: { subscriptionService.settings[keyPath: keyPath] },
            set: { newValue in
                if newValue != subscriptionService.settings[keyPath: keyPath] {
                    subscriptionService.updateSettingsDebounced { $0[keyPath: keyPath] = newValue }
                }
            }
        )
    }

    static func infoRow(_ title: LocalizedStringKey, _ value: String) -> some View {
        HStack {
            Text(title)
                .foregroundStyle(XenZTheme.textPrimary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
    }

    static func routingBadgeText(for settings: VPNSettings) -> String {
        var tags: [String] = []
        if settings.adBlockEnabled { tags.append("AdBlock") }
        if settings.regionalBypass != .none { tags.append(settings.regionalBypass.rawValue.uppercased()) }
        let overrideCount = settings.serviceRoutingOverrides.values.filter { $0 != .default }.count
        if overrideCount > 0 { tags.append("\(overrideCount) svc") }
        if !settings.customRules.isEmpty { tags.append("\(settings.customRules.count) rules") }
        return tags.isEmpty ? String(localized: "Default") : tags.joined(separator: " • ")
    }

    static func onDemandBadgeText(for settings: VPNSettings) -> String {
        if settings.onDemandEnabled {
            return settings.onDemandPolicy.displayName
        }
        return settings.killSwitchEnabled ? String(localized: "Kill Switch") : String(localized: "Off")
    }
}

// MARK: - Compact Searchable Settings Hub

struct SettingsView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var storeKitManager: StoreKitManager

    @StateObject private var applyCoordinator = SettingsApplyCoordinator()
    @State private var showPaywall = false
    @State private var searchText = ""
    @State private var debouncedSearchQuery = ""

    private enum SettingsDestination: Hashable {
        case appearance
        case network
        case dnsPrivacy
        case antiDPI
        case sharingSync
        case diagnostics
    }

    private struct SettingsSearchEntry: Identifiable {
        let id: String
        let title: String
        let subtitle: String
        let sectionLabel: String
        let icon: String
        let iconColor: Color
        let keywords: String
        let destination: SettingsDestination

        func matches(_ tokens: [Substring]) -> Bool {
            let haystack = "\(title) \(subtitle) \(sectionLabel) \(keywords)".lowercased()
            return tokens.allSatisfy { haystack.contains($0) }
        }
    }

    private static let searchEntries: [SettingsSearchEntry] = [
        SettingsSearchEntry(
            id: "appearance",
            title: "Appearance, Theme & Accent",
            subtitle: "System/Light/Dark mode, accent colors, language",
            sectionLabel: "Account & Appearance",
            icon: "paintbrush.fill",
            iconColor: XenZTheme.violet,
            keywords: "appearance dark light theme accent color language onboarding guided setup",
            destination: .appearance
        ),
        SettingsSearchEntry(
            id: "haptics-siri",
            title: "Haptics, Siri Shortcuts & Widgets",
            subtitle: "Tactile feedback and quick VPN App Intents",
            sectionLabel: "Account & Appearance",
            icon: "hand.tap.fill",
            iconColor: XenZTheme.emerald,
            keywords: "haptics haptic feedback siri shortcuts widgets control center",
            destination: .appearance
        ),
        SettingsSearchEntry(
            id: "routing-gaming",
            title: "Routing Mode & Gaming Mode",
            subtitle: "Rule/Global/Direct, Smart Routing, Mux toggle",
            sectionLabel: "Connection & Network",
            icon: "gamecontroller.fill",
            iconColor: XenZTheme.emerald,
            keywords: "routing mode rule global direct smart rules traffic analytics gaming mux multiplex",
            destination: .network
        ),
        SettingsSearchEntry(
            id: "mtu-tun",
            title: "TUN MTU & Stack",
            subtitle: "Mobile Safe (1280), Standard (1420), Auto, Custom",
            sectionLabel: "Connection & Network",
            icon: "slider.horizontal.3",
            iconColor: XenZTheme.cyan,
            keywords: "mtu tun stack kqueue ipv6 leak enforce routes bypass lan apns optimize device",
            destination: .network
        ),
        SettingsSearchEntry(
            id: "speed-warp",
            title: "Speed Presets & Selective WARP",
            subtitle: "Low Latency, Balanced, Compat, QUIC, TFO, WARP",
            sectionLabel: "Connection & Network",
            icon: "bolt.fill",
            iconColor: XenZTheme.amber,
            keywords: "speed preset low latency balanced compat quic tcp fast open tfo warp selective",
            destination: .network
        ),
        SettingsSearchEntry(
            id: "failover-ondemand",
            title: "Auto-Failover, URLTest & Kill Switch",
            subtitle: "Threshold, tolerance, probe URL, On-Demand rules",
            sectionLabel: "Connection & Network",
            icon: "shield.lefthalf.filled",
            iconColor: XenZTheme.rose,
            keywords: "failover auto-failover urltest probe kill switch on-demand includeAllNetworks",
            destination: .network
        ),
        SettingsSearchEntry(
            id: "dns",
            title: "DNS Presets, DoH/DoT & FakeDNS",
            subtitle: "Cloudflare, Google, AdGuard, NextDNS, custom DNS",
            sectionLabel: "DNS, Privacy & Anti-DPI",
            icon: "globe",
            iconColor: XenZTheme.cyan,
            keywords: "dns doh dot preset adguard nextdns remote direct fakedns fakeip inspector auto-flush",
            destination: .dnsPrivacy
        ),
        SettingsSearchEntry(
            id: "adblock",
            title: "AdBlock & Allowlist",
            subtitle: "3-layer allowlist bypass and routing link",
            sectionLabel: "DNS, Privacy & Anti-DPI",
            icon: "shield.slash.fill",
            iconColor: XenZTheme.emerald,
            keywords: "adblock ad block allowlist bypass domain filter",
            destination: .dnsPrivacy
        ),
        SettingsSearchEntry(
            id: "lock-privacy",
            title: "Biometric Lock, HWID & Privacy",
            subtitle: "App Lock, Protect Secrets & QR, Privacy Consent",
            sectionLabel: "DNS, Privacy & Anti-DPI",
            icon: "lock.shield.fill",
            iconColor: XenZTheme.violet,
            keywords: "biometric face id touch id app lock secrets qr hwid privacy consent encryption backup",
            destination: .dnsPrivacy
        ),
        SettingsSearchEntry(
            id: "antidpi",
            title: "Anti-DPI & TLS 1.2 Minimum",
            subtitle: "TLS ClientHello fragment, UDP noise, finalmask",
            sectionLabel: "DNS, Privacy & Anti-DPI",
            icon: "waveform.path.ecg",
            iconColor: XenZTheme.amber,
            keywords: "anti-dpi dpi fragment tlshello clienthello udp noise tls 1.2 finalmask",
            destination: .antiDPI
        ),
        SettingsSearchEntry(
            id: "lan-sharing",
            title: "LAN Sharing (Wi-Fi Proxy Hotspot)",
            subtitle: "SOCKS5/HTTP proxy port and optional credentials",
            sectionLabel: "Sharing, Sync & Subscriptions",
            icon: "wifi",
            iconColor: XenZTheme.emerald,
            keywords: "lan sharing wifi wi-fi hotspot proxy socks5 http port username password",
            destination: .sharingSync
        ),
        SettingsSearchEntry(
            id: "icloud-backup",
            title: "iCloud Sync & Encrypted Backup",
            subtitle: "PBKDF2 + AES-256-GCM snapshot and .xenzbackup",
            sectionLabel: "Sharing, Sync & Subscriptions",
            icon: "icloud.fill",
            iconColor: XenZTheme.cyan,
            keywords: "icloud sync snapshot backup restore xenzbackup export import",
            destination: .sharingSync
        ),
        SettingsSearchEntry(
            id: "subscriptions-alerts",
            title: "Subscriptions, Alerts & Live Activity",
            subtitle: "Auto-update, usage alerts, Dynamic Island, log level",
            sectionLabel: "Sharing, Sync & Subscriptions",
            icon: "bell.badge.fill",
            iconColor: XenZTheme.amber,
            keywords: "subscription auto-update usage alert notification live activity dynamic island log level",
            destination: .sharingSync
        ),
        SettingsSearchEntry(
            id: "diagnostics-reset",
            title: "Diagnostics, Geo Assets & Reset",
            subtitle: "Health bundle export, rule packs, reset defaults",
            sectionLabel: "Diagnostics & About",
            icon: "stethoscope",
            iconColor: XenZTheme.rose,
            keywords: "diagnostics health export bundle rule packs geo assets geoip geosite reset defaults",
            destination: .diagnostics
        ),
        SettingsSearchEntry(
            id: "about-version",
            title: "Privacy Consent & App Version",
            subtitle: "Core version, Go runtime, bundle ID, IPC mode",
            sectionLabel: "Diagnostics & About",
            icon: "info.circle.fill",
            iconColor: XenZTheme.violet,
            keywords: "version about xray go runtime bundle tunnel app group ipc privacy consent",
            destination: .diagnostics
        ),
    ]

    private var matchingSearchEntries: [SettingsSearchEntry] {
        let tokens = debouncedSearchQuery.lowercased().split(separator: " ")
        guard !tokens.isEmpty else { return [] }
        return Self.searchEntries.filter { $0.matches(tokens) }
    }

    var body: some View {
        NavigationStack {
            Form {
                if !debouncedSearchQuery.isEmpty {
                    if vpnManager.isConnected {
                        SettingsApplyChangesBanner(applyCoordinator: applyCoordinator)
                    }
                    searchResultsSection
                } else {
                    accountAndAppearanceSection
                    connectionAndNetworkSection
                    dnsPrivacyAndAntiDPISection
                    sharingSyncAndSubscriptionsSection
                    diagnosticsAndAboutSection
                }
            }
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Settings")
            .searchable(text: $searchText, prompt: "Search settings")
            .task(id: searchText) {
                let trimmed = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    debouncedSearchQuery = ""
                    return
                }
                do {
                    try await Task.sleep(nanoseconds: 200_000_000)
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                debouncedSearchQuery = trimmed
            }
            .onAppear {
                applyCoordinator.snapshotIfNeeded(from: subscriptionService.settings)
            }
            .onDisappear {
                subscriptionService.save()
                if !vpnManager.isConnected && applyCoordinator.hasUnsyncedDNSSettings(for: subscriptionService.settings) {
                    _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                    applyCoordinator.snapshot(from: subscriptionService.settings)
                }
            }
            .sheet(isPresented: $showPaywall) {
                PaywallView()
            }
        }
    }

    // MARK: - Search Results

    private var searchResultsSection: some View {
        Section("Matching Settings") {
            let matches = matchingSearchEntries
            if matches.isEmpty {
                Text("No settings match \"\(debouncedSearchQuery)\".")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(matches) { entry in
                    NavigationLink {
                        destinationView(for: entry.destination)
                    } label: {
                        hubRow(
                            icon: entry.icon,
                            color: entry.iconColor,
                            title: LocalizedStringKey(entry.title),
                            subtitle: "\(entry.sectionLabel) • \(entry.subtitle)"
                        )
                    }
                }
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    // MARK: - 5 Hub Sections

    private var accountAndAppearanceSection: some View {
        Section("Account & Appearance") {
            proRow

            if vpnManager.isConnected {
                SettingsApplyChangesRow(applyCoordinator: applyCoordinator)
            }

            NavigationLink {
                SettingsAppearanceView()
            } label: {
                hubRow(
                    icon: "paintbrush.fill",
                    color: XenZTheme.violet,
                    title: "Appearance, Haptics & Shortcuts",
                    subtitle: "\(subscriptionService.settings.appearanceMode.displayName) • \(subscriptionService.settings.accentTheme.displayName) • Siri Shortcuts"
                )
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var connectionAndNetworkSection: some View {
        Section("Connection & Network") {
            NavigationLink {
                SettingsNetworkView(applyCoordinator: applyCoordinator)
            } label: {
                hubRow(
                    icon: "network",
                    color: XenZTheme.emerald,
                    title: "Routing, MTU, Speed & Kill Switch",
                    subtitle: networkSubtitle,
                    badge: SettingsSharedHelpers.onDemandBadgeText(for: subscriptionService.settings)
                )
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var dnsPrivacyAndAntiDPISection: some View {
        Section("DNS, Privacy & Anti-DPI") {
            NavigationLink {
                SettingsDNSPrivacyView(applyCoordinator: applyCoordinator)
            } label: {
                hubRow(
                    icon: "lock.shield.fill",
                    color: XenZTheme.cyan,
                    title: "DNS, AdBlock & Privacy",
                    subtitle: "\(subscriptionService.settings.dnsPreset.displayName) • Allowlist • App Lock",
                    badge: subscriptionService.settings.enableFakeIP ? "FakeDNS" : nil
                )
            }

            NavigationLink {
                SettingsAntiDPIView(applyCoordinator: applyCoordinator)
            } label: {
                hubRow(
                    icon: "waveform.path.ecg",
                    color: XenZTheme.amber,
                    title: "Anti-DPI & TLS Security",
                    subtitle: subscriptionService.settings.antiDPI.preset.displayName + (subscriptionService.settings.enforceTLS12Minimum ? " • TLS 1.2+" : ""),
                    badge: subscriptionService.settings.antiDPI.preset == .off ? String(localized: "Off") : subscriptionService.settings.antiDPI.preset.displayName
                )
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var sharingSyncAndSubscriptionsSection: some View {
        Section("Sharing, Sync & Subscriptions") {
            NavigationLink {
                SettingsSharingSyncView(applyCoordinator: applyCoordinator)
            } label: {
                hubRow(
                    icon: "icloud.and.arrow.up",
                    color: XenZTheme.violet,
                    title: "LAN Sharing, Sync & Alerts",
                    subtitle: sharingSubtitle,
                    badge: subscriptionService.settings.lanSharingEnabled ? "LAN On" : nil
                )
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var diagnosticsAndAboutSection: some View {
        Section("Diagnostics & About") {
            NavigationLink {
                SettingsDiagnosticsView(applyCoordinator: applyCoordinator)
            } label: {
                hubRow(
                    icon: "stethoscope",
                    color: XenZTheme.rose,
                    title: "Diagnostics, Assets & About",
                    subtitle: "Health bundle, Geo assets, reset defaults, version"
                )
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    // MARK: - Subviews & Builders

    private var proRow: some View {
        Button {
            showPaywall = true
        } label: {
            HStack(spacing: 12) {
                Image(systemName: storeKitManager.isPro ? "crown.fill" : "sparkles")
                    .font(.title2)
                    .foregroundStyle(storeKitManager.isPro ? XenZTheme.amber : accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text(storeKitManager.isPro ? "XenZVPN Pro Unlocked" : "XenZVPN Pro")
                        .font(.headline)
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text(storeKitManager.isPro ? "All Pro features enabled • \(storeKitManager.planDescription)" : "Unlock Pro features & encrypted sync")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if storeKitManager.isPro {
                    Text("PRO")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(XenZTheme.emerald, in: Capsule())
                }
                Image(systemName: "chevron.right")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func destinationView(for destination: SettingsDestination) -> some View {
        switch destination {
        case .appearance:
            SettingsAppearanceView()
        case .network:
            SettingsNetworkView(applyCoordinator: applyCoordinator)
        case .dnsPrivacy:
            SettingsDNSPrivacyView(applyCoordinator: applyCoordinator)
        case .antiDPI:
            SettingsAntiDPIView(applyCoordinator: applyCoordinator)
        case .sharingSync:
            SettingsSharingSyncView(applyCoordinator: applyCoordinator)
        case .diagnostics:
            SettingsDiagnosticsView(applyCoordinator: applyCoordinator)
        }
    }

    private func hubRow(
        icon: String,
        color: Color,
        title: LocalizedStringKey,
        subtitle: String,
        badge: String? = nil
    ) -> some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(color.opacity(0.16))
                    .frame(width: 30, height: 30)
                Image(systemName: icon)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(color)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(XenZTheme.textPrimary)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 6)
            if let badge, !badge.isEmpty {
                Text(badge)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 2)
    }

    private var networkSubtitle: String {
        let s = subscriptionService.settings
        let mtuText = s.tunMTU == 0 ? "Auto MTU" : "MTU \(s.tunMTU)"
        let gaming = s.gamingModeEnabled ? " • Gaming" : ""
        return "\(s.routingMode.displayName) • \(mtuText)\(gaming)"
    }

    private var sharingSubtitle: String {
        let s = subscriptionService.settings
        let lan = s.lanSharingEnabled ? "LAN :\(max(1024, min(65535, s.lanSharingPort)))" : "LAN Off"
        let alerts = s.usageAlertsEnabled ? "Alerts On" : "Alerts Off"
        return "\(lan) • iCloud / Backup • \(alerts)"
    }
}
