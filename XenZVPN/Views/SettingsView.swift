import AppIntents
import Darwin
@preconcurrency import LibXray
import SwiftUI
import UIKit
import UserNotifications
import XenZCore

private enum SpeedPreset: String {
    case lowLatency = "Low Latency"
    case balanced = "Balanced"
    case compat = "Compat"
}

private enum MTUPreset: String, CaseIterable, Identifiable {
    case mobileSafe
    case standard
    case highThroughput
    case custom

    var id: String { rawValue }

    var label: String {
        switch self {
        case .mobileSafe: return String(localized: "Mobile Safe (1280)")
        case .standard: return String(localized: "Standard (1420)")
        case .highThroughput: return String(localized: "High-Throughput (4064)")
        case .custom: return String(localized: "Custom")
        }
    }

    static func from(mtu: Int) -> MTUPreset {
        switch mtu {
        case 1280: return .mobileSafe
        case 1420: return .standard
        case 0, 4064: return .highThroughput
        default: return .custom
        }
    }
}

struct SettingsView: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var storeKitManager: StoreKitManager
    @EnvironmentObject private var authManager: BiometricAuthManager
    @EnvironmentObject private var iCloudSyncService: ICloudSyncService

    private enum SettingsSheet: String, Identifiable {
        case paywall
        case diagnostics
        case backup
        case vpnPrivacyConsent

        var id: String { rawValue }
    }

    private enum SettingsDialog: String, Identifiable {
        case resetDefaults
        case clearICloud

        var id: String { rawValue }
    }

    private enum SettingsField: Hashable {
        case adGuardProfileID
        case nextDNSProfileID
        case remoteDNS
        case directDNS
        case newAllowlistDomain
        case fragmentPackets
        case fragmentLength
        case fragmentDelay
        case udpNoiseRand
        case udpNoiseDelay
        case lanSharingUsername
        case lanSharingPassword
        case urlTestURL
        case iCloudSyncPassword
    }

    @State private var activeSheet: SettingsSheet?
    @State private var activeDialog: SettingsDialog?
    @State private var lastDialog: SettingsDialog = .resetDefaults
    @State private var showOnboarding = false
    @State private var isApplyingChanges = false
    @State private var isOptimizingHardware = false
    @State private var lastCustomMTU: Int = 1360
    @State private var useCustomMTU = false
    @State private var notificationStatus: UNAuthorizationStatus = .notDetermined
    @State private var lastAppliedRemoteDNS = ""
    @State private var lastAppliedDirectDNS = ""
    @State private var lastAppliedFakeIP = false
    @State private var lastAppliedAdBlockEnabled = false
    @State private var lastAppliedDNSPreset: DNSPreset = .cloudflare
    @State private var wifiIPv4Address: String?
    @State private var iCloudSyncPassword = ""
    @State private var iCloudStatusMessage: String?
    @State private var iCloudStatusIsError = false
    @State private var isAuthenticatingSetting = false
    @State private var newAllowlistDomain = ""
    @FocusState private var focusedField: SettingsField?

    private var activeSpeedPreset: SpeedPreset? {
        let s = subscriptionService.settings
        if s.tunMTU == 1360 &&
            s.blockQUIC == true &&
            s.enableFakeIP == true &&
            s.enableTCPFastOpen == false &&
            s.enableMultiplex == false &&
            s.remoteDNS == "https://dns.google/dns-query" &&
            s.urlTestURL == "https://www.gstatic.com/generate_204"
        {
            return .lowLatency
        }
        if s.tunMTU == 0 &&
            s.blockQUIC == true &&
            s.enableFakeIP == false &&
            s.enableTCPFastOpen == false &&
            s.enableMultiplex == false &&
            s.remoteDNS == "https://dns.google/dns-query" &&
            s.urlTestURL == "https://www.gstatic.com/generate_204"
        {
            return .balanced
        }
        if s.tunMTU == 1280 &&
            s.blockQUIC == false &&
            s.enableFakeIP == false &&
            s.enableTCPFastOpen == false &&
            s.enableMultiplex == false &&
            s.remoteDNS == "https://dns.google/dns-query" &&
            s.urlTestURL == "https://www.gstatic.com/generate_204"
        {
            return .compat
        }
        return nil
    }

    private var selectedMTUPreset: MTUPreset {
        if useCustomMTU { return .custom }
        return MTUPreset.from(mtu: subscriptionService.settings.tunMTU)
    }

    var body: some View {
        NavigationStack {
            Form {
                proSection

                if vpnManager.isConnected {
                    applyChangesSection
                }

                appearanceAndThemeSection
                networkAndGamingSection
                speedAndProtocolSection
                dnsSection
                antiDPISection
                lanSharingSection
                autoFailoverSection
                iCloudSyncSection
                subscriptionsAndLiveActivitySection
                securityAndPrivacySection
                shortcutsSection
                diagnosticsAndResetSection
            }
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Settings")
            .onAppear {
                let currentMTU = subscriptionService.settings.tunMTU
                if currentMTU >= 1280 && currentMTU != 1280 && currentMTU != 1420 && currentMTU != 4064 {
                    lastCustomMTU = currentMTU
                    useCustomMTU = true
                } else if currentMTU >= 1280 {
                    lastCustomMTU = currentMTU
                    useCustomMTU = false
                }
                if lastAppliedRemoteDNS.isEmpty {
                    snapshotAppliedDNSSettings()
                }
                wifiIPv4Address = Self.currentWiFiIPv4Address()
                iCloudSyncService.refreshMetadata()
                Task {
                    notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                }
            }
            .onChange(of: scenePhase) { newPhase in
                if newPhase == .active {
                    wifiIPv4Address = Self.currentWiFiIPv4Address()
                    iCloudSyncService.refreshMetadata()
                    Task {
                        notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                    }
                }
            }
            .onDisappear {
                focusedField = nil
                subscriptionService.save()
                if !vpnManager.isConnected && hasUnsyncedDNSSettings {
                    _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                    snapshotAppliedDNSSettings()
                }
            }
            .sheet(item: $activeSheet) { sheet in
                switch sheet {
                case .paywall:
                    PaywallView()
                case .diagnostics:
                    DiagnosticsView()
                case .backup:
                    BackupRestoreSheet()
                case .vpnPrivacyConsent:
                    VPNPrivacyConsentSheet {
                        subscriptionService.updateSettings { $0.hasAcceptedVPNPrivacyConsent = true }
                    }
                }
            }
            .fullScreenCover(isPresented: $showOnboarding) {
                OnboardingView()
            }
            .confirmationDialog(
                (activeDialog ?? lastDialog) == .resetDefaults
                    ? Text("Reset Network Settings?")
                    : Text("Clear iCloud Snapshot?"),
                isPresented: Binding(
                    get: { activeDialog != nil },
                    set: { if !$0 { activeDialog = nil } }
                ),
                titleVisibility: .visible,
                presenting: activeDialog
            ) { dialog in
                switch dialog {
                case .resetDefaults:
                    Button("Reset to Defaults", role: .destructive) {
                        subscriptionService.updateSettings { $0.resetNetworkDefaults() }
                        useCustomMTU = false
                        if !vpnManager.isConnected {
                            _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                        }
                        HapticsManager.selection()
                        subscriptionService.showToast(String(localized: "Network settings reset to defaults"))
                    }
                    Button("Cancel", role: .cancel) {}
                case .clearICloud:
                    Button("Clear iCloud Snapshot", role: .destructive) {
                        iCloudSyncService.clearRemoteSnapshot()
                        iCloudStatusIsError = false
                        iCloudStatusMessage = String(localized: "Encrypted iCloud snapshot removed.")
                    }
                    Button("Cancel", role: .cancel) {}
                }
            } message: { dialog in
                switch dialog {
                case .resetDefaults:
                    Text("Resets Auto MTU (1400/1380/1280), DNS, Anti-DPI, Speed Tuning, and URLTest defaults. Keeps subscriptions, Kill Switch, On-Demand, custom rules, App Lock, and HWID preference intact.")
                case .clearICloud:
                    Text("Removes the encrypted snapshot stored in iCloud Key-Value Store. Local profiles on this device are not affected.")
                }
            }
        }
    }

    // MARK: - Sections

    private var proSection: some View {
        Section {
            Button {
                activeSheet = .paywall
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
        .listRowBackground(XenZTheme.card)
    }

    private var applyChangesSection: some View {
        Section {
            Button {
                applyChangesToActiveTunnel()
            } label: {
                HStack {
                    if isApplyingChanges {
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
                    if !isApplyingChanges {
                        Image(systemName: "bolt.fill")
                            .font(.caption)
                            .foregroundStyle(accent)
                    }
                }
            }
            .disabled(isApplyingChanges)
        }
        .listRowBackground(XenZTheme.card)
    }

    private var appearanceAndThemeSection: some View {
        Section {
            Picker("Appearance", selection: binding(\.appearanceMode)) {
                ForEach(AppAppearanceMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            .pickerStyle(.segmented)

            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Accent Color")
                        .font(.subheadline)
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(subscriptionService.settings.accentTheme.displayName)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(accent)
                }
                HStack(spacing: 16) {
                    ForEach(AppAccentTheme.allCases) { theme in
                        let swatch = XenZTheme.accentColor(for: theme)
                        let selected = subscriptionService.settings.accentTheme == theme
                        Button {
                            HapticsManager.selection()
                            subscriptionService.updateSettings { $0.accentTheme = theme }
                        } label: {
                            ZStack {
                                Circle()
                                    .fill(swatch)
                                    .frame(width: 32, height: 32)
                                if selected {
                                    Circle()
                                        .stroke(XenZTheme.textPrimary, lineWidth: 2.5)
                                        .frame(width: 40, height: 40)
                                    Image(systemName: "checkmark")
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(XenZTheme.onAccent)
                                }
                            }
                            .frame(width: 42, height: 42)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(theme.displayName)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                    Spacer()
                }
            }
            .padding(.vertical, 2)

            Picker("Language", selection: binding(\.appLanguage)) {
                ForEach(AppLanguageOption.allCases) { lang in
                    Text(lang.displayName).tag(lang)
                }
            }

            Button {
                showOnboarding = true
            } label: {
                Label("Replay Guided Setup", systemImage: "sparkles.rectangle.stack")
                    .foregroundStyle(accent)
            }
        } header: {
            Text("Appearance & Theme")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var networkAndGamingSection: some View {
        Section {
            NavigationLink {
                RoutingRulesView()
            } label: {
                HStack {
                    Label("Smart Routing & Rules", systemImage: "line.3.horizontal.decrease.circle")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(routingBadgeText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            NavigationLink {
                OnDemandSettingsView()
            } label: {
                HStack {
                    Label("Kill Switch & On-Demand", systemImage: "shield.lefthalf.filled")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(onDemandBadgeText)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            NavigationLink {
                TrafficAnalyticsView()
            } label: {
                Label("Traffic Analytics", systemImage: "chart.bar.fill")
                    .foregroundStyle(XenZTheme.textPrimary)
            }

            Toggle(isOn: Binding(
                get: { subscriptionService.settings.gamingModeEnabled },
                set: { setGamingMode($0) }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Label("One-Tap Gaming Mode", systemImage: "gamecontroller.fill")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Disables Xray Multiplex for lower UDP jitter")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            infoRow("TUN Stack", "Xray Lightweight (kqueue)")

            Picker("MTU Preset", selection: Binding(
                get: { selectedMTUPreset },
                set: { preset in
                    HapticsManager.selection()
                    switch preset {
                    case .mobileSafe:
                        useCustomMTU = false
                        subscriptionService.updateSettings { $0.tunMTU = 1280 }
                    case .standard:
                        useCustomMTU = false
                        subscriptionService.updateSettings { $0.tunMTU = 1420 }
                    case .highThroughput:
                        useCustomMTU = false
                        subscriptionService.updateSettings { $0.tunMTU = 0 }
                    case .custom:
                        useCustomMTU = true
                        let restored = max(1280, min(9000, lastCustomMTU))
                        subscriptionService.updateSettings { $0.tunMTU = restored }
                    }
                }
            )) {
                ForEach(MTUPreset.allCases) { preset in
                    Text(preset.label).tag(preset)
                }
            }

            if selectedMTUPreset == .custom {
                Stepper(
                    "TUN MTU: \(max(1280, min(9000, subscriptionService.settings.tunMTU)))",
                    value: Binding(
                        get: { max(1280, min(9000, subscriptionService.settings.tunMTU)) },
                        set: { newVal in
                            lastCustomMTU = newVal
                            subscriptionService.updateSettings { $0.tunMTU = newVal }
                        }
                    ),
                    in: 1280...9000,
                    step: 10
                )
            } else {
                infoRow(
                    "Effective TUN MTU",
                    subscriptionService.settings.tunMTU == 0 ? "Auto (1400/1380/1280)" : "\(subscriptionService.settings.tunMTU)"
                )
            }

            VStack(alignment: .leading, spacing: 4) {
                Toggle("Enforce Routes", isOn: binding(\.enforceRoutes))
                    .disabled(subscriptionService.settings.killSwitchEnabled)
                if subscriptionService.settings.killSwitchEnabled {
                    Text("Disabled while Kill Switch (includeAllNetworks) is enabled.")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.amber)
                }
            }

            Toggle("Bypass LAN & Private IPs", isOn: binding(\.bypassLAN))
            Toggle("Bypass Apple Push & System Services", isOn: binding(\.bypassAPNs))
            infoRow("APNs Push Fast-Lane", "17.0.0.0/8 • 2197,5223 • 10m")

            Toggle("Enable IPv6 Tunnel", isOn: binding(\.enableIPv6))
            if !subscriptionService.settings.enableIPv6 {
                Toggle("Block IPv6 Leaks", isOn: binding(\.blockIPv6Leaks))
            }

            Toggle(isOn: Binding(
                get: { subscriptionService.settings.warpSelectiveMode },
                set: { setWARPSelectiveMode($0) }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Selective WARP Routing")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Route AI services & Cloudflare CAPTCHA domains through WARP while keeping normal traffic on your active node")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Toggle("Enforce TLS 1.2+", isOn: binding(\.enforceTLS12Minimum))
            Toggle("Haptic Feedback", isOn: Binding(
                get: { subscriptionService.settings.hapticFeedbackEnabled },
                set: { enabled in
                    HapticsManager.isEnabled = enabled
                    subscriptionService.updateSettings { $0.hapticFeedbackEnabled = enabled }
                    if enabled { HapticsManager.selection() }
                }
            ))
            Toggle("Auto-Select Fastest (urltest)", isOn: binding(\.autoSelectFastest))

            Button {
                optimizeForDevice()
            } label: {
                HStack {
                    Label("Optimize for This Device", systemImage: "cpu.fill")
                        .foregroundStyle(XenZTheme.emerald)
                    Spacer()
                    if isOptimizingHardware {
                        ProgressView()
                            .tint(XenZTheme.emerald)
                    }
                }
            }
            .disabled(isOptimizingHardware)
        } header: {
            Text("Network & Gaming")
        } footer: {
            Text("APNs Push Fast-Lane keeps Apple Push (17.0.0.0/8, TCP 2197/5223) direct with a 10-minute idle keepalive so notifications stay instant. Block IPv6 Leaks sinkholes ::/0 inside utun when IPv6 is disabled.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var speedAndProtocolSection: some View {
        Section {
            HStack(spacing: 8) {
                speedProfileButton("Low Latency", preset: .lowLatency) { s in
                    s.tunMTU = 1360
                    s.blockQUIC = true
                    s.enableFakeIP = true
                    s.enableTCPFastOpen = false
                    s.enableMultiplex = false
                    s.applyDNSPreset(.google)
                    s.urlTestURL = "https://www.gstatic.com/generate_204"
                }
                speedProfileButton("Balanced", preset: .balanced) { s in
                    s.tunMTU = 0
                    s.blockQUIC = true
                    s.enableFakeIP = false
                    s.enableTCPFastOpen = false
                    s.enableMultiplex = false
                    s.applyDNSPreset(.google)
                    s.urlTestURL = "https://www.gstatic.com/generate_204"
                }
                speedProfileButton("Compat", preset: .compat) { s in
                    s.tunMTU = 1280
                    s.blockQUIC = false
                    s.enableFakeIP = false
                    s.enableTCPFastOpen = false
                    s.enableMultiplex = false
                    s.applyDNSPreset(.google)
                    s.urlTestURL = "https://www.gstatic.com/generate_204"
                }
            }
            .padding(.vertical, 2)

            Toggle("Block QUIC (Force Fast TCP)", isOn: binding(\.blockQUIC))
            Toggle("FakeIP Instant DNS", isOn: dnsSettingBinding(\.enableFakeIP))
            Toggle("TCP Fast Open", isOn: binding(\.enableTCPFastOpen))
            Toggle("Multiplex (Xray Mux)", isOn: binding(\.enableMultiplex))
                .disabled(subscriptionService.settings.gamingModeEnabled)
        } header: {
            Text("Speed & Protocol Tuning")
        } footer: {
            Text("Low Latency uses FakeIP (0ms DNS), MTU 1360, Block QUIC, and Google DoH without TFO/Mux. Balanced uses Auto MTU (1400/1380/1280), Block QUIC, and Google DoH. Compat uses MTU 1280, Google DoH, and allows QUIC for restrictive networks.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var dnsSection: some View {
        Section {
            Picker("DNS Preset", selection: Binding(
                get: { subscriptionService.settings.dnsPreset },
                set: { preset in
                    HapticsManager.selection()
                    subscriptionService.updateSettings { $0.applyDNSPreset(preset) }
                    if !vpnManager.isConnected {
                        _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                    }
                }
            )) {
                ForEach(DNSPreset.allCases) { preset in
                    Text(preset.displayName).tag(preset)
                }
            }

            Text(subscriptionService.settings.dnsPreset.summary)
                .font(.caption)
                .foregroundStyle(.secondary)

            if subscriptionService.settings.dnsPreset == .adguardPrivate {
                HStack {
                    Text("AdGuard Profile ID")
                    Spacer()
                    TextField("abc123", text: Binding(
                        get: { subscriptionService.settings.adGuardProfileID },
                        set: { value in
                            subscriptionService.updateSettingsDebounced { s in
                                s.adGuardProfileID = value
                                s.applyDNSPreset(.adguardPrivate)
                            }
                        }
                    ))
                    .multilineTextAlignment(.trailing)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .adGuardProfileID)
                    .font(.subheadline.monospaced())
                }
            }

            if subscriptionService.settings.dnsPreset == .nextdns {
                HStack {
                    Text("NextDNS Profile ID")
                    Spacer()
                    TextField("abc123", text: Binding(
                        get: { subscriptionService.settings.nextDNSProfileID },
                        set: { value in
                            subscriptionService.updateSettingsDebounced { s in
                                s.nextDNSProfileID = value
                                s.applyDNSPreset(.nextdns)
                            }
                        }
                    ))
                    .multilineTextAlignment(.trailing)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .nextDNSProfileID)
                    .font(.subheadline.monospaced())
                }
            }

            HStack {
                Text("Remote DNS")
                Spacer()
                TextField("https://dns.google/dns-query", text: Binding(
                    get: { subscriptionService.settings.remoteDNS },
                    set: { newValue in
                        if newValue != subscriptionService.settings.remoteDNS {
                            subscriptionService.updateSettingsDebounced { s in
                                s.remoteDNS = newValue
                                s.dnsPreset = .custom
                            }
                        }
                    }
                ))
                .multilineTextAlignment(.trailing)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($focusedField, equals: .remoteDNS)
                .font(.subheadline.monospaced())
            }

            HStack {
                Text("Direct DNS")
                Spacer()
                TextField("local", text: dnsDebouncedBinding(\.directDNS))
                    .multilineTextAlignment(.trailing)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .directDNS)
                    .font(.subheadline.monospaced())
            }

            HStack(spacing: 8) {
                Text("Direct")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                dnsPresetButton("System", value: "local")
                dnsPresetButton("1.1.1.1", value: "1.1.1.1")
                dnsPresetButton("8.8.8.8", value: "8.8.8.8")
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("AdBlock Allowlist (3-Layer Bypass)")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(XenZTheme.textPrimary)
                HStack {
                    TextField("example.com", text: $newAllowlistDomain)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .newAllowlistDomain)
                        .font(.subheadline.monospaced())
                    Button("Add") {
                        addAllowlistDomain()
                    }
                    .foregroundStyle(accent)
                    .disabled(newAllowlistDomain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                if !subscriptionService.settings.adBlockAllowlist.isEmpty {
                    ForEach(subscriptionService.settings.adBlockAllowlist, id: \.self) { domain in
                        HStack {
                            Text(domain)
                                .font(.caption.monospaced())
                                .foregroundStyle(XenZTheme.textPrimary)
                            Spacer()
                            Button(role: .destructive) {
                                subscriptionService.updateSettings { s in
                                    s.adBlockAllowlist.removeAll { $0 == domain }
                                }
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundStyle(XenZTheme.rose)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(String(localized: "Remove Allowlist Domain"))
                        }
                    }
                } else {
                    Text("Domains here bypass dns-out blocking, routing blocks, and filtering DoH (sent to unfiltered DNS).")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 2)

            NavigationLink {
                DNSInspectorView()
            } label: {
                Label("DNS Query Inspector", systemImage: "magnifyingglass.circle.fill")
                    .foregroundStyle(accent)
            }

            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "sparkles")
                    .font(.subheadline)
                    .foregroundStyle(XenZTheme.emerald)
                    .padding(.top, 2)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Auto-Flush DNS Cache")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Stale DNS cache is cleared automatically on connect, node switch, DNS changes, and Wi-Fi/Cellular transitions.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 2)
        } header: {
            Text("DNS")
        } footer: {
            Text("Curated DoH presets include bootstrap IP pinning for reliable resolution across Cloudflare Workers and standard nodes.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var antiDPISection: some View {
        let antiDPI = subscriptionService.settings.antiDPI
        return Section {
            Picker("Preset", selection: Binding(
                get: { antiDPI.preset },
                set: { preset in
                    HapticsManager.selection()
                    subscriptionService.updateSettings { s in
                        if preset == .custom {
                            var copy = s.antiDPI
                            copy.preset = .custom
                            if !copy.fragmentEnabled && !copy.udpNoiseEnabled {
                                copy.fragmentEnabled = true
                            }
                            s.antiDPI = copy
                        } else {
                            s.antiDPI = AntiDPIConfig.preset(preset)
                        }
                    }
                }
            )) {
                ForEach(AntiDPIPreset.allCases) { preset in
                    Text(preset.displayName).tag(preset)
                }
            }
            .pickerStyle(.segmented)

            Text(antiDPI.preset.summary)
                .font(.caption)
                .foregroundStyle(.secondary)

            if antiDPI.preset != .off {
                Toggle("TLS ClientHello Fragment", isOn: Binding(
                    get: { antiDPI.fragmentEnabled },
                    set: { enabled in
                        subscriptionService.updateSettings { s in
                            s.antiDPI.fragmentEnabled = enabled
                            s.antiDPI.preset = .custom
                        }
                    }
                ))

                if antiDPI.preset == .custom && antiDPI.fragmentEnabled {
                    antiDPITextRow("Fragment Packets", placeholder: "tlshello", keyPath: \.fragmentPackets, field: .fragmentPackets)
                    antiDPITextRow("Fragment Length", placeholder: "50-100", keyPath: \.fragmentLength, field: .fragmentLength)
                    antiDPITextRow("Fragment Delay (ms)", placeholder: "10-20", keyPath: \.fragmentDelay, field: .fragmentDelay)
                }

                Toggle("UDP Noise", isOn: Binding(
                    get: { antiDPI.udpNoiseEnabled },
                    set: { enabled in
                        subscriptionService.updateSettings { s in
                            s.antiDPI.udpNoiseEnabled = enabled
                            s.antiDPI.preset = .custom
                        }
                    }
                ))

                if antiDPI.preset == .custom && antiDPI.udpNoiseEnabled {
                    antiDPITextRow("UDP Noise Size", placeholder: "10-20", keyPath: \.udpNoiseRand, field: .udpNoiseRand)
                    antiDPITextRow("UDP Noise Delay (ms)", placeholder: "10-16", keyPath: \.udpNoiseDelay, field: .udpNoiseDelay)
                }
            }
        } header: {
            Text("Anti-DPI Protection")
        } footer: {
            Text("Uses Xray-core v26 native streamSettings.finalmask for zero-warning TLS ClientHello fragmentation and WireGuard/Hysteria2/mKCP UDP noise.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private func antiDPITextRow(
        _ title: LocalizedStringKey,
        placeholder: String,
        keyPath: WritableKeyPath<AntiDPIConfig, String>,
        field: SettingsField
    ) -> some View {
        HStack {
            Text(title)
            Spacer()
            TextField(placeholder, text: Binding(
                get: { subscriptionService.settings.antiDPI[keyPath: keyPath] },
                set: { newValue in
                    subscriptionService.updateSettingsDebounced { s in
                        s.antiDPI[keyPath: keyPath] = newValue
                        s.antiDPI.preset = .custom
                    }
                }
            ))
            .multilineTextAlignment(.trailing)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .focused($focusedField, equals: field)
            .font(.subheadline.monospaced())
        }
    }

    private var lanSharingSection: some View {
        let port = max(1024, min(65535, subscriptionService.settings.lanSharingPort))
        return Section {
            Toggle("Share VPN on Wi-Fi", isOn: binding(\.lanSharingEnabled))

            if subscriptionService.settings.lanSharingEnabled {
                HStack {
                    Text("Device Wi-Fi IP")
                    Spacer()
                    if let ip = wifiIPv4Address {
                        Button {
                            ClipboardPrivacyHelper.copyPlain("\(ip):\(port)")
                            HapticsManager.selection()
                            subscriptionService.showToast("Copied \(ip):\(port)")
                        } label: {
                            HStack(spacing: 4) {
                                Text("\(ip):\(port)")
                                    .font(.caption.monospaced().weight(.semibold))
                                Image(systemName: "doc.on.doc")
                                    .font(.caption2)
                            }
                            .foregroundStyle(accent)
                        }
                        .buttonStyle(.plain)
                    } else {
                        Text("Not connected to Wi-Fi")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Stepper(
                    "Proxy Port: \(port)",
                    value: Binding(
                        get: { port },
                        set: { newPort in
                            subscriptionService.updateSettings { $0.lanSharingPort = newPort }
                        }
                    ),
                    in: 1024...65535,
                    step: 1
                )

                HStack {
                    Text("Username (optional)")
                    Spacer()
                    TextField("noauth", text: debouncedBinding(\.lanSharingUsername))
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .lanSharingUsername)
                        .font(.subheadline.monospaced())
                }

                HStack {
                    Text("Password (optional)")
                    Spacer()
                    SecureField("optional", text: debouncedBinding(\.lanSharingPassword))
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .lanSharingPassword)
                        .font(.subheadline.monospaced())
                }
            }
        } header: {
            Text("LAN Sharing (Wi-Fi Proxy Hotspot)")
        } footer: {
            Text("Exposes a mixed SOCKS5 & HTTP proxy on 0.0.0.0:\(port). Configure other devices on the same Wi-Fi network with the IP and port above, then tap Apply Changes or reconnect.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var autoFailoverSection: some View {
        Section("Auto-Failover & URL Test") {
            Toggle("Auto-Failover on Failures", isOn: binding(\.autoFailoverEnabled))
            Stepper("Failure Threshold: \(subscriptionService.settings.failoverThreshold)", value: binding(\.failoverThreshold), in: 1...10)
            Stepper("URLTest Tolerance: \(subscriptionService.settings.urlTestToleranceMs) ms", value: binding(\.urlTestToleranceMs), in: 10...500, step: 10)
            Picker("Test Interval", selection: binding(\.urlTestIntervalSeconds)) {
                Text("1 min").tag(60)
                Text("3 min").tag(180)
                Text("5 min").tag(300)
                Text("10 min").tag(600)
                Text("30 min").tag(1800)
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("URLTest Probe URL")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField("https://www.gstatic.com/generate_204", text: debouncedBinding(\.urlTestURL))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .focused($focusedField, equals: .urlTestURL)
                    .font(.caption.monospaced())
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        urlTestPresetButton("Google HTTPS", value: "https://www.gstatic.com/generate_204")
                        urlTestPresetButton("Google HTTP", value: "http://www.gstatic.com/generate_204")
                        urlTestPresetButton("Cloudflare HTTP", value: "http://cp.cloudflare.com/generate_204")
                    }
                }
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var iCloudSyncSection: some View {
        Section {
            if iCloudSyncService.isAvailable {
                SecureField(
                    String(localized: "Sync Password (min \(BackupCrypto.minimumPasswordLength) chars)"),
                    text: $iCloudSyncPassword
                )
                .focused($focusedField, equals: .iCloudSyncPassword)

                Button {
                    pushICloudSnapshot()
                } label: {
                    HStack {
                        Label("Push Encrypted Snapshot", systemImage: "icloud.and.arrow.up")
                            .foregroundStyle(accent)
                        Spacer()
                        if iCloudSyncService.isSyncing {
                            ProgressView().tint(accent)
                        }
                    }
                }
                .disabled(iCloudSyncService.isSyncing || iCloudSyncPassword.count < BackupCrypto.minimumPasswordLength)

                if iCloudSyncService.hasRemoteSnapshot {
                    Button {
                        pullICloudSnapshot()
                    } label: {
                        Label("Pull & Restore Snapshot", systemImage: "icloud.and.arrow.down")
                            .foregroundStyle(XenZTheme.emerald)
                    }
                    .disabled(iCloudSyncService.isSyncing || iCloudSyncPassword.isEmpty)

                    if let syncedAt = iCloudSyncService.remoteSnapshotDate {
                        HStack {
                            Text("Last Synced")
                            Spacer()
                            Text(syncedAt, style: .relative)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }

                    if iCloudSyncService.remoteSnapshotByteCount > 0 {
                        infoRow(
                            "Snapshot Size",
                            SubscriptionUserInfo.formatBytes(Int64(iCloudSyncService.remoteSnapshotByteCount))
                        )
                    }

                    Button(role: .destructive) {
                        focusedField = nil
                        presentDialog(.clearICloud)
                    } label: {
                        Label("Clear iCloud Snapshot", systemImage: "trash")
                    }
                    .disabled(iCloudSyncService.isSyncing)
                }

                if let message = iCloudStatusMessage {
                    Text(message)
                        .font(.caption)
                        .foregroundStyle(iCloudStatusIsError ? XenZTheme.rose : XenZTheme.emerald)
                }
                if let serviceError = iCloudSyncService.lastError, serviceError != iCloudStatusMessage {
                    Text(serviceError)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.rose)
                }
            } else {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "icloud.slash")
                        .font(.title3)
                        .foregroundStyle(XenZTheme.amber)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Unavailable on Unsigned / TrollStore Builds")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        Text("iCloud Key-Value Sync requires an iCloud-entitled App Store or Developer-signed build. Use Encrypted Backup (.xenzbackup) below to transfer profiles securely via Files or AirDrop.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 2)

                Button {
                    focusedField = nil
                    activeSheet = .backup
                } label: {
                    Label("Open Encrypted Backup (.xenzbackup)", systemImage: "externaldrive.badge.icloud")
                        .foregroundStyle(accent)
                }
            }
        } header: {
            Text("Encrypted iCloud Sync")
        } footer: {
            if iCloudSyncService.isAvailable {
                Text("Profiles are LZFSE-compressed and encrypted with 600,000 PBKDF2-HMAC-SHA256 + AES-256-GCM AAD before upload. Your password is never stored in iCloud.")
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var subscriptionsAndLiveActivitySection: some View {
        Section {
            Toggle("Auto-Update on Launch", isOn: binding(\.autoUpdateOnLaunch))
            Toggle("Usage (80%) & Expiry (3d) Alerts", isOn: Binding(
                get: { subscriptionService.settings.usageAlertsEnabled },
                set: { enabled in
                    subscriptionService.updateSettings { $0.usageAlertsEnabled = enabled }
                    if enabled {
                        Task {
                            _ = await SubscriptionAlertService.shared.requestPermissionIfNeeded()
                            notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                        }
                    }
                }
            ))

            if subscriptionService.settings.usageAlertsEnabled {
                HStack {
                    Text("Notification Permission")
                        .font(.subheadline)
                    Spacer()
                    Text(notificationStatusLabel)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(notificationStatusColor)
                }

                if notificationStatus == .denied {
                    Button {
                        if let settingsURL = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(settingsURL)
                        }
                    } label: {
                        Label("Open iOS Settings", systemImage: "gear")
                            .foregroundStyle(XenZTheme.amber)
                    }
                } else {
                    Button {
                        Task {
                            let sent = await SubscriptionAlertService.shared.sendTestNotification()
                            notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                            subscriptionService.showToast(
                                sent ? String(localized: "Test notification sent") : String(localized: "Enable notifications in iOS Settings")
                            )
                        }
                    } label: {
                        Label("Send Test Notification", systemImage: "bell.badge")
                            .foregroundStyle(accent)
                    }
                }
            }

            Toggle("Live Activity / Dynamic Island", isOn: binding(\.liveActivityEnabled))
            Picker("Log Level", selection: binding(\.logLevel)) {
                Text("Trace").tag("trace")
                Text("Debug").tag("debug")
                Text("Info").tag("info")
                Text("Warn").tag("warn")
                Text("Error").tag("error")
            }
        } header: {
            Text("Subscriptions, Alerts & Live Activity")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var securityAndPrivacySection: some View {
        Section {
            Toggle("App Lock (\(authManager.biometryDisplayName))", isOn: protectedToggleBinding(
                \.appLockEnabled,
                reason: "Authenticate to change App Lock."
            ))
            Toggle("Protect Secrets & QR Codes", isOn: protectedToggleBinding(
                \.lockSecretsOnly,
                reason: "Authenticate to change secret protection."
            ))
            Toggle("Send Device HWID to Subscription Panels", isOn: binding(\.sendDeviceHWID))
            Button {
                activeSheet = .vpnPrivacyConsent
            } label: {
                HStack {
                    Label("VPN Privacy & Data Consent", systemImage: "hand.raised.shield.fill")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(subscriptionService.settings.hasAcceptedVPNPrivacyConsent ? "Accepted" : "Review")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(subscriptionService.settings.hasAcceptedVPNPrivacyConsent ? XenZTheme.emerald : XenZTheme.amber)
                }
            }
            Button {
                focusedField = nil
                activeSheet = .backup
            } label: {
                HStack {
                    Label("Encrypted Backup & iCloud Sync", systemImage: "externaldrive.badge.icloud")
                        .foregroundStyle(accent)
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            infoRow("At-Rest Encryption", "AES-256-GCM + Data Protection")
            infoRow("Subscription Fetch", "TLS 1.2+ Ephemeral (HTTP Guard)")
            infoRow("IPC Authentication", "Mandatory Bearer + Host Guard")
        } header: {
            Text("Security, Privacy & Backup")
        } footer: {
            Text("Device HWID headers (x-hwid, x-device-os, x-ver-os, x-device-model) are off by default. Enable only if your provider enforces device limits.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var shortcutsSection: some View {
        Section("Shortcuts & Widgets") {
            ShortcutsLink()
            Text("Add XenZVPN widgets to your Home Screen, Lock Screen, or iOS 18 Control Center for one-tap VPN control.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .listRowBackground(XenZTheme.card)
    }

    private var diagnosticsAndResetSection: some View {
        Section("Diagnostics & Reset") {
            Button {
                activeSheet = .diagnostics
            } label: {
                HStack {
                    Label("Connection Diagnostics & Health", systemImage: "stethoscope")
                        .foregroundStyle(accent)
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Button(role: .destructive) {
                focusedField = nil
                presentDialog(.resetDefaults)
            } label: {
                Label("Reset Network Settings to Defaults", systemImage: "arrow.counterclockwise")
            }
            infoRow("Core Engine", "Xray-core \(LibXrayVersion())")
            infoRow("Go Runtime", LibXrayGoVersion())
            infoRow("Bundle ID", SharedContainerStore.shared.baseBundleIdentifier)
            infoRow("Tunnel ID", SharedContainerStore.shared.tunnelBundleIdentifier)
            infoRow("App Group", SharedContainerStore.shared.appGroupIdentifier)
            infoRow("Container", SharedContainerStore.shared.isUsingAppGroup ? "Shared App Group" : "Temp Fallback")
            infoRow("IPC Mode", SharedContainerStore.shared.ipcTransportDescription)
        }
        .listRowBackground(XenZTheme.card)
    }

    // MARK: - Helpers

    private func presentDialog(_ dialog: SettingsDialog) {
        lastDialog = dialog
        activeDialog = dialog
    }

    private func pushICloudSnapshot() {
        focusedField = nil
        let password = iCloudSyncPassword
        let snapshot = subscriptionService.currentAppStateSnapshot()
        iCloudStatusMessage = nil
        iCloudStatusIsError = false
        Task {
            do {
                try await iCloudSyncService.pushSnapshot(state: snapshot, password: password)
                iCloudStatusIsError = false
                iCloudStatusMessage = String(localized: "Encrypted snapshot synced to iCloud.")
                HapticsManager.connectSuccess()
            } catch {
                iCloudStatusIsError = true
                iCloudStatusMessage = error.localizedDescription
                HapticsManager.error()
            }
        }
    }

    private func pullICloudSnapshot() {
        focusedField = nil
        let password = iCloudSyncPassword
        iCloudStatusMessage = nil
        iCloudStatusIsError = false
        Task {
            do {
                if let restored = try await iCloudSyncService.pullSnapshot(password: password) {
                    subscriptionService.applyRestoredState(restored)
                    iCloudStatusIsError = false
                    iCloudStatusMessage = String(localized: "Profiles and settings restored from iCloud.")
                    HapticsManager.connectSuccess()
                } else {
                    iCloudStatusIsError = true
                    iCloudStatusMessage = String(localized: "No encrypted snapshot found in iCloud.")
                }
            } catch {
                iCloudStatusIsError = true
                iCloudStatusMessage = error.localizedDescription
                HapticsManager.error()
            }
        }
    }

    private var hasUnsyncedDNSSettings: Bool {
        let s = subscriptionService.settings
        return s.remoteDNS != lastAppliedRemoteDNS ||
            s.directDNS != lastAppliedDirectDNS ||
            s.enableFakeIP != lastAppliedFakeIP ||
            s.adBlockEnabled != lastAppliedAdBlockEnabled ||
            s.dnsPreset != lastAppliedDNSPreset
    }

    private func addAllowlistDomain() {
        focusedField = nil
        let cleaned = newAllowlistDomain
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !cleaned.isEmpty else { return }
        if !subscriptionService.settings.adBlockAllowlist.contains(cleaned) {
            subscriptionService.updateSettings { s in
                s.adBlockAllowlist.append(cleaned)
            }
            HapticsManager.selection()
        }
        newAllowlistDomain = ""
    }

    private func snapshotAppliedDNSSettings() {
        lastAppliedRemoteDNS = subscriptionService.settings.remoteDNS
        lastAppliedDirectDNS = subscriptionService.settings.directDNS
        lastAppliedFakeIP = subscriptionService.settings.enableFakeIP
        lastAppliedAdBlockEnabled = subscriptionService.settings.adBlockEnabled
        lastAppliedDNSPreset = subscriptionService.settings.dnsPreset
    }

    @MainActor
    private func applyChangesToActiveTunnel() {
        guard !isApplyingChanges else { return }
        isApplyingChanges = true
        HapticsManager.selection()
        let settings = subscriptionService.settings
        let dnsChanged = hasUnsyncedDNSSettings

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
                snapshotAppliedDNSSettings()
            } else if ok {
                snapshotAppliedDNSSettings()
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

    @MainActor
    private func setGamingMode(_ enabled: Bool) {
        guard enabled != subscriptionService.settings.gamingModeEnabled else { return }
        HapticsManager.selection()
        subscriptionService.updateSettings { s in
            s.gamingModeEnabled = enabled
            if enabled {
                s.enableMultiplex = false
            }
        }
        guard vpnManager.isConnected else {
            subscriptionService.showToast(
                enabled
                    ? String(localized: "Gaming Mode enabled (Mux disabled)")
                    : String(localized: "Gaming Mode disabled")
            )
            return
        }
        let settings = subscriptionService.settings
        let nodes = subscriptionService.activeNodesForConfig
        let activeNodeID = subscriptionService.activeNodeID
        let activeSubscription = subscriptionService.activeSubscription
        let dnsChanged = hasUnsyncedDNSSettings
        Task {
            let ok = await vpnManager.hotReload(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
            if ok && dnsChanged {
                _ = await vpnManager.flushLiveDNSCache()
                snapshotAppliedDNSSettings()
            } else if ok {
                snapshotAppliedDNSSettings()
            }
            if ok {
                HapticsManager.connectSuccess()
            } else {
                HapticsManager.error()
            }
            subscriptionService.showToast(
                ok
                    ? (enabled
                        ? String(localized: "Gaming Mode enabled (Mux disabled)")
                        : String(localized: "Gaming Mode disabled"))
                    : (vpnManager.lastError ?? String(localized: "Reload failed"))
            )
        }
    }

    @MainActor
    private func setWARPSelectiveMode(_ enabled: Bool) {
        guard enabled != subscriptionService.settings.warpSelectiveMode else { return }
        subscriptionService.updateSettings { $0.warpSelectiveMode = enabled }
        HapticsManager.selection()
        guard vpnManager.isConnected else { return }
        let settings = subscriptionService.settings
        let nodes = subscriptionService.activeNodesForConfig
        let activeNodeID = subscriptionService.activeNodeID
        let activeSubscription = subscriptionService.activeSubscription
        let dnsChanged = hasUnsyncedDNSSettings
        Task {
            let ok = await vpnManager.hotReload(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
            if ok && dnsChanged {
                _ = await vpnManager.flushLiveDNSCache()
                snapshotAppliedDNSSettings()
            } else if ok {
                snapshotAppliedDNSSettings()
            }
            if ok {
                HapticsManager.connectSuccess()
            } else {
                HapticsManager.error()
            }
            subscriptionService.showToast(
                ok
                    ? (enabled
                        ? String(localized: "Selective WARP Routing enabled")
                        : String(localized: "Selective WARP Routing disabled"))
                    : (vpnManager.lastError ?? String(localized: "Reload failed"))
            )
        }
    }

    @MainActor
    private func optimizeForDevice() {
        guard !isOptimizingHardware else { return }
        isOptimizingHardware = true
        Task {
            defer { isOptimizingHardware = false }
            let isCellular = await DeviceHardwareInfo.detectIsCellular()
            let rec = DeviceHardwareInfo.recommendedTuning(isCellular: isCellular)
            subscriptionService.updateSettings { s in
                s.tunStack = rec.tunStack
                s.tunMTU = rec.tunMTU
                s.urlTestIntervalSeconds = rec.urlTestIntervalSeconds
                s.liveActivityEnabled = rec.liveActivityEnabled
            }
            if rec.tunMTU >= 1280 {
                lastCustomMTU = rec.tunMTU
            }
            useCustomMTU = (MTUPreset.from(mtu: rec.tunMTU) == .custom)
            HapticsManager.connectSuccess()
            subscriptionService.showToast(rec.summary)
        }
    }

    private var notificationStatusLabel: String {
        switch notificationStatus {
        case .authorized: return String(localized: "Enabled")
        case .provisional: return String(localized: "Provisional")
        case .ephemeral: return String(localized: "Ephemeral")
        case .denied: return String(localized: "Denied")
        case .notDetermined: return String(localized: "Not Requested")
        @unknown default: return String(localized: "Unknown")
        }
    }

    private var notificationStatusColor: Color {
        switch notificationStatus {
        case .authorized, .provisional, .ephemeral: return XenZTheme.emerald
        case .denied: return XenZTheme.rose
        default: return XenZTheme.amber
        }
    }

    private var routingBadgeText: String {
        var tags: [String] = []
        if subscriptionService.settings.adBlockEnabled { tags.append("AdBlock") }
        if subscriptionService.settings.regionalBypass != .none { tags.append(subscriptionService.settings.regionalBypass.rawValue.uppercased()) }
        let overrideCount = subscriptionService.settings.serviceRoutingOverrides.values.filter { $0 != .default }.count
        if overrideCount > 0 { tags.append("\(overrideCount) svc") }
        if !subscriptionService.settings.customRules.isEmpty { tags.append("\(subscriptionService.settings.customRules.count) rules") }
        return tags.isEmpty ? String(localized: "Default") : tags.joined(separator: " • ")
    }

    private var onDemandBadgeText: String {
        if subscriptionService.settings.onDemandEnabled {
            return subscriptionService.settings.onDemandPolicy.displayName
        }
        return subscriptionService.settings.killSwitchEnabled ? String(localized: "Kill Switch") : String(localized: "Off")
    }

    private func binding<Value>(_ keyPath: WritableKeyPath<VPNSettings, Value>) -> Binding<Value> {
        Binding(
            get: { subscriptionService.settings[keyPath: keyPath] },
            set: { newValue in
                subscriptionService.updateSettings { $0[keyPath: keyPath] = newValue }
            }
        )
    }

    private func dnsSettingBinding<Value: Equatable>(_ keyPath: WritableKeyPath<VPNSettings, Value>) -> Binding<Value> {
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

    private func debouncedBinding<Value: Equatable>(_ keyPath: WritableKeyPath<VPNSettings, Value>) -> Binding<Value> {
        Binding(
            get: { subscriptionService.settings[keyPath: keyPath] },
            set: { newValue in
                if newValue != subscriptionService.settings[keyPath: keyPath] {
                    subscriptionService.updateSettingsDebounced { $0[keyPath: keyPath] = newValue }
                }
            }
        )
    }

    private func dnsDebouncedBinding<Value: Equatable>(_ keyPath: WritableKeyPath<VPNSettings, Value>) -> Binding<Value> {
        Binding(
            get: { subscriptionService.settings[keyPath: keyPath] },
            set: { newValue in
                if newValue != subscriptionService.settings[keyPath: keyPath] {
                    subscriptionService.updateSettingsDebounced { $0[keyPath: keyPath] = newValue }
                }
            }
        )
    }

    private func protectedToggleBinding(
        _ keyPath: WritableKeyPath<VPNSettings, Bool>,
        reason: String
    ) -> Binding<Bool> {
        Binding(
            get: { subscriptionService.settings[keyPath: keyPath] },
            set: { newValue in
                guard !isAuthenticatingSetting else { return }
                if newValue {
                    let check = authManager.validateSetupAvailability()
                    if !check.allowed {
                        HapticsManager.warning()
                        subscriptionService.showToast(
                            check.message ?? String(localized: "Set up Face ID, Touch ID, or a device passcode first.")
                        )
                        return
                    }
                }
                isAuthenticatingSetting = true
                Task {
                    defer { isAuthenticatingSetting = false }
                    let ok = await authManager.authenticate(reason: reason)
                    if ok {
                        subscriptionService.updateSettings { $0[keyPath: keyPath] = newValue }
                    } else {
                        HapticsManager.error()
                        subscriptionService.showToast(
                            authManager.authError ?? String(localized: "Authentication required to change this setting.")
                        )
                    }
                }
            }
        )
    }

    private func infoRow(_ title: LocalizedStringKey, _ value: String) -> some View {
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

    private func speedProfileButton(_ title: String, preset: SpeedPreset, apply: @escaping (inout VPNSettings) -> Void) -> some View {
        let isActive = activeSpeedPreset == preset
        return Button {
            HapticsManager.selection()
            subscriptionService.updateSettings(apply)
            let updatedMTU = subscriptionService.settings.tunMTU
            if updatedMTU >= 1280 {
                lastCustomMTU = updatedMTU
            }
            useCustomMTU = (MTUPreset.from(mtu: updatedMTU) == .custom)
            if !vpnManager.isConnected {
                _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
            }
            subscriptionService.showToast("Applied \(title) profile")
        } label: {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(isActive ? XenZTheme.onAccent : XenZTheme.textPrimary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .background(isActive ? accent : XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(isActive ? accent : XenZTheme.cardBorder, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private func urlTestPresetButton(_ label: String, value: String) -> some View {
        let isSelected = subscriptionService.settings.urlTestURL == value
        return Button(label) {
            HapticsManager.selection()
            subscriptionService.updateSettings { $0.urlTestURL = value }
        }
        .font(.caption2.weight(.semibold))
        .foregroundStyle(isSelected ? XenZTheme.onAccent : XenZTheme.textPrimary)
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(isSelected ? accent : XenZTheme.surfaceInset, in: Capsule())
        .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: isSelected ? 0 : 1))
        .buttonStyle(.plain)
    }

    private func dnsPresetButton(_ label: String, value: String) -> some View {
        let isSelected = subscriptionService.settings.directDNS == value
        return Button(label) {
            HapticsManager.selection()
            subscriptionService.updateSettings { $0.directDNS = value }
            if !vpnManager.isConnected {
                _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
            }
        }
        .font(.caption2.weight(.semibold))
        .foregroundStyle(isSelected ? XenZTheme.onAccent : XenZTheme.textPrimary)
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(isSelected ? accent : XenZTheme.surfaceInset, in: Capsule())
        .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: isSelected ? 0 : 1))
        .buttonStyle(.plain)
    }

    private static func currentWiFiIPv4Address() -> String? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = ptr {
            defer { ptr = current.pointee.ifa_next }
            let flags = Int32(current.pointee.ifa_flags)
            guard (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING),
                  (flags & IFF_LOOPBACK) == 0,
                  let addr = current.pointee.ifa_addr,
                  addr.pointee.sa_family == UInt8(AF_INET)
            else {
                continue
            }
            let name = String(cString: current.pointee.ifa_name)
            guard name == "en0" else { continue }

            var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let result = getnameinfo(
                addr,
                socklen_t(addr.pointee.sa_len),
                &hostBuffer,
                socklen_t(hostBuffer.count),
                nil,
                0,
                NI_NUMERICHOST
            )
            if result == 0 {
                let ip = String(decoding: hostBuffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                if !ip.isEmpty {
                    return ip
                }
            }
        }
        return nil
    }
}

struct VPNPrivacyConsentSheet: View {
    private static let privacyPolicyURL = URL(string: "https://github.com/Twenty-threeNTH/XenZVPNios#privacy-policy")!

    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    let onAccept: () -> Void

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    VStack(spacing: 10) {
                        Image(systemName: "hand.raised.shield.fill")
                            .font(.system(size: 46))
                            .foregroundStyle(accent)
                        Text("VPN Privacy & Data Consent")
                            .font(.title2.weight(.bold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .multilineTextAlignment(.center)
                        Text("Please review how XenZVPN handles your network traffic before installing the iOS VPN configuration.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.top, 8)

                    VStack(alignment: .leading, spacing: 12) {
                        consentRow(
                            icon: "iphone.and.arrow.forward",
                            color: accent,
                            title: "On-Device Tunnel Only",
                            detail: "XenZVPN runs Xray-core directly on your device inside an iOS Network Extension. No XenZVPN developer servers receive your traffic."
                        )
                        Divider().overlay(XenZTheme.cardBorder)
                        consentRow(
                            icon: "eye.slash.fill",
                            color: XenZTheme.emerald,
                            title: "Zero Telemetry & Zero Analytics",
                            detail: "No browsing history, DNS queries, connection logs, or advertising identifiers are collected or transmitted to third parties."
                        )
                        Divider().overlay(XenZTheme.cardBorder)
                        consentRow(
                            icon: "server.rack",
                            color: XenZTheme.amber,
                            title: "Your Selected Server & DNS",
                            detail: "Traffic is encrypted and routed strictly to the VPN server, subscription provider, or DNS resolver that you explicitly configure."
                        )
                        Divider().overlay(XenZTheme.cardBorder)
                        consentRow(
                            icon: "lock.fill",
                            color: XenZTheme.violet,
                            title: "Local Encrypted Storage",
                            detail: "Profiles and active configs are protected on-device with AES-256-GCM and iOS Data Protection. Diagnostic exports automatically redact secrets."
                        )
                    }
                    .padding(16)
                    .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))

                    Button {
                        onAccept()
                        dismiss()
                    } label: {
                        Text("I Understand & Accept")
                            .font(.headline)
                            .foregroundStyle(XenZTheme.onAccent)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .background(accent, in: RoundedRectangle(cornerRadius: 14))
                    }
                    .padding(.top, 4)

                    Link("Privacy Policy", destination: Self.privacyPolicyURL)
                        .font(.footnote.weight(.medium))
                        .foregroundStyle(accent)
                        .frame(maxWidth: .infinity)

                    Button("Not Now", role: .cancel) {
                        dismiss()
                    }
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                }
                .padding(20)
            }
            .background(XenZTheme.background)
            .navigationTitle("Privacy Consent")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    private func consentRow(icon: String, color: Color, title: LocalizedStringKey, detail: LocalizedStringKey) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundStyle(color)
                .frame(width: 26)
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}
