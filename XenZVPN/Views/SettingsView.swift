import AppIntents
import Libbox
import SwiftUI
import UIKit
import UserNotifications
import XenZCore

private enum SpeedPreset: String {
    case lowLatency = "Low Latency"
    case balanced = "Balanced"
    case compat = "Compat"
}

struct SettingsView: View {
    @Environment(\.scenePhase) private var scenePhase
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var storeKitManager: StoreKitManager
    @EnvironmentObject private var authManager: BiometricAuthManager

    @State private var showPaywall = false
    @State private var showDiagnostics = false
    @State private var showBackupSheet = false
    @State private var showResetDefaultsConfirm = false
    @State private var isApplyingChanges = false
    @State private var isOptimizingHardware = false
    @State private var lastCustomMTU: Int = 1360
    @State private var notificationStatus: UNAuthorizationStatus = .notDetermined
    @State private var lastAppliedRemoteDNS = ""
    @State private var lastAppliedDirectDNS = ""
    @State private var lastAppliedFakeIP = false

    private var activeSpeedPreset: SpeedPreset? {
        let s = subscriptionService.settings
        if s.tunStack == .system &&
            s.tunMTU == 1360 &&
            s.blockQUIC == true &&
            s.enableFakeIP == true &&
            s.enableTCPFastOpen == false &&
            s.enableMultiplex == false &&
            s.remoteDNS == "tcp://8.8.8.8" &&
            s.urlTestURL == "https://www.gstatic.com/generate_204"
        {
            return .lowLatency
        }
        if s.tunStack == .system &&
            s.tunMTU == 0 &&
            s.blockQUIC == true &&
            s.enableFakeIP == false &&
            s.enableTCPFastOpen == false &&
            s.enableMultiplex == false &&
            s.remoteDNS == "https://dns.google/dns-query" &&
            s.urlTestURL == "https://www.gstatic.com/generate_204"
        {
            return .balanced
        }
        if s.tunStack == .mixed &&
            s.tunMTU == 1280 &&
            s.blockQUIC == false &&
            s.enableFakeIP == false &&
            s.enableTCPFastOpen == false &&
            s.enableMultiplex == false &&
            s.remoteDNS == "tcp://8.8.8.8" &&
            s.urlTestURL == "https://www.gstatic.com/generate_204"
        {
            return .compat
        }
        return nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Button {
                        showPaywall = true
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: storeKitManager.isPro ? "crown.fill" : "sparkles")
                                .font(.title2)
                                .foregroundStyle(storeKitManager.isPro ? XenZTheme.amber : XenZTheme.cyan)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(storeKitManager.isPro ? "XenZVPN Pro Unlocked" : "XenZVPN Pro")
                                    .font(.headline)
                                    .foregroundStyle(.white)
                                Text(storeKitManager.isPro ? "All Pro features enabled • Lifetime" : "StoreKit 2 subscription scaffolding & plans")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if storeKitManager.isPro {
                                Text("PRO")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(.black)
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

                if vpnManager.isConnected {
                    Section {
                        Button {
                            applyChangesToActiveTunnel()
                        } label: {
                            HStack {
                                if isApplyingChanges {
                                    ProgressView()
                                        .tint(XenZTheme.cyan)
                                    Text("Applying Changes…")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(XenZTheme.cyan)
                                } else {
                                    Label("Apply Changes to Active Tunnel", systemImage: "arrow.triangle.2.circlepath")
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(XenZTheme.cyan)
                                }
                                Spacer()
                                if !isApplyingChanges {
                                    Image(systemName: "bolt.fill")
                                        .font(.caption)
                                        .foregroundStyle(XenZTheme.cyan)
                                }
                            }
                        }
                        .disabled(isApplyingChanges)
                    }
                    .listRowBackground(XenZTheme.card)
                }

                Section {
                    NavigationLink {
                        RoutingRulesView()
                    } label: {
                        HStack {
                            Label("Smart Routing & Rules", systemImage: "line.3.horizontal.decrease.circle")
                                .foregroundStyle(.white)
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
                                .foregroundStyle(.white)
                            Spacer()
                            Text(onDemandBadgeText)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    Picker("TUN Stack", selection: binding(\.tunStack)) {
                        ForEach(TUNStack.allCases) { stack in
                            Text(stack.displayName).tag(stack)
                        }
                    }

                    Toggle("Auto TUN MTU (4064)", isOn: Binding(
                        get: { subscriptionService.settings.tunMTU == 0 },
                        set: { useAuto in
                            if useAuto {
                                if subscriptionService.settings.tunMTU >= 1280 {
                                    lastCustomMTU = subscriptionService.settings.tunMTU
                                }
                                subscriptionService.updateSettings { $0.tunMTU = 0 }
                            } else {
                                let restored = max(1280, min(9000, lastCustomMTU))
                                subscriptionService.updateSettings { $0.tunMTU = restored }
                            }
                        }
                    ))

                    if subscriptionService.settings.tunMTU == 0 {
                        infoRow("Effective TUN MTU", "Auto (4064)")
                    } else {
                        Stepper(
                            "TUN MTU: \(subscriptionService.settings.tunMTU)",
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
                    }

                    Toggle("Bypass LAN & Private IPs", isOn: binding(\.bypassLAN))
                    Toggle("Bypass Apple Push & System Services", isOn: binding(\.bypassAPNs))
                    Toggle("Auto-Verify Exit IP", isOn: binding(\.autoVerifyIP))
                    Toggle("Enable IPv6 Tunnel", isOn: binding(\.enableIPv6))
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
                    Text("Routing & Tunnel")
                } footer: {
                    Text("Auto MTU uses 4064 bytes for optimal iOS utun throughput. Bypass Apple Push & System Services keeps APNs, iCloud/push, and iOS Software Updates direct.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    HStack(spacing: 8) {
                        speedProfileButton("Low Latency", preset: .lowLatency) { s in
                            s.tunStack = .system
                            s.tunMTU = 1360
                            s.blockQUIC = true
                            s.enableFakeIP = true
                            s.enableTCPFastOpen = false
                            s.enableMultiplex = false
                            s.remoteDNS = "tcp://8.8.8.8"
                            s.urlTestURL = "https://www.gstatic.com/generate_204"
                        }
                        speedProfileButton("Balanced", preset: .balanced) { s in
                            s.tunStack = .system
                            s.tunMTU = 0
                            s.blockQUIC = true
                            s.enableFakeIP = false
                            s.enableTCPFastOpen = false
                            s.enableMultiplex = false
                            s.remoteDNS = "https://dns.google/dns-query"
                            s.urlTestURL = "https://www.gstatic.com/generate_204"
                        }
                        speedProfileButton("Compat", preset: .compat) { s in
                            s.tunStack = .mixed
                            s.tunMTU = 1280
                            s.blockQUIC = false
                            s.enableFakeIP = false
                            s.enableTCPFastOpen = false
                            s.enableMultiplex = false
                            s.remoteDNS = "tcp://8.8.8.8"
                            s.urlTestURL = "https://www.gstatic.com/generate_204"
                        }
                    }
                    .padding(.vertical, 2)

                    Toggle("Block QUIC (Force Fast TCP)", isOn: binding(\.blockQUIC))
                    Toggle("FakeIP Instant DNS", isOn: dnsSettingBinding(\.enableFakeIP))
                    Toggle("TCP Fast Open", isOn: binding(\.enableTCPFastOpen))
                    Toggle("Multiplex (h2mux — sing-box only)", isOn: binding(\.enableMultiplex))
                } header: {
                    Text("Speed & Protocol Tuning")
                } footer: {
                    Text("Low Latency / Gaming uses System stack, FakeIP (0ms DNS), MTU 1360, Block QUIC, and TCP 8.8.8.8 without TFO/h2mux. Balanced uses System stack, Auto MTU (4064), Block QUIC, and Google DoH. Compat uses Mixed stack, MTU 1280, and allows QUIC for restrictive networks.")
                }
                .listRowBackground(XenZTheme.card)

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

                Section {
                    HStack {
                        Text("Remote DNS")
                        Spacer()
                        TextField("https://dns.google/dns-query", text: dnsDebouncedBinding(\.remoteDNS))
                            .multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.subheadline.monospaced())
                    }
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            Text("Remote")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            remoteDNSPresetButton("Google DoH", value: "https://dns.google/dns-query")
                            remoteDNSPresetButton("8.8.8.8 TCP", value: "tcp://8.8.8.8")
                            remoteDNSPresetButton("1.1.1.1 TCP", value: "tcp://1.1.1.1")
                            remoteDNSPresetButton("1.1.1.1 DoH", value: "https://1.1.1.1/dns-query")
                            remoteDNSPresetButton("8.8.8.8 DoH", value: "https://8.8.8.8/dns-query")
                            remoteDNSPresetButton("Quad9 DoH", value: "https://9.9.9.9/dns-query")
                            remoteDNSPresetButton("1.1.1.1 UDP", value: "udp://1.1.1.1")
                        }
                    }
                    HStack {
                        Text("Direct DNS")
                        Spacer()
                        TextField("local", text: dnsDebouncedBinding(\.directDNS))
                            .multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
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
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "sparkles")
                            .font(.subheadline)
                            .foregroundStyle(XenZTheme.emerald)
                            .padding(.top, 2)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Auto-Flush DNS Cache")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.white)
                            Text("Stale DNS cache is cleared automatically on connect, node switch, DNS changes, and Wi-Fi/Cellular transitions.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 2)
                } header: {
                    Text("DNS")
                } footer: {
                    Text("Google DoH (https://dns.google/dns-query) works reliably across Cloudflare Workers and standard nodes. Use tcp://8.8.8.8 for Low Latency / Gaming.")
                }
                .listRowBackground(XenZTheme.card)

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
                                        sent ? "Test notification sent" : "Enable notifications in iOS Settings"
                                    )
                                }
                            } label: {
                                Label("Send Test Notification", systemImage: "bell.badge")
                                    .foregroundStyle(XenZTheme.cyan)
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
                        showBackupSheet = true
                    } label: {
                        HStack {
                            Label("Encrypted Backup & iCloud Sync", systemImage: "externaldrive.badge.icloud")
                                .foregroundStyle(XenZTheme.cyan)
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    infoRow("At-Rest Encryption", "iOS Data Protection + No iCloud Backup")
                    infoRow("Subscription Fetch", "TLS 1.2+ Ephemeral (No Downgrades)")
                    infoRow("IPC Authentication", "Per-Session 256-bit Random Secret")
                } header: {
                    Text("Security, Privacy & Backup")
                } footer: {
                    Text("Device HWID headers (x-hwid, x-device-os, x-ver-os, x-device-model) are off by default. Enable only if your provider enforces device limits.")
                }
                .listRowBackground(XenZTheme.card)

                Section("Shortcuts & Widgets") {
                    ShortcutsLink()
                    Text("Add XenZVPN widgets to your Home Screen, Lock Screen, or iOS 18 Control Center for one-tap VPN control.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .listRowBackground(XenZTheme.card)

                Section("Diagnostics & Reset") {
                    Button {
                        showDiagnostics = true
                    } label: {
                        HStack {
                            Label("Connection Diagnostics & Health", systemImage: "stethoscope")
                                .foregroundStyle(XenZTheme.cyan)
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Button(role: .destructive) {
                        showResetDefaultsConfirm = true
                    } label: {
                        Label("Reset Network Settings to Defaults", systemImage: "arrow.counterclockwise")
                    }
                    infoRow("Core Engine", "sing-box \(LibboxVersion())")
                    infoRow("Bundle ID", SharedContainerStore.shared.baseBundleIdentifier)
                    infoRow("Tunnel ID", SharedContainerStore.shared.tunnelBundleIdentifier)
                    infoRow("App Group", SharedContainerStore.shared.appGroupIdentifier)
                    infoRow("Container", SharedContainerStore.shared.isUsingAppGroup ? "Shared App Group" : "Temp Fallback")
                    infoRow("IPC Mode", SharedContainerStore.shared.ipcTransportDescription)
                }
                .listRowBackground(XenZTheme.card)
            }
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Settings")
            .onAppear {
                if subscriptionService.settings.tunMTU >= 1280 {
                    lastCustomMTU = subscriptionService.settings.tunMTU
                }
                if lastAppliedRemoteDNS.isEmpty {
                    snapshotAppliedDNSSettings()
                }
                Task {
                    notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                }
            }
            .onChange(of: scenePhase) { newPhase in
                if newPhase == .active {
                    Task {
                        notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                    }
                }
            }
            .onDisappear {
                subscriptionService.save()
            }
            .sheet(isPresented: $showPaywall) {
                PaywallView()
            }
            .sheet(isPresented: $showDiagnostics) {
                DiagnosticsView()
            }
            .sheet(isPresented: $showBackupSheet) {
                BackupRestoreSheet()
            }
            .confirmationDialog(
                "Reset Network Settings?",
                isPresented: $showResetDefaultsConfirm,
                titleVisibility: .visible
            ) {
                Button("Reset to Defaults", role: .destructive) {
                    subscriptionService.updateSettings { $0.resetNetworkDefaults() }
                    if !vpnManager.isConnected {
                        _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                    }
                    subscriptionService.showToast("Network settings reset to defaults")
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Resets TUN stack, Auto MTU (4064), DNS, Speed Tuning, and URLTest defaults. Keeps subscriptions, Kill Switch, On-Demand, custom rules, App Lock, and HWID preference intact.")
            }
        }
    }

    private func snapshotAppliedDNSSettings() {
        lastAppliedRemoteDNS = subscriptionService.settings.remoteDNS
        lastAppliedDirectDNS = subscriptionService.settings.directDNS
        lastAppliedFakeIP = subscriptionService.settings.enableFakeIP
    }

    @MainActor
    private func applyChangesToActiveTunnel() {
        guard !isApplyingChanges else { return }
        isApplyingChanges = true
        let settings = subscriptionService.settings
        let dnsChanged = settings.remoteDNS != lastAppliedRemoteDNS ||
            settings.directDNS != lastAppliedDirectDNS ||
            settings.enableFakeIP != lastAppliedFakeIP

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
            subscriptionService.showToast(
                ok
                    ? (dnsChanged ? "Settings applied & DNS cache flushed" : "Settings applied to active tunnel")
                    : (vpnManager.lastError ?? "Reload failed")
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
            subscriptionService.showToast(rec.summary)
        }
    }

    private var notificationStatusLabel: String {
        switch notificationStatus {
        case .authorized: return "Enabled"
        case .provisional: return "Provisional"
        case .ephemeral: return "Ephemeral"
        case .denied: return "Denied"
        case .notDetermined: return "Not Requested"
        @unknown default: return "Unknown"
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
        if !subscriptionService.settings.customRules.isEmpty { tags.append("\(subscriptionService.settings.customRules.count) rules") }
        return tags.isEmpty ? "Default" : tags.joined(separator: " • ")
    }

    private var onDemandBadgeText: String {
        if subscriptionService.settings.onDemandEnabled {
            return subscriptionService.settings.onDemandPolicy.displayName
        }
        return subscriptionService.settings.killSwitchEnabled ? "Kill Switch" : "Off"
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
                    if !vpnManager.isConnected {
                        _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                    }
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
                if newValue && !authManager.canAuthenticateDevice {
                    subscriptionService.showToast("Set up Face ID, Touch ID, or a device passcode first.")
                    return
                }
                Task {
                    let ok = await authManager.authenticate(reason: reason)
                    if ok {
                        subscriptionService.updateSettings { $0[keyPath: keyPath] = newValue }
                    } else {
                        subscriptionService.showToast("Authentication required to change this setting.")
                    }
                }
            }
        )
    }

    private func infoRow(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title)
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
            subscriptionService.updateSettings(apply)
            if subscriptionService.settings.tunMTU >= 1280 {
                lastCustomMTU = subscriptionService.settings.tunMTU
            }
            if !vpnManager.isConnected {
                _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
            }
            subscriptionService.showToast("Applied \(title) profile")
        } label: {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(isActive ? .black : .white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .background(isActive ? XenZTheme.cyan : XenZTheme.background, in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(isActive ? XenZTheme.cyan : XenZTheme.cardBorder, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private func urlTestPresetButton(_ label: String, value: String) -> some View {
        let isSelected = subscriptionService.settings.urlTestURL == value
        return Button(label) {
            subscriptionService.updateSettings { $0.urlTestURL = value }
        }
        .font(.caption2.weight(.semibold))
        .foregroundStyle(isSelected ? .black : .white)
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(isSelected ? XenZTheme.cyan : XenZTheme.background, in: Capsule())
        .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: isSelected ? 0 : 1))
        .buttonStyle(.plain)
    }

    private func remoteDNSPresetButton(_ label: String, value: String) -> some View {
        let isSelected = subscriptionService.settings.remoteDNS == value
        return Button(label) {
            subscriptionService.updateSettings { $0.remoteDNS = value }
            if !vpnManager.isConnected {
                _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
            }
        }
        .font(.caption2.weight(.semibold))
        .foregroundStyle(isSelected ? .black : .white)
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(isSelected ? XenZTheme.cyan : XenZTheme.background, in: Capsule())
        .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: isSelected ? 0 : 1))
        .buttonStyle(.plain)
    }

    private func dnsPresetButton(_ label: String, value: String) -> some View {
        let isSelected = subscriptionService.settings.directDNS == value
        return Button(label) {
            subscriptionService.updateSettings { $0.directDNS = value }
            if !vpnManager.isConnected {
                _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
            }
        }
        .font(.caption2.weight(.semibold))
        .foregroundStyle(isSelected ? .black : .white)
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(isSelected ? XenZTheme.cyan : XenZTheme.background, in: Capsule())
        .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: isSelected ? 0 : 1))
        .buttonStyle(.plain)
    }
}
