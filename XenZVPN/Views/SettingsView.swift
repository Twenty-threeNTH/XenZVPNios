import AppIntents
import Libbox
import SwiftUI
import XenZCore

struct SettingsView: View {
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var storeKitManager: StoreKitManager
    @EnvironmentObject private var authManager: BiometricAuthManager

    @State private var showPaywall = false
    @State private var showDiagnostics = false
    @State private var showBackupSheet = false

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
                            Task {
                                let ok = await vpnManager.hotReload(
                                    nodes: subscriptionService.activeNodesForConfig,
                                    activeNodeID: subscriptionService.activeNodeID,
                                    activeSubscription: subscriptionService.activeSubscription,
                                    settings: subscriptionService.settings
                                )
                                subscriptionService.showToast(
                                    ok ? "Settings applied to active tunnel" : (vpnManager.lastError ?? "Reload failed")
                                )
                            }
                        } label: {
                            HStack {
                                Label("Apply Changes to Active Tunnel", systemImage: "arrow.triangle.2.circlepath")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(XenZTheme.cyan)
                                Spacer()
                                Image(systemName: "bolt.fill")
                                    .font(.caption)
                                    .foregroundStyle(XenZTheme.cyan)
                            }
                        }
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

                    Stepper("TUN MTU: \(subscriptionService.settings.tunMTU)", value: binding(\.tunMTU), in: 1280...9000, step: 10)

                    Toggle("Bypass LAN & Private IPs", isOn: binding(\.bypassLAN))
                    Toggle("Enable IPv6 Tunnel", isOn: binding(\.enableIPv6))
                    Toggle("Auto-Select Fastest (urltest)", isOn: binding(\.autoSelectFastest))

                    Button {
                        let rec = DeviceHardwareInfo.recommendedTuning()
                        subscriptionService.updateSettings { s in
                            s.tunStack = rec.tunStack
                            s.tunMTU = rec.tunMTU
                            s.urlTestIntervalSeconds = rec.urlTestIntervalSeconds
                            s.liveActivityEnabled = rec.liveActivityEnabled
                        }
                        subscriptionService.showToast(rec.summary)
                    } label: {
                        Label("Optimize for This Device", systemImage: "cpu.fill")
                            .foregroundStyle(XenZTheme.emerald)
                    }
                } header: {
                    Text("Routing & Tunnel")
                } footer: {
                    Text("Kill Switch blocks non-VPN traffic if the tunnel drops. Reconnect or apply settings for tunnel changes to take effect.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    HStack(spacing: 8) {
                        speedProfileButton("Low Latency") { s in
                            s.tunMTU = 1360
                            s.tunStack = .mixed
                            s.blockQUIC = true
                            s.enableFakeIP = true
                            s.enableTCPFastOpen = false
                            s.enableMultiplex = false
                            s.remoteDNS = "tcp://8.8.8.8"
                            s.urlTestURL = "https://www.gstatic.com/generate_204"
                        }
                        speedProfileButton("Balanced") { s in
                            s.tunMTU = 1380
                            s.tunStack = .mixed
                            s.blockQUIC = true
                            s.enableFakeIP = false
                            s.enableTCPFastOpen = false
                            s.enableMultiplex = false
                        }
                        speedProfileButton("Compat") { s in
                            s.tunMTU = 1280
                            s.tunStack = .system
                            s.blockQUIC = false
                            s.enableFakeIP = false
                            s.enableTCPFastOpen = false
                            s.enableMultiplex = false
                        }
                    }
                    .padding(.vertical, 2)

                    Toggle("Block QUIC (Force Fast TCP)", isOn: binding(\.blockQUIC))
                    Toggle("FakeIP Instant DNS", isOn: binding(\.enableFakeIP))
                    Toggle("TCP Fast Open", isOn: binding(\.enableTCPFastOpen))
                    Toggle("Multiplex (h2mux — sing-box only)", isOn: binding(\.enableMultiplex))
                } header: {
                    Text("Speed & Protocol Tuning")
                } footer: {
                    Text("Low Latency uses FakeIP (0ms DNS), MTU 1360, TFO, TCP DNS, and HTTP 204 urltest without h2mux HoL blocking. Balanced keeps MTU 1400 and Block QUIC. Use Compat on restrictive networks.")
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
                                urlTestPresetButton("Cloudflare HTTP", value: "http://cp.cloudflare.com/generate_204")
                                urlTestPresetButton("Google HTTP", value: "http://www.gstatic.com/generate_204")
                                urlTestPresetButton("Google HTTPS", value: "https://www.gstatic.com/generate_204")
                            }
                        }
                    }
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    HStack {
                        Text("Remote DNS")
                        Spacer()
                        TextField("tcp://8.8.8.8", text: debouncedBinding(\.remoteDNS))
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
                        TextField("local", text: debouncedBinding(\.directDNS))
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
                    Button(role: .destructive) {
                        let dir = SharedContainerStore.shared.workingDirectory
                        for name in ["cache.db", "cache.db-wal", "cache.db-shm"] {
                            try? FileManager.default.removeItem(at: dir.appendingPathComponent(name))
                        }
                        subscriptionService.showToast("DNS cache cleared. Reconnect to apply.")
                    } label: {
                        Label("Flush DNS Cache", systemImage: "trash")
                    }
                } header: {
                    Text("DNS")
                } footer: {
                    Text("For Cloudflare CDN/Worker VLESS nodes, tcp://8.8.8.8 Remote DNS and http://www.gstatic.com/generate_204 URLTest often work more reliably than 1.1.1.1.")
                }
                .listRowBackground(XenZTheme.card)

                Section("Subscriptions, Alerts & Live Activity") {
                    Toggle("Auto-Update on Launch", isOn: binding(\.autoUpdateOnLaunch))
                    Toggle("Usage (80%) & Expiry (3d) Alerts", isOn: binding(\.usageAlertsEnabled))
                    Toggle("Live Activity / Dynamic Island", isOn: binding(\.liveActivityEnabled))
                    Picker("Log Level", selection: binding(\.logLevel)) {
                        Text("Trace").tag("trace")
                        Text("Debug").tag("debug")
                        Text("Info").tag("info")
                        Text("Warn").tag("warn")
                        Text("Error").tag("error")
                    }
                }
                .listRowBackground(XenZTheme.card)

                Section("Security, Privacy & Backup") {
                    Toggle("App Lock (\(authManager.biometryDisplayName))", isOn: protectedToggleBinding(
                        \.appLockEnabled,
                        reason: "Authenticate to change App Lock."
                    ))
                    Toggle("Protect Secrets & QR Codes", isOn: protectedToggleBinding(
                        \.lockSecretsOnly,
                        reason: "Authenticate to change secret protection."
                    ))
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
                }
                .listRowBackground(XenZTheme.card)

                Section("Shortcuts & Widgets") {
                    ShortcutsLink()
                    Text("Add XenZVPN widgets to your Home Screen, Lock Screen, or iOS 18 Control Center for one-tap VPN control.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .listRowBackground(XenZTheme.card)

                Section("Diagnostics") {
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

    private func speedProfileButton(_ title: String, apply: @escaping (inout VPNSettings) -> Void) -> some View {
        Button {
            subscriptionService.updateSettings(apply)
            subscriptionService.showToast("Applied \(title) profile")
        } label: {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .background(XenZTheme.background, in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(XenZTheme.cardBorder, lineWidth: 1))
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
