import Libbox
import SwiftUI
import UniformTypeIdentifiers
import XenZCore

struct SettingsView: View {
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var storeKitManager: StoreKitManager

    @State private var showPaywall = false
    @State private var showDiagnostics = false
    @State private var trustedSSIDText = ""
    @State private var showBackupImporter = false
    @AppStorage("autoFailover") private var autoFailover = true
    @State private var bypassDomainsText = ""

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
                                await vpnManager.hotReload(
                                    nodes: subscriptionService.activeNodesForConfig,
                                    activeNodeID: subscriptionService.activeNodeID,
                                    activeSubscription: subscriptionService.activeSubscription,
                                    settings: subscriptionService.settings
                                )
                                subscriptionService.showToast("Settings applied")
                            }
                        } label: {
                            Label("Apply Changes to Active Tunnel", systemImage: "arrow.triangle.2.circlepath")
                                .foregroundStyle(XenZTheme.amber)
                        }
                    } footer: {
                        Text("Tunnel, DNS and speed changes take effect after applying. Kill Switch needs a manual reconnect.")
                    }
                    .listRowBackground(XenZTheme.card)
                }

                Section {
                    profileButton("Balanced (Recommended)") { $0.tunMTU = 1400; $0.tunStack = .mixed; $0.blockQUIC = true; $0.enableFakeIP = false; $0.enableTCPFastOpen = false; $0.enableMultiplex = false }
                    profileButton("Turbo (Max Speed)") { $0.tunMTU = 1400; $0.tunStack = .system; $0.blockQUIC = true; $0.enableFakeIP = true; $0.enableTCPFastOpen = true; $0.enableMultiplex = false }
                    profileButton("Compatibility (Strict ISP)") { $0.tunMTU = 1280; $0.tunStack = .gvisor; $0.blockQUIC = true; $0.enableFakeIP = false; $0.enableTCPFastOpen = false; $0.enableMultiplex = false }
                    Toggle("Block QUIC (faster over TCP proxies)", isOn: binding(\.blockQUIC))
                    Toggle("FakeIP (instant DNS)", isOn: binding(\.enableFakeIP))
                    Toggle("TCP Fast Open", isOn: binding(\.enableTCPFastOpen))
                    Toggle("Multiplex (h2mux)", isOn: binding(\.enableMultiplex))
                    Toggle("Ad & Tracker Blocker", isOn: binding(\.blockAds))
                    NavigationLink("Routing Rules (Direct / Proxy / Block)") { RoutingRulesView() }
                    NavigationLink("VPN Speed Test") { SpeedTestView() }
                    NavigationLink("Live Connections") { ConnectionsView() }
                    Toggle("Auto-failover to fastest server", isOn: $autoFailover)
                } header: {
                    Text("Speed & Features")
                } footer: {
                    Text("FakeIP is skipped automatically for WireGuard nodes. Multiplex is skipped for Vision flows.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Picker("TUN Stack", selection: binding(\.tunStack)) {
                        ForEach(TUNStack.allCases) { stack in
                            Text(stack.displayName).tag(stack)
                        }
                    }

                    Stepper("TUN MTU: \(subscriptionService.settings.tunMTU)", value: binding(\.tunMTU), in: 1280...9000, step: 10)

                    Toggle("Bypass LAN & Private IPs", isOn: binding(\.bypassLAN))
                    Toggle("Enable IPv6 Tunnel", isOn: binding(\.enableIPv6))
                    Toggle("Auto-Select Fastest (urltest)", isOn: binding(\.autoSelectFastest))
                    Toggle("Kill Switch (includeAllNetworks)", isOn: binding(\.killSwitchEnabled))
                    Toggle("Connect On Demand", isOn: Binding(
                        get: { subscriptionService.settings.onDemandEnabled },
                        set: { value in
                            subscriptionService.updateSettings { $0.onDemandEnabled = value }
                            refreshOnDemand()
                        }
                    ))
                    if subscriptionService.settings.onDemandEnabled {
                        Toggle("  Auto-connect on Wi-Fi", isOn: Binding(
                            get: { subscriptionService.settings.onDemandWiFi },
                            set: { v in subscriptionService.updateSettings { $0.onDemandWiFi = v }; refreshOnDemand() }
                        ))
                        Toggle("  Auto-connect on Cellular", isOn: Binding(
                            get: { subscriptionService.settings.onDemandCellular },
                            set: { v in subscriptionService.updateSettings { $0.onDemandCellular = v }; refreshOnDemand() }
                        ))
                        TextField("Trusted Wi-Fi names (comma separated)", text: $trustedSSIDText)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.subheadline)
                            .onSubmit {
                                let names = trustedSSIDText.split(separator: ",")
                                    .map { $0.trimmingCharacters(in: .whitespaces) }
                                    .filter { !$0.isEmpty }
                                subscriptionService.updateSettings { $0.trustedSSIDs = names }
                                refreshOnDemand()
                            }
                    }
                } header: {
                    Text("Routing & Tunnel")
                } footer: {
                    Text("Kill Switch blocks non-VPN traffic if the tunnel drops. Requires reconnecting to take effect.")
                }
                .listRowBackground(XenZTheme.card)

                Section("DNS") {
                    HStack {
                        Text("Remote DNS")
                        Spacer()
                        TextField("1.1.1.1", text: binding(\.remoteDNS))
                            .multilineTextAlignment(.trailing)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.subheadline.monospaced())
                    }
                    HStack(spacing: 8) {
                        Text("Remote")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        remoteDNSPresetButton("1.1.1.1 DoH", value: "https://1.1.1.1/dns-query")
                        remoteDNSPresetButton("8.8.8.8 DoH", value: "https://8.8.8.8/dns-query")
                        remoteDNSPresetButton("Quad9 DoH", value: "https://9.9.9.9/dns-query")
                        remoteDNSPresetButton("1.1.1.1 UDP", value: "1.1.1.1")
                    }
                    Button(role: .destructive) {
                        let dir = SharedContainerStore.shared.workingDirectory
                        for n in ["cache.db", "cache.db-wal", "cache.db-shm"] {
                            try? FileManager.default.removeItem(at: dir.appendingPathComponent(n))
                        }
                        subscriptionService.showToast("DNS cache cleared. Reconnect to apply.")
                    } label: {
                        Label("Flush DNS Cache", systemImage: "trash")
                    }
                    HStack {
                        Text("Direct DNS")
                        Spacer()
                        TextField("local", text: binding(\.directDNS))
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
                }
                .listRowBackground(XenZTheme.card)

                Section("Custom Bypass Domains") {
                    TextField("example.com, internal.local", text: $bypassDomainsText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.subheadline.monospaced())
                        .onChange(of: bypassDomainsText) { newValue in
                            let domains = newValue
                                .split(separator: ",")
                                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                                .filter { !$0.isEmpty }
                            subscriptionService.updateSettings { $0.customBypassDomains = domains }
                        }
                }
                .listRowBackground(XenZTheme.card)

                Section("Subscriptions & Logging") {
                    Toggle("Auto-Update on Launch", isOn: binding(\.autoUpdateOnLaunch))
                    Picker("Log Level", selection: binding(\.logLevel)) {
                        Text("Trace").tag("trace")
                        Text("Debug").tag("debug")
                        Text("Info").tag("info")
                        Text("Warn").tag("warn")
                        Text("Error").tag("error")
                    }
                }
                .listRowBackground(XenZTheme.card)

                Section("Security & Privacy") {
                    infoRow("At-Rest Encryption", "iOS Data Protection + No iCloud Backup")
                    infoRow("Subscription Fetch", "TLS 1.2+ Ephemeral (No Downgrades)")
                    infoRow("IPC Authentication", "Per-Session 256-bit Random Secret")
                }
                .listRowBackground(XenZTheme.card)

                Section("Backup") {
                    if let url = backupFileURL() {
                        ShareLink(item: url) {
                            Label("Export Backup (subscriptions + settings)", systemImage: "square.and.arrow.up")
                        }
                    }
                    Button {
                        showBackupImporter = true
                    } label: {
                        Label("Import Backup", systemImage: "square.and.arrow.down")
                    }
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
            .onAppear {
                bypassDomainsText = subscriptionService.settings.customBypassDomains.joined(separator: ", ")
            }
            .sheet(isPresented: $showPaywall) {
                PaywallView()
            }
            .fileImporter(isPresented: $showBackupImporter, allowedContentTypes: [.json]) { result in
                guard case let .success(url) = result else { return }
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                if let data = try? Data(contentsOf: url) {
                    subscriptionService.importBackup(data)
                }
            }
            .onAppear {
                trustedSSIDText = subscriptionService.settings.trustedSSIDs.joined(separator: ", ")
            }
            .sheet(isPresented: $showDiagnostics) {
                DiagnosticsView()
            }
        }
    }

    private func binding<Value>(_ keyPath: WritableKeyPath<VPNSettings, Value>) -> Binding<Value> {
        Binding(
            get: { subscriptionService.settings[keyPath: keyPath] },
            set: { newValue in
                subscriptionService.updateSettings { $0[keyPath: keyPath] = newValue }
            }
        )
    }

    private func profileButton(_ title: String, _ apply: @escaping (inout VPNSettings) -> Void) -> some View {
        Button {
            subscriptionService.updateSettings(apply)
            subscriptionService.showToast("Profile applied: \(title)")
        } label: {
            Label(title, systemImage: "speedometer").foregroundStyle(XenZTheme.cyan)
        }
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

    private func backupFileURL() -> URL? {
        guard let data = subscriptionService.exportBackupData() else { return nil }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("XenZVPN-backup.json")
        try? data.write(to: url, options: .atomic)
        return url
    }

    private func refreshOnDemand() {
        let current = subscriptionService.settings
        Task { await vpnManager.updateOnDemand(enabled: current.onDemandEnabled, settings: current) }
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
