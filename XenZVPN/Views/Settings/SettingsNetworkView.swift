import SwiftUI
import XenZCore

enum SpeedPreset: String {
    case lowLatency = "Low Latency"
    case balanced = "Balanced"
    case compat = "Compat"
}

enum MTUPreset: String, CaseIterable, Identifiable {
    case mobileSafe
    case lowLatency1360
    case standard
    case highThroughput
    case custom

    var id: String { rawValue }

    var label: String {
        switch self {
        case .mobileSafe: return String(localized: "Mobile Safe (1280)")
        case .lowLatency1360: return String(localized: "Low Latency (1360)")
        case .standard: return String(localized: "Standard (1420)")
        case .highThroughput: return String(localized: "High-Throughput (4064)")
        case .custom: return String(localized: "Custom")
        }
    }

    static func from(mtu: Int) -> MTUPreset {
        switch mtu {
        case 1280: return .mobileSafe
        case 1360: return .lowLatency1360
        case 1420: return .standard
        case 0, 4064: return .highThroughput
        default: return .custom
        }
    }
}

struct SettingsNetworkView: View {
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @ObservedObject var applyCoordinator: SettingsApplyCoordinator

    @State private var isOptimizingHardware = false
    @State private var lastCustomMTU: Int = 1360
    @State private var useCustomMTU = false
    @State private var showResetConfirmation = false
    @FocusState private var isURLTestFocused: Bool

    private var activeSpeedPreset: SpeedPreset? {
        let s = subscriptionService.settings
        if s.tunMTU == 1360 &&
            s.blockQUIC == true &&
            s.enableFakeIP == true &&
            s.enableTCPFastOpen == false &&
            s.enableMultiplex == false
        {
            return .lowLatency
        }
        if s.tunMTU == 0 &&
            s.blockQUIC == true &&
            s.enableFakeIP == false &&
            s.enableTCPFastOpen == false &&
            s.enableMultiplex == false
        {
            return .balanced
        }
        if s.tunMTU == 1280 &&
            s.blockQUIC == false &&
            s.enableFakeIP == false &&
            s.enableTCPFastOpen == false &&
            s.enableMultiplex == false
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
        let _ = isAMOLED
        Form {
            if vpnManager.isConnected && !subscriptionService.settings.autoApplySettingsLive {
                SettingsApplyChangesBanner(applyCoordinator: applyCoordinator)
            }

            scenarioPresetsSection
            networkAndGamingSection
            speedAndProtocolSection
            autoFailoverSection
            resetSection
        }
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.interactively)
        .background(XenZTheme.background)
        .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
        .toolbarBackground(.visible, for: .navigationBar)
        .navigationTitle("Connection & Network")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            syncMTUState()
        }
        .onDisappear {
            isURLTestFocused = false
            subscriptionService.save()
            if !vpnManager.isConnected && applyCoordinator.hasUnsyncedDNSSettings(for: subscriptionService.settings) {
                _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                applyCoordinator.snapshot(from: subscriptionService.settings)
            }
        }
        .confirmationDialog(
            Text("Reset Network Settings?"),
            isPresented: $showResetConfirmation,
            titleVisibility: .visible
        ) {
            Button("Reset Network to Defaults", role: .destructive) {
                subscriptionService.updateSettings { $0.resetNetworkSectionDefaults() }
                syncMTUState()
                if !vpnManager.isConnected {
                    _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                    applyCoordinator.snapshot(from: subscriptionService.settings)
                }
                HapticsManager.selection()
                subscriptionService.showToast(String(localized: "Network settings reset to recommended defaults"))
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Restores Core Engine, Routing Mode, MTU, Speed Tuning, Failover, and URLTest settings to recommended defaults.")
        }
    }

    private var scenarioPresetsSection: some View {
        Section {
            ScenarioPresetsGridView {
                syncMTUState()
            }
        } header: {
            Text("One-Tap Scenario Presets")
        } footer: {
            Text("Applies balanced, gaming, weak-signal anti-censorship, or battery-saving profiles in one tap.")
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var networkAndGamingSection: some View {
        Section {
            Picker("Routing Mode", selection: SettingsSharedHelpers.binding(for: subscriptionService, \.routingMode)) {
                ForEach(RoutingMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            .pickerStyle(.segmented)

            NavigationLink {
                RoutingRulesView()
            } label: {
                HStack {
                    Label("Smart Routing & Rules", systemImage: "line.3.horizontal.decrease.circle")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(SettingsSharedHelpers.routingBadgeText(for: subscriptionService.settings))
                        .font(.caption)
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }

            NavigationLink {
                OnDemandSettingsView()
            } label: {
                HStack {
                    Label("Kill Switch & On-Demand", systemImage: "shield.lefthalf.filled")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(SettingsSharedHelpers.onDemandBadgeText(for: subscriptionService.settings))
                        .font(.caption)
                        .foregroundStyle(XenZTheme.textSecondary)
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
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }

            Picker("Core Engine", selection: SettingsSharedHelpers.binding(for: subscriptionService, \.coreEnginePreference)) {
                ForEach(CoreEnginePreference.allCases) { option in
                    Text(option.displayName).tag(option)
                }
            }
            Text(subscriptionService.settings.coreEnginePreference.summary)
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)

            SettingsSharedHelpers.infoRow("TUN Stack", "Xray Lightweight (kqueue)")

            Picker("MTU Preset", selection: Binding(
                get: { selectedMTUPreset },
                set: { preset in
                    HapticsManager.selection()
                    switch preset {
                    case .mobileSafe:
                        useCustomMTU = false
                        subscriptionService.updateSettings { $0.tunMTU = 1280 }
                    case .lowLatency1360:
                        useCustomMTU = false
                        subscriptionService.updateSettings { $0.tunMTU = 1360 }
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
                SettingsSharedHelpers.infoRow(
                    "Effective TUN MTU",
                    subscriptionService.settings.tunMTU == 0 ? "Auto (1400/1380/1280)" : "\(subscriptionService.settings.tunMTU)"
                )
            }

            VStack(alignment: .leading, spacing: 4) {
                Toggle("Enforce Routes", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.enforceRoutes))
                    .disabled(subscriptionService.settings.killSwitchEnabled)
                if subscriptionService.settings.killSwitchEnabled {
                    Text("Disabled while Kill Switch (includeAllNetworks) is enabled.")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.amber)
                }
            }

            Toggle("Bypass LAN & Private IPs", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.bypassLAN))
            Toggle("Bypass Apple Push & System Services", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.bypassAPNs))
            SettingsSharedHelpers.infoRow("APNs Push Fast-Lane", "17.0.0.0/8 • 2197,5223 • 10m")

            Toggle("Enable IPv6 Tunnel", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.enableIPv6))
            if !subscriptionService.settings.enableIPv6 {
                Toggle("Block IPv6 Leaks", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.blockIPv6Leaks))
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
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }

            Toggle("Auto-Select Fastest (urltest)", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.autoSelectFastest))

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
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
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

            Toggle("Block QUIC (Force Fast TCP)", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.blockQUIC))
            Toggle(
                "FakeIP Instant DNS",
                isOn: SettingsSharedHelpers.dnsSettingBinding(for: subscriptionService, vpnManager: vpnManager, \.enableFakeIP)
            )
            if subscriptionService.settings.enableFakeIP {
                Label(
                    "Some banking or local-network apps may need Direct bypass rules or FakeDNS turned off when FakeIP is enabled.",
                    systemImage: "exclamationmark.triangle.fill"
                )
                .font(.caption2)
                .foregroundStyle(XenZTheme.amber)
            }
            Toggle("TCP Fast Open", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.enableTCPFastOpen))
            Toggle("Multiplex (Xray Mux)", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.enableMultiplex))
                .disabled(subscriptionService.settings.gamingModeEnabled)
        } header: {
            Text("Speed & Protocol Tuning")
        } footer: {
            Text("Low Latency uses FakeIP (0ms DNS), MTU 1360, Block QUIC, and Google DoH without TFO/Mux. Balanced uses Auto MTU (1400/1380/1280), Block QUIC, and Google DoH. Compat uses MTU 1280, Google DoH, and allows QUIC for restrictive networks.")
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var autoFailoverSection: some View {
        let failoverNodes = subscriptionService.activeNodesForConfig.filter(\.isXraySupported)
        let backupIDs = subscriptionService.settings.failoverBackupNodeIDs
        let backup1ID = backupIDs.first
        let backup2ID = backupIDs.count > 1 ? backupIDs[1] : nil
        let backup2Candidates = failoverNodes.filter { $0.id != backup1ID }

        let backup1Binding = Binding<UUID?>(
            get: { backup1ID },
            set: { newFirst in
                subscriptionService.updateSettings { s in
                    let currentSecond = s.failoverBackupNodeIDs.count > 1 ? s.failoverBackupNodeIDs[1] : nil
                    var updated: [UUID] = []
                    if let newFirst {
                        updated.append(newFirst)
                        if let currentSecond, currentSecond != newFirst {
                            updated.append(currentSecond)
                        }
                    } else if let currentSecond {
                        updated.append(currentSecond)
                    }
                    s.failoverBackupNodeIDs = updated
                }
                HapticsManager.selection()
            }
        )

        let backup2Binding = Binding<UUID?>(
            get: { backup2ID },
            set: { newSecond in
                subscriptionService.updateSettings { s in
                    let currentFirst = s.failoverBackupNodeIDs.first
                    var updated: [UUID] = []
                    if let currentFirst {
                        updated.append(currentFirst)
                        if let newSecond, newSecond != currentFirst {
                            updated.append(newSecond)
                        }
                    } else if let newSecond {
                        updated.append(newSecond)
                    }
                    s.failoverBackupNodeIDs = updated
                }
                HapticsManager.selection()
            }
        )

        return Section {
            Toggle("Auto-Failover on Failures", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.autoFailoverEnabled))
            Picker("Backup Node 1", selection: backup1Binding) {
                Text("Auto (Best Remaining)").tag(UUID?.none)
                if let backup1ID, !failoverNodes.contains(where: { $0.id == backup1ID }) {
                    Text(failoverNodeFallbackLabel(for: backup1ID)).tag(Optional(backup1ID))
                }
                ForEach(failoverNodes) { node in
                    Text("\(node.displayName) (\(node.protocol.shortTag))").tag(Optional(node.id))
                }
            }
            Picker("Backup Node 2", selection: backup2Binding) {
                Text("Auto (Best Remaining)").tag(UUID?.none)
                if let backup2ID, !backup2Candidates.contains(where: { $0.id == backup2ID }) {
                    Text(failoverNodeFallbackLabel(for: backup2ID)).tag(Optional(backup2ID))
                }
                ForEach(backup2Candidates) { node in
                    Text("\(node.displayName) (\(node.protocol.shortTag))").tag(Optional(node.id))
                }
            }
            .disabled(backup1ID == nil)
            Stepper(
                "Failure Threshold: \(subscriptionService.settings.failoverThreshold)",
                value: SettingsSharedHelpers.binding(for: subscriptionService, \.failoverThreshold),
                in: 1...10
            )
            Stepper(
                "URLTest Tolerance: \(subscriptionService.settings.urlTestToleranceMs) ms",
                value: SettingsSharedHelpers.binding(for: subscriptionService, \.urlTestToleranceMs),
                in: 10...500,
                step: 10
            )
            Picker("Test Interval", selection: SettingsSharedHelpers.binding(for: subscriptionService, \.urlTestIntervalSeconds)) {
                Text("1 min").tag(60)
                Text("3 min").tag(180)
                Text("5 min").tag(300)
                Text("10 min").tag(600)
                Text("30 min").tag(1800)
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("URLTest Probe URL")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
                TextField(
                    "https://www.gstatic.com/generate_204",
                    text: SettingsSharedHelpers.debouncedBinding(for: subscriptionService, \.urlTestURL)
                )
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .focused($isURLTestFocused)
                .font(.caption.monospaced())
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        urlTestPresetButton("Google HTTPS", value: "https://www.gstatic.com/generate_204")
                        urlTestPresetButton("Google HTTP", value: "http://www.gstatic.com/generate_204")
                        urlTestPresetButton("Cloudflare HTTP", value: "http://cp.cloudflare.com/generate_204")
                    }
                }
            }
        } header: {
            Text("Auto-Failover & URL Test")
        } footer: {
            Text("Primary → Backup 1 → Backup 2 silent failover triggers after consecutive probe failures and quarantines dead nodes for 30 minutes.")
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var resetSection: some View {
        Section {
            Button(role: .destructive) {
                showResetConfirmation = true
            } label: {
                Label("Reset Network to Recommended Defaults", systemImage: "arrow.counterclockwise")
            }
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private func failoverNodeFallbackLabel(for id: UUID) -> String {
        if let existing = subscriptionService.allNodes.first(where: { $0.id == id }) {
            return "\(existing.displayName) (Inactive)"
        }
        return String(localized: "Saved Node (Unavailable)")
    }

    private func syncMTUState() {
        let currentMTU = subscriptionService.settings.tunMTU
        if currentMTU >= 1280 && MTUPreset.from(mtu: currentMTU) == .custom {
            lastCustomMTU = currentMTU
            useCustomMTU = true
        } else if currentMTU >= 1280 {
            lastCustomMTU = currentMTU
            useCustomMTU = false
        } else {
            useCustomMTU = false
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
        let message = enabled
            ? String(localized: "Gaming Mode enabled (Mux disabled)")
            : String(localized: "Gaming Mode disabled")
        guard vpnManager.isConnected else {
            subscriptionService.showToast(message)
            return
        }
        applyCoordinator.hotReloadActiveTunnel(
            subscriptionService: subscriptionService,
            vpnManager: vpnManager,
            successToast: message
        )
    }

    @MainActor
    private func setWARPSelectiveMode(_ enabled: Bool) {
        guard enabled != subscriptionService.settings.warpSelectiveMode else { return }
        subscriptionService.updateSettings { $0.warpSelectiveMode = enabled }
        HapticsManager.selection()
        guard vpnManager.isConnected else { return }
        let message = enabled
            ? String(localized: "Selective WARP Routing enabled")
            : String(localized: "Selective WARP Routing disabled")
        applyCoordinator.hotReloadActiveTunnel(
            subscriptionService: subscriptionService,
            vpnManager: vpnManager,
            successToast: message
        )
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
}
