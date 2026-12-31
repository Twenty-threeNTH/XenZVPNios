@preconcurrency import LibXray
@preconcurrency import Network
import os
import SwiftUI
import UIKit
import XenZCore

private enum DiagnosticsSheet: String, Identifiable {
    case networkTools
    case vpnPrivacyConsent

    var id: String { rawValue }
}

struct DiagnosticsView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var commandClient: TunnelCommandClient

    @StateObject private var diagnosticsService = NetworkDiagnosticsService()
    @ObservedObject private var metricKitService = MetricKitDiagnosticsService.shared

    @State private var actionFeedback: String?
    @State private var crashLogTail: String?
    @State private var showRemoveConfirm = false
    @State private var activeSheet: DiagnosticsSheet?
    @State private var isTestingServer = false
    @State private var serverCheckResult: String?
    @State private var serverCheckOK: Bool?
    @State private var hardware = DeviceHardwareInfo.current()
    @State private var networkHardwareText = "Checking…"
    @State private var networkIsCellular = false
    @State private var diagnosticBundleURL: URL?

    private let store = SharedContainerStore.shared
    private var profile: ProvisioningProfileInfo { store.provisioningProfile }

    var body: some View {
        NavigationStack {
            List {
                activeServerSection
                diagnosticBundleSection
                appAndExtensionSection
                signingSection
                storageAndIPCSection
                vpnProfileSection
                hardwareAndCoreSection
                logsSection
            }
            .listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Diagnostics")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        ClipboardPrivacyHelper.copySensitive(buildDiagnosticReport())
                        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                        subscriptionService.showToast("Diagnostic report copied (local-only, 60s)")
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .accessibilityLabel("Copy Redacted Diagnostic Report")
                }
            }
            .onAppear {
                crashLogTail = store.loadCrashReportTail()
                hardware = DeviceHardwareInfo.current()
                metricKitService.refreshCounts()
                refreshNetworkHardware()
                refreshDiagnosticBundle()
            }
            .sheet(item: $activeSheet) { sheet in
                switch sheet {
                case .networkTools:
                    NetworkToolsView()
                case .vpnPrivacyConsent:
                    VPNPrivacyConsentSheet {
                        subscriptionService.updateSettings { $0.hasAcceptedVPNPrivacyConsent = true }
                        Task {
                            let result = await vpnManager.installOrRepairProfile(settings: subscriptionService.settings)
                            switch result {
                            case .success(let message):
                                actionFeedback = message
                            case .failure(let error):
                                actionFeedback = error.localizedDescription
                            }
                        }
                    }
                }
            }
            .confirmationDialog("Remove VPN Profile?", isPresented: $showRemoveConfirm, titleVisibility: .visible) {
                Button("Remove Profile", role: .destructive) {
                    Task {
                        await vpnManager.removeVPNProfile()
                        actionFeedback = "VPN profile removed. Tap Install / Repair or Connect to recreate it."
                    }
                }
                Button("Cancel", role: .cancel) {}
            }
        }
    }

    private var activeServerSection: some View {
        Section("Active Server & Connectivity") {
            if let node = subscriptionService.activeNode {
                diagRow("Node", node.displayName)
                diagRow("Endpoint", "\(node.protocol.shortTag) • \(node.endpointDescription)")
                if let embeddedIP = XrayConfigGenerator.extractEmbeddedIP(from: node.server) {
                    diagRow("Embedded IP", embeddedIP)
                }
                if let transport = node.transport {
                    let edSuffix = (transport.maxEarlyData ?? 0) > 0 ? " (ed=\(transport.maxEarlyData!))" : ""
                    diagRow("Transport", transport.type.rawValue.uppercased() + edSuffix)
                }
                if let sni = node.tls?.serverName, !sni.isEmpty {
                    diagRow("SNI", sni)
                }
                if let badge = node.securityWarningBadge {
                    Label("Security Notice: \(badge)", systemImage: "exclamationmark.shield.fill")
                        .font(.caption)
                        .foregroundStyle(XenZTheme.amber)
                }
                if let compatWarning = node.xrayCompatibilityWarning {
                    Label(compatWarning, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(node.isXraySupported ? XenZTheme.amber : XenZTheme.rose)
                }

                Button {
                    testActiveServer(node)
                } label: {
                    HStack {
                        Label("Test Active Server (Fresh Probe)", systemImage: "antenna.radiowaves.left.and.right")
                            .foregroundStyle(accent)
                        Spacer()
                        if isTestingServer {
                            ProgressView()
                        }
                    }
                }
                .disabled(isTestingServer)

                if let serverCheckResult {
                    Text(serverCheckResult)
                        .font(.caption.monospaced())
                        .foregroundStyle((serverCheckOK ?? false) ? XenZTheme.emerald : XenZTheme.rose)
                        .textSelection(.enabled)
                }

                if node.protocol == .wireguard || node.detourNodeID != nil {
                    Button {
                        Task {
                            _ = await diagnosticsService.checkWARPChainHealth(
                                node: node,
                                allNodes: subscriptionService.allNodes,
                                settings: subscriptionService.settings
                            )
                        }
                    } label: {
                        Label("Check WARP Chain Health", systemImage: "link.circle.fill")
                            .foregroundStyle(XenZTheme.amber)
                    }
                    if let health = diagnosticsService.warpChainHealth {
                        let healthColor: Color = {
                            switch health.status {
                            case .healthy: return XenZTheme.emerald
                            case .degraded: return XenZTheme.amber
                            case .failed: return XenZTheme.rose
                            }
                        }()
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text("WARP Chain")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(XenZTheme.textPrimary)
                                Spacer()
                                Text(health.status.rawValue)
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(healthColor)
                            }
                            Text(health.detail)
                                .font(.caption2.monospaced())
                                .foregroundStyle(XenZTheme.textSecondary)
                        }
                        .padding(.vertical, 2)
                    }
                }
            } else {
                Text("No active server selected. Import a subscription or add a server first.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            if let mapping = diagnosticsService.stunNATMapping {
                diagRow("STUN NAT Mapping", mapping)
            }
            if let filtering = diagnosticsService.stunNATFiltering {
                diagRow("STUN NAT Filtering", filtering)
            }

            Button {
                activeSheet = .networkTools
            } label: {
                Label("Network Quality, Unlock & MTU Tools", systemImage: qualityGaugeSymbolName)
                    .foregroundStyle(XenZTheme.emerald)
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var diagnosticBundleSection: some View {
        Section {
            if let bundleURL = diagnosticBundleURL {
                ShareLink(
                    item: bundleURL,
                    subject: Text("XenZVPN Diagnostic Bundle"),
                    message: Text("Redacted XenZVPN diagnostics (UUIDs, passwords, keys, and tokens automatically stripped).")
                ) {
                    HStack {
                        Label("Export Diagnostic Bundle", systemImage: "square.and.arrow.up")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(accent)
                        Spacer()
                        Text("Redacted")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(XenZTheme.emerald)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(XenZTheme.emerald.opacity(0.14), in: Capsule())
                    }
                }
            } else {
                Button {
                    refreshDiagnosticBundle()
                } label: {
                    Label("Prepare Diagnostic Bundle", systemImage: "doc.badge.gearshape")
                        .foregroundStyle(accent)
                }
            }

            Button {
                refreshDiagnosticBundle()
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                subscriptionService.showToast("Diagnostic bundle refreshed")
            } label: {
                Label("Refresh Bundle Snapshot", systemImage: "arrow.clockwise")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }
        } header: {
            Text("Support Bundle")
        } footer: {
            Text("Packages redacted active config, recent logs, crash report, device hardware info, and probe results with all secrets automatically stripped.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private func testActiveServer(_ node: VPNNode) {
        isTestingServer = true
        serverCheckResult = nil
        serverCheckOK = nil
        let ipv4Only = !subscriptionService.settings.enableIPv6
        let kind = LatencyTester.offlineProbeKind(for: node)
        let isConnected = vpnManager.isConnected
        let killSwitch = subscriptionService.settings.killSwitchEnabled
        let isInActiveSub = subscriptionService.activeSubscription?.nodes.contains(where: { $0.id == node.id }) == true
        let useRawConfig = subscriptionService.activeSubscription?.useRawConfig == true
        let nodeTag = subscriptionService.activeOutboundTagMap[node.id]
        let allNodesSnapshot = subscriptionService.allNodes
        let settingsSnapshot = subscriptionService.settings
        let testURL = XrayConfigGenerator.validatedHTTPURL(settingsSnapshot.urlTestURL)

        Task {
            var lines: [String] = []
            var anySuccess = false

            if isConnected && killSwitch {
                lines.append("Direct probe skipped (Kill Switch blocks non-VPN sockets)")
            } else {
                let ips = await LatencyTester.resolveHost(node.server, ipv4Only: ipv4Only, timeout: 3.0)
                let dnsText = ips.isEmpty ? "DNS: failed" : "DNS: \(ips.joined(separator: ", "))"
                lines.append(dnsText)
                if let target = ips.first {
                    switch kind {
                    case .tcp:
                        if let latency = await LatencyTester.measureTCP(host: target, port: node.port, ipv4Only: ipv4Only, bypassVPN: true, timeout: 3.0) {
                            lines.append("Direct TCP \(target):\(node.port) -> \(latency) ms")
                            anySuccess = true
                        } else {
                            lines.append(
                                isConnected
                                    ? "Direct TCP \(target):\(node.port) -> blocked/timeout while VPN is active"
                                    : "Direct TCP \(target):\(node.port) -> timeout/failed"
                            )
                        }
                    case .quic:
                        if let latency = await LatencyTester.measureQUICProbe(host: target, port: node.port, ipv4Only: ipv4Only, bypassVPN: true, timeout: 3.0) {
                            lines.append("Direct QUIC UDP \(target):\(node.port) -> \(latency) ms")
                            anySuccess = true
                        } else {
                            lines.append(
                                isConnected
                                    ? "Direct QUIC UDP \(target):\(node.port) -> blocked/timeout while VPN is active"
                                    : "Direct QUIC UDP \(target):\(node.port) -> timeout/failed"
                            )
                        }
                    case .silentUDP:
                        // Real ephemeral Xray outbound probe (never fake DNS-only success for WARP+/WireGuard).
                        if !isConnected || !isInActiveSub || useRawConfig {
                            let probe = await LatencyTester.measureSilentUDP(
                                node: node,
                                allNodes: allNodesSnapshot,
                                settings: settingsSnapshot,
                                timeoutMs: 6000
                            )
                            if let ms = probe.latencyMs, ms > 0 {
                                let warpNote: String = {
                                    guard let status = probe.warpStatus?.lowercased(), !status.isEmpty else { return "" }
                                    if status == "plus" { return " (WARP+ Active)" }
                                    if status == "on" { return " (WARP Active)" }
                                    return " (warp=\(status))"
                                }()
                                lines.append("\(node.protocol.displayName) tunnel probe -> \(ms) ms\(warpNote)")
                                anySuccess = true
                            } else {
                                let reason = probe.error?.isEmpty == false ? probe.error! : "handshake/probe timeout"
                                lines.append("\(node.protocol.displayName) tunnel probe -> failed (\(reason))")
                            }
                        } else {
                            lines.append("\(node.protocol.displayName) uses silent UDP — verifying via fresh in-tunnel URLTest")
                        }
                    }
                } else {
                    lines.append("Unreachable (DNS resolution failed)")
                }
            }

            if isConnected && isInActiveSub && !useRawConfig, let tag = nodeTag {
                // Always force a fresh URLTest probe, ignoring any stale cached `-1` delay.
                let delays = await commandClient.runURLTest(groupTag: "auto", url: testURL, tags: [tag])
                let live = delays[tag]
                if let live, live > 0, live <= TunnelCommandClient.maxValidDelayMs {
                    lines.append("In-tunnel URLTest (fresh) -> \(live) ms")
                    anySuccess = true
                } else if let live, live < 0 {
                    lines.append("In-tunnel URLTest (fresh) -> timeout/failed")
                } else {
                    lines.append("In-tunnel URLTest (fresh) -> unavailable")
                }
            }

            serverCheckResult = lines.joined(separator: "\n")
            serverCheckOK = anySuccess
            isTestingServer = false
            refreshDiagnosticBundle()
        }
    }

    private var appAndExtensionSection: some View {
        Section("App & Tunnel Extension") {
            diagRow("Main Bundle ID", store.baseBundleIdentifier)
            diagRow("Tunnel Bundle ID", store.tunnelBundleIdentifier)
            statusRow(
                "Packet Tunnel .appex",
                ok: store.isTunnelExtensionBundled,
                okText: "Bundled",
                failText: "Missing"
            )
            diagRow("App Version", "\(appVersion) (\(buildNumber))")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var signingSection: some View {
        Section("Signing & Entitlements") {
            if profile.isPresent {
                diagRow("Profile Name", profile.name ?? "-")
                diagRow("Team", profile.teamName ?? "-")
                if let exp = profile.expirationDate {
                    let expired = exp < Date()
                    statusRow(
                        "Profile Expiry",
                        ok: !expired,
                        okText: exp.formatted(date: .abbreviated, time: .omitted),
                        failText: "Expired"
                    )
                }
                statusRow(
                    "Packet Tunnel Cap",
                    ok: profile.hasPacketTunnelEntitlement,
                    okText: "Present",
                    failText: "Missing"
                )
                if !profile.hasPacketTunnelEntitlement {
                    Text("This provisioning profile does NOT include com.apple.developer.networking.networkextension (packet-tunnel-provider). Free Apple IDs cannot sign VPN extensions — install via TrollStore or re-sign with a paid Apple Developer certificate.")
                        .font(.caption)
                        .foregroundStyle(XenZTheme.rose)
                }
                diagRow("Profile App Groups", profile.applicationGroups.isEmpty ? "None" : profile.applicationGroups.joined(separator: ", "))
            } else {
                statusRow("Provisioning Profile", ok: true, okText: "None (TrollStore / ldid)", failText: "None")
                Text("No embedded.mobileprovision found. Expected for TrollStore installs with ldid entitlements; required when re-signed via ESign/Sideloadly/Xcode.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var storageAndIPCSection: some View {
        let geo = store.geoAssetAvailability
        return Section("App Group & IPC") {
            diagRow("Resolved App Group", store.appGroupIdentifier)
            statusRow(
                "Shared Container",
                ok: store.isUsingAppGroup,
                okText: "Shared App Group",
                failText: "Temp Fallback"
            )
            diagRow("IPC Transport", store.ipcTransportDescription)
            diagRow("Socket Path Length", "\(store.commandSocketURL.path.utf8.count) bytes")
            diagRow("Config Nodes", "\(subscriptionService.activeNodesForConfig.count)")
            diagRow("Geo Databases", "geoip=\(geo.hasGeoIP ? "installed" : "none"), geosite=\(geo.hasGeoSite ? "installed" : "none")")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var vpnProfileSection: some View {
        Section("VPN System Profile") {
            diagRow("Status", vpnManager.statusText)
            statusRow("iOS VPN Profile", ok: vpnManager.hasInstalledProfile, okText: "Installed", failText: "Not Installed")

            Button {
                if !subscriptionService.settings.hasAcceptedVPNPrivacyConsent {
                    activeSheet = .vpnPrivacyConsent
                    return
                }
                Task {
                    let result = await vpnManager.installOrRepairProfile(settings: subscriptionService.settings)
                    switch result {
                    case .success(let message):
                        actionFeedback = message
                    case .failure(let error):
                        actionFeedback = error.localizedDescription
                    }
                }
            } label: {
                Label("Install / Repair VPN Profile", systemImage: "wrench.and.screwdriver.fill")
                    .foregroundStyle(accent)
            }

            if vpnManager.hasInstalledProfile {
                Button(role: .destructive) {
                    showRemoveConfirm = true
                } label: {
                    Label("Remove VPN Profile", systemImage: "trash")
                }
            }

            if let actionFeedback {
                Text(actionFeedback)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.amber)
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var hardwareAndCoreSection: some View {
        let thermalColor: Color = {
            switch hardware.thermalState {
            case .nominal: return XenZTheme.emerald
            case .fair: return XenZTheme.amber
            case .serious, .critical: return XenZTheme.rose
            @unknown default: return XenZTheme.textSecondary
            }
        }()

        return Section("Hardware & Core Engine") {
            diagRow("Device", "\(hardware.marketingName) (\(hardware.machineIdentifier))")
            diagRow("Apple Silicon", "\(hardware.chipName) • \(hardware.architecture)")
            diagRow("CPU Topology", hardware.cpuSummary)
            diagRow("Physical RAM", SubscriptionUserInfo.formatBytes(hardware.physicalMemoryBytes))
            diagRow("Crypto ISA", hardware.cryptoSummary)
            diagRow("Display", hardware.displaySummary)
            diagRow("Secure Enclave", hardware.biometryLabel)
            HStack {
                Text("Thermal State")
                    .font(.subheadline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text(hardware.thermalLabel)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(thermalColor)
            }
            diagRow("Low Power Mode", hardware.isLowPowerMode ? "On (Throttled UI)" : "Off")
            diagRow("Network Path", networkHardwareText)
            diagRow("iOS Version", UIDevice.current.systemVersion)
            diagRow(
                "MetricKit",
                metricKitService.isSubscribed ? "Subscribed" : "Inactive"
            )
            diagRow("Diagnostic Payloads", "\(metricKitService.pastDiagnosticCount)")
            diagRow("Memory Exceptions", "\(metricKitService.memoryExceptionCount)")
            if let lastMemoryDate = metricKitService.lastMemoryExceptionDate {
                diagRow(
                    "Last Memory Exception",
                    lastMemoryDate.formatted(date: .abbreviated, time: .shortened)
                )
            }
            diagRow("Core Engine", "Xray-core \(LibXrayVersion())")
            diagRow("Go Runtime", LibXrayGoVersion())
            diagRow("TUN Stack", "Xray Lightweight (kqueue)")
            diagRow("TUN MTU", subscriptionService.settings.tunMTU == 0 ? "Auto (1400/1380/1280)" : "\(subscriptionService.settings.tunMTU)")
            diagRow("Direct DNS", subscriptionService.settings.directDNS)
            DiagnosticsTelemetryRows(telemetryStore: commandClient.telemetryStore)
            Button {
                let rec = DeviceHardwareInfo.recommendedTuning(isCellular: networkIsCellular)
                subscriptionService.updateSettings { s in
                    s.tunStack = rec.tunStack
                    s.tunMTU = rec.tunMTU
                    s.urlTestIntervalSeconds = rec.urlTestIntervalSeconds
                    s.liveActivityEnabled = rec.liveActivityEnabled
                }
                actionFeedback = rec.summary
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                subscriptionService.showToast(rec.summary)
                if vpnManager.isConnected {
                    Task {
                        await vpnManager.hotReload(
                            nodes: subscriptionService.activeNodesForConfig,
                            activeNodeID: subscriptionService.activeNodeID,
                            activeSubscription: subscriptionService.activeSubscription,
                            settings: subscriptionService.settings
                        )
                    }
                }
            } label: {
                Label("Apply Hardware-Optimal Settings", systemImage: "cpu.fill")
                    .foregroundStyle(XenZTheme.emerald)
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var logsSection: some View {
        Section("Last Error & Crash Report") {
            if let lastErr = vpnManager.lastDisconnectDetail ?? store.loadLastTunnelError() {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Last Disconnect / Tunnel Error")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.rose)
                    Text(lastErr)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(XenZTheme.textPrimary.opacity(0.9))
                        .textSelection(.enabled)
                }
            } else {
                Text("No disconnect errors recorded.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            if let crashLogTail {
                VStack(alignment: .leading, spacing: 6) {
                    Text("CrashReport-tunnel.log")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.amber)
                    Text(crashLogTail)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(XenZTheme.textPrimary.opacity(0.85))
                        .textSelection(.enabled)
                }
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private func diagRow(_ title: String, _ value: String) -> some View {
        HStack(alignment: .top) {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(XenZTheme.textPrimary)
            Spacer(minLength: 12)
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(XenZTheme.textSecondary)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
    }

    private func statusRow(_ title: String, ok: Bool, okText: String, failText: String) -> some View {
        HStack {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(XenZTheme.textPrimary)
            Spacer()
            HStack(spacing: 4) {
                Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .font(.caption)
                Text(ok ? okText : failText)
                    .font(.caption.weight(.semibold))
            }
            .foregroundStyle(ok ? XenZTheme.emerald : XenZTheme.rose)
        }
    }

    private var appVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "2.1.1"
    }

    private var buildNumber: String {
        Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "21"
    }

    private final class NetworkHardwareProbeState: @unchecked Sendable {
        private let continuationLock: OSAllocatedUnfairLock<CheckedContinuation<(text: String, isCellular: Bool), Never>?>
        private let monitor: NWPathMonitor

        init(
            monitor: NWPathMonitor,
            continuation: CheckedContinuation<(text: String, isCellular: Bool), Never>
        ) {
            self.monitor = monitor
            self.continuationLock = OSAllocatedUnfairLock(initialState: continuation)
        }

        func finish(text: String, isCellular: Bool) {
            let pending = continuationLock.withLock { slot -> CheckedContinuation<(text: String, isCellular: Bool), Never>? in
                let value = slot
                slot = nil
                return value
            }
            guard let pending else { return }
            monitor.pathUpdateHandler = nil
            monitor.cancel()
            pending.resume(returning: (text, isCellular))
        }
    }

    private func refreshNetworkHardware() {
        Task {
            let result = await Self.probeNetworkPath()
            networkHardwareText = result.text
            networkIsCellular = result.isCellular
        }
    }

    private nonisolated static func probeNetworkPath() async -> (text: String, isCellular: Bool) {
        await withCheckedContinuation { continuation in
            let monitor = NWPathMonitor()
            let queue = DispatchQueue(label: "com.xenzvpn.ios.diag.net", qos: .utility)
            let state = NetworkHardwareProbeState(monitor: monitor, continuation: continuation)

            monitor.pathUpdateHandler = { path in
                let iface: String
                let cellular = path.usesInterfaceType(.cellular)
                if path.usesInterfaceType(.wifi) {
                    iface = "Wi-Fi"
                } else if cellular {
                    iface = "Cellular"
                } else if path.usesInterfaceType(.wiredEthernet) {
                    iface = "Ethernet"
                } else if path.status == .satisfied {
                    iface = "Other"
                } else {
                    iface = "Offline"
                }
                var flags: [String] = []
                if path.supportsIPv4 { flags.append("IPv4") }
                if path.supportsIPv6 { flags.append("IPv6") }
                if path.isConstrained { flags.append("Low Data") }
                if path.isExpensive && !cellular { flags.append("Expensive") }
                let summary = flags.isEmpty ? iface : "\(iface) (\(flags.joined(separator: ", ")))"
                state.finish(text: summary, isCellular: cellular)
            }
            monitor.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 2.5) {
                state.finish(text: "Unavailable", isCellular: false)
            }
        }
    }

    private func refreshDiagnosticBundle() {
        let previewConfig = vpnManager.previewConfig(
            nodes: subscriptionService.activeNodesForConfig,
            activeNodeID: subscriptionService.activeNodeID,
            activeSubscription: subscriptionService.activeSubscription,
            settings: subscriptionService.settings
        )
        diagnosticBundleURL = diagnosticsService.buildRedactedDiagnosticBundle(
            activeConfigJSON: previewConfig,
            logs: commandClient.logStore.logs,
            vpnStatus: vpnManager.statusText,
            activeServer: subscriptionService.activeNode?.displayName,
            routingMode: subscriptionService.settings.routingMode.rawValue,
            additionalNotes: serverCheckResult
        )
    }

    private var qualityGaugeSymbolName: String {
        if #available(iOS 17.0, *) {
            return "gauge.with.dots.needle.67percent"
        }
        return "gauge.medium"
    }

    private func buildDiagnosticReport() -> String {
        let mtuText = subscriptionService.settings.tunMTU == 0
            ? "Auto (1400/1380/1280)"
            : "\(subscriptionService.settings.tunMTU)"
        let memText = commandClient.memoryBytes > 0
            ? String(format: "%.1f MB / 50 MB", Double(commandClient.memoryBytes) / (1024.0 * 1024.0))
            : "Idle"
        let lastMemoryExceptionText = metricKitService.lastMemoryExceptionDate
            .map { " | Last Memory Exception: \($0.formatted(date: .abbreviated, time: .shortened))" } ?? ""
        let lines: [String] = [
            "XenZVPN Diagnostic Report",
            "App: \(appVersion) (\(buildNumber))",
            "Main Bundle ID: \(store.baseBundleIdentifier)",
            "Tunnel Bundle ID: \(store.tunnelBundleIdentifier) (bundled=\(store.isTunnelExtensionBundled))",
            "Provisioning Profile: \(profile.isPresent ? (profile.name ?? "present") : "none")",
            "Packet Tunnel Entitlement: \(profile.isPresent ? String(profile.hasPacketTunnelEntitlement) : "unknown (no mobileprovision)")",
            "Team: \(profile.teamName ?? "-")",
            "App Group: \(store.appGroupIdentifier) (shared=\(store.isUsingAppGroup))",
            "IPC: \(store.ipcTransportDescription) (sockLen=\(store.commandSocketURL.path.utf8.count))",
            "Device: \(hardware.marketingName) (\(hardware.machineIdentifier)) | iOS \(UIDevice.current.systemVersion)",
            "SoC: \(hardware.chipName) (\(hardware.architecture)) | CPU: \(hardware.cpuSummary)",
            "RAM: \(SubscriptionUserInfo.formatBytes(hardware.physicalMemoryBytes)) | Crypto: \(hardware.cryptoSummary)",
            "Display: \(hardware.displaySummary) | Secure Enclave: \(hardware.biometryLabel)",
            "Thermal: \(hardware.thermalLabel) | Low Power Mode: \(hardware.isLowPowerMode)",
            "Network Path: \(networkHardwareText)",
            "MetricKit: \(metricKitService.isSubscribed ? "Subscribed" : "Inactive") | Payloads: \(metricKitService.pastDiagnosticCount) | Memory Exceptions: \(metricKitService.memoryExceptionCount)\(lastMemoryExceptionText)",
            "Core: Xray-core \(LibXrayVersion()) | Go: \(LibXrayGoVersion()) | Goroutines: \(commandClient.goroutines)",
            "Stack: xray-lightweight | MTU: \(mtuText) | Direct DNS: \(subscriptionService.settings.directDNS)",
            "Tunnel Memory: \(memText)",
            "VPN Status: \(vpnManager.statusText) | Profile Installed: \(vpnManager.hasInstalledProfile)",
            "Last Error: \(vpnManager.lastDisconnectDetail ?? store.loadLastTunnelError() ?? "none")",
            "Crash Log:\n\(crashLogTail ?? "none")",
        ]
        return lines.joined(separator: "\n")
    }
}

private struct DiagnosticsTelemetryRows: View {
    @ObservedObject var telemetryStore: TunnelTelemetryStore

    var body: some View {
        let budget = DeviceHardwareInfo.networkExtensionMemoryBudgetBytes
        let usedBytes = max(0, telemetryStore.memoryBytes)
        let usedMB = Double(usedBytes) / (1024.0 * 1024.0)
        let usageRatio = min(1.0, Double(usedBytes) / Double(budget))
        let gaugeColor: Color = usedMB > 42.0 ? XenZTheme.rose : (usedMB >= 32.0 ? XenZTheme.amber : XenZTheme.emerald)

        if telemetryStore.goroutines > 0 {
            HStack(alignment: .top) {
                Text("Go Goroutines")
                    .font(.subheadline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer(minLength: 12)
                Text("\(telemetryStore.goroutines)")
                    .font(.caption.monospaced())
                    .foregroundStyle(XenZTheme.textSecondary)
                    .multilineTextAlignment(.trailing)
                    .textSelection(.enabled)
            }
        }

        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Tunnel Memory (50 MB Cap)")
                    .font(.subheadline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text(
                    usedBytes > 0
                        ? String(format: "%.1f MB / 50 MB", usedMB)
                        : "Idle"
                )
                .font(.caption.monospaced())
                .foregroundStyle(usedBytes > 0 ? gaugeColor : XenZTheme.textSecondary)
            }
            if usedBytes > 0 {
                ProgressView(value: usageRatio)
                    .tint(gaugeColor)
            }
        }
    }
}
