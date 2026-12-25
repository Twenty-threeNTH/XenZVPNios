import LibXray
import Network
import SwiftUI
import UIKit
import XenZCore

struct DiagnosticsView: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var commandClient: TunnelCommandClient

    @State private var actionFeedback: String?
    @State private var crashLogTail: String?
    @State private var showRemoveConfirm = false
    @State private var isTestingServer = false
    @State private var serverCheckResult: String?
    @State private var serverCheckOK: Bool?
    @State private var showNetworkTools = false
    @State private var hardware = DeviceHardwareInfo.current()
    @State private var networkHardwareText = "Checking…"
    @State private var networkIsCellular = false

    private let store = SharedContainerStore.shared
    private var profile: ProvisioningProfileInfo { store.provisioningProfile }

    var body: some View {
        NavigationStack {
            List {
                activeServerSection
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
                        UIPasteboard.general.string = buildDiagnosticReport()
                        subscriptionService.showToast("Diagnostic report copied")
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                }
            }
            .onAppear {
                crashLogTail = store.loadCrashReportTail()
                hardware = DeviceHardwareInfo.current()
                refreshNetworkHardware()
            }
            .sheet(isPresented: $showNetworkTools) {
                NetworkToolsView()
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
                diagRow("Node", node.name)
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
                if let compatWarning = node.xrayCompatibilityWarning {
                    Label(compatWarning, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(node.isXraySupported ? XenZTheme.amber : XenZTheme.rose)
                }

                Button {
                    testActiveServer(node)
                } label: {
                    HStack {
                        Label("Test Active Server (DNS + RTT)", systemImage: "antenna.radiowaves.left.and.right")
                            .foregroundStyle(XenZTheme.cyan)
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
            } else {
                Text("No active server selected. Import a subscription or add a server first.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Button {
                showNetworkTools = true
            } label: {
                Label("Network Quality (RPM) & Leak Test", systemImage: "gauge.with.dots.needle.67percent")
                    .foregroundStyle(XenZTheme.emerald)
            }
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
                        lines.append("\(node.protocol.displayName) uses silent UDP handshake — use in-tunnel URLTest when connected")
                        if !isConnected {
                            anySuccess = true
                        }
                    }
                } else {
                    lines.append("Unreachable (DNS resolution failed)")
                }
            }

            if isConnected && isInActiveSub && !useRawConfig, let tag = nodeTag {
                var live = commandClient.groupItemDelays[tag]
                if live == nil || live == 0 {
                    let delays = await commandClient.runURLTest(groupTag: "auto")
                    live = delays[tag]
                }
                if let live, live > 0, live <= TunnelCommandClient.maxValidDelayMs {
                    lines.append("In-tunnel URLTest -> \(live) ms")
                    anySuccess = true
                } else if let live, live < 0 {
                    lines.append("In-tunnel URLTest -> timeout/failed")
                } else {
                    lines.append("In-tunnel URLTest -> unavailable")
                }
            }

            serverCheckResult = lines.joined(separator: "\n")
            serverCheckOK = anySuccess
            isTestingServer = false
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
                    .foregroundStyle(.secondary)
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
                    .foregroundStyle(XenZTheme.cyan)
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
            @unknown default: return .secondary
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
                Spacer()
                Text(hardware.thermalLabel)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(thermalColor)
            }
            diagRow("Low Power Mode", hardware.isLowPowerMode ? "On (Throttled UI)" : "Off")
            diagRow("Network Path", networkHardwareText)
            diagRow("iOS Version", UIDevice.current.systemVersion)
            diagRow("Core Engine", "Xray-core \(LibXrayVersion())")
            diagRow("Go Runtime", LibXrayGoVersion())
            diagRow("TUN Stack", "Xray Lightweight (kqueue)")
            diagRow("TUN MTU", subscriptionService.settings.tunMTU == 0 ? "Auto (4064)" : "\(subscriptionService.settings.tunMTU)")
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
                        .foregroundStyle(.white.opacity(0.9))
                        .textSelection(.enabled)
                }
            } else {
                Text("No disconnect errors recorded.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let crashLogTail {
                VStack(alignment: .leading, spacing: 6) {
                    Text("CrashReport-tunnel.log")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.amber)
                    Text(crashLogTail)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.85))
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
            Spacer(minLength: 12)
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
    }

    private func statusRow(_ title: String, ok: Bool, okText: String, failText: String) -> some View {
        HStack {
            Text(title)
                .font(.subheadline)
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
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0"
    }

    private var buildNumber: String {
        Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
    }

    private final class NetworkHardwareProbeState: @unchecked Sendable {
        private let lock = NSLock()
        private var handled = false
        private let monitor: NWPathMonitor
        private let onFinish: @Sendable (String, Bool) -> Void

        init(monitor: NWPathMonitor, onFinish: @escaping @Sendable (String, Bool) -> Void) {
            self.monitor = monitor
            self.onFinish = onFinish
        }

        func finish(text: String, isCellular: Bool) {
            lock.lock()
            guard !handled else {
                lock.unlock()
                return
            }
            handled = true
            lock.unlock()
            monitor.pathUpdateHandler = nil
            monitor.cancel()
            onFinish(text, isCellular)
        }
    }

    private func refreshNetworkHardware() {
        let monitor = NWPathMonitor()
        let queue = DispatchQueue(label: "com.xenzvpn.ios.diag.net", qos: .utility)
        let state = NetworkHardwareProbeState(monitor: monitor) { text, isCellular in
            Task { @MainActor in
                networkHardwareText = text
                networkIsCellular = isCellular
            }
        }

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

    private func buildDiagnosticReport() -> String {
        let mtuText = subscriptionService.settings.tunMTU == 0
            ? "Auto (4064)"
            : "\(subscriptionService.settings.tunMTU)"
        let memText = commandClient.memoryBytes > 0
            ? String(format: "%.1f MB / 50 MB", Double(commandClient.memoryBytes) / (1024.0 * 1024.0))
            : "Idle"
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
                Spacer(minLength: 12)
                Text("\(telemetryStore.goroutines)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.trailing)
                    .textSelection(.enabled)
            }
        }

        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Tunnel Memory (50 MB Cap)")
                    .font(.subheadline)
                Spacer()
                Text(
                    usedBytes > 0
                        ? String(format: "%.1f MB / 50 MB", usedMB)
                        : "Idle"
                )
                .font(.caption.monospaced())
                .foregroundStyle(usedBytes > 0 ? gaugeColor : .secondary)
            }
            if usedBytes > 0 {
                ProgressView(value: usageRatio)
                    .tint(gaugeColor)
            }
        }
    }
}
