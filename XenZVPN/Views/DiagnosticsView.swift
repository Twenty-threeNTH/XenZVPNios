import Libbox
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
                if let embeddedIP = SingBoxConfigGenerator.extractEmbeddedIP(from: node.server) {
                    diagRow("Embedded IP", embeddedIP)
                }
                if let transport = node.transport {
                    let edSuffix = (transport.maxEarlyData ?? 0) > 0 ? " (ed=\(transport.maxEarlyData!))" : ""
                    diagRow("Transport", transport.type.rawValue.uppercased() + edSuffix)
                }
                if let sni = node.tls?.serverName, !sni.isEmpty {
                    diagRow("SNI", sni)
                }
                if let compatWarning = node.singBoxCompatibilityWarning {
                    Label(compatWarning, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(XenZTheme.amber)
                }

                Button {
                    testActiveServer(node)
                } label: {
                    HStack {
                        Label("Test Active Server (DNS + TCP)", systemImage: "antenna.radiowaves.left.and.right")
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
        Task {
            let ips = await LatencyTester.resolveHost(node.server, ipv4Only: ipv4Only, timeout: 3.0)
            let tcpTarget = ips.first ?? node.server
            let latency = await LatencyTester.measureTCP(host: tcpTarget, port: node.port, timeout: 3.0)

            let dnsText = ips.isEmpty ? "DNS: failed" : "DNS: \(ips.joined(separator: ", "))"
            if let latency {
                serverCheckResult = "\(dnsText)\nTCP \(tcpTarget):\(node.port) -> \(latency) ms"
                serverCheckOK = true
            } else {
                serverCheckResult = "\(dnsText)\nTCP \(tcpTarget):\(node.port) -> timeout/failed"
                serverCheckOK = false
            }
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
        Section("App Group & IPC") {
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
        Section("Hardware & Core Engine") {
            diagRow("Device Model", deviceMachineIdentifier())
            diagRow("iOS Version", UIDevice.current.systemVersion)
            diagRow("CPU Cores", "\(ProcessInfo.processInfo.activeProcessorCount)")
            diagRow("Physical RAM", SubscriptionUserInfo.formatBytes(Int64(ProcessInfo.processInfo.physicalMemory)))
            diagRow("Crypto Acceleration", "ARMv8 AES-GCM / SHA-256")
            diagRow("Core Engine", "sing-box \(LibboxVersion())")
            diagRow("TUN Stack", subscriptionService.settings.tunStack.displayName)
            diagRow("Direct DNS", subscriptionService.settings.directDNS)
            diagRow(
                "Tunnel Memory",
                commandClient.memoryBytes > 0 ? SubscriptionUserInfo.formatBytes(commandClient.memoryBytes) : "Idle"
            )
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

    private func deviceMachineIdentifier() -> String {
        var systemInfo = utsname()
        uname(&systemInfo)
        let mirror = Mirror(reflecting: systemInfo.machine)
        return mirror.children.reduce(into: "") { result, element in
            guard let value = element.value as? Int8, value != 0 else { return }
            result.append(Character(UnicodeScalar(UInt8(value))))
        }
    }

    private func buildDiagnosticReport() -> String {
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
            "Device: \(deviceMachineIdentifier()) | iOS \(UIDevice.current.systemVersion)",
            "CPU: \(ProcessInfo.processInfo.activeProcessorCount) | RAM: \(SubscriptionUserInfo.formatBytes(Int64(ProcessInfo.processInfo.physicalMemory)))",
            "Core: sing-box \(LibboxVersion()) | Stack: \(subscriptionService.settings.tunStack.rawValue) | Direct DNS: \(subscriptionService.settings.directDNS)",
            "VPN Status: \(vpnManager.statusText) | Profile Installed: \(vpnManager.hasInstalledProfile)",
            "Last Error: \(vpnManager.lastDisconnectDetail ?? store.loadLastTunnelError() ?? "none")",
            "Crash Log:\n\(crashLogTail ?? "none")",
        ]
        return lines.joined(separator: "\n")
    }
}
