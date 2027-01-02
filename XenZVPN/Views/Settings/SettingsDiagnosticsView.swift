@preconcurrency import LibXray
import SwiftUI
import XenZCore

struct SettingsDiagnosticsView: View {
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @ObservedObject var applyCoordinator: SettingsApplyCoordinator

    private enum DiagnosticsSheet: String, Identifiable {
        case diagnostics
        case vpnPrivacyConsent

        var id: String { rawValue }
    }

    @State private var activeSheet: DiagnosticsSheet?
    @State private var showResetConfirmation = false

    private static var appVersionString: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "—"
        return "\(short) (\(build))"
    }

    private var geoAssetsBadgeText: String {
        let geo = SharedContainerStore.shared.geoAssetAvailability
        if geo.hasGeoIP && geo.hasGeoSite { return "GeoIP • GeoSite" }
        if geo.hasGeoIP { return "GeoIP" }
        if geo.hasGeoSite { return "GeoSite" }
        return String(localized: "Not Installed")
    }

    private var geoDatabasesSummary: String {
        let geo = SharedContainerStore.shared.geoAssetAvailability
        return "geoip=\(geo.hasGeoIP ? "installed" : "none"), geosite=\(geo.hasGeoSite ? "installed" : "none")"
    }

    private var singBoxEngineVersion: String {
        let live = commandClient.singBoxVersion.trimmingCharacters(in: .whitespacesAndNewlines)
        if !live.isEmpty {
            return live.lowercased().hasPrefix("sing-box") ? live : "sing-box \(live)"
        }
        return "sing-box 1.14.13"
    }

    private var activeCoreDisplay: String {
        if commandClient.isConnected {
            if commandClient.sidecarActive && commandClient.sidecarPort > 0 {
                return "\(commandClient.activeCore.displayName) (Sidecar :\(commandClient.sidecarPort))"
            }
            return commandClient.activeCore.displayName
        }
        return SharedContainerStore.shared.activeCoreBadge
    }

    var body: some View {
        let _ = isAMOLED
        Form {
            if vpnManager.isConnected && !subscriptionService.settings.autoApplySettingsLive {
                SettingsApplyChangesBanner(applyCoordinator: applyCoordinator)
            }

            diagnosticsAndResetSection
            runtimeAndAboutSection
        }
        .scrollContentBackground(.hidden)
        .background(XenZTheme.background)
        .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
        .toolbarBackground(.visible, for: .navigationBar)
        .navigationTitle("Diagnostics & About")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $activeSheet) { sheet in
            switch sheet {
            case .diagnostics:
                DiagnosticsView()
            case .vpnPrivacyConsent:
                VPNPrivacyConsentSheet {
                    subscriptionService.updateSettings { $0.hasAcceptedVPNPrivacyConsent = true }
                }
            }
        }
        .confirmationDialog(
            Text("Reset Network Settings?"),
            isPresented: $showResetConfirmation,
            titleVisibility: .visible
        ) {
            Button("Reset to Defaults", role: .destructive) {
                subscriptionService.updateSettings { $0.resetNetworkDefaults() }
                if !vpnManager.isConnected {
                    _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                    applyCoordinator.snapshot(from: subscriptionService.settings)
                }
                HapticsManager.selection()
                subscriptionService.showToast(String(localized: "Network settings reset to defaults"))
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Resets Auto MTU (1400/1380/1280), DNS, Anti-DPI, Speed Tuning, and URLTest defaults. Keeps subscriptions, Kill Switch, On-Demand, custom rules, App Lock, and HWID preference intact.")
        }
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
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }

            NavigationLink {
                RoutingRulesView()
            } label: {
                HStack {
                    Label("Rule Packs & Geo Assets", systemImage: "shippingbox")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(geoAssetsBadgeText)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }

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

            Button(role: .destructive) {
                showResetConfirmation = true
            } label: {
                Label("Reset Network Settings to Defaults", systemImage: "arrow.counterclockwise")
            }
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var runtimeAndAboutSection: some View {
        Section("About & Runtime") {
            SettingsSharedHelpers.infoRow("App Version", Self.appVersionString)
            SettingsSharedHelpers.infoRow("Core Engine", "Xray-core \(LibXrayVersion())")
            SettingsSharedHelpers.infoRow("Secondary Engine", singBoxEngineVersion)
            SettingsSharedHelpers.infoRow("Active Core", activeCoreDisplay)
            SettingsSharedHelpers.infoRow("Core Preference", subscriptionService.settings.coreEnginePreference.displayName)
            SettingsSharedHelpers.infoRow("Go Runtime", LibXrayGoVersion())
            SettingsSharedHelpers.infoRow("Geo Databases", geoDatabasesSummary)
            SettingsSharedHelpers.infoRow("Bundle ID", SharedContainerStore.shared.baseBundleIdentifier)
            SettingsSharedHelpers.infoRow("Tunnel ID", SharedContainerStore.shared.tunnelBundleIdentifier)
            SettingsSharedHelpers.infoRow("App Group", SharedContainerStore.shared.appGroupIdentifier)
            SettingsSharedHelpers.infoRow("Container", SharedContainerStore.shared.isUsingAppGroup ? "Shared App Group" : "Temp Fallback")
            SettingsSharedHelpers.infoRow("IPC Mode", SharedContainerStore.shared.ipcTransportDescription)
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }
}

struct VPNPrivacyConsentSheet: View {
    private static let privacyPolicyURL = URL(string: "https://twenty-threenth.github.io/XenZVPNios/privacy.html")!

    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    let onAccept: () -> Void

    var body: some View {
        let _ = isAMOLED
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
                            .foregroundStyle(XenZTheme.textSecondary)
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
                    .foregroundStyle(XenZTheme.textSecondary)
                    .frame(maxWidth: .infinity)
                }
                .padding(20)
            }
            .background(XenZTheme.background)
            .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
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
                    .foregroundStyle(XenZTheme.textSecondary)
            }
        }
    }
}
