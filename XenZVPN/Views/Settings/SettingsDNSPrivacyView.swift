import SwiftUI
import XenZCore

struct SettingsDNSPrivacyView: View {
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var authManager: BiometricAuthManager
    @ObservedObject var applyCoordinator: SettingsApplyCoordinator

    private enum PrivacySheet: String, Identifiable {
        case backup
        case vpnPrivacyConsent

        var id: String { rawValue }
    }

    private enum DNSPrivacyField: Hashable {
        case adGuardProfileID
        case nextDNSProfileID
        case remoteDNS
        case directDNS
        case newAllowlistDomain
    }

    @State private var activeSheet: PrivacySheet?
    @State private var isAuthenticatingSetting = false
    @State private var newAllowlistDomain = ""
    @State private var showResetConfirmation = false
    @FocusState private var focusedField: DNSPrivacyField?

    var body: some View {
        let _ = isAMOLED
        Form {
            if vpnManager.isConnected && !subscriptionService.settings.autoApplySettingsLive {
                SettingsApplyChangesBanner(applyCoordinator: applyCoordinator)
            }

            dnsSection
            securityAndPrivacySection
            resetSection
        }
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.interactively)
        .background(XenZTheme.background)
        .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
        .toolbarBackground(.visible, for: .navigationBar)
        .navigationTitle("DNS & Privacy")
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            focusedField = nil
            subscriptionService.save()
            if !vpnManager.isConnected && applyCoordinator.hasUnsyncedDNSSettings(for: subscriptionService.settings) {
                _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                applyCoordinator.snapshot(from: subscriptionService.settings)
            }
        }
        .sheet(item: $activeSheet) { sheet in
            switch sheet {
            case .backup:
                BackupRestoreSheet()
            case .vpnPrivacyConsent:
                VPNPrivacyConsentSheet {
                    subscriptionService.updateSettings { $0.hasAcceptedVPNPrivacyConsent = true }
                }
            }
        }
        .confirmationDialog(
            Text("Reset DNS & Privacy Settings?"),
            isPresented: $showResetConfirmation,
            titleVisibility: .visible
        ) {
            Button("Reset DNS & Privacy to Defaults", role: .destructive) {
                subscriptionService.updateSettings { $0.resetDNSSectionDefaults() }
                if !vpnManager.isConnected {
                    _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
                    applyCoordinator.snapshot(from: subscriptionService.settings)
                }
                HapticsManager.selection()
                subscriptionService.showToast(String(localized: "DNS & Privacy settings reset to recommended defaults"))
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Restores DNS preset, Remote/Direct DNS, FakeIP, Strict TLS Verification, Screenshot Redaction, and App Lock Timeout to recommended defaults.")
        }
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
                .foregroundStyle(XenZTheme.textSecondary)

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
                TextField("local", text: SettingsSharedHelpers.debouncedBinding(for: subscriptionService, \.directDNS))
                    .multilineTextAlignment(.trailing)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .directDNS)
                    .font(.subheadline.monospaced())
            }

            HStack(spacing: 8) {
                Text("Direct")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
                Spacer()
                dnsPresetButton("System", value: "local")
                dnsPresetButton("1.1.1.1", value: "1.1.1.1")
                dnsPresetButton("8.8.8.8", value: "8.8.8.8")
            }

            Toggle(
                "FakeIP Instant DNS",
                isOn: SettingsSharedHelpers.dnsSettingBinding(for: subscriptionService, vpnManager: vpnManager, \.enableFakeIP)
            )

            if subscriptionService.settings.enableFakeIP {
                Label(
                    "FakeDNS gives instant 0ms resolution, but some banking or local-network apps may require Direct bypass rules or FakeDNS turned off.",
                    systemImage: "exclamationmark.triangle.fill"
                )
                .font(.caption2)
                .foregroundStyle(XenZTheme.amber)
            } else {
                Text("Real DNS mode keeps maximum compatibility with banking, captive portal, and local-network apps. Enable FakeIP for lower latency.")
                    .font(.caption2)
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            NavigationLink {
                RoutingRulesView()
            } label: {
                HStack {
                    Label("AdBlock & Smart Routing Rules", systemImage: "shield.slash")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(subscriptionService.settings.adBlockEnabled ? String(localized: "On") : String(localized: "Off"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(subscriptionService.settings.adBlockEnabled ? XenZTheme.emerald : XenZTheme.textSecondary)
                }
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
                        .foregroundStyle(XenZTheme.textSecondary)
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
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }
            .padding(.vertical, 2)
        } header: {
            Text("DNS")
        } footer: {
            Text("Curated DoH presets include bootstrap IP pinning for reliable resolution across Cloudflare Workers and standard nodes.")
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var securityAndPrivacySection: some View {
        Section {
            Toggle("App Lock (\(authManager.biometryDisplayName))", isOn: protectedToggleBinding(
                \.appLockEnabled,
                reason: "Authenticate to change App Lock."
            ))
            Picker("App Lock Timeout", selection: SettingsSharedHelpers.binding(for: subscriptionService, \.appLockTimeout)) {
                ForEach(AppLockTimeout.allCases) { timeout in
                    Text(timeout.displayName).tag(timeout)
                }
            }
            .disabled(!subscriptionService.settings.appLockEnabled)

            Toggle("Protect Secrets & QR Codes", isOn: protectedToggleBinding(
                \.lockSecretsOnly,
                reason: "Authenticate to change secret protection."
            ))

            Toggle(isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.strictTLSVerification)) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Strict TLS Verification (Block allowInsecure)")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Rejects insecure certificates even if an imported node requests allowInsecure")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }

            Toggle(isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.screenshotRedactionEnabled)) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Screenshot Redaction")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Blurs hosts, UUIDs, passwords, and Exit IP in sensitive views")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }

            Toggle("Send Device HWID to Subscription Panels", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.sendDeviceHWID))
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
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }
            SettingsSharedHelpers.infoRow("At-Rest Encryption", "AES-256-GCM + Data Protection")
            SettingsSharedHelpers.infoRow("Subscription Fetch", "TLS 1.2+ Ephemeral (HTTP Guard)")
            SettingsSharedHelpers.infoRow("IPC Authentication", "Mandatory Bearer + Host Guard")
        } header: {
            Text("Security, Privacy & Backup")
        } footer: {
            Text("Device HWID headers (x-hwid, x-device-os, x-ver-os, x-device-model) are off by default. Enable only if your provider enforces device limits.")
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var resetSection: some View {
        Section {
            Button(role: .destructive) {
                showResetConfirmation = true
            } label: {
                Label("Reset DNS & Privacy to Recommended Defaults", systemImage: "arrow.counterclockwise")
            }
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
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
}
