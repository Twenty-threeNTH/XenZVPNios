import NetworkExtension
import SwiftUI
import XenZCore

private enum PendingOnDemandConsentAction {
    case enableKillSwitch
    case enableOnDemand
}

struct OnDemandSettingsView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var newSSID = ""
    @State private var isReadingSSID = false
    @State private var showVPNPrivacyConsent = false
    @State private var pendingConsentAction: PendingOnDemandConsentAction?
    @FocusState private var isSSIDFieldFocused: Bool

    private var needsPrivacyConsent: Bool {
        !vpnManager.hasInstalledProfile && !subscriptionService.settings.hasAcceptedVPNPrivacyConsent
    }

    var body: some View {
        Form {
            Section {
                Toggle("Kill Switch (includeAllNetworks)", isOn: Binding(
                    get: { subscriptionService.settings.killSwitchEnabled },
                    set: { value in
                        if value && needsPrivacyConsent {
                            pendingConsentAction = .enableKillSwitch
                            showVPNPrivacyConsent = true
                            return
                        }
                        subscriptionService.updateSettings { $0.killSwitchEnabled = value }
                        if value || vpnManager.hasInstalledProfile {
                            applyOnDemand()
                        }
                    }
                ))
                VStack(alignment: .leading, spacing: 6) {
                    Label("Trade-Offs Warning", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.amber)
                    Text("Enabling Kill Switch blocks all non-VPN traffic if the tunnel drops. Local AirPlay/AirDrop, Wi-Fi printers, captive portal logins, and iOS OTA Software Updates may still fail or be disrupted while includeAllNetworks is active. Reconnect after changing this option.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            } header: {
                Text("Kill Switch")
            }
            .listRowBackground(XenZTheme.card)

            Section {
                Toggle("Connect On Demand", isOn: Binding(
                    get: { subscriptionService.settings.onDemandEnabled },
                    set: { value in
                        if value && needsPrivacyConsent {
                            pendingConsentAction = .enableOnDemand
                            showVPNPrivacyConsent = true
                            return
                        }
                        subscriptionService.updateSettings { $0.onDemandEnabled = value }
                        if value || vpnManager.hasInstalledProfile {
                            applyOnDemand()
                        }
                    }
                ))

                if subscriptionService.settings.onDemandEnabled {
                    Picker("Policy", selection: Binding(
                        get: { subscriptionService.settings.onDemandPolicy },
                        set: { value in
                            subscriptionService.updateSettings { $0.onDemandPolicy = value }
                            if vpnManager.hasInstalledProfile {
                                applyOnDemand()
                            }
                        }
                    )) {
                        ForEach(OnDemandPolicy.allCases) { policy in
                            Text(policy.displayName).tag(policy)
                        }
                    }

                    Text(subscriptionService.settings.onDemandPolicy.summary)
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    Toggle("Captive Portal Probe", isOn: Binding(
                        get: { subscriptionService.settings.captivePortalBypassEnabled },
                        set: { value in
                            subscriptionService.updateSettings { $0.captivePortalBypassEnabled = value }
                            if value || vpnManager.hasInstalledProfile {
                                applyOnDemand()
                            }
                        }
                    ))
                }
            } header: {
                Text("On-Demand Automation")
            }
            .listRowBackground(XenZTheme.card)

            if subscriptionService.settings.onDemandEnabled && subscriptionService.settings.onDemandPolicy == .untrustedWiFi {
                Section {
                    HStack {
                        TextField("Wi-Fi Network Name (SSID)", text: $newSSID)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .focused($isSSIDFieldFocused)
                            .submitLabel(.done)
                            .onSubmit {
                                addSSID(newSSID)
                            }
                        Button("Add") {
                            addSSID(newSSID)
                        }
                        .foregroundStyle(accent)
                        .disabled(newSSID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }

                    Button {
                        isSSIDFieldFocused = false
                        addCurrentWiFi()
                    } label: {
                        HStack {
                            Label("Add Current Wi-Fi", systemImage: "wifi")
                                .foregroundStyle(accent)
                            Spacer()
                            if isReadingSSID { ProgressView().tint(accent) }
                        }
                    }
                    .disabled(isReadingSSID)

                    ForEach(subscriptionService.settings.trustedWiFiSSIDs, id: \.self) { ssid in
                        HStack {
                            Label(ssid, systemImage: "wifi")
                                .foregroundStyle(XenZTheme.textPrimary)
                            Spacer()
                            Button(role: .destructive) {
                                removeSSID(ssid)
                            } label: {
                                Image(systemName: "trash")
                                    .foregroundStyle(XenZTheme.rose)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(String(localized: "Remove Wi-Fi network"))
                        }
                    }
                } header: {
                    Text("Trusted Wi-Fi SSIDs")
                } footer: {
                    Text("VPN automatically disconnects when joining these networks and reconnects everywhere else.")
                }
                .listRowBackground(XenZTheme.card)
            }
        }
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.interactively)
        .background(XenZTheme.background)
        .navigationTitle("Kill Switch & On-Demand")
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            isSSIDFieldFocused = false
        }
        .sheet(isPresented: $showVPNPrivacyConsent, onDismiss: {
            pendingConsentAction = nil
        }) {
            VPNPrivacyConsentSheet {
                let pending = pendingConsentAction
                pendingConsentAction = nil
                subscriptionService.updateSettings { s in
                    s.hasAcceptedVPNPrivacyConsent = true
                    switch pending {
                    case .enableKillSwitch:
                        s.killSwitchEnabled = true
                    case .enableOnDemand:
                        s.onDemandEnabled = true
                    case nil:
                        break
                    }
                }
                Task {
                    _ = await vpnManager.updateOnDemand(settings: subscriptionService.settings)
                }
            }
        }
    }

    private func applyOnDemand() {
        if needsPrivacyConsent {
            showVPNPrivacyConsent = true
            return
        }
        Task {
            _ = await vpnManager.updateOnDemand(settings: subscriptionService.settings)
        }
    }

    private func addSSID(_ raw: String) {
        isSSIDFieldFocused = false
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if !subscriptionService.settings.trustedWiFiSSIDs.contains(trimmed) {
            subscriptionService.updateSettings { $0.trustedWiFiSSIDs.append(trimmed) }
            if vpnManager.hasInstalledProfile {
                applyOnDemand()
            }
        }
        newSSID = ""
    }

    private func removeSSID(_ ssid: String) {
        subscriptionService.updateSettings { $0.trustedWiFiSSIDs.removeAll { $0 == ssid } }
        if vpnManager.hasInstalledProfile {
            applyOnDemand()
        }
    }

    private func addCurrentWiFi() {
        isReadingSSID = true
        Task {
            let current = await NEHotspotNetwork.fetchCurrent()
            isReadingSSID = false
            if let ssid = current?.ssid, !ssid.isEmpty {
                addSSID(ssid)
                subscriptionService.showToast(String(localized: "Added Wi-Fi: \(ssid)"))
            } else {
                subscriptionService.showToast(String(localized: "Unable to read Wi-Fi SSID (enter manually)"))
            }
        }
    }
}
