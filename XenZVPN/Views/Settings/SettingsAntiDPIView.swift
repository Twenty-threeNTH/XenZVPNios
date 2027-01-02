import SwiftUI
import XenZCore

struct SettingsAntiDPIView: View {
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @ObservedObject var applyCoordinator: SettingsApplyCoordinator

    private enum AntiDPIField: Hashable {
        case fragmentPackets
        case fragmentLength
        case fragmentDelay
        case udpNoiseRand
        case udpNoiseDelay
    }

    @FocusState private var focusedField: AntiDPIField?
    @State private var showResetConfirmation = false

    var body: some View {
        let _ = isAMOLED
        Form {
            if vpnManager.isConnected && !subscriptionService.settings.autoApplySettingsLive {
                SettingsApplyChangesBanner(applyCoordinator: applyCoordinator)
            }

            antiDPISection
            transportSecuritySection
            resetSection
        }
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.interactively)
        .background(XenZTheme.background)
        .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
        .toolbarBackground(.visible, for: .navigationBar)
        .navigationTitle("Anti-DPI & TLS")
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            focusedField = nil
            subscriptionService.save()
        }
        .confirmationDialog(
            Text("Reset Anti-DPI Settings?"),
            isPresented: $showResetConfirmation,
            titleVisibility: .visible
        ) {
            Button("Reset Anti-DPI to Defaults", role: .destructive) {
                subscriptionService.updateSettings { $0.resetAntiDPISectionDefaults() }
                HapticsManager.selection()
                subscriptionService.showToast(String(localized: "Anti-DPI settings reset to recommended defaults"))
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Restores Anti-DPI preset, fragment/noise parameters, and TLS 1.2+ minimum to recommended defaults.")
        }
    }

    private var antiDPISection: some View {
        let antiDPI = subscriptionService.settings.antiDPI
        return Section {
            Picker("Preset", selection: Binding(
                get: { antiDPI.preset },
                set: { preset in
                    HapticsManager.selection()
                    subscriptionService.updateSettings { s in
                        if preset == .custom {
                            var copy = s.antiDPI
                            copy.preset = .custom
                            if !copy.fragmentEnabled && !copy.udpNoiseEnabled {
                                copy.fragmentEnabled = true
                            }
                            s.antiDPI = copy
                        } else {
                            s.antiDPI = AntiDPIConfig.preset(preset)
                        }
                    }
                }
            )) {
                ForEach(AntiDPIPreset.allCases) { preset in
                    Text(preset.displayName).tag(preset)
                }
            }
            .pickerStyle(.segmented)

            Text(antiDPI.preset.summary)
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)

            if antiDPI.preset != .off {
                Toggle("TLS ClientHello Fragment", isOn: Binding(
                    get: { antiDPI.fragmentEnabled },
                    set: { enabled in
                        subscriptionService.updateSettings { s in
                            s.antiDPI.fragmentEnabled = enabled
                            s.antiDPI.preset = .custom
                        }
                    }
                ))

                if antiDPI.preset == .custom && antiDPI.fragmentEnabled {
                    antiDPITextRow("Fragment Packets", placeholder: "tlshello", keyPath: \.fragmentPackets, field: .fragmentPackets)
                    antiDPITextRow("Fragment Length", placeholder: "50-100", keyPath: \.fragmentLength, field: .fragmentLength)
                    antiDPITextRow("Fragment Delay (ms)", placeholder: "10-20", keyPath: \.fragmentDelay, field: .fragmentDelay)
                }

                Toggle("UDP Noise", isOn: Binding(
                    get: { antiDPI.udpNoiseEnabled },
                    set: { enabled in
                        subscriptionService.updateSettings { s in
                            s.antiDPI.udpNoiseEnabled = enabled
                            s.antiDPI.preset = .custom
                        }
                    }
                ))

                if antiDPI.preset == .custom && antiDPI.udpNoiseEnabled {
                    antiDPITextRow("UDP Noise Size", placeholder: "10-20", keyPath: \.udpNoiseRand, field: .udpNoiseRand)
                    antiDPITextRow("UDP Noise Delay (ms)", placeholder: "10-16", keyPath: \.udpNoiseDelay, field: .udpNoiseDelay)
                }
            }
        } header: {
            Text("Anti-DPI Protection")
        } footer: {
            Text("Uses Xray-core v26 native streamSettings.finalmask for zero-warning TLS ClientHello fragmentation and WireGuard/Hysteria2/mKCP UDP noise.")
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var transportSecuritySection: some View {
        Section {
            Toggle(
                "Enforce TLS 1.2+",
                isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.enforceTLS12Minimum)
            )
        } header: {
            Text("Transport Security")
        } footer: {
            Text("Rejects legacy TLS 1.0/1.1 handshakes when supported by the outbound transport.")
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var resetSection: some View {
        Section {
            Button(role: .destructive) {
                showResetConfirmation = true
            } label: {
                Label("Reset Anti-DPI to Recommended Defaults", systemImage: "arrow.counterclockwise")
            }
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private func antiDPITextRow(
        _ title: LocalizedStringKey,
        placeholder: String,
        keyPath: WritableKeyPath<AntiDPIConfig, String>,
        field: AntiDPIField
    ) -> some View {
        HStack {
            Text(title)
            Spacer()
            TextField(placeholder, text: Binding(
                get: { subscriptionService.settings.antiDPI[keyPath: keyPath] },
                set: { newValue in
                    subscriptionService.updateSettingsDebounced { s in
                        s.antiDPI[keyPath: keyPath] = newValue
                        s.antiDPI.preset = .custom
                    }
                }
            ))
            .multilineTextAlignment(.trailing)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .focused($focusedField, equals: field)
            .font(.subheadline.monospaced())
        }
    }
}
