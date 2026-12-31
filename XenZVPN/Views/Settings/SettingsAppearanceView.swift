import AppIntents
import SwiftUI
import XenZCore

struct SettingsAppearanceView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var showOnboarding = false

    var body: some View {
        Form {
            appearanceAndThemeSection
            shortcutsSection
        }
        .scrollContentBackground(.hidden)
        .background(XenZTheme.background)
        .navigationTitle("Appearance")
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            subscriptionService.save()
        }
        .fullScreenCover(isPresented: $showOnboarding) {
            OnboardingView()
        }
    }

    private var appearanceAndThemeSection: some View {
        Section {
            Picker("Appearance", selection: SettingsSharedHelpers.binding(for: subscriptionService, \.appearanceMode)) {
                ForEach(AppAppearanceMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            .pickerStyle(.segmented)

            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Accent Color")
                        .font(.subheadline)
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(subscriptionService.settings.accentTheme.displayName)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(accent)
                }
                HStack(spacing: 16) {
                    ForEach(AppAccentTheme.allCases) { theme in
                        let swatch = XenZTheme.accentColor(for: theme)
                        let selected = subscriptionService.settings.accentTheme == theme
                        Button {
                            HapticsManager.selection()
                            subscriptionService.updateSettings { $0.accentTheme = theme }
                        } label: {
                            ZStack {
                                Circle()
                                    .fill(swatch)
                                    .frame(width: 32, height: 32)
                                if selected {
                                    Circle()
                                        .stroke(XenZTheme.textPrimary, lineWidth: 2.5)
                                        .frame(width: 40, height: 40)
                                    Image(systemName: "checkmark")
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(XenZTheme.onAccent)
                                }
                            }
                            .frame(width: 42, height: 42)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(theme.displayName)
                        .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                    Spacer()
                }
            }
            .padding(.vertical, 2)

            Picker("Language", selection: SettingsSharedHelpers.binding(for: subscriptionService, \.appLanguage)) {
                ForEach(AppLanguageOption.allCases) { lang in
                    Text(lang.displayName).tag(lang)
                }
            }

            Toggle("Haptic Feedback", isOn: Binding(
                get: { subscriptionService.settings.hapticFeedbackEnabled },
                set: { enabled in
                    HapticsManager.isEnabled = enabled
                    subscriptionService.updateSettings { $0.hapticFeedbackEnabled = enabled }
                    if enabled { HapticsManager.selection() }
                }
            ))

            Button {
                showOnboarding = true
            } label: {
                Label("Replay Guided Setup", systemImage: "sparkles.rectangle.stack")
                    .foregroundStyle(accent)
            }
        } header: {
            Text("Appearance & Theme")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var shortcutsSection: some View {
        Section("Shortcuts & Widgets") {
            ShortcutsLink()
            Text("Add XenZVPN widgets to your Home Screen, Lock Screen, or iOS 18 Control Center for one-tap VPN control.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .listRowBackground(XenZTheme.card)
    }
}
