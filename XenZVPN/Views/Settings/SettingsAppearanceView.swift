import AppIntents
import SwiftUI
import UIKit
import XenZCore

private enum StealthAppIconOption: String, CaseIterable, Identifiable {
    case defaultIcon = ""
    case calculator = "AppIconStealthCalc"
    case notes = "AppIconStealthNotes"
    case weather = "AppIconStealthWeather"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .defaultIcon: return String(localized: "Default")
        case .calculator: return String(localized: "Calculator")
        case .notes: return String(localized: "Notes")
        case .weather: return String(localized: "Weather")
        }
    }

    var systemImage: String {
        switch self {
        case .defaultIcon: return "app.fill"
        case .calculator: return "plus.forwardslash.minus"
        case .notes: return "note.text"
        case .weather: return "cloud.sun.fill"
        }
    }

    static func from(iconName: String) -> StealthAppIconOption {
        StealthAppIconOption(rawValue: iconName) ?? .defaultIcon
    }
}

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
        .onAppear {
            if UIApplication.shared.supportsAlternateIcons {
                let actualIcon = UIApplication.shared.alternateIconName ?? ""
                if subscriptionService.settings.stealthAppIcon != actualIcon {
                    subscriptionService.updateSettings { $0.stealthAppIcon = actualIcon }
                }
            }
        }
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

            Picker("Stealth App Icon", selection: Binding(
                get: { StealthAppIconOption.from(iconName: subscriptionService.settings.stealthAppIcon) },
                set: { option in
                    applyStealthAppIcon(option.rawValue)
                }
            )) {
                ForEach(StealthAppIconOption.allCases) { option in
                    Label(option.displayName, systemImage: option.systemImage)
                        .tag(option)
                }
            }

            if !UIApplication.shared.supportsAlternateIcons {
                Text("Alternate app icons are unavailable on this device or build.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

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

    private func applyStealthAppIcon(_ iconName: String) {
        HapticsManager.selection()
        guard UIApplication.shared.supportsAlternateIcons else {
            HapticsManager.warning()
            subscriptionService.showToast(String(localized: "Alternate app icons are not supported on this build."))
            return
        }
        let targetName: String? = iconName.isEmpty ? nil : iconName
        guard UIApplication.shared.alternateIconName != targetName else {
            subscriptionService.updateSettings { $0.stealthAppIcon = iconName }
            return
        }
        Task { @MainActor in
            do {
                try await UIApplication.shared.setAlternateIconName(targetName)
                subscriptionService.updateSettings { $0.stealthAppIcon = iconName }
                HapticsManager.connectSuccess()
                let label = StealthAppIconOption.from(iconName: iconName).displayName
                subscriptionService.showToast(String(localized: "App icon set to \(label)"))
            } catch {
                HapticsManager.error()
                let actual = UIApplication.shared.alternateIconName ?? ""
                subscriptionService.updateSettings { $0.stealthAppIcon = actual }
                subscriptionService.showToast(
                    String(localized: "Unable to change app icon: \(error.localizedDescription)")
                )
            }
        }
    }
}
