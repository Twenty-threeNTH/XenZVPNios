import os
import SwiftUI
import UIKit
import XenZCore

enum XenZTheme {
    // MARK: - Standardized Radius & Spacing Tokens

    static let heroRadius: CGFloat = 22
    static let cardRadius: CGFloat = 16
    static let tileRadius: CGFloat = 12

    static let springInteractive: Animation = .spring(response: 0.32, dampingFraction: 0.78)
    static let springGentle: Animation = .spring(response: 0.42, dampingFraction: 0.84)

    // MARK: - Thread-Safe AMOLED State

    private static let amoledLock = OSAllocatedUnfairLock(initialState: false)

    static var isAMOLED: Bool {
        get { amoledLock.withLock { $0 } }
        set { amoledLock.withLock { $0 = newValue } }
    }

    // MARK: - Adaptive Palette

    private static func adaptive(
        light: (CGFloat, CGFloat, CGFloat, CGFloat),
        dark: (CGFloat, CGFloat, CGFloat, CGFloat),
        amoled: (CGFloat, CGFloat, CGFloat, CGFloat)? = nil
    ) -> Color {
        Color(uiColor: UIColor { traits in
            if traits.userInterfaceStyle == .dark {
                let target = (Self.isAMOLED ? amoled : nil) ?? dark
                return UIColor(red: target.0, green: target.1, blue: target.2, alpha: target.3)
            }
            return UIColor(red: light.0, green: light.1, blue: light.2, alpha: light.3)
        })
    }

    /// Primary canvas background — Light #F3F6FA / Dark #0B1120 / AMOLED #000000
    static var background: Color {
        adaptive(
            light: (0.953, 0.965, 0.980, 1.0),
            dark: (0.043, 0.067, 0.125, 1.0),
            amoled: (0.0, 0.0, 0.0, 1.0)
        )
    }

    /// Secondary gradient canvas background — Light #EDF2F9 / Dark #080D1A / AMOLED #000000
    static var backgroundSecondary: Color {
        adaptive(
            light: (0.929, 0.949, 0.976, 1.0),
            dark: (0.031, 0.051, 0.102, 1.0),
            amoled: (0.0, 0.0, 0.0, 1.0)
        )
    }

    /// Elevated card surface — Light #FFFFFF / Dark #131D32 / AMOLED #111318
    static var card: Color {
        adaptive(
            light: (1.0, 1.0, 1.0, 1.0),
            dark: (0.075, 0.114, 0.196, 1.0),
            amoled: (0.067, 0.075, 0.094, 1.0)
        )
    }

    /// Subtle hairline border for cards and chips — AMOLED #262C38 @ 0.85
    static var cardBorder: Color {
        adaptive(
            light: (0.769, 0.827, 0.898, 0.85),
            dark: (0.160, 0.270, 0.420, 0.60),
            amoled: (0.149, 0.173, 0.220, 0.85)
        )
    }

    /// Inset surface inside cards (e.g. metric tiles, sparklines, unselected pills) — AMOLED #191D26
    static var surfaceInset: Color {
        adaptive(
            light: (0.933, 0.949, 0.976, 1.0),
            dark: (0.043, 0.067, 0.125, 0.78),
            amoled: (0.098, 0.114, 0.149, 1.0)
        )
    }

    /// High-contrast primary foreground text
    static var textPrimary: Color {
        adaptive(
            light: (0.059, 0.090, 0.165, 1.0),
            dark: (0.973, 0.980, 0.988, 1.0)
        )
    }

    /// Secondary muted foreground text — Light #475569 / Dark & AMOLED #B0BAC9
    static var textSecondary: Color {
        adaptive(
            light: (0.278, 0.333, 0.412, 1.0),
            dark: (0.690, 0.729, 0.788, 1.0),
            amoled: (0.690, 0.729, 0.788, 1.0)
        )
    }

    /// Foreground ink for text/icons placed on top of filled accent pills and buttons
    static var onAccent: Color {
        adaptive(
            light: (1.0, 1.0, 1.0, 1.0),
            dark: (0.024, 0.063, 0.106, 1.0)
        )
    }

    /// Brand cyan matching XenZ logo core — Light #00729E / Dark #25C9F8 (≥4.9:1 on Light)
    static var cyan: Color {
        adaptive(
            light: (0.000, 0.447, 0.620, 1.0),
            dark: (0.145, 0.788, 0.973, 1.0)
        )
    }

    /// Semantic emerald (connected / healthy / good latency) — Light #047857 / Dark #29DB96 (≥5.0:1 on Light)
    static var emerald: Color {
        adaptive(
            light: (0.016, 0.471, 0.341, 1.0),
            dark: (0.160, 0.860, 0.590, 1.0)
        )
    }

    /// Violet accent option
    static var violet: Color {
        adaptive(
            light: (0.486, 0.227, 0.929, 1.0),
            dark: (0.655, 0.545, 0.980, 1.0)
        )
    }

    /// Semantic amber (transitioning / caution / medium latency) — Light #A15D00 / Dark #FABD38 (≥4.7:1 on Light)
    static var amber: Color {
        adaptive(
            light: (0.631, 0.365, 0.000, 1.0),
            dark: (0.980, 0.740, 0.220, 1.0)
        )
    }

    /// Semantic rose (error / destructive / high latency)
    static var rose: Color {
        adaptive(
            light: (0.867, 0.129, 0.278, 1.0),
            dark: (0.960, 0.330, 0.440, 1.0)
        )
    }

    static func accentColor(for theme: AppAccentTheme) -> Color {
        switch theme {
        case .cyan: return cyan
        case .emerald: return emerald
        case .violet: return violet
        case .amber: return amber
        case .rose: return rose
        }
    }

    static func coreBadgeColor(_ core: ActiveCoreEngine) -> Color {
        switch core {
        case .xray: return cyan
        case .singbox: return violet
        case .dual: return emerald
        }
    }

    static func preferredColorScheme(for mode: AppAppearanceMode) -> ColorScheme? {
        switch mode {
        case .system: return nil
        case .dark: return .dark
        case .amoled: return .dark
        case .light: return .light
        }
    }

    static func protocolColor(_ proto: VPNProtocol) -> Color {
        switch proto {
        case .vless: return cyan
        case .vmess: return violet
        case .trojan: return amber
        case .shadowsocks: return emerald
        case .hysteria2: return adaptive(light: (0.85, 0.39, 0.02, 1.0), dark: (1.0, 0.58, 0.16, 1.0))
        case .wireguard: return adaptive(light: (0.05, 0.58, 0.53, 1.0), dark: (0.24, 0.88, 0.76, 1.0))
        case .tuic: return adaptive(light: (0.31, 0.27, 0.90, 1.0), dark: (0.51, 0.55, 0.97, 1.0))
        case .anytls: return adaptive(light: (0.05, 0.52, 0.62, 1.0), dark: (0.20, 0.80, 0.86, 1.0))
        case .shadowtls: return adaptive(light: (0.84, 0.16, 0.47, 1.0), dark: (0.96, 0.45, 0.71, 1.0))
        case .socks: return adaptive(light: (0.39, 0.45, 0.55, 1.0), dark: (0.58, 0.64, 0.72, 1.0))
        case .http: return adaptive(light: (0.15, 0.39, 0.92, 1.0), dark: (0.38, 0.65, 0.98, 1.0))
        case .ssh: return adaptive(light: (0.66, 0.52, 0.02, 1.0), dark: (0.95, 0.82, 0.24, 1.0))
        case .naive: return adaptive(light: (0.04, 0.46, 0.74, 1.0), dark: (0.30, 0.74, 0.98, 1.0))
        case .tailscale: return adaptive(light: (0.28, 0.33, 0.68, 1.0), dark: (0.54, 0.63, 0.96, 1.0))
        }
    }

    // MARK: - Accessibility & Typography Helpers

    /// Returns extra line spacing for Khmer (`km`) stacked subscripts and vowels.
    static func lineSpacing(for locale: Locale, compact: Bool = false) -> CGFloat {
        let langCode = locale.identifier.lowercased()
        if langCode.hasPrefix("km") {
            return compact ? 3.5 : 5.5
        }
        return compact ? 1.0 : 2.0
    }

    /// Suppresses non-essential motion when the user enables Reduce Motion.
    static func animation(_ animation: Animation, reduceMotion: Bool) -> Animation? {
        reduceMotion ? nil : animation
    }

    @discardableResult
    static func withMotion<Result>(
        _ animation: Animation = springInteractive,
        reduceMotion: Bool,
        _ body: () throws -> Result
    ) rethrows -> Result {
        if reduceMotion {
            return try body()
        }
        return try withAnimation(animation, body)
    }
}

// MARK: - Environment Keys

private struct XenZAccentEnvironmentKey: EnvironmentKey {
    static let defaultValue: Color = XenZTheme.cyan
}

private struct XenZAMOLEDEnvironmentKey: EnvironmentKey {
    static let defaultValue: Bool = false
}

extension EnvironmentValues {
    var xenZAccent: Color {
        get { self[XenZAccentEnvironmentKey.self] }
        set { self[XenZAccentEnvironmentKey.self] = newValue }
    }

    var xenZIsAMOLED: Bool {
        get { self[XenZAMOLEDEnvironmentKey.self] }
        set { self[XenZAMOLEDEnvironmentKey.self] = newValue }
    }
}

// MARK: - Standardized Surface & Typography Modifiers

private struct XenZCardModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.xenZIsAMOLED) private var isAMOLED

    let cornerRadius: CGFloat
    let borderColor: Color?

    func body(content: Content) -> some View {
        let _ = isAMOLED
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        let isDark = colorScheme == .dark
        content
            .background(shape.fill(XenZTheme.card))
            .overlay(
                shape.stroke(borderColor ?? XenZTheme.cardBorder, lineWidth: isDark ? 1.0 : 0.5)
            )
            .overlay(
                Group {
                    if isDark {
                        shape
                            .stroke(
                                LinearGradient(
                                    colors: [
                                        Color.white.opacity(isAMOLED ? 0.14 : 0.11),
                                        Color.white.opacity(0.02),
                                        Color.clear,
                                    ],
                                    startPoint: .top,
                                    endPoint: .bottom
                                ),
                                lineWidth: 1
                            )
                            .allowsHitTesting(false)
                    }
                }
            )
            .shadow(
                color: isDark ? Color.clear : Color.black.opacity(0.06),
                radius: isDark ? 0 : 10,
                x: 0,
                y: isDark ? 0 : 4
            )
            .shadow(
                color: isDark ? Color.clear : Color.black.opacity(0.025),
                radius: isDark ? 0 : 2,
                x: 0,
                y: isDark ? 0 : 1
            )
    }
}

struct XenZIconBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let systemName: String
    let color: Color
    var size: CGFloat = 28
    var cornerRadius: CGFloat = 7

    init(
        systemName: String,
        color: Color,
        size: CGFloat = 28,
        cornerRadius: CGFloat = 7
    ) {
        self.systemName = systemName
        self.color = color
        self.size = size
        self.cornerRadius = cornerRadius
    }

    var body: some View {
        Image(systemName: systemName)
            .font(.system(size: round(size * 0.48), weight: .semibold))
            .foregroundStyle(color)
            .frame(width: size, height: size)
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(color.opacity(colorScheme == .dark ? 0.20 : 0.14))
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(color.opacity(colorScheme == .dark ? 0.30 : 0.22), lineWidth: 0.5)
            )
    }
}

private struct XenZLineSpacingModifier: ViewModifier {
    @Environment(\.locale) private var locale
    let compact: Bool

    func body(content: Content) -> some View {
        let isKhmer = locale.identifier.lowercased().hasPrefix("km")
        content
            .lineSpacing(XenZTheme.lineSpacing(for: locale, compact: compact))
            .padding(.vertical, isKhmer ? 1 : 0)
    }
}

extension View {
    /// Applies the unified XenZ card surface with a 1pt top specular highlight on Dark/AMOLED
    /// and soft elevation shadow on Light mode.
    func xenZCard(cornerRadius: CGFloat = XenZTheme.cardRadius, borderColor: Color? = nil) -> some View {
        modifier(XenZCardModifier(cornerRadius: cornerRadius, borderColor: borderColor))
    }

    /// Applies Khmer-friendly vertical line spacing and slight vertical cushion so stacked glyphs never clip.
    func xenZLineSpacing(compact: Bool = false) -> some View {
        modifier(XenZLineSpacingModifier(compact: compact))
    }
}

// MARK: - Refined Haptics Choreography

@MainActor
extension HapticsManager {
    /// Crisp initial tap when pressing the XenZ power ring to connect.
    static func connectTap(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let generator = UIImpactFeedbackGenerator(style: .soft)
        generator.prepare()
        generator.impactOccurred(intensity: 0.78)
    }

    /// Confirms Exit IP verification with a clean success pulse + subtle echo tap.
    static func exitIPVerified(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let notif = UINotificationFeedbackGenerator()
        notif.prepare()
        notif.notificationOccurred(.success)
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 95_000_000)
            let echo = UIImpactFeedbackGenerator(style: .light)
            echo.prepare()
            echo.impactOccurred(intensity: 0.45)
        }
    }

    /// Crisp rigid tap when hot-switching nodes or proxy core engines.
    static func nodeOrCoreHotSwitch(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let generator = UIImpactFeedbackGenerator(style: .rigid)
        generator.prepare()
        generator.impactOccurred(intensity: 0.65)
    }

    /// Weighty tactile confirmation for timed pause actions triggered via long press.
    static func longPressPause(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let generator = UIImpactFeedbackGenerator(style: .heavy)
        generator.prepare()
        generator.impactOccurred(intensity: 0.72)
    }

    /// Distinct warning double-beat when automatic failover switches servers.
    static func failoverAlert(enabled: Bool? = nil) {
        guard enabled ?? isEnabled else { return }
        let notif = UINotificationFeedbackGenerator()
        notif.prepare()
        notif.notificationOccurred(.warning)
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 120_000_000)
            let tap = UIImpactFeedbackGenerator(style: .medium)
            tap.prepare()
            tap.impactOccurred(intensity: 0.55)
        }
    }
}
