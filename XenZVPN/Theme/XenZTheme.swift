import SwiftUI
import UIKit
import XenZCore

enum XenZTheme {
    private static func adaptive(
        light: (CGFloat, CGFloat, CGFloat, CGFloat),
        dark: (CGFloat, CGFloat, CGFloat, CGFloat)
    ) -> Color {
        Color(uiColor: UIColor { traits in
            if traits.userInterfaceStyle == .dark {
                return UIColor(red: dark.0, green: dark.1, blue: dark.2, alpha: dark.3)
            }
            return UIColor(red: light.0, green: light.1, blue: light.2, alpha: light.3)
        })
    }

    /// Primary canvas background — Light #F2F5FA / Dark #0B1120
    static let background = adaptive(
        light: (0.949, 0.961, 0.980, 1.0),
        dark: (0.043, 0.067, 0.125, 1.0)
    )

    /// Secondary gradient canvas background — Light #E6EDF7 / Dark #080D1A
    static let backgroundSecondary = adaptive(
        light: (0.902, 0.929, 0.969, 1.0),
        dark: (0.031, 0.051, 0.102, 1.0)
    )

    /// Elevated card surface — Light #FFFFFF / Dark #131D32
    static let card = adaptive(
        light: (1.0, 1.0, 1.0, 1.0),
        dark: (0.075, 0.114, 0.196, 1.0)
    )

    /// Subtle hairline border for cards and chips
    static let cardBorder = adaptive(
        light: (0.769, 0.827, 0.898, 0.85),
        dark: (0.160, 0.270, 0.420, 0.60)
    )

    /// Inset surface inside cards (e.g. metric tiles, sparklines, unselected pills)
    static let surfaceInset = adaptive(
        light: (0.933, 0.949, 0.976, 1.0),
        dark: (0.043, 0.067, 0.125, 0.78)
    )

    /// High-contrast primary foreground text
    static let textPrimary = adaptive(
        light: (0.059, 0.090, 0.165, 1.0),
        dark: (0.973, 0.980, 0.988, 1.0)
    )

    /// Secondary muted foreground text
    static let textSecondary = adaptive(
        light: (0.310, 0.369, 0.455, 1.0),
        dark: (0.580, 0.639, 0.722, 1.0)
    )

    /// Foreground ink for text/icons placed on top of filled accent pills and buttons
    static let onAccent = adaptive(
        light: (1.0, 1.0, 1.0, 1.0),
        dark: (0.024, 0.063, 0.106, 1.0)
    )

    /// Brand cyan matching XenZ logo core — Light #00729E / Dark #25C9F8 (≥4.9:1 on Light)
    static let cyan = adaptive(
        light: (0.000, 0.447, 0.620, 1.0),
        dark: (0.145, 0.788, 0.973, 1.0)
    )

    /// Semantic emerald (connected / healthy / good latency) — Light #047857 / Dark #29DB96 (≥5.0:1 on Light)
    static let emerald = adaptive(
        light: (0.016, 0.471, 0.341, 1.0),
        dark: (0.160, 0.860, 0.590, 1.0)
    )

    /// Violet accent option
    static let violet = adaptive(
        light: (0.486, 0.227, 0.929, 1.0),
        dark: (0.655, 0.545, 0.980, 1.0)
    )

    /// Semantic amber (transitioning / caution / medium latency) — Light #A15D00 / Dark #FABD38 (≥4.7:1 on Light)
    static let amber = adaptive(
        light: (0.631, 0.365, 0.000, 1.0),
        dark: (0.980, 0.740, 0.220, 1.0)
    )

    /// Semantic rose (error / destructive / high latency)
    static let rose = adaptive(
        light: (0.867, 0.129, 0.278, 1.0),
        dark: (0.960, 0.330, 0.440, 1.0)
    )

    static func accentColor(for theme: AppAccentTheme) -> Color {
        switch theme {
        case .cyan: return cyan
        case .emerald: return emerald
        case .violet: return violet
        case .amber: return amber
        case .rose: return rose
        }
    }

    static func preferredColorScheme(for mode: AppAppearanceMode) -> ColorScheme? {
        switch mode {
        case .system: return nil
        case .dark: return .dark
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
        }
    }
}

private struct XenZAccentEnvironmentKey: EnvironmentKey {
    static let defaultValue: Color = XenZTheme.cyan
}

extension EnvironmentValues {
    var xenZAccent: Color {
        get { self[XenZAccentEnvironmentKey.self] }
        set { self[XenZAccentEnvironmentKey.self] = newValue }
    }
}
