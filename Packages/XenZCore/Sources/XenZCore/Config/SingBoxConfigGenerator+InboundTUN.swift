import Foundation

extension SingBoxConfigGenerator {
    /// Computes effective TUN MTU: `0` (Auto) maps to `4064`; explicit values clamp to `1280...9000`.
    internal static func effectiveTUNMTU(for settings: VPNSettings) -> Int {
        settings.tunMTU == 0 ? 4064 : max(1280, min(9000, settings.tunMTU))
    }

    /// Builds the sing-box v1.14 TUN inbound configuration shared by `generate(...)` and `normalizeRawSingBoxConfig(...)`.
    internal static func buildTUNInbound(settings: VPNSettings) -> [String: Any] {
        var tunAddresses = ["172.19.0.1/30"]
        if settings.enableIPv6 {
            tunAddresses.append("fdfe:dcba:9876::1/126")
        }

        let effectiveStack: TUNStack = settings.killSwitchEnabled ? .gvisor : settings.tunStack
        var tunInbound: [String: Any] = [
            "type": "tun",
            "tag": "tun-in",
            "address": tunAddresses,
            "mtu": effectiveTUNMTU(for: settings),
            "auto_route": true,
            "strict_route": true,
            "stack": effectiveStack.rawValue,
            "udp_timeout": "5m",
        ]
        if effectiveStack != .system {
            tunInbound["endpoint_independent_nat"] = true
        }
        return tunInbound
    }
}
