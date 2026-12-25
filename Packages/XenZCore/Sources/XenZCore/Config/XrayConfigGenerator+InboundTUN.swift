import Foundation

extension XrayConfigGenerator {
    /// Computes effective TUN MTU: `0` (Auto) maps to `4064`; explicit values clamp to `1280...9000`.
    public static func effectiveTUNMTU(for settings: VPNSettings) -> Int {
        settings.tunMTU == 0 ? 4064 : max(1280, min(9000, settings.tunMTU))
    }

    /// Builds the Xray-core v26.12.22 native iOS TUN inbound (`proxy/tun/tun_darwin.go`).
    /// Intentionally omits `autoOutboundsInterface` and `autoSystemRoutingTable` because iOS
    /// `NEPacketTunnelProvider` owns the `utun` fd (`XRAY_TUN_FD`) and system routes.
    internal static func buildTUNInbound(settings: VPNSettings, useFakeIP: Bool) -> [String: Any] {
        let destOverride = useFakeIP
            ? ["fakedns", "http", "tls", "quic"]
            : ["http", "tls", "quic"]

        return [
            "tag": "tun-in",
            "protocol": "tun",
            "settings": [
                "name": "utun0",
                "mtu": effectiveTUNMTU(for: settings),
                "userLevel": 0,
            ] as [String: Any],
            "sniffing": [
                "enabled": true,
                "destOverride": destOverride,
                "routeOnly": false,
            ] as [String: Any],
        ]
    }
}
