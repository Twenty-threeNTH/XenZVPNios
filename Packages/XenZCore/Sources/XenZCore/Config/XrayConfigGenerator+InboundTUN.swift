import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

extension XrayConfigGenerator {
    /// Returns `true` when `raw` is a valid IPv4 literal within RFC1918 private space
    /// (`10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`).
    public static func isRFC1918IPv4(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(":") else { return false }
        var ipv4 = in_addr()
        guard inet_pton(AF_INET, trimmed, &ipv4) == 1 else { return false }
        let bytes = withUnsafeBytes(of: &ipv4.s_addr) { Array($0) }
        guard bytes.count == 4 else { return false }
        if bytes[0] == 10 {
            return true
        }
        if bytes[0] == 172 && (16...31).contains(bytes[1]) {
            return true
        }
        if bytes[0] == 192 && bytes[1] == 168 {
            return true
        }
        return false
    }

    /// Computes effective TUN MTU: `0` (Auto) maps to `1400`; explicit values clamp to `1280...9000`.
    public static func effectiveTUNMTU(for settings: VPNSettings) -> Int {
        settings.tunMTU == 0 ? 1400 : max(1280, min(9000, settings.tunMTU))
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
                "userLevel": settings.gamingModeEnabled ? 1 : 0,
            ] as [String: Any],
            "sniffing": [
                "enabled": true,
                "destOverride": destOverride,
                "routeOnly": false,
            ] as [String: Any],
        ]
    }

    /// Builds the optional `mixed` (SOCKS5 + HTTP CONNECT) LAN Sharing inbound for Wi-Fi proxy sharing.
    /// Returns `nil` when only one of username/password is provided so an open `0.0.0.0` proxy is never exposed accidentally.
    internal static func buildLANInbound(settings: VPNSettings, bindAddress: String? = nil) -> [String: Any]? {
        let port = max(1024, min(65535, settings.lanSharingPort))
        let user = settings.lanSharingUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        let pass = settings.lanSharingPassword.trimmingCharacters(in: .whitespacesAndNewlines)

        if user.isEmpty != pass.isEmpty {
            return nil
        }

        let listenAddress: String
        if let cleanBind = bindAddress?.trimmingCharacters(in: .whitespacesAndNewlines),
           !cleanBind.isEmpty,
           isRFC1918IPv4(cleanBind)
        {
            listenAddress = cleanBind
        } else {
            listenAddress = "0.0.0.0"
        }

        var inboundSettings: [String: Any] = [
            "udp": true,
            "userLevel": settings.gamingModeEnabled ? 1 : 0,
        ]
        if !user.isEmpty && !pass.isEmpty {
            inboundSettings["auth"] = "password"
            inboundSettings["accounts"] = [
                [
                    "user": user,
                    "pass": pass,
                ] as [String: Any],
            ]
        } else {
            inboundSettings["auth"] = "noauth"
        }

        return [
            "tag": "lan-in",
            "listen": listenAddress,
            "port": port,
            "protocol": "mixed",
            "settings": inboundSettings,
            "sniffing": [
                "enabled": true,
                "destOverride": ["http", "tls", "quic"],
                "routeOnly": true,
            ] as [String: Any],
        ]
    }
}
