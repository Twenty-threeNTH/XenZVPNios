import Foundation

public enum VPNProtocol: String, Codable, CaseIterable, Identifiable, Sendable {
    case vless
    case vmess
    case trojan
    case shadowsocks
    case hysteria2
    case wireguard
    case tuic
    case anytls
    case socks
    case http
    case shadowtls
    case ssh

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .vless: return "VLESS"
        case .vmess: return "VMess"
        case .trojan: return "Trojan"
        case .shadowsocks: return "Shadowsocks"
        case .hysteria2: return "Hysteria2"
        case .wireguard: return "WireGuard"
        case .tuic: return "TUIC"
        case .anytls: return "AnyTLS"
        case .socks: return "SOCKS5"
        case .http: return "HTTP"
        case .shadowtls: return "ShadowTLS"
        case .ssh: return "SSH"
        }
    }

    public var shortTag: String {
        switch self {
        case .vless: return "VLESS"
        case .vmess: return "VMESS"
        case .trojan: return "TROJAN"
        case .shadowsocks: return "SS"
        case .hysteria2: return "HY2"
        case .wireguard: return "WG"
        case .tuic: return "TUIC"
        case .anytls: return "ANYTLS"
        case .socks: return "SOCKS"
        case .http: return "HTTP"
        case .shadowtls: return "STLS"
        case .ssh: return "SSH"
        }
    }

    public var isXraySupported: Bool {
        switch self {
        case .vless, .vmess, .trojan, .shadowsocks, .hysteria2, .wireguard, .socks, .http:
            return true
        case .tuic, .anytls, .shadowtls, .ssh:
            return false
        }
    }
}

public enum VPNTransportType: String, Codable, CaseIterable, Sendable {
    case tcp
    case xhttp
    case ws
    case httpupgrade
    case grpc
    case kcp
    case http

    public var displayName: String {
        switch self {
        case .tcp: return "TCP (RAW)"
        case .xhttp: return "XHTTP (SplitHTTP)"
        case .ws: return "WebSocket"
        case .httpupgrade: return "HTTPUpgrade"
        case .grpc: return "gRPC"
        case .kcp: return "mKCP"
        case .http: return "HTTP/2 (Legacy)"
        }
    }

    public var isXraySupported: Bool {
        self != .http
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        switch raw {
        case "tcp", "raw", "":
            self = .tcp
        case "xhttp", "splithttp":
            self = .xhttp
        case "ws", "websocket":
            self = .ws
        case "httpupgrade":
            self = .httpupgrade
        case "grpc":
            self = .grpc
        case "kcp", "mkcp":
            self = .kcp
        case "http", "h2":
            self = .http
        default:
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unknown VPNTransportType value: \(raw)"
            )
        }
    }
}

public struct VPNTransportConfig: Codable, Hashable, Sendable {
    public var type: VPNTransportType
    public var path: String?
    public var host: String?
    public var serviceName: String?
    public var headers: [String: String]?
    public var maxEarlyData: Int?
    public var earlyDataHeaderName: String?
    public var xhttpMode: String?
    public var xhttpExtra: String?
    public var kcpSeed: String?
    public var kcpHeaderType: String?
    public var tcpHeaderType: String?

    public init(
        type: VPNTransportType = .tcp,
        path: String? = nil,
        host: String? = nil,
        serviceName: String? = nil,
        headers: [String: String]? = nil,
        maxEarlyData: Int? = nil,
        earlyDataHeaderName: String? = nil,
        xhttpMode: String? = nil,
        xhttpExtra: String? = nil,
        kcpSeed: String? = nil,
        kcpHeaderType: String? = nil,
        tcpHeaderType: String? = nil
    ) {
        self.type = type
        self.path = path
        self.host = host
        self.serviceName = serviceName
        self.headers = headers
        self.maxEarlyData = maxEarlyData
        self.earlyDataHeaderName = earlyDataHeaderName
        self.xhttpMode = xhttpMode
        self.xhttpExtra = xhttpExtra
        self.kcpSeed = kcpSeed
        self.kcpHeaderType = kcpHeaderType
        self.tcpHeaderType = tcpHeaderType
    }
}

public struct VPNTLSConfig: Codable, Hashable, Sendable {
    public var enabled: Bool
    public var serverName: String?
    public var insecure: Bool
    public var alpn: [String]
    public var fingerprint: String?
    public var realityPublicKey: String?
    public var realityShortId: String?
    public var pinnedPeerCertSha256: String?
    public var verifyPeerCertByName: String?
    public var realitySpiderX: String?
    public var realityMldsa65Verify: String?

    public init(
        enabled: Bool = false,
        serverName: String? = nil,
        insecure: Bool = false,
        alpn: [String] = [],
        fingerprint: String? = nil,
        realityPublicKey: String? = nil,
        realityShortId: String? = nil,
        pinnedPeerCertSha256: String? = nil,
        verifyPeerCertByName: String? = nil,
        realitySpiderX: String? = nil,
        realityMldsa65Verify: String? = nil
    ) {
        self.enabled = enabled
        self.serverName = serverName
        self.insecure = insecure
        self.alpn = alpn
        self.fingerprint = fingerprint
        self.realityPublicKey = realityPublicKey
        self.realityShortId = realityShortId
        self.pinnedPeerCertSha256 = pinnedPeerCertSha256
        self.verifyPeerCertByName = verifyPeerCertByName
        self.realitySpiderX = realitySpiderX
        self.realityMldsa65Verify = realityMldsa65Verify
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        serverName = try c.decodeIfPresent(String.self, forKey: .serverName)
        insecure = try c.decodeIfPresent(Bool.self, forKey: .insecure) ?? false
        alpn = try c.decodeIfPresent([String].self, forKey: .alpn) ?? []
        fingerprint = try c.decodeIfPresent(String.self, forKey: .fingerprint)
        realityPublicKey = try c.decodeIfPresent(String.self, forKey: .realityPublicKey)
        realityShortId = try c.decodeIfPresent(String.self, forKey: .realityShortId)
        pinnedPeerCertSha256 = try c.decodeIfPresent(String.self, forKey: .pinnedPeerCertSha256)
        verifyPeerCertByName = try c.decodeIfPresent(String.self, forKey: .verifyPeerCertByName)
        realitySpiderX = try c.decodeIfPresent(String.self, forKey: .realitySpiderX)
        realityMldsa65Verify = try c.decodeIfPresent(String.self, forKey: .realityMldsa65Verify)
    }
}

public struct VPNNode: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var `protocol`: VPNProtocol
    public var server: String
    public var port: Int

    // VLESS / VMess
    public var uuid: String?
    public var flow: String?
    public var vlessEncryption: String?
    public var security: String?
    public var alterId: Int?
    public var packetEncoding: String?

    // Trojan / Shadowsocks / Hysteria2
    public var password: String?
    public var method: String?
    public var obfsType: String?
    public var obfsPassword: String?
    public var upMbps: Int?
    public var downMbps: Int?

    // WireGuard
    public var privateKey: String?
    public var publicKey: String?
    public var preSharedKey: String?
    public var localAddresses: [String]?
    public var mtu: Int?
    public var reserved: [Int]?
    public var allowedIPs: [String]?

    // SOCKS5 / HTTP / Legacy (TUIC / AnyTLS / ShadowTLS / SSH)
    public var username: String?
    public var congestionControl: String?
    public var udpRelayMode: String?
    public var zeroRTTHandshake: Bool?
    public var heartbeat: String?
    public var idleSessionCheckInterval: String?
    public var idleSessionTimeout: String?
    public var minIdleSession: Int?
    public var shadowTLSVersion: Int?

    // Proxy Chaining / Multi-Hop
    public var detourNodeID: UUID?

    // Common transport / TLS
    public var transport: VPNTransportConfig?
    public var tls: VPNTLSConfig?

    // Metadata
    public var subscriptionID: UUID?
    public var latencyMs: Int?
    public var originalURI: String?

    public init(
        id: UUID = UUID(),
        name: String,
        protocol: VPNProtocol,
        server: String,
        port: Int,
        uuid: String? = nil,
        flow: String? = nil,
        vlessEncryption: String? = nil,
        security: String? = nil,
        alterId: Int? = nil,
        packetEncoding: String? = nil,
        password: String? = nil,
        method: String? = nil,
        obfsType: String? = nil,
        obfsPassword: String? = nil,
        upMbps: Int? = nil,
        downMbps: Int? = nil,
        privateKey: String? = nil,
        publicKey: String? = nil,
        preSharedKey: String? = nil,
        localAddresses: [String]? = nil,
        mtu: Int? = nil,
        reserved: [Int]? = nil,
        allowedIPs: [String]? = nil,
        username: String? = nil,
        congestionControl: String? = nil,
        udpRelayMode: String? = nil,
        zeroRTTHandshake: Bool? = nil,
        heartbeat: String? = nil,
        idleSessionCheckInterval: String? = nil,
        idleSessionTimeout: String? = nil,
        minIdleSession: Int? = nil,
        shadowTLSVersion: Int? = nil,
        detourNodeID: UUID? = nil,
        transport: VPNTransportConfig? = nil,
        tls: VPNTLSConfig? = nil,
        subscriptionID: UUID? = nil,
        latencyMs: Int? = nil,
        originalURI: String? = nil
    ) {
        self.id = id
        self.name = name
        self.protocol = `protocol`
        self.server = server
        self.port = port
        self.uuid = uuid
        self.flow = flow
        self.vlessEncryption = vlessEncryption
        self.security = security
        self.alterId = alterId
        self.packetEncoding = packetEncoding
        self.password = password
        self.method = method
        self.obfsType = obfsType
        self.obfsPassword = obfsPassword
        self.upMbps = upMbps
        self.downMbps = downMbps
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.preSharedKey = preSharedKey
        self.localAddresses = localAddresses
        self.mtu = mtu
        self.reserved = reserved
        self.allowedIPs = allowedIPs
        self.username = username
        self.congestionControl = congestionControl
        self.udpRelayMode = udpRelayMode
        self.zeroRTTHandshake = zeroRTTHandshake
        self.heartbeat = heartbeat
        self.idleSessionCheckInterval = idleSessionCheckInterval
        self.idleSessionTimeout = idleSessionTimeout
        self.minIdleSession = minIdleSession
        self.shadowTLSVersion = shadowTLSVersion
        self.detourNodeID = detourNodeID
        self.transport = transport
        self.tls = tls
        self.subscriptionID = subscriptionID
        self.latencyMs = latencyMs
        self.originalURI = originalURI
    }

    public var endpointDescription: String {
        if server.contains(":") {
            return "[\(server)]:\(port)"
        }
        return "\(server):\(port)"
    }

    private static let supportedXrayShadowsocksCiphers: Set<String> = [
        "aes-128-gcm",
        "aead_aes_128_gcm",
        "aes-256-gcm",
        "aead_aes_256_gcm",
        "chacha20-ietf-poly1305",
        "chacha20-poly1305",
        "aead_chacha20_poly1305",
        "xchacha20-ietf-poly1305",
        "xchacha20-poly1305",
        "aead_xchacha20_poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "none",
        "plain",
    ]

    private var xrayBlockingReason: String? {
        switch `protocol` {
        case .tuic:
            return "TUIC is not supported by Xray-core v26. Use VLESS (XHTTP/REALITY), Hysteria2, WireGuard, Trojan, VMess, or Shadowsocks instead."
        case .anytls:
            return "AnyTLS is not supported by Xray-core v26. Use VLESS (XHTTP/REALITY), Hysteria2, Trojan, or WireGuard instead."
        case .shadowtls:
            return "ShadowTLS is not supported by Xray-core v26. Use VLESS REALITY, XHTTP, or TLS instead."
        case .ssh:
            return "SSH tunnels are not supported by Xray-core v26. Use VLESS, Trojan, Hysteria2, WireGuard, SOCKS5, or HTTP proxy instead."
        case .vless:
            if transport?.type == .http {
                return "Legacy HTTP/2 ('h2'/'http') transport was removed in Xray-core v26. Switch to XHTTP (SplitHTTP), WebSocket, HTTPUpgrade, gRPC, or TCP."
            }
            let hasTLS = tls?.enabled == true
            let enc = vlessEncryption?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let hasVLESSEncryption = !enc.isEmpty && enc != "none"
            if !hasTLS && !hasVLESSEncryption && !Self.isPrivateAddressOrDomain(server) {
                return "Plaintext VLESS without TLS, REALITY, or VLESS Encryption to a public server is prohibited by Xray-core v26."
            }
            return nil
        case .vmess:
            if transport?.type == .http {
                return "Legacy HTTP/2 ('h2'/'http') transport was removed in Xray-core v26. Switch to XHTTP (SplitHTTP), WebSocket, HTTPUpgrade, gRPC, or TCP."
            }
            return nil
        case .trojan:
            if transport?.type == .http {
                return "Legacy HTTP/2 ('h2'/'http') transport was removed in Xray-core v26. Switch to XHTTP (SplitHTTP), WebSocket, HTTPUpgrade, gRPC, or TCP."
            }
            if tls?.enabled != true && !Self.isPrivateAddressOrDomain(server) {
                return "Plaintext Trojan without TLS or REALITY to a public server is prohibited by Xray-core v26."
            }
            return nil
        case .shadowsocks:
            let cipher = (method ?? "aes-256-gcm").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !cipher.isEmpty && !Self.supportedXrayShadowsocksCiphers.contains(cipher) {
                return "Shadowsocks cipher '\(method ?? cipher)' is not supported by Xray-core v26. Use AEAD (aes-256-gcm, chacha20-ietf-poly1305) or Shadowsocks-2022 ciphers."
            }
            return nil
        case .hysteria2, .wireguard, .socks, .http:
            return nil
        }
    }

    public var isXraySupported: Bool {
        xrayBlockingReason == nil
    }

    public var xrayCompatibilityWarning: String? {
        if let blocking = xrayBlockingReason {
            return blocking
        }
        if let tls, tls.enabled, tls.insecure,
           (tls.realityPublicKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true),
           (tls.pinnedPeerCertSha256?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        {
            return "allowInsecure was removed in Xray-core v26 and is ignored. Add a SHA-256 certificate pin (pcs) if this server uses a self-signed certificate."
        }
        if `protocol` == .socks {
            let ver = method?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            if ver == "4" || ver == "4a" {
                return "Xray-core's SOCKS outbound uses SOCKS5 (SOCKS4/4a version flag is ignored)."
            }
        }
        return nil
    }

    internal static func isPrivateAddressOrDomain(_ raw: String) -> Bool {
        var host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        while host.hasSuffix(".") {
            host.removeLast()
        }
        guard !host.isEmpty else { return false }

        if host == "localhost"
            || host.hasSuffix(".localhost")
            || host.hasSuffix(".local")
            || host.hasSuffix(".lan")
        {
            return true
        }

        var ipv4 = in_addr()
        if inet_pton(AF_INET, host, &ipv4) == 1 {
            let bytes = withUnsafeBytes(of: &ipv4.s_addr) { Array($0) }
            if bytes.count == 4 {
                if bytes[0] == 10 || bytes[0] == 127 {
                    return true
                }
                if bytes[0] == 172 && (16...31).contains(bytes[1]) {
                    return true
                }
                if bytes[0] == 192 && bytes[1] == 168 {
                    return true
                }
                if bytes[0] == 169 && bytes[1] == 254 {
                    return true
                }
            }
            return false
        }

        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, host, &ipv6) == 1 {
            let bytes = withUnsafeBytes(of: &ipv6) { Array($0) }
            if bytes.count == 16 {
                let isLoopback = bytes[0..<15].allSatisfy { $0 == 0 } && bytes[15] == 1
                let isULA = (bytes[0] & 0xFE) == 0xFC // fc00::/7
                let isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 // fe80::/10
                return isLoopback || isULA || isLinkLocal
            }
        }

        return false
    }
}

public struct SubscriptionUserInfo: Codable, Hashable, Sendable {
    public var upload: Int64
    public var download: Int64
    public var total: Int64
    public var expire: Date?

    public init(upload: Int64 = 0, download: Int64 = 0, total: Int64 = 0, expire: Date? = nil) {
        self.upload = upload
        self.download = download
        self.total = total
        self.expire = expire
    }

    public var usedBytes: Int64 {
        max(0, upload) + max(0, download)
    }

    public var remainingBytes: Int64? {
        guard total > 0 else { return nil }
        return max(0, total - usedBytes)
    }

    public var usageProgress: Double? {
        guard total > 0 else { return nil }
        return min(1.0, max(0.0, Double(usedBytes) / Double(total)))
    }

    public var isExpired: Bool {
        guard let expire else { return false }
        return expire < Date()
    }

    public var daysRemaining: Int? {
        guard let expire else { return nil }
        let seconds = expire.timeIntervalSinceNow
        if seconds <= 0 { return 0 }
        return Int(ceil(seconds / 86_400))
    }

    public static func formatBytes(_ bytes: Int64) -> String {
        let value = max(0, bytes)
        if value < 1024 {
            return "\(value) B"
        }
        let units = ["KB", "MB", "GB", "TB"]
        var scaled = Double(value) / 1024.0
        var unitIndex = 0
        while scaled >= 1024.0 && unitIndex < units.count - 1 {
            scaled /= 1024.0
            unitIndex += 1
        }
        let unit = units[unitIndex]
        if scaled >= 100.0 {
            return String(format: "%.0f %@", scaled, unit)
        } else if scaled >= 10.0 {
            return String(format: "%.1f %@", scaled, unit)
        }
        return String(format: "%.2f %@", scaled, unit)
    }

    public static func formatRate(_ bytesPerSecond: Int64) -> String {
        "\(formatBytes(bytesPerSecond))/s"
    }
}

public struct SubscriptionProfile: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var url: String?
    public var autoUpdateIntervalHours: Int?
    public var lastUpdated: Date?
    public var userInfo: SubscriptionUserInfo?
    public var nodes: [VPNNode]
    public var rawXrayConfig: String?
    public var useRawConfig: Bool
    public var webPageURL: String?
    public var supportURL: String?
    public var lastError: String?

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case url
        case autoUpdateIntervalHours
        case lastUpdated
        case userInfo
        case nodes
        case rawXrayConfig
        case useRawConfig
        case webPageURL
        case supportURL
        case lastError
    }

    private enum LegacyCodingKeys: String, CodingKey {
        case rawSingBoxConfig
    }

    public init(
        id: UUID = UUID(),
        name: String,
        url: String? = nil,
        autoUpdateIntervalHours: Int? = 24,
        lastUpdated: Date? = Date(),
        userInfo: SubscriptionUserInfo? = nil,
        nodes: [VPNNode] = [],
        rawXrayConfig: String? = nil,
        useRawConfig: Bool = false,
        webPageURL: String? = nil,
        supportURL: String? = nil,
        lastError: String? = nil
    ) {
        self.id = id
        self.name = name
        self.url = url
        self.autoUpdateIntervalHours = autoUpdateIntervalHours
        self.lastUpdated = lastUpdated
        self.userInfo = userInfo
        self.nodes = nodes
        self.rawXrayConfig = rawXrayConfig
        self.useRawConfig = useRawConfig
        self.webPageURL = webPageURL
        self.supportURL = supportURL
        self.lastError = lastError
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let legacy = try decoder.container(keyedBy: LegacyCodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decode(String.self, forKey: .name)
        url = try c.decodeIfPresent(String.self, forKey: .url)
        autoUpdateIntervalHours = try c.decodeIfPresent(Int.self, forKey: .autoUpdateIntervalHours)
        lastUpdated = try c.decodeIfPresent(Date.self, forKey: .lastUpdated)
        userInfo = try c.decodeIfPresent(SubscriptionUserInfo.self, forKey: .userInfo)
        nodes = try c.decodeIfPresent([VPNNode].self, forKey: .nodes) ?? []
        // Silently ignore legacy v1.4.x rawSingBoxConfig so upgrading users never feed sing-box JSON to Xray.
        _ = try? legacy.decodeIfPresent(String.self, forKey: .rawSingBoxConfig)
        let decodedRawXray = try c.decodeIfPresent(String.self, forKey: .rawXrayConfig)
        rawXrayConfig = decodedRawXray
        let decodedUseRaw = try c.decodeIfPresent(Bool.self, forKey: .useRawConfig) ?? false
        useRawConfig = (decodedRawXray?.isEmpty == false) ? decodedUseRaw : false
        webPageURL = try c.decodeIfPresent(String.self, forKey: .webPageURL)
        supportURL = try c.decodeIfPresent(String.self, forKey: .supportURL)
        lastError = try c.decodeIfPresent(String.self, forKey: .lastError)
    }

    public var isRemote: Bool {
        guard let url, !url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return false
        }
        return true
    }

    public var needsAutoUpdate: Bool {
        guard isRemote, let hours = autoUpdateIntervalHours, hours > 0 else {
            return false
        }
        guard let lastUpdated else { return true }
        return Date().timeIntervalSince(lastUpdated) >= Double(hours) * 3600.0
    }
}

public enum RoutingMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case rule
    case global
    case direct

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .rule: return "Rule"
        case .global: return "Global"
        case .direct: return "Direct"
        }
    }

    public var summary: String {
        switch self {
        case .rule: return "Smart routing with LAN bypass"
        case .global: return "Route all traffic through VPN"
        case .direct: return "Bypass VPN for all connections"
        }
    }
}

public enum TUNStack: String, Codable, CaseIterable, Identifiable, Sendable {
    case gvisor
    case mixed
    case system

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .gvisor: return "gVisor"
        case .mixed: return "Mixed"
        case .system: return "System"
        }
    }
}

public enum RegionalBypassCountry: String, Codable, CaseIterable, Identifiable, Sendable {
    case none
    case kh
    case cn
    case vn
    case th
    case sg
    case jp
    case kr
    case id
    case us
    case ru
    case ir

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .none: return "Off"
        case .kh: return "Cambodia"
        case .cn: return "China"
        case .vn: return "Vietnam"
        case .th: return "Thailand"
        case .sg: return "Singapore"
        case .jp: return "Japan"
        case .kr: return "South Korea"
        case .id: return "Indonesia"
        case .us: return "United States"
        case .ru: return "Russia"
        case .ir: return "Iran"
        }
    }

    public var flag: String {
        switch self {
        case .none: return ""
        case .kh: return "🇰🇭"
        case .cn: return "🇨🇳"
        case .vn: return "🇻🇳"
        case .th: return "🇹🇭"
        case .sg: return "🇸🇬"
        case .jp: return "🇯🇵"
        case .kr: return "🇰🇷"
        case .id: return "🇮🇩"
        case .us: return "🇺🇸"
        case .ru: return "🇷🇺"
        case .ir: return "🇮🇷"
        }
    }

    public var label: String {
        flag.isEmpty ? displayName : "\(flag) \(displayName)"
    }

    public var xrayGeoIPTag: String? {
        guard self != .none else { return nil }
        return "geoip:\(rawValue)"
    }

    public var xrayGeoSiteTag: String? {
        guard self == .cn else { return nil }
        return "geosite:cn"
    }

    public var countryTLDSuffix: String? {
        guard self != .none else { return nil }
        return ".\(rawValue)"
    }

    public var curatedBypassDomains: [String] {
        switch self {
        case .kh:
            return [
                "ababank.com",
                "acledabank.com.kh",
                "wingbank.com.kh",
                "canadiabank.com.kh",
                "smart.com.kh",
                "metfone.com.kh",
                "cellcard.com.kh",
                "khmer24.com",
                "wownow.com",
                "sabay.com",
                "nham24.com",
                "foodpanda.com.kh",
                "grab.com",
            ]
        case .cn:
            return [
                "qq.com",
                "wechat.com",
                "weixin.qq.com",
                "alipay.com",
                "taobao.com",
                "tmall.com",
                "jd.com",
                "baidu.com",
                "bilibili.com",
            ]
        case .vn:
            return [
                "vietcombank.com.vn",
                "techcombank.com.vn",
                "mbbank.com.vn",
                "momo.vn",
                "zalopay.vn",
                "shopee.vn",
                "lazada.vn",
                "tiki.vn",
                "grab.com",
            ]
        case .th:
            return [
                "kasikornbank.com",
                "scb.co.th",
                "bangkokbank.com",
                "krungthai.com",
                "truemoney.com",
                "shopee.co.th",
                "lazada.co.th",
                "grab.com",
            ]
        case .sg:
            return [
                "dbs.com.sg",
                "ocbc.com",
                "uob.com.sg",
                "singpass.gov.sg",
                "grab.com",
                "shopee.sg",
                "lazada.sg",
            ]
        case .jp:
            return [
                "rakuten.co.jp",
                "yahoo.co.jp",
                "paypay.ne.jp",
                "mufg.jp",
                "smbc.co.jp",
                "jp-bank.japanpost.jp",
            ]
        case .kr:
            return [
                "naver.com",
                "daum.net",
                "kakao.com",
                "coupang.com",
                "toss.im",
                "kbstar.com",
                "shinhan.com",
            ]
        case .id:
            return [
                "bca.co.id",
                "bankmandiri.co.id",
                "bri.co.id",
                "bni.co.id",
                "tokopedia.com",
                "shopee.co.id",
                "gojek.com",
                "grab.com",
            ]
        case .ru:
            return [
                "sberbank.ru",
                "tbank.ru",
                "gosuslugi.ru",
                "yandex.ru",
                "vk.com",
                "ozon.ru",
                "wildberries.ru",
            ]
        case .ir:
            return [
                "shaparak.ir",
                "digikala.com",
                "snapp.ir",
                "aparat.com",
                "divar.ir",
            ]
        case .none, .us:
            return []
        }
    }
}

public enum CustomRuleMatchType: String, Codable, CaseIterable, Identifiable, Sendable {
    case domain
    case domainSuffix
    case domainKeyword
    case ipCIDR

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .domain: return "Exact Domain"
        case .domainSuffix: return "Domain Suffix"
        case .domainKeyword: return "Keyword"
        case .ipCIDR: return "IP / CIDR"
        }
    }

    public var placeholder: String {
        switch self {
        case .domain: return "example.com"
        case .domainSuffix: return ".example.com"
        case .domainKeyword: return "analytics"
        case .ipCIDR: return "1.2.3.0/24"
        }
    }
}

public enum CustomRuleAction: String, Codable, CaseIterable, Identifiable, Sendable {
    case proxy
    case direct
    case block

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .proxy: return "Proxy"
        case .direct: return "Direct"
        case .block: return "Block"
        }
    }
}

public struct CustomRoutingRule: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var matchType: CustomRuleMatchType
    public var value: String
    public var action: CustomRuleAction
    public var enabled: Bool

    public init(
        id: UUID = UUID(),
        matchType: CustomRuleMatchType = .domainSuffix,
        value: String,
        action: CustomRuleAction = .direct,
        enabled: Bool = true
    ) {
        self.id = id
        self.matchType = matchType
        self.value = value
        self.action = action
        self.enabled = enabled
    }
}

public enum OnDemandPolicy: String, Codable, CaseIterable, Identifiable, Sendable {
    case always
    case untrustedWiFi
    case wifiOnly
    case cellularOnly

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .always: return "Always On"
        case .untrustedWiFi: return "Untrusted Wi-Fi & Cellular"
        case .wifiOnly: return "Wi-Fi Only"
        case .cellularOnly: return "Cellular Only"
        }
    }

    public var summary: String {
        switch self {
        case .always: return "Connect automatically on Wi-Fi and cellular"
        case .untrustedWiFi: return "Disconnect on trusted Wi-Fi networks"
        case .wifiOnly: return "Connect on Wi-Fi, disconnect on cellular"
        case .cellularOnly: return "Connect on cellular, disconnect on Wi-Fi"
        }
    }
}

public struct WidgetVPNStatus: Codable, Equatable, Sendable {
    public var isConnected: Bool
    public var statusText: String
    public var activeServerName: String
    public var activeProtocol: String
    public var routingMode: RoutingMode
    public var quotaSummary: String?
    public var updatedAt: Date

    public init(
        isConnected: Bool = false,
        statusText: String = "Disconnected",
        activeServerName: String = "Not Selected",
        activeProtocol: String = "",
        routingMode: RoutingMode = .rule,
        quotaSummary: String? = nil,
        updatedAt: Date = Date()
    ) {
        self.isConnected = isConnected
        self.statusText = statusText
        self.activeServerName = activeServerName
        self.activeProtocol = activeProtocol
        self.routingMode = routingMode
        self.quotaSummary = quotaSummary
        self.updatedAt = updatedAt
    }
}

public struct VPNSettings: Codable, Hashable, Sendable {
    public static let currentSchemaVersion = 2

    public var routingMode: RoutingMode
    public var autoSelectFastest: Bool
    public var bypassLAN: Bool
    public var bypassAPNs: Bool
    public var autoVerifyIP: Bool
    public var enableIPv6: Bool
    public var killSwitchEnabled: Bool
    public var tunMTU: Int
    public var tunStack: TUNStack
    public var remoteDNS: String
    public var directDNS: String
    public var autoUpdateOnLaunch: Bool
    public var onDemandEnabled: Bool
    public var logLevel: String
    public var customBypassDomains: [String]
    public var urlTestURL: String
    public var urlTestIntervalSeconds: Int
    public var urlTestToleranceMs: Int
    public var autoFailoverEnabled: Bool
    public var failoverThreshold: Int
    public var usageAlertsEnabled: Bool
    public var liveActivityEnabled: Bool
    public var adBlockEnabled: Bool
    public var blockQUIC: Bool
    public var enableFakeIP: Bool
    public var enableTCPFastOpen: Bool
    public var enableMultiplex: Bool
    public var regionalBypass: RegionalBypassCountry
    public var customRules: [CustomRoutingRule]
    public var onDemandPolicy: OnDemandPolicy
    public var trustedWiFiSSIDs: [String]
    public var captivePortalBypassEnabled: Bool
    public var appLockEnabled: Bool
    public var lockSecretsOnly: Bool
    public var sendDeviceHWID: Bool
    public var settingsSchemaVersion: Int

    private enum LegacyCodingKeys: String, CodingKey {
        case blockAds
        case trustedSSIDs
    }

    public init(
        routingMode: RoutingMode = .rule,
        autoSelectFastest: Bool = false,
        bypassLAN: Bool = true,
        bypassAPNs: Bool = true,
        autoVerifyIP: Bool = true,
        enableIPv6: Bool = false,
        killSwitchEnabled: Bool = false,
        tunMTU: Int = 0,
        tunStack: TUNStack = .system,
        remoteDNS: String = "https://dns.google/dns-query",
        directDNS: String = "local",
        autoUpdateOnLaunch: Bool = true,
        onDemandEnabled: Bool = false,
        logLevel: String = "info",
        customBypassDomains: [String] = [],
        urlTestURL: String = "https://www.gstatic.com/generate_204",
        urlTestIntervalSeconds: Int = 300,
        urlTestToleranceMs: Int = 50,
        autoFailoverEnabled: Bool = true,
        failoverThreshold: Int = 3,
        usageAlertsEnabled: Bool = true,
        liveActivityEnabled: Bool = true,
        adBlockEnabled: Bool = false,
        blockQUIC: Bool = true,
        enableFakeIP: Bool = false,
        enableTCPFastOpen: Bool = false,
        enableMultiplex: Bool = false,
        regionalBypass: RegionalBypassCountry = .none,
        customRules: [CustomRoutingRule] = [],
        onDemandPolicy: OnDemandPolicy = .always,
        trustedWiFiSSIDs: [String] = [],
        captivePortalBypassEnabled: Bool = true,
        appLockEnabled: Bool = false,
        lockSecretsOnly: Bool = false,
        sendDeviceHWID: Bool = false,
        settingsSchemaVersion: Int = VPNSettings.currentSchemaVersion
    ) {
        self.routingMode = routingMode
        self.autoSelectFastest = autoSelectFastest
        self.bypassLAN = bypassLAN
        self.bypassAPNs = bypassAPNs
        self.autoVerifyIP = autoVerifyIP
        self.enableIPv6 = enableIPv6
        self.killSwitchEnabled = killSwitchEnabled
        self.tunMTU = tunMTU
        self.tunStack = tunStack
        self.remoteDNS = remoteDNS
        self.directDNS = directDNS
        self.autoUpdateOnLaunch = autoUpdateOnLaunch
        self.onDemandEnabled = onDemandEnabled
        self.logLevel = logLevel
        self.customBypassDomains = customBypassDomains
        self.urlTestURL = urlTestURL
        self.urlTestIntervalSeconds = urlTestIntervalSeconds
        self.urlTestToleranceMs = urlTestToleranceMs
        self.autoFailoverEnabled = autoFailoverEnabled
        self.failoverThreshold = failoverThreshold
        self.usageAlertsEnabled = usageAlertsEnabled
        self.liveActivityEnabled = liveActivityEnabled
        self.adBlockEnabled = adBlockEnabled
        self.blockQUIC = blockQUIC
        self.enableFakeIP = enableFakeIP
        self.enableTCPFastOpen = enableTCPFastOpen
        self.enableMultiplex = enableMultiplex
        self.regionalBypass = regionalBypass
        self.customRules = customRules
        self.onDemandPolicy = onDemandPolicy
        self.trustedWiFiSSIDs = trustedWiFiSSIDs
        self.captivePortalBypassEnabled = captivePortalBypassEnabled
        self.appLockEnabled = appLockEnabled
        self.lockSecretsOnly = lockSecretsOnly
        self.sendDeviceHWID = sendDeviceHWID
        self.settingsSchemaVersion = settingsSchemaVersion
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let legacy = try decoder.container(keyedBy: LegacyCodingKeys.self)
        let schemaVersion = try c.decodeIfPresent(Int.self, forKey: .settingsSchemaVersion) ?? 1

        routingMode = try c.decodeIfPresent(RoutingMode.self, forKey: .routingMode) ?? .rule
        autoSelectFastest = try c.decodeIfPresent(Bool.self, forKey: .autoSelectFastest) ?? false
        bypassLAN = try c.decodeIfPresent(Bool.self, forKey: .bypassLAN) ?? true
        bypassAPNs = try c.decodeIfPresent(Bool.self, forKey: .bypassAPNs) ?? true
        autoVerifyIP = try c.decodeIfPresent(Bool.self, forKey: .autoVerifyIP) ?? true
        enableIPv6 = try c.decodeIfPresent(Bool.self, forKey: .enableIPv6) ?? false
        killSwitchEnabled = try c.decodeIfPresent(Bool.self, forKey: .killSwitchEnabled) ?? false
        tunMTU = try c.decodeIfPresent(Int.self, forKey: .tunMTU) ?? 0
        tunStack = try c.decodeIfPresent(TUNStack.self, forKey: .tunStack) ?? .system
        var decodedRemoteDNS = try c.decodeIfPresent(String.self, forKey: .remoteDNS) ?? "https://dns.google/dns-query"
        directDNS = try c.decodeIfPresent(String.self, forKey: .directDNS) ?? "local"
        autoUpdateOnLaunch = try c.decodeIfPresent(Bool.self, forKey: .autoUpdateOnLaunch) ?? true
        onDemandEnabled = try c.decodeIfPresent(Bool.self, forKey: .onDemandEnabled) ?? false
        logLevel = try c.decodeIfPresent(String.self, forKey: .logLevel) ?? "info"
        customBypassDomains = try c.decodeIfPresent([String].self, forKey: .customBypassDomains) ?? []
        var decodedURLTestURL = try c.decodeIfPresent(String.self, forKey: .urlTestURL) ?? "https://www.gstatic.com/generate_204"
        urlTestIntervalSeconds = try c.decodeIfPresent(Int.self, forKey: .urlTestIntervalSeconds) ?? 300
        urlTestToleranceMs = try c.decodeIfPresent(Int.self, forKey: .urlTestToleranceMs) ?? 50
        autoFailoverEnabled = try c.decodeIfPresent(Bool.self, forKey: .autoFailoverEnabled) ?? true
        failoverThreshold = try c.decodeIfPresent(Int.self, forKey: .failoverThreshold) ?? 3
        usageAlertsEnabled = try c.decodeIfPresent(Bool.self, forKey: .usageAlertsEnabled) ?? true
        liveActivityEnabled = try c.decodeIfPresent(Bool.self, forKey: .liveActivityEnabled) ?? true
        adBlockEnabled = try c.decodeIfPresent(Bool.self, forKey: .adBlockEnabled)
            ?? legacy.decodeIfPresent(Bool.self, forKey: .blockAds)
            ?? false
        blockQUIC = try c.decodeIfPresent(Bool.self, forKey: .blockQUIC) ?? true
        enableFakeIP = try c.decodeIfPresent(Bool.self, forKey: .enableFakeIP) ?? false
        enableTCPFastOpen = try c.decodeIfPresent(Bool.self, forKey: .enableTCPFastOpen) ?? false
        enableMultiplex = try c.decodeIfPresent(Bool.self, forKey: .enableMultiplex) ?? false
        regionalBypass = try c.decodeIfPresent(RegionalBypassCountry.self, forKey: .regionalBypass) ?? .none
        customRules = try c.decodeIfPresent([CustomRoutingRule].self, forKey: .customRules) ?? []
        onDemandPolicy = try c.decodeIfPresent(OnDemandPolicy.self, forKey: .onDemandPolicy) ?? .always
        trustedWiFiSSIDs = try c.decodeIfPresent([String].self, forKey: .trustedWiFiSSIDs)
            ?? legacy.decodeIfPresent([String].self, forKey: .trustedSSIDs)
            ?? []
        captivePortalBypassEnabled = try c.decodeIfPresent(Bool.self, forKey: .captivePortalBypassEnabled) ?? true
        appLockEnabled = try c.decodeIfPresent(Bool.self, forKey: .appLockEnabled) ?? false
        lockSecretsOnly = try c.decodeIfPresent(Bool.self, forKey: .lockSecretsOnly) ?? false
        sendDeviceHWID = try c.decodeIfPresent(Bool.self, forKey: .sendDeviceHWID) ?? false

        // One-time migration from legacy slow v1 defaults without overriding future intentional v2 choices.
        if schemaVersion < 2 {
            if decodedRemoteDNS.trimmingCharacters(in: .whitespacesAndNewlines) == "1.1.1.1" {
                decodedRemoteDNS = "https://dns.google/dns-query"
            }
            if decodedURLTestURL.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "http://cp.cloudflare.com/generate_204" {
                decodedURLTestURL = "https://www.gstatic.com/generate_204"
            }
        }
        remoteDNS = decodedRemoteDNS
        urlTestURL = decodedURLTestURL
        settingsSchemaVersion = Self.currentSchemaVersion
    }

    public mutating func resetNetworkDefaults() {
        let fresh = VPNSettings()
        routingMode = fresh.routingMode
        autoSelectFastest = fresh.autoSelectFastest
        bypassLAN = fresh.bypassLAN
        bypassAPNs = fresh.bypassAPNs
        autoVerifyIP = fresh.autoVerifyIP
        enableIPv6 = fresh.enableIPv6
        tunMTU = fresh.tunMTU
        tunStack = fresh.tunStack
        remoteDNS = fresh.remoteDNS
        directDNS = fresh.directDNS
        logLevel = fresh.logLevel
        urlTestURL = fresh.urlTestURL
        urlTestIntervalSeconds = fresh.urlTestIntervalSeconds
        urlTestToleranceMs = fresh.urlTestToleranceMs
        autoFailoverEnabled = fresh.autoFailoverEnabled
        failoverThreshold = fresh.failoverThreshold
        blockQUIC = fresh.blockQUIC
        enableFakeIP = fresh.enableFakeIP
        enableTCPFastOpen = fresh.enableTCPFastOpen
        enableMultiplex = fresh.enableMultiplex
        settingsSchemaVersion = Self.currentSchemaVersion
    }
}

public enum SubscriptionFormat: String, Codable, Sendable {
    case xrayJSON
    case singBoxJSON
    case clashYAML
    case wireGuardConf
    case uriList
}

public struct SubscriptionHeaderMetadata: Codable, Hashable, Sendable {
    public var title: String?
    public var userInfo: SubscriptionUserInfo?
    public var updateIntervalHours: Int?
    public var webPageURL: String?
    public var supportURL: String?
    public var fallbackURL: String?

    public init(
        title: String? = nil,
        userInfo: SubscriptionUserInfo? = nil,
        updateIntervalHours: Int? = nil,
        webPageURL: String? = nil,
        supportURL: String? = nil,
        fallbackURL: String? = nil
    ) {
        self.title = title
        self.userInfo = userInfo
        self.updateIntervalHours = updateIntervalHours
        self.webPageURL = webPageURL
        self.supportURL = supportURL
        self.fallbackURL = fallbackURL
    }
}

public struct ImportResult: Sendable {
    public var format: SubscriptionFormat
    public var nodes: [VPNNode]
    public var rawXrayConfig: String?

    public init(format: SubscriptionFormat, nodes: [VPNNode], rawXrayConfig: String? = nil) {
        self.format = format
        self.nodes = nodes
        self.rawXrayConfig = rawXrayConfig
    }
}

public struct PersistedAppState: Codable, Sendable {
    public var subscriptions: [SubscriptionProfile]
    public var activeNodeID: UUID?
    public var activeSubscriptionID: UUID?
    public var settings: VPNSettings

    public init(
        subscriptions: [SubscriptionProfile] = [],
        activeNodeID: UUID? = nil,
        activeSubscriptionID: UUID? = nil,
        settings: VPNSettings = VPNSettings()
    ) {
        self.subscriptions = subscriptions
        self.activeNodeID = activeNodeID
        self.activeSubscriptionID = activeSubscriptionID
        self.settings = settings
    }
}
