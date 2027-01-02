import CryptoKit
import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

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
    case naive
    case tailscale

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
        case .naive: return "NaiveProxy"
        case .tailscale: return "Tailscale"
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
        case .naive: return "NAIVE"
        case .tailscale: return "TS"
        }
    }

    public var isXraySupported: Bool {
        switch self {
        case .vless, .vmess, .trojan, .shadowsocks, .hysteria2, .wireguard, .socks, .http:
            return true
        case .tuic, .anytls, .shadowtls, .ssh, .naive, .tailscale:
            return false
        }
    }

    /// Indicates whether the protocol can run on the sing-box engine.
    /// Xray-exclusive features (such as `.xhttp` transport or TCP fragmentation) are routed via `VPNNode.resolvedCore`.
    public var isSingBoxSupported: Bool {
        true
    }
}

public enum CoreEnginePreference: String, Codable, Hashable, CaseIterable, Identifiable, Sendable {
    case auto
    case preferXray
    case preferSingBox

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .auto: return "Auto (Smart Select)"
        case .preferXray: return "Prefer Xray-core"
        case .preferSingBox: return "Prefer sing-box"
        }
    }

    public var summary: String {
        switch self {
        case .auto: return "Uses Xray-core for Xray protocols and sing-box for TUIC, AnyTLS, ShadowTLS, SSH, NaiveProxy, and Tailscale."
        case .preferXray: return "Runs Xray-core whenever supported, falling back to sing-box for unsupported protocols."
        case .preferSingBox: return "Runs sing-box unless Xray-exclusive features (XHTTP or active TCP fragmentation) are required."
        }
    }
}

public enum ActiveCoreEngine: String, Codable, Hashable, CaseIterable, Identifiable, Sendable {
    case xray
    case singbox
    case dual

    public var id: String { rawValue }

    public var shortTag: String {
        switch self {
        case .xray: return "XRAY"
        case .singbox: return "SING-BOX"
        case .dual: return "DUAL"
        }
    }

    public var displayName: String {
        switch self {
        case .xray: return "Xray-core"
        case .singbox: return "sing-box"
        case .dual: return "Dual-Core"
        }
    }
}

public enum AppLockTimeout: Int, Codable, Hashable, CaseIterable, Identifiable, Sendable {
    case immediate = 0
    case thirtySeconds = 30
    case oneMinute = 60
    case fiveMinutes = 300
    case never = -1

    public var id: Int { rawValue }

    public var displayName: String {
        switch self {
        case .immediate: return "Immediately"
        case .thirtySeconds: return "After 30 Seconds"
        case .oneMinute: return "After 1 Minute"
        case .fiveMinutes: return "After 5 Minutes"
        case .never: return "Never"
        }
    }

    public var seconds: TimeInterval? {
        switch self {
        case .immediate: return 0
        case .thirtySeconds: return 30
        case .oneMinute: return 60
        case .fiveMinutes: return 300
        case .never: return nil
        }
    }
}

public enum LANSharingAutoOffMode: String, Codable, Hashable, CaseIterable, Identifiable, Sendable {
    case oneHour
    case fourHours
    case onWiFiChange
    case never

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .oneHour: return "After 1 Hour"
        case .fourHours: return "After 4 Hours"
        case .onWiFiChange: return "On Wi-Fi Change"
        case .never: return "Never"
        }
    }

    public var durationSeconds: TimeInterval? {
        switch self {
        case .oneHour: return 3600
        case .fourHours: return 14400
        case .onWiFiChange, .never: return nil
        }
    }
}

public enum ScenarioPreset: String, Codable, Hashable, CaseIterable, Identifiable, Sendable {
    case dailyBalanced
    case gamingLowPing
    case weak5GAntiCensorship
    case batterySaver

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .dailyBalanced: return "Daily Balanced"
        case .gamingLowPing: return "Gaming Low-Ping"
        case .weak5GAntiCensorship: return "Weak 5G / Anti-Censorship"
        case .batterySaver: return "Battery Saver"
        }
    }

    public var summary: String {
        switch self {
        case .dailyBalanced: return "Balanced speed, stability, and smart rule routing for everyday use."
        case .gamingLowPing: return "Prioritizes low latency with Gaming Mode, TCP Fast Open, and QUIC allowed."
        case .weak5GAntiCensorship: return "Enables balanced anti-DPI fragmentation, FakeIP, mixed stack, and MTU 1280."
        case .batterySaver: return "Reduces background probes and enables connection multiplexing to save power."
        }
    }

    public var iconName: String {
        switch self {
        case .dailyBalanced: return "slider.horizontal.3"
        case .gamingLowPing: return "gamecontroller.fill"
        case .weak5GAntiCensorship: return "antenna.radiowaves.left.and.right"
        case .batterySaver: return "leaf.fill"
        }
    }
}

public struct NetworkAutoProfile: Codable, Hashable, Identifiable, Sendable {
    public enum MatchType: String, Codable, Hashable, CaseIterable, Sendable {
        case wifiSSID
        case cellular
    }

    public enum Action: String, Codable, Hashable, CaseIterable, Sendable {
        case connect
        case disconnect
        case switchMode
    }

    public var id: UUID
    public var name: String
    public var matchType: MatchType
    public var ssid: String
    public var action: Action
    public var routingMode: RoutingMode?
    public var nodeID: UUID?
    public var enabled: Bool

    public init(
        id: UUID = UUID(),
        name: String,
        matchType: MatchType = .wifiSSID,
        ssid: String = "",
        action: Action = .connect,
        routingMode: RoutingMode? = nil,
        nodeID: UUID? = nil,
        enabled: Bool = true
    ) {
        self.id = id
        self.name = name
        self.matchType = matchType
        self.ssid = ssid
        self.action = action
        self.routingMode = routingMode
        self.nodeID = nodeID
        self.enabled = enabled
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Profile"
        matchType = c.decodeLossyEnum(forKey: .matchType, default: .wifiSSID)
        ssid = try c.decodeIfPresent(String.self, forKey: .ssid) ?? ""
        action = c.decodeLossyEnum(forKey: .action, default: .connect)
        if let rawMode = try? c.decodeIfPresent(String.self, forKey: .routingMode) {
            routingMode = RoutingMode(rawValue: rawMode)
        } else {
            routingMode = try? c.decodeIfPresent(RoutingMode.self, forKey: .routingMode)
        }
        nodeID = try c.decodeIfPresent(UUID.self, forKey: .nodeID)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
    }
}

public struct NodeHealthSample: Codable, Hashable, Sendable {
    public var timestamp: Date
    public var latencyMs: Int
    public var success: Bool

    public init(timestamp: Date = Date(), latencyMs: Int, success: Bool) {
        self.timestamp = timestamp
        self.latencyMs = latencyMs
        self.success = success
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

public struct MultiHopRelayPreset: Codable, Identifiable, Equatable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var entryNodeID: UUID
    public var exitNodeID: UUID
    public var createdAt: Date

    public init(
        id: UUID = UUID(),
        name: String,
        entryNodeID: UUID,
        exitNodeID: UUID,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.entryNodeID = entryNodeID
        self.exitNodeID = exitNodeID
        self.createdAt = createdAt
    }
}

public enum NodeStealthBadgeTone: String, Equatable, Hashable, Sendable {
    case emerald, violet, cyan, amber, rose
}

public struct NodeStealthBadge: Identifiable, Equatable, Hashable, Sendable {
    public let id: String
    public let label: String
    public let icon: String
    public let tone: NodeStealthBadgeTone

    public init(id: String, label: String, icon: String, tone: NodeStealthBadgeTone) {
        self.id = id
        self.label = label
        self.icon = icon
        self.tone = tone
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
    public var echConfigList: String?
    public var echForceQuery: String?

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
        realityMldsa65Verify: String? = nil,
        echConfigList: String? = nil,
        echForceQuery: String? = nil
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
        self.echConfigList = echConfigList
        self.echForceQuery = echForceQuery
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
        echConfigList = try c.decodeIfPresent(String.self, forKey: .echConfigList)
        echForceQuery = try c.decodeIfPresent(String.self, forKey: .echForceQuery)
    }
}

public struct NodeQualityMetrics: Codable, Hashable, Sendable {
    public var medianLatencyMs: Int?
    public var jitterMs: Int?
    public var lossPercent: Double
    public var qualityScore: Double

    public init(
        medianLatencyMs: Int? = nil,
        jitterMs: Int? = nil,
        lossPercent: Double = 0,
        qualityScore: Double = 0
    ) {
        self.medianLatencyMs = medianLatencyMs
        self.jitterMs = jitterMs
        self.lossPercent = min(100, max(0, lossPercent))
        self.qualityScore = min(100, max(0, qualityScore))
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        medianLatencyMs = try c.decodeIfPresent(Int.self, forKey: .medianLatencyMs)
        jitterMs = try c.decodeIfPresent(Int.self, forKey: .jitterMs)
        lossPercent = min(100, max(0, try c.decodeIfPresent(Double.self, forKey: .lossPercent) ?? 0))
        qualityScore = min(100, max(0, try c.decodeIfPresent(Double.self, forKey: .qualityScore) ?? 0))
    }

    /// Computes composite jitter/loss-weighted latency cost (lower is better):
    /// `Median RTT + 2 * Jitter + 5 * PacketLoss%`.
    public static func weightedLatencyCost(medianLatencyMs: Int, jitterMs: Int, lossPercent: Double) -> Double {
        Double(max(0, medianLatencyMs)) + 2.0 * Double(max(0, jitterMs)) + 5.0 * max(0.0, lossPercent)
    }

    /// Computes median latency, consecutive inter-probe jitter, packet loss percentage, and a 0...100 quality score
    /// matching `LatencyTester.computeQualityMetrics` (`Median + 2 * Jitter + 5 * Loss%`).
    public static func compute(samplesMs: [Int], totalProbes: Int) -> NodeQualityMetrics {
        let validSamples = samplesMs.filter { $0 > 0 }
        let probes = max(totalProbes, validSamples.count, 1)
        let lost = max(0, probes - validSamples.count)
        let lossPercent = (Double(lost) / Double(probes)) * 100.0

        guard !validSamples.isEmpty else {
            return NodeQualityMetrics(
                medianLatencyMs: nil,
                jitterMs: nil,
                lossPercent: min(100.0, lossPercent),
                qualityScore: 0
            )
        }

        let sortedSamples = validSamples.sorted()
        let mid = sortedSamples.count / 2
        let median: Int
        if sortedSamples.count % 2 == 1 {
            median = sortedSamples[mid]
        } else {
            median = (sortedSamples[mid - 1] + sortedSamples[mid]) / 2
        }

        // Preserve probe order when computing consecutive jitter differences.
        let jitter: Int
        if validSamples.count >= 2 {
            var diffSum = 0
            for idx in 1..<validSamples.count {
                diffSum += abs(validSamples[idx] - validSamples[idx - 1])
            }
            jitter = Int((Double(diffSum) / Double(validSamples.count - 1)).rounded())
        } else {
            jitter = 0
        }

        let cost = weightedLatencyCost(medianLatencyMs: median, jitterMs: jitter, lossPercent: lossPercent)
        let score = max(0.0, min(100.0, (100.0 - cost / 10.0).rounded()))

        return NodeQualityMetrics(
            medianLatencyMs: median,
            jitterMs: jitter,
            lossPercent: (lossPercent * 10.0).rounded() / 10.0,
            qualityScore: score
        )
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

    // 2026 Xray-core TLS / Transport Options
    public var useSystemCA: Bool?
    public var wsEarlyData: Int?
    public var xhttpDisableChromeParrot: Bool?

    // Common transport / TLS
    public var transport: VPNTransportConfig?
    public var tls: VPNTLSConfig?

    // Metadata
    public var subscriptionID: UUID?
    public var latencyMs: Int?
    public var originalURI: String?
    public var isFavorite: Bool
    public var quality: NodeQualityMetrics?
    public var customDisplayName: String?
    public var latencyHistory: [NodeHealthSample]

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
        useSystemCA: Bool? = nil,
        wsEarlyData: Int? = nil,
        xhttpDisableChromeParrot: Bool? = nil,
        transport: VPNTransportConfig? = nil,
        tls: VPNTLSConfig? = nil,
        subscriptionID: UUID? = nil,
        latencyMs: Int? = nil,
        originalURI: String? = nil,
        isFavorite: Bool = false,
        quality: NodeQualityMetrics? = nil,
        customDisplayName: String? = nil,
        latencyHistory: [NodeHealthSample] = []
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
        self.useSystemCA = useSystemCA
        self.wsEarlyData = wsEarlyData
        self.xhttpDisableChromeParrot = xhttpDisableChromeParrot
        self.transport = transport
        self.tls = tls
        self.subscriptionID = subscriptionID
        self.latencyMs = latencyMs
        self.originalURI = originalURI
        self.isFavorite = isFavorite
        self.quality = quality
        self.customDisplayName = customDisplayName
        self.latencyHistory = latencyHistory
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decode(String.self, forKey: .name)
        `protocol` = try c.decode(VPNProtocol.self, forKey: .protocol)
        server = try c.decode(String.self, forKey: .server)
        port = try c.decode(Int.self, forKey: .port)
        uuid = try c.decodeIfPresent(String.self, forKey: .uuid)
        flow = try c.decodeIfPresent(String.self, forKey: .flow)
        vlessEncryption = try c.decodeIfPresent(String.self, forKey: .vlessEncryption)
        security = try c.decodeIfPresent(String.self, forKey: .security)
        alterId = try c.decodeIfPresent(Int.self, forKey: .alterId)
        packetEncoding = try c.decodeIfPresent(String.self, forKey: .packetEncoding)
        password = try c.decodeIfPresent(String.self, forKey: .password)
        method = try c.decodeIfPresent(String.self, forKey: .method)
        obfsType = try c.decodeIfPresent(String.self, forKey: .obfsType)
        obfsPassword = try c.decodeIfPresent(String.self, forKey: .obfsPassword)
        upMbps = try c.decodeIfPresent(Int.self, forKey: .upMbps)
        downMbps = try c.decodeIfPresent(Int.self, forKey: .downMbps)
        privateKey = try c.decodeIfPresent(String.self, forKey: .privateKey)
        publicKey = try c.decodeIfPresent(String.self, forKey: .publicKey)
        preSharedKey = try c.decodeIfPresent(String.self, forKey: .preSharedKey)
        localAddresses = try c.decodeIfPresent([String].self, forKey: .localAddresses)
        mtu = try c.decodeIfPresent(Int.self, forKey: .mtu)
        reserved = try c.decodeIfPresent([Int].self, forKey: .reserved)
        allowedIPs = try c.decodeIfPresent([String].self, forKey: .allowedIPs)
        username = try c.decodeIfPresent(String.self, forKey: .username)
        congestionControl = try c.decodeIfPresent(String.self, forKey: .congestionControl)
        udpRelayMode = try c.decodeIfPresent(String.self, forKey: .udpRelayMode)
        zeroRTTHandshake = try c.decodeIfPresent(Bool.self, forKey: .zeroRTTHandshake)
        heartbeat = try c.decodeIfPresent(String.self, forKey: .heartbeat)
        idleSessionCheckInterval = try c.decodeIfPresent(String.self, forKey: .idleSessionCheckInterval)
        idleSessionTimeout = try c.decodeIfPresent(String.self, forKey: .idleSessionTimeout)
        minIdleSession = try c.decodeIfPresent(Int.self, forKey: .minIdleSession)
        shadowTLSVersion = try c.decodeIfPresent(Int.self, forKey: .shadowTLSVersion)
        detourNodeID = try c.decodeIfPresent(UUID.self, forKey: .detourNodeID)
        useSystemCA = try c.decodeIfPresent(Bool.self, forKey: .useSystemCA)
        wsEarlyData = try c.decodeIfPresent(Int.self, forKey: .wsEarlyData)
        xhttpDisableChromeParrot = try c.decodeIfPresent(Bool.self, forKey: .xhttpDisableChromeParrot)
        transport = try c.decodeIfPresent(VPNTransportConfig.self, forKey: .transport)
        tls = try c.decodeIfPresent(VPNTLSConfig.self, forKey: .tls)
        subscriptionID = try c.decodeIfPresent(UUID.self, forKey: .subscriptionID)
        latencyMs = try c.decodeIfPresent(Int.self, forKey: .latencyMs)
        originalURI = try c.decodeIfPresent(String.self, forKey: .originalURI)
        isFavorite = try c.decodeIfPresent(Bool.self, forKey: .isFavorite) ?? false
        quality = try c.decodeIfPresent(NodeQualityMetrics.self, forKey: .quality)
        customDisplayName = try c.decodeIfPresent(String.self, forKey: .customDisplayName)
        latencyHistory = (try? c.decodeIfPresent([LossyDecodable<NodeHealthSample>].self, forKey: .latencyHistory))?.compactMap(\.value) ?? []
    }

    public mutating func appendHealthSample(latencyMs: Int, success: Bool, timestamp: Date = Date()) {
        latencyHistory.append(NodeHealthSample(timestamp: timestamp, latencyMs: max(0, latencyMs), success: success))
        if latencyHistory.count > 24 {
            latencyHistory.removeFirst(latencyHistory.count - 24)
        }
    }

    /// Resolves which proxy core engine should execute this node per Section 3.1.
    public func resolvedCore(
        preference: CoreEnginePreference,
        antiDPI: AntiDPIConfig = AntiDPIConfig(),
        gamingMode: Bool = false
    ) -> ActiveCoreEngine {
        _ = gamingMode
        guard isXraySupported else {
            return .singbox
        }
        switch preference {
        case .auto:
            return .xray
        case .preferXray:
            return .xray
        case .preferSingBox:
            let hasXrayExclusiveTransport = transport?.type == .xhttp
            let hasActiveFragment = antiDPI.fragmentEnabled && antiDPI.preset != .off
            if hasXrayExclusiveTransport || hasActiveFragment {
                return .xray
            }
            return .singbox
        }
    }

    /// Returns a cleaned display label removing decorative emoji clutter, brackets, and
    /// traffic/expiry banners while normalizing a single leading country flag emoji.
    public var autoCleanedDisplayName: String {
        if let custom = customDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            return custom
        }
        let cleaned = Self.cleanDisplayLabel(name, fallbackCountryFlag: {
            let group = NodeCountryResolver.resolve(for: self)
            guard group.code != NodeCountryResolver.otherGroup.code,
                  group.code != NodeCountryResolver.warpGroup.code,
                  !group.flag.isEmpty
            else {
                return nil
            }
            return group.flag
        })
        return cleaned.isEmpty ? displayName : cleaned
    }

    private static func cleanDisplayLabel(_ raw: String, fallbackCountryFlag: () -> String?) -> String {
        let stripped = UniversalLinkResolver.stripInvisibleCharacters(XrayConfigGenerator.stripANSICodes(raw))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !stripped.isEmpty else { return "" }

        let extractedFlag = extractFirstFlagEmoji(from: stripped)

        // Drop pipe/bullet-delimited segments that are purely traffic/expiry/promo banners.
        let segmentSeparators: Set<Character> = ["|", "｜", "•", "·"]
        let rawSegments = stripped.split(whereSeparator: { segmentSeparators.contains($0) })
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        let keptSegments = rawSegments.filter { !isBannerSegment($0) }
        guard !keptSegments.isEmpty else { return "" }
        let joined = keptSegments.joined(separator: " ")

        // Drop bracketed banners (e.g. (120GB/200GB), [Expire: 2027-01-01]), unwrap other brackets.
        let unwrapped = unwrapOrDropBrackets(joined)

        // Strip decorative non-flag emojis, variation selectors, ZWJ, and regional indicators.
        var scalarBuffer = String.UnicodeScalarView()
        scalarBuffer.reserveCapacity(unwrapped.unicodeScalars.count)
        for scalar in unwrapped.unicodeScalars {
            let v = scalar.value
            if (0x1F1E6...0x1F1FF).contains(v)
                || v == 0xFE0E || v == 0xFE0F || v == 0x200D || v == 0x20E3
                || (0x2600...0x27BF).contains(v)
                || (0x2B00...0x2BFF).contains(v)
                || (0x1F000...0x1FAFF).contains(v)
            {
                scalarBuffer.append(" ")
                continue
            }
            if !scalar.isASCII && (scalar.properties.isEmojiPresentation || scalar.properties.isEmoji) {
                scalarBuffer.append(" ")
                continue
            }
            scalarBuffer.append(scalar)
        }
        let noEmoji = String(scalarBuffer)

        // Filter inline traffic/expiry/quota/date tokens.
        let tokens = noEmoji.split(whereSeparator: \.isWhitespace).map(String.init)
        var filteredTokens: [String] = []
        var skipNext = false
        for token in tokens {
            if skipNext {
                skipNext = false
                continue
            }
            let lower = token.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ",;"))
            if isBannerKeywordToken(lower) {
                if lower.hasSuffix(":") || lower.hasSuffix("：") {
                    skipNext = true
                }
                continue
            }
            if isStandaloneUnitToken(lower) {
                if let prev = filteredTokens.last, isNumericToken(prev) {
                    filteredTokens.removeLast()
                }
                continue
            }
            if isQuotaOrDateToken(lower) {
                continue
            }
            filteredTokens.append(token)
        }

        let trimChars = CharacterSet.whitespacesAndNewlines
            .union(CharacterSet(charactersIn: "-_|｜/,;:•·."))
        let label = filteredTokens.joined(separator: " ")
            .trimmingCharacters(in: trimChars)
        guard !label.isEmpty else { return "" }

        if let flag = extractedFlag ?? fallbackCountryFlag(), !flag.isEmpty {
            return "\(flag) \(label)"
        }
        return label
    }

    private static func extractFirstFlagEmoji(from text: String) -> String? {
        let scalars = Array(text.unicodeScalars)
        guard scalars.count >= 2 else { return nil }
        for idx in 0..<(scalars.count - 1) {
            let a = scalars[idx].value
            let b = scalars[idx + 1].value
            if (0x1F1E6...0x1F1FF).contains(a) && (0x1F1E6...0x1F1FF).contains(b) {
                var view = String.UnicodeScalarView()
                view.append(scalars[idx])
                view.append(scalars[idx + 1])
                return String(view)
            }
        }
        return nil
    }

    private static func isBannerSegment(_ segment: String) -> Bool {
        let lower = segment.lowercased()
        let bannerKeywords = [
            "traffic:", "traffic：", "expire:", "expire：", "expires:", "expiry:",
            "remaining:", "remaining：", "reset:", "quota:",
            "剩余", "到期", "过期", "重置", "流量", "套餐", "官网", "网址",
        ]
        if bannerKeywords.contains(where: { lower.contains($0) }) {
            return true
        }
        let tokens = lower.split(whereSeparator: \.isWhitespace).map(String.init)
        if !tokens.isEmpty && tokens.allSatisfy({ isQuotaOrDateToken($0) || isNumericToken($0) || isStandaloneUnitToken($0) }) {
            return true
        }
        return false
    }

    private static func unwrapOrDropBrackets(_ text: String) -> String {
        let pairs: [Character: Character] = ["[": "]", "(": ")", "【": "】", "（": "）", "{": "}"]
        let closers = Set(pairs.values)
        var output = ""
        var index = text.startIndex
        while index < text.endIndex {
            let ch = text[index]
            if let closer = pairs[ch] {
                let nextIdx = text.index(after: index)
                if let closeIdx = text[nextIdx...].firstIndex(of: closer) {
                    let inner = String(text[nextIdx..<closeIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
                    output.append(" ")
                    if !inner.isEmpty && !isBannerSegment(inner) && !isBannerKeywordToken(inner.lowercased()) {
                        output.append(inner)
                        output.append(" ")
                    }
                    index = text.index(after: closeIdx)
                    continue
                }
                output.append(" ")
                index = nextIdx
                continue
            }
            if closers.contains(ch) {
                output.append(" ")
            } else {
                output.append(ch)
            }
            index = text.index(after: index)
        }
        return output
    }

    private static func isBannerKeywordToken(_ lower: String) -> Bool {
        let prefixes = [
            "traffic", "expire", "expires", "expiry", "remaining", "quota",
            "剩余", "到期", "过期", "重置", "流量", "套餐", "官网", "网址",
        ]
        return prefixes.contains { prefix in
            lower == prefix
                || lower.hasPrefix(prefix + ":")
                || lower.hasPrefix(prefix + "：")
                || lower.hasPrefix(prefix + "=")
                || (prefix.unicodeScalars.contains(where: { !$0.isASCII }) && lower.hasPrefix(prefix))
        }
    }

    private static func isStandaloneUnitToken(_ lower: String) -> Bool {
        let units: Set<String> = ["b", "kb", "mb", "gb", "tb", "pb", "kb/s", "mb/s", "gb/s", "kib", "mib", "gib", "tib"]
        return units.contains(lower)
    }

    private static func isNumericToken(_ lower: String) -> Bool {
        guard !lower.isEmpty else { return false }
        var seenDigit = false
        var seenDot = false
        for ch in lower {
            if ch.isASCII && ch.isNumber {
                seenDigit = true
            } else if ch == "." && !seenDot {
                seenDot = true
            } else {
                return false
            }
        }
        return seenDigit
    }

    private static func isQuotaOrDateToken(_ lower: String) -> Bool {
        // Date like 2027-01-01, 2027/01/01, 2027.01.01
        let dateParts = lower.split(whereSeparator: { $0 == "-" || $0 == "/" || $0 == "." })
        if dateParts.count == 3,
           dateParts[0].count == 4,
           dateParts[0].allSatisfy({ $0.isASCII && $0.isNumber }),
           (1...2).contains(dateParts[1].count),
           dateParts[1].allSatisfy({ $0.isASCII && $0.isNumber }),
           (1...2).contains(dateParts[2].count),
           dateParts[2].allSatisfy({ $0.isASCII && $0.isNumber })
        {
            return true
        }
        // Quota like 120GB, 12.5mb, 100GB/200GB, 50MB/s
        let quotaParts = lower.split(separator: "/", omittingEmptySubsequences: false)
        if !quotaParts.isEmpty && quotaParts.count <= 2 {
            let firstOK = isSingleSizeLiteral(String(quotaParts[0]))
            if firstOK && quotaParts.count == 1 {
                return true
            }
            if firstOK && quotaParts.count == 2 {
                let second = String(quotaParts[1])
                if second == "s" || second == "mo" || second == "d" || isSingleSizeLiteral(second) || isNumericToken(second) {
                    return true
                }
            }
        }
        return false
    }

    private static func isSingleSizeLiteral(_ token: String) -> Bool {
        let suffixes = ["kib", "mib", "gib", "tib", "kb", "mb", "gb", "tb", "pb"]
        for suffix in suffixes where token.hasSuffix(suffix) {
            let numberPart = String(token.dropLast(suffix.count))
            return isNumericToken(numberPart)
        }
        return false
    }

    public var effectiveWSEarlyData: Int? {
        if let wsEarlyData, wsEarlyData > 0 {
            return wsEarlyData
        }
        if let maxED = transport?.maxEarlyData, maxED > 0 {
            return maxED
        }
        return nil
    }

    public var displayName: String {
        if let custom = customDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            return custom
        }
        return name
    }

    public static func normalizeHost(_ raw: String) -> String {
        var host = UniversalLinkResolver.stripInvisibleCharacters(raw)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        while host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return host
    }

    public static func formatHostForEndpoint(_ host: String) -> String {
        let normalized = normalizeHost(host)
        guard !normalized.isEmpty else { return "" }
        return normalized.contains(":") ? "[\(normalized)]" : normalized
    }

    public static func isIPLiteral(_ host: String) -> Bool {
        let normalized = normalizeHost(host)
        guard !normalized.isEmpty else { return false }
        var ipv4 = in_addr()
        if inet_pton(AF_INET, normalized, &ipv4) == 1 {
            return true
        }
        var ipv6 = in6_addr()
        if inet_pton(AF_INET6, normalized, &ipv6) == 1 {
            return true
        }
        return false
    }

    public var deduplicationKey: String {
        let protoKey = `protocol`.rawValue.lowercased()
        var hostKey = Self.normalizeHost(server).lowercased()
        while hostKey.hasSuffix(".") {
            hostKey.removeLast()
        }

        let credKey: String = {
            switch `protocol` {
            case .vless:
                let encRaw = (vlessEncryption ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let enc = encRaw.lowercased() == "none" ? "" : encRaw
                let uid = (uuid ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(uid)|\(enc)"
            case .vmess:
                return (uuid ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            case .trojan, .anytls, .shadowtls:
                return (password ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            case .shadowsocks:
                let rawMethod = (method ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let effectiveMethod = rawMethod.isEmpty ? "aes-256-gcm" : rawMethod
                let pass = (password ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(effectiveMethod)|\(pass)"
            case .hysteria2:
                let pass = (password ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let rawObfs = (obfsType ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let obfs = rawObfs == "none" ? "" : rawObfs
                let obfsPass = (obfsPassword ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(pass)|\(obfs)|\(obfsPass)"
            case .tuic:
                let uid = (uuid ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let pass = (password ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(uid)|\(pass)"
            case .socks, .http:
                let user = (username ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let pass = (password ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(user)|\(pass)"
            case .wireguard:
                let priv = (privateKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let pub = (publicKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(priv)|\(pub)"
            case .ssh:
                let user = (username ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let pass = (password ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let priv = (privateKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(user)|\(pass)|\(priv)"
            case .naive:
                let user = (username ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let pass = (password ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(user)|\(pass)"
            case .tailscale:
                let user = (username ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let pass = (password ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let priv = (privateKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                return "\(user)|\(pass)|\(priv)"
            }
        }()

        let effectiveTransport = transport?.type ?? .tcp
        let transportKey: String
        if effectiveTransport == .xhttp {
            let mode = (transport?.xhttpMode ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            transportKey = (!mode.isEmpty && mode != "auto") ? "xhttp:\(mode)" : "xhttp"
        } else {
            transportKey = effectiveTransport.rawValue.lowercased()
        }

        let pathKey: String
        switch effectiveTransport {
        case .grpc:
            pathKey = (transport?.serviceName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        case .kcp:
            pathKey = (transport?.kcpSeed ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        case .ws, .xhttp, .httpupgrade, .http:
            let p = (transport?.path ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            pathKey = p.isEmpty ? "/" : p
        case .tcp:
            let hdr = (transport?.tcpHeaderType ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if hdr == "http" {
                let p = (transport?.path ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                pathKey = p.isEmpty ? "/" : p
            } else {
                pathKey = ""
            }
        }

        var sniKey = Self.normalizeHost(tls?.serverName ?? "").lowercased()
        while sniKey.hasSuffix(".") {
            sniKey.removeLast()
        }
        var transportHostKey = Self.normalizeHost(transport?.host ?? "").lowercased()
        while transportHostKey.hasSuffix(".") {
            transportHostKey.removeLast()
        }

        return [protoKey, hostKey, String(port), credKey, transportKey, pathKey, sniKey, transportHostKey]
            .joined(separator: "\u{1F}")
    }

    public var endpointDescription: String {
        "\(Self.formatHostForEndpoint(server)):\(port)"
    }

    public var isWeakOrCleartext: Bool {
        securityWarningBadge != nil
    }

    public var securityWarningBadge: String? {
        let hasTLS = tls?.enabled == true
        let hasReality = hasTLS && !(tls?.realityPublicKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasCertPin = hasTLS && !(tls?.pinnedPeerCertSha256?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)

        switch `protocol` {
        case .http:
            if !hasTLS {
                return "Cleartext HTTP"
            }
        case .socks:
            return "Unencrypted SOCKS"
        case .vless:
            let enc = vlessEncryption?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let hasVLESSEnc = !enc.isEmpty && enc != "none"
            if !hasTLS && !hasVLESSEnc {
                return "Cleartext VLESS"
            }
        case .trojan:
            if !hasTLS {
                return "Cleartext Trojan"
            }
        case .vmess:
            let scy = (security ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !hasTLS && (scy == "none" || scy == "zero") {
                return "Cleartext VMess"
            }
        case .shadowsocks:
            let cipher = (method ?? "aes-256-gcm").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if cipher == "none" || cipher == "plain" {
                return "Unencrypted SS"
            }
            if !cipher.isEmpty && !Self.supportedXrayShadowsocksCiphers.contains(cipher) {
                return "Weak Cipher"
            }
        case .naive:
            if !hasTLS {
                return "Cleartext HTTP"
            }
        case .hysteria2, .wireguard, .tuic, .anytls, .shadowtls, .ssh, .tailscale:
            break
        }

        if hasTLS && tls?.insecure == true && !hasReality && !hasCertPin {
            return "Unverified TLS"
        }

        if hasMissingRealitySNI {
            return "Missing REALITY SNI"
        }

        return nil
    }

    public var hasMissingRealitySNI: Bool {
        guard let tls, tls.enabled else { return false }
        let pbk = tls.realityPublicKey?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !pbk.isEmpty else { return false }
        let realitySupportedTransport = transport == nil
            || transport?.type == .tcp
            || transport?.type == .xhttp
            || transport?.type == .grpc
        guard realitySupportedTransport else { return false }
        let sni = Self.normalizeHost(tls.serverName ?? "")
        if !sni.isEmpty {
            return XrayConfigGenerator.isIPAddress(sni)
        }
        let cleanHost = Self.normalizeHost(server)
        return cleanHost.isEmpty || XrayConfigGenerator.isIPAddress(cleanHost)
    }

    public var hasXHTTPDownloadSettings: Bool {
        guard transport?.type == .xhttp,
              let raw = transport?.xhttpExtra?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              let data = raw.data(using: .utf8),
              let extra = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let downloadSettings = extra["downloadSettings"] as? [String: Any]
        else {
            return false
        }
        return !downloadSettings.isEmpty
    }

    public var isPostQuantum: Bool {
        let enc = vlessEncryption?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        if enc.contains("mlkem768") || enc.contains("ml-kem-768") {
            return true
        }
        if let pqv = tls?.realityMldsa65Verify?.trimmingCharacters(in: .whitespacesAndNewlines),
           !pqv.isEmpty
        {
            return true
        }
        return false
    }

    public var isAntiDPI: Bool {
        let hasReality = tls?.enabled == true
            && !(tls?.realityPublicKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        if `protocol` == .vless && transport?.type == .xhttp && hasReality {
            return true
        }
        if `protocol` == .hysteria2,
           obfsType?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "salamander",
           !(obfsPassword?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        {
            return true
        }
        return false
    }

    public var stealthHealthBadges: [NodeStealthBadge] {
        var badges: [NodeStealthBadge] = []

        let enc = vlessEncryption?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        if !enc.isEmpty && enc != "none" {
            if enc.contains("mlkem768x25519plus") {
                badges.append(NodeStealthBadge(id: "vless-pq", label: "ML-KEM-768", icon: "lock.shield.fill", tone: .violet))
            }
            if enc.contains("0rtt") {
                badges.append(NodeStealthBadge(id: "vless-0rtt", label: "0-RTT", icon: "bolt.fill", tone: .cyan))
            } else if enc.contains("1rtt") {
                badges.append(NodeStealthBadge(id: "vless-1rtt", label: "1-RTT", icon: "lock.fill", tone: .cyan))
            }
            let segments = enc.split(separator: ".", omittingEmptySubsequences: true)
            let hasPaddingRangeSegment = segments.dropFirst(3).contains { seg in
                let parts = seg.split(separator: "-", omittingEmptySubsequences: false)
                return parts.count >= 2 && parts.allSatisfy { !$0.isEmpty && $0.allSatisfy { $0.isASCII && $0.isNumber } }
            }
            if enc.contains("padding") || hasPaddingRangeSegment || segments.count >= 5 {
                badges.append(NodeStealthBadge(id: "vless-pad", label: "Padding", icon: "square.grid.2x2.fill", tone: .violet))
            }
        }

        if transport?.type == .xhttp {
            let rawMode = transport?.xhttpMode?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let mode = rawMode.isEmpty ? "auto" : rawMode
            badges.append(NodeStealthBadge(id: "xhttp-mode", label: "XHTTP \(mode)", icon: "arrow.left.arrow.right", tone: .cyan))
            if hasXHTTPDownloadSettings {
                badges.append(NodeStealthBadge(id: "xhttp-split", label: "Split DL", icon: "arrow.up.arrow.down", tone: .emerald))
            }
        }

        let echList = tls?.echConfigList?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let echForce = tls?.echForceQuery?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !echList.isEmpty || !echForce.isEmpty {
            let echLabel = echForce.isEmpty ? "ECH" : "ECH \(echForce)"
            badges.append(NodeStealthBadge(id: "ech", label: echLabel, icon: "eye.slash.fill", tone: .emerald))
        }

        let hasTLS = tls?.enabled == true
        let hasReality = hasTLS && !(tls?.realityPublicKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let realitySupportedTransport = transport == nil
            || transport?.type == .tcp
            || transport?.type == .xhttp
            || transport?.type == .grpc
        if hasReality && realitySupportedTransport && !hasMissingRealitySNI {
            badges.append(NodeStealthBadge(id: "reality-ok", label: "REALITY OK", icon: "checkmark.shield.fill", tone: .emerald))
        }

        let hasCertPin = hasTLS && !(tls?.pinnedPeerCertSha256?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        if hasCertPin {
            badges.append(NodeStealthBadge(id: "cert-pin", label: "Cert Pin", icon: "pin.fill", tone: .emerald))
        }

        return badges
    }

    public var preConnectStealthWarning: String? {
        if hasMissingRealitySNI {
            return "REALITY SNI (serverName) is missing or an IP address. Modern DPI detectors flag REALITY connections without a valid domain SNI."
        }
        if tls?.enabled == true,
           tls?.insecure == true,
           (tls?.realityPublicKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true),
           (tls?.pinnedPeerCertSha256?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        {
            return "Legacy allowInsecure was removed in Xray-core v26. Pin the certificate SHA-256 (pcs) or set Verify Cert Name (vcn) before connecting."
        }
        if hasMissingWARPReservedBytes {
            return "Cloudflare WARP node is missing its 3-byte reserved header (client_id). Re-register WARP in Subscriptions → Cloudflare WARP so Cloudflare accepts WireGuard handshakes."
        }
        return nil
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
    ]

    public static let supportedVLESSFlows: Set<String> = [
        "xtls-rprx-vision",
        "xtls-rprx-vision-udp443",
    ]

    private var xrayBlockingReason: String? {
        let normalizedServer = Self.normalizeHost(server)
        guard !normalizedServer.isEmpty else {
            return "Server address cannot be empty."
        }
        guard (1...65535).contains(port) else {
            return "Server port \(port) is outside the valid range (1-65535)."
        }
        let hasReality = tls?.enabled == true
            && !(tls?.realityPublicKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let effectiveTransport = transport?.type ?? .tcp

        switch `protocol` {
        case .tuic:
            return "TUIC is not supported by Xray-core v26. Use VLESS (XHTTP/REALITY), Hysteria2, WireGuard, Trojan, VMess, or Shadowsocks instead."
        case .anytls:
            return "AnyTLS is not supported by Xray-core v26. Use VLESS (XHTTP/REALITY), Hysteria2, Trojan, or WireGuard instead."
        case .shadowtls:
            return "ShadowTLS is not supported by Xray-core v26. Use VLESS REALITY, XHTTP, or TLS instead."
        case .ssh:
            return "SSH tunnels are not supported by Xray-core v26. Use VLESS, Trojan, Hysteria2, WireGuard, SOCKS5, or HTTP proxy instead."
        case .naive:
            return "NaiveProxy is not supported by Xray-core v26. Switch to sing-box or select Auto core selection."
        case .tailscale:
            return "Tailscale is not supported by Xray-core v26. Switch to sing-box or select Auto core selection."
        case .vless:
            if effectiveTransport == .http {
                return "Legacy HTTP/2 ('h2'/'http') transport was removed in Xray-core v26. Switch to XHTTP (SplitHTTP), WebSocket, HTTPUpgrade, gRPC, or TCP."
            }
            if hasReality && effectiveTransport != .tcp && effectiveTransport != .xhttp && effectiveTransport != .grpc {
                return "REALITY in Xray-core v26 only supports RAW (TCP), XHTTP, and gRPC transports."
            }
            if let rawFlow = flow?.trimmingCharacters(in: .whitespacesAndNewlines),
               !rawFlow.isEmpty,
               !Self.supportedVLESSFlows.contains(rawFlow)
            {
                return "VLESS flow '\(rawFlow)' is not supported by Xray-core v26. Use 'xtls-rprx-vision' or leave empty."
            }
            let hasTLS = tls?.enabled == true
            let enc = vlessEncryption?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let hasVLESSEncryption = !enc.isEmpty && enc != "none"
            if !hasTLS && !hasVLESSEncryption && !Self.isPrivateAddressOrDomain(normalizedServer) {
                return "Plaintext VLESS without TLS, REALITY, or VLESS Encryption to a public server is prohibited by Xray-core v26."
            }
            return nil
        case .vmess:
            if effectiveTransport == .http {
                return "Legacy HTTP/2 ('h2'/'http') transport was removed in Xray-core v26. Switch to XHTTP (SplitHTTP), WebSocket, HTTPUpgrade, gRPC, or TCP."
            }
            if hasReality && effectiveTransport != .tcp && effectiveTransport != .xhttp && effectiveTransport != .grpc {
                return "REALITY in Xray-core v26 only supports RAW (TCP), XHTTP, and gRPC transports."
            }
            return nil
        case .trojan:
            if effectiveTransport == .http {
                return "Legacy HTTP/2 ('h2'/'http') transport was removed in Xray-core v26. Switch to XHTTP (SplitHTTP), WebSocket, HTTPUpgrade, gRPC, or TCP."
            }
            if hasReality && effectiveTransport != .tcp && effectiveTransport != .xhttp && effectiveTransport != .grpc {
                return "REALITY in Xray-core v26 only supports RAW (TCP), XHTTP, and gRPC transports."
            }
            if tls?.enabled != true && !Self.isPrivateAddressOrDomain(normalizedServer) {
                return "Plaintext Trojan without TLS or REALITY to a public server is prohibited by Xray-core v26."
            }
            return nil
        case .shadowsocks:
            let cipher = (method ?? "aes-256-gcm").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !cipher.isEmpty && !Self.supportedXrayShadowsocksCiphers.contains(cipher) {
                return "Shadowsocks cipher '\(method ?? cipher)' is not supported by Xray-core v26. Use AEAD (aes-256-gcm, chacha20-ietf-poly1305) or Shadowsocks-2022 ciphers."
            }
            if (password ?? "").isEmpty {
                return "Shadowsocks password cannot be empty in Xray-core v26."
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
        if hasMissingRealitySNI {
            return "REALITY SNI (serverName) is missing or an IP address. Modern DPI detectors flag REALITY connections without a valid domain SNI."
        }
        if hasMissingWARPReservedBytes {
            return "Cloudflare WARP node is missing its 3-byte reserved header (client_id). Re-register WARP in Subscriptions → Cloudflare WARP so Cloudflare accepts WireGuard handshakes."
        }
        return nil
    }

    internal static func isPrivateAddressOrDomain(_ raw: String) -> Bool {
        var host = normalizeHost(raw).lowercased()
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

    public static let cloudflareWARPDefaultPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

    private static let cloudflareWorkerOrCDNSuffixes: [String] = [
        ".workers.dev",
        ".pages.dev",
        ".cfargotunnel.com",
        ".trycloudflare.com",
    ]

    private static let cloudflareIPv4CIDRs: [(network: UInt32, mask: UInt32)] = [
        ipv4CIDR(104, 16, 0, 0, prefix: 12),
        ipv4CIDR(172, 64, 0, 0, prefix: 13),
        ipv4CIDR(162, 159, 0, 0, prefix: 16),
        ipv4CIDR(188, 114, 96, 0, prefix: 22),
        ipv4CIDR(141, 101, 64, 0, prefix: 18),
        ipv4CIDR(108, 162, 192, 0, prefix: 18),
        ipv4CIDR(190, 93, 240, 0, prefix: 20),
        ipv4CIDR(197, 234, 240, 0, prefix: 22),
        ipv4CIDR(198, 41, 128, 0, prefix: 17),
    ]

    private static func ipv4CIDR(_ a: UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32, prefix: Int) -> (network: UInt32, mask: UInt32) {
        let addr = (a << 24) | (b << 16) | (c << 8) | d
        let mask: UInt32 = prefix == 0 ? 0 : (UInt32.max << (32 - prefix))
        return (addr & mask, mask)
    }

    private static func normalizedDomainHost(_ raw: String?) -> String {
        guard let raw else { return "" }
        var host = normalizeHost(raw).lowercased()
        while host.hasSuffix(".") {
            host.removeLast()
        }
        return host
    }

    public var isCloudflareWARPNode: Bool {
        guard `protocol` == .wireguard else { return false }
        if publicKey?.trimmingCharacters(in: .whitespacesAndNewlines) == Self.cloudflareWARPDefaultPublicKey {
            return true
        }
        let normalizedServer = Self.normalizedDomainHost(server)
        if normalizedServer == "cloudflareclient.com"
            || normalizedServer.hasSuffix(".cloudflareclient.com")
            || normalizedServer.hasPrefix("162.159.")
        {
            return true
        }
        if localAddresses?.contains(where: { $0.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("172.16.0.") }) == true {
            return true
        }
        if name.localizedCaseInsensitiveContains("warp") {
            return true
        }
        return false
    }

    public var hasMissingWARPReservedBytes: Bool {
        guard isCloudflareWARPNode else { return false }
        guard let reserved, reserved.count == 3 else { return true }
        return !reserved.allSatisfy { (0...255).contains($0) }
    }

    public var isLikelyCloudflareWorkerOrCDN: Bool {
        let normalizedServer = Self.normalizedDomainHost(server)
        let candidates = [
            normalizedServer,
            Self.normalizedDomainHost(tls?.serverName),
            Self.normalizedDomainHost(transport?.host),
        ]
        for candidate in candidates where !candidate.isEmpty {
            if Self.cloudflareWorkerOrCDNSuffixes.contains(where: { candidate.hasSuffix($0) }) {
                return true
            }
        }
        if `protocol` != .wireguard, !normalizedServer.isEmpty {
            var ipv4 = in_addr()
            if inet_pton(AF_INET, normalizedServer, &ipv4) == 1 {
                let ipValue = UInt32(bigEndian: ipv4.s_addr)
                return Self.cloudflareIPv4CIDRs.contains { (ipValue & $0.mask) == $0.network }
            }
        }
        return false
    }

    public func warpDetourCompatibilityWarning(entryNode: VPNNode?) -> String? {
        guard `protocol` == .wireguard, let entryNode else { return nil }
        if entryNode.protocol == .http {
            return "HTTP proxy entry servers cannot relay WireGuard UDP traffic. Turn Multi-Hop chaining OFF or choose a VLESS, Trojan, VMess, Shadowsocks, Hysteria2, or SOCKS5 entry server."
        }
        if entryNode.isLikelyCloudflareWorkerOrCDN {
            return "Cloudflare Worker / CDN entry servers cannot relay outbound UDP to WARP endpoints (162.159.x.x). Chained WARP+ handshakes will time out — turn Multi-Hop chaining OFF or select a direct VPS entry server."
        }
        if entryNode.protocol == .wireguard {
            return "Chaining WireGuard over another WireGuard hop can cause MTU fragmentation timeouts. Prefer a direct VPS entry node or standalone WARP+."
        }
        return nil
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
        let up = max(0, upload)
        let down = max(0, download)
        let (sum, overflow) = up.addingReportingOverflow(down)
        return overflow ? Int64.max : sum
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
        guard seconds.isFinite else { return nil }
        if seconds <= 0 { return 0 }
        let days = ceil(seconds / 86_400)
        if days >= Double(Int.max) { return Int.max }
        return Int(days)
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
        let lossyNodes = (try? c.decodeIfPresent([LossyDecodable<VPNNode>].self, forKey: .nodes)) ?? nil
        if let lossyNodes {
            nodes = lossyNodes.compactMap(\.value)
        } else {
            nodes = []
        }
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
        case .rule: return "Smart (Auto)"
        case .global: return "All Traffic"
        case .direct: return "Bypass All"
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
                "bakong.nbc.gov.kh",
                "payway.com.kh",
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
                "bidv.com.vn",
                "momo.vn",
                "zalopay.vn",
                "vnpay.vn",
                "shopee.vn",
                "lazada.vn",
                "tiki.vn",
                "fpt.vn",
                "viettel.vn",
                "vnexpress.net",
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
                "ais.th",
                "truecorp.co.th",
                "dtac.co.th",
                "line.me",
                "grab.com",
            ]
        case .sg:
            return [
                "dbs.com.sg",
                "ocbc.com",
                "uob.com.sg",
                "singpass.gov.sg",
                "gov.sg",
                "singtel.com",
                "starhub.com",
                "fairprice.com.sg",
                "carousell.sg",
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
                "ovo.id",
                "dana.id",
                "gopay.co.id",
                "telkomsel.com",
                "tokopedia.com",
                "bukalapak.com",
                "blibli.com",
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

    /// Compact static regional IPv4 CIDR allocations avoiding monolithic `geoip.dat` loads on iOS.
    public var staticRegionalIPv4CIDRs: [String] {
        switch self {
        case .kh:
            return Self.cambodiaIPv4CIDRs
        default:
            return []
        }
    }

    /// Aggregated APNIC/ipdeny Cambodia (`KH`) IPv4 CIDR blocks (271 prefixes, ~439k addresses).
    public static let cambodiaIPv4CIDRs: [String] = [
        "5.28.32.0/22", "5.28.38.0/23", "27.0.88.0/22", "27.96.84.0/22", "27.109.112.0/22", "27.111.8.0/22",
        "27.116.60.0/22", "36.37.128.0/17", "36.255.144.0/22", "43.226.12.0/22", "43.230.60.0/22", "43.230.192.0/22",
        "43.231.220.0/22", "43.245.32.0/22", "43.245.200.0/22", "43.245.216.0/22", "43.250.228.0/22", "43.251.48.0/22",
        "43.252.16.0/22", "43.255.112.0/22", "45.64.124.0/22", "45.114.160.0/22", "45.115.80.0/22", "45.115.180.0/22",
        "45.115.208.0/22", "45.118.76.0/22", "45.119.132.0/22", "45.120.132.0/22", "45.121.236.0/22", "45.127.152.0/22",
        "45.250.236.0/22", "49.156.0.0/22", "49.156.32.0/20", "58.97.192.0/19", "58.97.224.0/21", "69.194.192.0/20",
        "79.109.1.0/24", "79.109.224.0/19", "87.247.160.0/21", "96.9.64.0/19", "103.3.28.0/22", "103.5.124.0/22",
        "103.5.230.0/23", "103.6.8.0/22", "103.7.24.0/22", "103.7.144.0/24", "103.8.20.0/22", "103.8.240.0/22",
        "103.9.188.0/22", "103.11.216.0/22", "103.12.160.0/22", "103.14.248.0/22", "103.16.60.0/22", "103.17.212.0/22",
        "103.20.80.0/22", "103.20.156.0/22", "103.23.136.0/22", "103.23.213.0/24", "103.24.18.0/23", "103.24.32.0/22",
        "103.25.92.0/22", "103.28.0.0/22", "103.28.242.0/23", "103.30.196.0/22", "103.31.128.0/22", "103.37.236.0/22",
        "103.48.117.0/24", "103.49.40.0/22", "103.54.112.0/22", "103.63.190.0/24", "103.67.60.0/23", "103.68.44.0/22",
        "103.69.68.0/22", "103.71.220.0/23", "103.73.164.0/22", "103.77.178.0/23", "103.78.128.0/22", "103.83.162.0/23",
        "103.88.155.0/24", "103.88.162.0/24", "103.90.148.0/22", "103.95.132.0/22", "103.101.80.0/22", "103.101.152.0/24",
        "103.101.156.0/22", "103.101.208.0/22", "103.104.228.0/24", "103.106.204.0/22", "103.108.218.0/23", "103.110.228.0/22",
        "103.112.107.0/24", "103.112.240.0/22", "103.114.88.0/22", "103.115.172.0/22", "103.118.44.0/22", "103.119.80.0/23",
        "103.119.96.0/22", "103.119.152.0/22", "103.120.120.0/22", "103.120.132.0/22", "103.121.188.0/22", "103.130.140.0/22",
        "103.132.8.0/22", "103.134.176.0/22", "103.135.112.0/22", "103.136.20.0/22", "103.136.116.0/22", "103.136.176.0/22",
        "103.138.52.0/24", "103.138.84.0/23", "103.138.192.0/23", "103.139.16.0/23", "103.139.20.0/23", "103.140.236.0/23",
        "103.141.30.0/23", "103.141.164.0/23", "103.142.5.0/24", "103.142.208.0/23", "103.145.136.0/23", "103.146.44.0/23",
        "103.147.234.0/23", "103.148.228.0/23", "103.151.116.0/23", "103.152.194.0/23", "103.154.20.0/23", "103.157.173.0/24",
        "103.164.52.0/23", "103.166.94.0/24", "103.167.188.0/23", "103.172.250.0/23", "103.173.187.0/24", "103.177.210.0/23",
        "103.178.18.0/23", "103.183.64.0/23", "103.185.230.0/24", "103.189.186.0/23", "103.193.204.0/22", "103.195.0.0/22",
        "103.197.240.0/22", "103.206.68.0/22", "103.206.76.0/22", "103.206.200.0/22", "103.208.64.0/24", "103.210.210.0/24",
        "103.214.148.0/22", "103.216.48.0/22", "103.218.176.0/23", "103.224.28.0/22", "103.225.118.0/23", "103.227.172.0/22",
        "103.231.60.0/22", "103.232.192.0/22", "103.233.212.0/22", "103.237.52.0/23", "103.239.52.0/22", "103.240.112.0/22",
        "103.241.100.0/22", "103.242.56.0/22", "103.244.248.0/22", "103.245.76.0/22", "103.248.40.0/22", "103.249.69.0/24",
        "103.253.180.0/22", "110.74.192.0/19", "110.235.220.0/22", "110.235.240.0/20", "111.67.96.0/20", "111.90.176.0/20",
        "111.118.128.0/19", "113.29.248.0/22", "113.130.124.0/22", "114.134.190.0/23", "115.178.24.0/23", "116.197.152.0/22",
        "116.206.16.0/22", "116.212.128.0/19", "116.214.24.0/21", "117.20.112.0/21", "117.120.24.0/21", "118.67.200.0/21",
        "119.13.56.0/21", "119.13.152.0/21", "119.15.80.0/20", "119.82.248.0/21", "120.136.24.0/21", "122.252.176.0/21",
        "123.108.248.0/21", "124.108.4.0/22", "124.108.48.0/21", "124.109.16.0/22", "124.199.112.0/20", "124.248.160.0/19",
        "136.228.128.0/19", "139.5.132.0/22", "144.48.136.0/22", "144.48.228.0/22", "144.79.168.0/23", "146.88.200.0/21",
        "150.107.4.0/22", "150.129.20.0/22", "157.10.72.0/23", "157.15.69.0/24", "157.85.64.0/21", "157.119.96.0/22",
        "160.22.76.0/23", "160.30.9.0/24", "160.202.32.0/22", "160.250.86.0/24", "162.4.174.0/23", "163.47.12.0/22",
        "163.47.172.0/22", "163.53.28.0/22", "163.53.196.0/22", "163.223.174.0/23", "165.99.6.0/23", "167.179.0.0/23",
        "167.179.4.0/22", "167.179.8.0/21", "167.179.16.0/22", "167.179.20.0/23", "167.179.28.0/22", "167.179.36.0/22",
        "167.179.40.0/21", "167.179.192.0/22", "175.28.0.0/22", "175.100.0.0/17", "180.178.124.0/22", "183.81.184.0/21",
        "185.175.228.0/22", "202.7.52.0/22", "202.8.72.0/22", "202.37.20.0/23", "202.37.179.0/24", "202.53.144.0/22",
        "202.56.0.0/22", "202.57.208.0/22", "202.58.16.0/22", "202.58.96.0/22", "202.62.32.0/19", "202.79.24.0/21",
        "202.84.72.0/21", "202.93.8.0/21", "202.93.153.0/24", "202.124.32.0/20", "202.129.236.0/24", "202.131.80.0/21",
        "202.133.92.0/22", "202.150.0.0/22", "202.150.8.0/22", "202.172.20.0/22", "202.178.112.0/20", "203.18.216.0/21",
        "203.80.160.0/21", "203.80.170.0/23", "203.95.196.0/22", "203.118.242.0/24", "203.119.79.0/24", "203.144.64.0/19",
        "203.147.128.0/20", "203.167.16.0/22", "203.171.252.0/22", "203.176.128.0/20", "203.189.128.0/19", "203.217.168.0/22",
        "203.223.32.0/20", "208.122.28.0/23", "210.247.192.0/20", "218.100.71.0/24", "220.158.232.0/22", "221.120.160.0/22",
        "223.223.168.0/21",
    ]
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

public enum AppAppearanceMode: String, Codable, CaseIterable, Identifiable, Sendable {
    case system
    case dark
    case amoled
    case light

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .system: return "System"
        case .dark: return "Dark"
        case .amoled: return "AMOLED Black"
        case .light: return "Light"
        }
    }
}

public enum AppAccentTheme: String, Codable, CaseIterable, Identifiable, Sendable {
    case cyan
    case emerald
    case violet
    case amber
    case rose

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .cyan: return "Cyan"
        case .emerald: return "Emerald"
        case .violet: return "Violet"
        case .amber: return "Amber"
        case .rose: return "Rose"
        }
    }
}

public enum AppLanguageOption: String, Codable, CaseIterable, Identifiable, Sendable {
    case system
    case en
    case km
    case zhHans

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .system: return "System"
        case .en: return "English"
        case .km: return "ខ្មែរ"
        case .zhHans: return "简体中文"
        }
    }

    public var localeIdentifier: String? {
        switch self {
        case .system: return nil
        case .en: return "en"
        case .km: return "km"
        case .zhHans: return "zh-Hans"
        }
    }
}

public enum NodeSortOrder: String, Codable, CaseIterable, Identifiable, Sendable {
    case `default`
    case latency
    case name

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .default: return "Default"
        case .latency: return "Latency"
        case .name: return "Name"
        }
    }
}

public enum AntiDPIPreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case off
    case balanced
    case aggressive
    case custom

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .off: return "Off"
        case .balanced: return "Balanced"
        case .aggressive: return "Aggressive"
        case .custom: return "Custom"
        }
    }

    public var summary: String {
        switch self {
        case .off: return "Standard transport without packet fragmentation or UDP noise"
        case .balanced: return "Split TLS ClientHello (50-100 B) and add light UDP noise"
        case .aggressive: return "Split initial TCP packets (10-30 B) and add heavier UDP noise"
        case .custom: return "Custom TCP fragment and UDP noise parameters"
        }
    }
}

public struct AntiDPIConfig: Codable, Hashable, Sendable {
    public var preset: AntiDPIPreset
    public var fragmentEnabled: Bool
    public var fragmentPackets: String
    public var fragmentLength: String
    public var fragmentDelay: String
    public var udpNoiseEnabled: Bool
    public var udpNoiseRand: String
    public var udpNoiseDelay: String

    public init(
        preset: AntiDPIPreset = .off,
        fragmentEnabled: Bool = false,
        fragmentPackets: String = "tlshello",
        fragmentLength: String = "100-200",
        fragmentDelay: String = "1-5",
        udpNoiseEnabled: Bool = false,
        udpNoiseRand: String = "10-20",
        udpNoiseDelay: String = "10-16"
    ) {
        self.preset = preset
        self.fragmentEnabled = fragmentEnabled
        self.fragmentPackets = fragmentPackets
        self.fragmentLength = fragmentLength
        self.fragmentDelay = fragmentDelay
        self.udpNoiseEnabled = udpNoiseEnabled
        self.udpNoiseRand = udpNoiseRand
        self.udpNoiseDelay = udpNoiseDelay
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        preset = c.decodeLossyEnum(forKey: .preset, default: .off)
        fragmentEnabled = try c.decodeIfPresent(Bool.self, forKey: .fragmentEnabled) ?? false
        fragmentPackets = try c.decodeIfPresent(String.self, forKey: .fragmentPackets) ?? "tlshello"
        fragmentLength = try c.decodeIfPresent(String.self, forKey: .fragmentLength) ?? "100-200"
        fragmentDelay = try c.decodeIfPresent(String.self, forKey: .fragmentDelay) ?? "1-5"
        udpNoiseEnabled = try c.decodeIfPresent(Bool.self, forKey: .udpNoiseEnabled) ?? false
        udpNoiseRand = try c.decodeIfPresent(String.self, forKey: .udpNoiseRand) ?? "10-20"
        udpNoiseDelay = try c.decodeIfPresent(String.self, forKey: .udpNoiseDelay) ?? "10-16"
    }

    public var isActive: Bool {
        fragmentEnabled || udpNoiseEnabled
    }

    public static func preset(_ preset: AntiDPIPreset) -> AntiDPIConfig {
        switch preset {
        case .off:
            return AntiDPIConfig(
                preset: .off,
                fragmentEnabled: false,
                fragmentPackets: "tlshello",
                fragmentLength: "100-200",
                fragmentDelay: "1-5",
                udpNoiseEnabled: false,
                udpNoiseRand: "10-20",
                udpNoiseDelay: "10-16"
            )
        case .balanced:
            return AntiDPIConfig(
                preset: .balanced,
                fragmentEnabled: true,
                fragmentPackets: "tlshello",
                fragmentLength: "100-200",
                fragmentDelay: "1-5",
                udpNoiseEnabled: true,
                udpNoiseRand: "10-20",
                udpNoiseDelay: "10-16"
            )
        case .aggressive:
            return AntiDPIConfig(
                preset: .aggressive,
                fragmentEnabled: true,
                fragmentPackets: "tlshello",
                fragmentLength: "50-100",
                fragmentDelay: "1-5",
                udpNoiseEnabled: true,
                udpNoiseRand: "20-40",
                udpNoiseDelay: "10-20"
            )
        case .custom:
            return AntiDPIConfig(
                preset: .custom,
                fragmentEnabled: true,
                fragmentPackets: "tlshello",
                fragmentLength: "100-200",
                fragmentDelay: "1-5",
                udpNoiseEnabled: false,
                udpNoiseRand: "10-20",
                udpNoiseDelay: "10-16"
            )
        }
    }
}

public enum DNSPreset: String, Codable, CaseIterable, Identifiable, Sendable {
    case cloudflare
    case cloudflareMalware
    case google
    case quad9
    case adguard
    case adguardFamily
    case adguardUnfiltered
    case adguardPrivate
    case nextdns
    case controld
    case custom

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .cloudflare: return "Cloudflare (1.1.1.1)"
        case .cloudflareMalware: return "Cloudflare Malware Block (1.1.1.2)"
        case .google: return "Google DNS"
        case .quad9: return "Quad9 Security"
        case .adguard: return "AdGuard DNS (Default)"
        case .adguardFamily: return "AdGuard Family"
        case .adguardUnfiltered: return "AdGuard Unfiltered"
        case .adguardPrivate: return "AdGuard Private"
        case .nextdns: return "NextDNS"
        case .controld: return "ControlD Malware & Ads"
        case .custom: return "Custom"
        }
    }

    public var summary: String {
        switch self {
        case .cloudflare: return "Fast privacy-first DoH resolver by Cloudflare"
        case .cloudflareMalware: return "Cloudflare DoH with malware blocking (1.1.1.2)"
        case .google: return "Global high-availability DoH resolver by Google"
        case .quad9: return "Threat-blocking privacy DoH resolver by Quad9"
        case .adguard: return "AdGuard DoH blocking ads, trackers, and phishing"
        case .adguardFamily: return "AdGuard DoH with ad blocking, SafeSearch, and adult filter"
        case .adguardUnfiltered: return "AdGuard DoH without filtering (ideal for allowlists)"
        case .adguardPrivate: return "Personal Private AdGuard DNS profile over DoH"
        case .nextdns: return "Personal NextDNS profile over DoH"
        case .controld: return "ControlD free malware & ad blocking DoH (p2)"
        case .custom: return "Use custom remote and direct DNS addresses"
        }
    }

    public var isFiltering: Bool {
        switch self {
        case .adguard, .adguardFamily, .adguardPrivate, .cloudflareMalware, .quad9, .nextdns, .controld:
            return true
        case .cloudflare, .google, .adguardUnfiltered, .custom:
            return false
        }
    }

    public func remoteURL(nextDNSProfileID: String = "", adGuardProfileID: String = "") -> String? {
        switch self {
        case .cloudflare:
            return "https://cloudflare-dns.com/dns-query"
        case .cloudflareMalware:
            return "https://1.1.1.2/dns-query"
        case .google:
            return "https://dns.google/dns-query"
        case .quad9:
            return "https://dns.quad9.net/dns-query"
        case .adguard:
            return "https://dns.adguard-dns.com/dns-query"
        case .adguardFamily:
            return "https://family.adguard-dns.com/dns-query"
        case .adguardUnfiltered:
            return "https://unfiltered.adguard-dns.com/dns-query"
        case .adguardPrivate:
            let cleaned = adGuardProfileID
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
            return cleaned.isEmpty ? "https://dns.adguard-dns.com/dns-query" : "https://d.adguard-dns.com/dns-query/\(cleaned)"
        case .nextdns:
            let cleaned = nextDNSProfileID
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .filter { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
            return cleaned.isEmpty ? "https://dns.nextdns.io/dns-query" : "https://dns.nextdns.io/\(cleaned)"
        case .controld:
            return "https://freedns.controld.com/p2"
        case .custom:
            return nil
        }
    }

    public var directAddress: String {
        switch self {
        case .cloudflare, .cloudflareMalware, .google, .quad9, .adguard, .adguardFamily, .adguardUnfiltered, .adguardPrivate, .nextdns, .controld, .custom:
            return "local"
        }
    }
}

public enum ServiceRoutingAction: String, Codable, CaseIterable, Identifiable, Sendable {
    case `default`
    case proxy
    case direct
    case block

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .default: return "Default"
        case .proxy: return "Proxy"
        case .direct: return "Direct"
        case .block: return "Block"
        }
    }
}

public enum ServiceRoutingGroup: String, Codable, CaseIterable, Identifiable, Sendable {
    case ai
    case streaming
    case gaming
    case banking
    case social
    case messaging
    case apple
    case google
    case crypto

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .ai: return "AI Services"
        case .streaming: return "Streaming & Media"
        case .gaming: return "Gaming"
        case .banking: return "Banking & Finance"
        case .social: return "Social Media"
        case .messaging: return "Messaging"
        case .apple: return "Apple Services"
        case .google: return "Google Services"
        case .crypto: return "Crypto & Web3"
        }
    }

    public var iconName: String {
        switch self {
        case .ai: return "sparkles"
        case .streaming: return "play.tv.fill"
        case .gaming: return "gamecontroller.fill"
        case .banking: return "building.columns.fill"
        case .social: return "person.2.fill"
        case .messaging: return "bubble.left.and.bubble.right.fill"
        case .apple: return "apple.logo"
        case .google: return "globe"
        case .crypto: return "bitcoinsign.circle.fill"
        }
    }

    public var domains: [String] {
        switch self {
        case .ai:
            return [
                "openai.com",
                "chatgpt.com",
                "oaistatic.com",
                "oaiusercontent.com",
                "anthropic.com",
                "claude.ai",
                "gemini.google.com",
                "generativelanguage.googleapis.com",
                "perplexity.ai",
                "copilot.microsoft.com",
                "grok.com",
                "x.ai",
                "deepseek.com",
            ]
        case .streaming:
            return [
                "netflix.com",
                "nflxvideo.net",
                "nflximg.net",
                "disneyplus.com",
                "bamgrid.com",
                "hulu.com",
                "primevideo.com",
                "youtube.com",
                "googlevideo.com",
                "ytimg.com",
                "twitch.tv",
                "spotify.com",
                "scdn.co",
                "hbomax.com",
                "max.com",
            ]
        case .gaming:
            return [
                "steampowered.com",
                "steamcommunity.com",
                "steamstatic.com",
                "epicgames.com",
                "riotgames.com",
                "leagueoflegends.com",
                "playvalorant.com",
                "playstation.com",
                "playstation.net",
                "xboxlive.com",
                "nintendo.net",
                "blizzard.com",
                "battle.net",
                "roblox.com",
                "supercell.com",
            ]
        case .banking:
            return [
                "ababank.com",
                "acledabank.com.kh",
                "wingbank.com.kh",
                "canadiabank.com.kh",
                "bakong.nbc.gov.kh",
                "payway.com.kh",
                "visa.com",
                "mastercard.com",
                "paypal.com",
                "stripe.com",
                "wise.com",
                "revolut.com",
                "chase.com",
                "bankofamerica.com",
                "hsbc.com",
                "dbs.com.sg",
                "ocbc.com",
            ]
        case .social:
            return [
                "facebook.com",
                "fbcdn.net",
                "instagram.com",
                "cdninstagram.com",
                "threads.net",
                "tiktok.com",
                "tiktokcdn.com",
                "twitter.com",
                "x.com",
                "twimg.com",
                "reddit.com",
                "redd.it",
                "linkedin.com",
                "snapchat.com",
                "pinterest.com",
            ]
        case .messaging:
            return [
                "telegram.org",
                "t.me",
                "tdesktop.com",
                "whatsapp.com",
                "whatsapp.net",
                "signal.org",
                "discord.com",
                "discordapp.com",
                "discord.gg",
                "line.me",
                "viber.com",
                "messenger.com",
            ]
        case .apple:
            return [
                "apple.com",
                "icloud.com",
                "icloud-content.com",
                "mzstatic.com",
                "cdn-apple.com",
                "me.com",
                "aaplimg.com",
                "apple-cloudkit.com",
            ]
        case .google:
            return [
                "google.com",
                "googleapis.com",
                "gstatic.com",
                "googleusercontent.com",
                "gmail.com",
                "ggpht.com",
                "gvt1.com",
                "gvt2.com",
                "android.com",
            ]
        case .crypto:
            return [
                "binance.com",
                "coinbase.com",
                "kraken.com",
                "okx.com",
                "bybit.com",
                "kucoin.com",
                "coingecko.com",
                "coinmarketcap.com",
                "etherscan.io",
                "metamask.io",
            ]
        }
    }
}

public struct RemoteRuleSet: Codable, Identifiable, Hashable, Sendable {
    public var id: UUID
    public var name: String
    public var url: String
    public var action: CustomRuleAction
    public var enabled: Bool
    public var lastUpdated: Date?
    public var ruleCount: Int
    public var cachedDomains: [String]
    public var cachedCIDRs: [String]

    public init(
        id: UUID = UUID(),
        name: String,
        url: String,
        action: CustomRuleAction = .block,
        enabled: Bool = true,
        lastUpdated: Date? = nil,
        ruleCount: Int = 0,
        cachedDomains: [String] = [],
        cachedCIDRs: [String] = []
    ) {
        self.id = id
        self.name = name
        self.url = url
        self.action = action
        self.enabled = enabled
        self.lastUpdated = lastUpdated
        self.ruleCount = ruleCount
        self.cachedDomains = cachedDomains
        self.cachedCIDRs = cachedCIDRs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Rule Set"
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        action = try c.decodeIfPresent(CustomRuleAction.self, forKey: .action) ?? .block
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        lastUpdated = try c.decodeIfPresent(Date.self, forKey: .lastUpdated)
        cachedDomains = try c.decodeIfPresent([String].self, forKey: .cachedDomains) ?? []
        cachedCIDRs = try c.decodeIfPresent([String].self, forKey: .cachedCIDRs) ?? []
        ruleCount = try c.decodeIfPresent(Int.self, forKey: .ruleCount) ?? (cachedDomains.count + cachedCIDRs.count)
    }
}

public struct DailyTrafficRecord: Codable, Identifiable, Hashable, Sendable {
    public var dateKey: String
    public var uplinkBytes: Int64
    public var downlinkBytes: Int64
    public var sessionSeconds: Int

    public var id: String { dateKey }

    public var totalBytes: Int64 {
        max(0, uplinkBytes) + max(0, downlinkBytes)
    }

    public init(
        dateKey: String,
        uplinkBytes: Int64 = 0,
        downlinkBytes: Int64 = 0,
        sessionSeconds: Int = 0
    ) {
        self.dateKey = dateKey
        self.uplinkBytes = max(0, uplinkBytes)
        self.downlinkBytes = max(0, downlinkBytes)
        self.sessionSeconds = max(0, sessionSeconds)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        dateKey = try c.decode(String.self, forKey: .dateKey)
        uplinkBytes = max(0, try c.decodeIfPresent(Int64.self, forKey: .uplinkBytes) ?? 0)
        downlinkBytes = max(0, try c.decodeIfPresent(Int64.self, forKey: .downlinkBytes) ?? 0)
        sessionSeconds = max(0, try c.decodeIfPresent(Int.self, forKey: .sessionSeconds) ?? 0)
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
    public var appearanceMode: AppAppearanceMode
    public var accentTheme: AppAccentTheme

    public init(
        isConnected: Bool = false,
        statusText: String = "Disconnected",
        activeServerName: String = "Not Selected",
        activeProtocol: String = "",
        routingMode: RoutingMode = .rule,
        quotaSummary: String? = nil,
        updatedAt: Date = Date(),
        appearanceMode: AppAppearanceMode = .system,
        accentTheme: AppAccentTheme = .cyan
    ) {
        self.isConnected = isConnected
        self.statusText = statusText
        self.activeServerName = activeServerName
        self.activeProtocol = activeProtocol
        self.routingMode = routingMode
        self.quotaSummary = quotaSummary
        self.updatedAt = updatedAt
        self.appearanceMode = appearanceMode
        self.accentTheme = accentTheme
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        isConnected = try c.decodeIfPresent(Bool.self, forKey: .isConnected) ?? false
        statusText = try c.decodeIfPresent(String.self, forKey: .statusText) ?? "Disconnected"
        activeServerName = try c.decodeIfPresent(String.self, forKey: .activeServerName) ?? "Not Selected"
        activeProtocol = try c.decodeIfPresent(String.self, forKey: .activeProtocol) ?? ""
        routingMode = try c.decodeIfPresent(RoutingMode.self, forKey: .routingMode) ?? .rule
        quotaSummary = try c.decodeIfPresent(String.self, forKey: .quotaSummary)
        updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date()
        appearanceMode = try c.decodeIfPresent(AppAppearanceMode.self, forKey: .appearanceMode) ?? .system
        accentTheme = try c.decodeIfPresent(AppAccentTheme.self, forKey: .accentTheme) ?? .cyan
    }
}

public struct VPNSettings: Codable, Hashable, Sendable {
    public static let currentSchemaVersion = 2
    public static let defaultRemoteDNS = "https://dns.google/dns-query"

    public var routingMode: RoutingMode
    public var autoSelectFastest: Bool
    public var bypassLAN: Bool
    public var bypassAPNs: Bool
    public var autoVerifyIP: Bool
    public var enableIPv6: Bool
    public var killSwitchEnabled: Bool
    public var enforceRoutes: Bool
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
    public var adBlockAllowlist: [String]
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
    public var appearanceMode: AppAppearanceMode
    public var accentTheme: AppAccentTheme
    public var appLanguage: AppLanguageOption
    public var nodeSortOrder: NodeSortOrder
    public var groupNodesByCountry: Bool
    public var iCloudSyncEnabled: Bool
    public var antiDPI: AntiDPIConfig
    public var dnsPreset: DNSPreset
    public var nextDNSProfileID: String
    public var adGuardProfileID: String
    public var serviceRoutingOverrides: [String: ServiceRoutingAction]
    public var serviceRoutingNodeIDs: [String: UUID]
    public var failoverBackupNodeIDs: [UUID]
    public var remoteRuleSets: [RemoteRuleSet]
    public var lanSharingEnabled: Bool
    public var lanSharingPort: Int
    public var lanSharingUsername: String
    public var lanSharingPassword: String
    public var lanSharingAutoShutoffOnWiFiChange: Bool
    public var savedRelayPresets: [MultiHopRelayPreset]
    public var blockIPv6Leaks: Bool
    public var enforceTLS12Minimum: Bool
    public var hapticFeedbackEnabled: Bool
    public var gamingModeEnabled: Bool
    public var warpSelectiveMode: Bool
    public var hasAcceptedVPNPrivacyConsent: Bool
    public var hasCompletedOnboarding: Bool
    public var coreEnginePreference: CoreEnginePreference
    public var autoApplySettingsLive: Bool
    public var advancedSettingsMode: Bool
    public var appLockTimeout: AppLockTimeout
    public var strictTLSVerification: Bool
    public var lanSharingAutoOffMode: LANSharingAutoOffMode
    public var screenshotRedactionEnabled: Bool
    public var splitDNSDomains: [String: String]
    public var networkAutoProfiles: [NetworkAutoProfile]
    public var stealthAppIcon: String
    public var showFloatingStatusBar: Bool
    public var showExitMap: Bool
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
        enforceRoutes: Bool = false,
        tunMTU: Int = 0,
        tunStack: TUNStack = .system,
        remoteDNS: String = VPNSettings.defaultRemoteDNS,
        directDNS: String = "local",
        autoUpdateOnLaunch: Bool = true,
        onDemandEnabled: Bool = false,
        logLevel: String = "warning",
        customBypassDomains: [String] = [],
        urlTestURL: String = "https://www.gstatic.com/generate_204",
        urlTestIntervalSeconds: Int = 300,
        urlTestToleranceMs: Int = 50,
        autoFailoverEnabled: Bool = true,
        failoverThreshold: Int = 3,
        usageAlertsEnabled: Bool = true,
        liveActivityEnabled: Bool = true,
        adBlockEnabled: Bool = false,
        adBlockAllowlist: [String] = [],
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
        appearanceMode: AppAppearanceMode = .system,
        accentTheme: AppAccentTheme = .cyan,
        appLanguage: AppLanguageOption = .system,
        nodeSortOrder: NodeSortOrder = .default,
        groupNodesByCountry: Bool = false,
        iCloudSyncEnabled: Bool = false,
        antiDPI: AntiDPIConfig = AntiDPIConfig(),
        dnsPreset: DNSPreset = .cloudflare,
        nextDNSProfileID: String = "",
        adGuardProfileID: String = "",
        serviceRoutingOverrides: [String: ServiceRoutingAction] = [:],
        serviceRoutingNodeIDs: [String: UUID] = [:],
        failoverBackupNodeIDs: [UUID] = [],
        remoteRuleSets: [RemoteRuleSet] = [],
        lanSharingEnabled: Bool = false,
        lanSharingPort: Int = 10808,
        lanSharingUsername: String = "",
        lanSharingPassword: String = "",
        lanSharingAutoShutoffOnWiFiChange: Bool = true,
        savedRelayPresets: [MultiHopRelayPreset] = [],
        blockIPv6Leaks: Bool = true,
        enforceTLS12Minimum: Bool = true,
        hapticFeedbackEnabled: Bool = true,
        gamingModeEnabled: Bool = false,
        warpSelectiveMode: Bool = false,
        hasAcceptedVPNPrivacyConsent: Bool = false,
        hasCompletedOnboarding: Bool = false,
        coreEnginePreference: CoreEnginePreference = .auto,
        autoApplySettingsLive: Bool = true,
        advancedSettingsMode: Bool = false,
        appLockTimeout: AppLockTimeout = .immediate,
        strictTLSVerification: Bool = true,
        lanSharingAutoOffMode: LANSharingAutoOffMode = .onWiFiChange,
        screenshotRedactionEnabled: Bool = false,
        splitDNSDomains: [String: String] = [:],
        networkAutoProfiles: [NetworkAutoProfile] = [],
        stealthAppIcon: String = "",
        showFloatingStatusBar: Bool = true,
        showExitMap: Bool = true,
        settingsSchemaVersion: Int = VPNSettings.currentSchemaVersion
    ) {
        self.routingMode = routingMode
        self.autoSelectFastest = autoSelectFastest
        self.bypassLAN = bypassLAN
        self.bypassAPNs = bypassAPNs
        self.autoVerifyIP = autoVerifyIP
        self.enableIPv6 = enableIPv6
        self.killSwitchEnabled = killSwitchEnabled
        self.enforceRoutes = enforceRoutes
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
        self.adBlockAllowlist = adBlockAllowlist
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
        self.appearanceMode = appearanceMode
        self.accentTheme = accentTheme
        self.appLanguage = appLanguage
        self.nodeSortOrder = nodeSortOrder
        self.groupNodesByCountry = groupNodesByCountry
        self.iCloudSyncEnabled = iCloudSyncEnabled
        self.antiDPI = antiDPI
        self.dnsPreset = dnsPreset
        self.nextDNSProfileID = nextDNSProfileID
        self.adGuardProfileID = adGuardProfileID
        self.serviceRoutingOverrides = serviceRoutingOverrides
        self.serviceRoutingNodeIDs = serviceRoutingNodeIDs
        self.failoverBackupNodeIDs = failoverBackupNodeIDs
        self.remoteRuleSets = remoteRuleSets
        self.lanSharingEnabled = lanSharingEnabled
        self.lanSharingPort = lanSharingPort
        self.lanSharingUsername = lanSharingUsername
        self.lanSharingPassword = lanSharingPassword
        self.lanSharingAutoShutoffOnWiFiChange = lanSharingAutoShutoffOnWiFiChange
        self.savedRelayPresets = savedRelayPresets
        self.blockIPv6Leaks = blockIPv6Leaks
        self.enforceTLS12Minimum = enforceTLS12Minimum
        self.hapticFeedbackEnabled = hapticFeedbackEnabled
        self.gamingModeEnabled = gamingModeEnabled
        self.warpSelectiveMode = warpSelectiveMode
        self.hasAcceptedVPNPrivacyConsent = hasAcceptedVPNPrivacyConsent
        self.hasCompletedOnboarding = hasCompletedOnboarding
        self.coreEnginePreference = coreEnginePreference
        self.autoApplySettingsLive = autoApplySettingsLive
        self.advancedSettingsMode = advancedSettingsMode
        self.appLockTimeout = appLockTimeout
        self.strictTLSVerification = strictTLSVerification
        self.lanSharingAutoOffMode = lanSharingAutoOffMode
        self.screenshotRedactionEnabled = screenshotRedactionEnabled
        self.splitDNSDomains = splitDNSDomains
        self.networkAutoProfiles = networkAutoProfiles
        self.stealthAppIcon = stealthAppIcon
        self.showFloatingStatusBar = showFloatingStatusBar
        self.showExitMap = showExitMap
        self.settingsSchemaVersion = settingsSchemaVersion
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let legacy = try decoder.container(keyedBy: LegacyCodingKeys.self)
        let schemaVersion = try c.decodeIfPresent(Int.self, forKey: .settingsSchemaVersion) ?? 1

        routingMode = c.decodeLossyEnum(forKey: .routingMode, default: .rule)
        autoSelectFastest = try c.decodeIfPresent(Bool.self, forKey: .autoSelectFastest) ?? false
        bypassLAN = try c.decodeIfPresent(Bool.self, forKey: .bypassLAN) ?? true
        bypassAPNs = try c.decodeIfPresent(Bool.self, forKey: .bypassAPNs) ?? true
        autoVerifyIP = try c.decodeIfPresent(Bool.self, forKey: .autoVerifyIP) ?? true
        enableIPv6 = try c.decodeIfPresent(Bool.self, forKey: .enableIPv6) ?? false
        killSwitchEnabled = try c.decodeIfPresent(Bool.self, forKey: .killSwitchEnabled) ?? false
        enforceRoutes = try c.decodeIfPresent(Bool.self, forKey: .enforceRoutes) ?? false
        tunMTU = try c.decodeIfPresent(Int.self, forKey: .tunMTU) ?? 0
        tunStack = c.decodeLossyEnum(forKey: .tunStack, default: .system)
        var decodedRemoteDNS = try c.decodeIfPresent(String.self, forKey: .remoteDNS) ?? Self.defaultRemoteDNS
        directDNS = try c.decodeIfPresent(String.self, forKey: .directDNS) ?? "local"
        autoUpdateOnLaunch = try c.decodeIfPresent(Bool.self, forKey: .autoUpdateOnLaunch) ?? true
        onDemandEnabled = try c.decodeIfPresent(Bool.self, forKey: .onDemandEnabled) ?? false
        logLevel = try c.decodeIfPresent(String.self, forKey: .logLevel) ?? "warning"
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
        adBlockAllowlist = try c.decodeIfPresent([String].self, forKey: .adBlockAllowlist) ?? []
        blockQUIC = try c.decodeIfPresent(Bool.self, forKey: .blockQUIC) ?? true
        enableFakeIP = try c.decodeIfPresent(Bool.self, forKey: .enableFakeIP) ?? false
        enableTCPFastOpen = try c.decodeIfPresent(Bool.self, forKey: .enableTCPFastOpen) ?? false
        enableMultiplex = try c.decodeIfPresent(Bool.self, forKey: .enableMultiplex) ?? false
        regionalBypass = c.decodeLossyEnum(forKey: .regionalBypass, default: .none)
        customRules = (try? c.decodeIfPresent([LossyDecodable<CustomRoutingRule>].self, forKey: .customRules))?.compactMap(\.value) ?? []
        onDemandPolicy = c.decodeLossyEnum(forKey: .onDemandPolicy, default: .always)
        trustedWiFiSSIDs = try c.decodeIfPresent([String].self, forKey: .trustedWiFiSSIDs)
            ?? legacy.decodeIfPresent([String].self, forKey: .trustedSSIDs)
            ?? []
        captivePortalBypassEnabled = try c.decodeIfPresent(Bool.self, forKey: .captivePortalBypassEnabled) ?? true
        appLockEnabled = try c.decodeIfPresent(Bool.self, forKey: .appLockEnabled) ?? false
        lockSecretsOnly = try c.decodeIfPresent(Bool.self, forKey: .lockSecretsOnly) ?? false
        sendDeviceHWID = try c.decodeIfPresent(Bool.self, forKey: .sendDeviceHWID) ?? false
        appearanceMode = c.decodeLossyEnum(forKey: .appearanceMode, default: .system)
        accentTheme = c.decodeLossyEnum(forKey: .accentTheme, default: .cyan)
        appLanguage = c.decodeLossyEnum(forKey: .appLanguage, default: .system)
        nodeSortOrder = c.decodeLossyEnum(forKey: .nodeSortOrder, default: .default)
        groupNodesByCountry = try c.decodeIfPresent(Bool.self, forKey: .groupNodesByCountry) ?? false
        iCloudSyncEnabled = try c.decodeIfPresent(Bool.self, forKey: .iCloudSyncEnabled) ?? false
        antiDPI = try c.decodeIfPresent(AntiDPIConfig.self, forKey: .antiDPI) ?? AntiDPIConfig()
        var decodedDNSPreset: DNSPreset = c.decodeLossyEnum(forKey: .dnsPreset, default: .cloudflare)
        nextDNSProfileID = try c.decodeIfPresent(String.self, forKey: .nextDNSProfileID) ?? ""
        adGuardProfileID = try c.decodeIfPresent(String.self, forKey: .adGuardProfileID) ?? ""
        if let rawOverrides = try? c.decodeIfPresent([String: String].self, forKey: .serviceRoutingOverrides) {
            var parsed: [String: ServiceRoutingAction] = [:]
            for (k, v) in rawOverrides {
                if let action = ServiceRoutingAction(rawValue: v) {
                    parsed[k] = action
                }
            }
            serviceRoutingOverrides = parsed
        } else {
            serviceRoutingOverrides = [:]
        }
        if let rawNodeIDs = try? c.decodeIfPresent([String: String].self, forKey: .serviceRoutingNodeIDs) {
            var parsed: [String: UUID] = [:]
            for (k, v) in rawNodeIDs {
                if let uuid = UUID(uuidString: v) {
                    parsed[k] = uuid
                }
            }
            serviceRoutingNodeIDs = parsed
        } else {
            serviceRoutingNodeIDs = [:]
        }
        if let decodedBackups = (try? c.decodeIfPresent([LossyDecodable<UUID>].self, forKey: .failoverBackupNodeIDs))?.compactMap(\.value) {
            var uniqueBackups: [UUID] = []
            var seen: Set<UUID> = []
            for id in decodedBackups where seen.insert(id).inserted {
                uniqueBackups.append(id)
                if uniqueBackups.count == 2 {
                    break
                }
            }
            failoverBackupNodeIDs = uniqueBackups
        } else {
            failoverBackupNodeIDs = []
        }
        remoteRuleSets = (try? c.decodeIfPresent([LossyDecodable<RemoteRuleSet>].self, forKey: .remoteRuleSets))?.compactMap(\.value) ?? []
        lanSharingEnabled = try c.decodeIfPresent(Bool.self, forKey: .lanSharingEnabled) ?? false
        lanSharingPort = try c.decodeIfPresent(Int.self, forKey: .lanSharingPort) ?? 10808
        lanSharingUsername = try c.decodeIfPresent(String.self, forKey: .lanSharingUsername) ?? ""
        lanSharingPassword = try c.decodeIfPresent(String.self, forKey: .lanSharingPassword) ?? ""
        lanSharingAutoShutoffOnWiFiChange = try c.decodeIfPresent(Bool.self, forKey: .lanSharingAutoShutoffOnWiFiChange) ?? true
        savedRelayPresets = (try? c.decodeIfPresent([LossyDecodable<MultiHopRelayPreset>].self, forKey: .savedRelayPresets))?.compactMap(\.value) ?? []
        blockIPv6Leaks = try c.decodeIfPresent(Bool.self, forKey: .blockIPv6Leaks) ?? true
        enforceTLS12Minimum = try c.decodeIfPresent(Bool.self, forKey: .enforceTLS12Minimum) ?? true
        hapticFeedbackEnabled = try c.decodeIfPresent(Bool.self, forKey: .hapticFeedbackEnabled) ?? true
        gamingModeEnabled = try c.decodeIfPresent(Bool.self, forKey: .gamingModeEnabled) ?? false
        warpSelectiveMode = try c.decodeIfPresent(Bool.self, forKey: .warpSelectiveMode) ?? false
        hasAcceptedVPNPrivacyConsent = try c.decodeIfPresent(Bool.self, forKey: .hasAcceptedVPNPrivacyConsent) ?? false
        hasCompletedOnboarding = try c.decodeIfPresent(Bool.self, forKey: .hasCompletedOnboarding) ?? false
        coreEnginePreference = c.decodeLossyEnum(forKey: .coreEnginePreference, default: .auto)
        autoApplySettingsLive = try c.decodeIfPresent(Bool.self, forKey: .autoApplySettingsLive) ?? true
        advancedSettingsMode = try c.decodeIfPresent(Bool.self, forKey: .advancedSettingsMode) ?? false
        if let rawTimeout = try? c.decodeIfPresent(Int.self, forKey: .appLockTimeout),
           let parsedTimeout = AppLockTimeout(rawValue: rawTimeout)
        {
            appLockTimeout = parsedTimeout
        } else {
            appLockTimeout = .immediate
        }
        strictTLSVerification = try c.decodeIfPresent(Bool.self, forKey: .strictTLSVerification) ?? true
        lanSharingAutoOffMode = c.decodeLossyEnum(forKey: .lanSharingAutoOffMode, default: .onWiFiChange)
        screenshotRedactionEnabled = try c.decodeIfPresent(Bool.self, forKey: .screenshotRedactionEnabled) ?? false
        splitDNSDomains = (try? c.decodeIfPresent([String: String].self, forKey: .splitDNSDomains)) ?? [:]
        networkAutoProfiles = (try? c.decodeIfPresent([LossyDecodable<NetworkAutoProfile>].self, forKey: .networkAutoProfiles))?.compactMap(\.value) ?? []
        stealthAppIcon = try c.decodeIfPresent(String.self, forKey: .stealthAppIcon) ?? ""
        showFloatingStatusBar = try c.decodeIfPresent(Bool.self, forKey: .showFloatingStatusBar) ?? true
        showExitMap = try c.decodeIfPresent(Bool.self, forKey: .showExitMap) ?? true

        // One-time migration from legacy slow v1 defaults without overriding future intentional v2 choices.
        if schemaVersion < 2 {
            if decodedRemoteDNS.trimmingCharacters(in: .whitespacesAndNewlines) == "1.1.1.1" {
                decodedRemoteDNS = Self.defaultRemoteDNS
            }
            if decodedURLTestURL.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "http://cp.cloudflare.com/generate_204" {
                decodedURLTestURL = "https://www.gstatic.com/generate_204"
            }
        }
        let lowerDecodedRemoteDNS = decodedRemoteDNS.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lowerDecodedRemoteDNS == "tcp://8.8.8.8" || lowerDecodedRemoteDNS == "tcp://8.8.8.8:53" {
            decodedRemoteDNS = Self.defaultRemoteDNS
            if decodedDNSPreset == .custom {
                decodedDNSPreset = .google
            }
        }
        remoteDNS = decodedRemoteDNS
        urlTestURL = decodedURLTestURL
        dnsPreset = decodedDNSPreset
        settingsSchemaVersion = Self.currentSchemaVersion
    }

    /// Resolves the effective remote DNS URL while preserving explicit custom `remoteDNS` overrides.
    /// Defaults to AdGuard DoH when `adBlockEnabled == true` (unless a custom or filtering preset is selected)
    /// and never returns legacy plain TCP `tcp://8.8.8.8` or `tcp://8.8.8.8:53`.
    public var effectiveRemoteDNS: String {
        let trimmedRemote = remoteDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        let lowerRemote = trimmedRemote.lowercased()
        let isLegacyPlainTCP = lowerRemote == "tcp://8.8.8.8:53" || lowerRemote == "tcp://8.8.8.8"

        if dnsPreset == .nextdns {
            let trimmedProfile = nextDNSProfileID.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedRemote.isEmpty
                || isLegacyPlainTCP
                || trimmedRemote == Self.defaultRemoteDNS
                || lowerRemote.hasPrefix("https://dns.nextdns.io")
            {
                if let url = DNSPreset.nextdns.remoteURL(nextDNSProfileID: trimmedProfile) {
                    return url
                }
            }
        } else if dnsPreset == .adguardPrivate {
            let trimmedProfile = adGuardProfileID.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedRemote.isEmpty
                || isLegacyPlainTCP
                || trimmedRemote == Self.defaultRemoteDNS
                || lowerRemote.hasPrefix("https://d.adguard-dns.com")
            {
                if let url = DNSPreset.adguardPrivate.remoteURL(adGuardProfileID: trimmedProfile) {
                    return url
                }
            }
        } else if dnsPreset != .custom && dnsPreset != .cloudflare {
            if trimmedRemote.isEmpty || isLegacyPlainTCP || trimmedRemote == Self.defaultRemoteDNS,
               let url = dnsPreset.remoteURL(nextDNSProfileID: nextDNSProfileID, adGuardProfileID: adGuardProfileID)
            {
                return url
            }
        }

        if adBlockEnabled
            && dnsPreset != .custom
            && !dnsPreset.isFiltering
            && (trimmedRemote.isEmpty
                || isLegacyPlainTCP
                || trimmedRemote == Self.defaultRemoteDNS
                || lowerRemote == "https://cloudflare-dns.com/dns-query")
        {
            return DNSPreset.adguard.remoteURL() ?? "https://dns.adguard-dns.com/dns-query"
        }

        if trimmedRemote.isEmpty || isLegacyPlainTCP {
            return Self.defaultRemoteDNS
        }
        return trimmedRemote
    }

    public mutating func applyDNSPreset(_ preset: DNSPreset) {
        dnsPreset = preset
        if let url = preset.remoteURL(nextDNSProfileID: nextDNSProfileID, adGuardProfileID: adGuardProfileID) {
            remoteDNS = url
        }
    }

    public mutating func resetNetworkSectionDefaults() {
        let fresh = VPNSettings()
        routingMode = fresh.routingMode
        autoSelectFastest = fresh.autoSelectFastest
        bypassLAN = fresh.bypassLAN
        bypassAPNs = fresh.bypassAPNs
        autoVerifyIP = fresh.autoVerifyIP
        enableIPv6 = fresh.enableIPv6
        enforceRoutes = fresh.enforceRoutes
        tunMTU = fresh.tunMTU
        tunStack = fresh.tunStack
        logLevel = fresh.logLevel
        urlTestURL = fresh.urlTestURL
        urlTestIntervalSeconds = fresh.urlTestIntervalSeconds
        urlTestToleranceMs = fresh.urlTestToleranceMs
        autoFailoverEnabled = fresh.autoFailoverEnabled
        failoverThreshold = fresh.failoverThreshold
        enableTCPFastOpen = fresh.enableTCPFastOpen
        enableMultiplex = fresh.enableMultiplex
        gamingModeEnabled = fresh.gamingModeEnabled
        warpSelectiveMode = fresh.warpSelectiveMode
        coreEnginePreference = fresh.coreEnginePreference
    }

    public mutating func resetDNSSectionDefaults() {
        let fresh = VPNSettings()
        remoteDNS = fresh.remoteDNS
        directDNS = fresh.directDNS
        dnsPreset = fresh.dnsPreset
        nextDNSProfileID = fresh.nextDNSProfileID
        adGuardProfileID = fresh.adGuardProfileID
        enableFakeIP = fresh.enableFakeIP
        blockIPv6Leaks = fresh.blockIPv6Leaks
        splitDNSDomains = fresh.splitDNSDomains
        strictTLSVerification = fresh.strictTLSVerification
        screenshotRedactionEnabled = fresh.screenshotRedactionEnabled
        appLockTimeout = fresh.appLockTimeout
    }

    public mutating func resetAntiDPISectionDefaults() {
        let fresh = VPNSettings()
        antiDPI = fresh.antiDPI
        blockQUIC = fresh.blockQUIC
        enforceTLS12Minimum = fresh.enforceTLS12Minimum
        strictTLSVerification = fresh.strictTLSVerification
    }

    public mutating func resetSharingSectionDefaults() {
        let fresh = VPNSettings()
        lanSharingEnabled = fresh.lanSharingEnabled
        lanSharingPort = fresh.lanSharingPort
        lanSharingUsername = fresh.lanSharingUsername
        lanSharingPassword = fresh.lanSharingPassword
        lanSharingAutoShutoffOnWiFiChange = fresh.lanSharingAutoShutoffOnWiFiChange
        lanSharingAutoOffMode = fresh.lanSharingAutoOffMode
    }

    public mutating func applyScenarioPreset(_ preset: ScenarioPreset) {
        switch preset {
        case .dailyBalanced:
            routingMode = .rule
            gamingModeEnabled = false
            tunStack = .system
            tunMTU = 0
            enableMultiplex = false
            enableTCPFastOpen = false
            enableFakeIP = false
            blockQUIC = true
            antiDPI = .preset(.off)
            autoFailoverEnabled = true
            failoverThreshold = 3
            urlTestIntervalSeconds = 300
            autoVerifyIP = true
            bypassLAN = true
            bypassAPNs = true
            coreEnginePreference = .auto
        case .gamingLowPing:
            routingMode = .rule
            gamingModeEnabled = true
            tunStack = .system
            tunMTU = 1360
            enableMultiplex = false
            enableTCPFastOpen = true
            enableFakeIP = false
            blockQUIC = false
            antiDPI = .preset(.off)
            autoFailoverEnabled = true
            failoverThreshold = 3
            urlTestIntervalSeconds = 120
            autoVerifyIP = true
            bypassLAN = true
            bypassAPNs = true
        case .weak5GAntiCensorship:
            routingMode = .rule
            gamingModeEnabled = false
            tunStack = .mixed
            tunMTU = 1280
            enableMultiplex = false
            enableTCPFastOpen = true
            enableFakeIP = true
            blockQUIC = true
            antiDPI = .preset(.balanced)
            autoFailoverEnabled = true
            failoverThreshold = 2
            urlTestIntervalSeconds = 180
            autoVerifyIP = true
            bypassLAN = true
            bypassAPNs = true
        case .batterySaver:
            routingMode = .rule
            gamingModeEnabled = false
            tunStack = .system
            tunMTU = 0
            enableMultiplex = true
            enableTCPFastOpen = false
            enableFakeIP = false
            blockQUIC = true
            antiDPI = .preset(.off)
            autoFailoverEnabled = true
            failoverThreshold = 3
            urlTestIntervalSeconds = 600
            autoVerifyIP = false
            bypassLAN = true
            bypassAPNs = true
        }
    }

    public mutating func resetNetworkDefaults() {
        resetNetworkSectionDefaults()
        resetDNSSectionDefaults()
        resetAntiDPISectionDefaults()
        resetSharingSectionDefaults()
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

    /// Resolves the canonical node list for Xray config generation and outbound tag mapping:
    /// active subscription nodes, plus the first Xray-supported WARP node across all
    /// subscriptions/manual profiles when `settings.warpSelectiveMode` is enabled,
    /// plus the transitive `detourNodeID` closure.
    public var activeNodesForConfig: [VPNNode] {
        let allNodes = subscriptions.flatMap(\.nodes)
        let activeSubscription: SubscriptionProfile? = {
            guard let activeSubscriptionID else {
                return subscriptions.first
            }
            return subscriptions.first(where: { $0.id == activeSubscriptionID }) ?? subscriptions.first
        }()
        guard let sub = activeSubscription, !sub.nodes.isEmpty else {
            return allNodes
        }
        var result = sub.nodes
        var includedIDs = Set(result.map(\.id))
        let allByID = Dictionary(allNodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        if settings.warpSelectiveMode,
           !result.contains(where: { $0.isXraySupported && NodeCountryResolver.resolve(for: $0) == NodeCountryResolver.warpGroup }),
           let warpNode = allNodes.first(where: { $0.isXraySupported && NodeCountryResolver.resolve(for: $0) == NodeCountryResolver.warpGroup }),
           includedIDs.insert(warpNode.id).inserted
        {
            result.append(warpNode)
        }
        var pendingDetours = result.compactMap(\.detourNodeID)
        while let targetID = pendingDetours.popLast() {
            guard !includedIDs.contains(targetID), let targetNode = allByID[targetID] else {
                continue
            }
            includedIDs.insert(targetID)
            result.append(targetNode)
            if let chainedID = targetNode.detourNodeID {
                pendingDetours.append(chainedID)
            }
        }
        return result
    }
}

/// Compact static one-tap service preset bundles without loading monolithic `geosite.dat`.
public struct ServicePreset: Identifiable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let summary: String
    public let iconName: String
    public let action: CustomRuleAction
    public let domains: [String]
    public let allowlistDomains: [String]

    public init(
        id: String,
        title: String,
        summary: String,
        iconName: String,
        action: CustomRuleAction,
        domains: [String],
        allowlistDomains: [String] = []
    ) {
        self.id = id
        self.title = title
        self.summary = summary
        self.iconName = iconName
        self.action = action
        self.domains = domains
        self.allowlistDomains = allowlistDomains
    }

    public static let khBanking = ServicePreset(
        id: "kh-banking",
        title: "KH Banking",
        summary: "Bypass VPN & AdBlock for ABA, ACLEDA, Wing, and Canadia",
        iconName: "building.columns.fill",
        action: .direct,
        domains: [
            "ababank.com", "acledabank.com.kh", "wingbank.com.kh",
            "canadiabank.com.kh", "bakong.nbc.gov.kh", "khqr.com.kh",
        ],
        allowlistDomains: [
            "ababank.com", "acledabank.com.kh", "wingbank.com.kh",
            "canadiabank.com.kh", "bakong.nbc.gov.kh",
        ]
    )

    public static let localDelivery = ServicePreset(
        id: "local-delivery",
        title: "Local Delivery",
        summary: "Direct & allowlisted Grab, Foodpanda, NHAM24, and WOWNOW",
        iconName: "bicycle",
        action: .direct,
        domains: [
            "grab.com", "foodpanda.com.kh", "nham24.com",
            "wownow.com", "e-gets.com", "khmer24.com",
        ],
        allowlistDomains: [
            "grab.com", "foodpanda.com.kh", "nham24.com", "wownow.com",
        ]
    )

    public static let gaming = ServicePreset(
        id: "gaming",
        title: "Gaming",
        summary: "Route Steam, Epic, Riot, PSN, Xbox, and Supercell directly for low ping",
        iconName: "gamecontroller.fill",
        action: .direct,
        domains: ServiceRoutingGroup.gaming.domains
    )

    public static let aiServices = ServicePreset(
        id: "ai-services",
        title: "AI Services",
        summary: "Route OpenAI, Claude, Gemini, Perplexity, and Grok via proxy",
        iconName: "sparkles",
        action: .proxy,
        domains: ServiceRoutingGroup.ai.domains
    )

    public static let streaming = ServicePreset(
        id: "streaming",
        title: "Streaming",
        summary: "Route Netflix, YouTube, Disney+, Twitch, and Spotify via proxy",
        iconName: "play.tv.fill",
        action: .proxy,
        domains: ServiceRoutingGroup.streaming.domains
    )

    public static let allPresets: [ServicePreset] = [
        .khBanking, .localDelivery, .gaming, .aiServices, .streaming,
    ]
}

/// Shareable, versioned, SHA-256 checksummed Rule Pack export/import container.
public struct RulePackDocument: Codable, Equatable, Sendable {
    public static let currentVersion = 1

    public enum RulePackError: LocalizedError, Equatable, Sendable {
        case invalidJSON
        case unsupportedVersion(Int)
        case checksumMismatch

        public var errorDescription: String? {
            switch self {
            case .invalidJSON:
                return "Invalid XenZVPN Rule Pack format."
            case .unsupportedVersion(let version):
                return "Unsupported Rule Pack version (\(version))."
            case .checksumMismatch:
                return "Rule Pack checksum verification failed."
            }
        }
    }

    public var version: Int
    public var exportedAt: Date
    public var name: String
    public var customRules: [CustomRoutingRule]
    public var adBlockAllowlist: [String]
    public var customBypassDomains: [String]
    public var serviceRoutingOverrides: [String: ServiceRoutingAction]
    public var serviceRoutingNodeIDs: [String: UUID]
    public var sha256: String

    public init(
        version: Int = RulePackDocument.currentVersion,
        exportedAt: Date = Date(),
        name: String = "XenZVPN Rule Pack",
        customRules: [CustomRoutingRule] = [],
        adBlockAllowlist: [String] = [],
        customBypassDomains: [String] = [],
        serviceRoutingOverrides: [String: ServiceRoutingAction] = [:],
        serviceRoutingNodeIDs: [String: UUID] = [:],
        sha256: String = ""
    ) {
        self.version = version
        self.exportedAt = exportedAt
        self.name = name
        self.customRules = customRules
        self.adBlockAllowlist = adBlockAllowlist
        self.customBypassDomains = customBypassDomains
        self.serviceRoutingOverrides = serviceRoutingOverrides
        self.serviceRoutingNodeIDs = serviceRoutingNodeIDs
        self.sha256 = sha256
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decode(Int.self, forKey: .version)
        exportedAt = try c.decode(Date.self, forKey: .exportedAt)
        name = try c.decode(String.self, forKey: .name)
        customRules = try c.decode([CustomRoutingRule].self, forKey: .customRules)
        adBlockAllowlist = try c.decode([String].self, forKey: .adBlockAllowlist)
        customBypassDomains = try c.decode([String].self, forKey: .customBypassDomains)
        serviceRoutingOverrides = try c.decode([String: ServiceRoutingAction].self, forKey: .serviceRoutingOverrides)
        serviceRoutingNodeIDs = try c.decodeIfPresent([String: UUID].self, forKey: .serviceRoutingNodeIDs) ?? [:]
        sha256 = try c.decode(String.self, forKey: .sha256)
    }

    private struct LegacyChecksumPayload: Codable {
        var version: Int
        var name: String
        var customRules: [CustomRoutingRule]
        var adBlockAllowlist: [String]
        var customBypassDomains: [String]
        var serviceRoutingOverrides: [String: ServiceRoutingAction]
    }

    private struct ExtendedChecksumPayload: Codable {
        var version: Int
        var name: String
        var customRules: [CustomRoutingRule]
        var adBlockAllowlist: [String]
        var customBypassDomains: [String]
        var serviceRoutingOverrides: [String: ServiceRoutingAction]
        var serviceRoutingNodeIDs: [String: UUID]
    }

    private static func computeChecksum(for doc: RulePackDocument) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let bytes: Data
        if doc.serviceRoutingNodeIDs.isEmpty {
            let payload = LegacyChecksumPayload(
                version: doc.version,
                name: doc.name,
                customRules: doc.customRules,
                adBlockAllowlist: doc.adBlockAllowlist,
                customBypassDomains: doc.customBypassDomains,
                serviceRoutingOverrides: doc.serviceRoutingOverrides
            )
            bytes = try encoder.encode(payload)
        } else {
            let payload = ExtendedChecksumPayload(
                version: doc.version,
                name: doc.name,
                customRules: doc.customRules,
                adBlockAllowlist: doc.adBlockAllowlist,
                customBypassDomains: doc.customBypassDomains,
                serviceRoutingOverrides: doc.serviceRoutingOverrides,
                serviceRoutingNodeIDs: doc.serviceRoutingNodeIDs
            )
            bytes = try encoder.encode(payload)
        }
        return SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    public func encodeVerifiedJSON() throws -> Data {
        var copy = self
        copy.version = Self.currentVersion
        copy.sha256 = try Self.computeChecksum(for: copy)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(copy)
    }

    public static func decodeAndVerify(_ data: Data) throws -> RulePackDocument {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let doc = try? decoder.decode(RulePackDocument.self, from: data) else {
            throw RulePackError.invalidJSON
        }
        guard doc.version == currentVersion else {
            throw RulePackError.unsupportedVersion(doc.version)
        }
        let expected = try computeChecksum(for: doc)
        guard !doc.sha256.isEmpty,
              doc.sha256.lowercased() == expected.lowercased()
        else {
            throw RulePackError.checksumMismatch
        }
        return doc
    }
}

internal struct LossyDecodable<Element: Decodable>: Decodable {
    let value: Element?

    init(from decoder: Decoder) throws {
        value = try? Element(from: decoder)
    }
}

internal extension KeyedDecodingContainer {
    func decodeLossyEnum<T: RawRepresentable & Decodable>(forKey key: Key, default fallback: T) -> T where T.RawValue == String {
        if let raw = try? decodeIfPresent(String.self, forKey: key),
           let parsed = T(rawValue: raw)
        {
            return parsed
        }
        if let direct = try? decodeIfPresent(T.self, forKey: key) {
            return direct
        }
        return fallback
    }
}
