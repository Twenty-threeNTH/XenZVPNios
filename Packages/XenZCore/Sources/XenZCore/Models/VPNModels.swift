import Foundation

public enum VPNProtocol: String, Codable, CaseIterable, Identifiable, Sendable {
    case vless
    case vmess
    case trojan
    case shadowsocks
    case hysteria2
    case wireguard

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .vless: return "VLESS"
        case .vmess: return "VMess"
        case .trojan: return "Trojan"
        case .shadowsocks: return "Shadowsocks"
        case .hysteria2: return "Hysteria2"
        case .wireguard: return "WireGuard"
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
        }
    }
}

public enum VPNTransportType: String, Codable, CaseIterable, Sendable {
    case tcp
    case ws
    case grpc
    case http
    case httpupgrade
}

public struct VPNTransportConfig: Codable, Hashable, Sendable {
    public var type: VPNTransportType
    public var path: String?
    public var host: String?
    public var serviceName: String?
    public var headers: [String: String]?
    public var maxEarlyData: Int?
    public var earlyDataHeaderName: String?

    public init(
        type: VPNTransportType = .tcp,
        path: String? = nil,
        host: String? = nil,
        serviceName: String? = nil,
        headers: [String: String]? = nil,
        maxEarlyData: Int? = nil,
        earlyDataHeaderName: String? = nil
    ) {
        self.type = type
        self.path = path
        self.host = host
        self.serviceName = serviceName
        self.headers = headers
        self.maxEarlyData = maxEarlyData
        self.earlyDataHeaderName = earlyDataHeaderName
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

    public init(
        enabled: Bool = false,
        serverName: String? = nil,
        insecure: Bool = false,
        alpn: [String] = [],
        fingerprint: String? = nil,
        realityPublicKey: String? = nil,
        realityShortId: String? = nil
    ) {
        self.enabled = enabled
        self.serverName = serverName
        self.insecure = insecure
        self.alpn = alpn
        self.fingerprint = fingerprint
        self.realityPublicKey = realityPublicKey
        self.realityShortId = realityShortId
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

    public var singBoxCompatibilityWarning: String? {
        guard let originalURI, !originalURI.isEmpty else { return nil }
        let trimmed = originalURI.trimmingCharacters(in: .whitespacesAndNewlines)
        let basePart = trimmed.split(separator: "#", maxSplits: 1).first.map(String.init) ?? trimmed
        guard let components = URLComponents(string: basePart)
            ?? URLComponents(string: basePart.replacingOccurrences(of: " ", with: "%20")),
              let items = components.queryItems
        else {
            return nil
        }

        var params: [String: String] = [:]
        for item in items {
            params[item.name.lowercased()] = item.value ?? ""
        }

        if let transportType = params["type"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           ["xhttp", "splithttp", "kcp", "mkcp"].contains(transportType)
        {
            return "Uses '\(transportType)' transport (Xray-core only). sing-box supports TCP, WebSocket, gRPC, HTTP, and HTTPUpgrade."
        }

        if `protocol` == .vless,
           let encryption = params["encryption"]?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !encryption.isEmpty,
           encryption != "none"
        {
            return "Uses Xray VLESS Encryption (encryption != none), which is not supported by sing-box."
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
        let formatter = ByteCountFormatter()
        formatter.countStyle = .binary
        formatter.allowedUnits = [.useBytes, .useKB, .useMB, .useGB, .useTB]
        return formatter.string(fromByteCount: max(0, bytes))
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
    public var rawSingBoxConfig: String?
    public var useRawConfig: Bool
    public var webPageURL: String?
    public var supportURL: String?
    public var lastError: String?

    public init(
        id: UUID = UUID(),
        name: String,
        url: String? = nil,
        autoUpdateIntervalHours: Int? = 24,
        lastUpdated: Date? = Date(),
        userInfo: SubscriptionUserInfo? = nil,
        nodes: [VPNNode] = [],
        rawSingBoxConfig: String? = nil,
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
        self.rawSingBoxConfig = rawSingBoxConfig
        self.useRawConfig = useRawConfig
        self.webPageURL = webPageURL
        self.supportURL = supportURL
        self.lastError = lastError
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

public struct VPNSettings: Codable, Hashable, Sendable {
    public var routingMode: RoutingMode
    public var autoSelectFastest: Bool
    public var bypassLAN: Bool
    public var enableIPv6: Bool
    public var killSwitchEnabled: Bool
    public var tunMTU: Int
    public var tunStack: TUNStack
    public var remoteDNS: String
    public var directDNS: String
    public var autoUpdateOnLaunch: Bool
    public var onDemandEnabled: Bool
    public var onDemandWiFi: Bool = true
    public var onDemandCellular: Bool = true
    public var trustedSSIDs: [String] = []
    public var logLevel: String
    public var customBypassDomains: [String]
    public var urlTestURL: String
    public var blockQUIC: Bool
    public var enableFakeIP: Bool
    public var enableTCPFastOpen: Bool
    public var enableMultiplex: Bool
    public var blockAds: Bool
    public var directRules: [String]
    public var proxyRules: [String]
    public var blockRules: [String]

    public init(
        routingMode: RoutingMode = .rule,
        autoSelectFastest: Bool = false,
        bypassLAN: Bool = true,
        enableIPv6: Bool = false,
        killSwitchEnabled: Bool = false,
        tunMTU: Int = 1400,
        tunStack: TUNStack = .mixed,
        remoteDNS: String = "1.1.1.1",
        directDNS: String = "local",
        autoUpdateOnLaunch: Bool = true,
        onDemandEnabled: Bool = false,
        logLevel: String = "info",
        customBypassDomains: [String] = [],
        urlTestURL: String = "https://www.gstatic.com/generate_204",
        blockQUIC: Bool = true,
        enableFakeIP: Bool = false,
        enableTCPFastOpen: Bool = false,
        enableMultiplex: Bool = false,
        blockAds: Bool = false,
        directRules: [String] = [],
        proxyRules: [String] = [],
        blockRules: [String] = []
    ) {
        self.routingMode = routingMode
        self.autoSelectFastest = autoSelectFastest
        self.bypassLAN = bypassLAN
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
        self.blockQUIC = blockQUIC
        self.enableFakeIP = enableFakeIP
        self.enableTCPFastOpen = enableTCPFastOpen
        self.enableMultiplex = enableMultiplex
        self.blockAds = blockAds
        self.directRules = directRules
        self.proxyRules = proxyRules
        self.blockRules = blockRules
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        routingMode = try c.decodeIfPresent(RoutingMode.self, forKey: .routingMode) ?? .rule
        autoSelectFastest = try c.decodeIfPresent(Bool.self, forKey: .autoSelectFastest) ?? false
        bypassLAN = try c.decodeIfPresent(Bool.self, forKey: .bypassLAN) ?? true
        enableIPv6 = try c.decodeIfPresent(Bool.self, forKey: .enableIPv6) ?? false
        killSwitchEnabled = try c.decodeIfPresent(Bool.self, forKey: .killSwitchEnabled) ?? false
        tunMTU = try c.decodeIfPresent(Int.self, forKey: .tunMTU) ?? 1400
        tunStack = try c.decodeIfPresent(TUNStack.self, forKey: .tunStack) ?? .mixed
        remoteDNS = try c.decodeIfPresent(String.self, forKey: .remoteDNS) ?? "1.1.1.1"
        directDNS = try c.decodeIfPresent(String.self, forKey: .directDNS) ?? "local"
        autoUpdateOnLaunch = try c.decodeIfPresent(Bool.self, forKey: .autoUpdateOnLaunch) ?? true
        onDemandEnabled = try c.decodeIfPresent(Bool.self, forKey: .onDemandEnabled) ?? false
        onDemandWiFi = try c.decodeIfPresent(Bool.self, forKey: .onDemandWiFi) ?? true
        onDemandCellular = try c.decodeIfPresent(Bool.self, forKey: .onDemandCellular) ?? true
        trustedSSIDs = try c.decodeIfPresent([String].self, forKey: .trustedSSIDs) ?? []
        logLevel = try c.decodeIfPresent(String.self, forKey: .logLevel) ?? "info"
        customBypassDomains = try c.decodeIfPresent([String].self, forKey: .customBypassDomains) ?? []
        urlTestURL = try c.decodeIfPresent(String.self, forKey: .urlTestURL) ?? "https://www.gstatic.com/generate_204"
        blockQUIC = try c.decodeIfPresent(Bool.self, forKey: .blockQUIC) ?? true
        enableFakeIP = try c.decodeIfPresent(Bool.self, forKey: .enableFakeIP) ?? false
        enableTCPFastOpen = try c.decodeIfPresent(Bool.self, forKey: .enableTCPFastOpen) ?? false
        enableMultiplex = try c.decodeIfPresent(Bool.self, forKey: .enableMultiplex) ?? false
        blockAds = try c.decodeIfPresent(Bool.self, forKey: .blockAds) ?? false
        directRules = try c.decodeIfPresent([String].self, forKey: .directRules) ?? []
        proxyRules = try c.decodeIfPresent([String].self, forKey: .proxyRules) ?? []
        blockRules = try c.decodeIfPresent([String].self, forKey: .blockRules) ?? []
    }
}

public enum SubscriptionFormat: String, Codable, Sendable {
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

    public init(
        title: String? = nil,
        userInfo: SubscriptionUserInfo? = nil,
        updateIntervalHours: Int? = nil,
        webPageURL: String? = nil,
        supportURL: String? = nil
    ) {
        self.title = title
        self.userInfo = userInfo
        self.updateIntervalHours = updateIntervalHours
        self.webPageURL = webPageURL
        self.supportURL = supportURL
    }
}

public struct ImportResult: Sendable {
    public var format: SubscriptionFormat
    public var nodes: [VPNNode]
    public var rawSingBoxConfig: String?

    public init(format: SubscriptionFormat, nodes: [VPNNode], rawSingBoxConfig: String? = nil) {
        self.format = format
        self.nodes = nodes
        self.rawSingBoxConfig = rawSingBoxConfig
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
