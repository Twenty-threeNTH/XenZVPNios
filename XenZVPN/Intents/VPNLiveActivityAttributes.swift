import ActivityKit
import Foundation
import XenZCore

@available(iOS 16.1, *)
public struct VPNLiveActivityAttributes: ActivityAttributes, Sendable {
    public struct ContentState: Codable, Hashable, Sendable {
        public var isConnected: Bool
        public var serverName: String
        public var protocolTag: String
        public var routingMode: String
        public var connectedSince: Date
        public var downlinkText: String
        public var uplinkText: String
        public var showLiveSpeeds: Bool
        public var accentTheme: AppAccentTheme
        public var activeCore: String

        enum CodingKeys: String, CodingKey {
            case isConnected
            case serverName
            case protocolTag
            case routingMode
            case connectedSince
            case downlinkText
            case uplinkText
            case showLiveSpeeds
            case accentTheme
            case activeCore
        }

        public init(
            isConnected: Bool,
            serverName: String,
            protocolTag: String = "",
            routingMode: String,
            connectedSince: Date = Date(),
            downlinkText: String,
            uplinkText: String,
            showLiveSpeeds: Bool = true,
            accentTheme: AppAccentTheme = .cyan,
            activeCore: String = "XRAY"
        ) {
            self.isConnected = isConnected
            self.serverName = serverName
            self.protocolTag = protocolTag
            self.routingMode = routingMode
            self.connectedSince = connectedSince
            self.downlinkText = downlinkText
            self.uplinkText = uplinkText
            self.showLiveSpeeds = showLiveSpeeds
            self.accentTheme = accentTheme
            let normalizedCore = activeCore.trimmingCharacters(in: .whitespacesAndNewlines)
            self.activeCore = normalizedCore.isEmpty ? "XRAY" : normalizedCore.uppercased()
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            isConnected = try c.decode(Bool.self, forKey: .isConnected)
            serverName = try c.decode(String.self, forKey: .serverName)
            protocolTag = try c.decodeIfPresent(String.self, forKey: .protocolTag) ?? ""
            routingMode = try c.decode(String.self, forKey: .routingMode)
            connectedSince = try c.decodeIfPresent(Date.self, forKey: .connectedSince) ?? Date()
            downlinkText = try c.decode(String.self, forKey: .downlinkText)
            uplinkText = try c.decode(String.self, forKey: .uplinkText)
            showLiveSpeeds = try c.decodeIfPresent(Bool.self, forKey: .showLiveSpeeds) ?? true
            accentTheme = try c.decodeIfPresent(AppAccentTheme.self, forKey: .accentTheme) ?? .cyan
            let decodedCore = try c.decodeIfPresent(String.self, forKey: .activeCore)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            activeCore = (decodedCore?.isEmpty == false) ? decodedCore!.uppercased() : "XRAY"
        }
    }

    public var protocolTag: String
    public var connectedSince: Date

    public init(protocolTag: String = "", connectedSince: Date = Date()) {
        self.protocolTag = protocolTag
        self.connectedSince = connectedSince
    }
}
