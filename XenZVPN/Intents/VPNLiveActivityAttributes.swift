import ActivityKit
import Foundation

@available(iOS 16.1, *)
public struct VPNLiveActivityAttributes: ActivityAttributes {
    public struct ContentState: Codable, Hashable {
        public var isConnected: Bool
        public var serverName: String
        public var routingMode: String
        public var downlinkText: String
        public var uplinkText: String

        public init(
            isConnected: Bool,
            serverName: String,
            routingMode: String,
            downlinkText: String,
            uplinkText: String
        ) {
            self.isConnected = isConnected
            self.serverName = serverName
            self.routingMode = routingMode
            self.downlinkText = downlinkText
            self.uplinkText = uplinkText
        }
    }

    public var protocolTag: String
    public var connectedSince: Date

    public init(protocolTag: String, connectedSince: Date) {
        self.protocolTag = protocolTag
        self.connectedSince = connectedSince
    }
}
