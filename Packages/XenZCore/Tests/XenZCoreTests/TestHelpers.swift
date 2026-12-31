import Foundation
import XCTest
@testable import XenZCore

internal func parseJSONObject(
    _ jsonString: String,
    file: StaticString = #filePath,
    line: UInt = #line
) throws -> [String: Any] {
    let data = Data(jsonString.utf8)
    return try XCTUnwrap(
        JSONSerialization.jsonObject(with: data) as? [String: Any],
        "Expected top-level JSON dictionary",
        file: file,
        line: line
    )
}

internal func findOutbound(
    in root: [String: Any],
    tag: String,
    file: StaticString = #filePath,
    line: UInt = #line
) throws -> [String: Any] {
    let outbounds = try XCTUnwrap(
        root["outbounds"] as? [[String: Any]],
        "Expected outbounds array",
        file: file,
        line: line
    )
    return try XCTUnwrap(
        outbounds.first(where: { $0["tag"] as? String == tag }),
        "Expected outbound with tag '\(tag)'",
        file: file,
        line: line
    )
}

internal func findRoutingRule(
    in root: [String: Any],
    ruleTag: String
) -> [String: Any]? {
    let rules = (root["routing"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
    return rules.first(where: { $0["ruleTag"] as? String == ruleTag })
}

internal func findDNSServer(
    in root: [String: Any],
    tag: String
) -> [String: Any]? {
    let servers = (root["dns"] as? [String: Any])?["servers"] as? [[String: Any]] ?? []
    return servers.first(where: { $0["tag"] as? String == tag })
}

internal func makeSampleVLESSNode(
    id: UUID = UUID(),
    name: String = "Test-VLESS",
    server: String = "edge.example.com",
    port: Int = 443,
    uuid: String = "11111111-2222-3333-4444-555555555555",
    transport: VPNTransportConfig? = nil,
    tls: VPNTLSConfig? = VPNTLSConfig(enabled: true, serverName: "edge.example.com")
) -> VPNNode {
    VPNNode(
        id: id,
        name: name,
        protocol: .vless,
        server: server,
        port: port,
        uuid: uuid,
        transport: transport,
        tls: tls
    )
}
