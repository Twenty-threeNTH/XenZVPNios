import Foundation

/// Wire envelope passed from the host app to `NEPacketTunnelProvider` so the tunnel
/// extension knows whether to boot Xray-core, sing-box, or Xray-core + lazy sing-box sidecar.
public struct DualCoreTunnelEnvelope: Codable, Sendable {
    public static let formatMarker = "xenzvpn.dualcore.v1"

    public let format: String
    public let primaryCore: ActiveCoreEngine
    public let primaryConfig: String
    public let sidecarConfig: String?
    public let sidecarBridgeOutbounds: [String: String] // bridgeTag -> nodeName
    public let allowSidecar: Bool
    public let fallbackNonGeoConfig: String?
    public let effectiveCoreBadge: ActiveCoreEngine

    public init(
        format: String = DualCoreTunnelEnvelope.formatMarker,
        primaryCore: ActiveCoreEngine,
        primaryConfig: String,
        sidecarConfig: String? = nil,
        sidecarBridgeOutbounds: [String: String] = [:],
        allowSidecar: Bool = false,
        fallbackNonGeoConfig: String? = nil,
        effectiveCoreBadge: ActiveCoreEngine
    ) {
        self.format = format
        self.primaryCore = primaryCore
        self.primaryConfig = primaryConfig
        self.sidecarConfig = sidecarConfig
        self.sidecarBridgeOutbounds = sidecarBridgeOutbounds
        self.allowSidecar = allowSidecar
        self.fallbackNonGeoConfig = fallbackNonGeoConfig
        self.effectiveCoreBadge = effectiveCoreBadge
    }
}

/// Output of `DualCorePlanner.buildPlan(...)` describing the resolved primary core,
/// optional headless sidecar config, bridge outbound mapping, and non-geo fallback config.
public struct DualCorePlan: Codable, Sendable {
    public let primaryCore: ActiveCoreEngine
    public let primaryConfigJSON: String
    public let sidecarConfigJSON: String?
    public let sidecarBridgeOutbounds: [String: String]
    public let usesSidecar: Bool
    public let effectiveCoreBadge: ActiveCoreEngine
    public let fallbackNonGeoConfigJSON: String?

    public init(
        primaryCore: ActiveCoreEngine,
        primaryConfigJSON: String,
        sidecarConfigJSON: String? = nil,
        sidecarBridgeOutbounds: [String: String] = [:],
        usesSidecar: Bool = false,
        effectiveCoreBadge: ActiveCoreEngine,
        fallbackNonGeoConfigJSON: String? = nil
    ) {
        self.primaryCore = primaryCore
        self.primaryConfigJSON = primaryConfigJSON
        self.sidecarConfigJSON = sidecarConfigJSON
        self.sidecarBridgeOutbounds = sidecarBridgeOutbounds
        self.usesSidecar = usesSidecar
        self.effectiveCoreBadge = effectiveCoreBadge
        self.fallbackNonGeoConfigJSON = fallbackNonGeoConfigJSON
    }

    public func encodedEnvelopeJSON(allowSidecar: Bool) throws -> String {
        let effectiveAllow = allowSidecar && usesSidecar && sidecarConfigJSON != nil
        let envelope = DualCoreTunnelEnvelope(
            format: DualCoreTunnelEnvelope.formatMarker,
            primaryCore: primaryCore,
            primaryConfig: primaryConfigJSON,
            sidecarConfig: effectiveAllow ? sidecarConfigJSON : nil,
            sidecarBridgeOutbounds: effectiveAllow ? sidecarBridgeOutbounds : [:],
            allowSidecar: effectiveAllow,
            fallbackNonGeoConfig: fallbackNonGeoConfigJSON,
            effectiveCoreBadge: effectiveAllow ? effectiveCoreBadge : primaryCore
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(envelope)
        guard let json = String(data: data, encoding: .utf8) else {
            throw SingBoxConfigGenerator.GeneratorError.serializationFailed
        }
        return json
    }
}

/// Plans Xray-core v26.12.22 vs sing-box 1.14.13 execution topology:
/// - Standard iOS (50 MiB, `highMemoryProfile == false`): strict single active core (never spawns sidecar).
/// - Gaming Mode UDP Bypass: when active node resolves to `.singbox`, runs sing-box directly on `utun`.
/// - TrollStore (192 MiB) / macOS (`highMemoryProfile == true`): lazy sidecar dual-core ONLY when
///   active Policy Groups (`serviceRoutingNodeIDs`) or Multi-Hop chains (`detourNodeID`) mix Xray + sing-box.
public enum DualCorePlanner: Sendable {
    public static let sidecarBridgeTagPrefix = "__xenz_sidecar_"

    public static func buildPlan(
        nodes: [VPNNode],
        activeNodeID: UUID?,
        activeSubscription: SubscriptionProfile? = nil,
        settings: VPNSettings,
        geoAssets: XrayConfigGenerator.GeoAssetAvailability = .none,
        networkHasIPv4: Bool = true,
        highMemoryProfile: Bool = false,
        quarantinedNodeIDs: Set<UUID> = [],
        preResolvedHosts: [String: [String]] = [:]
    ) throws -> DualCorePlan {
        // 1. Honor raw subscription config when explicitly enabled.
        if activeSubscription?.useRawConfig == true,
           let rawConfig = activeSubscription?.rawXrayConfig?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawConfig.isEmpty
        {
            if isRawSingBoxConfig(rawConfig) {
                return DualCorePlan(
                    primaryCore: .singbox,
                    primaryConfigJSON: rawConfig,
                    sidecarConfigJSON: nil,
                    sidecarBridgeOutbounds: [:],
                    usesSidecar: false,
                    effectiveCoreBadge: .singbox,
                    fallbackNonGeoConfigJSON: nil
                )
            }

            let normalized = try XrayConfigGenerator.normalizeRawXrayConfig(
                rawConfig,
                settings: settings,
                preResolvedHosts: preResolvedHosts,
                geoAssets: geoAssets,
                networkHasIPv4: networkHasIPv4,
                highMemoryProfile: highMemoryProfile
            )
            let fallback: String?
            if geoAssets.hasGeoIP || geoAssets.hasGeoSite {
                fallback = try XrayConfigGenerator.normalizeRawXrayConfig(
                    rawConfig,
                    settings: settings,
                    preResolvedHosts: preResolvedHosts,
                    geoAssets: .none,
                    networkHasIPv4: networkHasIPv4,
                    highMemoryProfile: highMemoryProfile
                )
            } else {
                fallback = nil
            }
            return DualCorePlan(
                primaryCore: .xray,
                primaryConfigJSON: normalized,
                sidecarConfigJSON: nil,
                sidecarBridgeOutbounds: [:],
                usesSidecar: false,
                effectiveCoreBadge: .xray,
                fallbackNonGeoConfigJSON: fallback
            )
        }

        guard !nodes.isEmpty else {
            throw XrayConfigGenerator.GeneratorError.noNodes
        }

        let nodesByID = Dictionary(nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let activeNode = activeNodeID.flatMap { nodesByID[$0] } ?? nodes[0]
        let resolveCore: (VPNNode) -> ActiveCoreEngine = { node in
            node.resolvedCore(
                preference: settings.coreEnginePreference,
                antiDPI: settings.antiDPI,
                gamingMode: settings.gamingModeEnabled
            )
        }
        let activeCore = resolveCore(activeNode)

        // 2. Gaming Mode UDP Bypass: run sing-box directly on utun with zero sidecar overhead.
        if settings.gamingModeEnabled && activeCore == .singbox {
            let singBoxJSON = try SingBoxConfigGenerator.generate(
                nodes: nodes,
                activeNodeID: activeNode.id,
                settings: settings,
                preResolvedHosts: preResolvedHosts,
                networkHasIPv4: networkHasIPv4,
                highMemoryProfile: highMemoryProfile,
                quarantinedNodeIDs: quarantinedNodeIDs
            )
            return DualCorePlan(
                primaryCore: .singbox,
                primaryConfigJSON: singBoxJSON,
                sidecarConfigJSON: nil,
                sidecarBridgeOutbounds: [:],
                usesSidecar: false,
                effectiveCoreBadge: .singbox,
                fallbackNonGeoConfigJSON: nil
            )
        }

        // 3. Standard iOS (50 MiB): strict single active core — NEVER spawn a sidecar.
        if !highMemoryProfile {
            return try buildSingleCorePlan(
                nodes: nodes,
                activeNode: activeNode,
                activeCore: activeCore,
                settings: settings,
                geoAssets: geoAssets,
                networkHasIPv4: networkHasIPv4,
                highMemoryProfile: false,
                quarantinedNodeIDs: quarantinedNodeIDs,
                preResolvedHosts: preResolvedHosts
            )
        }

        // 4. High-memory profile (TrollStore 192 MiB / macOS): check if Policy Groups or Multi-Hop mix cores.
        let hasAnyXrayNode = nodes.contains(where: \.isXraySupported)
        let activeRequiresSidecarMix = (activeCore == .xray)
            ? detectXrayPrimarySidecarRequirements(
                nodes: nodes,
                nodesByID: nodesByID,
                activeNode: activeNode,
                settings: settings,
                resolveCore: resolveCore
            )
            : nil

        if let requirements = activeRequiresSidecarMix,
           !requirements.sidecarNodeIDs.isEmpty
        {
            return try buildDualCorePlan(
                nodes: nodes,
                nodesByID: nodesByID,
                activeNode: activeNode,
                xrayPrimaryActiveID: activeNode.id,
                rewritePrimaryProxyToBridgeID: nil,
                requirements: requirements,
                settings: settings,
                geoAssets: geoAssets,
                networkHasIPv4: networkHasIPv4,
                highMemoryProfile: true,
                quarantinedNodeIDs: quarantinedNodeIDs,
                preResolvedHosts: preResolvedHosts
            )
        }

        // If active node resolves to sing-box (non-gaming), check if an active policy group pins an Xray node.
        if activeCore == .singbox,
           hasAnyXrayNode,
           settings.routingMode == .rule
        {
            let pinnedXrayNodeID = ServiceRoutingGroup.allCases.compactMap { group -> UUID? in
                let overrideAction = settings.serviceRoutingOverrides[group.rawValue]
                guard overrideAction != .direct && overrideAction != .block,
                      let pinnedID = settings.serviceRoutingNodeIDs[group.rawValue],
                      let pinnedNode = nodesByID[pinnedID],
                      pinnedNode.isXraySupported,
                      resolveCore(pinnedNode) == .xray
                else {
                    return nil
                }
                return pinnedID
            }.first

            if let pinnedXrayNodeID,
               let pinnedXrayNode = nodesByID[pinnedXrayNodeID],
               activeNode.detourNodeID == nil || (activeNode.detourNodeID.flatMap { nodesByID[$0] }.map { resolveCore($0) == .singbox } ?? true)
            {
                var requirements = SidecarRequirements()
                collectSidecarClosure(startingAt: activeNode.id, nodesByID: nodesByID, resolveCore: resolveCore, into: &requirements)
                for group in ServiceRoutingGroup.allCases {
                    let overrideAction = settings.serviceRoutingOverrides[group.rawValue]
                    guard overrideAction != .direct && overrideAction != .block,
                          let targetID = settings.serviceRoutingNodeIDs[group.rawValue],
                          let targetNode = nodesByID[targetID],
                          resolveCore(targetNode) == .singbox
                    else {
                        continue
                    }
                    collectSidecarClosure(startingAt: targetID, nodesByID: nodesByID, resolveCore: resolveCore, into: &requirements)
                    requirements.servicePins[group.rawValue] = targetID
                }
                // Include any sing-box detour targets of Xray nodes used by policy groups.
                for node in nodes where node.isXraySupported && resolveCore(node) == .xray {
                    if let detourID = node.detourNodeID,
                       detourID != node.id,
                       let detourNode = nodesByID[detourID],
                       resolveCore(detourNode) == .singbox,
                       !XrayConfigGenerator.wouldCreateDetourCycle(nodeID: node.id, proposedDetourID: detourID, in: nodes)
                    {
                        collectSidecarClosure(startingAt: detourID, nodesByID: nodesByID, resolveCore: resolveCore, into: &requirements)
                        requirements.xrayDetourTargets[node.id] = detourID
                    }
                }
                if !requirements.sidecarNodeIDs.isEmpty {
                    return try buildDualCorePlan(
                        nodes: nodes,
                        nodesByID: nodesByID,
                        activeNode: pinnedXrayNode,
                        xrayPrimaryActiveID: pinnedXrayNode.id,
                        rewritePrimaryProxyToBridgeID: activeNode.id,
                        requirements: requirements,
                        settings: settings,
                        geoAssets: geoAssets,
                        networkHasIPv4: networkHasIPv4,
                        highMemoryProfile: true,
                        quarantinedNodeIDs: quarantinedNodeIDs,
                        preResolvedHosts: preResolvedHosts
                    )
                }
            }
        }

        // Single-core fast path when no mixed-core policy group or multi-hop chain is active.
        return try buildSingleCorePlan(
            nodes: nodes,
            activeNode: activeNode,
            activeCore: activeCore,
            settings: settings,
            geoAssets: geoAssets,
            networkHasIPv4: networkHasIPv4,
            highMemoryProfile: true,
            quarantinedNodeIDs: quarantinedNodeIDs,
            preResolvedHosts: preResolvedHosts
        )
    }

    // MARK: - Single-Core & Dual-Core Builders

    private static func buildSingleCorePlan(
        nodes: [VPNNode],
        activeNode: VPNNode,
        activeCore: ActiveCoreEngine,
        settings: VPNSettings,
        geoAssets: XrayConfigGenerator.GeoAssetAvailability,
        networkHasIPv4: Bool,
        highMemoryProfile: Bool,
        quarantinedNodeIDs: Set<UUID>,
        preResolvedHosts: [String: [String]]
    ) throws -> DualCorePlan {
        let useSingBox = (activeCore == .singbox) || !nodes.contains(where: \.isXraySupported)
        if useSingBox {
            let singBoxJSON = try SingBoxConfigGenerator.generate(
                nodes: nodes,
                activeNodeID: activeNode.id,
                settings: settings,
                preResolvedHosts: preResolvedHosts,
                networkHasIPv4: networkHasIPv4,
                highMemoryProfile: highMemoryProfile,
                quarantinedNodeIDs: quarantinedNodeIDs
            )
            return DualCorePlan(
                primaryCore: .singbox,
                primaryConfigJSON: singBoxJSON,
                sidecarConfigJSON: nil,
                sidecarBridgeOutbounds: [:],
                usesSidecar: false,
                effectiveCoreBadge: .singbox,
                fallbackNonGeoConfigJSON: nil
            )
        }

        let xrayJSON = try XrayConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: activeNode.id,
            settings: settings,
            preResolvedHosts: preResolvedHosts,
            geoAssets: geoAssets,
            networkHasIPv4: networkHasIPv4,
            highMemoryProfile: highMemoryProfile,
            quarantinedNodeIDs: quarantinedNodeIDs
        )
        let fallback: String?
        if geoAssets.hasGeoIP || geoAssets.hasGeoSite {
            fallback = try XrayConfigGenerator.generateNonGeoFallbackConfig(
                nodes: nodes,
                activeNodeID: activeNode.id,
                settings: settings,
                preResolvedHosts: preResolvedHosts,
                networkHasIPv4: networkHasIPv4,
                highMemoryProfile: highMemoryProfile,
                quarantinedNodeIDs: quarantinedNodeIDs
            )
        } else {
            fallback = nil
        }
        return DualCorePlan(
            primaryCore: .xray,
            primaryConfigJSON: xrayJSON,
            sidecarConfigJSON: nil,
            sidecarBridgeOutbounds: [:],
            usesSidecar: false,
            effectiveCoreBadge: .xray,
            fallbackNonGeoConfigJSON: fallback
        )
    }

    private struct SidecarRequirements {
        var sidecarNodeIDs: [UUID] = []
        var seenIDs: Set<UUID> = []
        var servicePins: [String: UUID] = [:] // serviceGroup.rawValue -> sidecarNodeID
        var xrayDetourTargets: [UUID: UUID] = [:] // xrayNodeID -> sidecarNodeID
    }

    private static func detectXrayPrimarySidecarRequirements(
        nodes: [VPNNode],
        nodesByID: [UUID: VPNNode],
        activeNode: VPNNode,
        settings: VPNSettings,
        resolveCore: (VPNNode) -> ActiveCoreEngine
    ) -> SidecarRequirements {
        var req = SidecarRequirements()

        // Policy group pins targeting sing-box nodes (Rule mode only).
        if settings.routingMode == .rule {
            for group in ServiceRoutingGroup.allCases {
                let overrideAction = settings.serviceRoutingOverrides[group.rawValue]
                guard overrideAction != .direct && overrideAction != .block,
                      let targetID = settings.serviceRoutingNodeIDs[group.rawValue],
                      let targetNode = nodesByID[targetID],
                      resolveCore(targetNode) == .singbox
                else {
                    continue
                }
                collectSidecarClosure(startingAt: targetID, nodesByID: nodesByID, resolveCore: resolveCore, into: &req)
                req.servicePins[group.rawValue] = targetID
            }
        }

        // Multi-hop detour chains where an Xray node detours through a sing-box entry node.
        let xrayCandidates: [VPNNode] = [activeNode] + nodes.filter { $0.id != activeNode.id && $0.isXraySupported && resolveCore($0) == .xray }
        for node in xrayCandidates {
            guard node.isXraySupported,
                  let detourID = node.detourNodeID,
                  detourID != node.id,
                  let detourNode = nodesByID[detourID],
                  resolveCore(detourNode) == .singbox,
                  !XrayConfigGenerator.wouldCreateDetourCycle(nodeID: node.id, proposedDetourID: detourID, in: nodes)
            else {
                continue
            }
            collectSidecarClosure(startingAt: detourID, nodesByID: nodesByID, resolveCore: resolveCore, into: &req)
            req.xrayDetourTargets[node.id] = detourID
        }

        return req
    }

    private static func collectSidecarClosure(
        startingAt nodeID: UUID,
        nodesByID: [UUID: VPNNode],
        resolveCore: (VPNNode) -> ActiveCoreEngine,
        into req: inout SidecarRequirements
    ) {
        var cursor: UUID? = nodeID
        var visitedLocal: Set<UUID> = []
        while let currentID = cursor, visitedLocal.insert(currentID).inserted, let node = nodesByID[currentID] {
            guard resolveCore(node) == .singbox else {
                break
            }
            if req.seenIDs.insert(currentID).inserted {
                req.sidecarNodeIDs.append(currentID)
            }
            if let nextID = node.detourNodeID, nextID != currentID, nodesByID[nextID] != nil {
                cursor = nextID
            } else {
                cursor = nil
            }
        }
    }

    private static func buildDualCorePlan(
        nodes: [VPNNode],
        nodesByID: [UUID: VPNNode],
        activeNode: VPNNode,
        xrayPrimaryActiveID: UUID,
        rewritePrimaryProxyToBridgeID: UUID?,
        requirements: SidecarRequirements,
        settings: VPNSettings,
        geoAssets: XrayConfigGenerator.GeoAssetAvailability,
        networkHasIPv4: Bool,
        highMemoryProfile: Bool,
        quarantinedNodeIDs: Set<UUID>,
        preResolvedHosts: [String: [String]]
    ) throws -> DualCorePlan {
        let sidecarNodes = requirements.sidecarNodeIDs.compactMap { nodesByID[$0] }
        guard !sidecarNodes.isEmpty else {
            return try buildSingleCorePlan(
                nodes: nodes,
                activeNode: activeNode,
                activeCore: .xray,
                settings: settings,
                geoAssets: geoAssets,
                networkHasIPv4: networkHasIPv4,
                highMemoryProfile: highMemoryProfile,
                quarantinedNodeIDs: quarantinedNodeIDs,
                preResolvedHosts: preResolvedHosts
            )
        }

        let sidecarConfigJSON = try SingBoxConfigGenerator.generateSidecarConfig(
            nodes: sidecarNodes,
            settings: settings
        )
        let sidecarTagsByID = SingBoxConfigGenerator.outboundTagMap(for: sidecarNodes)

        // Emit flat Xray-core v26.12.22 SOCKS5 placeholder outbounds (no legacy `servers` or `users` arrays).
        var bridgeTagsByNodeID: [UUID: String] = [:]
        var bridgeOutboundsMap: [String: String] = [:] // bridgeTag -> sing-box outbound tag (nodeName)
        var placeholderOutbounds: [[String: Any]] = []
        var usedBridgeTags: Set<String> = []

        for sidecarNode in sidecarNodes {
            let sidecarTag = sidecarTagsByID[sidecarNode.id] ?? sidecarNode.name
            let bridgeTag = makeBridgeTag(from: sidecarTag, used: &usedBridgeTags)
            bridgeTagsByNodeID[sidecarNode.id] = bridgeTag
            bridgeOutboundsMap[bridgeTag] = sidecarTag
            placeholderOutbounds.append([
                "tag": bridgeTag,
                "protocol": "socks",
                "settings": [
                    "address": "127.0.0.1",
                    "port": 1,
                ] as [String: Any],
            ])
        }

        let xrayTagsByID = XrayConfigGenerator.outboundTagMap(for: nodes)
        let rawXrayJSON = try XrayConfigGenerator.generate(
            nodes: nodes,
            activeNodeID: xrayPrimaryActiveID,
            settings: settings,
            preResolvedHosts: preResolvedHosts,
            geoAssets: geoAssets,
            networkHasIPv4: networkHasIPv4,
            highMemoryProfile: highMemoryProfile,
            quarantinedNodeIDs: quarantinedNodeIDs,
            sidecarBridgeOutbounds: placeholderOutbounds,
            enableLoopbackDirectRule: true
        )
        let primaryConfigJSON = try patchXrayConfigForSidecar(
            rawXrayJSON,
            xrayTagsByID: xrayTagsByID,
            bridgeTagsByNodeID: bridgeTagsByNodeID,
            requirements: requirements,
            rewritePrimaryProxyToBridgeID: rewritePrimaryProxyToBridgeID,
            xrayPrimaryActiveTag: xrayTagsByID[xrayPrimaryActiveID]
        )

        let fallback: String?
        if geoAssets.hasGeoIP || geoAssets.hasGeoSite {
            let rawFallbackJSON = try XrayConfigGenerator.generateNonGeoFallbackConfig(
                nodes: nodes,
                activeNodeID: xrayPrimaryActiveID,
                settings: settings,
                preResolvedHosts: preResolvedHosts,
                networkHasIPv4: networkHasIPv4,
                highMemoryProfile: highMemoryProfile,
                quarantinedNodeIDs: quarantinedNodeIDs,
                sidecarBridgeOutbounds: placeholderOutbounds,
                enableLoopbackDirectRule: true
            )
            fallback = try patchXrayConfigForSidecar(
                rawFallbackJSON,
                xrayTagsByID: xrayTagsByID,
                bridgeTagsByNodeID: bridgeTagsByNodeID,
                requirements: requirements,
                rewritePrimaryProxyToBridgeID: rewritePrimaryProxyToBridgeID,
                xrayPrimaryActiveTag: xrayTagsByID[xrayPrimaryActiveID]
            )
        } else {
            fallback = nil
        }

        return DualCorePlan(
            primaryCore: .xray,
            primaryConfigJSON: primaryConfigJSON,
            sidecarConfigJSON: sidecarConfigJSON,
            sidecarBridgeOutbounds: bridgeOutboundsMap,
            usesSidecar: true,
            effectiveCoreBadge: .dual,
            fallbackNonGeoConfigJSON: fallback
        )
    }

    private static func patchXrayConfigForSidecar(
        _ xrayJSON: String,
        xrayTagsByID: [UUID: String],
        bridgeTagsByNodeID: [UUID: String],
        requirements: SidecarRequirements,
        rewritePrimaryProxyToBridgeID: UUID?,
        xrayPrimaryActiveTag: String?
    ) throws -> String {
        guard let data = xrayJSON.data(using: .utf8),
              var root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            throw SingBoxConfigGenerator.GeneratorError.serializationFailed
        }

        // 1. Wire Xray exit nodes whose detourNodeID targets a sing-box entry node to the sidecar bridge tag.
        if !requirements.xrayDetourTargets.isEmpty,
           var outbounds = root["outbounds"] as? [[String: Any]]
        {
            var bridgeTagByXrayOutboundTag: [String: String] = [:]
            for (xrayNodeID, sidecarNodeID) in requirements.xrayDetourTargets {
                if let xrayTag = xrayTagsByID[xrayNodeID],
                   let bridgeTag = bridgeTagsByNodeID[sidecarNodeID]
                {
                    bridgeTagByXrayOutboundTag[xrayTag] = bridgeTag
                }
            }
            for idx in outbounds.indices {
                guard let tag = outbounds[idx]["tag"] as? String,
                      let bridgeTag = bridgeTagByXrayOutboundTag[tag]
                else {
                    continue
                }
                var stream = (outbounds[idx]["streamSettings"] as? [String: Any]) ?? [:]
                var sockopt = (stream["sockopt"] as? [String: Any]) ?? [:]
                sockopt["dialerProxy"] = bridgeTag
                stream["sockopt"] = sockopt
                outbounds[idx]["streamSettings"] = stream
            }
            root["outbounds"] = outbounds
        }

        // 2. Patch routing rules for policy groups pinned to sidecar nodes and optional active-node rewrite.
        if var routing = root["routing"] as? [String: Any],
           var rules = routing["rules"] as? [[String: Any]]
        {
            if let rewriteID = rewritePrimaryProxyToBridgeID,
               let activeBridgeTag = bridgeTagsByNodeID[rewriteID]
            {
                let primaryRuleTags: Set<String> = [
                    "dns-remote-proxy",
                    "allowlist-bypass",
                    "speedtest-allow",
                    "warp-api-allow",
                    "default-proxy",
                    "global-proxy",
                ]
                for idx in rules.indices {
                    let ruleTag = (rules[idx]["ruleTag"] as? String) ?? ""
                    let isPrimaryProxyRule = primaryRuleTags.contains(ruleTag)
                        || ruleTag.hasPrefix("custom-proxy-")
                        || ruleTag.hasPrefix("ruleset-") && ruleTag.hasSuffix("-proxy")
                        || ruleTag.hasPrefix("service-") && ruleTag.hasSuffix("-proxy")
                    if isPrimaryProxyRule,
                       rules[idx]["balancerTag"] != nil || (rules[idx]["outboundTag"] as? String) == xrayPrimaryActiveTag
                    {
                        rules[idx].removeValue(forKey: "balancerTag")
                        rules[idx]["outboundTag"] = activeBridgeTag
                    }
                }
            }

            if !requirements.servicePins.isEmpty {
                var pinnedRulesToInsert: [[String: Any]] = []
                for group in ServiceRoutingGroup.allCases {
                    guard let sidecarNodeID = requirements.servicePins[group.rawValue],
                          let bridgeTag = bridgeTagsByNodeID[sidecarNodeID]
                    else {
                        continue
                    }
                    let domains = XrayConfigGenerator.deduplicated(
                        group.domains.compactMap { AdBlockRules.normalizeDomain($0) }.map { "domain:\($0)" }
                    )
                    guard !domains.isEmpty else { continue }
                    let ruleTag = "service-\(group.rawValue)-node"
                    rules.removeAll { ($0["ruleTag"] as? String) == ruleTag }
                    pinnedRulesToInsert.append([
                        "ruleTag": ruleTag,
                        "domain": domains,
                        "outboundTag": bridgeTag,
                    ])
                }
                if !pinnedRulesToInsert.isEmpty {
                    let insertIndex = rules.firstIndex(where: { rule in
                        let tag = (rule["ruleTag"] as? String) ?? ""
                        return tag == "selective-warp"
                            || tag.hasPrefix("custom-proxy-")
                            || tag.hasPrefix("service-") && tag.hasSuffix("-proxy")
                            || tag.hasPrefix("ruleset-") && tag.hasSuffix("-proxy")
                            || tag.hasPrefix("regional-")
                            || tag == "warp-endpoint-direct"
                            || tag == "block-ipv6-leak"
                            || tag == "block-quic"
                            || tag == "default-proxy"
                            || tag == "global-proxy"
                    }) ?? rules.endIndex
                    rules.insert(contentsOf: pinnedRulesToInsert, at: insertIndex)
                }
            }

            routing["rules"] = rules
            root["routing"] = routing
        }

        let outData = try JSONSerialization.data(
            withJSONObject: root,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        )
        guard let result = String(data: outData, encoding: .utf8) else {
            throw SingBoxConfigGenerator.GeneratorError.serializationFailed
        }
        return result
    }

    // MARK: - Helpers

    private static func isRawSingBoxConfig(_ rawJSON: String) -> Bool {
        guard let data = rawJSON.data(using: .utf8),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            return false
        }
        if root["endpoints"] is [[String: Any]] {
            return true
        }
        if let route = root["route"] as? [String: Any], route["rules"] != nil {
            return true
        }
        if let outbounds = root["outbounds"] as? [[String: Any]] {
            if outbounds.contains(where: { $0["type"] is String && $0["protocol"] == nil }) {
                return true
            }
        }
        return false
    }

    private static func makeBridgeTag(from nodeTag: String, used: inout Set<String>) -> String {
        let lower = nodeTag.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let chars: [Character] = lower.unicodeScalars.map { scalar in
            if scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || scalar == "_" || scalar == "-") {
                return Character(scalar)
            }
            return "_"
        }
        let collapsed = String(chars)
            .split(separator: "_", omittingEmptySubsequences: true)
            .joined(separator: "_")
        let slug = collapsed.isEmpty ? "node" : String(collapsed.prefix(32))
        let base = "\(sidecarBridgeTagPrefix)\(slug)"
        var candidate = base
        var counter = 2
        while !used.insert(candidate).inserted {
            candidate = "\(base)_\(counter)"
            counter += 1
        }
        return candidate
    }
}
