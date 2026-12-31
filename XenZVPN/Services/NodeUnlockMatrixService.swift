import Foundation
@preconcurrency import LibXray
import os
import XenZCore

struct NodeUnlockMatrixResult: Equatable, Sendable {
    let nodeID: UUID
    let chatGPT: UnlockStatus
    let claude: UnlockStatus
    let gemini: UnlockStatus
    let netflix: UnlockStatus
    let disneyPlus: UnlockStatus
    let ipTypeLabel: String // "Residential", "Datacenter", or "Connect for IP"
    let checkedAt: Date
}

@MainActor
final class NodeUnlockMatrixService: ObservableObject {
    @Published private(set) var isRunning = false
    @Published private(set) var progress: Double = 0
    @Published private(set) var statusText = ""
    @Published private(set) var results: [UUID: NodeUnlockMatrixResult] = [:]

    nonisolated(unsafe) private var batchTask: Task<Void, Never>?
    private var generation: UInt64 = 0

    nonisolated private static let maxConcurrency = 2
    nonisolated private static let probeTimeoutMs: Int32 = 6000
    nonisolated private static let probeTimeoutSeconds = 6
    nonisolated private static let xrayTestQueue = DispatchQueue(
        label: "com.xenzvpn.ios.unlockmatrix.xraytest",
        qos: .utility
    )

    nonisolated private static let chatGPTProbeURL = "https://chatgpt.com/backend-api/sentinel/chat-requirements"
    nonisolated private static let claudeProbeURL = "https://claude.ai/login"
    nonisolated private static let geminiProbeURL = "https://gemini.google.com/"
    nonisolated private static let netflixProbeURL = "https://www.netflix.com/title/81280792"
    nonisolated private static let disneyPlusProbeURL = "https://www.disneyplus.com/"

    private struct NodeTestResultDTO: Decodable, Sendable {
        let latencyMs: Int?
        let statusCode: Int?
        let warpStatus: String?
        let error: String?
    }

    deinit {
        batchTask?.cancel()
    }

    func runBatchCheck(
        nodes: [VPNNode],
        allNodes: [VPNNode],
        settings: VPNSettings,
        activeNodeID: UUID?,
        isVPNConnected: Bool
    ) {
        cancel()

        var seenIDs = Set<UUID>()
        let targets = nodes.filter { seenIDs.insert($0.id).inserted }
        guard !targets.isEmpty else {
            isRunning = false
            progress = 0
            statusText = "No nodes to check."
            return
        }

        generation &+= 1
        let runGeneration = generation
        let totalCount = targets.count
        let referenceNodes = allNodes.isEmpty ? targets : allNodes
        let settingsSnapshot = settings

        isRunning = true
        progress = 0
        statusText = "Checking 0/\(totalCount) nodes…"

        batchTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.generation == runGeneration {
                    self.isRunning = false
                    self.batchTask = nil
                }
            }

            var nextIndex = 0
            var completedCount = 0

            await withTaskGroup(of: NodeUnlockMatrixResult?.self) { group in
                let initialSlots = min(NodeUnlockMatrixService.maxConcurrency, totalCount)
                for _ in 0..<initialSlots {
                    let node = targets[nextIndex]
                    nextIndex += 1
                    let isActive = isVPNConnected && node.id == activeNodeID
                    group.addTask {
                        guard !Task.isCancelled else { return nil }
                        return await NodeUnlockMatrixService.probeNode(
                            node: node,
                            allNodes: referenceNodes,
                            settings: settingsSnapshot,
                            isActiveConnectedNode: isActive
                        )
                    }
                }

                while let maybeResult = await group.next() {
                    if Task.isCancelled || self.generation != runGeneration {
                        group.cancelAll()
                        break
                    }
                    completedCount += 1
                    if let result = maybeResult {
                        self.results[result.nodeID] = result
                    }
                    self.progress = Double(completedCount) / Double(totalCount)
                    self.statusText = "Checking \(completedCount)/\(totalCount) nodes…"

                    if nextIndex < totalCount {
                        let node = targets[nextIndex]
                        nextIndex += 1
                        let isActive = isVPNConnected && node.id == activeNodeID
                        group.addTask {
                            guard !Task.isCancelled else { return nil }
                            return await NodeUnlockMatrixService.probeNode(
                                node: node,
                                allNodes: referenceNodes,
                                settings: settingsSnapshot,
                                isActiveConnectedNode: isActive
                            )
                        }
                    }
                }
            }

            if !Task.isCancelled && self.generation == runGeneration {
                self.progress = 1.0
                self.statusText = "Checked \(completedCount)/\(totalCount) nodes"
            }
        }
    }

    func cancel() {
        let wasRunning = isRunning
        generation &+= 1
        batchTask?.cancel()
        batchTask = nil
        isRunning = false
        if wasRunning {
            progress = 0
            statusText = "Cancelled"
        }
    }

    nonisolated private static func probeNode(
        node: VPNNode,
        allNodes: [VPNNode],
        settings: VPNSettings,
        isActiveConnectedNode: Bool
    ) async -> NodeUnlockMatrixResult? {
        if Task.isCancelled { return nil }
        if isActiveConnectedNode {
            return await probeActiveConnectedNode(nodeID: node.id)
        }
        return await probeInactiveNode(node: node, allNodes: allNodes, settings: settings)
    }

    nonisolated private static func probeActiveConnectedNode(nodeID: UUID) async -> NodeUnlockMatrixResult? {
        async let chatGPTItem = NetworkDiagnosticsService.probeChatGPTUnlock()
        async let claudeItem = NetworkDiagnosticsService.probeClaudeUnlock()
        async let geminiItem = NetworkDiagnosticsService.probeGeminiUnlock()
        async let netflixItem = NetworkDiagnosticsService.probeNetflixUnlock()
        async let disneyPlusItem = NetworkDiagnosticsService.probeDisneyPlusUnlock()
        async let ipTypeItem = NetworkDiagnosticsService.probeIPClassification()

        let (chatGPT, claude, gemini, netflix, disneyPlus, ipType) = await (
            chatGPTItem,
            claudeItem,
            geminiItem,
            netflixItem,
            disneyPlusItem,
            ipTypeItem
        )
        guard !Task.isCancelled else { return nil }

        let ipTypeLabel: String
        switch ipType.region {
        case "Res":
            ipTypeLabel = "Residential"
        case "DC":
            ipTypeLabel = "Datacenter"
        default:
            ipTypeLabel = "Unknown"
        }

        return NodeUnlockMatrixResult(
            nodeID: nodeID,
            chatGPT: chatGPT.status,
            claude: claude.status,
            gemini: gemini.status,
            netflix: netflix.status,
            disneyPlus: disneyPlus.status,
            ipTypeLabel: ipTypeLabel,
            checkedAt: Date()
        )
    }

    nonisolated private static func probeInactiveNode(
        node: VPNNode,
        allNodes: [VPNNode],
        settings: VPNSettings
    ) async -> NodeUnlockMatrixResult? {
        guard node.isXraySupported else {
            return NodeUnlockMatrixResult(
                nodeID: node.id,
                chatGPT: .unknown,
                claude: .unknown,
                gemini: .unknown,
                netflix: .unknown,
                disneyPlus: .unknown,
                ipTypeLabel: "Connect for IP",
                checkedAt: Date()
            )
        }

        let networkHasIPv4 = NetworkInterfaceProbe.hasActiveIPv4()
        let ipv4Only = !settings.enableIPv6 && networkHasIPv4

        var preResolved: [String: [String]] = [:]
        var chainNodes: [VPNNode] = [node]
        let nodesByID = Dictionary(allNodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var visited: Set<UUID> = [node.id]
        var cursorDetour = node.detourNodeID
        while let detourID = cursorDetour, visited.insert(detourID).inserted, let hop = nodesByID[detourID] {
            chainNodes.append(hop)
            cursorDetour = hop.detourNodeID
        }

        for hop in chainNodes {
            if Task.isCancelled { return nil }
            let host = VPNNode.normalizeHost(hop.server)
            let key = host.lowercased()
            guard !key.isEmpty, preResolved[key] == nil else { continue }
            if !XrayConfigGenerator.isIPAddress(host) {
                if let embedded = XrayConfigGenerator.extractEmbeddedIP(from: key) {
                    preResolved[key] = [embedded]
                } else {
                    let resolved = await LatencyTester.resolveHost(host, ipv4Only: ipv4Only, timeout: 1.5)
                    if !resolved.isEmpty {
                        preResolved[key] = resolved
                    }
                }
            }
        }

        guard !Task.isCancelled else { return nil }

        let configJSON: String
        do {
            configJSON = try XrayConfigGenerator.generateSingleNodeTestConfig(
                node: node,
                allNodes: allNodes,
                settings: settings,
                preResolvedHosts: preResolved,
                timeoutSeconds: probeTimeoutSeconds,
                networkHasIPv4: networkHasIPv4
            )
        } catch {
            return NodeUnlockMatrixResult(
                nodeID: node.id,
                chatGPT: .unknown,
                claude: .unknown,
                gemini: .unknown,
                netflix: .unknown,
                disneyPlus: .unknown,
                ipTypeLabel: "Connect for IP",
                checkedAt: Date()
            )
        }

        let chatGPTCode = await probeStatusCode(configJSON: configJSON, urlString: chatGPTProbeURL, timeoutMs: probeTimeoutMs)
        guard !Task.isCancelled else { return nil }
        let claudeCode = await probeStatusCode(configJSON: configJSON, urlString: claudeProbeURL, timeoutMs: probeTimeoutMs)
        guard !Task.isCancelled else { return nil }
        let geminiCode = await probeStatusCode(configJSON: configJSON, urlString: geminiProbeURL, timeoutMs: probeTimeoutMs)
        guard !Task.isCancelled else { return nil }
        let netflixCode = await probeStatusCode(configJSON: configJSON, urlString: netflixProbeURL, timeoutMs: probeTimeoutMs)
        guard !Task.isCancelled else { return nil }
        let disneyPlusCode = await probeStatusCode(configJSON: configJSON, urlString: disneyPlusProbeURL, timeoutMs: probeTimeoutMs)
        guard !Task.isCancelled else { return nil }

        return NodeUnlockMatrixResult(
            nodeID: node.id,
            chatGPT: mapStatusCode(chatGPTCode),
            claude: mapStatusCode(claudeCode),
            gemini: mapStatusCode(geminiCode),
            netflix: mapStatusCode(netflixCode, isNetflix: true),
            disneyPlus: mapStatusCode(disneyPlusCode),
            ipTypeLabel: "Connect for IP",
            checkedAt: Date()
        )
    }

    nonisolated private static func probeStatusCode(
        configJSON: String,
        urlString: String,
        timeoutMs: Int32
    ) async -> Int? {
        guard !Task.isCancelled else { return nil }
        let cancelledFlag = OSAllocatedUnfairLock(initialState: false)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                xrayTestQueue.async {
                    if cancelledFlag.withLock({ $0 }) {
                        continuation.resume(returning: nil)
                        return
                    }
                    var err: NSError?
                    let data = LibXrayTestNode(configJSON, urlString, timeoutMs, &err)
                    if err != nil {
                        continuation.resume(returning: nil)
                        return
                    }
                    guard let data, !data.isEmpty,
                          let dto = try? JSONDecoder().decode(NodeTestResultDTO.self, from: data)
                    else {
                        continuation.resume(returning: nil)
                        return
                    }
                    continuation.resume(returning: dto.statusCode)
                }
            }
        } onCancel: {
            cancelledFlag.withLock { $0 = true }
        }
    }

    nonisolated private static func mapStatusCode(_ statusCode: Int?, isNetflix: Bool = false) -> UnlockStatus {
        guard let statusCode else { return .unknown }
        if isNetflix && statusCode == 404 {
            return .regionLocked
        }
        if statusCode == 403 || statusCode == 451 {
            return .blocked
        }
        if (200...399).contains(statusCode) {
            return .unlocked
        }
        return .unknown
    }
}
