import CoreImage
import Foundation
@preconcurrency import LibXray
import os
import SwiftUI
import UIKit
import XenZCore

private enum NodeListSheet: Identifiable {
    case inspect(VPNNode)
    case edit(VPNNode)
    case share(VPNNode)
    case warpGenerator

    var id: String {
        switch self {
        case .inspect(let node): return "inspect-\(node.id.uuidString)"
        case .edit(let node): return "edit-\(node.id.uuidString)"
        case .share(let node): return "share-\(node.id.uuidString)"
        case .warpGenerator: return "warpGenerator"
        }
    }
}

struct NodeSpeedTestResult: Equatable, Sendable {
    let mbps: Double?
    let ttfbMs: Int?
    let rttMs: Int?
    let core: ActiveCoreEngine
    let summary: String
    let isFullThroughput: Bool
    let isError: Bool
}

struct NodeListView: View {
    let subscriptionID: UUID

    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient

    @StateObject private var unlockMatrix = NodeUnlockMatrixService()
    @State private var activeSheet: NodeListSheet?
    @State private var pendingEditNodeID: UUID?
    @State private var searchText = ""
    @State private var debouncedSearchText = ""
    @State private var selectedProtocol: VPNProtocol?
    @State private var testingSpeedNodeIDs: Set<UUID> = []
    @State private var speedTestResults: [UUID: NodeSpeedTestResult] = [:]
    @State private var cachedFavorites: [VPNNode] = []
    @State private var cachedNonFavorites: [VPNNode] = []
    @State private var cachedCountrySections: [(group: NodeCountryResolver.CountryGroup, nodes: [VPNNode])] = []

    private var subscription: SubscriptionProfile? {
        subscriptionService.subscriptions.first(where: { $0.id == subscriptionID })
    }

    private var needsSecretAuth: Bool {
        subscriptionService.settings.appLockEnabled || subscriptionService.settings.lockSecretsOnly
    }

    private var sortOrderBinding: Binding<NodeSortOrder> {
        Binding(
            get: { subscriptionService.settings.nodeSortOrder },
            set: { newValue in
                subscriptionService.updateSettings { $0.nodeSortOrder = newValue }
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            }
        )
    }

    private var groupByCountryBinding: Binding<Bool> {
        Binding(
            get: { subscriptionService.settings.groupNodesByCountry },
            set: { newValue in
                subscriptionService.updateSettings { $0.groupNodesByCountry = newValue }
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            }
        )
    }

    private var nodeCacheKey: String {
        let proto = selectedProtocol?.rawValue ?? "all"
        let sort = subscriptionService.settings.nodeSortOrder.rawValue
        let group = subscriptionService.settings.groupNodesByCountry ? "1" : "0"
        let connected = vpnManager.isConnected ? "1" : "0"
        return "\(subscriptionService.dataRevision)|\(debouncedSearchText)|\(proto)|\(sort)|\(group)|\(connected)"
    }

    private func rebuildCachedNodes() {
        guard let sub = subscription else {
            cachedFavorites = []
            cachedNonFavorites = []
            cachedCountrySections = []
            return
        }
        let tagMap = activeTagMap
        let matching = filteredNodes(in: sub)
        let ordered = sortedNodes(matching, tagMap: tagMap)
        let favs = ordered.filter(\.isFavorite)
        let nonFavs = ordered.filter { !$0.isFavorite }
        cachedFavorites = favs
        cachedNonFavorites = nonFavs
        cachedCountrySections = subscriptionService.settings.groupNodesByCountry
            ? groupedByCountry(nonFavs)
            : []
    }

    private func filteredNodes(in sub: SubscriptionProfile) -> [VPNNode] {
        sub.nodes.filter { node in
            if let selectedProtocol, node.protocol != selectedProtocol {
                return false
            }
            if debouncedSearchText.isEmpty {
                return true
            }
            let coreTag = node.resolvedCore(
                preference: subscriptionService.settings.coreEnginePreference,
                antiDPI: subscriptionService.settings.antiDPI,
                gamingMode: subscriptionService.settings.gamingModeEnabled
            ).shortTag
            return node.autoCleanedDisplayName.localizedCaseInsensitiveContains(debouncedSearchText) ||
                node.displayName.localizedCaseInsensitiveContains(debouncedSearchText) ||
                node.name.localizedCaseInsensitiveContains(debouncedSearchText) ||
                node.server.localizedCaseInsensitiveContains(debouncedSearchText) ||
                node.protocol.displayName.localizedCaseInsensitiveContains(debouncedSearchText) ||
                coreTag.localizedCaseInsensitiveContains(debouncedSearchText)
        }
    }

    private func sortedNodes(_ nodes: [VPNNode], tagMap: [UUID: String]) -> [VPNNode] {
        switch subscriptionService.settings.nodeSortOrder {
        case .default:
            return nodes
        case .name:
            return nodes.sorted {
                $0.autoCleanedDisplayName.localizedCaseInsensitiveCompare($1.autoCleanedDisplayName) == .orderedAscending
            }
        case .latency:
            return nodes.sorted { lhs, rhs in
                let lMs = effectiveLatencyMs(for: lhs, tagMap: tagMap)
                let rMs = effectiveLatencyMs(for: rhs, tagMap: tagMap)
                let lBucket = latencySortBucket(lMs)
                let rBucket = latencySortBucket(rMs)
                if lBucket != rBucket {
                    return lBucket < rBucket
                }
                if lBucket == 0 {
                    let lScore = lhs.quality?.qualityScore ?? -1
                    let rScore = rhs.quality?.qualityScore ?? -1
                    if lScore > 0 && rScore > 0 && abs(lScore - rScore) >= 2.0 {
                        return lScore > rScore
                    }
                    let lVal = lMs ?? .max
                    let rVal = rMs ?? .max
                    if lVal != rVal {
                        return lVal < rVal
                    }
                    if lScore != rScore {
                        return lScore > rScore
                    }
                }
                return lhs.autoCleanedDisplayName.localizedCaseInsensitiveCompare(rhs.autoCleanedDisplayName) == .orderedAscending
            }
        }
    }

    private func latencySortBucket(_ ms: Int?) -> Int {
        guard let ms else { return 1 } // Untested
        return ms > 0 ? 0 : 2          // 0 = reachable, 2 = timed out
    }

    private func effectiveLatencyMs(for node: VPNNode, tagMap: [UUID: String]) -> Int? {
        if let tag = tagMap[node.id], let live = commandClient.groupItemDelays[tag] {
            if live > 0 && live <= TunnelCommandClient.maxValidDelayMs {
                return live
            }
            if live < 0 {
                return -1
            }
        }
        if let median = node.quality?.medianLatencyMs, median > 0 {
            return median
        }
        return node.latencyMs
    }

    private func groupedByCountry(_ nodes: [VPNNode]) -> [(group: NodeCountryResolver.CountryGroup, nodes: [VPNNode])] {
        var map: [NodeCountryResolver.CountryGroup: [VPNNode]] = [:]
        for node in nodes {
            let group = NodeCountryResolver.resolve(for: node)
            map[group, default: []].append(node)
        }
        return map
            .map { (group: $0.key, nodes: $0.value) }
            .sorted { lhs, rhs in
                if lhs.group.code == NodeCountryResolver.otherGroup.code { return false }
                if rhs.group.code == NodeCountryResolver.otherGroup.code { return true }
                if lhs.group.code == NodeCountryResolver.warpGroup.code { return true }
                if rhs.group.code == NodeCountryResolver.warpGroup.code { return false }
                return lhs.group.name.localizedCaseInsensitiveCompare(rhs.group.name) == .orderedAscending
            }
    }

    private func detourName(for node: VPNNode, in sub: SubscriptionProfile) -> String? {
        guard let detourID = node.detourNodeID else { return nil }
        return sub.nodes.first(where: { $0.id == detourID })?.autoCleanedDisplayName
    }

    private var quotaSummary: String? {
        guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
        if info.total > 0 {
            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
        }
        return SubscriptionUserInfo.formatBytes(info.usedBytes)
    }

    private var activeTagMap: [UUID: String] {
        guard vpnManager.isConnected,
              subscriptionService.activeSubscription?.id == subscriptionID
        else {
            return [:]
        }
        return subscriptionService.activeOutboundTagMap
    }

    private func isNodeActiveInTunnel(_ node: VPNNode, tagMap: [UUID: String]) -> Bool {
        guard vpnManager.isConnected else { return false }
        if let tag = tagMap[node.id], !commandClient.selectedGroupTag.isEmpty {
            return tag == commandClient.selectedGroupTag
        }
        return !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNode?.id == node.id
    }

    var body: some View {
        let tagMap = activeTagMap
        List {
            if let sub = subscription {
                if let raw = sub.rawXrayConfig, !raw.isEmpty {
                    Section("Config Mode") {
                        Toggle(
                            "Use Raw Config JSON",
                            isOn: Binding(
                                get: { sub.useRawConfig },
                                set: { value in
                                    if let idx = subscriptionService.subscriptions.firstIndex(where: { $0.id == subscriptionID }) {
                                        subscriptionService.subscriptions[idx].useRawConfig = value
                                        subscriptionService.save()
                                    }
                                }
                            )
                        )
                    }
                    .listRowBackground(XenZTheme.card)
                }

                Section {
                    VStack(spacing: 10) {
                        HStack(spacing: 8) {
                            Picker("Sort", selection: sortOrderBinding) {
                                ForEach(NodeSortOrder.allCases) { order in
                                    Text(order.displayName).tag(order)
                                }
                            }
                            .pickerStyle(.segmented)

                            Button {
                                groupByCountryBinding.wrappedValue.toggle()
                            } label: {
                                let isGrouped = subscriptionService.settings.groupNodesByCountry
                                Label("Country", systemImage: isGrouped ? "globe.badge.chevron.backward" : "globe")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(isGrouped ? XenZTheme.onAccent : XenZTheme.textPrimary)
                                    .padding(.horizontal, 12)
                                    .frame(minHeight: 36)
                                    .background(isGrouped ? accent : XenZTheme.card, in: Capsule())
                                    .overlay(Capsule().stroke(isGrouped ? Color.clear : XenZTheme.cardBorder, lineWidth: 1))
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Group Nodes by Country")
                        }

                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                protocolFilterPill(title: "All", protocolValue: nil)
                                ForEach(VPNProtocol.allCases) { proto in
                                    protocolFilterPill(title: proto.shortTag, protocolValue: proto)
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    }
                    .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
                }
                .listRowBackground(Color.clear)

                if unlockMatrix.isRunning {
                    Section {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(accent)
                                Text(unlockMatrix.statusText.isEmpty ? "Checking unlock matrix…" : unlockMatrix.statusText)
                                    .font(.caption.weight(.medium).monospacedDigit())
                                    .foregroundStyle(XenZTheme.textPrimary)
                                    .lineLimit(1)
                                Spacer()
                                Button("Cancel") {
                                    unlockMatrix.cancel()
                                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                                }
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(XenZTheme.rose)
                                .buttonStyle(.borderless)
                            }
                            ProgressView(value: unlockMatrix.progress)
                                .tint(accent)
                        }
                        .padding(.vertical, 2)
                    }
                    .listRowBackground(XenZTheme.card)
                }

                if cachedFavorites.isEmpty && cachedNonFavorites.isEmpty {
                    Section("Nodes (0/\(sub.nodes.count))") {
                        Text("No matching nodes")
                            .font(.subheadline)
                            .foregroundStyle(XenZTheme.textSecondary)
                            .listRowBackground(XenZTheme.card)
                    }
                } else {
                    if !cachedFavorites.isEmpty {
                        Section("Favorites (\(cachedFavorites.count))") {
                            ForEach(cachedFavorites) { node in
                                nodeRowView(node, in: sub, tagMap: tagMap)
                            }
                        }
                    }

                    if subscriptionService.settings.groupNodesByCountry {
                        ForEach(cachedCountrySections, id: \.group.id) { entry in
                            Section("\(entry.group.flag) \(entry.group.name) (\(entry.nodes.count))") {
                                ForEach(entry.nodes) { node in
                                    nodeRowView(node, in: sub, tagMap: tagMap)
                                }
                            }
                        }
                    } else if !cachedNonFavorites.isEmpty {
                        Section("Nodes (\(cachedNonFavorites.count)/\(sub.nodes.count))") {
                            ForEach(cachedNonFavorites) { node in
                                nodeRowView(node, in: sub, tagMap: tagMap)
                            }
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(XenZTheme.background)
        .navigationTitle(subscription?.name ?? "Nodes")
        .searchable(text: $searchText, prompt: "Search nodes")
        .task(id: searchText) {
            if searchText.isEmpty {
                debouncedSearchText = ""
                return
            }
            try? await Task.sleep(nanoseconds: 200_000_000)
            guard !Task.isCancelled else { return }
            debouncedSearchText = searchText
        }
        .task(id: nodeCacheKey) {
            if !cachedFavorites.isEmpty || !cachedNonFavorites.isEmpty {
                try? await Task.sleep(nanoseconds: 120_000_000)
                guard !Task.isCancelled else { return }
            }
            rebuildCachedNodes()
        }
        .onAppear {
            rebuildCachedNodes()
        }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                HStack(spacing: 10) {
                    Button {
                        activeSheet = .warpGenerator
                    } label: {
                        Image(systemName: "bolt.shield")
                    }
                    .accessibilityLabel("Generate Cloudflare WARP")

                    Menu {
                        Picker("Sort Order", selection: sortOrderBinding) {
                            ForEach(NodeSortOrder.allCases) { order in
                                Text("Sort: \(order.displayName)").tag(order)
                            }
                        }
                        Toggle("Group by Country", isOn: groupByCountryBinding)
                        if let sub = subscription {
                            Divider()
                            Button {
                                let count = subscriptionService.smartAutoRenameNodes(in: subscriptionID)
                                if count == 0 {
                                    subscriptionService.showToast("All node names are already clean")
                                }
                                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                            } label: {
                                Label("Smart Auto-Rename", systemImage: "wand.and.stars")
                            }
                            .disabled(sub.nodes.isEmpty)

                            Button {
                                let removed = subscriptionService.deduplicateAcrossSubscriptions()
                                if removed == 0 {
                                    subscriptionService.showToast("No duplicate nodes found across profiles")
                                }
                                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                            } label: {
                                Label("Deduplicate Across Profiles", systemImage: "rectangle.stack.badge.minus")
                            }
                            .disabled(subscriptionService.allNodes.count < 2)

                            Divider()
                            Button {
                                if unlockMatrix.isRunning {
                                    unlockMatrix.cancel()
                                } else {
                                    unlockMatrix.runBatchCheck(
                                        nodes: sub.nodes,
                                        allNodes: subscriptionService.allNodes,
                                        settings: subscriptionService.settings,
                                        activeNodeID: subscriptionService.activeNodeID,
                                        isVPNConnected: vpnManager.isConnected
                                    )
                                }
                                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                            } label: {
                                Label(
                                    unlockMatrix.isRunning ? "Stop Unlock Matrix" : "Check Unlock Matrix",
                                    systemImage: unlockMatrix.isRunning ? "stop.circle" : "checklist"
                                )
                            }
                            .disabled(sub.nodes.isEmpty && !unlockMatrix.isRunning)
                        }
                    } label: {
                        Image(systemName: "line.3.horizontal.decrease.circle")
                    }
                    .accessibilityLabel("Sort, Cleanup, and Group Options")

                    if let sub = subscription, sub.isRemote {
                        Button {
                            Task { await subscriptionService.refreshSubscription(subscriptionID) }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .accessibilityLabel("Refresh Subscription")
                    }

                    Button {
                        Task {
                            await subscriptionService.testLatency(
                                for: subscriptionID,
                                commandClient: commandClient,
                                vpnConnected: vpnManager.isConnected
                            )
                            if let sub = subscriptionService.subscriptions.first(where: { $0.id == subscriptionID }),
                               let fastest = sub.nodes
                                .filter({ ($0.latencyMs ?? -1) > 0 })
                                .min(by: { ($0.latencyMs ?? .max) < ($1.latencyMs ?? .max) })
                            {
                                subscriptionService.showToast("Fastest: \(fastest.autoCleanedDisplayName) (\(fastest.latencyMs ?? 0) ms)")
                            }
                        }
                    } label: {
                        if subscriptionService.isTestingLatency {
                            ProgressView()
                        } else {
                            Image(systemName: "speedometer")
                        }
                    }
                    .disabled(subscriptionService.isTestingLatency)
                    .accessibilityLabel("Test All Nodes Latency")
                }
            }
        }
        .sheet(item: $activeSheet, onDismiss: {
            if let editID = pendingEditNodeID {
                pendingEditNodeID = nil
                if let target = subscription?.nodes.first(where: { $0.id == editID }) {
                    activeSheet = .edit(target)
                }
            }
        }) { sheet in
            switch sheet {
            case .inspect(let node):
                NodeDetailSheet(
                    node: node,
                    subscriptionID: subscriptionID,
                    speedTestResult: speedTestResults[node.id],
                    isRunningSpeedTest: testingSpeedNodeIDs.contains(node.id),
                    onRunSpeedTest: { latestNode in
                        runSpeedTest(for: latestNode, tagMap: activeTagMap)
                    },
                    onEdit: { latestNode in
                        pendingEditNodeID = latestNode.id
                    }
                )
            case .edit(let node):
                NodeEditorSheet(editingNode: node, subscriptionID: subscriptionID)
            case .share(let node):
                NodeShareSheet(items: [XrayConfigGenerator.buildURI(for: node)])
            case .warpGenerator:
                WARPGeneratorSheet(targetSubscriptionID: subscriptionID)
            }
        }
    }

    private func nodeRowView(_ node: VPNNode, in sub: SubscriptionProfile, tagMap: [UUID: String]) -> some View {
        let resolvedCore = node.resolvedCore(
            preference: subscriptionService.settings.coreEnginePreference,
            antiDPI: subscriptionService.settings.antiDPI,
            gamingMode: subscriptionService.settings.gamingModeEnabled
        )
        let titleParts = Self.splitFlagAndTitle(for: node)
        let redact = subscriptionService.settings.screenshotRedactionEnabled
        let isSelected = !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNode?.id == node.id
        let isTestingSpeed = testingSpeedNodeIDs.contains(node.id)
        let speedResult = speedTestResults[node.id]
        let latency = effectiveLatencyMs(for: node, tagMap: tagMap)

        return Button {
            subscriptionService.selectNode(node)
            HapticsManager.nodeSwitched(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            if vpnManager.isConnected {
                Task {
                    await vpnManager.switchNodeOrReload(
                        targetNode: node,
                        nodes: subscriptionService.activeNodesForConfig,
                        activeNodeID: subscriptionService.activeNodeID,
                        activeSubscription: subscriptionService.activeSubscription,
                        settings: subscriptionService.settings,
                        commandClient: commandClient,
                        quotaSummary: quotaSummary
                    )
                }
            }
        } label: {
            HStack(alignment: .center, spacing: 10) {
                Text(titleParts.flag)
                    .font(.title3)
                    .frame(width: 28, alignment: .center)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 5) {
                        if node.isFavorite {
                            Image(systemName: "star.fill")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.amber)
                        }

                        Text(titleParts.title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle((node.isXraySupported || resolvedCore == .singbox) ? XenZTheme.textPrimary : XenZTheme.textSecondary)
                            .lineLimit(2)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    HStack(spacing: 5) {
                        Text(node.protocol.shortTag)
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(XenZTheme.protocolColor(node.protocol), in: RoundedRectangle(cornerRadius: 5))

                        coreMiniChip(resolvedCore)

                        if let transport = node.transport, transport.type == .xhttp || transport.type == .kcp {
                            Text(transport.type == .xhttp ? "XHTTP" : "mKCP")
                                .font(.system(size: 9, weight: .semibold, design: .monospaced))
                                .foregroundStyle(accent)
                        }

                        if !node.isXraySupported {
                            Text("SB-ONLY")
                                .font(.system(size: 8.5, weight: .bold))
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background(XenZTheme.violet, in: Capsule())
                        }
                    }

                    HStack(spacing: 6) {
                        Text(node.endpointDescription)
                            .font(.caption2.monospaced())
                            .foregroundStyle(XenZTheme.textSecondary)
                            .lineLimit(1)
                            .blur(radius: redact ? 6 : 0)
                            .accessibilityLabel(redact ? "Server address redacted" : node.endpointDescription)

                        if let hop = detourName(for: node, in: sub) {
                            Text("↳ \(hop)")
                                .font(.caption2)
                                .foregroundStyle(accent)
                                .lineLimit(1)
                        }
                    }

                    let stealthBadges = node.stealthHealthBadges
                    let matrix = unlockMatrix.results[node.id]
                    if !stealthBadges.isEmpty || node.isPostQuantum || node.isAntiDPI || node.securityWarningBadge != nil || node.quality != nil || vpnManager.quarantinedNodeIDs.contains(node.id) || speedResult != nil {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 5) {
                                if let speedResult {
                                    if let mbps = speedResult.mbps {
                                        let spColor: Color = mbps >= 30 ? XenZTheme.emerald : (mbps >= 10 ? XenZTheme.amber : XenZTheme.rose)
                                        securityPill(String(format: "%.1f Mbps", mbps), icon: "speedometer", color: spColor)
                                    } else if let rtt = speedResult.rttMs {
                                        securityPill("Probe \(rtt) ms", icon: "waveform.path", color: accent)
                                    } else if speedResult.isError {
                                        securityPill("Speed Err", icon: "exclamationmark.circle", color: XenZTheme.rose)
                                    }
                                }
                                if vpnManager.quarantinedNodeIDs.contains(node.id) {
                                    securityPill("Quarantined", icon: "pause.circle.fill", color: XenZTheme.rose)
                                }
                                if node.isPostQuantum && !stealthBadges.contains(where: { $0.id == "vless-pq" }) {
                                    securityPill("PQ", icon: "lock.shield.fill", color: XenZTheme.violet)
                                }
                                if node.isAntiDPI {
                                    securityPill("Anti-DPI", icon: "waveform.path.ecg", color: accent)
                                }
                                ForEach(stealthBadges) { badge in
                                    securityPill(badge.label, icon: badge.icon, color: Self.stealthToneColor(badge.tone))
                                }
                                if let warning = node.securityWarningBadge {
                                    let isCleartext = warning.lowercased().contains("cleartext") || warning.lowercased().contains("unencrypted")
                                    securityPill(warning, icon: "exclamationmark.triangle.fill", color: isCleartext ? XenZTheme.rose : XenZTheme.amber)
                                }
                                if let quality = node.quality, quality.qualityScore > 0 {
                                    let qColor: Color = quality.qualityScore >= 75 ? XenZTheme.emerald : (quality.qualityScore >= 45 ? XenZTheme.amber : XenZTheme.rose)
                                    securityPill("Q\(Int(quality.qualityScore.rounded()))", icon: nil, color: qColor)
                                }
                            }
                        }
                    }

                    if let matrix {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 4) {
                                unlockPill("GPT", status: matrix.chatGPT)
                                unlockPill("Claude", status: matrix.claude)
                                unlockPill("Gemini", status: matrix.gemini)
                                unlockPill("NF", status: matrix.netflix)
                                unlockPill("D+", status: matrix.disneyPlus)
                                ipTypePill(matrix.ipTypeLabel)
                            }
                        }
                    }

                    if !node.isXraySupported, let compatWarning = node.xrayCompatibilityWarning {
                        Text(compatWarning)
                            .font(.caption2)
                            .foregroundStyle(XenZTheme.violet.opacity(0.95))
                            .lineLimit(2)
                    }
                }

                Spacer(minLength: 4)

                VStack(alignment: .trailing, spacing: 5) {
                    if isTestingSpeed {
                        ProgressView()
                            .controlSize(.small)
                            .tint(accent)
                    } else {
                        latencyBadge(latency)
                    }
                    NodeLatencySparkline(samples: node.latencyHistory, accent: accent)
                        .frame(width: 58, height: 18)
                    if isSelected {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.subheadline)
                            .foregroundStyle(accent)
                    }
                }
            }
            .padding(.vertical, 6)
            .frame(minHeight: 44)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .listRowBackground(XenZTheme.card)
        .swipeActions(edge: .leading, allowsFullSwipe: true) {
            Button {
                subscriptionService.toggleFavorite(nodeID: node.id)
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            } label: {
                Label(node.isFavorite ? "Unstar" : "Favorite", systemImage: node.isFavorite ? "star.slash" : "star.fill")
            }
            .tint(XenZTheme.amber)

            Button {
                subscriptionService.duplicateNode(node, in: subscriptionID)
            } label: {
                Label("Duplicate", systemImage: "plus.square.on.square")
            }
            .tint(XenZTheme.emerald)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            Button(role: .destructive) {
                deleteNode(node)
            } label: {
                Label("Delete", systemImage: "trash")
            }
            Button {
                triggerShare(for: node)
            } label: {
                Label("Share", systemImage: "square.and.arrow.up")
            }
            .tint(XenZTheme.violet)
            Button {
                activeSheet = .edit(node)
            } label: {
                Label("Edit", systemImage: "pencil")
            }
            .tint(XenZTheme.amber)
            Button {
                runQuickNodeTest(node)
            } label: {
                Label("Test", systemImage: "speedometer")
            }
            .tint(accent)
            if vpnManager.quarantinedNodeIDs.contains(node.id) {
                Button {
                    vpnManager.clearQuarantine(for: node.id)
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.showToast("Quarantine cleared for \(node.autoCleanedDisplayName)")
                } label: {
                    Label("Clear Quarantine", systemImage: "arrow.uturn.backward.circle")
                }
                .tint(XenZTheme.emerald)
            }
        }
        .contextMenu {
            if vpnManager.quarantinedNodeIDs.contains(node.id) {
                Button {
                    vpnManager.clearQuarantine(for: node.id)
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.showToast("Quarantine cleared for \(node.autoCleanedDisplayName)")
                } label: {
                    Label("Clear Quarantine", systemImage: "arrow.uturn.backward.circle")
                }
            }
            Button {
                subscriptionService.toggleFavorite(nodeID: node.id)
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            } label: {
                Label(node.isFavorite ? "Remove from Favorites" : "Pin to Favorites", systemImage: node.isFavorite ? "star.slash" : "star.fill")
            }
            Button {
                runQuickNodeTest(node)
            } label: {
                Label("Test Latency", systemImage: "speedometer")
            }
            Button {
                runSpeedTest(for: node, tagMap: tagMap)
            } label: {
                Label("Throughput Speed Test (Mbps)", systemImage: "bolt.horizontal.circle")
            }
            Button {
                triggerShare(for: node)
            } label: {
                Label("Share Node URI", systemImage: "square.and.arrow.up")
            }
            Button {
                activeSheet = .inspect(node)
            } label: {
                Label("Details & Share QR", systemImage: "info.circle")
            }
            Button {
                activeSheet = .edit(node)
            } label: {
                Label("Edit Server", systemImage: "pencil")
            }
            Button {
                subscriptionService.duplicateNode(node, in: subscriptionID)
            } label: {
                Label("Duplicate", systemImage: "plus.square.on.square")
            }
            Button(role: .destructive) {
                deleteNode(node)
            } label: {
                Label("Delete", systemImage: "trash")
            }
        }
    }

    private func triggerShare(for node: VPNNode) {
        if needsSecretAuth {
            activeSheet = .inspect(node)
        } else {
            activeSheet = .share(node)
        }
    }

    private func runQuickNodeTest(_ node: VPNNode) {
        Task {
            if let ms = await subscriptionService.testNode(node, commandClient: commandClient, isVPNConnected: vpnManager.isConnected) {
                subscriptionService.showToast("\(node.autoCleanedDisplayName): \(ms) ms")
            } else {
                subscriptionService.showToast("\(node.autoCleanedDisplayName): timeout/failed")
            }
        }
    }

    private func runSpeedTest(for node: VPNNode, tagMap: [UUID: String]) {
        guard !testingSpeedNodeIDs.contains(node.id) else { return }
        let core = node.resolvedCore(
            preference: subscriptionService.settings.coreEnginePreference,
            antiDPI: subscriptionService.settings.antiDPI,
            gamingMode: subscriptionService.settings.gamingModeEnabled
        )
        let activeMatch = isNodeActiveInTunnel(node, tagMap: tagMap)

        if vpnManager.isConnected && !activeMatch && subscriptionService.settings.killSwitchEnabled {
            let msg = "Disconnect or select this node before testing (Kill Switch active)."
            speedTestResults[node.id] = NodeSpeedTestResult(
                mbps: nil,
                ttfbMs: nil,
                rttMs: nil,
                core: core,
                summary: msg,
                isFullThroughput: false,
                isError: true
            )
            subscriptionService.showToast(msg)
            return
        }

        testingSpeedNodeIDs.insert(node.id)
        let settingsSnapshot = subscriptionService.settings
        let allNodesSnapshot = subscriptionService.allNodes

        Task {
            defer { testingSpeedNodeIDs.remove(node.id) }
            let result: NodeSpeedTestResult
            if activeMatch {
                result = await NodeThroughputProbe.measureActiveTunnelThroughput(core: core)
                if let ttfb = result.ttfbMs, ttfb > 0 {
                    subscriptionService.recordNodeLatencySample(nodeID: node.id, latencyMs: ttfb, success: true)
                }
            } else {
                result = await NodeThroughputProbe.probeNodeViaCore(
                    node: node,
                    core: core,
                    allNodes: allNodesSnapshot,
                    settings: settingsSnapshot
                )
                subscriptionService.recordNodeLatencySample(
                    nodeID: node.id,
                    latencyMs: result.rttMs ?? 0,
                    success: (result.rttMs ?? -1) > 0
                )
            }
            speedTestResults[node.id] = result
            subscriptionService.showToast("\(node.autoCleanedDisplayName): \(result.summary)")
            if result.isError {
                HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            } else {
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            }
        }
    }

    private func deleteNode(_ node: VPNNode) {
        let isRunningOnDeleted = (vpnManager.isConnected || vpnManager.isTransitioning)
            && (node.id == subscriptionService.activeNodeID || node.id == vpnManager.loadedActiveNodeID)
        let wasInActiveConfig = subscriptionService.activeNodesForConfig.contains(where: { $0.id == node.id })
        vpnManager.clearQuarantine(for: [node.id])
        let affectedActive = subscriptionService.deleteNode(node.id, from: subscriptionID)
        if isRunningOnDeleted || (subscriptionService.allNodes.isEmpty && (vpnManager.isConnected || vpnManager.isTransitioning)) {
            vpnManager.disconnect()
        } else if vpnManager.isConnected && (affectedActive || wasInActiveConfig) {
            Task {
                await vpnManager.hotReload(
                    nodes: subscriptionService.activeNodesForConfig,
                    activeNodeID: subscriptionService.activeNodeID,
                    activeSubscription: subscriptionService.activeSubscription,
                    settings: subscriptionService.settings
                )
            }
        }
    }

    private func coreMiniChip(_ core: ActiveCoreEngine) -> some View {
        let color: Color = core == .singbox ? XenZTheme.violet : accent
        return Text("[\(core.shortTag)]")
            .font(.system(size: 8.5, weight: .bold, design: .monospaced))
            .foregroundStyle(color)
            .padding(.horizontal, 5)
            .padding(.vertical, 1.5)
            .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 4))
    }

    fileprivate static func splitFlagAndTitle(for node: VPNNode) -> (flag: String, title: String) {
        let cleaned = node.autoCleanedDisplayName.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedFlag = NodeCountryResolver.resolve(for: node).flag
        let fallbackFlag = resolvedFlag.isEmpty ? "🌐" : resolvedFlag

        let scalars = Array(cleaned.unicodeScalars)
        if scalars.count >= 2,
           (0x1F1E6...0x1F1FF).contains(scalars[0].value),
           (0x1F1E6...0x1F1FF).contains(scalars[1].value)
        {
            var flagView = String.UnicodeScalarView()
            flagView.append(scalars[0])
            flagView.append(scalars[1])
            let extractedFlag = String(flagView)
            var remainderView = String.UnicodeScalarView()
            for scalar in scalars.dropFirst(2) {
                remainderView.append(scalar)
            }
            let remainder = String(remainderView).trimmingCharacters(in: .whitespacesAndNewlines)
            return (extractedFlag, remainder.isEmpty ? node.displayName : remainder)
        }
        return (fallbackFlag, cleaned.isEmpty ? node.displayName : cleaned)
    }

    fileprivate static func stealthToneColor(_ tone: NodeStealthBadgeTone) -> Color {
        switch tone {
        case .emerald: return XenZTheme.emerald
        case .violet: return XenZTheme.violet
        case .cyan: return XenZTheme.cyan
        case .amber: return XenZTheme.amber
        case .rose: return XenZTheme.rose
        }
    }

    private func unlockStatusColor(_ status: UnlockStatus) -> Color {
        switch status {
        case .unlocked: return XenZTheme.emerald
        case .regionLocked: return XenZTheme.amber
        case .blocked: return XenZTheme.rose
        case .unknown: return XenZTheme.textSecondary
        }
    }

    private func unlockPill(_ label: String, status: UnlockStatus) -> some View {
        let color = unlockStatusColor(status)
        return HStack(spacing: 3) {
            Circle()
                .fill(color)
                .frame(width: 4.5, height: 4.5)
            Text(label)
                .font(.system(size: 8.5, weight: .bold).monospacedDigit())
                .lineLimit(1)
        }
        .foregroundStyle(color)
        .padding(.horizontal, 5.5)
        .padding(.vertical, 2)
        .background(color.opacity(0.13), in: Capsule())
    }

    private func ipTypePill(_ ipTypeLabel: String) -> some View {
        let display: String
        let color: Color
        switch ipTypeLabel {
        case "Residential":
            display = "Res"
            color = XenZTheme.emerald
        case "Datacenter":
            display = "DC"
            color = XenZTheme.amber
        case "Connect for IP":
            display = "IP: Connect"
            color = XenZTheme.textSecondary
        default:
            display = ipTypeLabel
            color = XenZTheme.textSecondary
        }
        return Text(display)
            .font(.system(size: 8.5, weight: .bold).monospacedDigit())
            .lineLimit(1)
            .foregroundStyle(color)
            .padding(.horizontal, 5.5)
            .padding(.vertical, 2)
            .background(color.opacity(0.13), in: Capsule())
    }

    private func securityPill(_ title: String, icon: String?, color: Color) -> some View {
        HStack(spacing: 3) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 8, weight: .bold))
            }
            Text(title)
                .font(.system(size: 9, weight: .bold).monospacedDigit())
                .lineLimit(1)
        }
        .foregroundStyle(color)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(color.opacity(0.14), in: Capsule())
    }

    private func protocolFilterPill(title: String, protocolValue: VPNProtocol?) -> some View {
        let isSelected = selectedProtocol == protocolValue
        return Button {
            selectedProtocol = protocolValue
        } label: {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(isSelected ? XenZTheme.onAccent : XenZTheme.textPrimary.opacity(0.88))
                .padding(.horizontal, 12)
                .frame(minHeight: 34)
                .background(isSelected ? accent : XenZTheme.card, in: Capsule())
                .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: isSelected ? 0 : 1))
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private func latencyBadge(_ ms: Int?) -> some View {
        if let ms {
            if ms < 0 {
                Text("Timeout")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(XenZTheme.rose)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(XenZTheme.rose.opacity(0.14), in: Capsule())
            } else {
                let color = ms < 150 ? XenZTheme.emerald : (ms < 350 ? XenZTheme.amber : XenZTheme.rose)
                Text("\(ms) ms")
                    .font(.caption2.monospacedDigit().weight(.bold))
                    .foregroundStyle(color)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(color.opacity(0.14), in: Capsule())
            }
        } else {
            Text("— ms")
                .font(.caption2.monospacedDigit())
                .foregroundStyle(XenZTheme.textSecondary.opacity(0.65))
        }
    }
}

private struct NodeLatencySparkline: View {
    let samples: [NodeHealthSample]
    let accent: Color

    private var strokeColor: Color {
        guard let last = samples.last else { return XenZTheme.textSecondary.opacity(0.35) }
        if !last.success { return XenZTheme.rose }
        if last.latencyMs < 150 { return XenZTheme.emerald }
        if last.latencyMs < 350 { return XenZTheme.amber }
        return XenZTheme.rose
    }

    private var accessibilitySummary: String {
        guard !samples.isEmpty else { return "No 24-hour stability samples" }
        let okCount = samples.filter(\.success).count
        return "24-hour stability: \(okCount) of \(samples.count) probes succeeded"
    }

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let h = geo.size.height
            let ordered = Array(samples.suffix(24))
            if ordered.count >= 2 {
                let successes = ordered.filter { $0.success && $0.latencyMs > 0 }.map { Double($0.latencyMs) }
                let minV = successes.min() ?? 0
                let maxV = max(minV + 20, successes.max() ?? 100)
                let range = max(1.0, maxV - minV)
                let pad: CGFloat = 2.5

                let points: [CGPoint] = ordered.enumerated().map { index, sample in
                    let x = w * CGFloat(index) / CGFloat(max(1, ordered.count - 1))
                    let y: CGFloat
                    if sample.success && sample.latencyMs > 0 {
                        let norm = (Double(sample.latencyMs) - minV) / range
                        y = pad + (h - pad * 2) * CGFloat(min(max(norm, 0), 1))
                    } else {
                        y = h - pad
                    }
                    return CGPoint(x: x, y: y)
                }

                ZStack {
                    Path { path in
                        guard let first = points.first, let last = points.last else { return }
                        path.move(to: CGPoint(x: first.x, y: h))
                        path.addLine(to: first)
                        for pt in points.dropFirst() {
                            path.addLine(to: pt)
                        }
                        path.addLine(to: CGPoint(x: last.x, y: h))
                        path.closeSubpath()
                    }
                    .fill(
                        LinearGradient(
                            colors: [strokeColor.opacity(0.28), strokeColor.opacity(0.02)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )

                    Path { path in
                        guard let first = points.first else { return }
                        path.move(to: first)
                        for pt in points.dropFirst() {
                            path.addLine(to: pt)
                        }
                    }
                    .stroke(strokeColor, style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))

                    ForEach(Array(ordered.enumerated()), id: \.offset) { idx, sample in
                        if !sample.success {
                            Circle()
                                .fill(XenZTheme.rose)
                                .frame(width: 3, height: 3)
                                .position(points[idx])
                        }
                    }
                }
            } else {
                Path { path in
                    path.move(to: CGPoint(x: 0, y: h * 0.55))
                    path.addLine(to: CGPoint(x: w, y: h * 0.55))
                }
                .stroke(
                    samples.count == 1 ? strokeColor.opacity(0.65) : XenZTheme.textSecondary.opacity(0.28),
                    style: StrokeStyle(lineWidth: 1, dash: [3, 2])
                )
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilitySummary)
    }
}

private struct NodeShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

private enum NodeThroughputProbe {
    private struct GoNodeTestDTO: Decodable, Sendable {
        let latencyMs: Int?
        let statusCode: Int?
        let warpStatus: String?
        let error: String?
    }

    private struct DownloadOutcome: Sendable {
        let receivedBytes: Int64
        let elapsedSeconds: Double
        let ttfbMs: Int?
    }

    private static let goProbeQueue = DispatchQueue(label: "com.xenzvpn.node-throughput-probe", qos: .userInitiated)

    private final class SpeedProbeDelegate: NSObject, URLSessionDataDelegate, Sendable {
        private struct State {
            var firstByteAt: CFAbsoluteTime?
            var receivedBytes: Int64 = 0
            var finished = false
            var continuation: CheckedContinuation<DownloadOutcome, Error>?
            var task: URLSessionDataTask?
        }

        private let requestStart = CFAbsoluteTimeGetCurrent()
        private let maxDuration: TimeInterval = 5.5
        private let targetBytes: Int64 = 5 * 1024 * 1024
        private let state = OSAllocatedUnfairLock(uncheckedState: State())

        func run(session: URLSession, url: URL) async throws -> DownloadOutcome {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { cont in
                    let dataTask: URLSessionDataTask? = state.withLockUnchecked { s in
                        if s.finished || Task.isCancelled {
                            s.finished = true
                            return nil
                        }
                        s.continuation = cont
                        var request = URLRequest(url: url, timeoutInterval: 8)
                        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                        let created = session.dataTask(with: request)
                        s.task = created
                        return created
                    }
                    if let dataTask {
                        dataTask.resume()
                    } else {
                        cont.resume(throwing: CancellationError())
                    }
                }
            } onCancel: {
                let task: URLSessionDataTask? = state.withLockUnchecked { $0.task }
                task?.cancel()
                finish(.failure(CancellationError()))
            }
        }

        func urlSession(
            _: URLSession,
            dataTask _: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
                let code = (response as? HTTPURLResponse)?.statusCode ?? -1
                completionHandler(.cancel)
                finish(.failure(NSError(domain: "NodeThroughputProbe", code: code, userInfo: [
                    NSLocalizedDescriptionKey: "Speed mirror returned HTTP \(code)",
                ])))
                return
            }
            completionHandler(.allow)
        }

        func urlSession(_: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            let now = CFAbsoluteTimeGetCurrent()
            let doneOutcome: DownloadOutcome? = state.withLockUnchecked { s in
                if s.firstByteAt == nil {
                    s.firstByteAt = now
                }
                s.receivedBytes += Int64(data.count)
                let start = s.firstByteAt ?? requestStart
                let elapsed = max(0.001, now - start)
                if s.receivedBytes >= targetBytes || elapsed >= maxDuration {
                    let ttfb = s.firstByteAt.map { max(1, Int(($0 - requestStart) * 1000)) }
                    return DownloadOutcome(receivedBytes: s.receivedBytes, elapsedSeconds: elapsed, ttfbMs: ttfb)
                }
                return nil
            }
            if let doneOutcome {
                dataTask.cancel()
                finish(.success(doneOutcome))
            }
        }

        func urlSession(_: URLSession, task _: URLSessionTask, didCompleteWithError error: Error?) {
            let now = CFAbsoluteTimeGetCurrent()
            if let error {
                let outcome: DownloadOutcome? = state.withLockUnchecked { s in
                    guard !s.finished, let start = s.firstByteAt, s.receivedBytes >= 65_536 else { return nil }
                    let elapsed = max(0.05, now - start)
                    let ttfb = max(1, Int((start - requestStart) * 1000))
                    return DownloadOutcome(receivedBytes: s.receivedBytes, elapsedSeconds: elapsed, ttfbMs: ttfb)
                }
                if let outcome {
                    finish(.success(outcome))
                } else {
                    finish(.failure(error))
                }
                return
            }
            let outcome: DownloadOutcome = state.withLockUnchecked { s in
                let start = s.firstByteAt ?? requestStart
                let elapsed = max(0.05, now - start)
                let ttfb = s.firstByteAt.map { max(1, Int(($0 - requestStart) * 1000)) }
                return DownloadOutcome(receivedBytes: s.receivedBytes, elapsedSeconds: elapsed, ttfbMs: ttfb)
            }
            finish(.success(outcome))
        }

        private func finish(_ result: Result<DownloadOutcome, Error>) {
            let cont: CheckedContinuation<DownloadOutcome, Error>? = state.withLockUnchecked { s in
                guard !s.finished else { return nil }
                s.finished = true
                let existing = s.continuation
                s.continuation = nil
                s.task = nil
                return existing
            }
            cont?.resume(with: result)
        }
    }

    static func measureActiveTunnelThroughput(core: ActiveCoreEngine) async -> NodeSpeedTestResult {
        let mirrors = [
            "https://speed.cloudflare.com/__down?bytes=5000000",
            "https://cachefly.cachefly.net/10mb.test",
        ]
        var lastError = "Unable to reach speed test mirrors."

        for rawURL in mirrors {
            guard let url = URL(string: rawURL) else { continue }
            let delegateQueue = OperationQueue()
            delegateQueue.maxConcurrentOperationCount = 1
            delegateQueue.qualityOfService = .utility

            let config = URLSessionConfiguration.ephemeral
            config.urlCache = nil
            config.httpCookieStorage = nil
            config.httpShouldSetCookies = false
            config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            config.tlsMinimumSupportedProtocolVersion = .TLSv12
            config.waitsForConnectivity = false
            config.timeoutIntervalForRequest = 8
            config.timeoutIntervalForResource = 10

            let delegate = SpeedProbeDelegate()
            let session = URLSession(configuration: config, delegate: delegate, delegateQueue: delegateQueue)
            defer { session.invalidateAndCancel() }

            do {
                let outcome = try await delegate.run(session: session, url: url)
                guard outcome.receivedBytes > 0, outcome.elapsedSeconds > 0 else { continue }
                let mbps = (Double(outcome.receivedBytes) * 8.0) / (outcome.elapsedSeconds * 1_000_000.0)
                let ttfbLabel = outcome.ttfbMs.map { " • TTFB \($0) ms" } ?? ""
                return NodeSpeedTestResult(
                    mbps: mbps,
                    ttfbMs: outcome.ttfbMs,
                    rttMs: outcome.ttfbMs,
                    core: core,
                    summary: String(format: "%.1f Mbps%@", mbps, ttfbLabel),
                    isFullThroughput: true,
                    isError: false
                )
            } catch {
                if Task.isCancelled {
                    return NodeSpeedTestResult(
                        mbps: nil,
                        ttfbMs: nil,
                        rttMs: nil,
                        core: core,
                        summary: "Speed test cancelled",
                        isFullThroughput: false,
                        isError: true
                    )
                }
                lastError = error.localizedDescription
            }
        }

        return NodeSpeedTestResult(
            mbps: nil,
            ttfbMs: nil,
            rttMs: nil,
            core: core,
            summary: lastError,
            isFullThroughput: false,
            isError: true
        )
    }

    static func probeNodeViaCore(
        node: VPNNode,
        core: ActiveCoreEngine,
        allNodes: [VPNNode],
        settings: VPNSettings
    ) async -> NodeSpeedTestResult {
        let configJSON: String
        do {
            if core == .singbox {
                configJSON = try SingBoxConfigGenerator.generateSingleNodeTestConfig(node: node, settings: settings)
            } else {
                configJSON = try XrayConfigGenerator.generateSingleNodeTestConfig(
                    node: node,
                    allNodes: allNodes,
                    settings: settings,
                    timeoutSeconds: 6
                )
            }
        } catch {
            return NodeSpeedTestResult(
                mbps: nil,
                ttfbMs: nil,
                rttMs: nil,
                core: core,
                summary: error.localizedDescription,
                isFullThroughput: false,
                isError: true
            )
        }

        // Go's LibXrayTestNode / LibXrayTestSingBoxNode cap response body reads to 4096 bytes.
        // We probe end-to-end honestly and guide the user to connect via this node for full Mbps.
        let probeURL = "https://speed.cloudflare.com/__down?bytes=4096"
        return await withCheckedContinuation { continuation in
            goProbeQueue.async {
                var err: NSError?
                let data: Data?
                if core == .singbox {
                    data = LibXrayTestSingBoxNode(configJSON, probeURL, 6000, &err)
                } else {
                    data = LibXrayTestNode(configJSON, probeURL, 6000, &err)
                }
                if let err {
                    continuation.resume(returning: NodeSpeedTestResult(
                        mbps: nil,
                        ttfbMs: nil,
                        rttMs: nil,
                        core: core,
                        summary: err.localizedDescription,
                        isFullThroughput: false,
                        isError: true
                    ))
                    return
                }
                guard let data, !data.isEmpty,
                      let dto = try? JSONDecoder().decode(GoNodeTestDTO.self, from: data)
                else {
                    continuation.resume(returning: NodeSpeedTestResult(
                        mbps: nil,
                        ttfbMs: nil,
                        rttMs: nil,
                        core: core,
                        summary: "Unreadable \(core.displayName) probe response",
                        isFullThroughput: false,
                        isError: true
                    ))
                    return
                }
                if let code = dto.statusCode, !(200...399).contains(code) {
                    continuation.resume(returning: NodeSpeedTestResult(
                        mbps: nil,
                        ttfbMs: nil,
                        rttMs: nil,
                        core: core,
                        summary: dto.error ?? "HTTP \(code)",
                        isFullThroughput: false,
                        isError: true
                    ))
                    return
                }
                if let ms = dto.latencyMs, ms > 0 {
                    continuation.resume(returning: NodeSpeedTestResult(
                        mbps: nil,
                        ttfbMs: ms,
                        rttMs: ms,
                        core: core,
                        summary: "RTT \(ms) ms via \(core.displayName) — connect node for full Mbps",
                        isFullThroughput: false,
                        isError: false
                    ))
                } else {
                    continuation.resume(returning: NodeSpeedTestResult(
                        mbps: nil,
                        ttfbMs: nil,
                        rttMs: nil,
                        core: core,
                        summary: dto.error ?? "Probe failed",
                        isFullThroughput: false,
                        isError: true
                    ))
                }
            }
        }
    }
}

private struct NodeDetailSheet: View {
    private static let qrContext = CIContext()

    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var authManager: BiometricAuthManager

    let node: VPNNode
    let subscriptionID: UUID
    let speedTestResult: NodeSpeedTestResult?
    let isRunningSpeedTest: Bool
    let onRunSpeedTest: (VPNNode) -> Void
    let onEdit: (VPNNode) -> Void

    @State private var qrImage: UIImage?
    @State private var secretsUnlocked = false
    @State private var isTestingLatency = false
    @State private var isTestingQuality = false
    @State private var lastLatencyFeedback: String?
    @State private var lastLatencyOK: Bool?
    @State private var showRenameAlert = false
    @State private var customNameDraft = ""

    private var currentNode: VPNNode {
        if let sub = subscriptionService.subscriptions.first(where: { $0.id == subscriptionID }),
           let updated = sub.nodes.first(where: { $0.id == node.id })
        {
            return updated
        }
        return node
    }

    private var needsSecretAuth: Bool {
        (subscriptionService.settings.appLockEnabled || subscriptionService.settings.lockSecretsOnly) && !secretsUnlocked
    }

    private var redactSensitiveHosts: Bool {
        subscriptionService.settings.screenshotRedactionEnabled
    }

    private var shareURI: String {
        XrayConfigGenerator.buildURI(for: currentNode)
    }

    private var detourLabel: String? {
        guard let detourID = currentNode.detourNodeID,
              let sub = subscriptionService.subscriptions.first(where: { $0.id == subscriptionID }),
              let hop = sub.nodes.first(where: { $0.id == detourID })
        else {
            return nil
        }
        return "\(hop.autoCleanedDisplayName) (\(hop.protocol.shortTag))"
    }

    var body: some View {
        let activeNode = currentNode
        let resolvedCore = activeNode.resolvedCore(
            preference: subscriptionService.settings.coreEnginePreference,
            antiDPI: subscriptionService.settings.antiDPI,
            gamingMode: subscriptionService.settings.gamingModeEnabled
        )
        NavigationStack {
            List {
                Section("Quick Actions & Throughput") {
                    Button {
                        runSingleNodeTest(activeNode)
                    } label: {
                        HStack {
                            Label("Test Latency", systemImage: "speedometer")
                                .foregroundStyle(accent)
                            Spacer()
                            if isTestingLatency {
                                ProgressView()
                            } else if let ms = activeNode.latencyMs {
                                if ms > 0 {
                                    Text("\(ms) ms")
                                        .font(.caption.monospacedDigit().weight(.semibold))
                                        .foregroundStyle(ms < 150 ? XenZTheme.emerald : (ms < 350 ? XenZTheme.amber : XenZTheme.rose))
                                } else {
                                    Text("Timeout")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(XenZTheme.rose)
                                }
                            }
                        }
                        .frame(minHeight: 36)
                    }
                    .disabled(isTestingLatency || isTestingQuality || isRunningSpeedTest)

                    Button {
                        onRunSpeedTest(activeNode)
                    } label: {
                        HStack {
                            Label("Throughput Speed Test (Mbps)", systemImage: "bolt.horizontal.circle")
                                .foregroundStyle(XenZTheme.cyan)
                            Spacer()
                            if isRunningSpeedTest {
                                ProgressView()
                            } else if let mbps = speedTestResult?.mbps {
                                Text(String(format: "%.1f Mbps", mbps))
                                    .font(.caption.monospacedDigit().weight(.bold))
                                    .foregroundStyle(mbps >= 30 ? XenZTheme.emerald : (mbps >= 10 ? XenZTheme.amber : XenZTheme.rose))
                            } else if let rtt = speedTestResult?.rttMs {
                                Text("RTT \(rtt) ms")
                                    .font(.caption.monospacedDigit().weight(.semibold))
                                    .foregroundStyle(accent)
                            }
                        }
                        .frame(minHeight: 36)
                    }
                    .disabled(isTestingLatency || isTestingQuality || isRunningSpeedTest)

                    if let speedTestResult {
                        Text(speedTestResult.summary)
                            .font(.caption.monospaced())
                            .foregroundStyle(speedTestResult.isError ? XenZTheme.rose : XenZTheme.emerald)
                    }

                    Button {
                        runQualityProbe(activeNode)
                    } label: {
                        HStack {
                            Label("Quality & Jitter Probe (3×)", systemImage: "waveform.path.ecg")
                                .foregroundStyle(XenZTheme.emerald)
                            Spacer()
                            if isTestingQuality {
                                ProgressView()
                            } else if let q = activeNode.quality {
                                Text("Score \(Int(q.qualityScore.rounded()))/100")
                                    .font(.caption.monospacedDigit().weight(.semibold))
                                    .foregroundStyle(q.qualityScore >= 75 ? XenZTheme.emerald : XenZTheme.amber)
                            }
                        }
                        .frame(minHeight: 36)
                    }
                    .disabled(isTestingLatency || isTestingQuality || isRunningSpeedTest)

                    if let feedback = lastLatencyFeedback {
                        Text(feedback)
                            .font(.caption.monospaced())
                            .foregroundStyle((lastLatencyOK ?? false) ? XenZTheme.emerald : XenZTheme.rose)
                    }

                    if !activeNode.latencyHistory.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("24h Stability Trend")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(XenZTheme.textSecondary)
                                Spacer()
                                let okCount = activeNode.latencyHistory.filter(\.success).count
                                Text("\(okCount)/\(activeNode.latencyHistory.count) OK")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(XenZTheme.textSecondary)
                            }
                            NodeLatencySparkline(samples: activeNode.latencyHistory, accent: accent)
                                .frame(height: 36)
                        }
                        .padding(.vertical, 4)
                    }

                    Button {
                        subscriptionService.toggleFavorite(nodeID: activeNode.id)
                        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    } label: {
                        Label(
                            activeNode.isFavorite ? "Pinned in Favorites" : "Pin to Favorites",
                            systemImage: activeNode.isFavorite ? "star.fill" : "star"
                        )
                        .foregroundStyle(XenZTheme.amber)
                        .frame(minHeight: 36)
                    }

                    Button {
                        customNameDraft = activeNode.customDisplayName ?? activeNode.autoCleanedDisplayName
                        showRenameAlert = true
                    } label: {
                        HStack {
                            Label("Custom Display Name", systemImage: "character.cursor.ibeam")
                                .foregroundStyle(XenZTheme.textPrimary)
                            Spacer()
                            Text(activeNode.customDisplayName?.isEmpty == false ? activeNode.customDisplayName! : "Auto-Cleaned")
                                .font(.caption)
                                .foregroundStyle(XenZTheme.textSecondary)
                                .lineLimit(1)
                        }
                        .frame(minHeight: 36)
                    }
                }
                .listRowBackground(XenZTheme.card)

                if activeNode.isPostQuantum || activeNode.isAntiDPI || activeNode.securityWarningBadge != nil {
                    Section("Security & Protocol Capabilities") {
                        if activeNode.isPostQuantum {
                            Label("Post-Quantum Cryptography (ML-KEM-768 / ML-DSA-65)", systemImage: "lock.shield.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(XenZTheme.violet)
                        }
                        if activeNode.isAntiDPI {
                            Label("Anti-DPI Obfuscation Active (XHTTP+REALITY / Salamander)", systemImage: "waveform.path.ecg")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(accent)
                        }
                        if let warn = activeNode.securityWarningBadge {
                            let isCleartext = warn.lowercased().contains("cleartext") || warn.lowercased().contains("unencrypted")
                            Label("Security Warning: \(warn)", systemImage: "exclamationmark.triangle.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(isCleartext ? XenZTheme.rose : XenZTheme.amber)
                        }
                    }
                    .listRowBackground(XenZTheme.card)
                }

                Section("Share QR Code & URI") {
                    if needsSecretAuth {
                        Button {
                            Task {
                                let ok = await authManager.authenticate(reason: "Authenticate to reveal node URI and QR code.")
                                if ok {
                                    secretsUnlocked = true
                                    qrImage = Self.makeQRCodeImage(from: shareURI)
                                }
                            }
                        } label: {
                            Label("Unlock with \(authManager.biometryDisplayName)", systemImage: authManager.biometryIcon)
                                .foregroundStyle(accent)
                                .frame(minHeight: 36)
                        }
                    } else if let qrImage {
                        HStack {
                            Spacer()
                            Image(uiImage: qrImage)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 180, height: 180)
                                .padding(10)
                                .background(Color.white, in: RoundedRectangle(cornerRadius: 12))
                                .blur(radius: redactSensitiveHosts ? 8 : 0)
                            Spacer()
                        }
                        .padding(.vertical, 6)
                        if redactSensitiveHosts {
                            Label("QR code blurred while Screenshot Redaction is enabled.", systemImage: "eye.slash.fill")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.amber)
                        }
                        Button {
                            ClipboardPrivacyHelper.copySensitive(shareURI)
                            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                            subscriptionService.showToast("Node URI copied (local-only, expires in 60s)")
                        } label: {
                            Label("Copy Node URI (Local-Only 60s)", systemImage: "doc.on.doc")
                                .foregroundStyle(accent)
                                .frame(minHeight: 36)
                        }
                        ShareLink(item: shareURI) {
                            Label("Share Node URI", systemImage: "square.and.arrow.up")
                                .foregroundStyle(XenZTheme.violet)
                                .frame(minHeight: 36)
                        }
                    }
                }
                .listRowBackground(XenZTheme.card)

                if let compatWarning = activeNode.xrayCompatibilityWarning {
                    Section(activeNode.isXraySupported ? "Compatibility Notice" : "Routed via sing-box") {
                        Label(compatWarning, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(activeNode.isXraySupported ? XenZTheme.amber : XenZTheme.violet)
                    }
                    .listRowBackground(XenZTheme.card)
                }

                Section("Server") {
                    detailRow("Display Name", activeNode.autoCleanedDisplayName)
                    if activeNode.customDisplayName != nil {
                        detailRow("Original Name", activeNode.name)
                    }
                    detailRow("Protocol", activeNode.protocol.displayName)
                    detailRow("Core Engine", "[\(resolvedCore.shortTag)] \(resolvedCore.displayName)")
                    detailRow("Host", activeNode.server, redact: redactSensitiveHosts)
                    if let embeddedIP = XrayConfigGenerator.extractEmbeddedIP(from: activeNode.server) {
                        detailRow("Embedded IP", embeddedIP, redact: redactSensitiveHosts)
                    }
                    detailRow("Port", "\(activeNode.port)")
                    if let latency = activeNode.latencyMs, latency > 0 {
                        detailRow("Latency", "\(latency) ms")
                    }
                    if let quality = activeNode.quality {
                        if let median = quality.medianLatencyMs {
                            detailRow("Median RTT", "\(median) ms")
                        }
                        if let jitter = quality.jitterMs {
                            detailRow("Jitter", "\(jitter) ms")
                        }
                        detailRow("Probe Loss", String(format: "%.0f%%", quality.lossPercent))
                        detailRow("Quality Score", String(format: "%.0f / 100", quality.qualityScore))
                    }
                    if activeNode.protocol == .vless,
                       let enc = activeNode.vlessEncryption?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !enc.isEmpty,
                       enc.lowercased() != "none"
                    {
                        detailRow("VLESS Encryption", needsSecretAuth ? "••••••••" : enc)
                    }
                    if let hop = detourLabel {
                        detailRow("Detour Hop", hop)
                    }
                    if let cc = activeNode.congestionControl, !cc.isEmpty {
                        detailRow("Congestion", cc)
                    }
                    if let relay = activeNode.udpRelayMode, !relay.isEmpty {
                        detailRow("UDP Relay", relay)
                    }
                    if let stlsVer = activeNode.shadowTLSVersion {
                        detailRow("ShadowTLS", "v\(stlsVer)")
                    }
                    if let up = activeNode.upMbps, up > 0 {
                        detailRow("Up Mbps", "\(up)")
                    }
                    if let down = activeNode.downMbps, down > 0 {
                        detailRow("Down Mbps", "\(down)")
                    }
                }
                let stealthBadges = activeNode.stealthHealthBadges
                let stealthWarning = activeNode.preConnectStealthWarning
                if !stealthBadges.isEmpty || stealthWarning != nil {
                    Section("Stealth & Post-Quantum Health") {
                        if !stealthBadges.isEmpty {
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    ForEach(stealthBadges) { badge in
                                        let toneColor = NodeListView.stealthToneColor(badge.tone)
                                        HStack(spacing: 4) {
                                            Image(systemName: badge.icon)
                                                .font(.system(size: 10, weight: .bold))
                                            Text(badge.label)
                                                .font(.caption2.weight(.semibold).monospacedDigit())
                                                .lineLimit(1)
                                        }
                                        .foregroundStyle(toneColor)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 4)
                                        .background(toneColor.opacity(0.14), in: Capsule())
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                        }
                        if let stealthWarning {
                            let isInsecure = stealthWarning.lowercased().contains("allowinsecure")
                            Label(stealthWarning, systemImage: "exclamationmark.triangle.fill")
                                .font(.caption)
                                .foregroundStyle(isInsecure ? XenZTheme.rose : XenZTheme.amber)
                        }
                    }
                    .listRowBackground(XenZTheme.card)
                }
                if let tls = activeNode.tls, tls.enabled {
                    Section("TLS / REALITY") {
                        detailRow("SNI", tls.serverName ?? "-", redact: redactSensitiveHosts && tls.serverName != nil)
                        if tls.insecure {
                            detailRow("Legacy Insecure", "Ignored by Xray v26")
                        }
                        if let pcs = tls.pinnedPeerCertSha256, !pcs.isEmpty {
                            detailRow("Cert Pin (SHA-256)", pcs)
                        }
                        if let vcn = tls.verifyPeerCertByName, !vcn.isEmpty {
                            detailRow("Verify Cert Name", vcn, redact: redactSensitiveHosts)
                        }
                        if let fp = tls.fingerprint { detailRow("uTLS", fp) }
                        if !tls.alpn.isEmpty { detailRow("ALPN", tls.alpn.joined(separator: ", ")) }
                        if tls.realityPublicKey != nil { detailRow("REALITY", "Enabled") }
                        if let spx = tls.realitySpiderX, !spx.isEmpty {
                            detailRow("SpiderX", spx)
                        }
                        if let pqv = tls.realityMldsa65Verify, !pqv.isEmpty {
                            detailRow("ML-DSA-65 Verify", "Enabled")
                        }
                    }
                }
                if let transport = activeNode.transport {
                    Section("Transport") {
                        detailRow("Type", transport.type.rawValue.uppercased())
                        if let mode = transport.xhttpMode, !mode.isEmpty {
                            detailRow("XHTTP Mode", mode)
                        }
                        if let host = transport.host { detailRow("Host", host, redact: redactSensitiveHosts) }
                        if let path = transport.path { detailRow("Path", path) }
                        if let extra = transport.xhttpExtra, !extra.isEmpty {
                            detailRow("XHTTP Extra", extra)
                        }
                        if let svc = transport.serviceName { detailRow("Service", svc) }
                        if let headerType = transport.kcpHeaderType, !headerType.isEmpty {
                            detailRow("mKCP Header", headerType)
                        }
                        if let seed = transport.kcpSeed, !seed.isEmpty {
                            detailRow("mKCP Seed", needsSecretAuth ? "••••••••" : seed)
                        }
                        if let ed = transport.maxEarlyData, ed > 0 {
                            detailRow("Early Data", "\(ed) bytes")
                        }
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Node Details")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                if !needsSecretAuth && qrImage == nil {
                    qrImage = Self.makeQRCodeImage(from: shareURI)
                }
            }
            .alert("Rename Node", isPresented: $showRenameAlert) {
                TextField("Custom display name", text: $customNameDraft)
                Button("Save") {
                    let trimmed = customNameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                    subscriptionService.updateNodeCustomName(
                        nodeID: activeNode.id,
                        name: trimmed.isEmpty || trimmed == activeNode.name ? nil : trimmed
                    )
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                }
                Button("Reset to Original", role: .destructive) {
                    subscriptionService.updateNodeCustomName(nodeID: activeNode.id, name: nil)
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Custom names are preserved across remote subscription refreshes.")
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Edit") {
                        onEdit(activeNode)
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private func runSingleNodeTest(_ target: VPNNode) {
        guard !isTestingLatency else { return }
        isTestingLatency = true
        lastLatencyFeedback = nil
        lastLatencyOK = nil
        Task {
            let ms = await subscriptionService.testNode(
                target,
                commandClient: commandClient,
                isVPNConnected: vpnManager.isConnected
            )
            if let ms, ms > 0 {
                lastLatencyFeedback = "Reachable • \(ms) ms"
                lastLatencyOK = true
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            } else {
                lastLatencyFeedback = "Probe failed or timed out"
                lastLatencyOK = false
                HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            }
            isTestingLatency = false
        }
    }

    private func runQualityProbe(_ target: VPNNode) {
        guard !isTestingQuality else { return }
        isTestingQuality = true
        lastLatencyFeedback = nil
        lastLatencyOK = nil
        Task {
            let metrics = await subscriptionService.testNodeQuality(target)
            if let median = metrics.medianLatencyMs, median > 0 {
                let jitterText = metrics.jitterMs.map { " • jitter \($0) ms" } ?? ""
                lastLatencyFeedback = "Quality \(Int(metrics.qualityScore.rounded()))/100 • median \(median) ms\(jitterText) • loss \(Int(metrics.lossPercent.rounded()))%"
                lastLatencyOK = true
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            } else {
                lastLatencyFeedback = "Quality probe failed (100% packet loss)"
                lastLatencyOK = false
                HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            }
            isTestingQuality = false
        }
    }

    private func detailRow(_ label: String, _ value: String, redact: Bool = false) -> some View {
        HStack {
            Text(label)
                .foregroundStyle(XenZTheme.textSecondary)
            Spacer()
            Text(value)
                .foregroundStyle(XenZTheme.textPrimary)
                .font(.subheadline.monospaced())
                .multilineTextAlignment(.trailing)
                .blur(radius: redact ? 6 : 0)
        }
        .listRowBackground(XenZTheme.card)
    }

    private static func makeQRCodeImage(from string: String) -> UIImage? {
        guard let data = string.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator")
        else {
            return nil
        }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = qrContext.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
