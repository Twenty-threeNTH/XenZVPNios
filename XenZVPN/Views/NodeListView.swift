import CoreImage
import SwiftUI
import UIKit
import XenZCore

private enum NodeListSheet: Identifiable {
    case inspect(VPNNode)
    case edit(VPNNode)
    case warpGenerator

    var id: String {
        switch self {
        case .inspect(let node): return "inspect-\(node.id.uuidString)"
        case .edit(let node): return "edit-\(node.id.uuidString)"
        case .warpGenerator: return "warpGenerator"
        }
    }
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

    private var subscription: SubscriptionProfile? {
        subscriptionService.subscriptions.first(where: { $0.id == subscriptionID })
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

    private func filteredNodes(in sub: SubscriptionProfile) -> [VPNNode] {
        sub.nodes.filter { node in
            if let selectedProtocol, node.protocol != selectedProtocol {
                return false
            }
            if debouncedSearchText.isEmpty {
                return true
            }
            return node.displayName.localizedCaseInsensitiveContains(debouncedSearchText) ||
                node.name.localizedCaseInsensitiveContains(debouncedSearchText) ||
                node.server.localizedCaseInsensitiveContains(debouncedSearchText) ||
                node.protocol.displayName.localizedCaseInsensitiveContains(debouncedSearchText)
        }
    }

    private func sortedNodes(_ nodes: [VPNNode], tagMap: [UUID: String]) -> [VPNNode] {
        switch subscriptionService.settings.nodeSortOrder {
        case .default:
            return nodes
        case .name:
            return nodes.sorted {
                $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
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
                return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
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
        return sub.nodes.first(where: { $0.id == detourID })?.displayName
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

    var body: some View {
        let tagMap = activeTagMap
        List {
            if let sub = subscription {
                if let raw = sub.rawXrayConfig, !raw.isEmpty {
                    Section("Config Mode") {
                        Toggle(
                            "Use Raw Xray JSON",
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
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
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

                let matchingNodes = filteredNodes(in: sub)
                let orderedNodes = sortedNodes(matchingNodes, tagMap: tagMap)
                let favorites = orderedNodes.filter(\.isFavorite)
                let nonFavorites = orderedNodes.filter { !$0.isFavorite }

                if orderedNodes.isEmpty {
                    Section("Nodes (0/\(sub.nodes.count))") {
                        Text("No matching nodes")
                            .font(.subheadline)
                            .foregroundStyle(XenZTheme.textSecondary)
                            .listRowBackground(XenZTheme.card)
                    }
                } else {
                    if !favorites.isEmpty {
                        Section("Favorites (\(favorites.count))") {
                            ForEach(favorites) { node in
                                nodeRowView(node, in: sub, tagMap: tagMap)
                            }
                        }
                    }

                    if subscriptionService.settings.groupNodesByCountry {
                        let countrySections = groupedByCountry(nonFavorites)
                        ForEach(countrySections, id: \.group.id) { entry in
                            Section("\(entry.group.flag) \(entry.group.name) (\(entry.nodes.count))") {
                                ForEach(entry.nodes) { node in
                                    nodeRowView(node, in: sub, tagMap: tagMap)
                                }
                            }
                        }
                    } else if !nonFavorites.isEmpty {
                        Section("Nodes (\(nonFavorites.count)/\(sub.nodes.count))") {
                            ForEach(nonFavorites) { node in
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
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                HStack(spacing: 12) {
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
                    .accessibilityLabel("Sort and Group Options")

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
                                subscriptionService.showToast("Fastest: \(fastest.displayName) (\(fastest.latencyMs ?? 0) ms)")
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
                NodeDetailSheet(node: node, subscriptionID: subscriptionID) { latestNode in
                    pendingEditNodeID = latestNode.id
                }
            case .edit(let node):
                NodeEditorSheet(editingNode: node, subscriptionID: subscriptionID)
            case .warpGenerator:
                WARPGeneratorSheet(targetSubscriptionID: subscriptionID)
            }
        }
    }

    private func nodeRowView(_ node: VPNNode, in sub: SubscriptionProfile, tagMap: [UUID: String]) -> some View {
        Button {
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
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text(node.protocol.shortTag)
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(XenZTheme.protocolColor(node.protocol), in: RoundedRectangle(cornerRadius: 5))

                        if node.isFavorite {
                            Image(systemName: "star.fill")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.amber)
                        }

                        Text(node.displayName)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(node.isXraySupported ? XenZTheme.textPrimary : XenZTheme.textSecondary)
                            .lineLimit(1)

                        if !node.isXraySupported {
                            Text("UNSUPPORTED")
                                .font(.system(size: 8, weight: .bold))
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background(XenZTheme.rose, in: Capsule())
                        }
                    }

                    HStack(spacing: 6) {
                        Text(node.endpointDescription)
                            .font(.caption2.monospaced())
                            .foregroundStyle(XenZTheme.textSecondary)
                            .lineLimit(1)
                        if let transport = node.transport, transport.type == .xhttp || transport.type == .kcp {
                            Text(transport.type == .xhttp ? "XHTTP" : "mKCP")
                                .font(.system(size: 9, weight: .semibold, design: .monospaced))
                                .foregroundStyle(accent)
                        }
                        if let hop = detourName(for: node, in: sub) {
                            Text("↳ via \(hop)")
                                .font(.caption2)
                                .foregroundStyle(accent)
                                .lineLimit(1)
                        }
                    }

                    let stealthBadges = node.stealthHealthBadges
                    let matrix = unlockMatrix.results[node.id]
                    if !stealthBadges.isEmpty || node.isPostQuantum || node.isAntiDPI || node.securityWarningBadge != nil || node.quality != nil || vpnManager.quarantinedNodeIDs.contains(node.id) {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 5) {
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
                            .foregroundStyle(XenZTheme.rose.opacity(0.9))
                            .lineLimit(2)
                    }
                }
                Spacer()
                latencyBadge(effectiveLatencyMs(for: node, tagMap: tagMap))
                if !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNode?.id == node.id {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(accent)
                }
            }
            .padding(.vertical, 2)
        }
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
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) {
                deleteNode(node)
            } label: {
                Label("Delete", systemImage: "trash")
            }
            Button {
                activeSheet = .edit(node)
            } label: {
                Label("Edit", systemImage: "pencil")
            }
            .tint(XenZTheme.amber)
            Button {
                activeSheet = .inspect(node)
            } label: {
                Label("Details", systemImage: "info.circle")
            }
            .tint(accent)
            if vpnManager.quarantinedNodeIDs.contains(node.id) {
                Button {
                    vpnManager.clearQuarantine(for: node.id)
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.showToast("Quarantine cleared for \(node.displayName)")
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
                    subscriptionService.showToast("Quarantine cleared for \(node.displayName)")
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
                Task {
                    if let ms = await subscriptionService.testNode(node, commandClient: commandClient, isVPNConnected: vpnManager.isConnected) {
                        subscriptionService.showToast("\(node.displayName): \(ms) ms")
                    } else {
                        subscriptionService.showToast("\(node.displayName): timeout/failed")
                    }
                }
            } label: {
                Label("Test Latency", systemImage: "speedometer")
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
                .padding(.vertical, 6)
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
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(XenZTheme.rose)
            } else {
                let color = ms < 150 ? XenZTheme.emerald : (ms < 350 ? XenZTheme.amber : XenZTheme.rose)
                Text("\(ms) ms")
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .foregroundStyle(color)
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
        return "\(hop.displayName) (\(hop.protocol.shortTag))"
    }

    var body: some View {
        let activeNode = currentNode
        NavigationStack {
            List {
                Section("Quick Actions & Latency") {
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
                    }
                    .disabled(isTestingLatency || isTestingQuality)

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
                    }
                    .disabled(isTestingLatency || isTestingQuality)

                    if let feedback = lastLatencyFeedback {
                        Text(feedback)
                            .font(.caption.monospaced())
                            .foregroundStyle((lastLatencyOK ?? false) ? XenZTheme.emerald : XenZTheme.rose)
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
                    }

                    Button {
                        customNameDraft = activeNode.customDisplayName ?? activeNode.name
                        showRenameAlert = true
                    } label: {
                        HStack {
                            Label("Custom Display Name", systemImage: "character.cursor.ibeam")
                                .foregroundStyle(XenZTheme.textPrimary)
                            Spacer()
                            Text(activeNode.customDisplayName?.isEmpty == false ? activeNode.customDisplayName! : "Default")
                                .font(.caption)
                                .foregroundStyle(XenZTheme.textSecondary)
                                .lineLimit(1)
                        }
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
                            Spacer()
                        }
                        .padding(.vertical, 6)
                        Button {
                            ClipboardPrivacyHelper.copySensitive(shareURI)
                            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                            subscriptionService.showToast("Node URI copied (local-only, expires in 60s)")
                        } label: {
                            Label("Copy Node URI (Local-Only 60s)", systemImage: "doc.on.doc")
                                .foregroundStyle(accent)
                        }
                    }
                }
                .listRowBackground(XenZTheme.card)

                if let compatWarning = activeNode.xrayCompatibilityWarning {
                    Section(activeNode.isXraySupported ? "Compatibility Notice" : "Unsupported on Xray-core") {
                        Label(compatWarning, systemImage: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(activeNode.isXraySupported ? XenZTheme.amber : XenZTheme.rose)
                    }
                    .listRowBackground(XenZTheme.card)
                }

                Section("Server") {
                    detailRow("Display Name", activeNode.displayName)
                    if activeNode.customDisplayName != nil {
                        detailRow("Original Name", activeNode.name)
                    }
                    detailRow("Protocol", activeNode.protocol.displayName)
                    detailRow("Host", activeNode.server)
                    if let embeddedIP = XrayConfigGenerator.extractEmbeddedIP(from: activeNode.server) {
                        detailRow("Embedded IP", embeddedIP)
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
                        detailRow("SNI", tls.serverName ?? "-")
                        if tls.insecure {
                            detailRow("Legacy Insecure", "Ignored by Xray v26")
                        }
                        if let pcs = tls.pinnedPeerCertSha256, !pcs.isEmpty {
                            detailRow("Cert Pin (SHA-256)", pcs)
                        }
                        if let vcn = tls.verifyPeerCertByName, !vcn.isEmpty {
                            detailRow("Verify Cert Name", vcn)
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
                        if let host = transport.host { detailRow("Host", host) }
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

    private func detailRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .foregroundStyle(XenZTheme.textSecondary)
            Spacer()
            Text(value)
                .foregroundStyle(XenZTheme.textPrimary)
                .font(.subheadline.monospaced())
                .multilineTextAlignment(.trailing)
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
