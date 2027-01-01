import SwiftUI
import XenZCore

private enum QuickNodePickerTab: String, CaseIterable, Identifiable {
    case favorites
    case fastest
    case recent

    var id: String { rawValue }

    var title: LocalizedStringKey {
        switch self {
        case .favorites: return "Favorites"
        case .fastest: return "Fastest"
        case .recent: return "Recent"
        }
    }

    var systemImage: String {
        switch self {
        case .favorites: return "star.fill"
        case .fastest: return "bolt.fill"
        case .recent: return "clock.fill"
        }
    }
}

enum RecentNodesStorage {
    static let defaultsKey = "xenzvpn.recentNodeIDs"
    private static let maxEntries = 12

    static func parse(_ raw: String) -> [UUID] {
        raw.split(separator: ",").compactMap { UUID(uuidString: String($0)) }
    }

    static func record(nodeID: UUID, currentRaw: String) -> String {
        var ids = parse(currentRaw).filter { $0 != nodeID }
        ids.insert(nodeID, at: 0)
        if ids.count > maxEntries {
            ids = Array(ids.prefix(maxEntries))
        }
        return ids.map(\.uuidString).joined(separator: ",")
    }
}

struct QuickNodePickerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient

    @AppStorage(RecentNodesStorage.defaultsKey) private var recentNodeIDsRaw = ""
    @State private var selectedTab: QuickNodePickerTab = .fastest
    @Namespace private var tabNamespace

    private var autoLiveLatency: Int? {
        guard vpnManager.isConnected else { return nil }
        let tag = commandClient.autoSelectedNodeTag
        guard !tag.isEmpty, let live = commandClient.groupItemDelays[tag] else { return nil }
        if live > 0 && live <= TunnelCommandClient.maxValidDelayMs {
            return live
        }
        return live < 0 ? -1 : nil
    }

    private func liveLatency(for node: VPNNode, isActiveSub: Bool, activeTagMap: [UUID: String]) -> Int? {
        if isActiveSub,
           let tag = activeTagMap[node.id],
           let live = commandClient.groupItemDelays[tag]
        {
            if live > 0 && live <= TunnelCommandClient.maxValidDelayMs {
                return live
            }
            if live < 0 {
                return -1
            }
        }
        return node.latencyMs
    }

    private func latencyRank(_ ms: Int?) -> Int {
        guard let ms else { return 1_000_000 }
        if ms > 0 { return ms }
        return 2_000_000
    }

    private var allEntries: [(sub: SubscriptionProfile, node: VPNNode)] {
        subscriptionService.subscriptions.flatMap { sub in
            sub.nodes.map { (sub: sub, node: $0) }
        }
    }

    private func displayedEntries(activeTagMap: [UUID: String]) -> [(sub: SubscriptionProfile, node: VPNNode)] {
        switch selectedTab {
        case .favorites:
            return allEntries
                .filter { $0.node.isFavorite }
                .sorted { lhs, rhs in
                    let lRank = latencyRank(liveLatency(for: lhs.node, isActiveSub: subscriptionService.activeSubscription?.id == lhs.sub.id, activeTagMap: activeTagMap))
                    let rRank = latencyRank(liveLatency(for: rhs.node, isActiveSub: subscriptionService.activeSubscription?.id == rhs.sub.id, activeTagMap: activeTagMap))
                    if lRank != rRank { return lRank < rRank }
                    return lhs.node.autoCleanedDisplayName.localizedCaseInsensitiveCompare(rhs.node.autoCleanedDisplayName) == .orderedAscending
                }
        case .fastest:
            return allEntries.sorted { lhs, rhs in
                let lRank = latencyRank(liveLatency(for: lhs.node, isActiveSub: subscriptionService.activeSubscription?.id == lhs.sub.id, activeTagMap: activeTagMap))
                let rRank = latencyRank(liveLatency(for: rhs.node, isActiveSub: subscriptionService.activeSubscription?.id == rhs.sub.id, activeTagMap: activeTagMap))
                if lRank != rRank { return lRank < rRank }
                return lhs.node.autoCleanedDisplayName.localizedCaseInsensitiveCompare(rhs.node.autoCleanedDisplayName) == .orderedAscending
            }
        case .recent:
            let ids = RecentNodesStorage.parse(recentNodeIDsRaw)
            let lookup = Dictionary(uniqueKeysWithValues: allEntries.map { ($0.node.id, $0) })
            var resolved = ids.compactMap { lookup[$0] }
            if resolved.isEmpty, let active = subscriptionService.activeNode, let entry = lookup[active.id] {
                resolved = [entry]
            }
            return resolved
        }
    }

    var body: some View {
        let activeTagMap: [UUID: String] = vpnManager.isConnected
            ? subscriptionService.activeOutboundTagMap
            : [:]
        let entries = displayedEntries(activeTagMap: activeTagMap)

        NavigationStack {
            VStack(spacing: 0) {
                pickerTabBar
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                    .padding(.bottom, 10)

                List {
                    if selectedTab != .recent {
                        Section {
                            autoFastestRow
                        }
                    }

                    if entries.isEmpty {
                        Section {
                            emptyStateCard
                                .listRowBackground(Color.clear)
                                .listRowSeparator(.hidden)
                        }
                    } else {
                        Section {
                            ForEach(entries, id: \.node.id) { entry in
                                let isActiveSub = subscriptionService.activeSubscription?.id == entry.sub.id
                                let liveMs = liveLatency(for: entry.node, isActiveSub: isActiveSub, activeTagMap: activeTagMap)
                                quickNodeRow(
                                    node: entry.node,
                                    subName: entry.sub.name,
                                    liveMs: liveMs
                                )
                            }
                        } header: {
                            sectionHeader(count: entries.count)
                        }
                    }
                }
                .listStyle(.insetGrouped)
                .scrollContentBackground(.hidden)
            }
            .background(XenZTheme.background)
            .navigationTitle("Quick Switch")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        HapticsManager.selection()
                        Task {
                            await subscriptionService.testLatency(
                                commandClient: commandClient,
                                vpnConnected: vpnManager.isConnected
                            )
                        }
                    } label: {
                        if subscriptionService.isTestingLatency {
                            ProgressView()
                        } else {
                            Image(systemName: "speedometer")
                        }
                    }
                    .accessibilityLabel(String(localized: "Test Latency"))
                }
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .onAppear {
            if let activeID = subscriptionService.activeNodeID, recentNodeIDsRaw.isEmpty {
                recentNodeIDsRaw = RecentNodesStorage.record(nodeID: activeID, currentRaw: recentNodeIDsRaw)
            }
        }
    }

    private var pickerTabBar: some View {
        HStack(spacing: 4) {
            ForEach(QuickNodePickerTab.allCases) { tab in
                let isSelected = selectedTab == tab
                Button {
                    guard selectedTab != tab else { return }
                    HapticsManager.selection()
                    XenZTheme.withMotion(XenZTheme.springInteractive, reduceMotion: reduceMotion) {
                        selectedTab = tab
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: tab.systemImage)
                            .font(.caption2.weight(.semibold))
                        Text(tab.title)
                            .font(.caption.weight(.semibold))
                            .lineLimit(1)
                    }
                    .foregroundStyle(isSelected ? XenZTheme.onAccent : XenZTheme.textSecondary)
                    .frame(maxWidth: .infinity, minHeight: 36)
                    .contentShape(Capsule())
                    .background {
                        if isSelected {
                            Capsule()
                                .fill(accent)
                                .matchedGeometryEffect(id: "quick_node_tab", in: tabNamespace)
                        }
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(tab.title)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(4)
        .background(XenZTheme.surfaceInset, in: Capsule())
        .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: isAMOLED ? 1 : 0.8))
    }

    private var autoFastestRow: some View {
        Button {
            HapticsManager.nodeOrCoreHotSwitch()
            subscriptionService.updateSettings { $0.autoSelectFastest = true }
            switchIfConnected(targetNode: nil)
            dismiss()
        } label: {
            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(accent.opacity(0.16))
                        .frame(width: 36, height: 36)
                    Image(systemName: "bolt.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(accent)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(
                        commandClient.autoSelectedNodeTag.isEmpty
                            ? String(localized: "Auto (Fastest Server)")
                            : "Auto → \(commandClient.autoSelectedNodeTag)"
                    )
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .lineLimit(1)
                    if let activeSub = subscriptionService.activeSubscription {
                        Text(activeSub.name)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }

                Spacer()
                latencyBadge(autoLiveLatency)
                if subscriptionService.settings.autoSelectFastest {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(accent)
                }
            }
            .frame(minHeight: 44)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .listRowBackground(XenZTheme.card)
    }

    @ViewBuilder
    private func sectionHeader(count: Int) -> some View {
        switch selectedTab {
        case .favorites:
            Label("Favorites (\(count))", systemImage: "star.fill")
                .foregroundStyle(XenZTheme.amber)
        case .fastest:
            Label("Fastest Nodes (\(count))", systemImage: "speedometer")
                .foregroundStyle(XenZTheme.emerald)
        case .recent:
            Label("Recently Used (\(count))", systemImage: "clock.fill")
                .foregroundStyle(accent)
        }
    }

    private var emptyStateCard: some View {
        VStack(spacing: 8) {
            Image(systemName: selectedTab == .favorites ? "star" : (selectedTab == .recent ? "clock" : "server.rack"))
                .font(.title2)
                .foregroundStyle(XenZTheme.textSecondary)
            Text(
                selectedTab == .favorites
                    ? String(localized: "No favorite servers yet. Swipe right on any server to pin it here.")
                    : (selectedTab == .recent
                        ? String(localized: "Servers you connect to will appear here for instant switching.")
                        : String(localized: "No servers available. Import a subscription from Servers."))
            )
            .font(.caption)
            .foregroundStyle(XenZTheme.textSecondary)
            .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 20)
    }

    private func quickNodeRow(node: VPNNode, subName: String, liveMs: Int?) -> some View {
        let isQuarantined = vpnManager.quarantinedNodeIDs.contains(node.id)
        let redact = subscriptionService.settings.screenshotRedactionEnabled
        let resolvedCore = node.resolvedCore(
            preference: subscriptionService.settings.coreEnginePreference,
            antiDPI: subscriptionService.settings.antiDPI,
            gamingMode: subscriptionService.settings.gamingModeEnabled
        )
        let group = NodeCountryResolver.resolve(for: node)
        let coreColor = XenZTheme.coreBadgeColor(resolvedCore)

        return Button {
            HapticsManager.nodeOrCoreHotSwitch()
            recentNodeIDsRaw = RecentNodesStorage.record(nodeID: node.id, currentRaw: recentNodeIDsRaw)
            subscriptionService.selectNode(node)
            switchIfConnected(targetNode: node)
            dismiss()
        } label: {
            HStack(spacing: 10) {
                Text(group.flag.isEmpty ? "🌐" : group.flag)
                    .font(.title3)
                    .frame(width: 28)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 5) {
                        if node.isFavorite {
                            Image(systemName: "star.fill")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.amber)
                        }
                        Text(node.autoCleanedDisplayName)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .lineLimit(1)
                        if isQuarantined {
                            Text("Quarantined")
                                .font(.system(size: 8, weight: .bold))
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background(XenZTheme.rose, in: Capsule())
                        }
                    }

                    HStack(spacing: 5) {
                        Text(node.protocol.shortTag)
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1.5)
                            .background(XenZTheme.protocolColor(node.protocol), in: RoundedRectangle(cornerRadius: 4, style: .continuous))

                        Text(resolvedCore.shortTag)
                            .font(.system(size: 9, weight: .bold, design: .monospaced))
                            .foregroundStyle(coreColor)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1.5)
                            .background(coreColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 4, style: .continuous))

                        Group {
                            if redact {
                                Text("\(subName) • hidden")
                                    .redacted(reason: .privacy)
                                    .blur(radius: 4)
                            } else {
                                Text("\(subName) • \(node.endpointDescription)")
                            }
                        }
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    }
                }

                Spacer(minLength: 4)
                latencyBadge(liveMs)
                if !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNode?.id == node.id {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(accent)
                }
            }
            .frame(minHeight: 44)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .listRowBackground(XenZTheme.card)
        .swipeActions(edge: .leading) {
            Button {
                HapticsManager.selection()
                subscriptionService.toggleFavorite(nodeID: node.id)
            } label: {
                Label(node.isFavorite ? "Unfavorite" : "Favorite", systemImage: node.isFavorite ? "star.slash" : "star.fill")
            }
            .tint(XenZTheme.amber)
        }
        .swipeActions(edge: .trailing) {
            if isQuarantined {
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
    }

    @ViewBuilder
    private func latencyBadge(_ ms: Int?) -> some View {
        if let ms {
            if ms < 0 {
                Text("Timeout")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(XenZTheme.rose)
            } else {
                let color: Color = ms < 150 ? XenZTheme.emerald : (ms < 350 ? XenZTheme.amber : XenZTheme.rose)
                if #available(iOS 17.0, *) {
                    Text("\(ms) ms")
                        .font(.caption2.monospacedDigit().weight(.semibold))
                        .contentTransition(.numericText())
                        .foregroundStyle(color)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2.5)
                        .background(color.opacity(0.14), in: Capsule())
                } else {
                    Text("\(ms) ms")
                        .font(.caption2.monospacedDigit().weight(.semibold))
                        .foregroundStyle(color)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2.5)
                        .background(color.opacity(0.14), in: Capsule())
                }
            }
        }
    }

    private func switchIfConnected(targetNode: VPNNode?) {
        guard vpnManager.isConnected else { return }
        let quota: String? = {
            guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
            if info.total > 0 {
                return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
            }
            return SubscriptionUserInfo.formatBytes(info.usedBytes)
        }()
        Task {
            await vpnManager.switchNodeOrReload(
                targetNode: targetNode,
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: subscriptionService.settings,
                commandClient: commandClient,
                quotaSummary: quota
            )
        }
    }
}
