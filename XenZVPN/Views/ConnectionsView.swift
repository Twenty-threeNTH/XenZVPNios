import SwiftUI
import UIKit
import XenZCore

private enum ConnectionStateFilter: String, CaseIterable, Identifiable {
    case active = "Active"
    case closed = "Closed"
    case all = "All"

    var id: String { rawValue }
}

private enum ConnectionSortMode: String, CaseIterable, Identifiable {
    case newest = "Newest"
    case speed = "Speed"
    case total = "Total"

    var id: String { rawValue }
}

struct ConnectionsView: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @State private var searchText = ""

    var body: some View {
        NavigationStack {
            ConnectionsContentView(searchText: $searchText)
                .background(XenZTheme.background)
                .navigationTitle("Connections")
                .navigationBarTitleDisplayMode(.inline)
                .searchable(text: $searchText, prompt: "Filter host, outbound, or rule")
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { dismiss() }
                    }
                    ToolbarItem(placement: .primaryAction) {
                        ConnectionsCloseAllButton(
                            commandClient: commandClient,
                            connectionsStore: commandClient.connectionsStore
                        )
                    }
                }
        }
    }
}

private struct ConnectionsCloseAllButton: View {
    let commandClient: TunnelCommandClient
    @ObservedObject var connectionsStore: TunnelConnectionsStore

    var body: some View {
        Button(role: .destructive) {
            commandClient.closeAllConnections()
        } label: {
            Label("Close All", systemImage: "xmark.circle")
        }
        .disabled(connectionsStore.displayedConnectionCount == 0)
    }
}

struct ConnectionsContentView: View {
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @Binding var searchText: String
    @State private var debouncedSearchText = ""

    var body: some View {
        ConnectionsStoreContentView(
            connectionsStore: commandClient.connectionsStore,
            debouncedSearchText: debouncedSearchText
        )
        .task(id: searchText) {
            if searchText.isEmpty {
                debouncedSearchText = ""
                return
            }
            try? await Task.sleep(nanoseconds: 200_000_000)
            guard !Task.isCancelled else { return }
            debouncedSearchText = searchText
        }
    }
}

private struct ConnectionsStoreContentView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @ObservedObject var connectionsStore: TunnelConnectionsStore
    let debouncedSearchText: String
    @State private var filter: ConnectionStateFilter = .active
    @State private var sortMode: ConnectionSortMode = .newest
    @State private var connectionToFix: ActiveConnectionItem?
    @State private var selectedConnection: ActiveConnectionItem?

    private var displayedConnections: [ActiveConnectionItem] {
        let filtered = connectionsStore.connections.filter { item in
            let matchesState: Bool
            switch filter {
            case .active: matchesState = item.isActive
            case .closed: matchesState = !item.isActive
            case .all: matchesState = true
            }
            guard matchesState else { return false }
            if debouncedSearchText.isEmpty { return true }
            return item.displayHost.localizedCaseInsensitiveContains(debouncedSearchText) ||
                item.outbound.localizedCaseInsensitiveContains(debouncedSearchText) ||
                item.rule.localizedCaseInsensitiveContains(debouncedSearchText) ||
                item.protocolName.localizedCaseInsensitiveContains(debouncedSearchText) ||
                item.chain.contains(where: { $0.localizedCaseInsensitiveContains(debouncedSearchText) })
        }
        switch sortMode {
        case .newest:
            return filtered.sorted { $0.createdAtMs > $1.createdAtMs }
        case .speed:
            return filtered.sorted { ($0.uplinkBps + $0.downlinkBps) > ($1.uplinkBps + $1.downlinkBps) }
        case .total:
            return filtered.sorted { ($0.uplinkTotal + $0.downlinkTotal) > ($1.uplinkTotal + $1.downlinkTotal) }
        }
    }

    var body: some View {
        VStack(spacing: 8) {
            HStack(spacing: 8) {
                Picker("State", selection: $filter) {
                    ForEach(ConnectionStateFilter.allCases) { state in
                        Text(state.rawValue).tag(state)
                    }
                }
                .pickerStyle(.segmented)

                Menu {
                    ForEach(ConnectionSortMode.allCases) { mode in
                        Button {
                            sortMode = mode
                        } label: {
                            HStack {
                                Text("Sort: \(mode.rawValue)")
                                if sortMode == mode {
                                    Image(systemName: "checkmark")
                                }
                            }
                        }
                    }
                } label: {
                    Image(systemName: "arrow.up.arrow.down.circle")
                        .font(.title3)
                        .foregroundStyle(accent)
                        .frame(minWidth: 44, minHeight: 44)
                }
                .accessibilityLabel("Sort Connections")
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)

            let items = displayedConnections
            if items.isEmpty {
                Spacer()
                VStack(spacing: 8) {
                    Image(systemName: "network")
                        .font(.system(size: 36))
                        .foregroundStyle(XenZTheme.textSecondary)
                    Text(commandClient.isConnected ? "No matching connections" : "Connect VPN to monitor live connections")
                        .font(.subheadline)
                        .foregroundStyle(XenZTheme.textSecondary)
                }
                Spacer()
            } else {
                connectionsList(items)
            }
        }
        .onAppear {
            commandClient.beginObservingConnections()
        }
        .onDisappear {
            commandClient.endObservingConnections()
        }
        .sheet(item: $connectionToFix) { item in
            FixBrokenDomainSheet(
                targetDomain: item.hostOnly,
                observedAction: item.outbound.isEmpty ? nil : item.outbound,
                observedRule: item.rule.isEmpty ? nil : item.rule,
                observedResolver: nil
            )
        }
        .sheet(item: $selectedConnection) { snapshot in
            let liveItem = connectionsStore.connections.first(where: { $0.id == snapshot.id }) ?? snapshot
            ConnectionDetailSheet(
                item: liveItem,
                activeCore: commandClient.activeCore,
                redactHosts: subscriptionService.settings.screenshotRedactionEnabled,
                onAddRule: { action in
                    addRule(for: liveItem, action: action)
                },
                onCopyHost: {
                    ClipboardPrivacyHelper.copyPlain(liveItem.hostOnly)
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.showToast("Host copied")
                },
                onCloseConnection: {
                    commandClient.closeConnection(id: liveItem.id)
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                },
                onFixDomain: {
                    selectedConnection = nil
                    connectionToFix = liveItem
                }
            )
        }
    }

    private func connectionsList(_ items: [ActiveConnectionItem]) -> some View {
        List {
            ForEach(items) { item in
                Button {
                    selectedConnection = item
                } label: {
                    connectionRow(item)
                }
                .buttonStyle(.plain)
                .listRowBackground(XenZTheme.card)
                .swipeActions(edge: .leading, allowsFullSwipe: false) {
                    Button {
                        addRule(for: item, action: .direct)
                    } label: {
                        Label("Always Direct", systemImage: "arrow.uturn.right")
                    }
                    .tint(XenZTheme.amber)

                    Button {
                        addRule(for: item, action: .proxy)
                    } label: {
                        Label("Always Proxy", systemImage: "bolt.shield")
                    }
                    .tint(accent)

                    if !item.hostOnly.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Button {
                            connectionToFix = item
                        } label: {
                            Label("Fix Broken App / Domain", systemImage: "wrench.and.screwdriver.fill")
                        }
                        .tint(XenZTheme.violet)
                    }
                }
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                    if item.isActive {
                        Button(role: .destructive) {
                            commandClient.closeConnection(id: item.id)
                            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                        } label: {
                            Label("Close", systemImage: "xmark.circle")
                        }
                    }
                    Button {
                        addRule(for: item, action: .block)
                    } label: {
                        Label("Block Domain", systemImage: "hand.raised.fill")
                    }
                    .tint(XenZTheme.rose)
                }
                .contextMenu {
                    Button {
                        selectedConnection = item
                    } label: {
                        Label("Inspect Hop Chain", systemImage: "point.3.connected.trianglepath.dotted")
                    }
                    if item.isActive {
                        Button(role: .destructive) {
                            commandClient.closeConnection(id: item.id)
                            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                        } label: {
                            Label("Close Connection", systemImage: "xmark.circle")
                        }
                    }
                    if !item.hostOnly.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Button {
                            connectionToFix = item
                        } label: {
                            Label("Fix Broken App / Domain", systemImage: "wrench.and.screwdriver.fill")
                        }
                    }
                    Button {
                        addRule(for: item, action: .direct)
                    } label: {
                        Label("Always Direct", systemImage: "arrow.uturn.right")
                    }
                    Button {
                        addRule(for: item, action: .proxy)
                    } label: {
                        Label("Always Proxy", systemImage: "bolt.shield")
                    }
                    Button {
                        addRule(for: item, action: .block)
                    } label: {
                        Label("Block Domain", systemImage: "hand.raised.fill")
                    }
                    Button {
                        ClipboardPrivacyHelper.copyPlain(item.hostOnly)
                        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                        subscriptionService.showToast("Host copied")
                    } label: {
                        Label("Copy Host", systemImage: "doc.on.doc")
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
    }

    private func connectionRow(_ item: ActiveConnectionItem) -> some View {
        let redact = subscriptionService.settings.screenshotRedactionEnabled
        let isDualChain = item.chain.contains { $0.localizedCaseInsensitiveContains("sing-box") }
        return VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(item.displayHost)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(item.isActive ? XenZTheme.textPrimary : XenZTheme.textSecondary)
                    .lineLimit(1)
                    .blur(radius: redact ? 6 : 0)
                    .accessibilityLabel(redact ? "Redacted host" : item.displayHost)
                Spacer(minLength: 8)
                ConnectionDurationText(item: item)
                Image(systemName: "chevron.right")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(XenZTheme.textSecondary.opacity(0.65))
            }

            HStack(spacing: 6) {
                pill(item.network.uppercased(), color: XenZTheme.textSecondary)
                if !item.protocolName.isEmpty {
                    pill(item.protocolName.uppercased(), color: accent)
                }
                if isDualChain {
                    pill("XRAY→SB", color: XenZTheme.violet)
                }
                pill(item.outbound.isEmpty ? "direct" : item.outbound, color: item.outbound.lowercased() == "direct" ? XenZTheme.amber : XenZTheme.emerald)
                Spacer()
                if !item.isActive {
                    Text("CLOSED")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(XenZTheme.rose)
                }
            }

            HStack {
                if item.isActive {
                    Text("↓ \(SubscriptionUserInfo.formatRate(item.downlinkBps))  ↑ \(SubscriptionUserInfo.formatRate(item.uplinkBps))")
                        .foregroundStyle(accent)
                } else {
                    Text("Total ↓ \(SubscriptionUserInfo.formatBytes(item.downlinkTotal))  ↑ \(SubscriptionUserInfo.formatBytes(item.uplinkTotal))")
                        .foregroundStyle(XenZTheme.textSecondary)
                }
                Spacer()
                if !item.rule.isEmpty {
                    Text(item.rule)
                        .foregroundStyle(XenZTheme.textSecondary)
                        .lineLimit(1)
                }
            }
            .font(.caption2.monospacedDigit())
        }
        .padding(.vertical, 4)
        .frame(minHeight: 44, alignment: .leading)
        .contentShape(Rectangle())
    }

    private func pill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 9, weight: .bold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
    }

    private func addRule(for item: ActiveConnectionItem, action: CustomRuleAction) {
        let host = item.hostOnly.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else { return }
        var ipv4 = in_addr()
        var ipv6 = in6_addr()
        let isIP = inet_pton(AF_INET, host, &ipv4) == 1 || inet_pton(AF_INET6, host, &ipv6) == 1
        let ruleValue = isIP ? (host.contains(":") ? "\(host)/128" : "\(host)/32") : host
        let rule = CustomRoutingRule(
            matchType: isIP ? .ipCIDR : .domainSuffix,
            value: ruleValue,
            action: action,
            enabled: true
        )
        subscriptionService.addCustomRule(rule)
        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)

        let actionLabel: String
        switch action {
        case .direct: actionLabel = "Always Direct"
        case .proxy: actionLabel = "Always Proxy"
        case .block: actionLabel = "Blocked"
        }

        if vpnManager.isConnected {
            subscriptionService.showToast("\(actionLabel): \(host) — applying live…")
            Task {
                await vpnManager.hotReload(
                    nodes: subscriptionService.activeNodesForConfig,
                    activeNodeID: subscriptionService.activeNodeID,
                    activeSubscription: subscriptionService.activeSubscription,
                    settings: subscriptionService.settings
                )
            }
        } else {
            subscriptionService.showToast("\(actionLabel): \(host)")
        }
    }
}

private struct ConnectionHopStep: Identifiable {
    let id: String
    let label: String
    let subtitle: String
    let icon: String
    let color: Color
    let shouldRedact: Bool
}

private struct ConnectionDetailSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent

    let item: ActiveConnectionItem
    let activeCore: ActiveCoreEngine
    let redactHosts: Bool
    let onAddRule: (CustomRuleAction) -> Void
    let onCopyHost: () -> Void
    let onCloseConnection: () -> Void
    let onFixDomain: () -> Void

    private var isDualCoreChain: Bool {
        item.chain.contains { $0.localizedCaseInsensitiveContains("sing-box") }
    }

    private var resolvedNodeLabel: String {
        if let sbIndex = item.chain.firstIndex(where: { $0.localizedCaseInsensitiveContains("sing-box") }),
           sbIndex + 1 < item.chain.count
        {
            let tail = item.chain[(sbIndex + 1)...].map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
            if !tail.isEmpty {
                return tail.joined(separator: " → ")
            }
        }
        if let last = item.chain.last?.trimmingCharacters(in: .whitespacesAndNewlines),
           !last.isEmpty,
           !["xray", "sing-box", "singbox"].contains(last.lowercased())
        {
            return last
        }
        return item.outbound.isEmpty ? "direct" : item.outbound
    }

    private var hopSteps: [ConnectionHopStep] {
        var steps: [ConnectionHopStep] = [
            ConnectionHopStep(
                id: "device",
                label: "Device",
                subtitle: item.inbound.isEmpty ? "App" : item.inbound,
                icon: "iphone",
                color: XenZTheme.textSecondary,
                shouldRedact: false
            ),
            ConnectionHopStep(
                id: "utun",
                label: "utun",
                subtitle: item.network.uppercased(),
                icon: "network",
                color: XenZTheme.cyan,
                shouldRedact: false
            ),
            ConnectionHopStep(
                id: "rule",
                label: "Rule",
                subtitle: item.rule.isEmpty ? "Default" : item.rule,
                icon: "line.3.horizontal.decrease.circle",
                color: XenZTheme.amber,
                shouldRedact: false
            ),
        ]

        let nodeName = resolvedNodeLabel
        let isWARP = nodeName.localizedCaseInsensitiveContains("warp") || item.outboundType.lowercased() == "wireguard"

        if isDualCoreChain {
            steps.append(ConnectionHopStep(
                id: "core-xray",
                label: "Xray",
                subtitle: "Primary Core",
                icon: "cpu",
                color: accent,
                shouldRedact: false
            ))
            steps.append(ConnectionHopStep(
                id: "core-singbox",
                label: "sing-box",
                subtitle: "Sidecar Hop",
                icon: "shippingbox.fill",
                color: XenZTheme.violet,
                shouldRedact: false
            ))
            steps.append(ConnectionHopStep(
                id: "node",
                label: nodeName,
                subtitle: isWARP ? "WARP+" : (item.outboundType.isEmpty ? "Bridge Exit" : item.outboundType.uppercased()),
                icon: isWARP ? "bolt.shield.fill" : "server.rack",
                color: XenZTheme.emerald,
                shouldRedact: false
            ))
        } else {
            let coreLabel: String = {
                if let first = item.chain.first?.trimmingCharacters(in: .whitespacesAndNewlines),
                   first.localizedCaseInsensitiveContains("sing-box") || first.localizedCaseInsensitiveContains("singbox")
                {
                    return "sing-box"
                }
                if activeCore == .singbox {
                    return "sing-box"
                }
                return "Xray"
            }()
            steps.append(ConnectionHopStep(
                id: "core",
                label: coreLabel,
                subtitle: "Core Engine",
                icon: "cpu",
                color: coreLabel == "sing-box" ? XenZTheme.violet : accent,
                shouldRedact: false
            ))
            steps.append(ConnectionHopStep(
                id: "node",
                label: nodeName,
                subtitle: isWARP ? "WARP+" : (item.outbound.lowercased() == "direct" ? "Direct Egress" : (item.outboundType.isEmpty ? "Outbound" : item.outboundType.uppercased())),
                icon: isWARP ? "bolt.shield.fill" : (item.outbound.lowercased() == "direct" ? "arrow.uturn.right" : "server.rack"),
                color: item.outbound.lowercased() == "direct" ? XenZTheme.amber : XenZTheme.emerald,
                shouldRedact: false
            ))
        }

        steps.append(ConnectionHopStep(
            id: "host",
            label: item.displayHost.isEmpty ? "Destination" : item.displayHost,
            subtitle: item.protocolName.isEmpty ? item.network.uppercased() : item.protocolName.uppercased(),
            icon: "globe",
            color: XenZTheme.cyan,
            shouldRedact: redactHosts
        ))
        return steps
    }

    var body: some View {
        NavigationStack {
            List {
                Section("Visual Hop Chain") {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(Array(hopSteps.enumerated()), id: \.element.id) { index, step in
                                VStack(spacing: 4) {
                                    Image(systemName: step.icon)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(step.color)
                                        .frame(width: 28, height: 28)
                                        .background(step.color.opacity(0.16), in: Circle())
                                    Text(step.label)
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(XenZTheme.textPrimary)
                                        .lineLimit(1)
                                        .blur(radius: step.shouldRedact ? 5 : 0)
                                    Text(step.subtitle)
                                        .font(.system(size: 9))
                                        .foregroundStyle(XenZTheme.textSecondary)
                                        .lineLimit(1)
                                }
                                .padding(.horizontal, 8)
                                .padding(.vertical, 8)
                                .frame(minWidth: 74)
                                .background(XenZTheme.background.opacity(0.55), in: RoundedRectangle(cornerRadius: 10))
                                .overlay(RoundedRectangle(cornerRadius: 10).stroke(step.color.opacity(0.35), lineWidth: 1))

                                if index + 1 < hopSteps.count {
                                    Image(systemName: "arrow.right")
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(XenZTheme.textSecondary)
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }

                    if !item.chain.isEmpty {
                        HStack(alignment: .top, spacing: 8) {
                            Text("Raw Chain")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.textSecondary)
                            Spacer()
                            Text(item.chain.joined(separator: " → "))
                                .font(.caption2.monospaced())
                                .foregroundStyle(isDualCoreChain ? XenZTheme.violet : XenZTheme.textPrimary)
                                .multilineTextAlignment(.trailing)
                        }
                    }
                }
                .listRowBackground(XenZTheme.card)

                Section("Quick Actions") {
                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                        actionTile(title: "Force Direct", icon: "arrow.uturn.right", color: XenZTheme.amber) {
                            onAddRule(.direct)
                        }
                        actionTile(title: "Force Proxy", icon: "bolt.shield.fill", color: accent) {
                            onAddRule(.proxy)
                        }
                        actionTile(title: "Block Domain", icon: "hand.raised.fill", color: XenZTheme.rose) {
                            onAddRule(.block)
                        }
                        actionTile(title: "Copy Host", icon: "doc.on.doc", color: XenZTheme.cyan) {
                            onCopyHost()
                        }
                    }
                    .padding(.vertical, 4)
                    .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))

                    if !item.hostOnly.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Button {
                            onFixDomain()
                        } label: {
                            Label("Fix Broken App / Domain", systemImage: "wrench.and.screwdriver.fill")
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(XenZTheme.violet)
                                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                        }
                    }

                    Button(role: .destructive) {
                        onCloseConnection()
                        dismiss()
                    } label: {
                        Label("Close Connection", systemImage: "xmark.circle.fill")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                    }
                    .disabled(!item.isActive)
                }
                .listRowBackground(XenZTheme.card)

                Section("Connection Metadata") {
                    metadataRow("Status", item.isActive ? "ACTIVE" : "CLOSED", valueColor: item.isActive ? XenZTheme.emerald : XenZTheme.rose)
                    metadataRow("Host", item.displayHost.isEmpty ? "-" : item.displayHost, redact: redactHosts)
                    metadataRow("Network", item.network.uppercased())
                    if !item.protocolName.isEmpty {
                        metadataRow("Protocol", item.protocolName.uppercased())
                    }
                    metadataRow("Inbound", item.inbound.isEmpty ? "-" : item.inbound)
                    metadataRow("Outbound", item.outbound.isEmpty ? "direct" : item.outbound)
                    if !item.outboundType.isEmpty {
                        metadataRow("Outbound Type", item.outboundType.uppercased())
                    }
                    if !item.rule.isEmpty {
                        metadataRow("Matched Rule", item.rule)
                    }
                    if !item.source.isEmpty {
                        metadataRow("Source", item.source, redact: redactHosts)
                    }
                    if !item.destination.isEmpty {
                        metadataRow("Destination", item.destination, redact: redactHosts)
                    }
                    metadataRow("Duration", item.durationText())
                    if item.isActive {
                        metadataRow("Live Rate", "↓ \(SubscriptionUserInfo.formatRate(item.downlinkBps))  ↑ \(SubscriptionUserInfo.formatRate(item.uplinkBps))")
                    }
                    metadataRow("Total Transfer", "↓ \(SubscriptionUserInfo.formatBytes(item.downlinkTotal))  ↑ \(SubscriptionUserInfo.formatBytes(item.uplinkTotal))")
                }
                .listRowBackground(XenZTheme.card)
            }
            .listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Connection Details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private func actionTile(title: String, icon: String, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.caption.weight(.bold))
                Text(title)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
            }
            .foregroundStyle(color)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(color.opacity(0.32), lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private func metadataRow(_ label: String, _ value: String, valueColor: Color = XenZTheme.textPrimary, redact: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
                .blur(radius: redact ? 6 : 0)
        }
    }
}

private struct ConnectionDurationText: View {
    let item: ActiveConnectionItem

    var body: some View {
        if item.isActive {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                Text(item.durationText(now: ctx.date))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(XenZTheme.textSecondary)
            }
        } else {
            Text(item.durationText(now: Date()))
                .font(.caption2.monospacedDigit())
                .foregroundStyle(XenZTheme.textSecondary)
        }
    }
}
