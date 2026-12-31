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
                item.protocolName.localizedCaseInsensitiveContains(debouncedSearchText)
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
                }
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
    }

    private func connectionsList(_ items: [ActiveConnectionItem]) -> some View {
        List {
            ForEach(items) { item in
                connectionRow(item)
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
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(item.displayHost)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(item.isActive ? XenZTheme.textPrimary : XenZTheme.textSecondary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                ConnectionDurationText(item: item)
            }

            HStack(spacing: 6) {
                pill(item.network.uppercased(), color: XenZTheme.textSecondary)
                if !item.protocolName.isEmpty {
                    pill(item.protocolName.uppercased(), color: accent)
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
        .padding(.vertical, 2)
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
