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

    var body: some View {
        NavigationStack {
            ConnectionsContentView()
                .background(XenZTheme.background)
                .navigationTitle("Connections")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") { dismiss() }
                    }
                    ToolbarItem(placement: .primaryAction) {
                        Button(role: .destructive) {
                            commandClient.closeAllConnections()
                        } label: {
                            Label("Close All", systemImage: "xmark.circle")
                        }
                        .disabled(commandClient.connections.filter(\.isActive).isEmpty)
                    }
                }
        }
    }
}

struct ConnectionsContentView: View {
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var filter: ConnectionStateFilter = .active
    @State private var sortMode: ConnectionSortMode = .newest
    @State private var searchText = ""

    private var displayedConnections: [ActiveConnectionItem] {
        let filtered = commandClient.connections.filter { item in
            let matchesState: Bool
            switch filter {
            case .active: matchesState = item.isActive
            case .closed: matchesState = !item.isActive
            case .all: matchesState = true
            }
            guard matchesState else { return false }
            if searchText.isEmpty { return true }
            return item.displayHost.localizedCaseInsensitiveContains(searchText) ||
                item.outbound.localizedCaseInsensitiveContains(searchText) ||
                item.rule.localizedCaseInsensitiveContains(searchText) ||
                item.protocolName.localizedCaseInsensitiveContains(searchText)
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
                        .foregroundStyle(XenZTheme.cyan)
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)

            HStack {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("Filter host, outbound, or rule", text: $searchText)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.subheadline)
                if !searchText.isEmpty {
                    Button { searchText = "" } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .padding(8)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 10))
            .padding(.horizontal, 16)

            let items = displayedConnections
            if items.isEmpty {
                Spacer()
                VStack(spacing: 8) {
                    Image(systemName: "network")
                        .font(.system(size: 36))
                        .foregroundStyle(.secondary)
                    Text(commandClient.isConnected ? "No matching connections" : "Connect VPN to monitor live connections")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            } else {
                List {
                    ForEach(items) { item in
                        connectionRow(item)
                            .listRowBackground(XenZTheme.card)
                            .swipeActions(edge: .trailing) {
                                if item.isActive {
                                    Button(role: .destructive) {
                                        commandClient.closeConnection(id: item.id)
                                    } label: {
                                        Label("Close", systemImage: "xmark.circle")
                                    }
                                }
                                Button {
                                    addRule(for: item, action: .block)
                                } label: {
                                    Label("Block", systemImage: "hand.raised.fill")
                                }
                                .tint(XenZTheme.rose)
                            }
                            .contextMenu {
                                if item.isActive {
                                    Button(role: .destructive) {
                                        commandClient.closeConnection(id: item.id)
                                    } label: {
                                        Label("Close Connection", systemImage: "xmark.circle")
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
                                    Label("Block Host", systemImage: "hand.raised.fill")
                                }
                                Button {
                                    UIPasteboard.general.string = item.hostOnly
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
        }
    }

    private func connectionRow(_ item: ActiveConnectionItem) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(item.displayHost)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(item.isActive ? .white : .secondary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                TimelineView(.periodic(from: .now, by: 1)) { ctx in
                    Text(item.durationText(now: ctx.date))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: 6) {
                pill(item.network.uppercased(), color: .gray)
                if !item.protocolName.isEmpty {
                    pill(item.protocolName.uppercased(), color: XenZTheme.cyan)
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
                        .foregroundStyle(XenZTheme.cyan)
                } else {
                    Text("Total ↓ \(SubscriptionUserInfo.formatBytes(item.downlinkTotal))  ↑ \(SubscriptionUserInfo.formatBytes(item.uplinkTotal))")
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if !item.rule.isEmpty {
                    Text(item.rule)
                        .foregroundStyle(.secondary)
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
        let rule = CustomRoutingRule(
            matchType: isIP ? .ipCIDR : .domainSuffix,
            value: isIP ? (host.contains(":") ? "\(host)/128" : "\(host)/32") : host,
            action: action,
            enabled: true
        )
        subscriptionService.addCustomRule(rule)
        if vpnManager.isConnected {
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
}
