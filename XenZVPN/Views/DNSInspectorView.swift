import SwiftUI
import XenZCore

private enum DNSQueryFilter: String, CaseIterable, Identifiable {
    case all = "All"
    case resolved = "Resolved"
    case fakedns = "FakeDNS"
    case blocked = "Blocked"

    var id: String { rawValue }

    func matches(_ record: DNSQueryRecord) -> Bool {
        let normalized = record.action.lowercased()
        switch self {
        case .all:
            return true
        case .resolved:
            return normalized == "resolved"
        case .fakedns:
            return normalized == "fakedns"
        case .blocked:
            return normalized == "blocked" || normalized == "dropped"
        }
    }
}

struct DNSInspectorView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var commandClient: TunnelCommandClient

    @State private var queries: [DNSQueryRecord] = []
    @State private var lastSeq: Int64 = 0
    @State private var selectedFilter: DNSQueryFilter = .all
    @State private var searchText = ""
    @State private var isLive = true
    @State private var isClearing = false

    private static let maxDisplayedQueries = 500

    init() {}

    private var resolvedCount: Int {
        queries.filter { $0.action.lowercased() == "resolved" }.count
    }

    private var fakeDNSCount: Int {
        queries.filter { $0.action.lowercased() == "fakedns" }.count
    }

    private var blockedCount: Int {
        queries.filter {
            let act = $0.action.lowercased()
            return act == "blocked" || act == "dropped"
        }.count
    }

    private var filteredQueries: [DNSQueryRecord] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return queries.filter { item in
            guard selectedFilter.matches(item) else { return false }
            if query.isEmpty { return true }
            return item.domain.localizedCaseInsensitiveContains(query) ||
                item.answer.localizedCaseInsensitiveContains(query) ||
                item.resolver.localizedCaseInsensitiveContains(query) ||
                item.outbound.localizedCaseInsensitiveContains(query) ||
                item.qType.localizedCaseInsensitiveContains(query) ||
                item.rcode.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        let items = filteredQueries
        VStack(spacing: 0) {
            countersBar
                .padding(.horizontal, 16)
                .padding(.top, 10)
                .padding(.bottom, 6)

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(DNSQueryFilter.allCases) { filter in
                        filterPill(filter)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 6)
            }

            if items.isEmpty {
                Spacer()
                VStack(spacing: 10) {
                    Image(systemName: "magnifyingglass.circle")
                        .font(.system(size: 38))
                        .foregroundStyle(XenZTheme.textSecondary)
                    Text(commandClient.isConnected ? "No matching DNS queries" : "Connect VPN to inspect live DNS queries")
                        .font(.subheadline)
                        .foregroundStyle(XenZTheme.textSecondary)
                    if commandClient.isConnected {
                        Text("Port-53 queries passing through the tunnel appear here in real time.")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.textSecondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 32)
                    }
                }
                Spacer()
            } else {
                List {
                    ForEach(items) { item in
                        queryRow(item)
                            .listRowBackground(XenZTheme.card)
                            .contextMenu {
                                Button {
                                    ClipboardPrivacyHelper.copyPlain(item.domain)
                                } label: {
                                    Label("Copy Domain", systemImage: "doc.on.doc")
                                }
                                if !item.answer.isEmpty {
                                    Button {
                                        ClipboardPrivacyHelper.copyPlain(item.answer)
                                    } label: {
                                        Label("Copy Answer", systemImage: "network")
                                    }
                                }
                            }
                    }
                }
                .listStyle(.insetGrouped)
                .scrollContentBackground(.hidden)
            }
        }
        .background(XenZTheme.background)
        .navigationTitle("DNS Inspector")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $searchText, prompt: "Search domain, answer, or resolver")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                HStack(spacing: 12) {
                    Button {
                        isLive.toggle()
                    } label: {
                        Image(systemName: isLive ? "pause.circle" : "play.circle")
                            .foregroundStyle(isLive ? accent : XenZTheme.textSecondary)
                    }
                    .accessibilityLabel(isLive ? "Pause Live DNS Feed" : "Resume Live DNS Feed")

                    Button {
                        Task { await pollOnce() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(!commandClient.isConnected)
                    .accessibilityLabel("Refresh DNS Queries")

                    Button(role: .destructive) {
                        clearAll()
                    } label: {
                        Image(systemName: "trash")
                    }
                    .disabled(isClearing || (queries.isEmpty && !commandClient.isConnected))
                    .accessibilityLabel("Clear DNS Queries")
                }
            }
        }
        .task(id: commandClient.isConnected) {
            if !commandClient.isConnected {
                lastSeq = 0
                return
            }
            await pollOnce()
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                if Task.isCancelled { break }
                if isLive && commandClient.isConnected {
                    await pollOnce()
                }
            }
        }
    }

    private var countersBar: some View {
        HStack(spacing: 8) {
            counterTile(title: "Total", count: queries.count, color: XenZTheme.textPrimary)
            counterTile(title: "Resolved", count: resolvedCount, color: XenZTheme.emerald)
            counterTile(title: "FakeDNS", count: fakeDNSCount, color: accent)
            counterTile(title: "Blocked", count: blockedCount, color: XenZTheme.rose)
        }
    }

    private func counterTile(title: String, count: Int, color: Color) -> some View {
        VStack(spacing: 2) {
            Text("\(count)")
                .font(.subheadline.monospacedDigit().weight(.bold))
                .foregroundStyle(color)
            Text(title)
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(XenZTheme.textSecondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 8)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private func filterPill(_ filter: DNSQueryFilter) -> some View {
        let isSelected = selectedFilter == filter
        let badgeCount: Int = {
            switch filter {
            case .all: return queries.count
            case .resolved: return resolvedCount
            case .fakedns: return fakeDNSCount
            case .blocked: return blockedCount
            }
        }()

        return Button {
            selectedFilter = filter
        } label: {
            HStack(spacing: 5) {
                Text(filter.rawValue)
                Text("\(badgeCount)")
                    .font(.caption2.monospacedDigit())
                    .opacity(0.85)
            }
            .font(.caption.weight(.semibold))
            .foregroundStyle(isSelected ? XenZTheme.onAccent : XenZTheme.textPrimary)
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(isSelected ? accent : XenZTheme.card, in: Capsule())
            .overlay(Capsule().stroke(isSelected ? Color.clear : XenZTheme.cardBorder, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private func queryRow(_ item: DNSQueryRecord) -> some View {
        let badge = actionBadgeStyle(for: item.action)
        return VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(item.domain.isEmpty ? "(unknown)" : item.domain)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .lineLimit(1)
                Spacer(minLength: 6)
                Text(item.timestamp.formatted(date: .omitted, time: .standard))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            HStack(spacing: 6) {
                pill(badge.label, color: badge.color)
                if !item.qType.isEmpty {
                    pill(item.qType.uppercased(), color: XenZTheme.textSecondary)
                }
                if !item.rcode.isEmpty && item.rcode.uppercased() != "NOERROR" {
                    pill(item.rcode.uppercased(), color: XenZTheme.amber)
                }
                if !item.outbound.isEmpty {
                    pill(item.outbound, color: XenZTheme.violet)
                }
                Spacer()
                if item.latencyMs > 0 {
                    Text("\(item.latencyMs) ms")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }

            if !item.answer.isEmpty || !item.resolver.isEmpty {
                HStack(spacing: 8) {
                    if !item.answer.isEmpty {
                        Text(item.answer)
                            .font(.caption2.monospaced())
                            .foregroundStyle(XenZTheme.textSecondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    if !item.resolver.isEmpty {
                        Text(item.resolver)
                            .font(.caption2.monospaced())
                            .foregroundStyle(XenZTheme.textSecondary)
                            .lineLimit(1)
                    }
                }
            }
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

    private func actionBadgeStyle(for rawAction: String) -> (label: String, color: Color) {
        switch rawAction.lowercased() {
        case "resolved":
            return ("RESOLVED", XenZTheme.emerald)
        case "fakedns":
            return ("FAKEDNS", accent)
        case "blocked":
            return ("BLOCKED", XenZTheme.rose)
        case "dropped":
            return ("DROPPED", XenZTheme.amber)
        case "error":
            return ("ERROR", XenZTheme.rose)
        default:
            return (rawAction.uppercased(), XenZTheme.textSecondary)
        }
    }

    @MainActor
    private func pollOnce() async {
        let result = await commandClient.fetchDNSQueries(since: lastSeq)
        if result.lastSeq < lastSeq {
            // Tunnel restarted and sequence counter reset.
            queries = []
            lastSeq = 0
        }
        if !result.queries.isEmpty {
            let existingSeqs = Set(queries.map(\.seq))
            let fresh = result.queries.filter { !existingSeqs.contains($0.seq) }
            if !fresh.isEmpty {
                var merged = fresh.sorted(by: { $0.seq > $1.seq })
                merged.append(contentsOf: queries)
                if merged.count > Self.maxDisplayedQueries {
                    merged = Array(merged.prefix(Self.maxDisplayedQueries))
                }
                queries = merged
            }
        }
        if result.lastSeq > lastSeq {
            lastSeq = result.lastSeq
        }
    }

    @MainActor
    private func clearAll() {
        guard !isClearing else { return }
        isClearing = true
        queries = []
        Task {
            _ = await commandClient.clearDNSQueries()
            let check = await commandClient.fetchDNSQueries(since: lastSeq)
            if check.lastSeq > lastSeq {
                lastSeq = check.lastSeq
            }
            isClearing = false
        }
    }
}
