import SwiftUI
import XenZCore

private enum DNSQueryFilter: String, CaseIterable, Identifiable {
    case all = "All"
    case resolved = "Resolved"
    case fakedns = "FakeDNS"
    case blocked = "Blocked"
    case error = "Error"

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
        case .error:
            return normalized == "error"
        }
    }
}

struct DNSInspectorView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var queries: [DNSQueryRecord] = []
    @State private var pausedBuffer: [DNSQueryRecord] = []
    @State private var unreadPausedCount = 0
    @State private var lastSeq: Int64 = 0
    @State private var clearGeneration: UInt64 = 0
    @State private var selectedFilter: DNSQueryFilter = .all
    @State private var searchText = ""
    @State private var debouncedSearchText = ""
    @State private var isLive = true
    @State private var isClearing = false
    @State private var domainToFix: DNSQueryRecord?

    private static let maxDisplayedQueries = 500

    init() {}

    private var queryCounts: (total: Int, resolved: Int, fakeDNS: Int, blocked: Int, error: Int) {
        var resolved = 0
        var fakeDNS = 0
        var blocked = 0
        var error = 0
        for item in queries {
            switch item.action.lowercased() {
            case "resolved":
                resolved += 1
            case "fakedns":
                fakeDNS += 1
            case "blocked", "dropped":
                blocked += 1
            case "error":
                error += 1
            default:
                break
            }
        }
        return (queries.count, resolved, fakeDNS, blocked, error)
    }

    private var filteredQueries: [DNSQueryRecord] {
        let query = debouncedSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return queries.filter { item in
            guard selectedFilter.matches(item) else { return false }
            if query.isEmpty { return true }
            return item.domain.localizedCaseInsensitiveContains(query) ||
                item.answer.localizedCaseInsensitiveContains(query) ||
                item.resolver.localizedCaseInsensitiveContains(query) ||
                item.outbound.localizedCaseInsensitiveContains(query) ||
                item.qType.localizedCaseInsensitiveContains(query) ||
                item.rcode.localizedCaseInsensitiveContains(query) ||
                item.action.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        let items = filteredQueries
        let counts = queryCounts
        VStack(spacing: 0) {
            countersBar(counts: counts)
                .padding(.horizontal, 16)
                .padding(.top, 10)
                .padding(.bottom, 6)

            HStack(spacing: 8) {
                streamTogglePill

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(DNSQueryFilter.allCases) { filter in
                            filterPill(filter, counts: counts)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 4)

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
                            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                if !item.domain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                    Button {
                                        domainToFix = item
                                    } label: {
                                        Label("Fix Broken App / Domain", systemImage: "wrench.and.screwdriver.fill")
                                    }
                                    .tint(XenZTheme.amber)
                                }
                            }
                            .contextMenu {
                                if !item.domain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                                    Button {
                                        domainToFix = item
                                    } label: {
                                        Label("Fix Broken App / Domain", systemImage: "wrench.and.screwdriver.fill")
                                    }
                                }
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
                HStack(spacing: 10) {
                    Button {
                        toggleLiveStream()
                    } label: {
                        ZStack(alignment: .topTrailing) {
                            Image(systemName: isLive ? "pause.circle" : "play.circle.fill")
                                .foregroundStyle(isLive ? accent : XenZTheme.amber)
                                .frame(minWidth: 32, minHeight: 32)
                            if !isLive && unreadPausedCount > 0 {
                                Text(unreadPausedCount > 99 ? "99+" : "\(unreadPausedCount)")
                                    .font(.system(size: 8, weight: .bold).monospacedDigit())
                                    .foregroundStyle(XenZTheme.onAccent)
                                    .padding(.horizontal, 4)
                                    .padding(.vertical, 1)
                                    .background(XenZTheme.rose, in: Capsule())
                                    .offset(x: 6, y: -3)
                            }
                        }
                    }
                    .accessibilityLabel(isLive ? "Pause Live DNS Feed" : "Resume Live DNS Feed (\(unreadPausedCount) unread)")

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
                    .disabled(isClearing || (queries.isEmpty && pausedBuffer.isEmpty && !commandClient.isConnected))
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
                if !isClearing && commandClient.isConnected {
                    await pollOnce()
                }
            }
        }
        .sheet(item: $domainToFix) { record in
            FixBrokenDomainSheet(
                targetDomain: record.domain,
                observedAction: record.action.uppercased(),
                observedRule: nil,
                observedResolver: record.resolver.isEmpty ? nil : record.resolver
            )
        }
    }

    private var streamTogglePill: some View {
        Button {
            toggleLiveStream()
        } label: {
            HStack(spacing: 5) {
                Image(systemName: isLive ? "pause.circle.fill" : "play.circle.fill")
                    .font(.caption.weight(.bold))
                Text(isLive ? "Pause" : "Resume")
                    .font(.caption.weight(.semibold))
                if !isLive && unreadPausedCount > 0 {
                    Text(unreadPausedCount > 99 ? "99+" : "+\(unreadPausedCount)")
                        .font(.caption2.weight(.bold).monospacedDigit())
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(XenZTheme.rose, in: Capsule())
                }
            }
            .foregroundStyle(isLive ? accent : XenZTheme.onAccent)
            .padding(.horizontal, 12)
            .frame(minHeight: 34)
            .background(isLive ? accent.opacity(0.14) : XenZTheme.amber, in: Capsule())
            .overlay(Capsule().stroke(isLive ? accent.opacity(0.35) : Color.clear, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(isLive ? "Pause DNS stream" : "Resume DNS stream with \(unreadPausedCount) new queries")
    }

    private func countersBar(counts: (total: Int, resolved: Int, fakeDNS: Int, blocked: Int, error: Int)) -> some View {
        HStack(spacing: 8) {
            counterTile(title: "Total", count: counts.total, color: XenZTheme.textPrimary)
            counterTile(title: "Resolved", count: counts.resolved, color: XenZTheme.emerald)
            counterTile(title: "FakeDNS", count: counts.fakeDNS, color: accent)
            counterTile(title: "Blocked", count: counts.blocked + counts.error, color: XenZTheme.rose)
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

    private func filterPill(
        _ filter: DNSQueryFilter,
        counts: (total: Int, resolved: Int, fakeDNS: Int, blocked: Int, error: Int)
    ) -> some View {
        let isSelected = selectedFilter == filter
        let badgeCount: Int = {
            switch filter {
            case .all: return counts.total
            case .resolved: return counts.resolved
            case .fakedns: return counts.fakeDNS
            case .blocked: return counts.blocked
            case .error: return counts.error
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
            .frame(minHeight: 34)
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
                actionPill(badge.label, icon: badge.icon, color: badge.color)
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
                if isFixableAction(item.action) && !item.domain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Button {
                        domainToFix = item
                    } label: {
                        HStack(spacing: 3) {
                            Image(systemName: "wrench.and.screwdriver.fill")
                                .font(.system(size: 8, weight: .bold))
                            Text("Fix")
                                .font(.system(size: 9, weight: .bold))
                        }
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(XenZTheme.amber, in: Capsule())
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Fix \(item.domain)")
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

    private func isFixableAction(_ rawAction: String) -> Bool {
        switch rawAction.lowercased() {
        case "blocked", "dropped", "error":
            return true
        default:
            return false
        }
    }

    private func actionPill(_ text: String, icon: String, color: Color) -> some View {
        HStack(spacing: 3) {
            Image(systemName: icon)
                .font(.system(size: 8, weight: .bold))
            Text(text)
                .font(.system(size: 9, weight: .bold))
        }
        .foregroundStyle(color)
        .padding(.horizontal, 7)
        .padding(.vertical, 2.5)
        .background(color.opacity(0.16), in: Capsule())
    }

    private func pill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 9, weight: .bold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
    }

    private func actionBadgeStyle(for rawAction: String) -> (label: String, icon: String, color: Color) {
        switch rawAction.lowercased() {
        case "resolved":
            return ("RESOLVED", "checkmark.circle.fill", XenZTheme.emerald)
        case "fakedns":
            return ("FAKEDNS", "sparkles", accent)
        case "blocked":
            return ("BLOCKED", "hand.raised.fill", XenZTheme.rose)
        case "dropped":
            return ("DROPPED", "slash.circle.fill", XenZTheme.amber)
        case "error":
            return ("ERROR", "exclamationmark.triangle.fill", XenZTheme.rose)
        default:
            return (rawAction.uppercased(), "circle.fill", XenZTheme.textSecondary)
        }
    }

    @MainActor
    private func toggleLiveStream() {
        if isLive {
            isLive = false
        } else {
            flushPausedBuffer()
            isLive = true
        }
        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
    }

    @MainActor
    private func flushPausedBuffer() {
        if !pausedBuffer.isEmpty {
            let existingSeqs = Set(queries.map(\.seq))
            let fresh = pausedBuffer.filter { !existingSeqs.contains($0.seq) }
            if !fresh.isEmpty {
                var merged = fresh.sorted(by: { $0.seq > $1.seq })
                merged.append(contentsOf: queries)
                if merged.count > Self.maxDisplayedQueries {
                    merged = Array(merged.prefix(Self.maxDisplayedQueries))
                }
                queries = merged
            }
            pausedBuffer.removeAll()
        }
        unreadPausedCount = 0
    }

    @MainActor
    private func pollOnce() async {
        let gen = clearGeneration
        let requestedSeq = lastSeq
        let result = await commandClient.fetchDNSQueries(since: requestedSeq)
        guard gen == clearGeneration, !isClearing else { return }
        if result.lastSeq < requestedSeq {
            // Tunnel restarted and sequence counter reset.
            queries = []
            pausedBuffer = []
            unreadPausedCount = 0
            lastSeq = 0
        }
        if !result.queries.isEmpty {
            let existingSeqs = Set(queries.map(\.seq)).union(pausedBuffer.map(\.seq))
            let fresh = result.queries.filter { !existingSeqs.contains($0.seq) }
            if !fresh.isEmpty {
                if isLive {
                    var merged = fresh.sorted(by: { $0.seq > $1.seq })
                    merged.append(contentsOf: queries)
                    if merged.count > Self.maxDisplayedQueries {
                        merged = Array(merged.prefix(Self.maxDisplayedQueries))
                    }
                    queries = merged
                } else {
                    var mergedBuffer = fresh.sorted(by: { $0.seq > $1.seq })
                    mergedBuffer.append(contentsOf: pausedBuffer)
                    if mergedBuffer.count > Self.maxDisplayedQueries {
                        mergedBuffer = Array(mergedBuffer.prefix(Self.maxDisplayedQueries))
                    }
                    pausedBuffer = mergedBuffer
                    unreadPausedCount += fresh.count
                }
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
        clearGeneration &+= 1
        let gen = clearGeneration
        queries = []
        pausedBuffer = []
        unreadPausedCount = 0
        Task {
            _ = await commandClient.clearDNSQueries()
            let check = await commandClient.fetchDNSQueries(since: lastSeq)
            guard gen == clearGeneration else { return }
            if check.lastSeq < lastSeq || check.lastSeq > lastSeq {
                lastSeq = check.lastSeq
            }
            isClearing = false
        }
    }
}
