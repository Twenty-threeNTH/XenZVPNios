import SwiftUI
import XenZCore

struct LogsView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    let embedded: Bool

    @State private var selectedSection = 0
    @State private var searchText = ""
    @State private var debouncedSearchText = ""
    @State private var minLevelFilter: Int32 = 6
    @State private var showConfigPreview = false
    @State private var autoScroll = true
    @State private var isStreamPaused = false
    @State private var pausedSnapshot: [TunnelLogItem] = []
    @State private var pausedUnreadCount = 0

    init(embedded: Bool = false) {
        self.embedded = embedded
    }

    var body: some View {
        Group {
            if embedded {
                embeddedBody
            } else {
                NavigationStack {
                    standaloneBody
                }
            }
        }
        .sheet(isPresented: $showConfigPreview) {
            ConfigPreviewSheet()
        }
    }

    private var embeddedBody: some View {
        LogsStreamContentView(
            logStore: commandClient.logStore,
            isConnected: commandClient.isConnected,
            onBeginObserving: { commandClient.beginObservingLogs() },
            onEndObserving: { commandClient.endObservingLogs() },
            onClearLogs: {
                pausedSnapshot = []
                pausedUnreadCount = 0
                commandClient.clearLogs()
            },
            onCopyLogs: { items in
                let dump = items.map { "[\($0.levelLabel)] \($0.message)" }.joined(separator: "\n")
                ClipboardPrivacyHelper.copyPlain(dump)
                subscriptionService.showToast("Logs copied to clipboard")
            },
            searchText: debouncedSearchText,
            minLevelFilter: $minLevelFilter,
            autoScroll: $autoScroll,
            isStreamPaused: $isStreamPaused,
            pausedSnapshot: $pausedSnapshot,
            pausedUnreadCount: $pausedUnreadCount,
            showInlineUtilities: true,
            hapticsEnabled: subscriptionService.settings.hapticFeedbackEnabled
        )
        .background(XenZTheme.background)
        .searchable(text: $searchText, prompt: "Filter logs")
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

    private var standaloneBody: some View {
        VStack(spacing: 0) {
            LogsSectionPicker(
                connectionsStore: commandClient.connectionsStore,
                selectedSection: $selectedSection
            )

            if selectedSection == 1 {
                ConnectionsContentView(searchText: $searchText)
            } else {
                LogsStreamContentView(
                    logStore: commandClient.logStore,
                    isConnected: commandClient.isConnected,
                    onBeginObserving: { commandClient.beginObservingLogs() },
                    onEndObserving: { commandClient.endObservingLogs() },
                    onClearLogs: {
                        pausedSnapshot = []
                        pausedUnreadCount = 0
                        commandClient.clearLogs()
                    },
                    onCopyLogs: { items in
                        let dump = items.map { "[\($0.levelLabel)] \($0.message)" }.joined(separator: "\n")
                        ClipboardPrivacyHelper.copyPlain(dump)
                        subscriptionService.showToast("Logs copied to clipboard")
                    },
                    searchText: debouncedSearchText,
                    minLevelFilter: $minLevelFilter,
                    autoScroll: $autoScroll,
                    isStreamPaused: $isStreamPaused,
                    pausedSnapshot: $pausedSnapshot,
                    pausedUnreadCount: $pausedUnreadCount,
                    showInlineUtilities: false,
                    hapticsEnabled: subscriptionService.settings.hapticFeedbackEnabled
                )
            }
        }
        .background(XenZTheme.background)
        .navigationTitle(selectedSection == 1 ? "Connections" : "Logs")
        .searchable(text: $searchText, prompt: selectedSection == 1 ? "Filter connections" : "Filter logs")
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
            ToolbarItem(placement: .navigationBarLeading) {
                Button {
                    showConfigPreview = true
                } label: {
                    Label("Config", systemImage: "curlybraces")
                }
            }
            ToolbarItem(placement: .primaryAction) {
                if selectedSection == 1 {
                    LogsCloseAllButton(
                        commandClient: commandClient,
                        connectionsStore: commandClient.connectionsStore
                    )
                } else {
                    LogsToolbarActions(
                        logStore: commandClient.logStore,
                        commandClient: commandClient,
                        subscriptionService: subscriptionService,
                        searchText: debouncedSearchText,
                        minLevelFilter: minLevelFilter,
                        autoScroll: $autoScroll,
                        isStreamPaused: $isStreamPaused,
                        pausedSnapshot: $pausedSnapshot,
                        pausedUnreadCount: $pausedUnreadCount,
                        accent: accent
                    )
                }
            }
        }
    }
}

private struct LogsBottomAnchorPreferenceKey: PreferenceKey {
    static let defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) {
        value = nextValue()
    }
}

private struct LogsToolbarActions: View {
    @ObservedObject var logStore: TunnelLogStore
    let commandClient: TunnelCommandClient
    let subscriptionService: SubscriptionService
    let searchText: String
    let minLevelFilter: Int32
    @Binding var autoScroll: Bool
    @Binding var isStreamPaused: Bool
    @Binding var pausedSnapshot: [TunnelLogItem]
    @Binding var pausedUnreadCount: Int
    let accent: Color

    var body: some View {
        let source = isStreamPaused ? pausedSnapshot : logStore.logs
        let items = source.filter { entry in
            entry.level <= minLevelFilter &&
                (searchText.isEmpty || entry.message.localizedCaseInsensitiveContains(searchText))
        }
        HStack(spacing: 12) {
            Button {
                if isStreamPaused {
                    isStreamPaused = false
                    pausedSnapshot = []
                    pausedUnreadCount = 0
                    autoScroll = true
                } else {
                    pausedSnapshot = logStore.logs
                    pausedUnreadCount = 0
                    isStreamPaused = true
                    autoScroll = false
                }
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            } label: {
                ZStack(alignment: .topTrailing) {
                    Image(systemName: isStreamPaused ? "play.circle.fill" : "pause.circle")
                        .foregroundStyle(isStreamPaused ? XenZTheme.amber : accent)
                        .frame(minWidth: 30, minHeight: 30)
                    if isStreamPaused && pausedUnreadCount > 0 {
                        Text(pausedUnreadCount > 99 ? "99+" : "\(pausedUnreadCount)")
                            .font(.system(size: 8, weight: .bold).monospacedDigit())
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 4)
                            .padding(.vertical, 1)
                            .background(XenZTheme.rose, in: Capsule())
                            .offset(x: 6, y: -3)
                    }
                }
            }
            .accessibilityLabel(isStreamPaused ? "Resume Log Stream (\(pausedUnreadCount) unread)" : "Pause Log Stream")

            Button {
                let dump = items.map { "[\($0.levelLabel)] \($0.message)" }.joined(separator: "\n")
                ClipboardPrivacyHelper.copyPlain(dump)
                subscriptionService.showToast("Logs copied to clipboard")
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .disabled(items.isEmpty)
            .accessibilityLabel(String(localized: "Copy Logs"))

            Button(role: .destructive) {
                pausedSnapshot = []
                pausedUnreadCount = 0
                commandClient.clearLogs()
            } label: {
                Image(systemName: "trash")
            }
            .accessibilityLabel(String(localized: "Clear Logs"))
        }
    }
}

private struct LogsStreamContentView: View {
    @Environment(\.xenZAccent) private var accent
    @ObservedObject var logStore: TunnelLogStore

    let isConnected: Bool
    let onBeginObserving: () -> Void
    let onEndObserving: () -> Void
    let onClearLogs: () -> Void
    let onCopyLogs: ([TunnelLogItem]) -> Void
    let searchText: String
    @Binding var minLevelFilter: Int32
    @Binding var autoScroll: Bool
    @Binding var isStreamPaused: Bool
    @Binding var pausedSnapshot: [TunnelLogItem]
    @Binding var pausedUnreadCount: Int
    let showInlineUtilities: Bool
    let hapticsEnabled: Bool

    @State private var isNearBottom = true
    @State private var pausedHighWaterSeq: Int64 = 0
    @State private var pausedKnownIDs: Set<UUID> = []

    var body: some View {
        let source = isStreamPaused ? pausedSnapshot : logStore.logs
        let items = source.filter { entry in
            entry.level <= minLevelFilter &&
                (searchText.isEmpty || entry.message.localizedCaseInsensitiveContains(searchText))
        }

        VStack(spacing: 0) {
            Picker("Log Level", selection: $minLevelFilter) {
                Text("All").tag(Int32(6))
                Text("Debug").tag(Int32(5))
                Text("Info").tag(Int32(4))
                Text("Warn").tag(Int32(3))
                Text("Error").tag(Int32(2))
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, 16)
            .padding(.top, 8)

            HStack(spacing: 8) {
                Button {
                    togglePause()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: isStreamPaused ? "play.circle.fill" : "pause.circle.fill")
                            .font(.caption.weight(.bold))
                        Text(isStreamPaused ? "Resume" : "Pause")
                            .font(.caption.weight(.semibold))
                        if isStreamPaused && pausedUnreadCount > 0 {
                            Text(pausedUnreadCount > 99 ? "99+" : "+\(pausedUnreadCount)")
                                .font(.caption2.weight(.bold).monospacedDigit())
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(XenZTheme.rose, in: Capsule())
                        }
                    }
                    .foregroundStyle(isStreamPaused ? XenZTheme.onAccent : accent)
                    .padding(.horizontal, 12)
                    .frame(minHeight: 34)
                    .background(isStreamPaused ? XenZTheme.amber : accent.opacity(0.14), in: Capsule())
                    .overlay(Capsule().stroke(isStreamPaused ? Color.clear : accent.opacity(0.35), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityLabel(isStreamPaused ? "Resume log stream with \(pausedUnreadCount) unread entries" : "Pause log stream")

                Text("\(items.count) entries")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(XenZTheme.textSecondary)

                Spacer()

                if showInlineUtilities {
                    Button {
                        onCopyLogs(items)
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(items.isEmpty ? XenZTheme.textSecondary.opacity(0.5) : XenZTheme.textPrimary)
                            .frame(minWidth: 36, minHeight: 34)
                            .background(XenZTheme.card, in: Capsule())
                            .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .disabled(items.isEmpty)
                    .accessibilityLabel("Copy Logs")

                    Button(role: .destructive) {
                        pausedHighWaterSeq = 0
                        pausedKnownIDs.removeAll()
                        onClearLogs()
                    } label: {
                        Image(systemName: "trash")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.rose)
                            .frame(minWidth: 36, minHeight: 34)
                            .background(XenZTheme.card, in: Capsule())
                            .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Clear Logs")
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)

            if items.isEmpty {
                Spacer()
                VStack(spacing: 8) {
                    Image(systemName: "terminal")
                        .font(.system(size: 36))
                        .foregroundStyle(.secondary)
                    Text(isConnected ? "No matching log entries" : "Connect VPN to stream live tunnel logs")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            } else {
                GeometryReader { viewportGeo in
                    ScrollViewReader { proxy in
                        ZStack(alignment: .bottomTrailing) {
                            ScrollView {
                                LazyVStack(alignment: .leading, spacing: 6) {
                                    ForEach(items) { item in
                                        HStack(alignment: .top, spacing: 8) {
                                            levelPill(for: item)
                                            VStack(alignment: .leading, spacing: 2) {
                                                Text(item.message)
                                                    .font(.system(size: 11, design: .monospaced))
                                                    .foregroundStyle(XenZTheme.textPrimary.opacity(0.94))
                                                    .frame(maxWidth: .infinity, alignment: .leading)
                                                Text(item.timestamp.formatted(date: .omitted, time: .standard))
                                                    .font(.system(size: 9, design: .monospaced).monospacedDigit())
                                                    .foregroundStyle(XenZTheme.textSecondary.opacity(0.75))
                                            }
                                        }
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 6)
                                        .background(XenZTheme.card.opacity(0.75), in: RoundedRectangle(cornerRadius: 10))
                                        .contentShape(RoundedRectangle(cornerRadius: 10))
                                        .contextMenu {
                                            Button {
                                                ClipboardPrivacyHelper.copyPlain(item.message)
                                            } label: {
                                                Label("Copy Line", systemImage: "doc.on.doc")
                                            }
                                        }
                                        .padding(.horizontal, 12)
                                        .id(item.id)
                                    }

                                    Color.clear
                                        .frame(height: 1)
                                        .background(
                                            GeometryReader { anchorGeo in
                                                Color.clear.preference(
                                                    key: LogsBottomAnchorPreferenceKey.self,
                                                    value: anchorGeo.frame(in: .named("logsScrollViewport")).maxY
                                                )
                                            }
                                        )
                                }
                                .padding(.vertical, 6)
                            }
                            .simultaneousGesture(
                                DragGesture(minimumDistance: 10).onChanged { value in
                                    if value.translation.height > 12 && autoScroll {
                                        autoScroll = false
                                        isNearBottom = false
                                    }
                                }
                            )
                            .coordinateSpace(name: "logsScrollViewport")
                            .onPreferenceChange(LogsBottomAnchorPreferenceKey.self) { bottomMaxY in
                                let near = bottomMaxY <= viewportGeo.size.height + 64
                                if near != isNearBottom {
                                    isNearBottom = near
                                }
                            }
                            .onChange(of: items.last?.id) { lastID in
                                guard !isStreamPaused, autoScroll, let lastID else { return }
                                proxy.scrollTo(lastID, anchor: .bottom)
                            }
                            .onChange(of: isStreamPaused) { paused in
                                if !paused {
                                    pausedHighWaterSeq = 0
                                    pausedKnownIDs.removeAll()
                                    if let lastID = logStore.logs.last?.id {
                                        withAnimation(.easeOut(duration: 0.2)) {
                                            proxy.scrollTo(lastID, anchor: .bottom)
                                        }
                                    }
                                }
                            }

                            if !isNearBottom || (isStreamPaused && pausedUnreadCount > 0) {
                                Button {
                                    if isStreamPaused {
                                        isStreamPaused = false
                                        pausedSnapshot = []
                                        pausedUnreadCount = 0
                                        pausedHighWaterSeq = 0
                                        pausedKnownIDs.removeAll()
                                    }
                                    autoScroll = true
                                    isNearBottom = true
                                    if let lastID = logStore.logs.last?.id {
                                        withAnimation(.easeOut(duration: 0.2)) {
                                            proxy.scrollTo(lastID, anchor: .bottom)
                                        }
                                    }
                                } label: {
                                    HStack(spacing: 5) {
                                        Image(systemName: "arrow.down.circle.fill")
                                        if isStreamPaused && pausedUnreadCount > 0 {
                                            Text("Resume (+\(pausedUnreadCount > 99 ? "99+" : "\(pausedUnreadCount)"))")
                                                .monospacedDigit()
                                        } else {
                                            Text("Jump to Latest")
                                        }
                                    }
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(XenZTheme.onAccent)
                                    .padding(.horizontal, 12)
                                    .frame(minHeight: 38)
                                    .background(isStreamPaused ? XenZTheme.amber : accent, in: Capsule())
                                    .shadow(radius: 6)
                                }
                                .padding(.trailing, 16)
                                .padding(.bottom, 12)
                                .transition(.opacity.combined(with: .move(edge: .bottom)))
                            }
                        }
                    }
                }
            }
        }
        .onAppear {
            onBeginObserving()
        }
        .onDisappear {
            onEndObserving()
        }
        .onChange(of: logStore.logs) { updatedLogs in
            guard isStreamPaused else { return }
            if updatedLogs.isEmpty {
                pausedSnapshot = []
                pausedUnreadCount = 0
                pausedHighWaterSeq = 0
                pausedKnownIDs.removeAll()
                return
            }
            let maxNewSeq = updatedLogs.map(\.seq).max() ?? 0
            if pausedHighWaterSeq > 0 && maxNewSeq < pausedHighWaterSeq {
                // Tunnel restarted and sequence counter reset.
                pausedHighWaterSeq = maxNewSeq
                pausedKnownIDs = Set(updatedLogs.map(\.id))
                pausedUnreadCount = updatedLogs.count
                return
            }
            let newlyArrived: [TunnelLogItem]
            if pausedHighWaterSeq > 0 {
                newlyArrived = updatedLogs.filter { $0.seq > pausedHighWaterSeq && !pausedKnownIDs.contains($0.id) }
            } else {
                newlyArrived = updatedLogs.filter { !pausedKnownIDs.contains($0.id) }
            }
            guard !newlyArrived.isEmpty else { return }
            pausedUnreadCount += newlyArrived.count
            for entry in newlyArrived {
                pausedKnownIDs.insert(entry.id)
                if entry.seq > pausedHighWaterSeq {
                    pausedHighWaterSeq = entry.seq
                }
            }
        }
    }

    private func togglePause() {
        if isStreamPaused {
            isStreamPaused = false
            pausedSnapshot = []
            pausedUnreadCount = 0
            pausedHighWaterSeq = 0
            pausedKnownIDs.removeAll()
            autoScroll = true
        } else {
            let current = logStore.logs
            pausedSnapshot = current
            pausedUnreadCount = 0
            pausedHighWaterSeq = current.map(\.seq).max() ?? 0
            pausedKnownIDs = Set(current.map(\.id))
            isStreamPaused = true
            autoScroll = false
        }
        HapticsManager.selection(enabled: hapticsEnabled)
    }

    private func levelPill(for item: TunnelLogItem) -> some View {
        let color = levelColor(item.level)
        return Text(item.levelLabel)
            .font(.system(size: 9, weight: .bold, design: .monospaced))
            .foregroundStyle(color)
            .frame(minWidth: 36)
            .padding(.horizontal, 6)
            .padding(.vertical, 3)
            .background(color.opacity(0.16), in: Capsule())
    }

    private func levelColor(_ level: Int32) -> Color {
        switch level {
        case 0, 1, 2: return XenZTheme.rose
        case 3: return XenZTheme.amber
        case 4: return accent
        case 5: return XenZTheme.violet
        default: return XenZTheme.textSecondary
        }
    }
}

private struct LogsCloseAllButton: View {
    let commandClient: TunnelCommandClient
    @ObservedObject var connectionsStore: TunnelConnectionsStore

    var body: some View {
        Button(role: .destructive) {
            commandClient.closeAllConnections()
        } label: {
            Image(systemName: "xmark.circle")
        }
        .disabled(connectionsStore.displayedConnectionCount == 0)
        .accessibilityLabel(String(localized: "Close All Connections"))
    }
}

private struct LogsSectionPicker: View {
    @ObservedObject var connectionsStore: TunnelConnectionsStore
    @Binding var selectedSection: Int

    var body: some View {
        Picker("View", selection: $selectedSection) {
            Text("Logs").tag(0)
            Text("Connections (\(connectionsStore.displayedConnectionCount))")
                .monospacedDigit()
                .tag(1)
        }
        .pickerStyle(.segmented)
        .padding(.horizontal, 16)
        .padding(.top, 8)
    }
}

private struct ConfigPreviewSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var authManager: BiometricAuthManager

    @State private var showSecrets = false
    @State private var cachedRawConfig = ""
    @State private var cachedRedactedConfig = ""

    private var displayedConfigText: String {
        showSecrets ? cachedRawConfig : cachedRedactedConfig
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                Text(displayedConfigText)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(accent)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
                    .textSelection(.enabled)
            }
            .background(XenZTheme.background)
            .navigationTitle("Active Config JSON")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                let raw = vpnManager.previewConfig(
                    nodes: subscriptionService.activeNodesForConfig,
                    activeNodeID: subscriptionService.activeNodeID,
                    activeSubscription: subscriptionService.activeSubscription,
                    settings: subscriptionService.settings
                )
                cachedRawConfig = raw
                cachedRedactedConfig = XrayConfigGenerator.redactSecrets(in: raw)
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    HStack(spacing: 14) {
                        Button {
                            if showSecrets {
                                showSecrets = false
                            } else if subscriptionService.settings.appLockEnabled || subscriptionService.settings.lockSecretsOnly {
                                Task {
                                    if await authManager.authenticate(reason: "Authenticate to reveal config secrets.") {
                                        showSecrets = true
                                    }
                                }
                            } else {
                                showSecrets = true
                            }
                        } label: {
                            Image(systemName: showSecrets ? "eye.slash" : "eye")
                        }
                        .accessibilityLabel(showSecrets ? "Hide Secrets" : "Reveal Secrets")

                        Button {
                            if showSecrets {
                                ClipboardPrivacyHelper.copySensitive(displayedConfigText)
                                subscriptionService.showToast("Config JSON copied (local-only, expires in 60s)")
                            } else {
                                ClipboardPrivacyHelper.copyPlain(displayedConfigText)
                                subscriptionService.showToast("Redacted config JSON copied")
                            }
                        } label: {
                            Image(systemName: "doc.on.doc")
                        }
                    }
                }
            }
        }
    }
}
