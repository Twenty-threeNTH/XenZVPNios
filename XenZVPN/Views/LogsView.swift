import SwiftUI
import XenZCore

struct LogsView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var selectedSection = 0
    @State private var searchText = ""
    @State private var debouncedSearchText = ""
    @State private var minLevelFilter: Int32 = 6
    @State private var showConfigPreview = false
    @State private var autoScroll = true

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                LogsSectionPicker(
                    connectionsStore: commandClient.connectionsStore,
                    telemetryStore: commandClient.telemetryStore,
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
                        searchText: debouncedSearchText,
                        minLevelFilter: $minLevelFilter,
                        autoScroll: $autoScroll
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
                            connectionsStore: commandClient.connectionsStore,
                            telemetryStore: commandClient.telemetryStore
                        )
                    } else {
                        LogsToolbarActions(
                            logStore: commandClient.logStore,
                            commandClient: commandClient,
                            subscriptionService: subscriptionService,
                            searchText: debouncedSearchText,
                            minLevelFilter: minLevelFilter,
                            autoScroll: $autoScroll,
                            accent: accent
                        )
                    }
                }
            }
            .sheet(isPresented: $showConfigPreview) {
                ConfigPreviewSheet()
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
    let accent: Color

    var body: some View {
        let hasMatches = logStore.logs.contains { entry in
            entry.level <= minLevelFilter &&
                (searchText.isEmpty || entry.message.localizedCaseInsensitiveContains(searchText))
        }
        HStack(spacing: 14) {
            Button {
                autoScroll.toggle()
            } label: {
                Image(systemName: autoScroll ? "arrow.down.to.line" : "pause.circle")
                    .foregroundStyle(autoScroll ? accent : .secondary)
            }
            .accessibilityLabel(autoScroll ? "Pause Auto-Scroll" : "Resume Auto-Scroll")

            Button {
                let items = logStore.logs.filter { entry in
                    entry.level <= minLevelFilter &&
                        (searchText.isEmpty || entry.message.localizedCaseInsensitiveContains(searchText))
                }
                let dump = items.map { "[\($0.levelLabel)] \($0.message)" }.joined(separator: "\n")
                ClipboardPrivacyHelper.copyPlain(dump)
                subscriptionService.showToast("Logs copied to clipboard")
            } label: {
                Image(systemName: "doc.on.doc")
            }
            .disabled(!hasMatches)
            .accessibilityLabel(String(localized: "Copy Logs"))

            Button(role: .destructive) {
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
    let searchText: String
    @Binding var minLevelFilter: Int32
    @Binding var autoScroll: Bool

    @State private var isNearBottom = true

    var body: some View {
        let items = logStore.logs.filter { entry in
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
            .padding(.vertical, 8)

            if items.isEmpty {
                Spacer()
                VStack(spacing: 8) {
                    Image(systemName: "terminal")
                        .font(.system(size: 36))
                        .foregroundStyle(.secondary)
                    Text(isConnected ? "No matching log entries" : "Connect VPN to stream live Xray-core logs")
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
                                            Text(item.levelLabel)
                                                .font(.system(size: 10, weight: .bold, design: .monospaced))
                                                .foregroundStyle(levelColor(item.level))
                                                .frame(width: 34, alignment: .leading)
                                            Text(item.message)
                                                .font(.system(size: 11, design: .monospaced))
                                                .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
                                                .frame(maxWidth: .infinity, alignment: .leading)
                                                .textSelection(.enabled)
                                        }
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 4)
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
                                .padding(.vertical, 8)
                            }
                            .coordinateSpace(name: "logsScrollViewport")
                            .onPreferenceChange(LogsBottomAnchorPreferenceKey.self) { bottomMaxY in
                                let near = bottomMaxY <= viewportGeo.size.height + 64
                                if near != isNearBottom {
                                    isNearBottom = near
                                    if !near && autoScroll {
                                        autoScroll = false
                                    }
                                }
                            }
                            .onChange(of: items.last?.id) { lastID in
                                guard autoScroll, let lastID else { return }
                                proxy.scrollTo(lastID, anchor: .bottom)
                            }

                            if !isNearBottom {
                                Button {
                                    autoScroll = true
                                    isNearBottom = true
                                    if let lastID = items.last?.id {
                                        withAnimation(.easeOut(duration: 0.2)) {
                                            proxy.scrollTo(lastID, anchor: .bottom)
                                        }
                                    }
                                } label: {
                                    Label("Jump to Latest", systemImage: "arrow.down.circle.fill")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(XenZTheme.onAccent)
                                        .padding(.horizontal, 12)
                                        .padding(.vertical, 8)
                                        .background(accent, in: Capsule())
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
    }

    private func levelColor(_ level: Int32) -> Color {
        switch level {
        case 0, 1, 2: return XenZTheme.rose
        case 3: return XenZTheme.amber
        case 4: return accent
        default: return .secondary
        }
    }
}

private struct LogsCloseAllButton: View {
    let commandClient: TunnelCommandClient
    @ObservedObject var connectionsStore: TunnelConnectionsStore
    @ObservedObject var telemetryStore: TunnelTelemetryStore

    var body: some View {
        let _ = telemetryStore.connectionsOut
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
    @ObservedObject var telemetryStore: TunnelTelemetryStore
    @Binding var selectedSection: Int

    var body: some View {
        let _ = telemetryStore.connectionsOut
        Picker("View", selection: $selectedSection) {
            Text("Logs").tag(0)
            Text("Connections (\(connectionsStore.displayedConnectionCount))").tag(1)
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
