import SwiftUI
import UIKit
import XenZCore

struct LogsView: View {
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var selectedSection = 0
    @State private var searchText = ""
    @State private var minLevelFilter: Int32 = 6
    @State private var showConfigPreview = false
    @State private var autoScroll = true

    private var filteredLogs: [TunnelLogItem] {
        commandClient.logs.filter { entry in
            entry.level <= minLevelFilter &&
                (searchText.isEmpty || entry.message.localizedCaseInsensitiveContains(searchText))
        }
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                LogsSectionPicker(
                    commandClient: commandClient,
                    telemetryStore: commandClient.telemetryStore,
                    selectedSection: $selectedSection
                )

                if selectedSection == 1 {
                    ConnectionsContentView(searchText: $searchText)
                } else {
                    logsContent
                }
            }
            .background(XenZTheme.background)
            .navigationTitle(selectedSection == 1 ? "Connections" : "Logs")
            .searchable(text: $searchText, prompt: selectedSection == 1 ? "Filter connections" : "Filter logs")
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
                        Button(role: .destructive) {
                            commandClient.closeAllConnections()
                        } label: {
                            Image(systemName: "xmark.circle")
                        }
                        .disabled(commandClient.displayedConnectionCount == 0)
                    } else {
                        HStack(spacing: 14) {
                            Button {
                                autoScroll.toggle()
                            } label: {
                                Image(systemName: autoScroll ? "arrow.down.to.line" : "pause.circle")
                                    .foregroundStyle(autoScroll ? XenZTheme.cyan : .secondary)
                            }
                            .accessibilityLabel(autoScroll ? "Pause Auto-Scroll" : "Resume Auto-Scroll")

                            Button {
                                let dump = filteredLogs.map { "[\($0.levelLabel)] \(XrayConfigGenerator.stripANSICodes($0.message))" }.joined(separator: "\n")
                                UIPasteboard.general.string = dump
                                subscriptionService.showToast("Logs copied to clipboard")
                            } label: {
                                Image(systemName: "doc.on.doc")
                            }
                            .disabled(filteredLogs.isEmpty)

                            Button(role: .destructive) {
                                commandClient.clearLogs()
                            } label: {
                                Image(systemName: "trash")
                            }
                        }
                    }
                }
            }
            .sheet(isPresented: $showConfigPreview) {
                ConfigPreviewSheet()
            }
        }
    }

    @ViewBuilder
    private var logsContent: some View {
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

        if filteredLogs.isEmpty {
            Spacer()
            VStack(spacing: 8) {
                Image(systemName: "terminal")
                    .font(.system(size: 36))
                    .foregroundStyle(.secondary)
                Text(commandClient.isConnected ? "No matching log entries" : "Connect VPN to stream live Xray-core logs")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        } else {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 6) {
                        ForEach(filteredLogs) { item in
                            HStack(alignment: .top, spacing: 8) {
                                Text(item.levelLabel)
                                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                                    .foregroundStyle(levelColor(item.level))
                                    .frame(width: 34, alignment: .leading)
                                Text(XrayConfigGenerator.stripANSICodes(item.message))
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.white.opacity(0.9))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .textSelection(.enabled)
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 4)
                            .id(item.id)
                        }
                    }
                    .padding(.vertical, 8)
                }
                .onChange(of: filteredLogs.last?.id) { lastID in
                    guard autoScroll, let lastID else { return }
                    withAnimation {
                        proxy.scrollTo(lastID, anchor: .bottom)
                    }
                }
            }
        }
    }

    private func levelColor(_ level: Int32) -> Color {
        switch level {
        case 0, 1, 2: return XenZTheme.rose
        case 3: return XenZTheme.amber
        case 4: return XenZTheme.cyan
        default: return .secondary
        }
    }
}

private struct LogsSectionPicker: View {
    @ObservedObject var commandClient: TunnelCommandClient
    @ObservedObject var telemetryStore: TunnelTelemetryStore
    @Binding var selectedSection: Int

    var body: some View {
        let _ = telemetryStore.connectionsOut
        Picker("View", selection: $selectedSection) {
            Text("Logs").tag(0)
            Text("Connections (\(commandClient.displayedConnectionCount))").tag(1)
        }
        .pickerStyle(.segmented)
        .padding(.horizontal, 16)
        .padding(.top, 8)
    }
}

private struct ConfigPreviewSheet: View {
    @Environment(\.dismiss) private var dismiss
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
                    .foregroundStyle(XenZTheme.cyan.opacity(0.95))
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
                            UIPasteboard.general.string = displayedConfigText
                            subscriptionService.showToast(showSecrets ? "Config JSON copied" : "Redacted config JSON copied")
                        } label: {
                            Image(systemName: "doc.on.doc")
                        }
                    }
                }
            }
        }
    }
}
