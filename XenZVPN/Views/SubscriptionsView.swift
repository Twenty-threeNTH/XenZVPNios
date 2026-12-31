import SwiftUI
import UIKit
import UniformTypeIdentifiers
import XenZCore

private enum SubscriptionsSheet: Identifiable {
    case addSubscription
    case warpGenerator
    case manualNodeEditor
    case editSubscription(SubscriptionProfile)
    case manualURI
    case qrScanner

    var id: String {
        switch self {
        case .addSubscription: return "addSubscription"
        case .warpGenerator: return "warpGenerator"
        case .manualNodeEditor: return "manualNodeEditor"
        case .editSubscription(let sub): return "edit-\(sub.id.uuidString)"
        case .manualURI: return "manualURI"
        case .qrScanner: return "qrScanner"
        }
    }
}

private enum SubscriptionsAlert: Identifiable {
    case importError(String)
    case insecureHTTP(raw: String, source: ImportSource, url: String)

    var id: String {
        switch self {
        case .importError(let message): return "error-\(message)"
        case .insecureHTTP(_, _, let url): return "http-\(url)"
        }
    }
}

struct SubscriptionsView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient

    @State private var activeSheet: SubscriptionsSheet?
    @State private var activeAlert: SubscriptionsAlert?
    @State private var activeAlertTitle: LocalizedStringKey = ""
    @State private var pendingScannedCode: String?
    @State private var showFileImporter = false

    var body: some View {
        NavigationStack {
            List {
                if subscriptionService.subscriptions.isEmpty {
                    emptyState
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                } else {
                    ForEach(subscriptionService.subscriptions) { sub in
                        NavigationLink {
                            NodeListView(subscriptionID: sub.id)
                        } label: {
                            subscriptionRow(sub)
                        }
                        .listRowBackground(XenZTheme.card)
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                subscriptionService.deleteSubscription(sub.id)
                            } label: {
                                Label("Delete", systemImage: "trash")
                            }
                            Button {
                                activeSheet = .editSubscription(sub)
                            } label: {
                                Label("Edit", systemImage: "pencil")
                            }
                            .tint(XenZTheme.amber)
                            if sub.isRemote {
                                Button {
                                    Task { await subscriptionService.refreshSubscription(sub.id) }
                                } label: {
                                    Label("Refresh", systemImage: "arrow.clockwise")
                                }
                                .tint(accent)
                            }
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Subscriptions")
            .refreshable {
                await subscriptionService.refreshAllSubscriptions(onlyDue: false)
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    if !subscriptionService.allNodes.isEmpty {
                        Button {
                            Task {
                                let targetSubID = vpnManager.isConnected ? subscriptionService.activeSubscription?.id : nil
                                await subscriptionService.testLatency(
                                    for: targetSubID,
                                    commandClient: commandClient,
                                    vpnConnected: vpnManager.isConnected
                                )
                                if let fastest = subscriptionService.selectFastestNode(in: targetSubID), vpnManager.isConnected {
                                    let quota: String? = {
                                        guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
                                        if info.total > 0 {
                                            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
                                        }
                                        return SubscriptionUserInfo.formatBytes(info.usedBytes)
                                    }()
                                    await vpnManager.switchNodeOrReload(
                                        targetNode: fastest,
                                        nodes: subscriptionService.activeNodesForConfig,
                                        activeNodeID: subscriptionService.activeNodeID,
                                        activeSubscription: subscriptionService.activeSubscription,
                                        settings: subscriptionService.settings,
                                        commandClient: commandClient,
                                        quotaSummary: quota
                                    )
                                }
                            }
                        } label: {
                            if subscriptionService.isTestingLatency {
                                ProgressView()
                            } else {
                                Label("Fastest", systemImage: "bolt.circle")
                            }
                        }
                        .disabled(subscriptionService.isTestingLatency)
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        Button {
                            activeSheet = .addSubscription
                        } label: {
                            Label("Add Subscription / Universal Link", systemImage: "link.badge.plus")
                        }
                        Button {
                            activeSheet = .warpGenerator
                        } label: {
                            Label("Generate Cloudflare WARP / WARP+", systemImage: "bolt.shield")
                        }
                        Button {
                            activeSheet = .manualNodeEditor
                        } label: {
                            Label("Create Server Manually", systemImage: "server.rack")
                        }
                        PasteButton(payloadType: String.self) { strings in
                            let text = strings.joined(separator: "\n")
                            Task { @MainActor in
                                importPastedText(text)
                            }
                        }
                        Button {
                            activeSheet = .qrScanner
                        } label: {
                            Label("Scan QR / Pick QR Photo", systemImage: "qrcode.viewfinder")
                        }
                        Button {
                            showFileImporter = true
                        } label: {
                            Label("Import Config File", systemImage: "folder.badge.plus")
                        }
                        Button {
                            activeSheet = .manualURI
                        } label: {
                            Label("Paste Node URI / Text", systemImage: "square.and.pencil")
                        }
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .font(.title3)
                            .foregroundStyle(accent)
                    }
                }
            }
            .sheet(item: $activeSheet, onDismiss: {
                if let code = pendingScannedCode {
                    pendingScannedCode = nil
                    handleScannedCode(code)
                }
            }) { sheet in
                switch sheet {
                case .addSubscription:
                    AddSubscriptionSheet()
                case .warpGenerator:
                    WARPGeneratorSheet(targetSubscriptionID: nil)
                case .manualNodeEditor:
                    NodeEditorSheet()
                case .editSubscription(let sub):
                    EditSubscriptionSheet(subscription: sub)
                case .manualURI:
                    ManualImportSheet()
                case .qrScanner:
                    QRScannerSheet { code in
                        pendingScannedCode = code
                    }
                }
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.json, .plainText, .data],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    if let url = urls.first {
                        do {
                            try subscriptionService.importFromFile(url: url)
                        } catch {
                            presentAlert(.importError(error.localizedDescription))
                        }
                    }
                case .failure(let error):
                    presentAlert(.importError(error.localizedDescription))
                }
            }
            .alert(
                activeAlertTitle,
                isPresented: Binding(
                    get: { activeAlert != nil },
                    set: { if !$0 { activeAlert = nil } }
                ),
                presenting: activeAlert
            ) { alert in
                switch alert {
                case .importError:
                    Button("OK", role: .cancel) {}
                case .insecureHTTP(let raw, let source, _):
                    Button("Import Over HTTP Anyway", role: .destructive) {
                        Task {
                            do {
                                try await subscriptionService.importUniversalInput(
                                    raw,
                                    customName: nil,
                                    source: source,
                                    allowInsecureHTTP: true
                                )
                            } catch {
                                presentAlert(.importError(error.localizedDescription))
                            }
                        }
                    }
                    Button("Cancel", role: .cancel) {}
                }
            } message: { alert in
                switch alert {
                case .importError(let message):
                    Text(message)
                case .insecureHTTP(_, _, let url):
                    Text("This subscription uses cleartext http:// (\(url)). Credentials and server lists could be intercepted or modified via MITM on untrusted networks. Use https:// whenever possible.")
                }
            }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 14) {
            Image(systemName: "rectangle.stack.badge.plus")
                .font(.system(size: 48))
                .foregroundStyle(accent)
                .padding(.top, 40)
            Text("No Subscriptions Yet")
                .font(.headline)
                .foregroundStyle(XenZTheme.textPrimary)
            Text("Import any subscription URL, Happ / V2Box / AJK / Shadowrocket link, scan or upload a QR code, or generate a free Cloudflare WARP profile.")
                .font(.subheadline)
                .foregroundStyle(XenZTheme.textSecondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 16)
            HStack(spacing: 12) {
                Button {
                    activeSheet = .addSubscription
                } label: {
                    Label("Add Link", systemImage: "plus")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 18)
                        .padding(.vertical, 10)
                        .background(accent, in: Capsule())
                }
                Button {
                    activeSheet = .warpGenerator
                } label: {
                    Label("WARP", systemImage: "bolt.shield")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                        .padding(.horizontal, 18)
                        .padding(.vertical, 10)
                        .background(XenZTheme.card, in: Capsule())
                        .overlay(Capsule().stroke(XenZTheme.amber.opacity(0.6), lineWidth: 1))
                }
            }
            .padding(.top, 8)
        }
        .frame(maxWidth: .infinity)
    }

    private func subscriptionRow(_ sub: SubscriptionProfile) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(sub.name)
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                if subscriptionService.activeSubscriptionID == sub.id {
                    Text("ACTIVE")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(accent, in: Capsule())
                }
                if sub.useRawConfig, let raw = sub.rawXrayConfig, !raw.isEmpty {
                    Text("RAW XRAY")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(XenZTheme.amber, in: Capsule())
                }
                Spacer()
                Text("\(sub.nodes.count) nodes")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            if let userInfo = sub.userInfo {
                if let progress = userInfo.usageProgress {
                    ProgressView(value: progress)
                        .tint(progress > 0.9 ? XenZTheme.rose : accent)
                }
                HStack {
                    Text(SubscriptionUserInfo.formatBytes(userInfo.usedBytes))
                    if userInfo.total > 0 {
                        Text("/ \(SubscriptionUserInfo.formatBytes(userInfo.total))")
                    }
                    Spacer()
                    if let days = userInfo.daysRemaining {
                        Text(userInfo.isExpired ? "Expired" : "Expires in \(days)d")
                            .foregroundStyle(userInfo.isExpired ? XenZTheme.rose : XenZTheme.textSecondary)
                    }
                }
                .font(.caption2.monospacedDigit())
                .foregroundStyle(XenZTheme.textSecondary)
            }

            HStack {
                Image(systemName: sub.isRemote ? "cloud.fill" : "internaldrive.fill")
                    .font(.caption2)
                if let updated = sub.lastUpdated {
                    Text("Updated \(updated.formatted(.relative(presentation: .named)))")
                } else {
                    Text(sub.isRemote ? "Remote subscription" : "Local profile")
                }
                Spacer()
                if let err = sub.lastError {
                    Text(err)
                        .foregroundStyle(XenZTheme.rose)
                        .lineLimit(1)
                }
            }
            .font(.caption2)
            .foregroundStyle(XenZTheme.textSecondary)
        }
        .padding(.vertical, 4)
    }

    @MainActor
    private func presentAlert(_ alert: SubscriptionsAlert) {
        switch alert {
        case .importError:
            activeAlertTitle = "Import Error"
        case .insecureHTTP:
            activeAlertTitle = "Unencrypted HTTP Subscription"
        }
        activeAlert = alert
    }

    @MainActor
    private func importPastedText(_ raw: String) {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else {
            presentAlert(.importError(String(localized: "Clipboard is empty.")))
            return
        }
        Task {
            do {
                try await subscriptionService.importUniversalInput(text, customName: nil, source: .clipboard)
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let url):
                    presentAlert(.insecureHTTP(raw: text, source: .clipboard, url: url))
                }
            } catch {
                presentAlert(.importError(error.localizedDescription))
            }
        }
    }

    @MainActor
    private func handleScannedCode(_ code: String) {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        Task {
            do {
                try await subscriptionService.importUniversalInput(trimmed, customName: nil, source: .qrCode)
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let url):
                    presentAlert(.insecureHTTP(raw: trimmed, source: .qrCode, url: url))
                }
            } catch {
                presentAlert(.importError(error.localizedDescription))
            }
        }
    }
}

struct WARPGeneratorSheet: View {
    private enum Field: Hashable {
        case customEndpoint
        case nodeName
        case licenseKey
    }

    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient

    let targetSubscriptionID: UUID?

    @State private var savedCredentials: WARPCredentials?
    @State private var nodeName = ""
    @State private var licenseKey = ""
    @State private var selectedEndpointHost = WARPRegistrationService.defaultEndpointHost
    @State private var customEndpointText = ""
    @State private var selectedPort = WARPRegistrationService.defaultEndpointPort
    @State private var forceNewIdentity = false
    @State private var chainThroughActiveServer = false
    @State private var isGenerating = false
    @State private var isTestingConnection = false
    @State private var isDeregistering = false
    @State private var warpTestResult: WARPTestResult?
    @State private var errorMessage: String?
    @FocusState private var focusedField: Field?

    private var effectiveEndpointInput: String {
        let custom = customEndpointText.trimmingCharacters(in: .whitespacesAndNewlines)
        return custom.isEmpty ? selectedEndpointHost : custom
    }

    private var detourCandidate: VPNNode? {
        if let targetSubscriptionID,
           let sub = subscriptionService.subscriptions.first(where: { $0.id == targetSubscriptionID })
        {
            if let activeID = subscriptionService.activeNodeID,
               let activeInSub = sub.nodes.first(where: { $0.id == activeID })
            {
                return activeInSub
            }
            return sub.nodes.first(where: { $0.protocol != .wireguard }) ?? sub.nodes.first
        }
        return subscriptionService.activeNode
    }

    private var detourOwnerSubscriptionID: UUID? {
        guard let candidate = detourCandidate else { return nil }
        if let subID = candidate.subscriptionID,
           subscriptionService.subscriptions.contains(where: { $0.id == subID })
        {
            return subID
        }
        return subscriptionService.subscriptions.first(where: { sub in
            sub.nodes.contains(where: { $0.id == candidate.id })
        })?.id
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    if let creds = savedCredentials {
                        HStack {
                            Label(creds.isWarpPlus ? "WARP+ Account Ready" : "WARP Free Account Ready", systemImage: "checkmark.seal.fill")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(creds.isWarpPlus ? XenZTheme.amber : XenZTheme.emerald)
                            Spacer()
                            Text(creds.isWarpPlus ? "WARP+" : "FREE")
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(creds.isWarpPlus ? XenZTheme.amber : accent, in: Capsule())
                        }
                        if let ip = creds.localAddresses.first {
                            infoRow("Local Address", ip)
                        }
                        infoRow("Reserved", creds.reserved.map(String.init).joined(separator: ","))
                        Toggle("Register Fresh Identity", isOn: $forceNewIdentity)
                    } else {
                        VStack(alignment: .leading, spacing: 4) {
                            Label("One-Tap Free Cloudflare WARP", systemImage: "bolt.shield.fill")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(accent)
                            Text("Generates a Curve25519 keypair on-device, registers with Cloudflare, extracts the 3-byte reserved header, and stores credentials securely in Keychain.")
                                .font(.caption)
                                .foregroundStyle(XenZTheme.textSecondary)
                        }
                        .padding(.vertical, 2)
                    }
                } header: {
                    Text("Cloudflare WARP Identity")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Picker("Endpoint Preset", selection: $selectedEndpointHost) {
                        ForEach(WARPRegistrationService.endpointPresets) { preset in
                            Text(preset.label).tag(preset.host)
                        }
                    }

                    TextField("Custom Endpoint (optional, host or ip:port)", text: $customEndpointText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .customEndpoint)
                        .font(.subheadline.monospaced())

                    Picker("UDP Port", selection: $selectedPort) {
                        ForEach(WARPRegistrationService.supportedPorts, id: \.self) { port in
                            Text("\(port)").tag(port)
                        }
                    }
                    .pickerStyle(.segmented)

                    TextField("Server Name (optional)", text: $nodeName)
                        .focused($focusedField, equals: .nodeName)
                } header: {
                    Text("Endpoint & Port")
                } footer: {
                    Text("Leave Custom Endpoint blank to use the selected preset. MTU is set to 1280 for WireGuard/WARP safety. Try ports 500, 1701, or 4500 if UDP 2408 is throttled.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    TextField("WARP+ License Key (optional)", text: $licenseKey)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .licenseKey)
                        .font(.subheadline.monospaced())
                } header: {
                    Text("WARP+ License Upgrade")
                } footer: {
                    Text("Leave blank for free WARP, or paste an existing Cloudflare WARP+ license key to bind and verify it against your account.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Toggle("Chain through Active Server (detour)", isOn: $chainThroughActiveServer)
                        .disabled(detourCandidate == nil)
                    if let hop = detourCandidate {
                        HStack {
                            Text("Entry Hop")
                                .font(.subheadline)
                                .foregroundStyle(XenZTheme.textSecondary)
                            Spacer()
                            Text("\(hop.displayName) (\(hop.protocol.shortTag))")
                                .font(.caption.monospaced())
                                .foregroundStyle(chainThroughActiveServer ? accent : XenZTheme.textSecondary)
                                .lineLimit(1)
                        }
                    } else {
                        Text("Import or select another server first to chain WARP over a proxy hop.")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.textSecondary)
                    }
                } header: {
                    Text("Multi-Hop Proxy Chaining")
                } footer: {
                    Text("Routes WARP through your active server so traffic exits with a clean Cloudflare IP (helpful for reducing CAPTCHAs and IP blocks).")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Button {
                        testWARPConnection()
                    } label: {
                        HStack {
                            Label("Test WARP Connection", systemImage: "antenna.radiowaves.left.and.right")
                                .foregroundStyle(XenZTheme.emerald)
                            Spacer()
                            if isTestingConnection {
                                ProgressView()
                            } else if let result = warpTestResult, result.isSuccess, let ms = result.latencyMs {
                                Text("\(ms) ms")
                                    .font(.caption.monospacedDigit().weight(.bold))
                                    .foregroundStyle(ms < 150 ? XenZTheme.emerald : (ms < 350 ? XenZTheme.amber : XenZTheme.rose))
                            }
                        }
                    }
                    .disabled(isTestingConnection || isGenerating || isDeregistering)

                    if let result = warpTestResult {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                Image(systemName: result.isSuccess ? "checkmark.circle.fill" : "xmark.circle.fill")
                                    .foregroundStyle(result.isSuccess ? XenZTheme.emerald : XenZTheme.rose)
                                if result.isSuccess, let ms = result.latencyMs {
                                    Text("Handshake OK • \(ms) ms")
                                        .font(.caption.monospacedDigit().weight(.semibold))
                                        .foregroundStyle(XenZTheme.emerald)
                                } else {
                                    Text("Connection Test Failed")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(XenZTheme.rose)
                                }
                                Spacer()
                                if result.isWarpPlus {
                                    Text("WARP+ Active")
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(XenZTheme.onAccent)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 2)
                                        .background(XenZTheme.amber, in: Capsule())
                                } else if result.isWarpActive {
                                    Text("WARP Active")
                                        .font(.caption2.weight(.bold))
                                        .foregroundStyle(XenZTheme.onAccent)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 2)
                                        .background(XenZTheme.emerald, in: Capsule())
                                }
                            }
                            if let err = result.error, !err.isEmpty {
                                Text(err)
                                    .font(.caption2)
                                    .foregroundStyle(XenZTheme.rose)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                } header: {
                    Text("Live Endpoint Verification")
                } footer: {
                    Text("Runs an ephemeral Xray WireGuard handshake and Cloudflare trace check against the chosen endpoint before saving.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Button {
                        generateAndAddWARP()
                    } label: {
                        HStack {
                            Spacer()
                            if isGenerating {
                                ProgressView()
                                    .tint(XenZTheme.onAccent)
                                Text("Registering WARP…")
                                    .font(.headline)
                                    .foregroundStyle(XenZTheme.onAccent)
                            } else {
                                let isPlus = !licenseKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || (savedCredentials?.isWarpPlus == true && !forceNewIdentity)
                                Label(isPlus ? "Generate & Add WARP+ Server" : "Generate & Add WARP Server", systemImage: "bolt.shield.fill")
                                    .font(.headline)
                                    .foregroundStyle(XenZTheme.onAccent)
                            }
                            Spacer()
                        }
                        .padding(.vertical, 6)
                    }
                    .listRowBackground(accent)
                    .disabled(isGenerating || isTestingConnection || isDeregistering)

                    if savedCredentials != nil {
                        Button(role: .destructive) {
                            clearAndDeregisterWARP()
                        } label: {
                            HStack {
                                Label(
                                    isDeregistering ? "Deregistering Device…" : "Clear & Deregister WARP Credentials",
                                    systemImage: "trash"
                                )
                                Spacer()
                                if isDeregistering {
                                    ProgressView()
                                }
                            }
                        }
                        .disabled(isGenerating || isTestingConnection || isDeregistering)
                        .listRowBackground(XenZTheme.card)
                    }
                } footer: {
                    if savedCredentials != nil {
                        Text("Clearing saved credentials also deregisters this device slot from Cloudflare's remote WARP API so it does not consume your 5-device WARP+ license limit.")
                    }
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(XenZTheme.rose)
                    }
                    .listRowBackground(XenZTheme.card)
                }
            }
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Cloudflare WARP")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                savedCredentials = WARPRegistrationService.shared.loadSavedCredentials()
                if let existingKey = savedCredentials?.licenseKey, licenseKey.isEmpty {
                    licenseKey = existingKey
                }
            }
            .onDisappear {
                focusedField = nil
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        focusedField = nil
                        dismiss()
                    }
                    .disabled(isGenerating || isDeregistering)
                }
            }
        }
    }

    private func infoRow(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(XenZTheme.textSecondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(XenZTheme.textPrimary)
                .lineLimit(1)
        }
    }

    @MainActor
    private func testWARPConnection() {
        focusedField = nil
        guard !isTestingConnection else { return }
        isTestingConnection = true
        errorMessage = nil
        warpTestResult = nil
        let cleanLicense = licenseKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let endpoint = effectiveEndpointInput
        let port = selectedPort
        let selectedHop = chainThroughActiveServer ? detourCandidate : nil
        let allNodesSnapshot = subscriptionService.allNodes
        let settingsSnapshot = subscriptionService.settings

        Task {
            do {
                var creds = try await WARPRegistrationService.shared.loadOrRegisterAccount(forceNew: forceNewIdentity)
                if !cleanLicense.isEmpty && cleanLicense != creds.licenseKey {
                    creds = try await WARPRegistrationService.shared.bindLicenseKey(cleanLicense, to: creds)
                }
                savedCredentials = creds
                forceNewIdentity = false

                let probeNode = WARPRegistrationService.shared.makeNode(
                    from: creds,
                    endpoint: endpoint,
                    port: port,
                    name: "WARP Probe",
                    detourNodeID: selectedHop?.id
                )

                let result = await WARPRegistrationService.shared.testWARPNode(
                    probeNode,
                    allNodes: allNodesSnapshot,
                    settings: settingsSnapshot
                )
                warpTestResult = result
                if result.isSuccess {
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                } else {
                    HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                }
            } catch {
                errorMessage = error.localizedDescription
                HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            }
            isTestingConnection = false
        }
    }

    @MainActor
    private func clearAndDeregisterWARP() {
        focusedField = nil
        guard !isDeregistering else { return }
        isDeregistering = true
        errorMessage = nil
        Task {
            await WARPRegistrationService.shared.clearCredentialsAndDeregister()
            savedCredentials = nil
            licenseKey = ""
            forceNewIdentity = false
            warpTestResult = nil
            isDeregistering = false
            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            subscriptionService.showToast("WARP credentials cleared & device deregistered")
        }
    }

    @MainActor
    private func generateAndAddWARP() {
        focusedField = nil
        guard !isGenerating else { return }
        isGenerating = true
        errorMessage = nil
        let cleanLicense = licenseKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanName = nodeName.trimmingCharacters(in: .whitespacesAndNewlines)
        let endpoint = effectiveEndpointInput
        let selectedHop = chainThroughActiveServer ? detourCandidate : nil
        let destinationSubID = chainThroughActiveServer ? (detourOwnerSubscriptionID ?? targetSubscriptionID) : targetSubscriptionID

        Task {
            do {
                var creds = try await WARPRegistrationService.shared.loadOrRegisterAccount(forceNew: forceNewIdentity)
                if !cleanLicense.isEmpty && cleanLicense != creds.licenseKey {
                    creds = try await WARPRegistrationService.shared.bindLicenseKey(cleanLicense, to: creds)
                }
                savedCredentials = creds

                let defaultName: String = {
                    if !cleanName.isEmpty { return cleanName }
                    let base = creds.isWarpPlus ? "Cloudflare WARP+" : "Cloudflare WARP"
                    if let hop = selectedHop {
                        return "\(base) via \(hop.displayName)"
                    }
                    return base
                }()

                var node = WARPRegistrationService.shared.makeNode(
                    from: creds,
                    endpoint: endpoint,
                    port: selectedPort,
                    name: defaultName,
                    detourNodeID: selectedHop?.id
                )

                if let destID = destinationSubID,
                   let idx = subscriptionService.subscriptions.firstIndex(where: { $0.id == destID })
                {
                    node.subscriptionID = destID
                    subscriptionService.subscriptions[idx].nodes.insert(node, at: 0)
                    subscriptionService.subscriptions[idx].lastUpdated = Date()
                    subscriptionService.selectNode(node)
                    subscriptionService.showToast("Added \"\(node.displayName)\"")
                } else {
                    subscriptionService.addManualNode(node)
                }
                if vpnManager.isConnected {
                    let quota: String? = {
                        guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
                        if info.total > 0 {
                            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
                        }
                        return SubscriptionUserInfo.formatBytes(info.usedBytes)
                    }()
                    await vpnManager.switchNodeOrReload(
                        targetNode: subscriptionService.activeNode ?? node,
                        nodes: subscriptionService.activeNodesForConfig,
                        activeNodeID: subscriptionService.activeNodeID,
                        activeSubscription: subscriptionService.activeSubscription,
                        settings: subscriptionService.settings,
                        commandClient: commandClient,
                        quotaSummary: quota
                    )
                }
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                isGenerating = false
            }
        }
    }
}

private struct AddSubscriptionSheet: View {
    private enum Field: Hashable {
        case name
        case url
    }

    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = ""
    @State private var url = ""
    @State private var isSubmitting = false
    @State private var errorMessage: String?
    @State private var showInsecureHTTPConfirm = false
    @State private var pendingInsecureURL = ""
    @FocusState private var focusedField: Field?

    var body: some View {
        NavigationStack {
            Form {
                Section("Subscription or Universal Link") {
                    TextField("Name (optional)", text: $name)
                        .focused($focusedField, equals: .name)
                    TextField("https://…, xray://, v2box://, happ://, warp://", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .focused($focusedField, equals: .url)
                        .submitLabel(.done)
                        .onSubmit {
                            attemptSubmit()
                        }
                }
                .listRowBackground(XenZTheme.card)

                if SubscriptionService.isCleartextHTTP(url) {
                    Section {
                        Label(
                            "Cleartext http:// link detected — credentials and server lists may be exposed to MITM interception. Use https:// if your provider supports it.",
                            systemImage: "exclamationmark.triangle.fill"
                        )
                        .font(.caption)
                        .foregroundStyle(XenZTheme.amber)
                    }
                    .listRowBackground(XenZTheme.amber.opacity(0.14))
                }

                Section {
                    Text("Supports remote subscriptions, Xray JSON, Happ, V2Box, AJK, Shadowrocket, Hiddify, Clash YAML, WARP, and direct protocol URIs (VLESS + XHTTP/REALITY/Encryption, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, SOCKS, HTTP).")
                        .font(.footnote)
                        .foregroundStyle(XenZTheme.textSecondary)
                }
                .listRowBackground(XenZTheme.card)

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(XenZTheme.rose)
                            .font(.footnote)
                    }
                    .listRowBackground(XenZTheme.card)
                }
            }
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Add Subscription")
            .navigationBarTitleDisplayMode(.inline)
            .onDisappear {
                focusedField = nil
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        focusedField = nil
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isSubmitting {
                        ProgressView()
                    } else {
                        Button("Add") {
                            attemptSubmit()
                        }
                        .disabled(url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
            .alert("Unencrypted HTTP Subscription", isPresented: $showInsecureHTTPConfirm) {
                Button("Cancel", role: .cancel) {}
                Button("Proceed Over HTTP", role: .destructive) {
                    submit(allowInsecureHTTP: true)
                }
            } message: {
                Text("Fetching \"\(pendingInsecureURL)\" over cleartext http:// exposes your subscription URL, server list, and credentials to MITM interception or tampering. Switch to https:// if possible, or tap Proceed Over HTTP to continue anyway.")
            }
        }
    }

    @MainActor
    private func attemptSubmit() {
        focusedField = nil
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isSubmitting else { return }
        if SubscriptionService.isCleartextHTTP(trimmed) {
            pendingInsecureURL = trimmed
            showInsecureHTTPConfirm = true
        } else {
            submit(allowInsecureHTTP: false)
        }
    }

    @MainActor
    private func submit(allowInsecureHTTP: Bool) {
        focusedField = nil
        isSubmitting = true
        errorMessage = nil
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                try await subscriptionService.importUniversalInput(
                    url,
                    customName: cleanName.isEmpty ? nil : cleanName,
                    source: .manualURL,
                    allowInsecureHTTP: allowInsecureHTTP
                )
                dismiss()
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let detectedURL):
                    pendingInsecureURL = detectedURL
                    showInsecureHTTPConfirm = true
                }
                isSubmitting = false
            } catch {
                errorMessage = error.localizedDescription
                isSubmitting = false
            }
        }
    }
}

private struct ManualImportSheet: View {
    private enum Field: Hashable {
        case name
        case text
    }

    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = "Manual Profile"
    @State private var text = ""
    @State private var isSubmitting = false
    @State private var errorMessage: String?
    @State private var showInsecureHTTPConfirm = false
    @State private var pendingInsecureURL = ""
    @FocusState private var focusedField: Field?

    var body: some View {
        NavigationStack {
            Form {
                Section("Profile Name") {
                    TextField("Name", text: $name)
                        .focused($focusedField, equals: .name)
                }
                .listRowBackground(XenZTheme.card)
                Section("Configuration, Universal Link, or URIs") {
                    TextEditor(text: $text)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 180)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .text)
                }
                .listRowBackground(XenZTheme.card)
                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(XenZTheme.rose)
                            .font(.footnote)
                    }
                    .listRowBackground(XenZTheme.card)
                }
            }
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Import Config")
            .navigationBarTitleDisplayMode(.inline)
            .onDisappear {
                focusedField = nil
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        focusedField = nil
                        dismiss()
                    }
                    .disabled(isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isSubmitting {
                        ProgressView()
                    } else {
                        Button("Import") {
                            submit(allowInsecureHTTP: false)
                        }
                        .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
            .alert("Unencrypted HTTP Subscription", isPresented: $showInsecureHTTPConfirm) {
                Button("Cancel", role: .cancel) {}
                Button("Proceed Over HTTP", role: .destructive) {
                    submit(allowInsecureHTTP: true)
                }
            } message: {
                Text("This input points to a cleartext http:// URL (\(pendingInsecureURL)), which is vulnerable to MITM interception. Proceed anyway?")
            }
        }
    }

    @MainActor
    private func submit(allowInsecureHTTP: Bool) {
        focusedField = nil
        isSubmitting = true
        errorMessage = nil
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                try await subscriptionService.importUniversalInput(
                    text,
                    customName: cleanName.isEmpty ? "Manual Profile" : cleanName,
                    source: .manualText,
                    allowInsecureHTTP: allowInsecureHTTP
                )
                dismiss()
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let detectedURL):
                    pendingInsecureURL = detectedURL
                    showInsecureHTTPConfirm = true
                }
                isSubmitting = false
            } catch {
                errorMessage = error.localizedDescription
                isSubmitting = false
            }
        }
    }
}

private struct EditSubscriptionSheet: View {
    private enum Field: Hashable {
        case name
        case url
    }

    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService
    let subscription: SubscriptionProfile

    @State private var name: String = ""
    @State private var url: String = ""
    @State private var intervalHours: Int = 24
    @State private var useRawConfig: Bool = false
    @State private var errorMessage: String?
    @FocusState private var focusedField: Field?

    private var hasRawXrayConfig: Bool {
        guard let raw = subscription.rawXrayConfig else { return false }
        return !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func validatedRemoteURL(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsed = URL(string: trimmed),
              let scheme = parsed.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = parsed.host,
              !host.isEmpty
        else {
            return nil
        }
        return trimmed
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Profile") {
                    TextField("Name", text: $name)
                        .focused($focusedField, equals: .name)
                    if subscription.isRemote {
                        TextField("Subscription URL", text: $url)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                            .focused($focusedField, equals: .url)
                        if SubscriptionService.isCleartextHTTP(url) {
                            Label("Cleartext http:// URL is vulnerable to MITM interception.", systemImage: "exclamationmark.triangle.fill")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.amber)
                        }
                        Stepper("Auto-Update: Every \(intervalHours)h", value: $intervalHours, in: 1...168)
                    }
                    if hasRawXrayConfig {
                        Toggle("Use Raw Xray JSON", isOn: $useRawConfig)
                    }
                }
                .listRowBackground(XenZTheme.card)

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(XenZTheme.rose)
                    }
                    .listRowBackground(XenZTheme.card)
                }
            }
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Edit Subscription")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                name = subscription.name
                url = subscription.url ?? ""
                intervalHours = subscription.autoUpdateIntervalHours ?? 24
                useRawConfig = subscription.useRawConfig
            }
            .onDisappear {
                focusedField = nil
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        focusedField = nil
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        focusedField = nil
                        errorMessage = nil
                        var validURL: String?
                        if subscription.isRemote {
                            guard let checked = validatedRemoteURL(url) else {
                                errorMessage = "Enter a valid http:// or https:// subscription URL."
                                return
                            }
                            validURL = checked
                        }
                        if let idx = subscriptionService.subscriptions.firstIndex(where: { $0.id == subscription.id }) {
                            let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !cleanName.isEmpty {
                                subscriptionService.subscriptions[idx].name = cleanName
                            }
                            if subscription.isRemote, let validURL {
                                subscriptionService.subscriptions[idx].url = validURL
                                subscriptionService.subscriptions[idx].autoUpdateIntervalHours = intervalHours
                            }
                            if hasRawXrayConfig {
                                subscriptionService.subscriptions[idx].useRawConfig = useRawConfig
                            }
                            subscriptionService.save()
                            subscriptionService.showToast("Subscription saved")
                        }
                        dismiss()
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}
