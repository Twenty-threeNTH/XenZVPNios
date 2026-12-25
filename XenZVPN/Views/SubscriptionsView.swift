import SwiftUI
import UIKit
import UniformTypeIdentifiers
import XenZCore

struct SubscriptionsView: View {
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var commandClient: TunnelCommandClient

    @State private var showAddSubscription = false
    @State private var showQRScanner = false
    @State private var showFileImporter = false
    @State private var showManualURI = false
    @State private var showManualNodeEditor = false
    @State private var showWARPGenerator = false
    @State private var editingSubscription: SubscriptionProfile?
    @State private var alertMessage: String?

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
                                editingSubscription = sub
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
                                .tint(XenZTheme.cyan)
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
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Menu {
                        Button {
                            showAddSubscription = true
                        } label: {
                            Label("Add Subscription / Universal Link", systemImage: "link.badge.plus")
                        }
                        Button {
                            showWARPGenerator = true
                        } label: {
                            Label("Generate Cloudflare WARP / WARP+", systemImage: "bolt.shield")
                        }
                        Button {
                            showManualNodeEditor = true
                        } label: {
                            Label("Create Server Manually", systemImage: "server.rack")
                        }
                        Button {
                            importFromClipboard()
                        } label: {
                            Label("Import from Clipboard", systemImage: "doc.on.clipboard")
                        }
                        Button {
                            showQRScanner = true
                        } label: {
                            Label("Scan QR / Pick QR Photo", systemImage: "qrcode.viewfinder")
                        }
                        Button {
                            showFileImporter = true
                        } label: {
                            Label("Import Config File", systemImage: "folder.badge.plus")
                        }
                        Button {
                            showManualURI = true
                        } label: {
                            Label("Paste Node URI / Text", systemImage: "square.and.pencil")
                        }
                    } label: {
                        Image(systemName: "plus.circle.fill")
                            .font(.title3)
                            .foregroundStyle(XenZTheme.cyan)
                    }
                }
            }
            .sheet(isPresented: $showAddSubscription) {
                AddSubscriptionSheet()
            }
            .sheet(isPresented: $showWARPGenerator) {
                WARPGeneratorSheet(targetSubscriptionID: nil)
            }
            .sheet(isPresented: $showManualNodeEditor) {
                NodeEditorSheet()
            }
            .sheet(item: $editingSubscription) { sub in
                EditSubscriptionSheet(subscription: sub)
            }
            .sheet(isPresented: $showManualURI) {
                ManualImportSheet()
            }
            .sheet(isPresented: $showQRScanner) {
                QRScannerSheet { code in
                    handleScannedCode(code)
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
                            alertMessage = error.localizedDescription
                        }
                    }
                case .failure(let error):
                    alertMessage = error.localizedDescription
                }
            }
            .alert("Import Error", isPresented: Binding(
                get: { alertMessage != nil },
                set: { if !$0 { alertMessage = nil } }
            )) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(alertMessage ?? "")
            }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 14) {
            Image(systemName: "rectangle.stack.badge.plus")
                .font(.system(size: 48))
                .foregroundStyle(XenZTheme.cyan)
                .padding(.top, 40)
            Text("No Subscriptions Yet")
                .font(.headline)
                .foregroundStyle(.white)
            Text("Import any subscription URL, Happ / V2Box / AJK / Shadowrocket link, scan or upload a QR code, or generate a free Cloudflare WARP profile.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 16)
            HStack(spacing: 12) {
                Button {
                    showAddSubscription = true
                } label: {
                    Label("Add Link", systemImage: "plus")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 18)
                        .padding(.vertical, 10)
                        .background(XenZTheme.cyan, in: Capsule())
                }
                Button {
                    showWARPGenerator = true
                } label: {
                    Label("WARP", systemImage: "bolt.shield")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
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
                    .foregroundStyle(.white)
                if subscriptionService.activeSubscriptionID == sub.id {
                    Text("ACTIVE")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(XenZTheme.cyan, in: Capsule())
                }
                if sub.useRawConfig, let raw = sub.rawXrayConfig, !raw.isEmpty {
                    Text("RAW XRAY")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(.black)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(XenZTheme.amber, in: Capsule())
                }
                Spacer()
                Text("\(sub.nodes.count) nodes")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            if let userInfo = sub.userInfo {
                if let progress = userInfo.usageProgress {
                    ProgressView(value: progress)
                        .tint(progress > 0.9 ? XenZTheme.rose : XenZTheme.cyan)
                }
                HStack {
                    Text(SubscriptionUserInfo.formatBytes(userInfo.usedBytes))
                    if userInfo.total > 0 {
                        Text("/ \(SubscriptionUserInfo.formatBytes(userInfo.total))")
                    }
                    Spacer()
                    if let days = userInfo.daysRemaining {
                        Text(userInfo.isExpired ? "Expired" : "Expires in \(days)d")
                            .foregroundStyle(userInfo.isExpired ? XenZTheme.rose : .secondary)
                    }
                }
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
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
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
    }

    @MainActor
    private func importFromClipboard() {
        guard let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty
        else {
            alertMessage = "Clipboard is empty."
            return
        }
        Task {
            do {
                try await subscriptionService.importUniversalInput(text, customName: nil, source: .clipboard)
            } catch {
                alertMessage = error.localizedDescription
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
            } catch {
                alertMessage = error.localizedDescription
            }
        }
    }
}

struct WARPGeneratorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    let targetSubscriptionID: UUID?

    @State private var savedCredentials: WARPCredentials?
    @State private var nodeName = ""
    @State private var licenseKey = ""
    @State private var selectedEndpointHost = WARPRegistrationService.defaultEndpointHost
    @State private var selectedPort = WARPRegistrationService.defaultEndpointPort
    @State private var forceNewIdentity = false
    @State private var chainThroughActiveServer = false
    @State private var isGenerating = false
    @State private var errorMessage: String?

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
                                .foregroundStyle(.black)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(creds.isWarpPlus ? XenZTheme.amber : XenZTheme.cyan, in: Capsule())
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
                                .foregroundStyle(XenZTheme.cyan)
                            Text("Generates a Curve25519 keypair on-device, registers with Cloudflare, extracts the 3-byte reserved header, and stores credentials securely in Keychain.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                } header: {
                    Text("Cloudflare WARP Identity")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Picker("Clean Endpoint", selection: $selectedEndpointHost) {
                        ForEach(WARPRegistrationService.endpointPresets) { preset in
                            Text(preset.label).tag(preset.host)
                        }
                    }

                    Picker("UDP Port", selection: $selectedPort) {
                        ForEach(WARPRegistrationService.supportedPorts, id: \.self) { port in
                            Text("\(port)").tag(port)
                        }
                    }
                    .pickerStyle(.segmented)

                    TextField("Server Name (optional)", text: $nodeName)
                } header: {
                    Text("Endpoint & Port")
                } footer: {
                    Text("MTU is automatically set to 1280 for WireGuard/WARP encapsulation safety. Try ports 500, 1701, or 4500 if UDP 2408 is throttled.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    TextField("WARP+ License Key (optional)", text: $licenseKey)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.subheadline.monospaced())
                } header: {
                    Text("WARP+ License Upgrade")
                } footer: {
                    Text("Leave blank for free WARP, or paste an existing Cloudflare WARP+ license key to bind it to this device.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Toggle("Chain through Active Server (detour)", isOn: $chainThroughActiveServer)
                        .disabled(detourCandidate == nil)
                    if let hop = detourCandidate {
                        HStack {
                            Text("Entry Hop")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text("\(hop.name) (\(hop.protocol.shortTag))")
                                .font(.caption.monospaced())
                                .foregroundStyle(chainThroughActiveServer ? XenZTheme.cyan : .secondary)
                                .lineLimit(1)
                        }
                    } else {
                        Text("Import or select another server first to chain WARP over a proxy hop.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                } header: {
                    Text("Multi-Hop Proxy Chaining")
                } footer: {
                    Text("Routes WARP through your active server so traffic exits with a clean Cloudflare IP (helpful for reducing CAPTCHAs and IP blocks).")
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
                                    .tint(.black)
                                Text("Registering WARP…")
                                    .font(.headline)
                                    .foregroundStyle(.black)
                            } else {
                                let isPlus = !licenseKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || (savedCredentials?.isWarpPlus == true && !forceNewIdentity)
                                Label(isPlus ? "Generate & Add WARP+ Server" : "Generate & Add WARP Server", systemImage: "bolt.shield.fill")
                                    .font(.headline)
                                    .foregroundStyle(.black)
                            }
                            Spacer()
                        }
                        .padding(.vertical, 6)
                    }
                    .listRowBackground(XenZTheme.cyan)
                    .disabled(isGenerating)

                    if savedCredentials != nil {
                        Button(role: .destructive) {
                            WARPRegistrationService.shared.clearCredentials()
                            savedCredentials = nil
                            licenseKey = ""
                            forceNewIdentity = false
                        } label: {
                            Label("Clear Saved WARP Credentials", systemImage: "trash")
                        }
                        .listRowBackground(XenZTheme.card)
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
            .background(XenZTheme.background)
            .navigationTitle("Cloudflare WARP")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                savedCredentials = WARPRegistrationService.shared.loadSavedCredentials()
                if let existingKey = savedCredentials?.licenseKey, licenseKey.isEmpty {
                    licenseKey = existingKey
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .disabled(isGenerating)
                }
            }
        }
    }

    private func infoRow(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(.white)
                .lineLimit(1)
        }
    }

    @MainActor
    private func generateAndAddWARP() {
        guard !isGenerating else { return }
        isGenerating = true
        errorMessage = nil
        let cleanLicense = licenseKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanName = nodeName.trimmingCharacters(in: .whitespacesAndNewlines)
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
                        return "\(base) via \(hop.name)"
                    }
                    return base
                }()

                var node = WARPRegistrationService.shared.makeNode(
                    from: creds,
                    endpoint: selectedEndpointHost,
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
                    subscriptionService.showToast("Added \"\(node.name)\"")
                } else {
                    subscriptionService.addManualNode(node)
                }
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                isGenerating = false
            }
        }
    }
}

private struct AddSubscriptionSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = ""
    @State private var url = ""
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Subscription or Universal Link") {
                    TextField("Name (optional)", text: $name)
                    TextField("https://…, xray://, v2box://, happ://, warp://", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Text("Supports remote subscriptions, Xray JSON, Happ, V2Box, AJK, Shadowrocket, Hiddify, Clash YAML, WARP, and direct protocol URIs (VLESS + XHTTP/REALITY/Encryption, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, SOCKS, HTTP).")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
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
            .background(XenZTheme.background)
            .navigationTitle("Add Subscription")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isSubmitting {
                        ProgressView()
                    } else {
                        Button("Add") {
                            submit()
                        }
                        .disabled(url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
        }
    }

    @MainActor
    private func submit() {
        isSubmitting = true
        errorMessage = nil
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                try await subscriptionService.importUniversalInput(
                    url,
                    customName: cleanName.isEmpty ? nil : cleanName,
                    source: .manualURL
                )
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                isSubmitting = false
            }
        }
    }
}

private struct ManualImportSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = "Manual Profile"
    @State private var text = ""
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Profile Name") {
                    TextField("Name", text: $name)
                }
                .listRowBackground(XenZTheme.card)
                Section("Configuration, Universal Link, or URIs") {
                    TextEditor(text: $text)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 180)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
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
            .background(XenZTheme.background)
            .navigationTitle("Import Config")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .disabled(isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isSubmitting {
                        ProgressView()
                    } else {
                        Button("Import") {
                            submit()
                        }
                        .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
        }
    }

    @MainActor
    private func submit() {
        isSubmitting = true
        errorMessage = nil
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                try await subscriptionService.importUniversalInput(
                    text,
                    customName: cleanName.isEmpty ? "Manual Profile" : cleanName,
                    source: .manualText
                )
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                isSubmitting = false
            }
        }
    }
}

private struct EditSubscriptionSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService
    let subscription: SubscriptionProfile

    @State private var name: String = ""
    @State private var url: String = ""
    @State private var intervalHours: Int = 24
    @State private var useRawConfig: Bool = false
    @State private var errorMessage: String?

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
                    if subscription.isRemote {
                        TextField("Subscription URL", text: $url)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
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
            .background(XenZTheme.background)
            .navigationTitle("Edit Subscription")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                name = subscription.name
                url = subscription.url ?? ""
                intervalHours = subscription.autoUpdateIntervalHours ?? 24
                useRawConfig = subscription.useRawConfig
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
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

