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
                            Label("Add Subscription URL", systemImage: "link.badge.plus")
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
                            Label("Scan QR Code", systemImage: "qrcode.viewfinder")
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
            Text("Add a remote subscription URL (Base64 URI list, Clash YAML, or sing-box JSON), scan a QR code, or paste a config.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 16)
            Button {
                showAddSubscription = true
            } label: {
                Label("Add Subscription URL", systemImage: "plus")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.black)
                    .padding(.horizontal, 20)
                    .padding(.vertical, 10)
                    .background(XenZTheme.cyan, in: Capsule())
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

    private func isRemoteSubscriptionURL(_ text: String) -> Bool {
        let lower = text.lowercased()
        guard lower.hasPrefix("http://") || lower.hasPrefix("https://") else { return false }
        return URLComponents(string: text)?.user?.isEmpty ?? true
    }

    private func importFromClipboard() {
        guard let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty
        else {
            alertMessage = "Clipboard is empty."
            return
        }
        if isRemoteSubscriptionURL(text) {
            Task {
                do {
                    try await subscriptionService.addRemoteSubscription(urlString: text, customName: nil)
                } catch {
                    alertMessage = error.localizedDescription
                }
            }
        } else {
            do {
                try subscriptionService.importPayload(text, name: "Clipboard Import")
            } catch {
                alertMessage = error.localizedDescription
            }
        }
    }

    private func handleScannedCode(_ code: String) {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        if isRemoteSubscriptionURL(trimmed) {
            Task {
                do {
                    try await subscriptionService.addRemoteSubscription(urlString: trimmed, customName: nil)
                } catch {
                    alertMessage = error.localizedDescription
                }
            }
        } else {
            do {
                try subscriptionService.importPayload(trimmed, name: "QR Import")
            } catch {
                alertMessage = error.localizedDescription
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
                Section("Subscription Details") {
                    TextField("Name (optional)", text: $name)
                    TextField("https://example.com/sub", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Text("Supports Base64 URI lists, plain URIs (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS, ShadowTLS, WireGuard, SOCKS5, HTTP), Clash/Mihomo YAML, and sing-box JSON.")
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

    private func submit() {
        isSubmitting = true
        errorMessage = nil
        Task {
            do {
                try await subscriptionService.addRemoteSubscription(
                    urlString: url,
                    customName: name.isEmpty ? nil : name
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
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Profile Name") {
                    TextField("Name", text: $name)
                }
                .listRowBackground(XenZTheme.card)
                Section("Configuration / URIs") {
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
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Import") {
                        do {
                            try subscriptionService.importPayload(text, name: name.isEmpty ? "Manual Profile" : name)
                            dismiss()
                        } catch {
                            errorMessage = error.localizedDescription
                        }
                    }
                    .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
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
    @State private var errorMessage: String?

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

