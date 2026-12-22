import SwiftUI
import UIKit
import UniformTypeIdentifiers
import XenZCore

struct SubscriptionsView: View {
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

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
                                await subscriptionService.testLatency()
                                subscriptionService.selectFastestNode()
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
                ManualNodeEditorSheet()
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

    private func importFromClipboard() {
        guard let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty
        else {
            alertMessage = "Clipboard is empty."
            return
        }
        if text.lowercased().hasPrefix("http://") || text.lowercased().hasPrefix("https://") {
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
        if trimmed.lowercased().hasPrefix("http://") || trimmed.lowercased().hasPrefix("https://") {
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

                Section {
                    Text("Supports Base64 URI lists, plain URIs (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard), Clash/Mihomo YAML, and sing-box JSON.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(XenZTheme.rose)
                            .font(.footnote)
                    }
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
                Section("Configuration / URIs") {
                    TextEditor(text: $text)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 180)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(XenZTheme.rose)
                            .font(.footnote)
                    }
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
                        if let idx = subscriptionService.subscriptions.firstIndex(where: { $0.id == subscription.id }) {
                            let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                            if !cleanName.isEmpty {
                                subscriptionService.subscriptions[idx].name = cleanName
                            }
                            if subscription.isRemote {
                                let cleanURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
                                if !cleanURL.isEmpty {
                                    subscriptionService.subscriptions[idx].url = cleanURL
                                }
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

private struct ManualNodeEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = ""
    @State private var selectedProtocol: VPNProtocol = .vless
    @State private var server = ""
    @State private var portText = "443"

    // Credentials
    @State private var uuid = ""
    @State private var password = ""
    @State private var flow = ""
    @State private var method = "aes-256-gcm"
    @State private var obfsPassword = ""

    // TLS / Reality
    @State private var tlsEnabled = true
    @State private var sni = ""
    @State private var insecure = false
    @State private var fingerprint = "chrome"
    @State private var realityPublicKey = ""
    @State private var realityShortId = ""

    // Transport
    @State private var transportType: VPNTransportType = .tcp
    @State private var transportPath = "/"
    @State private var transportHost = ""
    @State private var grpcServiceName = ""

    // WireGuard
    @State private var wgPrivateKey = ""
    @State private var wgPublicKey = ""
    @State private var wgPSK = ""
    @State private var wgAddress = "10.0.0.2/32"
    @State private var wgMTU = "1420"

    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Server") {
                    TextField("Name (e.g. Singapore 01)", text: $name)
                    Picker("Protocol", selection: $selectedProtocol) {
                        ForEach(VPNProtocol.allCases) { proto in
                            Text(proto.displayName).tag(proto)
                        }
                    }
                    TextField("Server Host / IP", text: $server)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Port", text: $portText)
                        .keyboardType(.numberPad)
                }
                .listRowBackground(XenZTheme.card)

                if selectedProtocol == .wireguard {
                    Section("WireGuard Keys") {
                        TextField("Private Key", text: $wgPrivateKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Peer Public Key", text: $wgPublicKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Pre-Shared Key (optional)", text: $wgPSK)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Local Address (10.0.0.2/32)", text: $wgAddress)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("MTU (1420)", text: $wgMTU)
                            .keyboardType(.numberPad)
                    }
                    .listRowBackground(XenZTheme.card)
                } else {
                    Section("Authentication") {
                        if selectedProtocol == .vless || selectedProtocol == .vmess {
                            TextField("UUID", text: $uuid)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .font(.subheadline.monospaced())
                        }
                        if selectedProtocol == .vless {
                            TextField("Flow (optional, e.g. xtls-rprx-vision)", text: $flow)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                        if selectedProtocol == .trojan || selectedProtocol == .shadowsocks || selectedProtocol == .hysteria2 {
                            TextField("Password", text: $password)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                        if selectedProtocol == .shadowsocks {
                            TextField("Cipher Method (aes-256-gcm)", text: $method)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                        if selectedProtocol == .hysteria2 {
                            TextField("Salamander Obfs Password (optional)", text: $obfsPassword)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                    }
                    .listRowBackground(XenZTheme.card)

                    if selectedProtocol != .shadowsocks {
                        Section("TLS / Reality") {
                            Toggle("Enable TLS", isOn: $tlsEnabled)
                            if tlsEnabled || selectedProtocol == .trojan || selectedProtocol == .hysteria2 {
                                TextField("SNI (defaults to server)", text: $sni)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                Toggle("Allow Insecure Certificate", isOn: $insecure)
                                if selectedProtocol == .vless {
                                    TextField("uTLS Fingerprint (chrome)", text: $fingerprint)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                    TextField("Reality Public Key (optional)", text: $realityPublicKey)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                    TextField("Reality Short ID (optional)", text: $realityShortId)
                                        .textInputAutocapitalization(.never)
                                        .autocorrectionDisabled()
                                }
                            }
                        }
                        .listRowBackground(XenZTheme.card)
                    }

                    if selectedProtocol == .vless || selectedProtocol == .vmess || selectedProtocol == .trojan {
                        Section("Transport") {
                            Picker("Type", selection: $transportType) {
                                ForEach(VPNTransportType.allCases, id: \.self) { t in
                                    Text(t.rawValue.uppercased()).tag(t)
                                }
                            }
                            if transportType == .ws || transportType == .http || transportType == .httpupgrade {
                                TextField("Path (/)", text: $transportPath)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                TextField("Host Header (optional)", text: $transportHost)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            } else if transportType == .grpc {
                                TextField("gRPC Service Name", text: $grpcServiceName)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            }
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
            .navigationTitle("New Server")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        saveNode()
                    }
                }
            }
        }
    }

    private func saveNode() {
        let host = server.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else {
            errorMessage = "Enter a server host or IP address."
            return
        }
        guard let port = Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)), (1...65535).contains(port) else {
            errorMessage = "Enter a valid port between 1 and 65535."
            return
        }

        let displayName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "\(selectedProtocol.displayName) \(host)"
            : name.trimmingCharacters(in: .whitespacesAndNewlines)

        let transport: VPNTransportConfig? = transportType == .tcp ? nil : VPNTransportConfig(
            type: transportType,
            path: transportType == .grpc ? nil : (transportPath.isEmpty ? "/" : transportPath),
            host: transportHost.isEmpty ? nil : transportHost,
            serviceName: transportType == .grpc ? grpcServiceName : nil
        )

        let tls: VPNTLSConfig?
        if selectedProtocol == .shadowsocks || selectedProtocol == .wireguard {
            tls = nil
        } else if tlsEnabled || selectedProtocol == .trojan || selectedProtocol == .hysteria2 {
            tls = VPNTLSConfig(
                enabled: true,
                serverName: !sni.isEmpty ? sni : (!transportHost.isEmpty ? transportHost : host),
                insecure: insecure,
                fingerprint: fingerprint.isEmpty ? nil : fingerprint,
                realityPublicKey: realityPublicKey.isEmpty ? nil : realityPublicKey,
                realityShortId: realityShortId.isEmpty ? nil : realityShortId
            )
        } else {
            tls = nil
        }

        switch selectedProtocol {
        case .vless, .vmess:
            if uuid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { errorMessage = "Enter the UUID."; return }
        case .trojan, .shadowsocks, .hysteria2:
            if password.isEmpty { errorMessage = "Enter the password."; return }
        case .wireguard:
            if wgPrivateKey.isEmpty || wgPublicKey.isEmpty { errorMessage = "Enter the private key and peer public key."; return }
        }

        let addrs = wgAddress.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        let node = VPNNode(
            name: displayName,
            protocol: selectedProtocol,
            server: host,
            port: port,
            uuid: (selectedProtocol == .vless || selectedProtocol == .vmess) ? uuid.trimmingCharacters(in: .whitespacesAndNewlines) : nil,
            flow: (selectedProtocol == .vless && !flow.isEmpty && tls != nil && transportType == .tcp) ? flow.trimmingCharacters(in: .whitespacesAndNewlines) : nil,
            security: selectedProtocol == .vmess ? "auto" : nil,
            alterId: selectedProtocol == .vmess ? 0 : nil,
            password: (selectedProtocol == .trojan || selectedProtocol == .shadowsocks || selectedProtocol == .hysteria2) ? password : nil,
            method: selectedProtocol == .shadowsocks ? (method.isEmpty ? "aes-256-gcm" : method) : nil,
            obfsType: (selectedProtocol == .hysteria2 && !obfsPassword.isEmpty) ? "salamander" : nil,
            obfsPassword: (selectedProtocol == .hysteria2 && !obfsPassword.isEmpty) ? obfsPassword : nil,
            privateKey: selectedProtocol == .wireguard ? wgPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines) : nil,
            publicKey: selectedProtocol == .wireguard ? wgPublicKey.trimmingCharacters(in: .whitespacesAndNewlines) : nil,
            preSharedKey: (selectedProtocol == .wireguard && !wgPSK.isEmpty) ? wgPSK.trimmingCharacters(in: .whitespacesAndNewlines) : nil,
            localAddresses: selectedProtocol == .wireguard ? (addrs.isEmpty ? ["10.0.0.2/32"] : addrs) : nil,
            mtu: selectedProtocol == .wireguard ? (Int(wgMTU) ?? 1420) : nil,
            transport: transport,
            tls: tls
        )

        subscriptionService.addManualNode(node)
        dismiss()
    }
}
