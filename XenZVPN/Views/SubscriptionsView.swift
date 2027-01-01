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
    case rawConfigEditor

    var id: String {
        switch self {
        case .addSubscription: return "addSubscription"
        case .warpGenerator: return "warpGenerator"
        case .manualNodeEditor: return "manualNodeEditor"
        case .editSubscription(let sub): return "edit-\(sub.id.uuidString)"
        case .manualURI: return "manualURI"
        case .qrScanner: return "qrScanner"
        case .rawConfigEditor: return "rawConfigEditor"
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
    @State private var inlineErrorMessage: String?
    @State private var isImportingClipboard = false

    var body: some View {
        NavigationStack {
            List {
                if isImportingClipboard {
                    Section {
                        HStack(spacing: 10) {
                            ProgressView()
                            Text("Importing from clipboard…")
                                .font(.subheadline)
                                .foregroundStyle(XenZTheme.textPrimary)
                        }
                        .padding(.vertical, 2)
                    }
                    .listRowBackground(XenZTheme.card)
                }

                if let inlineErrorMessage {
                    Section {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(XenZTheme.rose)
                            Text(inlineErrorMessage)
                                .font(.footnote)
                                .foregroundStyle(XenZTheme.rose)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 4)
                            Button {
                                self.inlineErrorMessage = nil
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(XenZTheme.textSecondary)
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("Dismiss Error")
                        }
                        .padding(.vertical, 2)
                    }
                    .listRowBackground(XenZTheme.rose.opacity(0.12))
                }

                Section("Pro Config & Security") {
                    HStack(spacing: 10) {
                        Button {
                            activeSheet = .rawConfigEditor
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "curlybraces.square.fill")
                                    .font(.title3)
                                    .foregroundStyle(accent)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Raw JSON Editor")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(XenZTheme.textPrimary)
                                    Text("Xray / sing-box")
                                        .font(.caption2)
                                        .foregroundStyle(XenZTheme.textSecondary)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 12)
                            .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
                            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 12))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.cardBorder, lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Open Raw JSON Config Editor")

                        NavigationLink {
                            NodeSecurityScannerView()
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "shield.lefthalf.filled")
                                    .font(.title3)
                                    .foregroundStyle(XenZTheme.emerald)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Security Scanner")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(XenZTheme.textPrimary)
                                    Text("Audit all nodes")
                                        .font(.caption2)
                                        .foregroundStyle(XenZTheme.textSecondary)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 12)
                            .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
                            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 12))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.cardBorder, lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Open Node Security Scanner")
                    }
                    .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
                }
                .listRowBackground(Color.clear)

                if subscriptionService.subscriptions.isEmpty {
                    emptyState
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                } else {
                    Section("Profiles (\(subscriptionService.subscriptions.count))") {
                        ForEach(subscriptionService.subscriptions) { sub in
                            NavigationLink {
                                NodeListView(subscriptionID: sub.id)
                            } label: {
                                subscriptionRow(sub)
                            }
                            .listRowBackground(XenZTheme.card)
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    deleteSubscription(sub)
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
                    HStack(spacing: 10) {
                        PasteButton(payloadType: PasteableClipboardText.self) { items in
                            let text = items.map(\.text).joined(separator: "\n")
                            Task { @MainActor in
                                importPastedText(text)
                            }
                        }
                        .labelStyle(.iconOnly)
                        .buttonBorderShape(.capsule)
                        .tint(accent)
                        .disabled(isImportingClipboard)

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
                            Button {
                                activeSheet = .rawConfigEditor
                            } label: {
                                Label("Raw JSON Config Editor", systemImage: "curlybraces.square")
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
                            if !subscriptionService.allNodes.isEmpty {
                                Divider()
                                Button {
                                    let removed = subscriptionService.deduplicateAcrossSubscriptions()
                                    if removed == 0 {
                                        subscriptionService.showToast("No duplicate nodes found across profiles")
                                    }
                                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                                } label: {
                                    Label("Deduplicate Across Profiles", systemImage: "rectangle.stack.badge.minus")
                                }
                            }
                        } label: {
                            Image(systemName: "plus.circle.fill")
                                .font(.title3)
                                .foregroundStyle(accent)
                        }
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
                case .rawConfigEditor:
                    RawConfigEditorSheet()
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
                        } catch let secErr as SubscriptionSecurityError {
                            switch secErr {
                            case .insecureCleartextHTTP(let detectedURL):
                                presentAlert(.insecureHTTP(raw: detectedURL, source: .file, url: detectedURL))
                            }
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
                        Task { @MainActor in
                            inlineErrorMessage = nil
                            do {
                                try await subscriptionService.importUniversalInput(
                                    UniversalLinkResolver.sanitizeInput(raw),
                                    customName: nil,
                                    source: source,
                                    allowInsecureHTTP: true,
                                    suppressErrorToast: true
                                )
                            } catch {
                                inlineErrorMessage = error.localizedDescription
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
            HStack(spacing: 10) {
                Button {
                    activeSheet = .addSubscription
                } label: {
                    Label("Add Link", systemImage: "plus")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .background(accent, in: Capsule())
                }
                PasteButton(payloadType: PasteableClipboardText.self) { items in
                    let text = items.map(\.text).joined(separator: "\n")
                    Task { @MainActor in
                        importPastedText(text)
                    }
                }
                .labelStyle(.titleAndIcon)
                .buttonBorderShape(.capsule)
                .tint(accent)
                .disabled(isImportingClipboard)
                Button {
                    activeSheet = .warpGenerator
                } label: {
                    Label("WARP", systemImage: "bolt.shield")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                        .padding(.horizontal, 14)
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
        let redact = subscriptionService.settings.screenshotRedactionEnabled
        let xrayCount = sub.nodes.filter {
            $0.resolvedCore(
                preference: subscriptionService.settings.coreEnginePreference,
                antiDPI: subscriptionService.settings.antiDPI,
                gamingMode: subscriptionService.settings.gamingModeEnabled
            ) == .xray
        }.count
        let singBoxCount = max(0, sub.nodes.count - xrayCount)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Text(sub.name)
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                    .lineLimit(1)
                if subscriptionService.activeSubscriptionID == sub.id {
                    Text("ACTIVE")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(accent, in: Capsule())
                }
                if sub.useRawConfig, let raw = sub.rawXrayConfig, !raw.isEmpty {
                    Text("RAW")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(XenZTheme.amber, in: Capsule())
                }
                Spacer(minLength: 6)
                Text("\(sub.nodes.count) nodes")
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            if !sub.nodes.isEmpty {
                HStack(spacing: 6) {
                    if xrayCount > 0 {
                        coreCountChip(label: "XRAY", count: xrayCount, color: accent)
                    }
                    if singBoxCount > 0 {
                        coreCountChip(label: "SING-BOX", count: singBoxCount, color: XenZTheme.violet)
                    }
                    Spacer()
                    if let userInfo = sub.userInfo, let days = userInfo.daysRemaining {
                        let expColor: Color = userInfo.isExpired ? XenZTheme.rose : (days <= 7 ? XenZTheme.amber : XenZTheme.textSecondary)
                        Text(userInfo.isExpired ? "Expired" : "Expires in \(days)d")
                            .font(.caption2.weight(.semibold).monospacedDigit())
                            .foregroundStyle(expColor)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(expColor.opacity(0.14), in: Capsule())
                    }
                }
            }

            if let userInfo = sub.userInfo {
                if let progress = userInfo.usageProgress {
                    gradientQuotaBar(progress: progress)
                }
                HStack(spacing: 6) {
                    Text(SubscriptionUserInfo.formatBytes(userInfo.usedBytes))
                        .fontWeight(.semibold)
                        .foregroundStyle(XenZTheme.textPrimary)
                    if userInfo.total > 0 {
                        Text("/ \(SubscriptionUserInfo.formatBytes(userInfo.total))")
                            .foregroundStyle(XenZTheme.textSecondary)
                        Spacer()
                        let pct = Int((min(max(userInfo.usageProgress ?? 0, 0), 1) * 100).rounded())
                        let remaining = max(Int64(0), userInfo.total - userInfo.usedBytes)
                        Text("\(SubscriptionUserInfo.formatBytes(remaining)) left • \(pct)%")
                            .foregroundStyle((userInfo.usageProgress ?? 0) > 0.9 ? XenZTheme.rose : XenZTheme.textSecondary)
                    } else {
                        Spacer()
                    }
                }
                .font(.caption2.monospacedDigit())
            }

            HStack(spacing: 6) {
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
                        .blur(radius: redact ? 5 : 0)
                }
            }
            .font(.caption2)
            .foregroundStyle(XenZTheme.textSecondary)
        }
        .padding(.vertical, 6)
    }

    private func coreCountChip(label: String, count: Int, color: Color) -> some View {
        HStack(spacing: 3) {
            Text(label)
            Text("\(count)")
                .monospacedDigit()
        }
        .font(.system(size: 9, weight: .bold))
        .foregroundStyle(color)
        .padding(.horizontal, 6)
        .padding(.vertical, 2)
        .background(color.opacity(0.14), in: Capsule())
    }

    private func gradientQuotaBar(progress: Double) -> some View {
        let clamped = min(max(progress, 0), 1)
        let colors: [Color] = {
            if clamped > 0.9 {
                return [XenZTheme.amber, XenZTheme.rose]
            }
            if clamped > 0.7 {
                return [accent, XenZTheme.amber]
            }
            return [accent, XenZTheme.emerald]
        }()

        return GeometryReader { geo in
            ZStack(alignment: .leading) {
                Capsule()
                    .fill(XenZTheme.surfaceInset)
                Capsule()
                    .fill(
                        LinearGradient(
                            colors: colors,
                            startPoint: .leading,
                            endPoint: .trailing
                        )
                    )
                    .frame(width: max(clamped > 0 ? 8 : 0, geo.size.width * clamped))
            }
        }
        .frame(height: 8)
        .overlay(Capsule().stroke(XenZTheme.cardBorder.opacity(0.6), lineWidth: 0.5))
        .accessibilityLabel("Subscription quota usage")
        .accessibilityValue("\(Int((clamped * 100).rounded())) percent used")
    }

    @MainActor
    private func deleteSubscription(_ sub: SubscriptionProfile) {
        let removedNodeIDs = Set(sub.nodes.map(\.id))
        let isRunningOnDeleted = (vpnManager.isConnected || vpnManager.isTransitioning) && (
            subscriptionService.activeSubscriptionID == sub.id ||
            subscriptionService.activeSubscription?.id == sub.id ||
            vpnManager.loadedSubscriptionID == sub.id ||
            subscriptionService.activeNodeID.map { removedNodeIDs.contains($0) } == true ||
            vpnManager.loadedActiveNodeID.map { removedNodeIDs.contains($0) } == true
        )
        vpnManager.clearQuarantine(for: removedNodeIDs)
        subscriptionService.deleteSubscription(sub.id)
        if isRunningOnDeleted || (subscriptionService.allNodes.isEmpty && (vpnManager.isConnected || vpnManager.isTransitioning)) {
            vpnManager.disconnect()
        }
        let hasNodes = !subscriptionService.activeNodesForConfig.isEmpty
        let serverName: String = {
            guard hasNodes else { return "No Server Selected" }
            if subscriptionService.settings.autoSelectFastest {
                return "Auto (Fastest)"
            }
            return subscriptionService.activeNode?.displayName ?? "No Server Selected"
        }()
        let protocolTag: String = {
            guard hasNodes else { return "" }
            if subscriptionService.settings.autoSelectFastest {
                return "AUTO"
            }
            return subscriptionService.activeNode?.protocol.shortTag ?? ""
        }()
        let quota: String? = {
            guard hasNodes else { return nil }
            if !subscriptionService.settings.autoSelectFastest && subscriptionService.activeNode == nil {
                return nil
            }
            guard let info = subscriptionService.activeSubscription?.userInfo else { return nil }
            if info.total > 0 {
                return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
            }
            return SubscriptionUserInfo.formatBytes(info.usedBytes)
        }()
        vpnManager.syncWidgetStatus(
            activeServerName: serverName,
            activeProtocol: protocolTag,
            routingMode: subscriptionService.settings.routingMode,
            quotaSummary: quota,
            appearanceMode: subscriptionService.settings.appearanceMode,
            accentTheme: subscriptionService.settings.accentTheme,
            preserveExistingQuota: false
        )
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
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else {
            inlineErrorMessage = String(localized: "Clipboard is empty or contains no valid link or config.")
            return
        }
        inlineErrorMessage = nil
        isImportingClipboard = true
        Task { @MainActor in
            defer { isImportingClipboard = false }
            do {
                try await subscriptionService.importUniversalInput(
                    sanitized,
                    customName: nil,
                    source: .clipboard,
                    allowInsecureHTTP: false,
                    suppressErrorToast: true
                )
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let url):
                    presentAlert(.insecureHTTP(raw: sanitized, source: .clipboard, url: url))
                }
            } catch {
                inlineErrorMessage = error.localizedDescription
            }
        }
    }

    @MainActor
    private func handleScannedCode(_ code: String) {
        let sanitized = UniversalLinkResolver.sanitizeInput(code)
        guard !sanitized.isEmpty else { return }
        inlineErrorMessage = nil
        Task { @MainActor in
            do {
                try await subscriptionService.importUniversalInput(
                    sanitized,
                    customName: nil,
                    source: .qrCode,
                    allowInsecureHTTP: false,
                    suppressErrorToast: true
                )
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let url):
                    presentAlert(.insecureHTTP(raw: sanitized, source: .qrCode, url: url))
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
    @Environment(\.scenePhase) private var scenePhase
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
    @State private var isAutoScanningEndpoint = false
    @State private var isDeregistering = false
    @State private var warpTestResult: WARPTestResult?
    @State private var fallbackNote: String?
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
                        if let v4 = creds.ipv4Address {
                            infoRow("IPv4 Address", v4)
                        }
                        if let v6 = creds.ipv6Address {
                            infoRow("IPv6 Address", v6)
                        }
                        if creds.ipv4Address == nil && creds.ipv6Address == nil,
                           let ip = creds.localAddresses.first
                        {
                            infoRow("Local Address", ip)
                        }
                        if let cid = creds.clientID, !cid.isEmpty {
                            infoRow("Client ID", cid)
                        }
                        if creds.hasValidReserved {
                            infoRow("Reserved", creds.reserved.map(String.init).joined(separator: ","))
                        } else {
                            HStack(alignment: .top, spacing: 10) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(XenZTheme.rose)
                                Text("Missing 3-byte reserved header (client_id). Re-registration is required for Cloudflare WARP handshakes.")
                                    .font(.caption)
                                    .foregroundStyle(XenZTheme.textPrimary.opacity(0.9))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .padding(10)
                            .background(XenZTheme.rose.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(XenZTheme.rose.opacity(0.45), lineWidth: 1))
                        }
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
                        if !WARPRegistrationService.endpointPresets.contains(where: { $0.host == selectedEndpointHost }) {
                            Text("Custom • \(selectedEndpointHost)").tag(selectedEndpointHost)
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
                    Text("Leave Custom Endpoint blank to use the selected preset (default clean IPv4 162.159.192.1:2408). MTU is set to 1280 for WireGuard/WARP safety. Fallback ports: 2408, 500, 1701, 4500.")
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
                        if chainThroughActiveServer {
                            let probe = VPNNode(
                                name: "WARP",
                                protocol: .wireguard,
                                server: WARPRegistrationService.defaultEndpointHost,
                                port: selectedPort
                            )
                            if let warning = probe.warpDetourCompatibilityWarning(entryNode: hop) {
                                let tint: Color = (hop.protocol == .http || hop.isLikelyCloudflareWorkerOrCDN)
                                    ? XenZTheme.rose
                                    : XenZTheme.amber
                                HStack(alignment: .top, spacing: 10) {
                                    Image(systemName: "exclamationmark.triangle.fill")
                                        .foregroundStyle(tint)
                                    Text(warning)
                                        .font(.caption)
                                        .foregroundStyle(XenZTheme.textPrimary.opacity(0.9))
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                                .padding(10)
                                .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                                .overlay(RoundedRectangle(cornerRadius: 10).stroke(tint.opacity(0.45), lineWidth: 1))
                            }
                        }
                    } else {
                        Text("Import or select another server first to chain WARP over a proxy hop.")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.textSecondary)
                    }
                } header: {
                    Text("Multi-Hop Proxy Chaining")
                } footer: {
                    Text("Routes WARP through your active server so traffic exits with a clean Cloudflare IP. Mux is automatically disabled on chained entry hops for WireGuard UDP reliability.")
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
                    .disabled(isTestingConnection || isAutoScanningEndpoint || isGenerating || isDeregistering)

                    Button {
                        autoFindWorkingWARPEndpoint()
                    } label: {
                        HStack {
                            Label("Auto-Find Clean Endpoint & Port", systemImage: "magnifyingglass.circle")
                                .foregroundStyle(accent)
                            Spacer()
                            if isAutoScanningEndpoint {
                                ProgressView()
                            }
                        }
                    }
                    .disabled(isTestingConnection || isAutoScanningEndpoint || isGenerating || isDeregistering)

                    if let fallbackNote {
                        Text(fallbackNote)
                            .font(.caption)
                            .foregroundStyle(XenZTheme.textSecondary)
                    }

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
                    .disabled(isGenerating || isTestingConnection || isAutoScanningEndpoint || isDeregistering)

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
                        .disabled(isGenerating || isTestingConnection || isAutoScanningEndpoint || isDeregistering)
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
                if let creds = savedCredentials, !creds.hasValidReserved {
                    forceNewIdentity = true
                }
            }
            .onDisappear {
                focusedField = nil
            }
            .onChange(of: scenePhase) { newPhase in
                if newPhase != .active {
                    focusedField = nil
                }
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
        guard !isTestingConnection, !isAutoScanningEndpoint else { return }
        isTestingConnection = true
        errorMessage = nil
        warpTestResult = nil
        fallbackNote = nil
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
    private func autoFindWorkingWARPEndpoint() {
        focusedField = nil
        guard !isAutoScanningEndpoint, !isTestingConnection else { return }
        isAutoScanningEndpoint = true
        errorMessage = nil
        warpTestResult = nil
        fallbackNote = nil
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

                let found = await WARPRegistrationService.shared.testWARPNodeWithFallback(
                    credentials: creds,
                    preferredEndpoint: endpoint,
                    preferredPort: port,
                    detourNodeID: selectedHop?.id,
                    allNodes: allNodesSnapshot,
                    settings: settingsSnapshot
                )
                warpTestResult = found.result
                if found.result.isSuccess {
                    customEndpointText = ""
                    selectedEndpointHost = found.endpoint
                    selectedPort = found.port
                    fallbackNote = "Selected \(found.endpoint):\(found.port) after \(found.attempts) check(s)."
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.showToast("Found working WARP endpoint \(found.endpoint):\(found.port) (\(found.result.latencyMs ?? 0) ms)")
                } else {
                    fallbackNote = "No clean endpoint responded across \(found.attempts) attempts."
                    HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                }
            } catch {
                errorMessage = error.localizedDescription
                HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            }
            isAutoScanningEndpoint = false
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
            fallbackNote = nil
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

                let targetLocalSub: SubscriptionProfile? = {
                    guard let destID = destinationSubID,
                          let targetSub = subscriptionService.subscriptions.first(where: { $0.id == destID }),
                          !targetSub.isRemote
                    else {
                        return nil
                    }
                    node.subscriptionID = targetSub.id
                    return targetSub
                }()
                let mergeResult = subscriptionService.addOrMergeManualNodes(
                    [node],
                    groupName: targetLocalSub?.name ?? "Cloudflare WARP",
                    targetSubscriptionID: targetLocalSub?.id
                )
                let matchedNode = targetLocalSub.flatMap { target in
                    subscriptionService.subscriptions
                        .first(where: { $0.id == target.id })?
                        .nodes.first(where: { $0.deduplicationKey == node.deduplicationKey })
                } ?? subscriptionService.allNodes.first(where: { $0.deduplicationKey == node.deduplicationKey })
                if let matchedNode {
                    subscriptionService.selectNode(matchedNode)
                }
                if mergeResult.added == 0 && mergeResult.skippedDuplicates > 0 {
                    subscriptionService.showToast("WARP server already exists")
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
                focusedField = nil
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
    @Environment(\.scenePhase) private var scenePhase
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = ""
    @State private var url = ""
    @State private var isSubmitting = false
    @State private var errorMessage: String?
    @State private var showInsecureHTTPConfirm = false
    @State private var pendingInsecureURL = ""
    @FocusState private var focusedField: Field?

    private var sanitizedURL: String {
        UniversalLinkResolver.sanitizeInput(url)
    }

    private var detectedInputHint: (text: String, icon: String)? {
        let candidate = sanitizedURL
        guard !candidate.isEmpty, candidate.count <= 16_384 else { return nil }
        let lower = candidate.lowercased()
        switch UniversalLinkResolver.resolve(candidate, enforceSSRFGuard: false) {
        case .remoteSubscription(let resolvedURL, _):
            if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
                return ("Remote subscription URL — will add & fetch", "cloud.fill")
            }
            return ("Wrapped link → \(resolvedURL)", "arrow.triangle.branch")
        case .directPayload:
            return ("Direct URIs / payload — will import as local servers", "internaldrive.fill")
        case .warpImport:
            return ("Cloudflare WARP link — will register & add server", "bolt.shield.fill")
        case .unsupported:
            return nil
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Subscription or Universal Link") {
                    TextField("Name (optional)", text: $name)
                        .focused($focusedField, equals: .name)
                        .disabled(isSubmitting)
                    TextField("https://…, xray://, v2box://, happ://, warp://", text: $url, axis: .vertical)
                        .lineLimit(1...6)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .focused($focusedField, equals: .url)
                        .disabled(isSubmitting)
                        .submitLabel(.done)
                        .onSubmit {
                            attemptSubmit()
                        }
                    PasteButton(payloadType: PasteableClipboardText.self) { items in
                        let pasted = items.map(\.text).joined(separator: "\n")
                        Task { @MainActor in
                            handlePaste(pasted)
                        }
                    }
                    .labelStyle(.titleAndIcon)
                    .buttonBorderShape(.roundedRectangle)
                    .disabled(isSubmitting)
                }
                .listRowBackground(XenZTheme.card)

                if let hint = detectedInputHint {
                    Section {
                        Label(hint.text, systemImage: hint.icon)
                            .font(.caption)
                            .foregroundStyle(XenZTheme.textSecondary)
                            .lineLimit(2)
                    }
                    .listRowBackground(XenZTheme.card)
                }

                if SubscriptionService.isCleartextHTTP(sanitizedURL) {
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
            .onChange(of: scenePhase) { newPhase in
                if newPhase != .active {
                    focusedField = nil
                }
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
                        Button("Add") {
                            attemptSubmit()
                        }
                        .disabled(sanitizedURL.isEmpty)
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
    private func handlePaste(_ raw: String) {
        focusedField = nil
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else {
            errorMessage = String(localized: "Clipboard is empty.")
            return
        }
        errorMessage = nil
        url = sanitized
        switch UniversalLinkResolver.resolve(sanitized, enforceSSRFGuard: false) {
        case .remoteSubscription, .directPayload, .warpImport:
            attemptSubmit()
        case .unsupported:
            break
        }
    }

    @MainActor
    private func attemptSubmit() {
        focusedField = nil
        let sanitized = UniversalLinkResolver.sanitizeInput(url)
        guard !sanitized.isEmpty, !isSubmitting else { return }
        if SubscriptionService.isCleartextHTTP(sanitized) {
            pendingInsecureURL = sanitized
            showInsecureHTTPConfirm = true
        } else {
            submit(allowInsecureHTTP: false)
        }
    }

    @MainActor
    private func submit(allowInsecureHTTP: Bool) {
        focusedField = nil
        let sanitized = UniversalLinkResolver.sanitizeInput(url)
        guard !sanitized.isEmpty else {
            errorMessage = String(localized: "Enter a subscription URL or config payload.")
            return
        }
        isSubmitting = true
        errorMessage = nil
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                try await subscriptionService.importUniversalInput(
                    sanitized,
                    customName: cleanName.isEmpty ? nil : cleanName,
                    source: .manualURL,
                    allowInsecureHTTP: allowInsecureHTTP,
                    suppressErrorToast: true
                )
                focusedField = nil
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
    @Environment(\.scenePhase) private var scenePhase
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = ""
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
                    TextField("Manual Profile (Optional)", text: $name)
                        .focused($focusedField, equals: .name)
                        .disabled(isSubmitting)
                }
                .listRowBackground(XenZTheme.card)
                Section("Configuration, Universal Link, or URIs") {
                    PasteButton(payloadType: PasteableClipboardText.self) { items in
                        let pasted = items.map(\.text).joined(separator: "\n")
                        Task { @MainActor in
                            focusedField = nil
                            let sanitized = UniversalLinkResolver.sanitizeInput(pasted)
                            guard !sanitized.isEmpty else {
                                errorMessage = String(localized: "Clipboard is empty.")
                                return
                            }
                            errorMessage = nil
                            text = sanitized
                        }
                    }
                    .labelStyle(.titleAndIcon)
                    .buttonBorderShape(.roundedRectangle)
                    .disabled(isSubmitting)

                    TextEditor(text: $text)
                        .font(.system(.caption, design: .monospaced))
                        .frame(minHeight: 180)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .text)
                        .disabled(isSubmitting)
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
            .onChange(of: scenePhase) { newPhase in
                if newPhase != .active {
                    focusedField = nil
                }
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
                        .disabled(UniversalLinkResolver.sanitizeInput(text).isEmpty)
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
        let sanitized = UniversalLinkResolver.sanitizeInput(text)
        guard !sanitized.isEmpty else {
            errorMessage = String(localized: "Enter a configuration, link, or node URI.")
            return
        }
        isSubmitting = true
        errorMessage = nil
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
            do {
                try await subscriptionService.importUniversalInput(
                    sanitized,
                    customName: cleanName.isEmpty ? nil : cleanName,
                    source: .manualText,
                    allowInsecureHTTP: allowInsecureHTTP,
                    suppressErrorToast: true
                )
                focusedField = nil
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
    @Environment(\.scenePhase) private var scenePhase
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
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else { return nil }
        let candidate: String
        switch UniversalLinkResolver.resolve(sanitized, enforceSSRFGuard: false) {
        case .remoteSubscription(let resolvedURL, _):
            candidate = resolvedURL
        default:
            candidate = sanitized
        }
        guard let parsed = URL(string: candidate),
              let scheme = parsed.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = parsed.host,
              !host.isEmpty
        else {
            return nil
        }
        return parsed.absoluteString
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Profile") {
                    TextField("Name", text: $name)
                        .focused($focusedField, equals: .name)
                    if subscription.isRemote {
                        HStack(spacing: 8) {
                            TextField("Subscription URL", text: $url)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .keyboardType(.URL)
                                .focused($focusedField, equals: .url)
                            PasteButton(payloadType: PasteableClipboardText.self) { items in
                                let pasted = items.map(\.text).joined(separator: "\n")
                                Task { @MainActor in
                                    focusedField = nil
                                    let sanitized = UniversalLinkResolver.sanitizeInput(pasted)
                                    guard !sanitized.isEmpty else {
                                        errorMessage = String(localized: "Clipboard is empty.")
                                        return
                                    }
                                    errorMessage = nil
                                    url = sanitized
                                }
                            }
                            .labelStyle(.iconOnly)
                            .buttonBorderShape(.roundedRectangle)
                        }
                        if SubscriptionService.isCleartextHTTP(UniversalLinkResolver.sanitizeInput(url)) {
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
            .onChange(of: scenePhase) { newPhase in
                if newPhase != .active {
                    focusedField = nil
                }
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
                        focusedField = nil
                        dismiss()
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}
