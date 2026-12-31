import NetworkExtension
import SwiftUI
import UIKit
import XenZCore

private enum OnboardingSheet: String, Identifiable {
    case qrScanner
    case vpnPrivacyConsentForInstall
    case vpnPrivacyConsentForConnect

    var id: String { rawValue }
}

struct OnboardingView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var currentStep = 0
    @State private var importLink = ""
    @State private var isWorkingStep1 = false
    @State private var step1Error: String?
    @State private var activeSheet: OnboardingSheet?

    @State private var isInstallingProfile = false
    @State private var profileStatusMessage: String?
    @State private var profileError: String?
    @State private var pendingInsecureImport: (raw: String, source: ImportSource, url: String)?
    @State private var pendingScannedCode: String?
    @FocusState private var isImportFieldFocused: Bool

    private var hasAnyServer: Bool {
        !subscriptionService.allNodes.isEmpty
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                stepProgressBar
                    .padding(.horizontal, 20)
                    .padding(.top, 12)
                    .padding(.bottom, 8)

                ScrollView {
                    VStack(spacing: 22) {
                        brandHeader
                        switch currentStep {
                        case 0:
                            step1ImportCard
                        case 1:
                            step2PermissionCard
                        default:
                            step3ConnectVerifyCard
                        }
                    }
                    .padding(.horizontal, 20)
                    .padding(.vertical, 12)
                }
                .scrollDismissesKeyboard(.interactively)

                footerNavigationBar
                    .padding(.horizontal, 20)
                    .padding(.vertical, 14)
                    .background(XenZTheme.card.opacity(0.92))
                    .overlay(alignment: .top) {
                        Divider().overlay(XenZTheme.cardBorder)
                    }
            }
            .background(
                LinearGradient(
                    colors: [XenZTheme.background, XenZTheme.backgroundSecondary],
                    startPoint: .top,
                    endPoint: .bottom
                )
                .ignoresSafeArea()
            )
            .navigationBarTitleDisplayMode(.inline)
            .onDisappear {
                isImportFieldFocused = false
            }
            .onChange(of: scenePhase) { newPhase in
                if newPhase != .active {
                    isImportFieldFocused = false
                }
            }
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Text(stepCounterLabel)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Skip") {
                        isImportFieldFocused = false
                        completeOnboarding()
                    }
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(String(localized: "Skip"))
                }
            }
            .sheet(item: $activeSheet, onDismiss: {
                if let code = pendingScannedCode {
                    pendingScannedCode = nil
                    importScannedCode(code)
                }
            }) { sheet in
                switch sheet {
                case .qrScanner:
                    QRScannerSheet { code in
                        pendingScannedCode = code
                    }
                case .vpnPrivacyConsentForInstall:
                    VPNPrivacyConsentSheet {
                        subscriptionService.updateSettings { $0.hasAcceptedVPNPrivacyConsent = true }
                        performInstallVPNProfile()
                    }
                case .vpnPrivacyConsentForConnect:
                    VPNPrivacyConsentSheet {
                        subscriptionService.updateSettings { $0.hasAcceptedVPNPrivacyConsent = true }
                        performConnect()
                    }
                }
            }
            .alert(
                "Unencrypted HTTP Subscription",
                isPresented: Binding(
                    get: { pendingInsecureImport != nil },
                    set: { if !$0 { pendingInsecureImport = nil } }
                )
            ) {
                Button("Cancel", role: .cancel) {
                    pendingInsecureImport = nil
                }
                Button("Proceed Over HTTP", role: .destructive) {
                    guard let pending = pendingInsecureImport else { return }
                    pendingInsecureImport = nil
                    performOnboardingImport(pending.raw, source: pending.source, allowInsecureHTTP: true)
                }
            } message: {
                Text("This subscription uses cleartext http:// (\(pendingInsecureImport?.url ?? "http://")), which could be intercepted or modified in transit. Continue anyway?")
            }
        }
        .interactiveDismissDisabled(false)
    }

    private var stepCounterLabel: String {
        switch currentStep {
        case 0: return String(localized: "Step 1 of 3")
        case 1: return String(localized: "Step 2 of 3")
        default: return String(localized: "Step 3 of 3")
        }
    }

    private var stepProgressBar: some View {
        HStack(spacing: 8) {
            ForEach(0..<3, id: \.self) { idx in
                Capsule()
                    .fill(idx <= currentStep ? accent : XenZTheme.cardBorder.opacity(0.55))
                    .frame(height: 5)
                    .animation(.easeInOut(duration: 0.25), value: currentStep)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(stepCounterLabel)
    }

    private var brandHeader: some View {
        VStack(spacing: 12) {
            Image("AppLogo")
                .resizable()
                .scaledToFit()
                .frame(width: 82, height: 82)
                .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
                .shadow(color: accent.opacity(0.4), radius: 16)
                .accessibilityHidden(true)

            Text(stepTitle)
                .font(.title2.weight(.bold))
                .foregroundStyle(XenZTheme.textPrimary)
                .multilineTextAlignment(.center)

            Text(stepSubtitle)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 8)
        }
        .padding(.top, 4)
    }

    private var stepTitle: LocalizedStringKey {
        switch currentStep {
        case 0: return "Add Your First Server"
        case 1: return "Grant VPN Permission"
        default: return "Connect & Verify Exit IP"
        }
    }

    private var stepSubtitle: LocalizedStringKey {
        switch currentStep {
        case 0:
            return "Import a subscription link, scan a QR code, or start right away with free Cloudflare WARP."
        case 1:
            return "Allow iOS to install the XenZVPN encrypted tunnel profile. Your traffic stays private and encrypted end-to-end."
        default:
            return "Launch Xray-core and automatically verify your protected public IP address and exit region."
        }
    }

    // MARK: - Step 1: Import Link / QR / Cloudflare WARP

    private var step1ImportCard: some View {
        VStack(spacing: 14) {
            if hasAnyServer {
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.title3)
                        .foregroundStyle(XenZTheme.emerald)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(subscriptionService.activeNode?.name ?? String(localized: "Server Ready"))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .lineLimit(1)
                        Text("\(subscriptionService.allNodes.count) server(s) imported")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(14)
                .background(XenZTheme.emerald.opacity(0.12), in: RoundedRectangle(cornerRadius: 14))
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(XenZTheme.emerald.opacity(0.4), lineWidth: 1))
            }

            VStack(alignment: .leading, spacing: 10) {
                Text("Import Link / Subscription")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                TextField("https://…, vless://, happ://, warp://", text: $importLink, axis: .vertical)
                    .lineLimit(1...4)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .focused($isImportFieldFocused)
                    .disabled(isWorkingStep1)
                    .submitLabel(.go)
                    .onSubmit {
                        importTypedLink()
                    }
                    .padding(12)
                    .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(XenZTheme.cardBorder, lineWidth: 1))

                HStack(spacing: 10) {
                    Button {
                        importTypedLink()
                    } label: {
                        HStack(spacing: 6) {
                            if isWorkingStep1 {
                                ProgressView().tint(XenZTheme.onAccent)
                            } else {
                                Image(systemName: "link.badge.plus")
                            }
                            Text("Import")
                                .font(.subheadline.weight(.semibold))
                        }
                        .foregroundStyle(XenZTheme.onAccent)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(accent, in: RoundedRectangle(cornerRadius: 12))
                    }
                    .disabled(isWorkingStep1 || UniversalLinkResolver.sanitizeInput(importLink).isEmpty)

                    PasteButton(payloadType: PasteableClipboardText.self) { items in
                        let text = items.map(\.text).joined(separator: "\n")
                        Task { @MainActor in
                            importPastedText(text)
                        }
                    }
                    .labelStyle(.titleAndIcon)
                    .buttonBorderShape(.roundedRectangle)
                    .tint(accent)
                    .disabled(isWorkingStep1)
                }
            }
            .padding(16)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))

            HStack(spacing: 12) {
                Button {
                    isImportFieldFocused = false
                    activeSheet = .qrScanner
                } label: {
                    VStack(spacing: 8) {
                        Image(systemName: "qrcode.viewfinder")
                            .font(.title2)
                            .foregroundStyle(accent)
                        Text("Scan QR Code")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 16)
                    .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
                }
                .buttonStyle(.plain)
                .disabled(isWorkingStep1)

                Button {
                    isImportFieldFocused = false
                    setupFreeCloudflareWARP()
                } label: {
                    VStack(spacing: 8) {
                        if isWorkingStep1 {
                            ProgressView().tint(XenZTheme.emerald)
                        } else {
                            Image(systemName: "cloud.bolt.fill")
                                .font(.title2)
                                .foregroundStyle(XenZTheme.emerald)
                        }
                        Text("One-Tap Free Cloudflare WARP")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 16)
                    .padding(.horizontal, 6)
                    .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.emerald.opacity(0.4), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .disabled(isWorkingStep1)
            }

            if let step1Error {
                Text(step1Error)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.rose)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(XenZTheme.rose.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
            }
        }
    }

    // MARK: - Step 2: Grant iOS VPN Permission

    private var step2PermissionCard: some View {
        VStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 12) {
                permissionPoint(
                    icon: "lock.shield.fill",
                    color: accent,
                    title: "Local On-Device Tunnel",
                    detail: "XenZVPN runs Xray-core directly on your iPhone. No third-party account or tracking is required."
                )
                Divider().overlay(XenZTheme.cardBorder)
                permissionPoint(
                    icon: "bell.badge.fill",
                    color: XenZTheme.emerald,
                    title: "Instant Push Notifications",
                    detail: "Apple Push (APNs) stays on a dedicated direct fast-lane so messages arrive without delay."
                )
                Divider().overlay(XenZTheme.cardBorder)
                permissionPoint(
                    icon: "hand.raised.fill",
                    color: XenZTheme.amber,
                    title: "Tap \"Allow\" on iOS Prompt",
                    detail: "iOS will ask for Face ID or your passcode once to register the XenZVPN Network Extension."
                )
            }
            .padding(16)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))

            if vpnManager.hasInstalledProfile {
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.seal.fill")
                        .font(.title3)
                        .foregroundStyle(XenZTheme.emerald)
                    Text(profileStatusMessage ?? String(localized: "VPN Profile Installed"))
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                }
                .padding(14)
                .background(XenZTheme.emerald.opacity(0.12), in: RoundedRectangle(cornerRadius: 14))
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(XenZTheme.emerald.opacity(0.4), lineWidth: 1))
            }

            Button {
                installVPNProfile()
            } label: {
                HStack(spacing: 8) {
                    if isInstallingProfile {
                        ProgressView().tint(XenZTheme.onAccent)
                    } else {
                        Image(systemName: vpnManager.hasInstalledProfile ? "checkmark.shield.fill" : "plus.app.fill")
                    }
                    Text(vpnManager.hasInstalledProfile ? "VPN Profile Installed" : "Install VPN Profile")
                        .font(.headline)
                }
                .foregroundStyle(XenZTheme.onAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 14)
                .background(vpnManager.hasInstalledProfile ? XenZTheme.emerald : accent, in: RoundedRectangle(cornerRadius: 14))
            }
            .disabled(isInstallingProfile)

            if let profileError {
                Text(profileError)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.rose)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(XenZTheme.rose.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
            }
        }
    }

    private func permissionPoint(icon: String, color: Color, title: LocalizedStringKey, detail: LocalizedStringKey) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .font(.title3)
                .foregroundStyle(color)
                .frame(width: 28)
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - Step 3: Connect & Verify Exit IP

    private var step3ConnectVerifyCard: some View {
        VStack(spacing: 16) {
            if let activeNode = subscriptionService.activeNode {
                HStack(spacing: 12) {
                    Image(systemName: "server.rack")
                        .font(.title3)
                        .foregroundStyle(accent)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(activeNode.name)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .lineLimit(1)
                        Text("\(activeNode.protocol.displayName) • \(activeNode.endpointDescription)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer()
                }
                .padding(14)
                .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(XenZTheme.cardBorder, lineWidth: 1))
            }

            Button {
                connectOrDisconnect()
            } label: {
                HStack(spacing: 10) {
                    if vpnManager.isBusy || vpnManager.isTransitioning {
                        ProgressView().tint(XenZTheme.onAccent)
                    } else {
                        Image(systemName: vpnManager.isConnected ? "checkmark.shield.fill" : "power")
                            .font(.title3.weight(.semibold))
                    }
                    Text(vpnManager.isConnected ? "Connected" : (vpnManager.isTransitioning ? "Connecting…" : "Connect Now"))
                        .font(.headline)
                }
                .foregroundStyle(XenZTheme.onAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 15)
                .background(
                    vpnManager.isConnected
                        ? XenZTheme.emerald
                        : (vpnManager.isTransitioning ? XenZTheme.amber : accent),
                    in: RoundedRectangle(cornerRadius: 16)
                )
            }
            .disabled(vpnManager.isBusy || !hasAnyServer)

            if let stage = vpnManager.stageText {
                Text(stage)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(XenZTheme.amber)
            }

            if let err = vpnManager.lastError {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.rose)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(XenZTheme.rose.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
            }

            if vpnManager.isConnected {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Label("Exit Location", systemImage: "network.badge.shield.half.filled")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        Spacer()
                        switch vpnManager.exitIPState {
                        case .verifying:
                            ProgressView().tint(accent)
                        case .verified:
                            Button("Refresh") {
                                Task { await vpnManager.verifyExitIP(trigger: .manualRefresh) }
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(accent)
                        case .failed:
                            Button("Retry") {
                                Task { await vpnManager.verifyExitIP(trigger: .manualRefresh) }
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.amber)
                        case .idle:
                            Button("Verify IP") {
                                Task { await vpnManager.verifyExitIP(trigger: .manualRefresh) }
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(accent)
                        }
                    }

                    switch vpnManager.exitIPState {
                    case .verifying:
                        Text("Verifying Exit IP…")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    case .verified(let result):
                        if let country = result.country, !country.isEmpty {
                            Text("\(result.ip) • \(country)")
                                .font(.subheadline.monospaced().weight(.semibold))
                                .foregroundStyle(XenZTheme.emerald)
                        } else {
                            Text(result.ip)
                                .font(.subheadline.monospaced().weight(.semibold))
                                .foregroundStyle(XenZTheme.emerald)
                        }
                        if let isp = result.isp, !isp.isEmpty {
                            Text(isp)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else if (result.country ?? "").isEmpty {
                            Text(String(localized: "Exit IP verified (location unavailable)"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    case .failed(let message):
                        Text(message.isEmpty ? String(localized: "Exit IP Unverified") : message)
                            .font(.caption)
                            .foregroundStyle(XenZTheme.amber)
                    case .idle:
                        Text("Tap Verify IP to check your public exit address.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(14)
                .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(XenZTheme.emerald.opacity(0.4), lineWidth: 1))
            }
        }
    }

    // MARK: - Footer Navigation

    private var footerNavigationBar: some View {
        HStack(spacing: 12) {
            if currentStep > 0 {
                Button {
                    isImportFieldFocused = false
                    withAnimation { currentStep -= 1 }
                } label: {
                    Text("Back")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                        .padding(.horizontal, 20)
                        .padding(.vertical, 13)
                        .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 14))
                        .overlay(RoundedRectangle(cornerRadius: 14).stroke(XenZTheme.cardBorder, lineWidth: 1))
                }
            }

            Button {
                isImportFieldFocused = false
                if currentStep < 2 {
                    withAnimation { currentStep += 1 }
                } else {
                    completeOnboarding()
                }
            } label: {
                Text(currentStep < 2 ? "Continue" : "Finish Setup")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.onAccent)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 13)
                    .background(accent, in: RoundedRectangle(cornerRadius: 14))
            }
        }
    }

    // MARK: - Actions

    private func completeOnboarding() {
        isImportFieldFocused = false
        subscriptionService.updateSettings { $0.hasCompletedOnboarding = true }
        dismiss()
    }

    private func importTypedLink() {
        isImportFieldFocused = false
        let sanitized = UniversalLinkResolver.sanitizeInput(importLink)
        guard !sanitized.isEmpty, !isWorkingStep1 else { return }
        performOnboardingImport(sanitized, source: .manualURL, allowInsecureHTTP: false)
    }

    private func importPastedText(_ raw: String) {
        isImportFieldFocused = false
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else {
            step1Error = String(localized: "Clipboard is empty.")
            return
        }
        importLink = sanitized
        performOnboardingImport(sanitized, source: .clipboard, allowInsecureHTTP: false)
    }

    private func importScannedCode(_ code: String) {
        isImportFieldFocused = false
        let sanitized = UniversalLinkResolver.sanitizeInput(code)
        guard !sanitized.isEmpty else { return }
        performOnboardingImport(sanitized, source: .qrCode, allowInsecureHTTP: false)
    }

    private func performOnboardingImport(_ raw: String, source: ImportSource, allowInsecureHTTP: Bool) {
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else {
            step1Error = String(localized: "Clipboard is empty.")
            return
        }
        isImportFieldFocused = false
        isWorkingStep1 = true
        step1Error = nil
        Task {
            defer { isWorkingStep1 = false }
            do {
                try await subscriptionService.importUniversalInput(
                    sanitized,
                    customName: nil,
                    source: source,
                    allowInsecureHTTP: allowInsecureHTTP
                )
                if source == .manualURL || source == .clipboard {
                    importLink = ""
                }
                isImportFieldFocused = false
                withAnimation { currentStep = 1 }
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let detectedURL):
                    pendingInsecureImport = (raw: sanitized, source: source, url: detectedURL)
                }
            } catch {
                step1Error = error.localizedDescription
            }
        }
    }

    private func setupFreeCloudflareWARP() {
        guard !isWorkingStep1 else { return }
        isWorkingStep1 = true
        step1Error = nil
        Task {
            defer { isWorkingStep1 = false }
            do {
                let creds = try await WARPRegistrationService.shared.loadOrRegisterAccount(forceNew: false)
                let node = WARPRegistrationService.shared.makeNode(
                    from: creds,
                    endpoint: WARPRegistrationService.defaultEndpointHost,
                    port: WARPRegistrationService.defaultEndpointPort,
                    name: creds.isWarpPlus ? "Cloudflare WARP+" : "Cloudflare WARP"
                )
                subscriptionService.addManualNode(node)
                withAnimation { currentStep = 1 }
            } catch {
                step1Error = error.localizedDescription
            }
        }
    }

    private func installVPNProfile() {
        guard !isInstallingProfile else { return }
        if !subscriptionService.settings.hasAcceptedVPNPrivacyConsent {
            activeSheet = .vpnPrivacyConsentForInstall
            return
        }
        performInstallVPNProfile()
    }

    private func performInstallVPNProfile() {
        guard !isInstallingProfile else { return }
        isInstallingProfile = true
        profileError = nil
        Task {
            defer { isInstallingProfile = false }
            let result = await vpnManager.installOrRepairProfile(settings: subscriptionService.settings)
            switch result {
            case .success(let message):
                profileStatusMessage = message
                withAnimation { currentStep = 2 }
            case .failure(let error):
                profileError = error.localizedDescription
            }
        }
    }

    private func connectOrDisconnect() {
        if vpnManager.isConnected || vpnManager.isTransitioning {
            vpnManager.disconnect()
            return
        }
        if !subscriptionService.settings.hasAcceptedVPNPrivacyConsent && !vpnManager.hasInstalledProfile {
            activeSheet = .vpnPrivacyConsentForConnect
            return
        }
        performConnect()
    }

    private func performConnect() {
        Task {
            await vpnManager.connect(
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: subscriptionService.settings
            )
        }
    }
}
