import SwiftUI
import UIKit
import XenZCore

private enum OnboardingSheet: String, Identifiable {
    case qrScanner
    case vpnPrivacyConsentForInstall

    var id: String { rawValue }
}

struct OnboardingView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var currentStep = 0
    @State private var heroPulse = false
    @State private var importLink = ""
    @State private var isWorkingImport = false
    @State private var importError: String?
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
                        switch currentStep {
                        case 0:
                            step1BrandHero
                        case 1:
                            step2ImportAndWarp
                        default:
                            step3SmartDefaults
                        }
                    }
                    .padding(.horizontal, 20)
                    .padding(.vertical, 12)
                }
                .scrollDismissesKeyboard(.interactively)

                footerNavigationBar
                    .padding(.horizontal, 20)
                    .padding(.vertical, 14)
                    .background(XenZTheme.card.opacity(0.94))
                    .overlay(alignment: .top) {
                        Rectangle()
                            .fill(XenZTheme.cardBorder)
                            .frame(height: 0.5)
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
            .onAppear {
                if !reduceMotion {
                    withAnimation(.easeInOut(duration: 2.2).repeatForever(autoreverses: true)) {
                        heroPulse = true
                    }
                }
            }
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
                    .animation(
                        XenZTheme.animation(.easeInOut(duration: 0.25), reduceMotion: reduceMotion),
                        value: currentStep
                    )
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(stepCounterLabel)
    }

    // MARK: - Step 1: Brand Hero

    private var step1BrandHero: some View {
        VStack(spacing: 22) {
            ZStack {
                Circle()
                    .fill(
                        RadialGradient(
                            colors: [accent.opacity(heroPulse ? 0.34 : 0.16), XenZTheme.emerald.opacity(0.06), Color.clear],
                            center: .center,
                            startRadius: 20,
                            endRadius: 96
                        )
                    )
                    .frame(width: 184, height: 184)
                    .scaleEffect(heroPulse ? 1.06 : 0.94)

                Circle()
                    .stroke(
                        AngularGradient(
                            colors: [accent.opacity(0.25), XenZTheme.emerald, accent, accent.opacity(0.25)],
                            center: .center
                        ),
                        lineWidth: 2.5
                    )
                    .frame(width: 122, height: 122)

                Image("AppLogo")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 92, height: 92)
                    .clipShape(RoundedRectangle(cornerRadius: XenZTheme.heroRadius, style: .continuous))
                    .shadow(color: accent.opacity(0.45), radius: 18)
            }
            .padding(.top, 8)
            .accessibilityHidden(true)

            VStack(spacing: 8) {
                HStack(spacing: 8) {
                    Text("XenZVPN")
                        .font(.largeTitle.weight(.bold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    HStack(spacing: 4) {
                        Image(systemName: "crown.fill")
                            .font(.caption2.weight(.bold))
                        Text("PRO")
                            .font(.caption2.weight(.bold))
                    }
                    .foregroundStyle(XenZTheme.onAccent)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(XenZTheme.amber, in: Capsule())
                }

                Text("Dual-Core Encrypted Tunnel for iOS")
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary.opacity(0.9))
                    .multilineTextAlignment(.center)
                    .xenZLineSpacing(compact: true)

                Text("Private, resilient networking powered by Xray-core and sing-box — built directly on your iPhone with zero accounts or trackers.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 6)
                    .xenZLineSpacing()
            }

            VStack(spacing: 12) {
                heroFeatureRow(
                    icon: "cpu.fill",
                    color: accent,
                    title: String(localized: "Dual-Core Engine"),
                    detail: String(localized: "VLESS REALITY, XHTTP, Hysteria2, TUIC, AnyTLS, NaiveProxy, WireGuard & WARP+.")
                )
                heroFeatureRow(
                    icon: "shield.lefthalf.filled",
                    color: XenZTheme.emerald,
                    title: String(localized: "Smart Anti-DPI & Bypass"),
                    detail: String(localized: "Built-in Cambodia & SEA banking direct rules plus APNs fast-lane delivery.")
                )
                heroFeatureRow(
                    icon: "lock.fill",
                    color: XenZTheme.violet,
                    title: String(localized: "On-Device Privacy"),
                    detail: String(localized: "All credentials stay inside Keychain and your private encrypted container.")
                )
            }
            .padding(16)
            .xenZCard(cornerRadius: XenZTheme.cardRadius)
        }
    }

    private func heroFeatureRow(icon: String, color: Color, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(color.opacity(0.15))
                    .frame(width: 36, height: 36)
                Image(systemName: icon)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(color)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .xenZLineSpacing(compact: true)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .xenZLineSpacing(compact: true)
            }
            Spacer(minLength: 0)
        }
    }

    // MARK: - Step 2: One-Tap Import / WARP+

    private var step2ImportAndWarp: some View {
        VStack(spacing: 16) {
            VStack(spacing: 6) {
                Text("Add Your First Server")
                    .font(.title2.weight(.bold))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .multilineTextAlignment(.center)
                Text("Paste a subscription URL, scan a QR code, or launch immediately with free Cloudflare WARP / WARP+.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .xenZLineSpacing()
            }
            .padding(.top, 4)

            if hasAnyServer {
                HStack(spacing: 10) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.title3)
                        .foregroundStyle(XenZTheme.emerald)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(subscriptionService.activeNode?.autoCleanedDisplayName ?? String(localized: "Server Ready"))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .lineLimit(1)
                        Text("\(subscriptionService.allNodes.count) server(s) ready")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(14)
                .xenZCard(cornerRadius: XenZTheme.tileRadius, borderColor: XenZTheme.emerald.opacity(0.45))
            }

            Button {
                isImportFieldFocused = false
                setupFreeCloudflareWARP()
            } label: {
                HStack(spacing: 12) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(XenZTheme.emerald.opacity(0.18))
                            .frame(width: 44, height: 44)
                        if isWorkingImport {
                            ProgressView().tint(XenZTheme.emerald)
                        } else {
                            Image(systemName: "cloud.bolt.fill")
                                .font(.title3)
                                .foregroundStyle(XenZTheme.emerald)
                        }
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text("One-Tap Cloudflare WARP / WARP+")
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        Text("Generates an encrypted WireGuard profile in seconds")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .xenZLineSpacing(compact: true)
                    }
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.emerald)
                }
                .padding(14)
                .frame(minHeight: 56)
                .xenZCard(cornerRadius: XenZTheme.cardRadius, borderColor: XenZTheme.emerald.opacity(0.45))
            }
            .buttonStyle(.plain)
            .disabled(isWorkingImport)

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
                    .disabled(isWorkingImport)
                    .submitLabel(.go)
                    .onSubmit {
                        importTypedLink()
                    }
                    .padding(12)
                    .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke(XenZTheme.cardBorder, lineWidth: 1))

                HStack(spacing: 10) {
                    Button {
                        importTypedLink()
                    } label: {
                        HStack(spacing: 6) {
                            if isWorkingImport {
                                ProgressView().tint(XenZTheme.onAccent)
                            } else {
                                Image(systemName: "link.badge.plus")
                            }
                            Text("Import")
                                .font(.subheadline.weight(.semibold))
                        }
                        .foregroundStyle(XenZTheme.onAccent)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(accent, in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous))
                    }
                    .disabled(isWorkingImport || UniversalLinkResolver.sanitizeInput(importLink).isEmpty)

                    PasteButton(payloadType: PasteableClipboardText.self) { items in
                        let text = items.map(\.text).joined(separator: "\n")
                        Task { @MainActor in
                            importPastedText(text)
                        }
                    }
                    .labelStyle(.titleAndIcon)
                    .buttonBorderShape(.roundedRectangle)
                    .tint(accent)
                    .frame(minHeight: 44)
                    .disabled(isWorkingImport)
                }
            }
            .padding(16)
            .xenZCard(cornerRadius: XenZTheme.cardRadius)

            Button {
                isImportFieldFocused = false
                activeSheet = .qrScanner
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: "qrcode.viewfinder")
                        .font(.title3)
                        .foregroundStyle(accent)
                    Text("Scan QR Code or Pick from Photos")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 16)
                .frame(maxWidth: .infinity, minHeight: 52)
                .xenZCard(cornerRadius: XenZTheme.cardRadius)
            }
            .buttonStyle(.plain)
            .disabled(isWorkingImport)

            if let importError {
                Text(importError)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.rose)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(XenZTheme.rose.opacity(0.12), in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous))
            }
        }
    }

    // MARK: - Step 3: Smart Defaults

    private var step3SmartDefaults: some View {
        VStack(spacing: 16) {
            VStack(spacing: 6) {
                Text("Smart Defaults")
                    .font(.title2.weight(.bold))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .multilineTextAlignment(.center)
                Text("Personalize language, theme, and routing before jumping into XenZVPN.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .xenZLineSpacing()
            }
            .padding(.top, 4)

            // Language picker
            VStack(alignment: .leading, spacing: 10) {
                Label("Language", systemImage: "globe")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)

                LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                    ForEach(AppLanguageOption.allCases) { option in
                        let isSelected = subscriptionService.settings.appLanguage == option
                        Button {
                            HapticsManager.selection()
                            subscriptionService.updateSettings { $0.appLanguage = option }
                        } label: {
                            HStack(spacing: 6) {
                                Text(languageBadge(option))
                                    .font(.caption.weight(.bold))
                                    .foregroundStyle(isSelected ? XenZTheme.onAccent : accent)
                                Text(option.displayName)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(isSelected ? XenZTheme.onAccent : XenZTheme.textPrimary)
                                    .lineLimit(1)
                                    .xenZLineSpacing(compact: true)
                            }
                            .frame(maxWidth: .infinity, minHeight: 44)
                            .background(
                                isSelected ? accent : XenZTheme.surfaceInset,
                                in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous)
                                    .stroke(isSelected ? accent : XenZTheme.cardBorder, lineWidth: 1)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .padding(16)
            .xenZCard(cornerRadius: XenZTheme.cardRadius)

            // Theme picker (System / Dark / AMOLED Black / Light)
            VStack(alignment: .leading, spacing: 10) {
                Label("Theme", systemImage: "paintpalette.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)

                LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                    ForEach(AppAppearanceMode.allCases) { mode in
                        let isSelected = subscriptionService.settings.appearanceMode == mode
                        Button {
                            HapticsManager.selection()
                            XenZTheme.isAMOLED = (mode == .amoled)
                            subscriptionService.updateSettings { $0.appearanceMode = mode }
                        } label: {
                            HStack(spacing: 8) {
                                themeSwatch(for: mode)
                                Text(mode.displayName)
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(XenZTheme.textPrimary)
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.85)
                                Spacer(minLength: 0)
                                if isSelected {
                                    Image(systemName: "checkmark.circle.fill")
                                        .font(.caption)
                                        .foregroundStyle(accent)
                                }
                            }
                            .padding(.horizontal, 10)
                            .frame(maxWidth: .infinity, minHeight: 46)
                            .background(
                                XenZTheme.surfaceInset,
                                in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous)
                                    .stroke(isSelected ? accent : XenZTheme.cardBorder, lineWidth: isSelected ? 1.8 : 1)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .padding(16)
            .xenZCard(cornerRadius: XenZTheme.cardRadius)

            // Routing Mode selector
            VStack(alignment: .leading, spacing: 10) {
                Label("Routing Mode", systemImage: "point.3.connected.trianglepath.dotted")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)

                VStack(spacing: 8) {
                    ForEach(RoutingMode.allCases) { mode in
                        let isSelected = subscriptionService.settings.routingMode == mode
                        Button {
                            HapticsManager.selection()
                            subscriptionService.updateSettings { $0.routingMode = mode }
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: routingIcon(mode))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(isSelected ? accent : XenZTheme.textSecondary)
                                    .frame(width: 24)
                                VStack(alignment: .leading, spacing: 1) {
                                    HStack(spacing: 6) {
                                        Text(mode.displayName)
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(XenZTheme.textPrimary)
                                        if mode == .rule {
                                            Text("Recommended")
                                                .font(.system(size: 9, weight: .bold))
                                                .foregroundStyle(XenZTheme.onAccent)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1.5)
                                                .background(XenZTheme.emerald, in: Capsule())
                                        }
                                    }
                                    Text(mode.summary)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .xenZLineSpacing(compact: true)
                                }
                                Spacer()
                                if isSelected {
                                    Image(systemName: "checkmark.circle.fill")
                                        .foregroundStyle(accent)
                                }
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                            .frame(minHeight: 48)
                            .background(
                                XenZTheme.surfaceInset,
                                in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous)
                                    .stroke(isSelected ? accent : XenZTheme.cardBorder, lineWidth: isSelected ? 1.6 : 1)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .padding(16)
            .xenZCard(cornerRadius: XenZTheme.cardRadius)

            // Optional VPN Profile pre-install button
            Button {
                installVPNProfile()
            } label: {
                HStack(spacing: 10) {
                    if isInstallingProfile {
                        ProgressView().tint(accent)
                    } else {
                        Image(systemName: vpnManager.hasInstalledProfile ? "checkmark.shield.fill" : "plus.app.fill")
                            .foregroundStyle(vpnManager.hasInstalledProfile ? XenZTheme.emerald : accent)
                    }
                    Text(
                        vpnManager.hasInstalledProfile
                            ? (profileStatusMessage ?? String(localized: "iOS VPN Profile Installed"))
                            : String(localized: "Pre-Install iOS VPN Profile (Optional)")
                    )
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                }
                .padding(.horizontal, 14)
                .frame(maxWidth: .infinity, minHeight: 46)
                .xenZCard(
                    cornerRadius: XenZTheme.tileRadius,
                    borderColor: vpnManager.hasInstalledProfile ? XenZTheme.emerald.opacity(0.45) : nil
                )
            }
            .buttonStyle(.plain)
            .disabled(isInstallingProfile)

            if let profileError {
                Text(profileError)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.rose)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(XenZTheme.rose.opacity(0.12), in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius, style: .continuous))
            }
        }
    }

    private func languageBadge(_ option: AppLanguageOption) -> String {
        switch option {
        case .system: return "AUTO"
        case .en: return "EN"
        case .km: return "KH"
        case .zhHans: return "ZH"
        }
    }

    @ViewBuilder
    private func themeSwatch(for mode: AppAppearanceMode) -> some View {
        switch mode {
        case .system:
            ZStack {
                Circle().fill(Color(white: 0.14))
                Circle()
                    .trim(from: 0, to: 0.5)
                    .fill(Color(white: 0.94))
                    .rotationEffect(.degrees(-90))
            }
            .frame(width: 20, height: 20)
            .overlay(Circle().stroke(XenZTheme.cardBorder, lineWidth: 1))
        case .dark:
            Circle()
                .fill(Color(red: 0.043, green: 0.067, blue: 0.125))
                .frame(width: 20, height: 20)
                .overlay(Circle().stroke(Color(red: 0.25, green: 0.36, blue: 0.52), lineWidth: 1))
        case .amoled:
            Circle()
                .fill(Color.black)
                .frame(width: 20, height: 20)
                .overlay(Circle().stroke(Color(red: 0.106, green: 0.141, blue: 0.212), lineWidth: 1.2))
        case .light:
            Circle()
                .fill(Color(red: 0.96, green: 0.97, blue: 0.99))
                .frame(width: 20, height: 20)
                .overlay(Circle().stroke(Color(white: 0.72), lineWidth: 1))
        }
    }

    private func routingIcon(_ mode: RoutingMode) -> String {
        switch mode {
        case .rule: return "sparkles"
        case .global: return "globe"
        case .direct: return "arrow.uturn.right.circle"
        }
    }

    // MARK: - Footer Navigation

    private var footerNavigationBar: some View {
        HStack(spacing: 12) {
            if currentStep > 0 {
                Button {
                    isImportFieldFocused = false
                    XenZTheme.withMotion(XenZTheme.springInteractive, reduceMotion: reduceMotion) {
                        currentStep -= 1
                    }
                } label: {
                    Text("Back")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                        .padding(.horizontal, 20)
                        .frame(minHeight: 48)
                        .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius + 2, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: XenZTheme.tileRadius + 2, style: .continuous).stroke(XenZTheme.cardBorder, lineWidth: 1))
                }
            }

            Button {
                isImportFieldFocused = false
                if currentStep < 2 {
                    HapticsManager.selection()
                    XenZTheme.withMotion(XenZTheme.springInteractive, reduceMotion: reduceMotion) {
                        currentStep += 1
                    }
                } else {
                    HapticsManager.connectSuccess()
                    completeOnboarding()
                }
            } label: {
                Text(currentStep == 0 ? "Get Started" : (currentStep == 1 ? (hasAnyServer ? "Continue" : "Next") : "Finish Setup"))
                    .font(.headline)
                    .foregroundStyle(XenZTheme.onAccent)
                    .frame(maxWidth: .infinity, minHeight: 48)
                    .background(accent, in: RoundedRectangle(cornerRadius: XenZTheme.tileRadius + 2, style: .continuous))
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
        guard !sanitized.isEmpty, !isWorkingImport else { return }
        performOnboardingImport(sanitized, source: .manualURL, allowInsecureHTTP: false)
    }

    private func importPastedText(_ raw: String) {
        isImportFieldFocused = false
        let sanitized = UniversalLinkResolver.sanitizeInput(raw)
        guard !sanitized.isEmpty else {
            importError = String(localized: "Clipboard is empty.")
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
            importError = String(localized: "Clipboard is empty.")
            return
        }
        isImportFieldFocused = false
        isWorkingImport = true
        importError = nil
        Task {
            defer { isWorkingImport = false }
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
                HapticsManager.connectSuccess()
                XenZTheme.withMotion(XenZTheme.springInteractive, reduceMotion: reduceMotion) {
                    currentStep = 2
                }
            } catch let secErr as SubscriptionSecurityError {
                switch secErr {
                case .insecureCleartextHTTP(let detectedURL):
                    pendingInsecureImport = (raw: sanitized, source: source, url: detectedURL)
                }
            } catch {
                importError = error.localizedDescription
                HapticsManager.error()
            }
        }
    }

    private func setupFreeCloudflareWARP() {
        guard !isWorkingImport else { return }
        isWorkingImport = true
        importError = nil
        Task {
            defer { isWorkingImport = false }
            do {
                let creds = try await WARPRegistrationService.shared.loadOrRegisterAccount(forceNew: false)
                let node = WARPRegistrationService.shared.makeNode(
                    from: creds,
                    endpoint: WARPRegistrationService.defaultEndpointHost,
                    port: WARPRegistrationService.defaultEndpointPort,
                    name: creds.isWarpPlus ? "Cloudflare WARP+" : "Cloudflare WARP"
                )
                subscriptionService.addManualNode(node)
                HapticsManager.connectSuccess()
                XenZTheme.withMotion(XenZTheme.springInteractive, reduceMotion: reduceMotion) {
                    currentStep = 2
                }
            } catch {
                importError = error.localizedDescription
                HapticsManager.error()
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
                HapticsManager.connectSuccess()
            case .failure(let error):
                profileError = error.localizedDescription
                HapticsManager.error()
            }
        }
    }
}
