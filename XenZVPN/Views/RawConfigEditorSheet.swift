import Foundation
@preconcurrency import LibXray
import SwiftUI
import XenZCore

struct RawConfigEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var authManager: BiometricAuthManager

    let initialConfig: String
    let initialCore: ActiveCoreEngine
    let onSave: ((String, ActiveCoreEngine) -> Void)?

    @State private var configText = ""
    @State private var selectedCore: ActiveCoreEngine = .xray
    @State private var isValidating = false
    @State private var isApplying = false
    @State private var validationMessage: String?
    @State private var validationSucceeded: Bool?
    @State private var detectedCoreHint: ActiveCoreEngine?
    @State private var hasLoadedInitialState = false
    @State private var showLoadActivePrompt = false

    init(
        initialConfig: String = "",
        initialCore: ActiveCoreEngine = .xray,
        onSave: ((String, ActiveCoreEngine) -> Void)? = nil
    ) {
        self.initialConfig = initialConfig
        self.initialCore = initialCore
        self.onSave = onSave
    }

    private var needsSecretAuth: Bool {
        subscriptionService.settings.appLockEnabled || subscriptionService.settings.lockSecretsOnly
    }

    private var lineCount: Int {
        guard !configText.isEmpty else { return 0 }
        return configText.components(separatedBy: "\n").count
    }

    private var editorBorderColor: Color {
        if let validationSucceeded {
            return validationSucceeded ? XenZTheme.emerald.opacity(0.65) : XenZTheme.rose.opacity(0.75)
        }
        return XenZTheme.cardBorder
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                coreSelectorCard

                actionToolbar

                if let validationMessage {
                    validationBanner(message: validationMessage, succeeded: validationSucceeded ?? false)
                } else if let detectedCoreHint, detectedCoreHint != selectedCore {
                    coreMismatchBanner(detected: detectedCoreHint)
                }

                if showLoadActivePrompt {
                    lockedTemplateBanner
                }

                editorContainer

                footerBar
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 12)
            .background(XenZTheme.background)
            .navigationTitle("Raw Config Editor")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                guard !hasLoadedInitialState else { return }
                hasLoadedInitialState = true
                let normalizedCore: ActiveCoreEngine = initialCore == .singbox ? .singbox : .xray
                selectedCore = normalizedCore

                let trimmedInitial = initialConfig.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedInitial.isEmpty {
                    configText = initialConfig
                    if let detected = Self.detectCore(in: initialConfig) {
                        selectedCore = detected
                        detectedCoreHint = detected
                    }
                } else if let raw = subscriptionService.activeSubscription?.rawXrayConfig,
                          !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                {
                    if needsSecretAuth {
                        configText = Self.starterTemplate(for: normalizedCore)
                        showLoadActivePrompt = true
                    } else {
                        configText = raw
                        if let detected = Self.detectCore(in: raw) {
                            selectedCore = detected
                            detectedCoreHint = detected
                        }
                    }
                } else if needsSecretAuth {
                    configText = Self.starterTemplate(for: normalizedCore)
                    showLoadActivePrompt = true
                } else {
                    let preview = vpnManager.previewConfig(
                        nodes: subscriptionService.activeNodesForConfig,
                        activeNodeID: subscriptionService.activeNodeID,
                        activeSubscription: subscriptionService.activeSubscription,
                        settings: subscriptionService.settings
                    )
                    if preview.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{") {
                        configText = preview
                        if let detected = Self.detectCore(in: preview) {
                            selectedCore = detected
                            detectedCoreHint = detected
                        }
                    } else {
                        configText = Self.starterTemplate(for: normalizedCore)
                    }
                }
            }
            .onChange(of: configText) { newValue in
                if validationSucceeded != nil {
                    validationSucceeded = nil
                    validationMessage = nil
                }
                detectedCoreHint = Self.detectCore(in: newValue)
            }
            .onChange(of: selectedCore) { _ in
                if validationSucceeded != nil {
                    validationSucceeded = nil
                    validationMessage = nil
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        Task { await saveAndApply() }
                    } label: {
                        if isApplying {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Save & Apply")
                                .fontWeight(.semibold)
                        }
                    }
                    .disabled(isApplying || isValidating || configText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }

    private var coreSelectorCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("Target Core Engine", systemImage: "cpu")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.textSecondary)
                Spacer()
                Text(selectedCore.shortTag)
                    .font(.caption2.weight(.bold).monospaced())
                    .foregroundStyle(XenZTheme.onAccent)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(selectedCore == .singbox ? XenZTheme.violet : accent, in: Capsule())
            }

            Picker("Core Engine", selection: $selectedCore) {
                Text("Xray-core").tag(ActiveCoreEngine.xray)
                Text("sing-box").tag(ActiveCoreEngine.singbox)
            }
            .pickerStyle(.segmented)
        }
        .padding(12)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var actionToolbar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                Button {
                    Task { await runValidation() }
                } label: {
                    HStack(spacing: 6) {
                        if isValidating {
                            ProgressView()
                                .controlSize(.mini)
                                .tint(XenZTheme.onAccent)
                        } else {
                            Image(systemName: "checkmark.shield")
                        }
                        Text("Validate")
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.onAccent)
                    .padding(.horizontal, 14)
                    .frame(minHeight: 44)
                    .background(accent, in: Capsule())
                }
                .buttonStyle(.plain)
                .disabled(isValidating || isApplying || configText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Button {
                    formatJSON()
                } label: {
                    Label("Format JSON", systemImage: "text.alignleft")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                        .padding(.horizontal, 14)
                        .frame(minHeight: 44)
                        .background(XenZTheme.card, in: Capsule())
                        .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: 1))
                }
                .buttonStyle(.plain)
                .disabled(configText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Button {
                    Task { await loadActiveConfig() }
                } label: {
                    Label("Load Active", systemImage: needsSecretAuth ? "lock.open" : "arrow.down.doc")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                        .padding(.horizontal, 14)
                        .frame(minHeight: 44)
                        .background(XenZTheme.card, in: Capsule())
                        .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: 1))
                }
                .buttonStyle(.plain)

                PasteButton(payloadType: PasteableClipboardText.self) { items in
                    let pasted = items.map(\.text).joined(separator: "\n")
                    Task { @MainActor in
                        guard !pasted.isEmpty else { return }
                        configText = pasted
                        if let detected = Self.detectCore(in: pasted) {
                            selectedCore = detected
                        }
                        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    }
                }
                .labelStyle(.titleAndIcon)
                .buttonBorderShape(.capsule)
                .tint(accent)
                .frame(minHeight: 44)
            }
        }
    }

    private func validationBanner(message: String, succeeded: Bool) -> some View {
        let color = succeeded ? XenZTheme.emerald : XenZTheme.rose
        return HStack(alignment: .top, spacing: 10) {
            Image(systemName: succeeded ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                .foregroundStyle(color)
            Text(message)
                .font(.caption.monospaced())
                .foregroundStyle(succeeded ? color : XenZTheme.textPrimary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            Button {
                validationMessage = nil
                validationSucceeded = nil
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .foregroundStyle(XenZTheme.textSecondary)
            }
            .buttonStyle(.plain)
            .frame(minWidth: 28, minHeight: 28)
            .accessibilityLabel("Dismiss Validation Banner")
        }
        .padding(12)
        .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(color.opacity(0.45), lineWidth: 1))
    }

    private func coreMismatchBanner(detected: ActiveCoreEngine) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "info.circle.fill")
                .foregroundStyle(XenZTheme.amber)
            Text("JSON looks like \(detected.displayName). Switch core before validating?")
                .font(.caption)
                .foregroundStyle(XenZTheme.textPrimary)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("Switch") {
                selectedCore = detected
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            }
            .font(.caption.weight(.semibold))
            .foregroundStyle(XenZTheme.onAccent)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(XenZTheme.amber, in: Capsule())
            .buttonStyle(.plain)
        }
        .padding(10)
        .background(XenZTheme.amber.opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.amber.opacity(0.4), lineWidth: 1))
    }

    private var lockedTemplateBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "lock.shield.fill")
                .foregroundStyle(accent)
            Text("Active config secrets are locked. Authenticate via Load Active to inspect or edit live credentials.")
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("Unlock") {
                Task { await loadActiveConfig() }
            }
            .font(.caption.weight(.semibold))
            .foregroundStyle(accent)
            .buttonStyle(.plain)
        }
        .padding(10)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 12))
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var editorContainer: some View {
        TextEditor(text: $configText)
            .font(.system(.footnote, design: .monospaced))
            .foregroundStyle(XenZTheme.textPrimary)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .scrollContentBackground(.hidden)
            .padding(10)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).stroke(editorBorderColor, lineWidth: 1.2))
            .accessibilityLabel("Raw JSON Configuration Editor")
    }

    private var footerBar: some View {
        VStack(spacing: 10) {
            HStack {
                Text("\(lineCount) lines • \(configText.utf8.count) bytes")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(XenZTheme.textSecondary)
                Spacer()
                if vpnManager.isConnected && onSave == nil {
                    Text("Hot-reloads active tunnel")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.emerald)
                }
            }

            Button {
                Task { await saveAndApply() }
            } label: {
                HStack(spacing: 8) {
                    if isApplying {
                        ProgressView()
                            .tint(XenZTheme.onAccent)
                    } else {
                        Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                    }
                    Text("Save & Apply \(selectedCore.displayName) Config")
                        .fontWeight(.semibold)
                }
                .font(.subheadline)
                .foregroundStyle(XenZTheme.onAccent)
                .frame(maxWidth: .infinity, minHeight: 48)
                .background(
                    (isApplying || isValidating || configText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        ? accent.opacity(0.45)
                        : accent,
                    in: RoundedRectangle(cornerRadius: 14)
                )
            }
            .buttonStyle(.plain)
            .disabled(isApplying || isValidating || configText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    @MainActor
    private func formatJSON() {
        let trimmed = configText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = trimmed.data(using: .utf8) else {
            validationSucceeded = false
            validationMessage = "Configuration text is not valid UTF-8."
            HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            return
        }
        do {
            let object = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
            let pretty = try JSONSerialization.data(
                withJSONObject: object,
                options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            )
            guard let formatted = String(data: pretty, encoding: .utf8) else {
                throw NSError(domain: "RawConfigEditor", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "Unable to encode formatted JSON as UTF-8.",
                ])
            }
            configText = formatted
            validationSucceeded = true
            validationMessage = "JSON formatted cleanly."
            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        } catch {
            validationSucceeded = false
            validationMessage = "JSON format error: \(error.localizedDescription)"
            HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        }
    }

    @MainActor
    private func loadActiveConfig() async {
        if needsSecretAuth {
            let ok = await authManager.authenticate(reason: "Authenticate to load active VPN config JSON.")
            guard ok else { return }
        }
        showLoadActivePrompt = false
        if let raw = subscriptionService.activeSubscription?.rawXrayConfig,
           !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        {
            configText = raw
        } else {
            configText = vpnManager.previewConfig(
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: subscriptionService.settings
            )
        }
        if let detected = Self.detectCore(in: configText) {
            selectedCore = detected
        }
        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
    }

    @MainActor
    private func runValidation() async {
        let trimmed = configText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isValidating else { return }
        isValidating = true
        defer { isValidating = false }

        let targetCore = selectedCore
        let errorText = await Self.validateConfigJSON(trimmed, core: targetCore)
        if let errorText {
            validationSucceeded = false
            validationMessage = errorText
            HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        } else {
            validationSucceeded = true
            validationMessage = "Valid \(targetCore.displayName) configuration."
            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        }
    }

    @MainActor
    private func saveAndApply() async {
        let trimmed = configText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !isApplying else { return }
        isApplying = true
        defer { isApplying = false }

        let targetCore = selectedCore
        if let errorText = await Self.validateConfigJSON(trimmed, core: targetCore) {
            validationSucceeded = false
            validationMessage = "Cannot apply invalid \(targetCore.displayName) config: \(errorText)"
            HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            return
        }

        validationSucceeded = true
        validationMessage = "Valid \(targetCore.displayName) configuration."

        if let onSave {
            onSave(trimmed, targetCore)
            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            dismiss()
            return
        }

        let targetName = targetCore == .singbox ? "Custom Raw sing-box" : "Custom Raw Xray"
        if let idx = subscriptionService.subscriptions.firstIndex(where: { $0.id == subscriptionService.activeSubscriptionID && $0.useRawConfig }) {
            subscriptionService.subscriptions[idx].rawXrayConfig = trimmed
            subscriptionService.subscriptions[idx].useRawConfig = true
            subscriptionService.subscriptions[idx].lastUpdated = Date()
            subscriptionService.subscriptions[idx].lastError = nil
        } else if let idx = subscriptionService.subscriptions.firstIndex(where: { !$0.isRemote && $0.name == targetName }) {
            subscriptionService.subscriptions[idx].rawXrayConfig = trimmed
            subscriptionService.subscriptions[idx].useRawConfig = true
            subscriptionService.subscriptions[idx].lastUpdated = Date()
            subscriptionService.subscriptions[idx].lastError = nil
            subscriptionService.activeSubscriptionID = subscriptionService.subscriptions[idx].id
        } else {
            let profile = SubscriptionProfile(
                name: targetName,
                lastUpdated: Date(),
                nodes: [],
                rawXrayConfig: trimmed,
                useRawConfig: true
            )
            subscriptionService.subscriptions.insert(profile, at: 0)
            subscriptionService.activeSubscriptionID = profile.id
        }
        subscriptionService.save()

        if vpnManager.isConnected {
            let ok = await vpnManager.hotReload(
                nodes: subscriptionService.activeNodesForConfig,
                activeNodeID: subscriptionService.activeNodeID,
                activeSubscription: subscriptionService.activeSubscription,
                settings: subscriptionService.settings
            )
            if ok {
                subscriptionService.showToast("\(targetCore.displayName) raw config applied live")
                HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            } else {
                subscriptionService.showToast("Saved raw config; live reload failed")
                HapticsManager.error(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            }
        } else {
            subscriptionService.showToast("\(targetCore.displayName) raw config saved")
            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        }
        dismiss()
    }

    nonisolated private static func validateConfigJSON(_ json: String, core: ActiveCoreEngine) async -> String? {
        await Task.detached(priority: .userInitiated) {
            var error: NSError?
            let ok: Bool
            if core == .singbox {
                ok = LibXrayCheckSingBoxConfig(json, &error)
            } else {
                ok = LibXrayCheckConfig(json, &error)
            }
            if ok {
                return nil
            }
            let message = error?.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return message.isEmpty ? "Unknown \(core.displayName) validation error." : message
        }.value
    }

    nonisolated private static func detectCore(in rawJSON: String) -> ActiveCoreEngine? {
        guard let data = rawJSON.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return nil
        }
        if let outbounds = object["outbounds"] as? [[String: Any]], !outbounds.isEmpty {
            if outbounds.contains(where: { ($0["type"] is String) && $0["protocol"] == nil }) {
                return .singbox
            }
            if outbounds.contains(where: { $0["protocol"] is String }) {
                return .xray
            }
        }
        if let endpoints = object["endpoints"] as? [[String: Any]],
           endpoints.contains(where: { $0["type"] is String })
        {
            return .singbox
        }
        return nil
    }

    nonisolated private static func starterTemplate(for core: ActiveCoreEngine) -> String {
        if core == .singbox {
            return """
            {
              "log": {
                "level": "warn"
              },
              "inbounds": [],
              "outbounds": [
                {
                  "type": "direct",
                  "tag": "direct"
                }
              ],
              "route": {
                "final": "direct"
              }
            }
            """
        }
        return """
        {
          "log": {
            "loglevel": "warning"
          },
          "inbounds": [],
          "outbounds": [
            {
              "protocol": "freedom",
              "tag": "direct"
            },
            {
              "protocol": "blackhole",
              "tag": "block"
            }
          ]
        }
        """
    }
}
