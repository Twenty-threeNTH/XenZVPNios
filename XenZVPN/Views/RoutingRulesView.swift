import SwiftUI
import XenZCore

struct RoutingRulesView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var showAddRule = false
    @State private var showAddRuleSet = false
    @State private var bypassDomainsText = ""
    @State private var isApplying = false
    @State private var geoAssets = SharedContainerStore.shared.geoAssetAvailability
    @State private var isDownloadingGeoAssets = false
    @State private var geoAssetMessage: String?
    @State private var geoAssetError: String?
    @State private var refreshingRuleSetIDs: Set<UUID> = []
    @State private var isRefreshingAllRuleSets = false

    var body: some View {
        Form {
            Section {
                Toggle("Ad & Tracker Blocker (geosite:category-ads-all)", isOn: binding(\.adBlockEnabled))
                Toggle("Block QUIC (UDP/443)", isOn: binding(\.blockQUIC))
                Picker("Regional Direct Bypass", selection: binding(\.regionalBypass)) {
                    ForEach(RegionalBypassCountry.allCases) { country in
                        Text(country.label).tag(country)
                    }
                }
            } header: {
                Text("Smart Filtering & Regional Bypass")
            } footer: {
                Text("Regional bypass sends matching domestic domains, banking/telecom services, and country IPs direct while routing international traffic through the VPN.")
            }
            .listRowBackground(XenZTheme.card)

            Section {
                ForEach(ServiceRoutingGroup.allCases) { group in
                    let currentAction = subscriptionService.settings.serviceRoutingOverrides[group.rawValue] ?? .default
                    HStack(spacing: 10) {
                        Image(systemName: group.iconName)
                            .font(.subheadline)
                            .foregroundStyle(serviceActionColor(currentAction))
                            .frame(width: 24)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(group.displayName)
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(XenZTheme.textPrimary)
                            Text("\(group.domains.count) curated domains")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }

                        Spacer()

                        Picker(group.displayName, selection: serviceActionBinding(for: group)) {
                            ForEach(ServiceRoutingAction.allCases) { action in
                                Text(action.displayName).tag(action)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                        .tint(serviceActionColor(currentAction))
                    }
                }
            } header: {
                Text("Per-Service Routing Groups")
            } footer: {
                Text("Override routing for AI, Streaming, Gaming, Banking, Social, Messaging, Apple, Google, or Crypto domains. Block overrides apply in both Rule and Global modes.")
            }
            .listRowBackground(XenZTheme.card)

            Section {
                if subscriptionService.settings.remoteRuleSets.isEmpty {
                    Text("Subscribe to remote domain or CIDR rule lists (plain text, Clash rule-provider, Surge, or AdGuard formats).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(subscriptionService.settings.remoteRuleSets) { ruleSet in
                        HStack(spacing: 10) {
                            Toggle("", isOn: Binding(
                                get: { ruleSet.enabled },
                                set: { _ in
                                    HapticsManager.selection()
                                    subscriptionService.toggleRemoteRuleSet(id: ruleSet.id)
                                }
                            ))
                            .labelsHidden()
                            .tint(accent)

                            VStack(alignment: .leading, spacing: 3) {
                                Text(ruleSet.name)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(ruleSet.enabled ? XenZTheme.textPrimary : .secondary)
                                    .lineLimit(1)
                                HStack(spacing: 6) {
                                    Text("\(ruleSet.ruleCount) rules")
                                    if let updated = ruleSet.lastUpdated {
                                        Text("•")
                                        Text(updated, style: .relative)
                                    }
                                }
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            }

                            Spacer()

                            Text(ruleSet.action.displayName.uppercased())
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(actionColor(ruleSet.action), in: Capsule())

                            Button {
                                refreshRuleSet(ruleSet.id)
                            } label: {
                                if refreshingRuleSetIDs.contains(ruleSet.id) {
                                    ProgressView().tint(accent)
                                } else {
                                    Image(systemName: "arrow.clockwise")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(accent)
                                }
                            }
                            .buttonStyle(.plain)
                            .disabled(refreshingRuleSetIDs.contains(ruleSet.id))
                            .accessibilityLabel(String(localized: "Refresh"))
                        }
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                subscriptionService.removeRemoteRuleSet(id: ruleSet.id)
                            } label: {
                                Label("Delete", systemImage: "trash")
                            }
                        }
                    }
                }

                HStack {
                    Button {
                        showAddRuleSet = true
                    } label: {
                        Label("Add Remote Rule-Set", systemImage: "plus.circle.fill")
                            .foregroundStyle(accent)
                    }

                    if !subscriptionService.settings.remoteRuleSets.isEmpty {
                        Spacer()
                        Button {
                            refreshAllRuleSets()
                        } label: {
                            if isRefreshingAllRuleSets {
                                ProgressView().tint(accent)
                            } else {
                                Label("Refresh All", systemImage: "arrow.clockwise")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(accent)
                            }
                        }
                        .buttonStyle(.plain)
                        .disabled(isRefreshingAllRuleSets)
                    }
                }
            } header: {
                Text("Remote Rule-Set Subscriptions")
            }
            .listRowBackground(XenZTheme.card)

            Section {
                geoAssetStatusRow(
                    title: "GeoIP Database (geoip.dat)",
                    installed: geoAssets.hasGeoIP,
                    url: SharedContainerStore.shared.geoIPURL
                )
                geoAssetStatusRow(
                    title: "GeoSite Database (geosite.dat)",
                    installed: geoAssets.hasGeoSite,
                    url: SharedContainerStore.shared.geoSiteURL
                )

                Button {
                    downloadGeoDatabases()
                } label: {
                    HStack {
                        if isDownloadingGeoAssets {
                            ProgressView()
                                .tint(accent)
                            Text("Downloading Geo Databases…")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(accent)
                        } else {
                            Label(
                                (geoAssets.hasGeoIP && geoAssets.hasGeoSite)
                                    ? "Update Geo Databases"
                                    : "Download / Update Geo Databases",
                                systemImage: "arrow.down.circle.fill"
                            )
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(accent)
                        }
                        Spacer()
                    }
                }
                .disabled(isDownloadingGeoAssets)

                if let geoAssetMessage {
                    Text(geoAssetMessage)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.emerald)
                }
                if let geoAssetError {
                    Text(geoAssetError)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.rose)
                }
            } header: {
                Text("GeoIP & GeoSite Databases (.dat)")
            } footer: {
                Text("Optional Xray-core databases (geoip.dat & geosite.dat) are verified with SHA-256 and protobuf validation before installation. Offline LAN bypass, Apple APNs fast-lane, built-in AdBlock suffixes, and regional domains work automatically even without .dat files.")
            }
            .listRowBackground(XenZTheme.card)

            Section {
                if subscriptionService.settings.customRules.isEmpty {
                    Text("No custom rules yet. Tap Add Rule or long-press any item in Live Connections.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(subscriptionService.settings.customRules) { rule in
                        HStack(spacing: 10) {
                            Toggle("", isOn: Binding(
                                get: { rule.enabled },
                                set: { _ in
                                    HapticsManager.selection()
                                    subscriptionService.toggleCustomRule(rule.id)
                                }
                            ))
                            .labelsHidden()
                            .tint(accent)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(rule.value)
                                    .font(.subheadline.monospaced())
                                    .foregroundStyle(rule.enabled ? XenZTheme.textPrimary : .secondary)
                                    .lineLimit(1)
                                Text(rule.matchType.displayName)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(rule.action.displayName.uppercased())
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(actionColor(rule.action), in: Capsule())
                        }
                        .swipeActions(edge: .trailing) {
                            Button(role: .destructive) {
                                subscriptionService.removeCustomRule(rule.id)
                            } label: {
                                Label("Delete", systemImage: "trash")
                            }
                        }
                    }
                }

                Button {
                    showAddRule = true
                } label: {
                    Label("Add Custom Rule", systemImage: "plus.circle.fill")
                        .foregroundStyle(accent)
                }
            } header: {
                Text("Custom Rules (\(subscriptionService.settings.customRules.count))")
            }
            .listRowBackground(XenZTheme.card)

            Section {
                TextField("example.com, internal.local", text: $bypassDomainsText)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.subheadline.monospaced())
                    .onChange(of: bypassDomainsText) { newValue in
                        let domains = newValue
                            .split(separator: ",")
                            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                            .filter { !$0.isEmpty }
                        if domains != subscriptionService.settings.customBypassDomains {
                            subscriptionService.updateSettingsDebounced { $0.customBypassDomains = domains }
                        }
                    }
            } header: {
                Text("Quick Bypass Suffixes")
            } footer: {
                Text("Comma-separated domain suffixes always routed direct.")
            }
            .listRowBackground(XenZTheme.card)

            if vpnManager.isConnected {
                Section {
                    Button {
                        guard !isApplying else { return }
                        isApplying = true
                        HapticsManager.selection()
                        Task {
                            defer { isApplying = false }
                            let ok = await vpnManager.hotReload(
                                nodes: subscriptionService.activeNodesForConfig,
                                activeNodeID: subscriptionService.activeNodeID,
                                activeSubscription: subscriptionService.activeSubscription,
                                settings: subscriptionService.settings
                            )
                            if ok {
                                HapticsManager.connectSuccess()
                            } else {
                                HapticsManager.error()
                            }
                            subscriptionService.showToast(
                                ok ? String(localized: "Routing rules applied") : (vpnManager.lastError ?? String(localized: "Reload failed"))
                            )
                        }
                    } label: {
                        HStack {
                            Spacer()
                            if isApplying {
                                ProgressView()
                                    .tint(accent)
                                Text("Applying Rules…")
                                    .font(.headline)
                                    .foregroundStyle(accent)
                            } else {
                                Label("Apply Rules to Active Tunnel", systemImage: "arrow.triangle.2.circlepath")
                                    .font(.headline)
                                    .foregroundStyle(accent)
                            }
                            Spacer()
                        }
                    }
                    .disabled(isApplying)
                }
                .listRowBackground(XenZTheme.card)
            }
        }
        .scrollContentBackground(.hidden)
        .background(XenZTheme.background)
        .navigationTitle("Smart Routing & Rules")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            bypassDomainsText = subscriptionService.settings.customBypassDomains.joined(separator: ", ")
            geoAssets = SharedContainerStore.shared.geoAssetAvailability
        }
        .onDisappear {
            subscriptionService.save()
        }
        .sheet(isPresented: $showAddRule) {
            AddRoutingRuleSheet()
        }
        .sheet(isPresented: $showAddRuleSet) {
            AddRemoteRuleSetSheet()
        }
    }

    private func serviceActionBinding(for group: ServiceRoutingGroup) -> Binding<ServiceRoutingAction> {
        Binding(
            get: { subscriptionService.settings.serviceRoutingOverrides[group.rawValue] ?? .default },
            set: { newAction in
                HapticsManager.selection()
                subscriptionService.updateSettings { settings in
                    if newAction == .default {
                        settings.serviceRoutingOverrides.removeValue(forKey: group.rawValue)
                    } else {
                        settings.serviceRoutingOverrides[group.rawValue] = newAction
                    }
                }
            }
        )
    }

    private func serviceActionColor(_ action: ServiceRoutingAction) -> Color {
        switch action {
        case .default: return .secondary
        case .proxy: return accent
        case .direct: return XenZTheme.emerald
        case .block: return XenZTheme.rose
        }
    }

    private func refreshRuleSet(_ id: UUID) {
        guard !refreshingRuleSetIDs.contains(id) else { return }
        refreshingRuleSetIDs.insert(id)
        Task {
            defer { refreshingRuleSetIDs.remove(id) }
            await subscriptionService.refreshRemoteRuleSet(id: id)
        }
    }

    private func refreshAllRuleSets() {
        guard !isRefreshingAllRuleSets else { return }
        isRefreshingAllRuleSets = true
        Task {
            defer { isRefreshingAllRuleSets = false }
            await subscriptionService.refreshAllRemoteRuleSets()
        }
    }

    private func geoAssetStatusRow(title: LocalizedStringKey, installed: Bool, url: URL) -> some View {
        let sizeText: String? = {
            guard installed,
                  let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
                  let bytes = attrs[.size] as? NSNumber,
                  bytes.int64Value > 0
            else {
                return nil
            }
            return SubscriptionUserInfo.formatBytes(bytes.int64Value)
        }()

        return HStack {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(XenZTheme.textPrimary)
            Spacer()
            HStack(spacing: 4) {
                Image(systemName: installed ? "checkmark.circle.fill" : "circle.dashed")
                    .font(.caption)
                Text(installed ? (sizeText.map { "Installed (\($0))" } ?? String(localized: "Installed")) : String(localized: "Not Installed"))
                    .font(.caption.weight(.semibold))
            }
            .foregroundStyle(installed ? XenZTheme.emerald : .secondary)
        }
    }

    @MainActor
    private func downloadGeoDatabases() {
        guard !isDownloadingGeoAssets else { return }
        isDownloadingGeoAssets = true
        geoAssetMessage = nil
        geoAssetError = nil
        Task {
            defer { isDownloadingGeoAssets = false }
            let result = await subscriptionService.downloadGeoAssets()
            geoAssets = SharedContainerStore.shared.geoAssetAvailability
            switch result {
            case .success(let summary):
                geoAssetMessage = summary
                subscriptionService.showToast(summary)
            case .failure(let error):
                geoAssetError = error.localizedDescription
                subscriptionService.showToast(String(localized: "Geo database download failed"))
            }
        }
    }

    private func binding<Value>(_ keyPath: WritableKeyPath<VPNSettings, Value>) -> Binding<Value> {
        Binding(
            get: { subscriptionService.settings[keyPath: keyPath] },
            set: { newValue in
                subscriptionService.updateSettings { $0[keyPath: keyPath] = newValue }
            }
        )
    }

    private func actionColor(_ action: CustomRuleAction) -> Color {
        switch action {
        case .proxy: return accent
        case .direct: return XenZTheme.emerald
        case .block: return XenZTheme.rose
        }
    }
}

private struct AddRemoteRuleSetSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = ""
    @State private var url = ""
    @State private var action: CustomRuleAction = .block
    @State private var isSubmitting = false
    @State private var errorMessage: String?
    @State private var showInsecureHTTPConfirm = false

    private var trimmedURL: String {
        url.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var trimmedName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Remote Rule-Set Subscriptions") {
                    TextField("Rule-Set Name", text: $name)
                    TextField("https://example.com/rules.txt", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .font(.subheadline.monospaced())
                }
                .listRowBackground(XenZTheme.card)

                Section("Action") {
                    Picker("Action", selection: $action) {
                        ForEach(CustomRuleAction.allCases) { act in
                            Text(act.displayName).tag(act)
                        }
                    }
                    .pickerStyle(.segmented)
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
            .navigationTitle("Add Remote Rule-Set")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .disabled(isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        submit(allowInsecureHTTP: false)
                    } label: {
                        if isSubmitting {
                            ProgressView().tint(accent)
                        } else {
                            Text("Add")
                        }
                    }
                    .disabled(isSubmitting || trimmedURL.isEmpty)
                }
            }
            .alert("Insecure HTTP URL", isPresented: $showInsecureHTTPConfirm) {
                Button("Download Anyway", role: .destructive) {
                    submit(allowInsecureHTTP: true)
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This rule-set uses unencrypted HTTP and could be modified in transit. Continue only if you trust this network.")
            }
        }
    }

    private func submit(allowInsecureHTTP: Bool) {
        guard !trimmedURL.isEmpty, !isSubmitting else { return }
        if !allowInsecureHTTP && SubscriptionService.isCleartextHTTP(trimmedURL) {
            showInsecureHTTPConfirm = true
            return
        }
        isSubmitting = true
        errorMessage = nil
        let resolvedName = trimmedName.isEmpty ? (URL(string: trimmedURL)?.lastPathComponent ?? "Rule Set") : trimmedName
        Task {
            defer { isSubmitting = false }
            do {
                try await subscriptionService.addRemoteRuleSet(
                    name: resolvedName,
                    url: trimmedURL,
                    action: action,
                    allowInsecureHTTP: allowInsecureHTTP
                )
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }
}

private struct AddRoutingRuleSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var matchType: CustomRuleMatchType = .domainSuffix
    @State private var value = ""
    @State private var action: CustomRuleAction = .direct

    private var normalizedValue: String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if matchType == .ipCIDR {
            return XrayConfigGenerator.validatedCIDR(trimmed)
        }
        return trimmed
    }

    private var showsCIDRError: Bool {
        matchType == .ipCIDR &&
            !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
            normalizedValue == nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Rule Match") {
                    Picker("Match Type", selection: $matchType) {
                        ForEach(CustomRuleMatchType.allCases) { type in
                            Text(type.displayName).tag(type)
                        }
                    }
                    TextField(matchType.placeholder, text: $value)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.subheadline.monospaced())
                    if showsCIDRError {
                        Text("Enter a valid IPv4/IPv6 address or CIDR range (e.g. 1.2.3.0/24 or 8.8.8.8).")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.rose)
                    }
                }
                .listRowBackground(XenZTheme.card)

                Section("Action") {
                    Picker("Action", selection: $action) {
                        ForEach(CustomRuleAction.allCases) { act in
                            Text(act.displayName).tag(act)
                        }
                    }
                    .pickerStyle(.segmented)
                }
                .listRowBackground(XenZTheme.card)
            }
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Add Routing Rule")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        guard let finalValue = normalizedValue else { return }
                        subscriptionService.addCustomRule(CustomRoutingRule(
                            matchType: matchType,
                            value: finalValue,
                            action: action,
                            enabled: true
                        ))
                        dismiss()
                    }
                    .disabled(normalizedValue == nil)
                }
            }
        }
    }
}
