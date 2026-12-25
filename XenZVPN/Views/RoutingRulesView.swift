import SwiftUI
import XenZCore

struct RoutingRulesView: View {
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var showAddRule = false
    @State private var bypassDomainsText = ""
    @State private var isApplying = false
    @State private var geoAssets = SharedContainerStore.shared.geoAssetAvailability
    @State private var isDownloadingGeoAssets = false
    @State private var geoAssetMessage: String?
    @State private var geoAssetError: String?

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
                                .tint(XenZTheme.cyan)
                            Text("Downloading Geo Databases…")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(XenZTheme.cyan)
                        } else {
                            Label(
                                (geoAssets.hasGeoIP && geoAssets.hasGeoSite)
                                    ? "Update Geo Databases"
                                    : "Download / Update Geo Databases",
                                systemImage: "arrow.down.circle.fill"
                            )
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.cyan)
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
                Text("Optional Xray-core databases (geoip.dat & geosite.dat) unlock full country IP CIDR and geosite:category-ads-all matching. Offline private LAN bypass, Apple OTA/APNs protection, Speedtest allowlist, built-in AdBlock suffixes, and curated .kh / regional domains work automatically even without downloading .dat files.")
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
                                set: { _ in subscriptionService.toggleCustomRule(rule.id) }
                            ))
                            .labelsHidden()
                            .tint(XenZTheme.cyan)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(rule.value)
                                    .font(.subheadline.monospaced())
                                    .foregroundStyle(rule.enabled ? .white : .secondary)
                                    .lineLimit(1)
                                Text(rule.matchType.displayName)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(rule.action.displayName.uppercased())
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(.black)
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
                        .foregroundStyle(XenZTheme.cyan)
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
                        Task {
                            defer { isApplying = false }
                            let ok = await vpnManager.hotReload(
                                nodes: subscriptionService.activeNodesForConfig,
                                activeNodeID: subscriptionService.activeNodeID,
                                activeSubscription: subscriptionService.activeSubscription,
                                settings: subscriptionService.settings
                            )
                            subscriptionService.showToast(
                                ok ? "Routing rules applied" : (vpnManager.lastError ?? "Reload failed")
                            )
                        }
                    } label: {
                        HStack {
                            Spacer()
                            if isApplying {
                                ProgressView()
                                    .tint(XenZTheme.cyan)
                                Text("Applying Rules…")
                                    .font(.headline)
                                    .foregroundStyle(XenZTheme.cyan)
                            } else {
                                Label("Apply Rules to Active Tunnel", systemImage: "arrow.triangle.2.circlepath")
                                    .font(.headline)
                                    .foregroundStyle(XenZTheme.cyan)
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
    }

    private func geoAssetStatusRow(title: String, installed: Bool, url: URL) -> some View {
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
            Spacer()
            HStack(spacing: 4) {
                Image(systemName: installed ? "checkmark.circle.fill" : "circle.dashed")
                    .font(.caption)
                Text(installed ? (sizeText.map { "Installed (\($0))" } ?? "Installed") : "Not Installed")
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
                subscriptionService.showToast("Geo database download failed")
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
        case .proxy: return XenZTheme.cyan
        case .direct: return XenZTheme.emerald
        case .block: return XenZTheme.rose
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
