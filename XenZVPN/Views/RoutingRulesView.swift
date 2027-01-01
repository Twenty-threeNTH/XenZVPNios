import SwiftUI
import XenZCore

private enum RoutingRulesSheet: String, Identifiable {
    case addRule
    case addRuleSet
    case addNetworkProfile
    case addSplitDNS

    var id: String { rawValue }
}

struct RoutingRulesView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var activeSheet: RoutingRulesSheet?
    @State private var searchText = ""
    @State private var debouncedSearchText = ""
    @State private var bypassDomainsText = ""
    @State private var isApplying = false
    @State private var geoAssets = SharedContainerStore.shared.geoAssetAvailability
    @State private var geoIPSizeText: String?
    @State private var geoSiteSizeText: String?
    @State private var isDownloadingGeoAssets = false
    @State private var geoAssetMessage: String?
    @State private var geoAssetError: String?
    @State private var refreshingRuleSetIDs: Set<UUID> = []
    @State private var isRefreshingAllRuleSets = false
    @State private var routeTestQuery = ""
    @State private var routeTestResult: XrayConfigGenerator.RouteMatchResult?
    @State private var rulePackDocument: BackupFileDocument?
    @State private var showRulePackExporter = false
    @State private var showRulePackImporter = false
    @State private var rulePackStatus: String?
    private enum RouteField: Hashable {
        case routeTest
        case allowlist
    }

    @State private var rulePackIsError = false
    @FocusState private var focusedField: RouteField?

    private var normalizedQuery: String {
        debouncedSearchText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var filteredServiceGroups: [ServiceRoutingGroup] {
        let query = normalizedQuery
        guard !query.isEmpty else { return ServiceRoutingGroup.allCases }
        return ServiceRoutingGroup.allCases.filter { group in
            group.displayName.localizedCaseInsensitiveContains(query) ||
                group.domains.contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    private var filteredRemoteRuleSets: [RemoteRuleSet] {
        let query = normalizedQuery
        guard !query.isEmpty else { return subscriptionService.settings.remoteRuleSets }
        return subscriptionService.settings.remoteRuleSets.filter { ruleSet in
            ruleSet.name.localizedCaseInsensitiveContains(query) ||
                ruleSet.url.localizedCaseInsensitiveContains(query) ||
                ruleSet.action.displayName.localizedCaseInsensitiveContains(query)
        }
    }

    private var filteredCustomRules: [CustomRoutingRule] {
        let query = normalizedQuery
        guard !query.isEmpty else { return subscriptionService.settings.customRules }
        return subscriptionService.settings.customRules.filter { rule in
            rule.value.localizedCaseInsensitiveContains(query) ||
                rule.matchType.displayName.localizedCaseInsensitiveContains(query) ||
                rule.action.displayName.localizedCaseInsensitiveContains(query)
        }
    }

    private var filteredServicePresets: [ServicePreset] {
        let query = normalizedQuery
        guard !query.isEmpty else { return ServicePreset.allPresets }
        return ServicePreset.allPresets.filter { preset in
            preset.title.localizedCaseInsensitiveContains(query) ||
                preset.summary.localizedCaseInsensitiveContains(query) ||
                preset.action.displayName.localizedCaseInsensitiveContains(query) ||
                preset.domains.contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    var body: some View {
        Form {
            routeMatchTesterSection
            Section {
                Toggle("Ad & Tracker Blocker", isOn: Binding(
                    get: { subscriptionService.settings.adBlockEnabled },
                    set: { setAdBlockEnabled($0) }
                ))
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

            Group {
                regionalBypassPacksSection
                networkAutoProfilesSection
                splitDNSDomainsSection
            }

            Section {
                if !normalizedQuery.isEmpty && filteredServiceGroups.isEmpty {
                    Text("No matching service groups.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    let assignableNodes = subscriptionService.activeNodesForConfig
                    ForEach(filteredServiceGroups) { group in
                        let currentAction = subscriptionService.settings.serviceRoutingOverrides[group.rawValue] ?? .default
                        let pinnedNodeID = (currentAction != .direct && currentAction != .block)
                            ? subscriptionService.settings.serviceRoutingNodeIDs[group.rawValue]
                            : nil
                        let modeLabel = serviceModeLabel(
                            action: currentAction,
                            pinnedNodeID: pinnedNodeID,
                            nodes: assignableNodes
                        )
                        let modeColor = serviceModeColor(
                            action: currentAction,
                            pinnedNodeID: pinnedNodeID,
                            nodes: assignableNodes
                        )

                        HStack(spacing: 10) {
                            Image(systemName: group.iconName)
                                .font(.subheadline)
                                .foregroundStyle(modeColor)
                                .frame(width: 24)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(group.displayName)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(XenZTheme.textPrimary)
                                Text("\(group.domains.count) curated domains")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            .layoutPriority(1)

                            Spacer(minLength: 8)

                            Menu {
                                ForEach(ServiceRoutingAction.allCases) { action in
                                    let isActive: Bool = {
                                        switch action {
                                        case .default: return currentAction == .default && pinnedNodeID == nil
                                        case .proxy: return currentAction == .proxy && pinnedNodeID == nil
                                        case .direct: return currentAction == .direct
                                        case .block: return currentAction == .block
                                        }
                                    }()
                                    Button {
                                        setServiceRouting(group: group, action: action, nodeID: nil)
                                    } label: {
                                        if isActive {
                                            Label(serviceActionTitle(action), systemImage: "checkmark")
                                        } else {
                                            Text(serviceActionTitle(action))
                                        }
                                    }
                                }

                                if !assignableNodes.isEmpty {
                                    Divider()
                                    Section("Assign Specific Node") {
                                        ForEach(assignableNodes) { node in
                                            let coreSuffix = node.isXraySupported ? "" : " • SB"
                                            Button {
                                                setServiceRouting(group: group, action: .proxy, nodeID: node.id)
                                            } label: {
                                                if pinnedNodeID == node.id {
                                                    Label("\(node.displayName) (\(node.protocol.shortTag)\(coreSuffix))", systemImage: "checkmark")
                                                } else {
                                                    Text("\(node.displayName) (\(node.protocol.shortTag)\(coreSuffix))")
                                                }
                                            }
                                        }
                                    }
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    Text(modeLabel)
                                        .font(.caption.weight(.semibold))
                                        .lineLimit(1)
                                        .truncationMode(.tail)
                                    Image(systemName: "chevron.up.chevron.down")
                                        .font(.system(size: 9, weight: .semibold))
                                }
                                .foregroundStyle(modeColor)
                                .padding(.horizontal, 9)
                                .padding(.vertical, 5)
                                .background(modeColor.opacity(0.12), in: Capsule())
                            }
                        }
                    }
                }
            } header: {
                Text("Per-Service Routing Groups")
            } footer: {
                Text("Override routing for AI, Streaming, Gaming, Banking, Social, Messaging, Apple, Google, or Crypto domains—or pin a group to any Xray-core or sing-box node. Block overrides apply in both Rule and Global modes.")
            }
            .listRowBackground(XenZTheme.card)

            Section {
                if subscriptionService.settings.remoteRuleSets.isEmpty {
                    Text("Subscribe to remote domain or CIDR rule lists (plain text, Clash rule-provider, Surge, or AdGuard formats).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else if filteredRemoteRuleSets.isEmpty {
                    Text("No matching remote rule-sets.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(filteredRemoteRuleSets) { ruleSet in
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
                                        .monospacedDigit()
                                    if let updated = ruleSet.lastUpdated {
                                        Text("•")
                                        Text(updated, style: .relative)
                                            .monospacedDigit()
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
                        focusedField = nil
                        activeSheet = .addRuleSet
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
                    sizeText: geoIPSizeText
                )
                geoAssetStatusRow(
                    title: "GeoSite Database (geosite.dat)",
                    installed: geoAssets.hasGeoSite,
                    sizeText: geoSiteSizeText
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
                } else if filteredCustomRules.isEmpty {
                    Text("No matching custom rules.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(filteredCustomRules) { rule in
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
                    focusedField = nil
                    activeSheet = .addRule
                } label: {
                    Label("Add Custom Rule", systemImage: "plus.circle.fill")
                        .foregroundStyle(accent)
                }
            } header: {
                Text(
                    normalizedQuery.isEmpty
                        ? "Custom Rules (\(subscriptionService.settings.customRules.count))"
                        : "Custom Rules (\(filteredCustomRules.count)/\(subscriptionService.settings.customRules.count))"
                )
            }
            .listRowBackground(XenZTheme.card)

            Section {
                TextField("example.com, internal.local", text: $bypassDomainsText)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .allowlist)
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

            servicePresetsSection
            rulePackSection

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
                                _ = await vpnManager.flushLiveDNSCache()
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
        .scrollDismissesKeyboard(.interactively)
        .background(XenZTheme.background)
        .navigationTitle("Smart Routing & Rules")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $searchText, prompt: "Filter rules, rule-sets, or presets")
        .task(id: searchText) {
            if searchText.isEmpty {
                debouncedSearchText = ""
                return
            }
            try? await Task.sleep(nanoseconds: 200_000_000)
            guard !Task.isCancelled else { return }
            debouncedSearchText = searchText
        }
        .onAppear {
            bypassDomainsText = subscriptionService.settings.customBypassDomains.joined(separator: ", ")
            refreshGeoAssetInfo()
        }
        .onDisappear {
            focusedField = nil
            subscriptionService.save()
        }
        .sheet(item: $activeSheet) { sheet in
            switch sheet {
            case .addRule:
                AddRoutingRuleSheet()
            case .addRuleSet:
                AddRemoteRuleSetSheet()
            case .addNetworkProfile:
                AddNetworkAutoProfileSheet()
            case .addSplitDNS:
                AddSplitDNSDomainSheet()
            }
        }
        .fileExporter(
            isPresented: $showRulePackExporter,
            document: rulePackDocument,
            contentType: .json,
            defaultFilename: "XenZVPN-RulePack.json"
        ) { result in
            switch result {
            case .success:
                rulePackIsError = false
                rulePackStatus = String(localized: "Rule Pack exported.")
            case .failure(let error):
                rulePackIsError = true
                rulePackStatus = error.localizedDescription
            }
        }
        .fileImporter(
            isPresented: $showRulePackImporter,
            allowedContentTypes: [.json, .data],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                importRulePack(from: url)
            case .failure(let error):
                rulePackIsError = true
                rulePackStatus = error.localizedDescription
            }
        }
    }

    private func serviceActionTitle(_ action: ServiceRoutingAction) -> String {
        switch action {
        case .default: return "Default"
        case .proxy: return "Active Proxy"
        case .direct: return "Direct"
        case .block: return "Block"
        }
    }

    private func serviceModeLabel(action: ServiceRoutingAction, pinnedNodeID: UUID?, nodes: [VPNNode]) -> String {
        if action != .direct && action != .block, let pinnedNodeID {
            if let node = nodes.first(where: { $0.id == pinnedNodeID }) {
                return "Pinned: \(node.displayName)"
            }
            if let existing = subscriptionService.allNodes.first(where: { $0.id == pinnedNodeID }) {
                return "Pinned: \(existing.displayName)"
            }
            return "Pinned: Missing Node"
        }
        return serviceActionTitle(action)
    }

    private func serviceModeColor(action: ServiceRoutingAction, pinnedNodeID: UUID?, nodes: [VPNNode]) -> Color {
        if action != .direct && action != .block, let pinnedNodeID {
            return nodes.contains(where: { $0.id == pinnedNodeID }) ? XenZTheme.violet : XenZTheme.amber
        }
        return serviceActionColor(action)
    }

    @MainActor
    private func setServiceRouting(group: ServiceRoutingGroup, action: ServiceRoutingAction, nodeID: UUID?) {
        HapticsManager.selection()
        let currentAction = subscriptionService.settings.serviceRoutingOverrides[group.rawValue] ?? .default
        let currentNodeID = subscriptionService.settings.serviceRoutingNodeIDs[group.rawValue]
        let nextAction: ServiceRoutingAction = nodeID != nil ? .proxy : action
        guard currentAction != nextAction || currentNodeID != nodeID else { return }

        subscriptionService.updateSettings { settings in
            if let nodeID {
                settings.serviceRoutingOverrides[group.rawValue] = .proxy
                settings.serviceRoutingNodeIDs[group.rawValue] = nodeID
            } else {
                settings.serviceRoutingNodeIDs.removeValue(forKey: group.rawValue)
                if action == .default {
                    settings.serviceRoutingOverrides.removeValue(forKey: group.rawValue)
                } else {
                    settings.serviceRoutingOverrides[group.rawValue] = action
                }
            }
        }

        let toastMessage: String = {
            if let nodeID,
               let node = subscriptionService.activeNodesForConfig.first(where: { $0.id == nodeID })
            {
                return "\(group.displayName) pinned to \(node.displayName)"
            }
            return "\(group.displayName): \(serviceActionTitle(action))"
        }()

        guard vpnManager.isConnected else {
            subscriptionService.showToast(toastMessage)
            return
        }
        let settings = subscriptionService.settings
        let nodes = subscriptionService.activeNodesForConfig
        let activeNodeID = subscriptionService.activeNodeID
        let activeSubscription = subscriptionService.activeSubscription
        Task {
            let ok = await vpnManager.hotReload(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
            if ok {
                _ = await vpnManager.flushLiveDNSCache()
                HapticsManager.connectSuccess()
            } else {
                HapticsManager.error()
            }
            subscriptionService.showToast(
                ok ? toastMessage : (vpnManager.lastError ?? String(localized: "Reload failed"))
            )
        }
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

    private var routeMatchTesterSection: some View {
        Section {
            HStack(spacing: 8) {
                TextField("ababank.com or youtube.com", text: $routeTestQuery)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .routeTest)
                    .submitLabel(.go)
                    .onSubmit { runRouteMatchTest() }
                    .font(.subheadline.monospaced())
                Button("Test") {
                    focusedField = nil
                    runRouteMatchTest()
                }
                .foregroundStyle(accent)
                .disabled(routeTestQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            if let result = routeTestResult {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Text(result.outboundTarget.uppercased())
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(routeTargetColor(result.outboundTarget), in: Capsule())
                        Text(result.ruleTag)
                            .font(.caption.monospaced())
                            .foregroundStyle(XenZTheme.textPrimary)
                            .lineLimit(1)
                        Spacer()
                        if result.isAllowlisted {
                            Text("Allowlisted")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(XenZTheme.emerald)
                        }
                    }
                    HStack {
                        Text("DNS Layer")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(result.dnsLayer)
                            .font(.caption2.monospaced())
                            .foregroundStyle(XenZTheme.textPrimary)
                    }
                    Text(result.reason)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)
            }
        } header: {
            Text("Interactive Route Match Tester")
        } footer: {
            Text("Previews which routing rule, DNS layer, allowlist bypass, and outbound match a domain or IP before connecting.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private func runRouteMatchTest() {
        let nodes = subscriptionService.activeNodesForConfig
        let tagMap = XrayConfigGenerator.outboundTagMap(for: nodes)
        let supportedTagSet = Set(nodes.compactMap { tagMap[$0.id] })
        var serviceNodeTags: [String: String] = [:]
        for group in ServiceRoutingGroup.allCases {
            let overrideAction = subscriptionService.settings.serviceRoutingOverrides[group.rawValue]
            guard overrideAction != .direct && overrideAction != .block else { continue }
            if let targetNodeID = subscriptionService.settings.serviceRoutingNodeIDs[group.rawValue],
               let targetTag = tagMap[targetNodeID],
               supportedTagSet.contains(targetTag)
            {
                serviceNodeTags[group.rawValue] = targetTag
            }
        }
        let activeTag = subscriptionService.activeNode?.displayName ?? "proxy"
        let warpTag = nodes.first(where: { $0.protocol == .wireguard })?.displayName
        routeTestResult = XrayConfigGenerator.simulateRouteMatch(
            input: routeTestQuery,
            settings: subscriptionService.settings,
            activeNodeTag: activeTag,
            warpNodeTag: warpTag,
            geoAssets: geoAssets,
            serviceNodeTags: serviceNodeTags
        )
    }

    private func routeTargetColor(_ target: String) -> Color {
        switch target.lowercased() {
        case "direct": return XenZTheme.emerald
        case "proxy": return accent
        case "warp": return XenZTheme.amber
        case "block": return XenZTheme.rose
        default: return XenZTheme.violet
        }
    }

    private var servicePresetsSection: some View {
        Section {
            if !normalizedQuery.isEmpty && filteredServicePresets.isEmpty {
                Text("No matching service presets.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(filteredServicePresets) { preset in
                    Button {
                        applyServicePreset(preset)
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: preset.iconName)
                                .font(.subheadline)
                                .foregroundStyle(actionColor(preset.action))
                                .frame(width: 24)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(preset.title)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(XenZTheme.textPrimary)
                                Text(preset.summary)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(preset.action.displayName.uppercased())
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(actionColor(preset.action), in: Capsule())
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
        } header: {
            Text("One-Tap Service Presets")
        } footer: {
            Text("Adds curated domain rules and AdBlock allowlist bypasses locally without loading monolithic geosite.dat.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var rulePackSection: some View {
        Section {
            Button {
                exportRulePack()
            } label: {
                Label("Export Verified Rule Pack (.json)", systemImage: "square.and.arrow.up")
                    .foregroundStyle(accent)
            }

            Button {
                showRulePackImporter = true
            } label: {
                Label("Import Verified Rule Pack (.json)", systemImage: "square.and.arrow.down")
                    .foregroundStyle(XenZTheme.emerald)
            }

            if let rulePackStatus {
                Text(rulePackStatus)
                    .font(.caption)
                    .foregroundStyle(rulePackIsError ? XenZTheme.rose : XenZTheme.emerald)
            }
        } header: {
            Text("Rule Pack Portability")
        } footer: {
            Text("Exports custom rules, bypass suffixes, service overrides, pinned service nodes, and AdBlock allowlist with version & SHA-256 verification.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private func applyServicePreset(_ preset: ServicePreset) {
        var addedRules = 0
        var replacedRules = 0
        var addedAllowlist = 0
        subscriptionService.updateSettings { s in
            for domain in preset.domains {
                let normalized = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard !normalized.isEmpty else { continue }
                let beforeCount = s.customRules.count
                s.customRules.removeAll {
                    $0.matchType == .domainSuffix &&
                        $0.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == normalized &&
                        $0.action != preset.action
                }
                let removedConflicts = beforeCount - s.customRules.count
                if removedConflicts > 0 {
                    replacedRules += removedConflicts
                }
                if let existingIdx = s.customRules.firstIndex(where: {
                    $0.matchType == .domainSuffix &&
                        $0.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == normalized &&
                        $0.action == preset.action
                }) {
                    if !s.customRules[existingIdx].enabled {
                        s.customRules[existingIdx].enabled = true
                        replacedRules += 1
                    }
                } else {
                    s.customRules.append(CustomRoutingRule(
                        matchType: .domainSuffix,
                        value: normalized,
                        action: preset.action,
                        enabled: true
                    ))
                    addedRules += 1
                }
            }
            for allow in preset.allowlistDomains {
                let normalized = allow.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard !normalized.isEmpty else { continue }
                if !s.adBlockAllowlist.contains(normalized) {
                    s.adBlockAllowlist.append(normalized)
                    addedAllowlist += 1
                }
            }
        }
        HapticsManager.selection()
        if addedRules == 0 && replacedRules == 0 && addedAllowlist == 0 {
            subscriptionService.showToast(String(localized: "Preset already applied"))
        } else if replacedRules > 0 {
            subscriptionService.showToast("Applied \(preset.title) (+\(addedRules), updated \(replacedRules))")
        } else {
            subscriptionService.showToast("Applied \(preset.title) (+\(addedRules) rules)")
        }
    }

    private func exportRulePack() {
        let s = subscriptionService.settings
        let doc = RulePackDocument(
            name: "XenZVPN Rule Pack",
            customRules: s.customRules,
            adBlockAllowlist: s.adBlockAllowlist,
            customBypassDomains: s.customBypassDomains,
            serviceRoutingOverrides: s.serviceRoutingOverrides,
            serviceRoutingNodeIDs: s.serviceRoutingNodeIDs
        )
        do {
            let data = try doc.encodeVerifiedJSON()
            rulePackDocument = BackupFileDocument(data: data)
            rulePackStatus = nil
            rulePackIsError = false
            showRulePackExporter = true
        } catch {
            rulePackIsError = true
            rulePackStatus = error.localizedDescription
        }
    }

    private func importRulePack(from url: URL) {
        Task {
            do {
                let doc = try await Task.detached(priority: .userInitiated) { () -> RulePackDocument in
                    let accessed = url.startAccessingSecurityScopedResource()
                    defer {
                        if accessed { url.stopAccessingSecurityScopedResource() }
                    }
                    let maxBytes = 2 * 1024 * 1024
                    if let fileSize = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize,
                       fileSize > maxBytes
                    {
                        throw NSError(domain: "RoutingRulesView", code: 413, userInfo: [
                            NSLocalizedDescriptionKey: "Rule Pack exceeds the 2 MB safety limit.",
                        ])
                    }
                    let data = try Data(contentsOf: url)
                    guard data.count <= maxBytes else {
                        throw NSError(domain: "RoutingRulesView", code: 413, userInfo: [
                            NSLocalizedDescriptionKey: "Rule Pack exceeds the 2 MB safety limit.",
                        ])
                    }
                    return try RulePackDocument.decodeAndVerify(data)
                }.value
                subscriptionService.updateSettings { s in
                    s.customRules = doc.customRules
                    s.adBlockAllowlist = doc.adBlockAllowlist
                    s.customBypassDomains = doc.customBypassDomains
                    s.serviceRoutingOverrides = doc.serviceRoutingOverrides
                    s.serviceRoutingNodeIDs = doc.serviceRoutingNodeIDs
                }
                bypassDomainsText = doc.customBypassDomains.joined(separator: ", ")
                rulePackIsError = false
                rulePackStatus = String(localized: "Rule Pack verified and imported.")
                HapticsManager.connectSuccess()
            } catch {
                rulePackIsError = true
                rulePackStatus = error.localizedDescription
                HapticsManager.error()
            }
        }
    }

    private func refreshGeoAssetInfo() {
        let store = SharedContainerStore.shared
        let avail = store.geoAssetAvailability
        geoAssets = avail
        geoIPSizeText = avail.hasGeoIP ? Self.formattedFileSize(at: store.geoIPURL) : nil
        geoSiteSizeText = avail.hasGeoSite ? Self.formattedFileSize(at: store.geoSiteURL) : nil
    }

    private static func formattedFileSize(at url: URL) -> String? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let bytes = attrs[.size] as? NSNumber,
              bytes.int64Value > 0
        else {
            return nil
        }
        return SubscriptionUserInfo.formatBytes(bytes.int64Value)
    }

    private func geoAssetStatusRow(title: LocalizedStringKey, installed: Bool, sizeText: String?) -> some View {
        HStack {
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
            refreshGeoAssetInfo()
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

    @MainActor
    private func setAdBlockEnabled(_ enabled: Bool) {
        guard enabled != subscriptionService.settings.adBlockEnabled else { return }
        subscriptionService.updateSettings { $0.adBlockEnabled = enabled }
        HapticsManager.selection()
        guard vpnManager.isConnected else {
            _ = vpnManager.clearStaleDNSCacheFilesIfStopped()
            return
        }
        let settings = subscriptionService.settings
        let nodes = subscriptionService.activeNodesForConfig
        let activeNodeID = subscriptionService.activeNodeID
        let activeSubscription = subscriptionService.activeSubscription
        Task {
            let ok = await vpnManager.hotReload(
                nodes: nodes,
                activeNodeID: activeNodeID,
                activeSubscription: activeSubscription,
                settings: settings
            )
            if ok {
                _ = await vpnManager.flushLiveDNSCache()
                HapticsManager.connectSuccess()
            } else {
                HapticsManager.error()
            }
            subscriptionService.showToast(
                ok
                    ? (enabled
                        ? String(localized: "Ad & Tracker Blocker enabled")
                        : String(localized: "Ad & Tracker Blocker disabled"))
                    : (vpnManager.lastError ?? String(localized: "Reload failed"))
            )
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
    private enum Field: Hashable {
        case name
        case url
    }

    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = ""
    @State private var url = ""
    @State private var action: CustomRuleAction = .block
    @State private var isSubmitting = false
    @State private var errorMessage: String?
    @State private var showInsecureHTTPConfirm = false
    @FocusState private var focusedField: Field?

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
                        .focused($focusedField, equals: .name)
                    TextField("https://example.com/rules.txt", text: $url)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .focused($focusedField, equals: .url)
                        .submitLabel(.done)
                        .onSubmit {
                            submit(allowInsecureHTTP: false)
                        }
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
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Add Remote Rule-Set")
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
        focusedField = nil
        guard !trimmedURL.isEmpty, !isSubmitting else { return }
        if !allowInsecureHTTP && SubscriptionService.isCleartextHTTP(trimmedURL) {
            showInsecureHTTPConfirm = true
            return
        }
        isSubmitting = true
        errorMessage = nil
        let resolvedName: String = {
            if !trimmedName.isEmpty { return trimmedName }
            if let parsed = URL(string: trimmedURL) {
                let last = parsed.lastPathComponent
                if !last.isEmpty && last != "/" {
                    return last
                }
                if let host = parsed.host, !host.isEmpty {
                    return host
                }
            }
            return "Rule Set"
        }()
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
    @FocusState private var isValueFocused: Bool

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
                        .focused($isValueFocused)
                        .submitLabel(.done)
                        .onSubmit {
                            saveRule()
                        }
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
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Add Routing Rule")
            .navigationBarTitleDisplayMode(.inline)
            .onDisappear {
                isValueFocused = false
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        isValueFocused = false
                        dismiss()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Add") {
                        saveRule()
                    }
                    .disabled(normalizedValue == nil)
                }
            }
        }
    }

    private func saveRule() {
        isValueFocused = false
        guard let finalValue = normalizedValue else { return }
        subscriptionService.addCustomRule(CustomRoutingRule(
            matchType: matchType,
            value: finalValue,
            action: action,
            enabled: true
        ))
        dismiss()
    }
}

extension RoutingRulesView {
    private static let seaBypassCountries: [RegionalBypassCountry] = [.vn, .th, .sg, .id]

    private var regionalBypassPacksSection: some View {
        let khPack = RegionalBypassCountry.kh
        let activeCountry = subscriptionService.settings.regionalBypass

        return Section {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Text(khPack.flag)
                        .font(.title3)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text("Cambodia (.kh) Direct Pack")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(XenZTheme.textPrimary)
                            Text("FEATURED")
                                .font(.system(size: 9, weight: .bold))
                                .foregroundStyle(XenZTheme.emerald)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(XenZTheme.emerald.opacity(0.14), in: Capsule())
                        }
                        Text("\(khPack.curatedBypassDomains.count) banking, telecom & delivery domains + \(khPack.staticRegionalIPv4CIDRs.count) static IPv4 prefixes")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 6)
                    Button {
                        selectRegionalBypassPack(activeCountry == .kh ? .none : .kh)
                    } label: {
                        Text(activeCountry == .kh ? "Active" : "Use KH")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(activeCountry == .kh ? XenZTheme.onAccent : accent)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(activeCountry == .kh ? XenZTheme.emerald : accent.opacity(0.14), in: Capsule())
                    }
                    .buttonStyle(.plain)
                }

                Text(khPack.curatedBypassDomains.prefix(6).joined(separator: ", ") + "…")
                    .font(.caption2.monospaced())
                    .foregroundStyle(XenZTheme.textSecondary)
                    .lineLimit(2)
            }
            .padding(.vertical, 2)

            ForEach(Self.seaBypassCountries) { country in
                let isSelected = activeCountry == country
                HStack(spacing: 10) {
                    Text(country.flag)
                        .font(.body)
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(country.displayName) (\(country.countryTLDSuffix ?? ""))")
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(XenZTheme.textPrimary)
                        Text("\(country.curatedBypassDomains.count) curated direct domains")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        selectRegionalBypassPack(isSelected ? .none : country)
                    } label: {
                        Text(isSelected ? "Active" : "Switch")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(isSelected ? XenZTheme.onAccent : accent)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(isSelected ? XenZTheme.emerald : accent.opacity(0.12), in: Capsule())
                    }
                    .buttonStyle(.plain)
                }
            }

            if activeCountry != .none && activeCountry != .kh && !Self.seaBypassCountries.contains(activeCountry) {
                HStack {
                    Text("\(activeCountry.label) Active")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.emerald)
                    Spacer()
                    Text("\(activeCountry.curatedBypassDomains.count) domains")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Button("Off") {
                        selectRegionalBypassPack(.none)
                    }
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(XenZTheme.rose)
                }
            }
        } header: {
            Text("Built-In Regional Direct Bypass Packs")
        } footer: {
            Text("Pre-bundled offline bypass packs avoid loading monolithic geoip.dat/geosite.dat files while keeping local banking, telecom, and delivery apps fast.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private func selectRegionalBypassPack(_ country: RegionalBypassCountry) {
        HapticsManager.selection()
        subscriptionService.updateSettings { $0.regionalBypass = country }
        let message = country == .none
            ? String(localized: "Regional direct bypass disabled")
            : "Regional bypass set to \(country.label)"
        subscriptionService.showToast(message)
        if vpnManager.isConnected {
            let nodes = subscriptionService.activeNodesForConfig
            let activeNodeID = subscriptionService.activeNodeID
            let activeSub = subscriptionService.activeSubscription
            let settings = subscriptionService.settings
            Task {
                _ = await vpnManager.hotReload(
                    nodes: nodes,
                    activeNodeID: activeNodeID,
                    activeSubscription: activeSub,
                    settings: settings
                )
            }
        }
    }

    private var networkAutoProfilesSection: some View {
        let profiles = subscriptionService.settings.networkAutoProfiles
        let allNodes = subscriptionService.activeNodesForConfig

        return Section {
            if profiles.isEmpty {
                Text("Automate VPN actions when joining a specific Wi-Fi SSID or switching to Cellular.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(profiles) { profile in
                    HStack(spacing: 10) {
                        Toggle("", isOn: Binding(
                            get: { profile.enabled },
                            set: { enabled in
                                HapticsManager.selection()
                                subscriptionService.updateSettings { s in
                                    if let idx = s.networkAutoProfiles.firstIndex(where: { $0.id == profile.id }) {
                                        s.networkAutoProfiles[idx].enabled = enabled
                                    }
                                }
                            }
                        ))
                        .labelsHidden()
                        .tint(accent)

                        Image(systemName: profile.matchType == .wifiSSID ? "wifi" : "antenna.radiowaves.left.and.right")
                            .font(.caption)
                            .foregroundStyle(profile.enabled ? accent : .secondary)
                            .frame(width: 20)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(profile.name)
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(profile.enabled ? XenZTheme.textPrimary : .secondary)
                                .lineLimit(1)
                            HStack(spacing: 5) {
                                Text(profile.matchType == .wifiSSID ? (profile.ssid.isEmpty ? "Any SSID" : profile.ssid) : "Cellular")
                                    .font(.caption2.monospaced())
                                if let nodeID = profile.nodeID,
                                   let node = allNodes.first(where: { $0.id == nodeID })
                                {
                                    Text("• \(node.displayName)")
                                        .font(.caption2)
                                        .lineLimit(1)
                                }
                            }
                            .foregroundStyle(.secondary)
                        }

                        Spacer(minLength: 6)

                        Text(autoProfileActionBadge(profile))
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(autoProfileActionColor(profile.action), in: Capsule())
                    }
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            subscriptionService.updateSettings { s in
                                s.networkAutoProfiles.removeAll { $0.id == profile.id }
                            }
                        } label: {
                            Label("Delete", systemImage: "trash")
                        }
                    }
                }
            }

            Button {
                focusedField = nil
                activeSheet = .addNetworkProfile
            } label: {
                Label("Add Network Auto-Profile", systemImage: "plus.circle.fill")
                    .foregroundStyle(accent)
            }
        } header: {
            Text("Per-Network Auto-Profiles (\(profiles.count))")
        } footer: {
            Text("Trigger Connect, Disconnect, or Routing Mode changes per Wi-Fi SSID or Cellular network. Wi-Fi SSID matching requires Location/Wi-Fi entitlement.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private func autoProfileActionBadge(_ profile: NetworkAutoProfile) -> String {
        switch profile.action {
        case .connect: return "CONNECT"
        case .disconnect: return "DISCONNECT"
        case .switchMode:
            if let mode = profile.routingMode {
                return mode.displayName.uppercased()
            }
            return "MODE"
        }
    }

    private func autoProfileActionColor(_ action: NetworkAutoProfile.Action) -> Color {
        switch action {
        case .connect: return XenZTheme.emerald
        case .disconnect: return XenZTheme.rose
        case .switchMode: return accent
        }
    }

    private var splitDNSDomainsSection: some View {
        let pairs = subscriptionService.settings.splitDNSDomains
            .sorted { $0.key.localizedCaseInsensitiveCompare($1.key) == .orderedAscending }

        return Section {
            if pairs.isEmpty {
                Text("Route specific domains (e.g. corp.example.com or .kh) to a dedicated DNS resolver.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(pairs, id: \.key) { domain, dnsServer in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(domain)
                                .font(.subheadline.monospaced().weight(.medium))
                                .foregroundStyle(XenZTheme.textPrimary)
                                .lineLimit(1)
                            Text(dnsServer)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            subscriptionService.updateSettings { s in
                                s.splitDNSDomains.removeValue(forKey: domain)
                            }
                        } label: {
                            Image(systemName: "trash")
                                .font(.caption)
                                .foregroundStyle(XenZTheme.rose)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Delete Split DNS \(domain)")
                    }
                    .swipeActions(edge: .trailing) {
                        Button(role: .destructive) {
                            subscriptionService.updateSettings { s in
                                s.splitDNSDomains.removeValue(forKey: domain)
                            }
                        } label: {
                            Label("Delete", systemImage: "trash")
                        }
                    }
                }
            }

            Button {
                focusedField = nil
                activeSheet = .addSplitDNS
            } label: {
                Label("Add Split DNS Rule", systemImage: "plus.circle.fill")
                    .foregroundStyle(accent)
            }
        } header: {
            Text("Split DNS per Domain (\(pairs.count))")
        } footer: {
            Text("Overrides DNS server resolution for matching domains on both Xray-core and sing-box (supports local, IP, DoH, and DoT).")
        }
        .listRowBackground(XenZTheme.card)
    }
}

private struct AddNetworkAutoProfileSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var name = ""
    @State private var matchType: NetworkAutoProfile.MatchType = .wifiSSID
    @State private var ssid = ""
    @State private var action: NetworkAutoProfile.Action = .connect
    @State private var routingMode: RoutingMode = .rule
    @State private var useSpecificMode = false
    @State private var selectedNodeID: UUID?
    @State private var enabled = true

    private var canSave: Bool {
        if matchType == .wifiSSID {
            return !ssid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return true
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Profile Match") {
                    TextField("Profile Name (e.g. Home Wi-Fi)", text: $name)
                    Picker("Network Type", selection: $matchType) {
                        Text("Wi-Fi SSID").tag(NetworkAutoProfile.MatchType.wifiSSID)
                        Text("Cellular").tag(NetworkAutoProfile.MatchType.cellular)
                    }
                    .pickerStyle(.segmented)

                    if matchType == .wifiSSID {
                        TextField("Exact Wi-Fi SSID", text: $ssid)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.subheadline.monospaced())
                    }
                }
                .listRowBackground(XenZTheme.card)

                Section("Action") {
                    Picker("Action", selection: $action) {
                        Text("Connect").tag(NetworkAutoProfile.Action.connect)
                        Text("Disconnect").tag(NetworkAutoProfile.Action.disconnect)
                        Text("Switch Mode").tag(NetworkAutoProfile.Action.switchMode)
                    }
                    .pickerStyle(.segmented)

                    if action == .switchMode {
                        Picker("Routing Mode", selection: $routingMode) {
                            ForEach(RoutingMode.allCases) { mode in
                                Text(mode.displayName).tag(mode)
                            }
                        }
                    } else if action == .connect {
                        Toggle("Override Routing Mode", isOn: $useSpecificMode)
                        if useSpecificMode {
                            Picker("Routing Mode", selection: $routingMode) {
                                ForEach(RoutingMode.allCases) { mode in
                                    Text(mode.displayName).tag(mode)
                                }
                            }
                        }
                    }

                    if action != .disconnect && !subscriptionService.activeNodesForConfig.isEmpty {
                        Picker("Assign Node (Optional)", selection: $selectedNodeID) {
                            Text("Keep Current Node").tag(UUID?.none)
                            ForEach(subscriptionService.activeNodesForConfig) { node in
                                let suffix = node.isXraySupported ? "" : " • SB"
                                Text("\(node.displayName) (\(node.protocol.shortTag)\(suffix))")
                                    .tag(Optional(node.id))
                            }
                        }
                    }

                    Toggle("Enabled", isOn: $enabled)
                }
                .listRowBackground(XenZTheme.card)
            }
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Add Network Profile")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        saveProfile()
                    }
                    .disabled(!canSave)
                }
            }
        }
    }

    private func saveProfile() {
        let trimmedSSID = ssid.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackName = matchType == .wifiSSID ? (trimmedSSID.isEmpty ? "Wi-Fi Profile" : trimmedSSID) : "Cellular Profile"
        let profile = NetworkAutoProfile(
            name: trimmedName.isEmpty ? fallbackName : trimmedName,
            matchType: matchType,
            ssid: matchType == .wifiSSID ? trimmedSSID : "",
            action: action,
            routingMode: (action == .switchMode || (action == .connect && useSpecificMode)) ? routingMode : nil,
            nodeID: action == .disconnect ? nil : selectedNodeID,
            enabled: enabled
        )
        subscriptionService.updateSettings { s in
            s.networkAutoProfiles.append(profile)
        }
        HapticsManager.selection()
        subscriptionService.showToast("Added auto-profile \"\(profile.name)\"")
        dismiss()
    }
}

private struct AddSplitDNSDomainSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var domainText = ""
    @State private var dnsServerText = "local"

    private var normalizedDomain: String? {
        AdBlockRules.normalizeDomain(domainText)
    }

    private var trimmedDNS: String {
        dnsServerText.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var canSave: Bool {
        normalizedDomain != nil && !trimmedDNS.isEmpty
    }

    private let quickResolvers: [(label: String, value: String)] = [
        ("local", "local"),
        ("1.1.1.1", "1.1.1.1"),
        ("8.8.8.8", "8.8.8.8"),
        ("AdGuard DoH", "https://dns.adguard-dns.com/dns-query"),
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section("Domain & Resolver") {
                    TextField("Domain (e.g. corp.example.com or .kh)", text: $domainText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.subheadline.monospaced())

                    if !domainText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && normalizedDomain == nil {
                        Text("Enter a valid domain suffix (without spaces or URL path).")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.rose)
                    }

                    TextField("DNS Server (local, 1.1.1.1, https://…)", text: $dnsServerText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.subheadline.monospaced())
                }
                .listRowBackground(XenZTheme.card)

                Section("Quick Resolvers") {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(quickResolvers, id: \.value) { item in
                                Button {
                                    dnsServerText = item.value
                                    HapticsManager.selection()
                                } label: {
                                    Text(item.label)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(trimmedDNS == item.value ? XenZTheme.onAccent : accent)
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 6)
                                        .background(trimmedDNS == item.value ? accent : accent.opacity(0.12), in: Capsule())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
                .listRowBackground(XenZTheme.card)
            }
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .navigationTitle("Add Split DNS Rule")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        saveSplitDNS()
                    }
                    .disabled(!canSave)
                }
            }
        }
    }

    private func saveSplitDNS() {
        guard let domain = normalizedDomain, !trimmedDNS.isEmpty else { return }
        subscriptionService.updateSettings { s in
            s.splitDNSDomains[domain] = trimmedDNS
        }
        HapticsManager.selection()
        subscriptionService.showToast("Split DNS saved for \(domain)")
        dismiss()
    }
}

