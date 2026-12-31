import Foundation
import SwiftUI
import XenZCore

struct FixBrokenDomainSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    let targetDomain: String
    let observedAction: String?
    let observedRule: String?
    let observedResolver: String?

    init(
        targetDomain: String,
        observedAction: String? = nil,
        observedRule: String? = nil,
        observedResolver: String? = nil
    ) {
        self.targetDomain = targetDomain
        self.observedAction = observedAction
        self.observedRule = observedRule
        self.observedResolver = observedResolver
    }

    private var normalizedHost: String {
        let trimmed = targetDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let extracted: String
        if trimmed.contains("://"),
           let url = URL(string: trimmed),
           let host = url.host,
           !host.isEmpty
        {
            extracted = VPNNode.normalizeHost(host)
        } else {
            extracted = VPNNode.normalizeHost(trimmed)
        }
        let lower = extracted.lowercased()
        if XrayConfigGenerator.isIPAddress(lower) {
            return lower
        }
        return AdBlockRules.normalizeDomain(lower) ?? lower.trimmingCharacters(in: CharacterSet(charactersIn: "."))
    }

    private var isIP: Bool {
        XrayConfigGenerator.isIPAddress(normalizedHost)
    }

    private var ipCIDRValue: String {
        normalizedHost.contains(":") ? "\(normalizedHost)/128" : "\(normalizedHost)/32"
    }

    private var effectiveRemoteDNSHost: String? {
        let remote = subscriptionService.settings.effectiveRemoteDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !remote.isEmpty, let url = URL(string: remote), let host = url.host?.lowercased(), !host.isEmpty else {
            return nil
        }
        return host
    }

    private var isAdGuardDoHActive: Bool {
        let preset = subscriptionService.settings.dnsPreset
        if preset == .adguard || preset == .adguardFamily || preset == .adguardPrivate {
            return true
        }
        guard let host = effectiveRemoteDNSHost else { return false }
        return host == "dns.adguard-dns.com"
            || host == "family.adguard-dns.com"
            || host == "d.adguard-dns.com"
    }

    private var isFilteringDNSActive: Bool {
        if subscriptionService.settings.dnsPreset.isFiltering {
            return true
        }
        guard let host = effectiveRemoteDNSHost else { return false }
        return host == "dns.adguard-dns.com"
            || host == "family.adguard-dns.com"
            || host == "d.adguard-dns.com"
            || host == "dns.nextdns.io"
            || host == "freedns.controld.com"
            || host == "dns.quad9.net"
            || host == "1.1.1.2"
    }

    private var filteringDNSStatusText: String {
        if isAdGuardDoHActive {
            return "AdGuard DoH (Active)"
        }
        if isFilteringDNSActive {
            if let host = effectiveRemoteDNSHost {
                return "Filtering DoH (\(host))"
            }
            return "Filtering DoH (Active)"
        }
        return "Unfiltered"
    }

    private var isCurrentlyInAllowlist: Bool {
        guard !isIP, !normalizedHost.isEmpty else { return false }
        return AdBlockRules.isDomainAllowlisted(normalizedHost, allowlist: subscriptionService.settings.adBlockAllowlist)
    }

    private var isCurrentlyInBypassDomains: Bool {
        guard !isIP, !normalizedHost.isEmpty else { return false }
        return AdBlockRules.isDomainAllowlisted(normalizedHost, allowlist: subscriptionService.settings.customBypassDomains)
    }

    private var simulatedMatch: XrayConfigGenerator.RouteMatchResult {
        let activeTag = subscriptionService.activeNode?.displayName ?? "proxy"
        let warpTag = subscriptionService.activeNodesForConfig.first(where: { $0.protocol == .wireguard })?.displayName
        let geoAssets = SharedContainerStore.shared.geoAssetAvailability
        return XrayConfigGenerator.simulateRouteMatch(
            input: normalizedHost,
            settings: subscriptionService.settings,
            activeNodeTag: activeTag,
            warpNodeTag: warpTag,
            geoAssets: geoAssets
        )
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    if normalizedHost.isEmpty {
                        emptyTargetCard
                    } else {
                        diagnosticCard
                        remediationSection
                    }
                }
                .padding(16)
            }
            .background(XenZTheme.background)
            .navigationTitle("Fix Broken App / Domain")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    private var emptyTargetCard: some View {
        VStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.title2)
                .foregroundStyle(XenZTheme.amber)
            Text("No valid domain or IP address available to diagnose.")
                .font(.subheadline)
                .foregroundStyle(XenZTheme.textSecondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(24)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var diagnosticCard: some View {
        let match = simulatedMatch
        let targetTint = outboundColor(match.outboundTarget)

        return VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 10) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Target Host")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(XenZTheme.textSecondary)
                    Text(normalizedHost)
                        .font(.headline.monospaced())
                        .foregroundStyle(XenZTheme.textPrimary)
                        .textSelection(.enabled)
                }
                Spacer(minLength: 8)
                pill(isIP ? "IP" : "DOMAIN", color: accent)
            }

            if hasObservedContext {
                Divider().overlay(XenZTheme.cardBorder.opacity(0.6))
                VStack(spacing: 6) {
                    if let action = nonEmpty(observedAction) {
                        infoRow("Observed Status", action, valueColor: observedStatusColor(action))
                    }
                    if let rule = nonEmpty(observedRule) {
                        infoRow("Observed Rule", rule, valueColor: XenZTheme.textPrimary)
                    }
                    if let resolver = nonEmpty(observedResolver) {
                        infoRow("Observed Resolver", resolver, valueColor: XenZTheme.textPrimary)
                    }
                }
            }

            Divider().overlay(XenZTheme.cardBorder.opacity(0.6))

            VStack(spacing: 6) {
                infoRow("Matched Rule", match.ruleTag, valueColor: XenZTheme.textPrimary)
                infoRow("Simulated Outbound", match.outboundTarget.uppercased(), valueColor: targetTint)
                infoRow("DNS Layer", match.dnsLayer, valueColor: XenZTheme.textPrimary)
                infoRow(
                    "AdBlock Filter",
                    subscriptionService.settings.adBlockEnabled ? "On" : "Off",
                    valueColor: subscriptionService.settings.adBlockEnabled ? XenZTheme.amber : XenZTheme.textSecondary
                )
                infoRow(
                    "Filtering DNS",
                    filteringDNSStatusText,
                    valueColor: isFilteringDNSActive ? XenZTheme.amber : XenZTheme.emerald
                )
                if !isIP {
                    infoRow(
                        "Allowlist Status",
                        isCurrentlyInAllowlist ? "Allowlisted" : "Not Allowlisted",
                        valueColor: isCurrentlyInAllowlist ? XenZTheme.emerald : XenZTheme.textSecondary
                    )
                }
            }

            Text(match.reason)
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var remediationSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("One-Tap Remediations")
                .font(.caption.weight(.semibold))
                .foregroundStyle(XenZTheme.textSecondary)
                .padding(.horizontal, 4)

            remediationButton(
                icon: "arrow.uturn.right.circle.fill",
                tint: XenZTheme.emerald,
                title: isIP ? "Bypass Direct (Direct IP Rule)" : "Bypass Direct (Local DNS + Direct)",
                subtitle: isIP
                    ? "Adds a direct IP/CIDR rule for \(ipCIDRValue) and removes conflicting block rules."
                    : "Adds to Custom Bypass Domains, allowlists from AdBlock/filtering DoH if active, and removes conflicting block rules.",
                badge: isCurrentlyInBypassDomains ? "ACTIVE" : nil,
                isDisabled: false,
                action: applyBypassDirect
            )

            VStack(alignment: .leading, spacing: 6) {
                remediationButton(
                    icon: "checkmark.shield.fill",
                    tint: accent,
                    title: "3-Layer AdBlock Allowlist (Unblock via Proxy)",
                    subtitle: "Bypasses Layer 1 AdBlock routing, Layer 2 dns-out, and Layer 3 filtering DoH (incl. AdGuard), and removes conflicting block rules.",
                    badge: isCurrentlyInAllowlist ? "ALLOWLISTED" : nil,
                    isDisabled: isIP,
                    action: applyAdBlockAllowlist
                )
                if isIP {
                    Text("Allowlist applies to domain names only. Use Bypass Direct or Force Proxy for IP addresses.")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.textSecondary)
                        .padding(.horizontal, 4)
                } else if isCurrentlyInBypassDomains {
                    Text("Note: This domain is also in Direct Bypass, so allowlisted traffic routes direct until you use Force Proxy.")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.amber)
                        .padding(.horizontal, 4)
                }
            }

            remediationButton(
                icon: "bolt.shield.fill",
                tint: XenZTheme.violet,
                title: "Force Proxy (Override Direct/Regional Bypass)",
                subtitle: "Removes from direct bypass and exact direct/block rules, then adds an explicit Proxy \(isIP ? "IP/CIDR" : "domain suffix") rule.",
                badge: nil,
                isDisabled: false,
                action: applyForceProxy
            )
        }
    }

    private func remediationButton(
        icon: String,
        tint: Color,
        title: String,
        subtitle: String,
        badge: String?,
        isDisabled: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: icon)
                    .font(.title3)
                    .foregroundStyle(isDisabled ? XenZTheme.textSecondary : tint)
                    .padding(.top, 2)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text(title)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(isDisabled ? XenZTheme.textSecondary : XenZTheme.textPrimary)
                            .multilineTextAlignment(.leading)
                        if let badge {
                            pill(badge, color: tint)
                        }
                    }
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.textSecondary)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 4)

                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.textSecondary.opacity(isDisabled ? 0.4 : 0.9))
                    .padding(.top, 4)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
            .overlay(
                RoundedRectangle(cornerRadius: 16)
                    .stroke(isDisabled ? XenZTheme.cardBorder.opacity(0.6) : tint.opacity(0.35), lineWidth: 1)
            )
            .opacity(isDisabled ? 0.65 : 1.0)
        }
        .buttonStyle(.plain)
        .disabled(isDisabled)
    }

    private func infoRow(_ label: String, _ value: String, valueColor: Color) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced().weight(.medium))
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
        }
    }

    private func pill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 9, weight: .bold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
    }

    private var hasObservedContext: Bool {
        nonEmpty(observedAction) != nil || nonEmpty(observedRule) != nil || nonEmpty(observedResolver) != nil
    }

    private func nonEmpty(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func outboundColor(_ target: String) -> Color {
        switch target.lowercased() {
        case "direct": return XenZTheme.emerald
        case "proxy": return accent
        case "warp": return XenZTheme.amber
        case "block": return XenZTheme.rose
        default: return XenZTheme.textSecondary
        }
    }

    private func observedStatusColor(_ status: String) -> Color {
        switch status.lowercased() {
        case "blocked", "dropped", "error", "block":
            return XenZTheme.rose
        case "direct":
            return XenZTheme.amber
        case "resolved", "proxy":
            return XenZTheme.emerald
        default:
            return accent
        }
    }

    private func normalizedDomainKey(_ raw: String) -> String {
        AdBlockRules.normalizeDomain(raw) ?? raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private func customRuleMatchesTarget(_ rule: CustomRoutingRule, host: String, isIP: Bool, cidrValue: String) -> Bool {
        let trimmedValue = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmedValue.isEmpty else { return false }
        if isIP {
            guard rule.matchType == .ipCIDR else { return false }
            let cleanRule = VPNNode.normalizeHost(trimmedValue).lowercased()
            return cleanRule == host || cleanRule == cidrValue.lowercased()
        }
        guard rule.matchType != .ipCIDR else { return false }
        let val = AdBlockRules.normalizeDomain(trimmedValue) ?? trimmedValue.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !val.isEmpty else { return false }
        switch rule.matchType {
        case .domain:
            return host == val
        case .domainSuffix:
            return host == val || host.hasSuffix("." + val)
        case .domainKeyword:
            return host.contains(val)
        case .ipCIDR:
            return false
        }
    }

    private func customRuleMatchesExactValue(_ rule: CustomRoutingRule, host: String, isIP: Bool, cidrValue: String) -> Bool {
        let trimmedValue = rule.value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmedValue.isEmpty else { return false }
        if isIP {
            guard rule.matchType == .ipCIDR else { return false }
            let cleanRule = VPNNode.normalizeHost(trimmedValue).lowercased()
            return cleanRule == host || cleanRule == cidrValue.lowercased()
        }
        guard rule.matchType != .ipCIDR else { return false }
        let val = AdBlockRules.normalizeDomain(trimmedValue) ?? trimmedValue.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return val == host
    }

    private func applyBypassDirect() {
        let host = normalizedHost
        guard !host.isEmpty else { return }
        let ipMode = isIP
        let cidr = ipCIDRValue
        let shouldAlsoAllowlist = !ipMode && (subscriptionService.settings.adBlockEnabled || isFilteringDNSActive)

        subscriptionService.updateSettings { s in
            if ipMode {
                s.customRules.removeAll { rule in
                    (rule.enabled && rule.action == .block && customRuleMatchesTarget(rule, host: host, isIP: true, cidrValue: cidr)) ||
                        (rule.matchType == .ipCIDR && customRuleMatchesExactValue(rule, host: host, isIP: true, cidrValue: cidr))
                }
                s.customRules.insert(
                    CustomRoutingRule(matchType: .ipCIDR, value: cidr, action: .direct, enabled: true),
                    at: 0
                )
            } else {
                if !s.customBypassDomains.contains(where: { normalizedDomainKey($0) == host }) {
                    s.customBypassDomains.append(host)
                }
                if shouldAlsoAllowlist && !s.adBlockAllowlist.contains(where: { normalizedDomainKey($0) == host }) {
                    s.adBlockAllowlist.append(host)
                }
                s.customRules.removeAll { rule in
                    rule.enabled && rule.action == .block && customRuleMatchesTarget(rule, host: host, isIP: false, cidrValue: cidr)
                }
            }
        }
        finishAndReload(message: "Bypass Direct: \(host)")
    }

    private func applyAdBlockAllowlist() {
        let host = normalizedHost
        guard !host.isEmpty, !isIP else { return }
        let cidr = ipCIDRValue

        subscriptionService.updateSettings { s in
            if !s.adBlockAllowlist.contains(where: { normalizedDomainKey($0) == host }) {
                s.adBlockAllowlist.append(host)
            }
            s.customRules.removeAll { rule in
                rule.enabled && rule.action == .block && customRuleMatchesTarget(rule, host: host, isIP: false, cidrValue: cidr)
            }
        }
        finishAndReload(message: "Allowlisted: \(host)")
    }

    private func applyForceProxy() {
        let host = normalizedHost
        guard !host.isEmpty else { return }
        let ipMode = isIP
        let cidr = ipCIDRValue
        let matchType: CustomRuleMatchType = ipMode ? .ipCIDR : .domainSuffix
        let ruleValue = ipMode ? cidr : host

        subscriptionService.updateSettings { s in
            if !ipMode {
                s.customBypassDomains.removeAll { normalizedDomainKey($0) == host }
            }
            s.customRules.removeAll { rule in
                let matchesExact = customRuleMatchesExactValue(rule, host: host, isIP: ipMode, cidrValue: cidr)
                let conflictsAction = rule.action == .direct || rule.action == .block
                let sameIdentity = rule.matchType == matchType && rule.value.caseInsensitiveCompare(ruleValue) == .orderedSame
                return (conflictsAction && matchesExact) || sameIdentity
            }
            s.customRules.insert(
                CustomRoutingRule(matchType: matchType, value: ruleValue, action: .proxy, enabled: true),
                at: 0
            )
        }
        finishAndReload(message: "Force Proxy: \(host)")
    }

    private func finishAndReload(message: String) {
        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        if vpnManager.isConnected {
            subscriptionService.showToast("\(message) — applying live…")
            let nodes = subscriptionService.activeNodesForConfig
            let activeNodeID = subscriptionService.activeNodeID
            let activeSubscription = subscriptionService.activeSubscription
            let settings = subscriptionService.settings
            Task { @MainActor in
                await vpnManager.hotReload(
                    nodes: nodes,
                    activeNodeID: activeNodeID,
                    activeSubscription: activeSubscription,
                    settings: settings
                )
            }
        } else {
            subscriptionService.showToast(message)
        }
        dismiss()
    }
}
