import SwiftUI
import XenZCore

struct NodeSecurityScannerView: View {
    private enum Severity: Int, Comparable, CaseIterable, Identifiable, Sendable {
        case critical = 0
        case warning = 1
        case ok = 2

        var id: Int { rawValue }

        static func < (lhs: Severity, rhs: Severity) -> Bool {
            lhs.rawValue < rhs.rawValue
        }

        var label: String {
            switch self {
            case .critical: return "Critical"
            case .warning: return "Warning"
            case .ok: return "OK"
            }
        }

        var iconName: String {
            switch self {
            case .critical: return "xmark.shield.fill"
            case .warning: return "exclamationmark.triangle.fill"
            case .ok: return "checkmark.shield.fill"
            }
        }

        var color: Color {
            switch self {
            case .critical: return XenZTheme.rose
            case .warning: return XenZTheme.amber
            case .ok: return XenZTheme.emerald
            }
        }
    }

    private enum FilterMode: String, CaseIterable, Identifiable, Sendable {
        case all = "All"
        case critical = "Critical"
        case warning = "Warning"
        case ok = "OK"

        var id: String { rawValue }
    }

    private struct SecurityFinding: Identifiable, Sendable {
        let id: String
        let severity: Severity
        let title: String
        let detail: String
    }

    private struct ScannedNodeResult: Identifiable, Sendable {
        let id: UUID
        let subscriptionID: UUID
        let subscriptionName: String
        let node: VPNNode
        let findings: [SecurityFinding]

        var highestSeverity: Severity {
            findings.map(\.severity).min() ?? .ok
        }

        var canClearAllowInsecure: Bool {
            node.tls?.insecure == true
        }
    }

    private struct EditorTarget: Identifiable {
        let id: UUID
        let node: VPNNode
        let subscriptionID: UUID
    }

    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    @State private var filter: FilterMode = .all
    @State private var editingTarget: EditorTarget?
    @State private var lastScannedAt = Date()

    private static let weakShadowsocksCiphers: Set<String> = [
        "none", "plain", "dummy",
        "rc4", "rc4-md5",
        "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
        "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
        "bf-cfb", "des-cfb", "cast5-cfb", "idea-cfb", "seed-cfb",
        "camellia-128-cfb", "camellia-192-cfb", "camellia-256-cfb",
        "salsa20", "chacha20", "chacha20-ietf",
    ]

    private static let modernShadowsocksCiphers: Set<String> = [
        "aes-128-gcm", "aead_aes_128_gcm",
        "aes-256-gcm", "aead_aes_256_gcm",
        "chacha20-ietf-poly1305", "chacha20-poly1305", "aead_chacha20_poly1305",
        "xchacha20-ietf-poly1305", "xchacha20-poly1305", "aead_xchacha20_poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    ]

    private var scanResults: [ScannedNodeResult] {
        var items: [ScannedNodeResult] = []
        for sub in subscriptionService.subscriptions {
            for node in sub.nodes {
                let findings = Self.auditNode(node)
                items.append(ScannedNodeResult(
                    id: node.id,
                    subscriptionID: sub.id,
                    subscriptionName: sub.name,
                    node: node,
                    findings: findings
                ))
            }
        }
        return items.sorted { lhs, rhs in
            if lhs.highestSeverity != rhs.highestSeverity {
                return lhs.highestSeverity < rhs.highestSeverity
            }
            return lhs.node.displayName.localizedCaseInsensitiveCompare(rhs.node.displayName) == .orderedAscending
        }
    }

    private var dnsEndpointFindings: [SecurityFinding] {
        Self.auditDNSEndpoints(settings: subscriptionService.settings)
    }

    private var criticalCount: Int {
        scanResults.filter { $0.highestSeverity == .critical }.count
            + dnsEndpointFindings.filter { $0.severity == .critical }.count
    }

    private var warningCount: Int {
        scanResults.filter { $0.highestSeverity == .warning }.count
            + dnsEndpointFindings.filter { $0.severity == .warning }.count
    }

    private var okCount: Int {
        scanResults.filter { $0.highestSeverity == .ok }.count
    }

    private var insecureFlaggedNodes: [ScannedNodeResult] {
        scanResults.filter(\.canClearAllowInsecure)
    }

    private var filteredResults: [ScannedNodeResult] {
        switch filter {
        case .all: return scanResults
        case .critical: return scanResults.filter { $0.highestSeverity == .critical }
        case .warning: return scanResults.filter { $0.highestSeverity == .warning }
        case .ok: return scanResults.filter { $0.highestSeverity == .ok }
        }
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                summaryCard
                quickHardeningCard
                dnsAuditCard
                filterBar
                nodesListSection
            }
            .padding(16)
        }
        .background(XenZTheme.background)
        .navigationTitle("Node Security Scanner")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    lastScannedAt = Date()
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.showToast("Scanned \(scanResults.count) node(s)")
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .accessibilityLabel("Rescan Nodes")
            }
        }
        .sheet(item: $editingTarget) { target in
            NodeEditorSheet(editingNode: target.node, subscriptionID: target.subscriptionID)
        }
    }

    private var summaryCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Security Audit Summary", systemImage: "checkmark.shield.fill")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text("\(scanResults.count) nodes")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            HStack(spacing: 10) {
                severityTile(label: "Critical", count: criticalCount, color: XenZTheme.rose, target: .critical)
                severityTile(label: "Warning", count: warningCount, color: XenZTheme.amber, target: .warning)
                severityTile(label: "OK", count: okCount, color: XenZTheme.emerald, target: .ok)
            }

            Text("Scanned \(subscriptionService.subscriptions.count) profile(s) plus DNS endpoints • \(lastScannedAt.formatted(date: .omitted, time: .shortened))")
                .font(.caption2)
                .foregroundStyle(XenZTheme.textSecondary)
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private func severityTile(label: String, count: Int, color: Color, target: FilterMode) -> some View {
        Button {
            HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            filter = (filter == target) ? .all : target
        } label: {
            VStack(spacing: 4) {
                Text("\(count)")
                    .font(.system(.title2, design: .monospaced).weight(.bold))
                    .foregroundStyle(count > 0 ? color : XenZTheme.textSecondary)
                    .monospacedDigit()
                Text(label)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(XenZTheme.textSecondary)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .background(
                filter == target ? color.opacity(0.16) : XenZTheme.surfaceInset,
                in: RoundedRectangle(cornerRadius: 12)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .stroke(filter == target ? color.opacity(0.6) : Color.clear, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    private var quickHardeningCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle(isOn: Binding(
                get: { subscriptionService.settings.strictTLSVerification },
                set: { enabled in
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.updateSettings { $0.strictTLSVerification = enabled }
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
                    subscriptionService.showToast(
                        enabled ? "Strict TLS verification enabled" : "Strict TLS verification disabled"
                    )
                }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Enforce Strict TLS Verification")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Blocks legacy allowInsecure bypasses across Xray-core and sing-box.")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }
            .tint(XenZTheme.emerald)

            if !insecureFlaggedNodes.isEmpty {
                Divider().overlay(XenZTheme.cardBorder)
                Button {
                    disableAllowInsecureOnAllNodes()
                } label: {
                    HStack {
                        Image(systemName: "lock.fill")
                        Text("Disable allowInsecure on \(insecureFlaggedNodes.count) Node(s)")
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.onAccent)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
                    .background(XenZTheme.emerald, in: RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var dnsAuditCard: some View {
        let highest = dnsEndpointFindings.map(\.severity).min() ?? .ok
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Custom DoH & DNS Audit", systemImage: "globe.badge.chevron.backward")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text(highest.label.uppercased())
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(highest.color)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(highest.color.opacity(0.14), in: Capsule())
            }

            if dnsEndpointFindings.isEmpty {
                Text("Using verified built-in DNS preset (\(subscriptionService.settings.dnsPreset.displayName)).")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            } else {
                ForEach(dnsEndpointFindings) { finding in
                    findingRow(finding)
                }
                Button {
                    subscriptionService.updateSettings { $0.applyDNSPreset(.quad9) }
                    HapticsManager.connectSuccess(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    subscriptionService.showToast("Switched DNS to Quad9 Security DoH")
                } label: {
                    Label("Switch to Verified Quad9 DoH", systemImage: "checkmark.shield")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(accent)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var filterBar: some View {
        HStack(spacing: 8) {
            ForEach(FilterMode.allCases) { mode in
                let isSelected = filter == mode
                Button {
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    filter = mode
                } label: {
                    Text(mode.rawValue)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(isSelected ? XenZTheme.onAccent : XenZTheme.textPrimary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 7)
                        .background(isSelected ? accent : XenZTheme.card, in: Capsule())
                        .overlay(Capsule().stroke(isSelected ? accent : XenZTheme.cardBorder, lineWidth: 1))
                }
                .buttonStyle(.plain)
            }
        }
    }

    @ViewBuilder
    private var nodesListSection: some View {
        if scanResults.isEmpty {
            VStack(spacing: 8) {
                Image(systemName: "server.rack")
                    .font(.title2)
                    .foregroundStyle(XenZTheme.textSecondary)
                Text("No nodes to scan yet.")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                Text("Import a subscription or add a manual node to inspect its transport and TLS security.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(24)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
        } else if filteredResults.isEmpty {
            Text("No nodes match the \"\(filter.rawValue)\" filter.")
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)
                .frame(maxWidth: .infinity)
                .padding(20)
                .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        } else {
            LazyVStack(spacing: 12) {
                ForEach(filteredResults) { item in
                    nodeCard(item)
                }
            }
        }
    }

    private func nodeCard(_ item: ScannedNodeResult) -> some View {
        let sev = item.highestSeverity
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: sev.iconName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(sev.color)
                    .padding(.top, 2)

                VStack(alignment: .leading, spacing: 3) {
                    Text(item.node.displayName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        Text(item.node.protocol.shortTag)
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(accent)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(accent.opacity(0.14), in: Capsule())
                        Text(item.subscriptionName)
                            .font(.caption2)
                            .foregroundStyle(XenZTheme.textSecondary)
                            .lineLimit(1)
                    }
                    Text(item.node.endpointDescription)
                        .font(.caption2.monospaced())
                        .foregroundStyle(XenZTheme.textSecondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 6)

                Text(sev.label.uppercased())
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(sev.color)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(sev.color.opacity(0.14), in: Capsule())
            }

            if item.findings.isEmpty {
                Text("Encrypted transport and TLS configuration look clean.")
                    .font(.caption2)
                    .foregroundStyle(XenZTheme.emerald)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(item.findings) { finding in
                        findingRow(finding)
                    }
                }
            }

            HStack(spacing: 10) {
                if item.canClearAllowInsecure {
                    Button {
                        clearAllowInsecure(on: item.node, in: item.subscriptionID)
                    } label: {
                        Label("Clear allowInsecure", systemImage: "lock.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(XenZTheme.emerald, in: Capsule())
                    }
                    .buttonStyle(.plain)
                }

                Spacer()

                Button {
                    editingTarget = EditorTarget(
                        id: item.node.id,
                        node: item.node,
                        subscriptionID: item.subscriptionID
                    )
                } label: {
                    Label("Edit Node", systemImage: "slider.horizontal.3")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(accent)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(accent.opacity(0.12), in: Capsule())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(sev == .ok ? XenZTheme.cardBorder : sev.color.opacity(0.4), lineWidth: 1)
        )
    }

    private func findingRow(_ finding: SecurityFinding) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Circle()
                .fill(finding.severity.color)
                .frame(width: 7, height: 7)
                .padding(.top, 5)
            VStack(alignment: .leading, spacing: 1) {
                Text(finding.title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                Text(finding.detail)
                    .font(.caption2)
                    .foregroundStyle(XenZTheme.textSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
    }

    // MARK: - Actions

    private func clearAllowInsecure(on node: VPNNode, in subscriptionID: UUID) {
        var updated = node
        updated.tls?.insecure = false
        subscriptionService.updateNode(updated, in: subscriptionID)
        HapticsManager.connectSuccess(enabled: subscriptionService.settings.hapticFeedbackEnabled)
    }

    private func disableAllowInsecureOnAllNodes() {
        var fixedCount = 0
        for item in insecureFlaggedNodes {
            var updated = item.node
            updated.tls?.insecure = false
            subscriptionService.updateNode(updated, in: item.subscriptionID)
            fixedCount += 1
        }
        if fixedCount > 0 {
            HapticsManager.connectSuccess(enabled: subscriptionService.settings.hapticFeedbackEnabled)
            subscriptionService.showToast("Disabled allowInsecure on \(fixedCount) node(s)")
        }
    }

    // MARK: - Audit Engine

    private static func auditNode(_ node: VPNNode) -> [SecurityFinding] {
        var findings: [SecurityFinding] = []
        let hasTLS = node.tls?.enabled == true
        let hasReality = hasTLS && !(node.tls?.realityPublicKey?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let hasCertPin = hasTLS && !(node.tls?.pinnedPeerCertSha256?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let sni = VPNNode.normalizeHost(node.tls?.serverName ?? "")
        let cleanHost = VPNNode.normalizeHost(node.server)
        let targetHost = sni.isEmpty ? cleanHost : sni

        // 1. Plaintext / unencrypted transports
        switch node.protocol {
        case .http:
            if !hasTLS {
                findings.append(SecurityFinding(
                    id: "\(node.id)-plain-http",
                    severity: .critical,
                    title: "Plaintext HTTP Proxy",
                    detail: "HTTP outbound has TLS disabled. Credentials and traffic can be intercepted in transit."
                ))
            }
        case .socks:
            findings.append(SecurityFinding(
                id: "\(node.id)-plain-socks",
                severity: .critical,
                title: "Unencrypted SOCKS Transport",
                detail: "SOCKS proxies do not encrypt traffic between your device and the server. Wrap via TLS/REALITY relay."
            ))
        case .naive:
            if !hasTLS {
                findings.append(SecurityFinding(
                    id: "\(node.id)-plain-naive",
                    severity: .critical,
                    title: "Unencrypted NaiveProxy",
                    detail: "NaiveProxy should always run over TLS/HTTPS."
                ))
            }
        case .vless:
            let enc = node.vlessEncryption?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let hasVLESSEnc = !enc.isEmpty && enc != "none"
            if !hasTLS && !hasVLESSEnc {
                findings.append(SecurityFinding(
                    id: "\(node.id)-plain-vless",
                    severity: .critical,
                    title: "Plaintext VLESS Without TLS/REALITY",
                    detail: "VLESS has no TLS, REALITY, or VLESS Encryption enabled."
                ))
            }
        case .vmess:
            let scy = (node.security ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !hasTLS && (scy == "none" || scy == "zero") {
                findings.append(SecurityFinding(
                    id: "\(node.id)-plain-vmess",
                    severity: .critical,
                    title: "Plaintext VMess (security=\(scy))",
                    detail: "VMess payload encryption and TLS are both disabled."
                ))
            } else if !hasTLS {
                findings.append(SecurityFinding(
                    id: "\(node.id)-notls-vmess",
                    severity: .warning,
                    title: "VMess Without TLS Wrapper",
                    detail: "Consider enabling TLS or REALITY to hide VMess metadata from DPI."
                ))
            }
        case .trojan:
            if !hasTLS {
                findings.append(SecurityFinding(
                    id: "\(node.id)-plain-trojan",
                    severity: .critical,
                    title: "Plaintext Trojan Without TLS/REALITY",
                    detail: "Trojan sends its hashed password immediately and requires TLS or REALITY."
                ))
            }
        case .shadowsocks:
            let cipher = (node.method ?? "aes-256-gcm").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if cipher == "none" || cipher == "plain" || cipher == "dummy" {
                findings.append(SecurityFinding(
                    id: "\(node.id)-ss-none",
                    severity: .critical,
                    title: "Unencrypted Shadowsocks (\(cipher))",
                    detail: "Shadowsocks encryption is disabled. Switch to aes-256-gcm, chacha20-ietf-poly1305, or SS-2022."
                ))
            } else if weakShadowsocksCiphers.contains(cipher) || (!cipher.isEmpty && !modernShadowsocksCiphers.contains(cipher)) {
                findings.append(SecurityFinding(
                    id: "\(node.id)-ss-weak",
                    severity: .critical,
                    title: "Weak Shadowsocks Cipher (\(cipher))",
                    detail: "Stream/CFB/CTR ciphers lack authentication and are vulnerable to active probing. Upgrade to AEAD or 2022-blake3."
                ))
            }
        case .hysteria2, .wireguard, .tuic, .anytls, .shadowtls, .ssh, .tailscale:
            break
        }

        // 2. allowInsecure == true
        if node.tls?.insecure == true {
            if hasTLS && !hasReality && !hasCertPin {
                findings.append(SecurityFinding(
                    id: "\(node.id)-insecure-tls",
                    severity: .critical,
                    title: "TLS Verification Disabled (allowInsecure)",
                    detail: "Disable allowInsecure or add a SHA-256 certificate pin (pcs). Xray-core v26 drops unverified TLS."
                ))
            } else {
                findings.append(SecurityFinding(
                    id: "\(node.id)-insecure-flag",
                    severity: .warning,
                    title: "Redundant allowInsecure Flag",
                    detail: "tls.insecure is enabled on this node. Clear it to keep strict verification defaults clean."
                ))
            }
        }

        // 3. Empty or IP-literal REALITY SNI
        if node.hasMissingRealitySNI {
            findings.append(SecurityFinding(
                id: "\(node.id)-reality-sni",
                severity: .warning,
                title: "Missing or IP-Literal REALITY SNI",
                detail: "Set a valid domain SNI (serverName) so REALITY handshakes blend with real TLS traffic."
            ))
        }

        // 4. Missing cert pin on self-signed / IP-literal TLS
        if hasTLS && !hasReality && !hasCertPin {
            let looksSelfSigned = node.tls?.insecure == true
                || VPNNode.isIPLiteral(targetHost)
                || !(node.tls?.verifyPeerCertByName?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
            if looksSelfSigned {
                findings.append(SecurityFinding(
                    id: "\(node.id)-missing-pin",
                    severity: .warning,
                    title: "Missing Certificate Pin (Self-Signed / IP TLS)",
                    detail: "Pin the server's leaf/CA SHA-256 fingerprint (pcs) to prevent MITM attacks on IP or self-signed certificates."
                ))
            }
        }

        return findings
    }

    private static func auditDNSEndpoints(settings: VPNSettings) -> [SecurityFinding] {
        var findings: [SecurityFinding] = []
        let remote = settings.effectiveRemoteDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        let lowerRemote = remote.lowercased()

        let knownPresetURLs = Set(
            DNSPreset.allCases.compactMap {
                $0.remoteURL(nextDNSProfileID: settings.nextDNSProfileID, adGuardProfileID: settings.adGuardProfileID)?.lowercased()
            }
        )

        if lowerRemote.hasPrefix("https://") || lowerRemote.hasPrefix("https+local://") || lowerRemote.hasPrefix("doh://") {
            let isBuiltIn = settings.dnsPreset != .custom && knownPresetURLs.contains(lowerRemote)
            if !isBuiltIn {
                findings.append(SecurityFinding(
                    id: "dns-custom-doh",
                    severity: .warning,
                    title: "Unpinned Custom DoH Endpoint",
                    detail: "\(remote) relies on system CA trust without preset pinning. Confirm it supports TLS 1.2+ and valid certificates."
                ))
            }
        } else if !lowerRemote.hasPrefix("tls://") && !lowerRemote.hasPrefix("quic://") && !lowerRemote.hasPrefix("h3://") {
            findings.append(SecurityFinding(
                id: "dns-plaintext",
                severity: .critical,
                title: "Unencrypted Remote DNS",
                detail: "\(remote) does not use DoH, DoT, or DoQ. Switch to an encrypted resolver."
            ))
        }

        for (domain, server) in settings.splitDNSDomains.sorted(by: { $0.key < $1.key }) {
            let lower = server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if (lower.hasPrefix("https://") || lower.hasPrefix("https+local://") || lower.hasPrefix("doh://")),
               !knownPresetURLs.contains(lower)
            {
                findings.append(SecurityFinding(
                    id: "split-dns-doh-\(domain)",
                    severity: .warning,
                    title: "Custom Split-DNS DoH (\(domain))",
                    detail: "Endpoint \(server) is unpinned. Ensure its TLS certificate is trusted and valid."
                ))
            }
        }

        return findings
    }
}
