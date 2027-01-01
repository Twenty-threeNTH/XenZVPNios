import SwiftUI
import XenZCore

struct PrivacyLeakAuditView: View {
    private enum CheckStatus: String, Sendable {
        case pending
        case running
        case pass
        case warn
        case fail

        var badgeText: String {
            switch self {
            case .pending: return "PENDING"
            case .running: return "RUNNING"
            case .pass: return "PASS"
            case .warn: return "WARN"
            case .fail: return "FAIL"
            }
        }

        var iconName: String {
            switch self {
            case .pending: return "circle.dashed"
            case .running: return "arrow.triangle.2.circlepath"
            case .pass: return "checkmark.shield.fill"
            case .warn: return "exclamationmark.triangle.fill"
            case .fail: return "xmark.shield.fill"
            }
        }

        var color: Color {
            switch self {
            case .pending: return XenZTheme.textSecondary
            case .running: return XenZTheme.cyan
            case .pass: return XenZTheme.emerald
            case .warn: return XenZTheme.amber
            case .fail: return XenZTheme.rose
            }
        }
    }

    private enum FixActionKind: String, Sendable {
        case enableIPv6LeakBlock
        case switchToCloudflareDoH
    }

    private struct AuditCheckCard: Identifiable, Sendable {
        let id: String
        let title: String
        let icon: String
        let maxPoints: Int
        var points: Int
        var status: CheckStatus
        var summary: String
        var details: [(label: String, value: String)]
        var fixHint: String?
        var fixAction: FixActionKind?
        var fixActionTitle: String?
    }

    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @StateObject private var diagnostics = NetworkDiagnosticsService()
    @State private var isRunning = false
    @State private var hasCompleted = false
    @State private var progressFraction: Double = 0
    @State private var activeStepLabel = "Ready to run a 4-step sequential privacy & leak audit."
    @State private var lastRunDate: Date?
    @State private var checks: [AuditCheckCard] = Self.initialChecks()
    @State private var auditTask: Task<Void, Never>?

    private var totalScore: Int {
        min(100, max(0, checks.reduce(0) { $0 + $1.points }))
    }

    private var scoreColor: Color {
        guard hasCompleted else { return accent }
        switch totalScore {
        case 85...100: return XenZTheme.emerald
        case 65...84: return XenZTheme.cyan
        case 40...64: return XenZTheme.amber
        default: return XenZTheme.rose
        }
    }

    private var scoreGradeLabel: String {
        guard hasCompleted else { return "Not Audited" }
        switch totalScore {
        case 85...100: return "Strong Protection"
        case 65...84: return "Good Protection"
        case 40...64: return "Needs Review"
        default: return "Exposed"
        }
    }

    private var shieldSymbolName: String {
        if #available(iOS 17.0, *) {
            return "shield.lefthalf.filled.badge.checkmark"
        }
        return "checkmark.shield.fill"
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                scoreHeroCard
                runAuditButton

                ForEach(checks) { item in
                    auditCard(item)
                }
            }
            .padding(16)
        }
        .background(XenZTheme.background)
        .navigationTitle("Privacy & Leak Audit")
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear {
            cancelAudit()
        }
    }

    private var scoreHeroCard: some View {
        VStack(spacing: 14) {
            HStack(spacing: 18) {
                ZStack {
                    Circle()
                        .stroke(XenZTheme.surfaceInset, lineWidth: 10)
                    Circle()
                        .trim(from: 0, to: hasCompleted ? CGFloat(totalScore) / 100.0 : 0)
                        .stroke(
                            scoreColor,
                            style: StrokeStyle(lineWidth: 10, lineCap: .round)
                        )
                        .rotationEffect(.degrees(-90))
                        .animation(.easeOut(duration: 0.45), value: totalScore)
                        .animation(.easeOut(duration: 0.3), value: hasCompleted)

                    VStack(spacing: 1) {
                        Text(hasCompleted ? "\(totalScore)" : "—")
                            .font(.system(.title, design: .monospaced).weight(.bold))
                            .foregroundStyle(scoreColor)
                            .monospacedDigit()
                        Text("/ 100")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(XenZTheme.textSecondary)
                    }
                }
                .frame(width: 94, height: 94)

                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Image(systemName: shieldSymbolName)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(scoreColor)
                        Text(scoreGradeLabel)
                            .font(.headline)
                            .foregroundStyle(XenZTheme.textPrimary)
                    }

                    Text(activeStepLabel)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 8) {
                        tunnelBadge
                        if let lastRunDate {
                            Text(lastRunDate, style: .time)
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(XenZTheme.textSecondary)
                        }
                    }
                }

                Spacer(minLength: 0)
            }

            if isRunning {
                ProgressView(value: progressFraction)
                    .tint(accent)
            }

            if hasCompleted {
                HStack(spacing: 10) {
                    summaryPill(
                        label: "Pass",
                        count: checks.filter { $0.status == .pass }.count,
                        color: XenZTheme.emerald
                    )
                    summaryPill(
                        label: "Warn",
                        count: checks.filter { $0.status == .warn }.count,
                        color: XenZTheme.amber
                    )
                    summaryPill(
                        label: "Fail",
                        count: checks.filter { $0.status == .fail }.count,
                        color: XenZTheme.rose
                    )
                }
            }
        }
        .padding(16)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var tunnelBadge: some View {
        let connected = vpnManager.isConnected
        let color: Color = connected ? XenZTheme.emerald : XenZTheme.amber
        return Text(connected ? "TUNNEL ON" : "TUNNEL OFF")
            .font(.system(size: 10, weight: .bold))
            .foregroundStyle(color)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(color.opacity(0.14), in: Capsule())
    }

    private func summaryPill(label: String, count: Int, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(color)
                .frame(width: 7, height: 7)
            Text("\(count) \(label)")
                .font(.caption2.weight(.semibold).monospacedDigit())
                .foregroundStyle(XenZTheme.textPrimary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 6)
        .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
    }

    private var runAuditButton: some View {
        Button {
            if isRunning {
                cancelAudit()
            } else {
                startAudit()
            }
        } label: {
            HStack(spacing: 8) {
                if isRunning {
                    ProgressView().tint(XenZTheme.onAccent)
                    Text("Stop Audit")
                } else {
                    Image(systemName: hasCompleted ? "arrow.clockwise" : "play.fill")
                    Text(hasCompleted ? "Re-Run Privacy & Leak Audit" : "Run One-Tap Privacy Audit")
                }
            }
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(XenZTheme.onAccent)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 12)
            .background(isRunning ? XenZTheme.rose : accent, in: RoundedRectangle(cornerRadius: 14))
        }
    }

    private func auditCard(_ item: AuditCheckCard) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Image(systemName: item.icon)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(item.status.color)
                    .frame(width: 24)

                VStack(alignment: .leading, spacing: 2) {
                    Text(item.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text(hasCompleted || item.status == .pass || item.status == .warn || item.status == .fail ? "\(item.points)/\(item.maxPoints) pts" : "Max \(item.maxPoints) pts")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(XenZTheme.textSecondary)
                }

                Spacer()

                if item.status == .running {
                    ProgressView()
                        .tint(accent)
                } else {
                    HStack(spacing: 4) {
                        Image(systemName: item.status.iconName)
                            .font(.caption2)
                        Text(item.status.badgeText)
                            .font(.system(size: 10, weight: .bold))
                    }
                    .foregroundStyle(item.status.color)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(item.status.color.opacity(0.14), in: Capsule())
                }
            }

            Text(item.summary)
                .font(.caption)
                .foregroundStyle(item.status == .pending ? XenZTheme.textSecondary : XenZTheme.textPrimary.opacity(0.92))
                .fixedSize(horizontal: false, vertical: true)

            if !item.details.isEmpty {
                VStack(spacing: 5) {
                    ForEach(Array(item.details.enumerated()), id: \.offset) { _, row in
                        HStack {
                            Text(row.label)
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.textSecondary)
                            Spacer(minLength: 8)
                            Text(row.value)
                                .font(.caption2.monospaced())
                                .foregroundStyle(XenZTheme.textPrimary)
                                .multilineTextAlignment(.trailing)
                                .lineLimit(2)
                        }
                    }
                }
                .padding(10)
                .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
            }

            if let hint = item.fixHint, !hint.isEmpty {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "lightbulb.fill")
                        .font(.caption)
                        .foregroundStyle(item.status == .fail ? XenZTheme.rose : XenZTheme.amber)
                        .padding(.top, 1)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(hint)
                            .font(.caption2)
                            .foregroundStyle(XenZTheme.textPrimary.opacity(0.9))
                            .fixedSize(horizontal: false, vertical: true)

                        if let action = item.fixAction, let actionTitle = item.fixActionTitle {
                            Button {
                                applyFixAction(action)
                            } label: {
                                Text(actionTitle)
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(XenZTheme.onAccent)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(accent, in: Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background((item.status == .fail ? XenZTheme.rose : XenZTheme.amber).opacity(0.11), in: RoundedRectangle(cornerRadius: 10))
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(
                    item.status == .fail
                        ? XenZTheme.rose.opacity(0.45)
                        : (item.status == .warn ? XenZTheme.amber.opacity(0.4) : XenZTheme.cardBorder),
                    lineWidth: 1
                )
        )
    }

    // MARK: - Sequential Audit Pipeline

    private func startAudit() {
        cancelAudit()
        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        checks = Self.initialChecks()
        hasCompleted = false
        isRunning = true
        progressFraction = 0.05
        activeStepLabel = "Starting sequential audit…"

        auditTask = Task { @MainActor in
            defer {
                isRunning = false
                auditTask = nil
            }

            let vpnConnected = vpnManager.isConnected
            let settingsSnapshot = subscriptionService.settings

            // Step 1: Exit IP Check
            updateCheck(id: "exit-ip") { card in
                card.status = .running
                card.summary = vpnConnected ? "Verifying active tunnel Exit IP…" : "VPN tunnel is currently disconnected."
            }
            activeStepLabel = "Step 1/4: Checking Exit IP…"
            var exitResult: ExitIPResult?
            if vpnConnected {
                await vpnManager.verifyExitIP(trigger: .manualRefresh, force: true)
                guard !Task.isCancelled else { return }
                if case .verified(let verified) = vpnManager.exitIPDiagnostics.exitIPState {
                    exitResult = verified
                }
            }
            applyExitIPCheckResult(vpnConnected: vpnConnected, exitResult: exitResult, state: vpnManager.exitIPDiagnostics.exitIPState)
            progressFraction = 0.28

            guard !Task.isCancelled else { return }

            // Step 2: DNS Leak Check (runs shared leak probe for both DNS & IPv6 checks)
            updateCheck(id: "dns-leak") { card in
                card.status = .running
                card.summary = "Probing DNS resolver egress and protocol encryption…"
            }
            activeStepLabel = "Step 2/4: Checking DNS leaks…"
            await diagnostics.runLeakTest(
                vpnConnected: vpnConnected,
                remoteDNS: settingsSnapshot.effectiveRemoteDNS,
                ipv6Enabled: settingsSnapshot.enableIPv6
            )
            guard !Task.isCancelled else { return }
            let leakResult = diagnostics.leakResult
            applyDNSLeakResult(vpnConnected: vpnConnected, settings: settingsSnapshot, leak: leakResult, exitCountry: exitResult?.country)
            progressFraction = 0.56

            guard !Task.isCancelled else { return }

            // Step 3: IPv6 Leak Check
            updateCheck(id: "ipv6-leak") { card in
                card.status = .running
                card.summary = "Evaluating IPv6 egress and leak-blocking rules…"
            }
            activeStepLabel = "Step 3/4: Checking IPv6 leaks…"
            try? await Task.sleep(nanoseconds: 120_000_000)
            guard !Task.isCancelled else { return }
            applyIPv6LeakResult(vpnConnected: vpnConnected, settings: settingsSnapshot, leak: leakResult)
            progressFraction = 0.80

            guard !Task.isCancelled else { return }

            // Step 4: Geo / Timezone Alignment Check
            updateCheck(id: "geo-tz") { card in
                card.status = .running
                card.summary = "Comparing device timezone against exit country…"
            }
            activeStepLabel = "Step 4/4: Checking Geo / Timezone alignment…"
            try? await Task.sleep(nanoseconds: 120_000_000)
            guard !Task.isCancelled else { return }
            applyGeoTimezoneResult(
                vpnConnected: vpnConnected,
                exitResult: exitResult,
                leak: leakResult
            )

            progressFraction = 1.0
            hasCompleted = true
            lastRunDate = Date()
            activeStepLabel = "Audit complete — Score \(totalScore)/100 (\(scoreGradeLabel))."
            HapticsManager.connectSuccess(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        }
    }

    private func cancelAudit() {
        auditTask?.cancel()
        auditTask = nil
        diagnostics.cancelAllDiagnostics()
        if isRunning {
            isRunning = false
            activeStepLabel = "Audit cancelled."
        }
    }

    private func updateCheck(id: String, _ mutate: (inout AuditCheckCard) -> Void) {
        guard let idx = checks.firstIndex(where: { $0.id == id }) else { return }
        mutate(&checks[idx])
    }

    private func applyExitIPCheckResult(
        vpnConnected: Bool,
        exitResult: ExitIPResult?,
        state: ExitIPState
    ) {
        updateCheck(id: "exit-ip") { card in
            if !vpnConnected {
                card.status = .fail
                card.points = 0
                card.summary = "VPN is disconnected. Your real public IP is exposed to remote sites."
                card.details = [("Tunnel State", "Disconnected")]
                card.fixHint = "Connect to a VPN server first, then re-run this audit."
                card.fixAction = nil
                card.fixActionTitle = nil
            } else if let exitResult {
                card.status = .pass
                card.points = card.maxPoints
                card.summary = exitResult.isWARPExit
                    ? "Verified active tunnel exit routed through Cloudflare WARP."
                    : "Verified active tunnel public exit IP."
                var rows: [(String, String)] = [
                    ("Exit IP", exitResult.ip),
                    ("Country", exitResult.country ?? exitResult.countryCode ?? "Unknown"),
                ]
                if let city = exitResult.city, !city.isEmpty {
                    rows.append(("City", city))
                }
                if let isp = exitResult.isp, !isp.isEmpty {
                    rows.append(("ISP / Network", isp))
                }
                card.details = rows
                card.fixHint = nil
                card.fixAction = nil
                card.fixActionTitle = nil
            } else {
                let errText: String
                if case .failed(let message) = state {
                    errText = message
                } else {
                    errText = "Could not verify exit IP through the tunnel."
                }
                card.status = .warn
                card.points = 10
                card.summary = errText
                card.details = [("Tunnel State", "Connected (Unverified)")]
                card.fixHint = "Test another node or check if your endpoint blocks IP echo services."
                card.fixAction = nil
                card.fixActionTitle = nil
            }
        }
    }

    private func applyDNSLeakResult(
        vpnConnected: Bool,
        settings: VPNSettings,
        leak: LeakTestResult?,
        exitCountry: String?
    ) {
        let remoteDNS = settings.effectiveRemoteDNS
        let isEncryptedDNS = Self.isEncryptedDNSAddress(remoteDNS)

        updateCheck(id: "dns-leak") { card in
            var rows: [(String, String)] = [
                ("Configured DNS", remoteDNS),
                ("Transport", leak?.dnsProtocol ?? (isEncryptedDNS ? "Encrypted (DoH/DoT/DoQ)" : "Plaintext")),
            ]
            if let dnsIP = leak?.dnsIP {
                rows.append(("Resolver IP", dnsIP))
            }
            if let dnsGeo = leak?.dnsGeo {
                rows.append(("Resolver Region", dnsGeo))
            }
            card.details = rows

            if !vpnConnected {
                card.status = .fail
                card.points = 0
                card.summary = "DNS requests are not tunneled while VPN is disconnected."
                card.fixHint = isEncryptedDNS
                    ? "Connect the VPN so DNS queries use your encrypted resolver."
                    : "Connect the VPN and switch Remote DNS to an encrypted DoH preset (Cloudflare, Quad9, or AdGuard)."
                card.fixAction = isEncryptedDNS ? nil : .switchToCloudflareDoH
                card.fixActionTitle = isEncryptedDNS ? nil : "Use Cloudflare DoH"
            } else if !isEncryptedDNS {
                card.status = .fail
                card.points = 5
                card.summary = "Configured Remote DNS uses unencrypted transport."
                card.fixHint = "Switch to DoH (https://...), DoT (tls://...), or DoQ (quic://...) to prevent ISP interception."
                card.fixAction = .switchToCloudflareDoH
                card.fixActionTitle = "Use Cloudflare DoH"
            } else if let leak, leak.dnsIP == nil {
                card.status = .warn
                card.points = 18
                card.summary = "Encrypted DNS is configured, but the EDNS resolver probe timed out."
                card.fixHint = "Some resolvers block EDNS probe domains. Try Quad9 or Cloudflare DoH if lookups feel slow."
                card.fixAction = nil
                card.fixActionTitle = nil
            } else if let leak,
                      let dnsGeo = leak.dnsGeo,
                      let country = exitCountry ?? leak.country,
                      !dnsGeo.isEmpty,
                      !country.isEmpty,
                      !dnsGeo.localizedCaseInsensitiveContains(country),
                      !country.localizedCaseInsensitiveContains(dnsGeo)
            {
                card.status = .warn
                card.points = 20
                card.summary = "DNS resolver region (\(dnsGeo)) differs from exit region (\(country))."
                card.fixHint = "Anycast DoH servers often resolve near a CDN PoP. If unexpected ISP DNS appears, enable FakeIP or verify Direct DNS rules."
                card.fixAction = nil
                card.fixActionTitle = nil
            } else {
                card.status = .pass
                card.points = card.maxPoints
                card.summary = "Encrypted DNS resolver passed egress verification."
                card.fixHint = nil
                card.fixAction = nil
                card.fixActionTitle = nil
            }
        }
    }

    private func applyIPv6LeakResult(
        vpnConnected: Bool,
        settings: VPNSettings,
        leak: LeakTestResult?
    ) {
        updateCheck(id: "ipv6-leak") { card in
            let detectedIPv6 = leak?.ipv6
            let localIPv6Active = leak?.localIPv6Active ?? false
            card.details = [
                ("IPv6 Tunnel", settings.enableIPv6 ? "Enabled" : "Disabled"),
                ("Block IPv6 Leaks", settings.blockIPv6Leaks ? "Enabled" : "Disabled"),
                ("Local IPv6 Path", localIPv6Active ? "Active" : "Not Detected"),
                ("Observed Exit IPv6", detectedIPv6 ?? "None"),
            ]

            if !vpnConnected {
                card.status = localIPv6Active ? .warn : .fail
                card.points = localIPv6Active ? 0 : 8
                card.summary = localIPv6Active
                    ? "Device has an active IPv6 path with VPN disconnected."
                    : "VPN is disconnected; IPv6 protection cannot be verified live."
                card.fixHint = settings.blockIPv6Leaks
                    ? "Connect to verify zero IPv6 leaks."
                    : "Enable Block IPv6 Leaks and connect the VPN."
                card.fixAction = settings.blockIPv6Leaks ? nil : .enableIPv6LeakBlock
                card.fixActionTitle = settings.blockIPv6Leaks ? nil : "Enable IPv6 Leak Block"
            } else if detectedIPv6 != nil && !settings.enableIPv6 {
                card.status = .fail
                card.points = 0
                card.summary = "Public IPv6 address detected while IPv6 tunnel mode is disabled."
                card.fixHint = "Enable Block IPv6 Leaks in DNS & Privacy settings so dual-stack traffic cannot bypass the tunnel."
                card.fixAction = settings.blockIPv6Leaks ? nil : .enableIPv6LeakBlock
                card.fixActionTitle = settings.blockIPv6Leaks ? nil : "Enable IPv6 Leak Block"
            } else if !settings.enableIPv6 && localIPv6Active && !settings.blockIPv6Leaks {
                card.status = .warn
                card.points = 12
                card.summary = "Local network has IPv6 enabled, and Block IPv6 Leaks is turned off."
                card.fixHint = "Enable Block IPv6 Leaks to drop AAAA/IPv6 bypass traffic cleanly."
                card.fixAction = .enableIPv6LeakBlock
                card.fixActionTitle = "Enable IPv6 Leak Block"
            } else {
                card.status = .pass
                card.points = card.maxPoints
                card.summary = settings.enableIPv6
                    ? "IPv6 traffic is handled inside the active tunnel."
                    : "No IPv6 leak detected; IPv6 bypass is sealed."
                card.fixHint = nil
                card.fixAction = nil
                card.fixActionTitle = nil
            }
        }
    }

    private func applyGeoTimezoneResult(
        vpnConnected: Bool,
        exitResult: ExitIPResult?,
        leak: LeakTestResult?
    ) {
        let tz = TimeZone.current
        let tzID = tz.identifier
        let tzHours = tz.secondsFromGMT() / 3600
        let tzMinutes = abs((tz.secondsFromGMT() % 3600) / 60)
        let utcOffset = String(format: "UTC%+d:%02d", tzHours, tzMinutes)
        let tzCountries = Self.expectedCountryCodes(forTimeZoneID: tzID)
        let exitCode = exitResult?.countryCode?.uppercased()
            ?? Self.countryCodeFromLocalizedName(exitResult?.country ?? leak?.country)
        let exitDisplay = exitResult?.country ?? leak?.country ?? exitCode ?? "Unknown"

        updateCheck(id: "geo-tz") { card in
            var rows: [(String, String)] = [
                ("Device Timezone", "\(tzID) (\(utcOffset))"),
                ("Exit Region", exitDisplay),
            ]
            if let exitCode {
                rows.append(("Exit ISO Code", exitCode))
            }
            if !tzCountries.isEmpty {
                rows.append(("Timezone Region(s)", tzCountries.sorted().joined(separator: ", ")))
            }
            card.details = rows

            guard vpnConnected, let exitCode, !exitCode.isEmpty else {
                card.status = .warn
                card.points = vpnConnected ? 10 : 5
                card.summary = vpnConnected
                    ? "Exit country could not be determined for timezone alignment."
                    : "Connect to compare device timezone with your VPN exit country."
                card.fixHint = "Once connected with a verified exit IP, re-run this check to spot browser timezone mismatches."
                card.fixAction = nil
                card.fixActionTitle = nil
                return
            }

            let isAligned: Bool = {
                if !tzCountries.isEmpty {
                    return tzCountries.contains(exitCode)
                }
                if let deviceRegion = Locale.current.region?.identifier.uppercased() {
                    return deviceRegion == exitCode
                }
                return false
            }()

            if isAligned {
                card.status = .pass
                card.points = card.maxPoints
                card.summary = "Device timezone matches exit country (\(exitCode)) — low fingerprint mismatch risk."
                card.fixHint = "Note: If your goal is hiding your real country rather than reducing CAPTCHAs, choose a server in a different region."
                card.fixAction = nil
                card.fixActionTitle = nil
            } else {
                card.status = .warn
                card.points = 12
                card.summary = "Device timezone (\(tzID)) differs from exit country (\(exitDisplay))."
                card.fixHint = "Websites comparing IP geolocation with system timezone may flag a mismatch or show extra CAPTCHAs. Pick a closer region if needed."
                card.fixAction = nil
                card.fixActionTitle = nil
            }
        }
    }

    private func applyFixAction(_ action: FixActionKind) {
        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        switch action {
        case .enableIPv6LeakBlock:
            subscriptionService.updateSettings { s in
                s.blockIPv6Leaks = true
            }
            subscriptionService.showToast("Block IPv6 Leaks enabled")
        case .switchToCloudflareDoH:
            subscriptionService.updateSettings { s in
                s.applyDNSPreset(.cloudflare)
            }
            subscriptionService.showToast("Switched Remote DNS to Cloudflare DoH")
        }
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

    // MARK: - Helpers

    private static func initialChecks() -> [AuditCheckCard] {
        [
            AuditCheckCard(
                id: "exit-ip",
                title: "Exit IP Verification",
                icon: "network",
                maxPoints: 30,
                points: 0,
                status: .pending,
                summary: "Confirms your tunnel routes outbound traffic through the expected public IP.",
                details: [],
                fixHint: nil,
                fixAction: nil,
                fixActionTitle: nil
            ),
            AuditCheckCard(
                id: "dns-leak",
                title: "DNS Leak & Encryption",
                icon: "lock.shield.fill",
                maxPoints: 30,
                points: 0,
                status: .pending,
                summary: "Verifies encrypted DNS (DoH/DoT/DoQ) and checks resolver egress against your exit.",
                details: [],
                fixHint: nil,
                fixAction: nil,
                fixActionTitle: nil
            ),
            AuditCheckCard(
                id: "ipv6-leak",
                title: "IPv6 Leak Check",
                icon: "shield.slash.fill",
                maxPoints: 20,
                points: 0,
                status: .pending,
                summary: "Checks whether local IPv6 can bypass the VPN tunnel.",
                details: [],
                fixHint: nil,
                fixAction: nil,
                fixActionTitle: nil
            ),
            AuditCheckCard(
                id: "geo-tz",
                title: "Geo & Timezone Alignment",
                icon: "clock.badge.checkmark",
                maxPoints: 20,
                points: 0,
                status: .pending,
                summary: "Compares device timezone identifier against exit IP country for fingerprint hygiene.",
                details: [],
                fixHint: nil,
                fixAction: nil,
                fixActionTitle: nil
            ),
        ]
    }

    private static func isEncryptedDNSAddress(_ raw: String) -> Bool {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lower.hasPrefix("https://")
            || lower.hasPrefix("https+local://")
            || lower.hasPrefix("doh://")
            || lower.hasPrefix("tls://")
            || lower.hasPrefix("quic://")
            || lower.hasPrefix("h3://")
    }

    private static func expectedCountryCodes(forTimeZoneID identifier: String) -> Set<String> {
        let exactMap: [String: Set<String>] = [
            "Asia/Phnom_Penh": ["KH"],
            "Asia/Ho_Chi_Minh": ["VN"],
            "Asia/Saigon": ["VN"],
            "Asia/Bangkok": ["TH"],
            "Asia/Singapore": ["SG"],
            "Asia/Kuala_Lumpur": ["MY"],
            "Asia/Jakarta": ["ID"],
            "Asia/Makassar": ["ID"],
            "Asia/Jayapura": ["ID"],
            "Asia/Manila": ["PH"],
            "Asia/Tokyo": ["JP"],
            "Asia/Seoul": ["KR"],
            "Asia/Shanghai": ["CN"],
            "Asia/Chongqing": ["CN"],
            "Asia/Hong_Kong": ["HK"],
            "Asia/Taipei": ["TW"],
            "Asia/Kolkata": ["IN"],
            "Asia/Calcutta": ["IN"],
            "Asia/Dubai": ["AE"],
            "Asia/Tehran": ["IR"],
            "Europe/London": ["GB"],
            "Europe/Berlin": ["DE"],
            "Europe/Paris": ["FR"],
            "Europe/Amsterdam": ["NL"],
            "Europe/Zurich": ["CH"],
            "Europe/Stockholm": ["SE"],
            "Europe/Moscow": ["RU"],
            "Europe/Istanbul": ["TR"],
            "Australia/Sydney": ["AU"],
            "Australia/Melbourne": ["AU"],
            "Pacific/Auckland": ["NZ"],
            "America/Toronto": ["CA"],
            "America/Vancouver": ["CA"],
            "America/Sao_Paulo": ["BR"],
        ]
        if let mapped = exactMap[identifier] {
            return mapped
        }
        if identifier.hasPrefix("America/New_York")
            || identifier.hasPrefix("America/Chicago")
            || identifier.hasPrefix("America/Denver")
            || identifier.hasPrefix("America/Los_Angeles")
            || identifier.hasPrefix("America/Phoenix")
            || identifier.hasPrefix("America/Anchorage")
            || identifier.hasPrefix("Pacific/Honolulu")
        {
            return ["US"]
        }
        if identifier.hasPrefix("Asia/"), identifier.contains("Tokyo") { return ["JP"] }
        if identifier.hasPrefix("Australia/") { return ["AU"] }
        if identifier.hasPrefix("US/") { return ["US"] }
        if identifier.hasPrefix("Canada/") { return ["CA"] }
        return []
    }

    private static func countryCodeFromLocalizedName(_ name: String?) -> String? {
        guard let trimmed = name?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        if trimmed.count == 2 && trimmed.allSatisfy({ $0.isASCII && $0.isLetter }) {
            return trimmed.uppercased()
        }
        let locales = [Locale.current, Locale(identifier: "en_US")]
        for code in Locale.Region.isoRegions.map(\.identifier) {
            for locale in locales {
                if let localized = locale.localizedString(forRegionCode: code),
                   localized.caseInsensitiveCompare(trimmed) == .orderedSame
                {
                    return code.uppercased()
                }
            }
        }
        return nil
    }
}
