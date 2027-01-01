import SwiftUI
import XenZCore

struct NetworkToolsView: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @StateObject private var diagnostics = NetworkDiagnosticsService()
    @State private var showRouteTester = false

    private var qualityGaugeSymbolName: String {
        if #available(iOS 17.0, *) {
            return "gauge.with.dots.needle.67percent"
        }
        return "gauge.medium"
    }

    private var leakTestShieldSymbolName: String {
        if #available(iOS 17.0, *) {
            return "shield.lefthalf.filled.badge.checkmark"
        }
        return "checkmark.shield.fill"
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    routeMatchLinkCard
                    privacyLeakAuditLinkCard
                    nodeSecurityScannerLinkCard
                    warpEndpointScannerCard
                    unlockCheckerCard
                    mtuProbeCard
                    networkQualityCard
                    bufferbloatCard
                    stunTestCard
                    leakTestCard
                    reachabilityCard
                    quickSpeedCard
                }
                .padding(16)
            }
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Network Quality & Tools")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") {
                        diagnostics.cancelAllDiagnostics()
                        dismiss()
                    }
                }
            }
            .sheet(isPresented: $showRouteTester) {
                NavigationStack {
                    RoutingRulesView()
                        .toolbar {
                            ToolbarItem(placement: .cancellationAction) {
                                Button("Close") { showRouteTester = false }
                            }
                        }
                }
            }
        }
        .onDisappear {
            diagnostics.cancelAllDiagnostics()
        }
    }

    private var routeMatchLinkCard: some View {
        Button {
            showRouteTester = true
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "magnifyingglass.circle.fill")
                    .font(.title3)
                    .foregroundStyle(accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Interactive Route Match Tester")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Preview routing rule, DNS layer, allowlist bypass, and outbound before connecting.")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.textSecondary)
                        .multilineTextAlignment(.leading)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(14)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private var privacyLeakAuditLinkCard: some View {
        NavigationLink {
            PrivacyLeakAuditView()
        } label: {
            HStack(spacing: 12) {
                Image(systemName: leakTestShieldSymbolName)
                    .font(.title3)
                    .foregroundStyle(XenZTheme.emerald)
                VStack(alignment: .leading, spacing: 2) {
                    Text("One-Tap Privacy & Leak Audit")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Sequential Exit IP, DNS leak, IPv6 leak, and timezone alignment check with 0–100 score.")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.textSecondary)
                        .multilineTextAlignment(.leading)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(14)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private var nodeSecurityScannerLinkCard: some View {
        NavigationLink {
            NodeSecurityScannerView()
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "lock.shield.fill")
                    .font(.title3)
                    .foregroundStyle(XenZTheme.amber)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Node Security Scanner")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(XenZTheme.textPrimary)
                    Text("Audits all profiles for plaintext transports, allowInsecure, weak SS ciphers, missing SNI/pins, and custom DoH.")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.textSecondary)
                        .multilineTextAlignment(.leading)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(14)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }

    private var warpEndpointScannerCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("WARP Endpoint Scanner", systemImage: "dot.radiowaves.left.and.right")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text("UDP")
                    .font(.caption2.monospaced())
                    .foregroundStyle(XenZTheme.amber)
            }

            if diagnostics.warpScanResults.isEmpty {
                Text("Scans Cloudflare WARP endpoints (162.159.192.x–198.x) across supported UDP ports to find the lowest-latency reachable endpoint.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            } else {
                VStack(spacing: 6) {
                    ForEach(diagnostics.warpScanResults.prefix(8)) { item in
                        HStack {
                            Image(systemName: item.isReachable ? "checkmark.circle.fill" : "xmark.circle.fill")
                                .foregroundStyle(item.isReachable ? XenZTheme.emerald : XenZTheme.rose)
                            Text(item.endpointString)
                                .font(.caption.monospaced())
                                .foregroundStyle(XenZTheme.textPrimary)
                            Spacer()
                            if let ms = item.latencyMs {
                                Text("\(ms) ms")
                                    .font(.caption2.monospacedDigit().weight(.semibold))
                                    .foregroundStyle(ms < 150 ? XenZTheme.emerald : (ms < 350 ? XenZTheme.amber : XenZTheme.rose))
                            } else {
                                Text("Timeout")
                                    .font(.caption2)
                                    .foregroundStyle(XenZTheme.rose)
                            }
                            if item.isReachable {
                                Button {
                                    ClipboardPrivacyHelper.copyPlain(item.endpointString)
                                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                                    subscriptionService.showToast("Copied \(item.endpointString)")
                                } label: {
                                    Image(systemName: "doc.on.doc")
                                        .font(.caption2)
                                        .foregroundStyle(accent)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(String(localized: "Copy Endpoint"))
                            }
                        }
                    }
                }
            }

            Button {
                if diagnostics.isScanningWARPEndpoints {
                    diagnostics.cancelWARPEndpointScan()
                } else {
                    Task {
                        await diagnostics.scanWARPEndpoints()
                        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    }
                }
            } label: {
                HStack {
                    if diagnostics.isScanningWARPEndpoints {
                        ProgressView().tint(XenZTheme.onAccent)
                        Text("Stop WARP Scan")
                    } else {
                        Image(systemName: "antenna.radiowaves.left.and.right")
                        Text("Scan WARP Endpoints")
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(XenZTheme.onAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(diagnostics.isScanningWARPEndpoints ? XenZTheme.rose : XenZTheme.amber, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var unlockCheckerCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Media & AI Unlock Checker", systemImage: "sparkles.tv")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text("8 Checks")
                    .font(.caption2.monospaced())
                    .foregroundStyle(accent)
            }

            if diagnostics.unlockResults.isEmpty {
                Text("Verifies whether your active route unlocks ChatGPT, Claude, Gemini, Netflix, YouTube, TikTok, Disney+, and Residential vs. Datacenter IP.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            } else {
                VStack(spacing: 8) {
                    ForEach(diagnostics.unlockResults) { item in
                        let statusTint = unlockStatusColor(item.status)
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(item.name)
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(XenZTheme.textPrimary)
                                    Text(item.category.uppercased())
                                        .font(.system(size: 9, weight: .bold))
                                        .foregroundStyle(XenZTheme.textSecondary)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1.5)
                                        .background(XenZTheme.surfaceInset, in: Capsule())
                                }
                                Text(item.detail)
                                    .font(.caption2)
                                    .foregroundStyle(XenZTheme.textSecondary)
                                    .lineLimit(1)
                            }
                            Spacer(minLength: 6)
                            VStack(alignment: .trailing, spacing: 2) {
                                Text(item.region.map { "\(item.status.rawValue) (\($0))" } ?? item.status.rawValue)
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(statusTint)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 3)
                                    .background(statusTint.opacity(0.15), in: Capsule())
                                if let ms = item.latencyMs {
                                    Text("\(ms) ms")
                                        .font(.caption2.monospacedDigit())
                                        .foregroundStyle(XenZTheme.textSecondary)
                                }
                            }
                        }
                        if item.id != diagnostics.unlockResults.last?.id {
                            Divider().overlay(XenZTheme.cardBorder.opacity(0.6))
                        }
                    }
                }
            }

            Button {
                Task {
                    await diagnostics.runUnlockChecks()
                    HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                }
            } label: {
                HStack {
                    if diagnostics.isCheckingUnlocks {
                        ProgressView().tint(XenZTheme.onAccent)
                        Text("Checking Streaming & AI Unlock…")
                    } else {
                        Image(systemName: "play.rectangle.on.rectangle")
                        Text("Check Streaming & AI Unlock")
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(XenZTheme.onAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(accent, in: RoundedRectangle(cornerRadius: 12))
            }
            .disabled(diagnostics.isCheckingUnlocks)
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var mtuProbeCard: some View {
        let currentMTU = subscriptionService.settings.tunMTU == 0 ? 1400 : subscriptionService.settings.tunMTU
        let currentLabel = subscriptionService.settings.tunMTU == 0 ? "Auto" : "\(subscriptionService.settings.tunMTU)"

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Quick MTU Path Probe", systemImage: "ruler")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text("Current: \(currentLabel)")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            if let recommended = diagnostics.lastRecommendedMTU, let summary = diagnostics.lastMTUProbeSummary {
                HStack(spacing: 12) {
                    metricBox(
                        "Recommended MTU",
                        "\(recommended)",
                        sub: mtuTierLabel(recommended),
                        color: XenZTheme.emerald
                    )
                    metricBox(
                        "Active TUN MTU",
                        currentLabel,
                        sub: currentMTU == recommended ? "Matched" : "Can optimize",
                        color: currentMTU == recommended ? XenZTheme.emerald : XenZTheme.amber
                    )
                }

                Text(summary)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            } else {
                Text("Tests payload sizing across your current cellular or Wi-Fi link to recommend Mobile Safe (1280), Cellular (1380), or Wi-Fi (1400) MTU.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            HStack(spacing: 10) {
                Button {
                    Task {
                        _ = await diagnostics.runMTUProbe()
                        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
                    }
                } label: {
                    HStack {
                        if diagnostics.isProbingMTU {
                            ProgressView().tint(XenZTheme.onAccent)
                            Text("Probing…")
                        } else {
                            Image(systemName: "waveform.path")
                            Text("Probe Optimal MTU")
                        }
                    }
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.onAccent)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                    .background(XenZTheme.emerald, in: RoundedRectangle(cornerRadius: 12))
                }
                .disabled(diagnostics.isProbingMTU)

                if let recommended = diagnostics.lastRecommendedMTU {
                    Button {
                        applyRecommendedMTU(recommended)
                    } label: {
                        Text("Apply \(recommended)")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 10)
                            .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 12))
                            .overlay(RoundedRectangle(cornerRadius: 12).stroke(accent.opacity(0.6), lineWidth: 1))
                    }
                    .disabled(diagnostics.isProbingMTU || currentMTU == recommended)
                }
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var networkQualityCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Responsiveness Test (RPM)", systemImage: qualityGaugeSymbolName)
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text("Apple RPM")
                    .font(.caption2.monospaced())
                    .foregroundStyle(accent)
            }

            Text(diagnostics.nqPhaseLabel)
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)

            HStack(spacing: 12) {
                metricBox("Download", String(format: "%.1f Mbps", diagnostics.nqDownloadMbps), sub: "\(diagnostics.nqDownloadRPM) RPM", color: accent)
                metricBox("Upload", String(format: "%.1f Mbps", diagnostics.nqUploadMbps), sub: "\(diagnostics.nqUploadRPM) RPM", color: XenZTheme.emerald)
            }

            HStack(spacing: 12) {
                metricBox("Idle Latency", diagnostics.nqIdleLatencyMs > 0 ? "\(diagnostics.nqIdleLatencyMs) ms" : "-", sub: "Baseline RTT", color: XenZTheme.amber)
                metricBox(
                    "Accuracy",
                    diagnostics.nqPhase >= 1 ? NetworkDiagnosticsService.accuracyLabel(diagnostics.nqDownloadAccuracy) : "-",
                    sub: "Up: \(NetworkDiagnosticsService.accuracyLabel(diagnostics.nqUploadAccuracy))",
                    color: XenZTheme.textPrimary
                )
            }

            HStack(spacing: 16) {
                Toggle("Serial", isOn: $diagnostics.nqSerial)
                    .font(.caption)
                Toggle("HTTP/3", isOn: $diagnostics.nqHTTP3)
                    .font(.caption)
            }

            if diagnostics.nqHTTP3 && subscriptionService.settings.blockQUIC {
                Text("HTTP/3 requires QUIC — disable Block QUIC in Settings or keep HTTP/3 off.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.amber)
            }

            if let err = diagnostics.nqError {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.rose)
            }

            Button {
                if diagnostics.isRunningNQ {
                    diagnostics.cancelNetworkQualityTest()
                } else {
                    diagnostics.startNetworkQualityTest(vpnConnected: vpnManager.isConnected, outboundTag: "proxy")
                }
            } label: {
                HStack {
                    if diagnostics.isRunningNQ {
                        ProgressView().tint(XenZTheme.onAccent)
                        Text("Stop Test")
                    } else {
                        Image(systemName: "play.fill")
                        Text("Start Network Quality Test")
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(XenZTheme.onAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(diagnostics.isRunningNQ ? XenZTheme.amber : accent, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var bufferbloatCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Bufferbloat Grade", systemImage: "waveform.path.ecg")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text("A+ – F")
                    .font(.caption2.monospaced())
                    .foregroundStyle(accent)
            }

            Text(diagnostics.bufferbloatPhaseLabel)
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)

            if let result = diagnostics.bufferbloatResult {
                let gradeColor = bufferbloatGradeColor(result.grade)

                HStack(spacing: 12) {
                    Text(result.grade.rawValue)
                        .font(.system(.title2, design: .monospaced).weight(.bold))
                        .foregroundStyle(gradeColor)
                        .frame(minWidth: 54, minHeight: 54)
                        .background(gradeColor.opacity(0.16), in: RoundedRectangle(cornerRadius: 14))
                        .overlay(RoundedRectangle(cornerRadius: 14).stroke(gradeColor.opacity(0.55), lineWidth: 1.5))

                    VStack(alignment: .leading, spacing: 3) {
                        Text(result.grade.summary)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        Text("Tested \(result.testedAt.formatted(date: .omitted, time: .shortened))")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(XenZTheme.textSecondary)
                    }
                    Spacer(minLength: 0)
                }

                VStack(spacing: 10) {
                    HStack(spacing: 12) {
                        metricBox(
                            "Unloaded RTT",
                            "\(result.unloadedLatencyMs) ms",
                            sub: "Baseline",
                            color: XenZTheme.textPrimary
                        )
                        metricBox(
                            "Loaded RTT",
                            "\(result.loadedLatencyMs) ms",
                            sub: "\(result.sampleCount) samples",
                            color: gradeColor
                        )
                    }
                    HStack(spacing: 12) {
                        metricBox(
                            "Bufferbloat",
                            "+\(result.addedLatencyMs) ms",
                            sub: "Under load",
                            color: gradeColor
                        )
                        metricBox(
                            "Burst Speed",
                            String(format: "%.1f Mbps", result.loadedDownloadMbps),
                            sub: result.mirrorHost,
                            color: accent
                        )
                    }
                    HStack(spacing: 8) {
                        let jitterColor: Color = result.jitterDeltaMs <= 10
                            ? XenZTheme.emerald
                            : (result.jitterDeltaMs <= 30 ? XenZTheme.amber : XenZTheme.rose)
                        Image(systemName: "waveform.path")
                            .font(.caption)
                            .foregroundStyle(jitterColor)
                        Text("Jitter Δ +\(result.jitterDeltaMs) ms")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        Spacer()
                        Text("\(result.unloadedJitterMs) ms → \(result.loadedJitterMs) ms")
                            .font(.caption2)
                            .foregroundStyle(XenZTheme.textSecondary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
                }
                .monospacedDigit()

                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "info.circle.fill")
                        .font(.caption)
                        .foregroundStyle(gradeColor)
                        .padding(.top, 1)
                    Text(result.grade.advice)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(gradeColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(gradeColor.opacity(0.35), lineWidth: 1))
            }

            if diagnostics.isRunningBufferbloat {
                ProgressView(value: diagnostics.bufferbloatProgress)
                    .tint(accent)
            }

            if let err = diagnostics.bufferbloatError {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.rose)
            }

            Button {
                if diagnostics.isRunningBufferbloat {
                    diagnostics.cancelBufferbloatTest()
                } else {
                    diagnostics.startBufferbloatTest()
                }
            } label: {
                HStack {
                    if diagnostics.isRunningBufferbloat {
                        ProgressView().tint(XenZTheme.onAccent)
                        Text("Stop Bufferbloat Test")
                    } else {
                        Image(systemName: "waveform.path.ecg")
                        Text("Run Bufferbloat Test")
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(XenZTheme.onAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(diagnostics.isRunningBufferbloat ? XenZTheme.rose : accent, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var stunTestCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("STUN & NAT Type", systemImage: "network.badge.shield.half.filled")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text("Xray-core")
                    .font(.caption2.monospaced())
                    .foregroundStyle(XenZTheme.amber)
            }

            Text(diagnostics.stunPhaseLabel)
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)

            if diagnostics.stunExternalAddr != nil || diagnostics.stunNATMapping != nil || diagnostics.stunNATFiltering != nil {
                VStack(spacing: 6) {
                    infoRow("External UDP", diagnostics.stunExternalAddr ?? "-")
                    infoRow("RTT Latency", diagnostics.stunLatencyMs > 0 ? "\(diagnostics.stunLatencyMs) ms" : "-")
                    infoRow("NAT Mapping", diagnostics.stunNATMapping ?? (diagnostics.stunNATTypeSupported ? "-" : "Unsupported"))
                    infoRow("NAT Filtering", diagnostics.stunNATFiltering ?? (diagnostics.stunNATTypeSupported ? "-" : "Unsupported"))
                }
            } else {
                Text("Checks your external UDP address, STUN RTT, and RFC 5780 NAT mapping & filtering behavior (great for gaming, VoIP, and WireGuard/QUIC diagnostics).")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            if let err = diagnostics.stunError {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.rose)
            }

            Button {
                if diagnostics.isRunningSTUN {
                    diagnostics.cancelSTUNTest()
                } else {
                    diagnostics.startSTUNTest(vpnConnected: vpnManager.isConnected, outboundTag: "proxy")
                }
            } label: {
                HStack {
                    if diagnostics.isRunningSTUN {
                        ProgressView().tint(XenZTheme.onAccent)
                        Text("Stop STUN Test")
                    } else {
                        Image(systemName: "waveform.path.ecg")
                        Text("Run STUN / NAT Test")
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(XenZTheme.onAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(diagnostics.isRunningSTUN ? XenZTheme.rose : XenZTheme.amber, in: RoundedRectangle(cornerRadius: 12))
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var leakTestCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("DNS, IP & ASN Leak Test", systemImage: leakTestShieldSymbolName)
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                if let result = diagnostics.leakResult {
                    Text(result.verdict.title)
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(verdictColor(result.verdict), in: Capsule())
                }
            }

            if let result = diagnostics.leakResult {
                Text(result.explanation)
                    .font(.caption)
                    .foregroundStyle(verdictColor(result.verdict))

                VStack(spacing: 6) {
                    infoRow("Exit IPv4", result.ipv4 ?? "Not detected")
                    infoRow("Exit IPv6", result.ipv6 ?? (result.localIPv6Active ? "None (local IPv6 active)" : "None"))
                    infoRow("Country", result.country ?? "-")
                    infoRow("ASN", result.asn ?? "-")
                    infoRow("ISP", result.isp ?? "-")
                    infoRow("DNS Resolver", result.dnsIP ?? "Timed out")
                    infoRow("DNS Region", result.dnsGeo ?? "-")
                    infoRow("DNS Protocol", result.dnsProtocol)
                }
            } else {
                Text("Verifies public IPv4/IPv6 exit, ASN, ISP, and encrypted DNS resolver egress (DoH/DoT/DoQ).")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            Button {
                Task {
                    await diagnostics.runLeakTest(
                        vpnConnected: vpnManager.isConnected,
                        remoteDNS: subscriptionService.settings.effectiveRemoteDNS,
                        ipv6Enabled: subscriptionService.settings.enableIPv6
                    )
                }
            } label: {
                HStack {
                    if diagnostics.isRunningLeakTest {
                        ProgressView().tint(XenZTheme.onAccent)
                        Text("Running Leak Check…")
                    } else {
                        Image(systemName: "magnifyingglass")
                        Text("Run Leak Test")
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(XenZTheme.onAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(XenZTheme.emerald, in: RoundedRectangle(cornerRadius: 12))
            }
            .disabled(diagnostics.isRunningLeakTest)
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var reachabilityCard: some View {
        let ooklaBlocked = diagnostics.reachabilityResults.contains(where: { $0.name == "Ookla Speedtest" && !$0.isReachable })
        let nonCFReachable = diagnostics.reachabilityResults.contains(where: { ($0.name == "Apple Mensura" || $0.name == "Google 204") && $0.isReachable })

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Service Reachability", systemImage: "globe")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Button {
                    Task { await diagnostics.runReachabilityChecks() }
                } label: {
                    if diagnostics.isCheckingReachability {
                        ProgressView()
                    } else {
                        Text("Check")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(accent)
                    }
                }
                .disabled(diagnostics.isCheckingReachability)
            }

            if diagnostics.reachabilityResults.isEmpty {
                Text("Probe Cloudflare, Google, GitHub, YouTube, OpenAI, Ookla Speedtest, and Apple Mensura through the current route.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            } else {
                ForEach(diagnostics.reachabilityResults) { item in
                    HStack {
                        Image(systemName: item.isReachable ? "checkmark.circle.fill" : "xmark.circle.fill")
                            .foregroundStyle(item.isReachable ? XenZTheme.emerald : XenZTheme.rose)
                        Text(item.name)
                            .font(.subheadline)
                            .foregroundStyle(XenZTheme.textPrimary)
                        Spacer()
                        if let ms = item.latencyMs {
                            Text("\(ms) ms")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(XenZTheme.textSecondary)
                        }
                        if let code = item.statusCode {
                            Text("HTTP \(code)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(XenZTheme.textSecondary)
                        }
                    }
                }

                if ooklaBlocked && nonCFReachable {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.amber)
                            .padding(.top, 1)
                        Text("Active VPN node cannot reach Cloudflare-hosted Speedtest APIs (www.speedtest.net). This commonly happens on Cloudflare Worker/Pages nodes without a working ProxyIP. Use the built-in Quick Throughput or RPM tests (Apple/CacheFly mirrors), chain with WARP, or switch to a VPS node.")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(XenZTheme.amber.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(XenZTheme.amber.opacity(0.45), lineWidth: 1))
                }
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var quickSpeedCard: some View {
        let uploadFailed = diagnostics.quickError != nil && diagnostics.quickUploadMbps == 0 && !diagnostics.isRunningQuickSpeed
        let hasDownloadResult = diagnostics.quickDownloadMbps > 0

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Quick Throughput Test", systemImage: "speedometer")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text(diagnostics.quickMirrorHost ?? "Multi-Mirror")
                    .font(.caption2.monospaced())
                    .foregroundStyle(accent)
                    .lineLimit(1)
            }

            Text("Adaptive 5–10 MB download with automatic mirror fallback (Apple CDN → CacheFly → OVH → Cloudflare) plus upload throughput check.")
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)

            HStack(spacing: 12) {
                metricBox(
                    "Download",
                    String(format: "%.1f Mbps", diagnostics.quickDownloadMbps),
                    sub: String(format: "Peak %.1f Mbps", diagnostics.quickPeakMbps),
                    color: accent
                )
                metricBox(
                    "Upload",
                    uploadFailed ? "Failed" : String(format: "%.1f Mbps", diagnostics.quickUploadMbps),
                    sub: uploadFailed ? "See notice below" : (diagnostics.quickTTFBMs.map { "TTFB \($0) ms" } ?? "TTFB -"),
                    color: uploadFailed ? XenZTheme.amber : XenZTheme.emerald
                )
            }

            if diagnostics.isRunningQuickSpeed {
                ProgressView(value: diagnostics.quickProgress)
                    .tint(accent)
            }

            if let err = diagnostics.quickError {
                let tint: Color = hasDownloadResult ? XenZTheme.amber : XenZTheme.rose
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.caption)
                        .foregroundStyle(tint)
                        .padding(.top, 1)
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).stroke(tint.opacity(0.45), lineWidth: 1))
            }

            Button {
                if diagnostics.isRunningQuickSpeed {
                    diagnostics.cancelQuickSpeedTest()
                } else {
                    diagnostics.startQuickSpeedTest()
                }
            } label: {
                Text(diagnostics.isRunningQuickSpeed ? "Cancel" : "Run Quick Speed Test")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
                    .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 12))
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(accent.opacity(0.6), lineWidth: 1))
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private func metricBox(_ title: String, _ value: String, sub: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(XenZTheme.textSecondary)
            Text(value)
                .font(.system(.subheadline, design: .monospaced).weight(.bold))
                .foregroundStyle(color)
            Text(sub)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(XenZTheme.textSecondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .font(.caption)
                .foregroundStyle(XenZTheme.textSecondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(XenZTheme.textPrimary)
                .multilineTextAlignment(.trailing)
        }
    }

    private func bufferbloatGradeColor(_ grade: BufferbloatGrade) -> Color {
        switch grade {
        case .aPlus, .a: return XenZTheme.emerald
        case .b: return accent
        case .c: return XenZTheme.amber
        case .d, .f: return XenZTheme.rose
        }
    }

    private func verdictColor(_ verdict: LeakVerdict) -> Color {
        switch verdict {
        case .safe: return XenZTheme.emerald
        case .warning: return XenZTheme.amber
        case .leak: return XenZTheme.rose
        }
    }

    private func unlockStatusColor(_ status: UnlockStatus) -> Color {
        switch status {
        case .unlocked: return XenZTheme.emerald
        case .regionLocked: return XenZTheme.amber
        case .blocked: return XenZTheme.rose
        case .unknown: return XenZTheme.textSecondary
        }
    }

    private func mtuTierLabel(_ mtu: Int) -> String {
        switch mtu {
        case ...1300: return "Mobile Safe"
        case 1301...1500: return "Standard"
        default: return "High-Throughput"
        }
    }

    private func applyRecommendedMTU(_ mtu: Int) {
        subscriptionService.updateSettings { s in
            s.tunMTU = mtu
        }
        HapticsManager.selection(enabled: subscriptionService.settings.hapticFeedbackEnabled)
        subscriptionService.showToast("TUN MTU set to \(mtu)")
        if vpnManager.isConnected {
            Task {
                await vpnManager.hotReload(
                    nodes: subscriptionService.activeNodesForConfig,
                    activeNodeID: subscriptionService.activeNodeID,
                    activeSubscription: subscriptionService.activeSubscription,
                    settings: subscriptionService.settings
                )
            }
        }
    }
}
