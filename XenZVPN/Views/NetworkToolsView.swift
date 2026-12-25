import SwiftUI
import XenZCore

struct NetworkToolsView: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @StateObject private var diagnostics = NetworkDiagnosticsService()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    networkQualityCard
                    stunTestCard
                    leakTestCard
                    reachabilityCard
                    quickSpeedCard
                }
                .padding(16)
            }
            .background(XenZTheme.background)
            .navigationTitle("Network Quality & Leaks")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") {
                        diagnostics.cancelNetworkQualityTest()
                        diagnostics.cancelSTUNTest()
                        diagnostics.cancelQuickSpeedTest()
                        dismiss()
                    }
                }
            }
        }
        .onDisappear {
            diagnostics.cancelNetworkQualityTest()
            diagnostics.cancelSTUNTest()
            diagnostics.cancelQuickSpeedTest()
        }
    }

    private var networkQualityCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Responsiveness Test (RPM)", systemImage: "gauge.with.dots.needle.67percent")
                    .font(.headline)
                    .foregroundStyle(.white)
                Spacer()
                Text("Apple RPM")
                    .font(.caption2.monospaced())
                    .foregroundStyle(XenZTheme.cyan)
            }

            Text(diagnostics.nqPhaseLabel)
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                metricBox("Download", String(format: "%.1f Mbps", diagnostics.nqDownloadMbps), sub: "\(diagnostics.nqDownloadRPM) RPM", color: XenZTheme.cyan)
                metricBox("Upload", String(format: "%.1f Mbps", diagnostics.nqUploadMbps), sub: "\(diagnostics.nqUploadRPM) RPM", color: XenZTheme.emerald)
            }

            HStack(spacing: 12) {
                metricBox("Idle Latency", diagnostics.nqIdleLatencyMs > 0 ? "\(diagnostics.nqIdleLatencyMs) ms" : "-", sub: "Baseline RTT", color: XenZTheme.amber)
                metricBox(
                    "Accuracy",
                    diagnostics.nqPhase >= 1 ? NetworkDiagnosticsService.accuracyLabel(diagnostics.nqDownloadAccuracy) : "-",
                    sub: "Up: \(NetworkDiagnosticsService.accuracyLabel(diagnostics.nqUploadAccuracy))",
                    color: .white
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
                        ProgressView().tint(.black)
                        Text("Stop Test")
                    } else {
                        Image(systemName: "play.fill")
                        Text("Start Network Quality Test")
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.black)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(diagnostics.isRunningNQ ? XenZTheme.amber : XenZTheme.cyan, in: RoundedRectangle(cornerRadius: 12))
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
                    .foregroundStyle(.white)
                Spacer()
                Text("Xray-core")
                    .font(.caption2.monospaced())
                    .foregroundStyle(XenZTheme.amber)
            }

            Text(diagnostics.stunPhaseLabel)
                .font(.caption)
                .foregroundStyle(.secondary)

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
                    .foregroundStyle(.secondary)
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
                        ProgressView().tint(.black)
                        Text("Stop STUN Test")
                    } else {
                        Image(systemName: "waveform.path.ecg")
                        Text("Run STUN / NAT Test")
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.black)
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
                Label("DNS, IP & ASN Leak Test", systemImage: "shield.lefthalf.filled.badge.checkmark")
                    .font(.headline)
                    .foregroundStyle(.white)
                Spacer()
                if let result = diagnostics.leakResult {
                    Text(result.verdict.title)
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(.black)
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
                    .foregroundStyle(.secondary)
            }

            Button {
                Task {
                    await diagnostics.runLeakTest(
                        vpnConnected: vpnManager.isConnected,
                        remoteDNS: subscriptionService.settings.remoteDNS,
                        ipv6Enabled: subscriptionService.settings.enableIPv6
                    )
                }
            } label: {
                HStack {
                    if diagnostics.isRunningLeakTest {
                        ProgressView().tint(.black)
                        Text("Running Leak Check…")
                    } else {
                        Image(systemName: "magnifyingglass")
                        Text("Run Leak Test")
                    }
                }
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.black)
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
                    .foregroundStyle(.white)
                Spacer()
                Button {
                    Task { await diagnostics.runReachabilityChecks() }
                } label: {
                    if diagnostics.isCheckingReachability {
                        ProgressView()
                    } else {
                        Text("Check")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.cyan)
                    }
                }
            }

            if diagnostics.reachabilityResults.isEmpty {
                Text("Probe Cloudflare, Google, GitHub, YouTube, OpenAI, Ookla Speedtest, and Apple Mensura through the current route.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(diagnostics.reachabilityResults) { item in
                    HStack {
                        Image(systemName: item.isReachable ? "checkmark.circle.fill" : "xmark.circle.fill")
                            .foregroundStyle(item.isReachable ? XenZTheme.emerald : XenZTheme.rose)
                        Text(item.name)
                            .font(.subheadline)
                            .foregroundStyle(.white)
                        Spacer()
                        if let ms = item.latencyMs {
                            Text("\(ms) ms")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        if let code = item.statusCode {
                            Text("HTTP \(code)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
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
                            .foregroundStyle(.white.opacity(0.92))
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
                    .foregroundStyle(.white)
                Spacer()
                Text(diagnostics.quickMirrorHost ?? "Multi-Mirror")
                    .font(.caption2.monospaced())
                    .foregroundStyle(XenZTheme.cyan)
                    .lineLimit(1)
            }

            Text("Adaptive 5–10 MB download with automatic mirror fallback (Apple CDN → CacheFly → OVH → Cloudflare) plus upload throughput check.")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                metricBox(
                    "Download",
                    String(format: "%.1f Mbps", diagnostics.quickDownloadMbps),
                    sub: String(format: "Peak %.1f Mbps", diagnostics.quickPeakMbps),
                    color: XenZTheme.cyan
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
                    .tint(XenZTheme.cyan)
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
                        .foregroundStyle(.white.opacity(0.92))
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
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 9)
                    .background(XenZTheme.background, in: RoundedRectangle(cornerRadius: 12))
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.cyan.opacity(0.6), lineWidth: 1))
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
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(.subheadline, design: .monospaced).weight(.bold))
                .foregroundStyle(color)
            Text(sub)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(XenZTheme.background.opacity(0.7), in: RoundedRectangle(cornerRadius: 10))
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(.white)
                .multilineTextAlignment(.trailing)
        }
    }

    private func verdictColor(_ verdict: LeakVerdict) -> Color {
        switch verdict {
        case .safe: return XenZTheme.emerald
        case .warning: return XenZTheme.amber
        case .leak: return XenZTheme.rose
        }
    }
}
