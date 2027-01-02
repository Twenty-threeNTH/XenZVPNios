import NetworkExtension
import SwiftUI
import XenZCore

// MARK: - Isolated Live-Ticking Dashboard Views

/// Isolates periodic uptime ticks so `DashboardView` does not re-evaluate every second.
struct DashboardUptimeTickerView: View {
    let connectedDate: Date
    let isPowerSaving: Bool

    var body: some View {
        TimelineView(.periodic(from: .now, by: isPowerSaving ? 2 : 1)) { context in
            let text = Self.formatDuration(since: connectedDate, now: context.date)
            if #available(iOS 17.0, *) {
                Text(text)
                    .font(.system(.title3, design: .monospaced).weight(.semibold))
                    .monospacedDigit()
                    .contentTransition(.numericText())
                    .foregroundStyle(XenZTheme.textPrimary)
            } else {
                Text(text)
                    .font(.system(.title3, design: .monospaced).weight(.semibold))
                    .monospacedDigit()
                    .foregroundStyle(XenZTheme.textPrimary)
            }
        }
    }

    static func formatDuration(since start: Date, now: Date) -> String {
        let elapsed = max(0, Int(now.timeIntervalSince(start)))
        let h = elapsed / 3600
        let m = (elapsed % 3600) / 60
        let s = elapsed % 60
        return String(format: "%02d:%02d:%02d", h, m, s)
    }
}

/// 4-state animated XenZ Power Ring isolating live traffic halo reactivity & countdown ticks.
struct DashboardPowerRingView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED

    @ObservedObject var telemetryStore: TunnelTelemetryStore
    let status: NEVPNStatus
    let isBusy: Bool
    let isPowerSaving: Bool
    let hasServers: Bool
    let timedPauseEndDate: Date?
    let timedPauseTotalSeconds: TimeInterval
    let stageText: String?
    let onTap: () -> Void
    let onPauseMinutes: (Int) -> Void
    let onResumePauseNow: () -> Void
    let onCancelPause: () -> Void
    let onResetSockets: () -> Void
    let onRequestPanicWipe: () -> Void

    @State private var breatheExpanded = false
    @State private var spinDegrees: Double = 0

    private var isConnected: Bool { status == .connected }
    private var isTransitioning: Bool {
        status == .connecting || status == .reasserting || status == .disconnecting
    }
    private var activePauseEnd: Date? {
        guard let end = timedPauseEndDate, end > Date() else { return nil }
        return end
    }
    private var isTimedPaused: Bool { activePauseEnd != nil }

    private var ringPrimaryColor: Color {
        if isConnected { return XenZTheme.emerald }
        if isTimedPaused || isTransitioning { return XenZTheme.amber }
        return colorScheme == .dark
            ? Color(red: 0.62, green: 0.68, blue: 0.78)
            : Color(red: 0.36, green: 0.43, blue: 0.54)
    }

    /// Subtle log-scaled reaction (0.0...1.0) driven by live throughput while connected.
    private var trafficIntensity: Double {
        guard isConnected, !isPowerSaving else { return 0 }
        let totalBps = max(0, telemetryStore.downlinkBps + telemetryStore.uplinkBps)
        guard totalBps > 512 else { return 0.1 }
        let logVal = log10(Double(totalBps) / 512.0) // ~0 at 0.5 KB/s, ~4 at 5 MB/s
        return min(1.0, max(0.12, logVal / 4.2))
    }

    private var centerLabel: String {
        if isTimedPaused { return String(localized: "TAP TO RESUME") }
        if isConnected { return String(localized: "TAP TO STOP") }
        if isTransitioning { return String(localized: "TAP TO CANCEL") }
        if !hasServers { return String(localized: "SETUP VPN") }
        return String(localized: "TAP TO CONNECT")
    }

    private var accessibilityLabelText: String {
        if isTimedPaused { return String(localized: "Resume VPN from Timed Pause") }
        if isConnected { return String(localized: "Disconnect VPN") }
        if isTransitioning { return String(localized: "Cancel VPN Connection") }
        if !hasServers { return String(localized: "Set Up VPN") }
        return String(localized: "Connect VPN")
    }

    var body: some View {
        let _ = isAMOLED
        Button(action: onTap) {
            ZStack {
                // Outer ambient halo reacting to state & live traffic
                Circle()
                    .fill(
                        isConnected
                            ? XenZTheme.emerald.opacity(0.16 + trafficIntensity * 0.18)
                            : (isTimedPaused
                                ? XenZTheme.amber.opacity(0.15)
                                : (isTransitioning
                                    ? accent.opacity(0.18)
                                    : ringPrimaryColor.opacity(breatheExpanded ? 0.14 : 0.05)))
                    )
                    .frame(width: 204, height: 204)
                    .scaleEffect(haloScale)
                    .blur(radius: isConnected ? (18 + trafficIntensity * 10) : (isTransitioning ? 16 : 10))
                    .animation(
                        XenZTheme.animation(.easeOut(duration: 0.45), reduceMotion: reduceMotion),
                        value: trafficIntensity
                    )

                // State-specific active ring stroke
                ringLayer

                // Brushed inner dial face
                Circle()
                    .fill(
                        RadialGradient(
                            colors: [XenZTheme.card, XenZTheme.surfaceInset],
                            center: .top,
                            startRadius: 12,
                            endRadius: 112
                        )
                    )
                    .frame(width: 152, height: 152)
                    .overlay(
                        Circle()
                            .stroke(
                                LinearGradient(
                                    colors: [
                                        Color.white.opacity(colorScheme == .dark ? 0.18 : 0.65),
                                        XenZTheme.cardBorder,
                                        Color.black.opacity(colorScheme == .dark ? 0.35 : 0.08),
                                    ],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                ),
                                lineWidth: 1.2
                            )
                    )
                    .shadow(
                        color: colorScheme == .dark ? Color.black.opacity(0.45) : Color.black.opacity(0.08),
                        radius: 12,
                        x: 0,
                        y: 6
                    )

                // Core glyph + label / timed pause countdown
                centerContent
            }
            .frame(width: 204, height: 204)
            .contentShape(Circle())
        }
        .buttonStyle(PowerRingPressStyle(reduceMotion: reduceMotion))
        .disabled(isBusy)
        .contextMenu {
            if isTimedPaused {
                Button {
                    HapticsManager.connectTap()
                    onResumePauseNow()
                } label: {
                    Label("Resume Now", systemImage: "play.circle.fill")
                }
                Button {
                    HapticsManager.selection()
                    onCancelPause()
                } label: {
                    Label("Cancel Timer", systemImage: "xmark.circle")
                }
            } else {
                Button {
                    HapticsManager.longPressPause()
                    onPauseMinutes(5)
                } label: {
                    Label("Pause 5 min", systemImage: "pause.circle")
                }
                Button {
                    HapticsManager.longPressPause()
                    onPauseMinutes(15)
                } label: {
                    Label("Pause 15 min", systemImage: "pause.circle.fill")
                }
                Button {
                    HapticsManager.longPressPause()
                    onPauseMinutes(30)
                } label: {
                    Label("Pause 30 min", systemImage: "clock.badge.exclamationmark")
                }
            }

            Divider()

            Button {
                HapticsManager.nodeOrCoreHotSwitch()
                onResetSockets()
            } label: {
                Label("Reset Sockets", systemImage: "arrow.triangle.2.circlepath")
            }
            .disabled(!isConnected)

            Divider()

            Button(role: .destructive) {
                HapticsManager.warning()
                onRequestPanicWipe()
            } label: {
                Label("Panic Wipe", systemImage: "flame.fill")
            }
        }
        .onAppear {
            updateRingAnimations()
        }
        .onChange(of: status) { _ in
            updateRingAnimations()
        }
        .onChange(of: isPowerSaving) { _ in
            updateRingAnimations()
        }
        .onChange(of: reduceMotion) { _ in
            updateRingAnimations()
        }
        .accessibilityLabel(accessibilityLabelText)
        .accessibilityValue(isTimedPaused ? String(localized: "Timed pause active") : (stageText ?? statusLabel))
        .accessibilityHint(String(localized: "Long press for timed pause, socket reset, or panic wipe."))
    }

    private var haloScale: CGFloat {
        if reduceMotion || isPowerSaving { return 0.98 }
        if isConnected {
            return CGFloat(1.0 + trafficIntensity * 0.085)
        }
        if isTransitioning {
            return 1.03
        }
        return breatheExpanded ? 1.04 : 0.94
    }

    @ViewBuilder
    private var ringLayer: some View {
        if let endDate = activePauseEnd {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = max(0, endDate.timeIntervalSince(context.date))
                let total = max(60, timedPauseTotalSeconds)
                let fraction = min(1.0, max(0.0, remaining / total))
                ZStack {
                    Circle()
                        .stroke(
                            XenZTheme.amber.opacity(0.22),
                            style: StrokeStyle(lineWidth: 4, lineCap: .round, dash: [8, 7])
                        )
                        .frame(width: 174, height: 174)
                    Circle()
                        .trim(from: 0, to: fraction)
                        .stroke(
                            XenZTheme.amber,
                            style: StrokeStyle(lineWidth: 4.5, lineCap: .round, dash: [8, 7])
                        )
                        .frame(width: 174, height: 174)
                        .rotationEffect(.degrees(-90))
                }
            }
        } else if isTransitioning {
            Circle()
                .stroke(
                    AngularGradient(
                        colors: [
                            XenZTheme.cyan.opacity(0.12),
                            XenZTheme.cyan,
                            XenZTheme.emerald,
                            XenZTheme.cyan.opacity(0.12),
                        ],
                        center: .center
                    ),
                    style: StrokeStyle(lineWidth: 4.5, lineCap: .round)
                )
                .frame(width: 174, height: 174)
                .rotationEffect(.degrees((reduceMotion || isPowerSaving) ? 0 : spinDegrees))
        } else if isConnected {
            Circle()
                .stroke(
                    AngularGradient(
                        colors: [
                            XenZTheme.emerald.opacity(0.65),
                            accent.opacity(0.75 + trafficIntensity * 0.25),
                            XenZTheme.emerald,
                            XenZTheme.emerald.opacity(0.65),
                        ],
                        center: .center
                    ),
                    lineWidth: 3.5 + CGFloat(trafficIntensity * 1.5)
                )
                .frame(width: 174, height: 174)
                .shadow(color: XenZTheme.emerald.opacity(0.3 + trafficIntensity * 0.25), radius: 8)
        } else {
            // Disconnected: brushed metallic breathing border
            Circle()
                .stroke(
                    AngularGradient(
                        colors: [
                            Color(white: colorScheme == .dark ? 0.30 : 0.62),
                            Color(white: colorScheme == .dark ? 0.72 : 0.88),
                            Color(white: colorScheme == .dark ? 0.24 : 0.56),
                            Color(white: colorScheme == .dark ? 0.64 : 0.84),
                            Color(white: colorScheme == .dark ? 0.30 : 0.62),
                        ],
                        center: .center
                    ),
                    lineWidth: 3.2
                )
                .frame(width: 174, height: 174)
                .opacity((reduceMotion || isPowerSaving) ? 0.85 : (breatheExpanded ? 0.98 : 0.66))
        }
    }

    @ViewBuilder
    private var centerContent: some View {
        if let endDate = activePauseEnd {
            VStack(spacing: 6) {
                Image(systemName: "pause.circle.fill")
                    .font(.system(size: 32, weight: .light))
                    .foregroundStyle(XenZTheme.amber)
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    let formatted = Self.formatCountdown(to: endDate, now: context.date)
                    if #available(iOS 17.0, *) {
                        Text(formatted)
                            .font(.system(.title3, design: .monospaced).weight(.bold))
                            .monospacedDigit()
                            .contentTransition(.numericText())
                            .foregroundStyle(XenZTheme.amber)
                    } else {
                        Text(formatted)
                            .font(.system(.title3, design: .monospaced).weight(.bold))
                            .monospacedDigit()
                            .foregroundStyle(XenZTheme.amber)
                    }
                }
                Text(centerLabel)
                    .font(.system(size: 9.5, weight: .bold))
                    .tracking(0.8)
                    .foregroundStyle(XenZTheme.textSecondary)
                    .minimumScaleFactor(0.75)
                    .lineLimit(1)
            }
            .padding(.horizontal, 12)
        } else {
            VStack(spacing: 10) {
                if isBusy || isTransitioning {
                    ProgressView()
                        .tint(isTransitioning ? XenZTheme.cyan : ringPrimaryColor)
                        .scaleEffect(1.3)
                } else {
                    Image(systemName: "power")
                        .font(.system(size: 46, weight: .light))
                        .foregroundStyle(isConnected ? XenZTheme.emerald : accent)
                        .shadow(color: (isConnected ? XenZTheme.emerald : accent).opacity(isConnected ? 0.55 : 0.25), radius: 8)
                }
                Text(centerLabel)
                    .font(.caption2.weight(.bold))
                    .tracking(1.0)
                    .foregroundStyle(XenZTheme.textPrimary.opacity(0.82))
                    .minimumScaleFactor(0.75)
                    .lineLimit(1)
            }
            .padding(.horizontal, 12)
        }
    }

    private var statusLabel: String {
        switch status {
        case .connected: return String(localized: "Connected")
        case .connecting: return String(localized: "Connecting")
        case .reasserting: return String(localized: "Reasserting")
        case .disconnecting: return String(localized: "Disconnecting")
        default: return String(localized: "Disconnected")
        }
    }

    private func updateRingAnimations() {
        if isPowerSaving || reduceMotion {
            breatheExpanded = false
            spinDegrees = 0
            return
        }
        if isTransitioning {
            breatheExpanded = false
            spinDegrees = 0
            withAnimation(.linear(duration: 1.15).repeatForever(autoreverses: false)) {
                spinDegrees = 360
            }
        } else if !isConnected && !isTimedPaused {
            spinDegrees = 0
            withAnimation(.easeInOut(duration: 2.2).repeatForever(autoreverses: true)) {
                breatheExpanded = true
            }
        } else {
            breatheExpanded = false
            spinDegrees = 0
        }
    }

    private static func formatCountdown(to endDate: Date, now: Date) -> String {
        let secs = max(0, Int(ceil(endDate.timeIntervalSince(now))))
        let m = secs / 60
        let s = secs % 60
        return String(format: "%02d:%02d", m, s)
    }
}

private struct PowerRingPressStyle: ButtonStyle {
    let reduceMotion: Bool

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.94 : 1.0)
            .opacity(configuration.isPressed ? 0.92 : 1.0)
            .animation(
                XenZTheme.animation(.spring(response: 0.24, dampingFraction: 0.72), reduceMotion: reduceMotion),
                value: configuration.isPressed
            )
    }
}

// MARK: - Unified Live Speed + Exit IP Card

struct DashboardLiveSpeedAndExitCard: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @ObservedObject var telemetryStore: TunnelTelemetryStore

    let isConnected: Bool
    let isPowerSaving: Bool
    let exitIPState: ExitIPState
    let ipInfo: ExternalIPInfo?
    let exitNodeLabel: String?
    let isWARPExitActive: Bool
    let detectedWS1008Failure: Bool
    let screenshotRedactionEnabled: Bool
    let canExpandMap: Bool
    @Binding var isMapExpanded: Bool
    let onVerifyExitIP: () -> Void
    let onOpenConnections: () -> Void
    let onOpenNetworkTools: () -> Void

    @State private var sparkPulse = false

    var body: some View {
        let _ = isAMOLED
        let usedBytes = max(0, telemetryStore.memoryBytes)
        let usedMB = Double(usedBytes) / (1024.0 * 1024.0)
        let memoryColor: Color = usedMB > 42.0 ? XenZTheme.rose : (usedMB >= 32.0 ? XenZTheme.amber : XenZTheme.emerald)
        let dlRate = SubscriptionUserInfo.formatRate(telemetryStore.downlinkBps)
        let ulRate = SubscriptionUserInfo.formatRate(telemetryStore.uplinkBps)

        VStack(spacing: 12) {
            HStack(spacing: 12) {
                speedMetricColumn(
                    title: String(localized: "Download"),
                    value: dlRate,
                    total: SubscriptionUserInfo.formatBytes(telemetryStore.downlinkTotal),
                    color: accent,
                    icon: "arrow.down"
                )
                Divider()
                    .frame(height: 44)
                    .overlay(XenZTheme.cardBorder)
                speedMetricColumn(
                    title: String(localized: "Upload"),
                    value: ulRate,
                    total: SubscriptionUserInfo.formatBytes(telemetryStore.uplinkTotal),
                    color: XenZTheme.emerald,
                    icon: "arrow.up"
                )
            }

            ZStack(alignment: .topTrailing) {
                SparklineView(
                    downlink: telemetryStore.downlinkHistory,
                    uplink: telemetryStore.uplinkHistory,
                    downlinkColor: accent
                )
                .frame(height: 48)

                Circle()
                    .fill(isPowerSaving ? XenZTheme.amber : (isConnected ? XenZTheme.emerald : accent))
                    .frame(width: 6, height: 6)
                    .opacity(isPowerSaving ? 0.65 : (sparkPulse ? 1.0 : 0.35))
                    .padding(7)
            }

            HStack {
                Button(action: onOpenConnections) {
                    if #available(iOS 17.0, *) {
                        Label("\(telemetryStore.connectionsOut) conns", systemImage: "point.3.connected.trianglepath.dotted")
                            .monospacedDigit()
                            .contentTransition(.numericText())
                            .foregroundStyle(accent)
                    } else {
                        Label("\(telemetryStore.connectionsOut) conns", systemImage: "point.3.connected.trianglepath.dotted")
                            .monospacedDigit()
                            .foregroundStyle(accent)
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(String(localized: "Connections"))
                .accessibilityValue("\(telemetryStore.connectionsOut)")

                Spacer()

                Label(
                    usedBytes > 0 ? String(format: "%.1f MB / 50 MB", usedMB) : "Idle / 50 MB",
                    systemImage: "memorychip"
                )
                .monospacedDigit()
                .foregroundStyle(usedBytes > 0 ? memoryColor : XenZTheme.textSecondary)
            }
            .font(.caption2.monospacedDigit())
            .foregroundStyle(XenZTheme.textSecondary)

            if isConnected {
                Divider().overlay(XenZTheme.cardBorder)
                exitIPRow
            }
        }
        .padding(14)
        .xenZCard(cornerRadius: XenZTheme.cardRadius)
        .onAppear { updateSparkPulse() }
        .onChange(of: isPowerSaving) { _ in updateSparkPulse() }
        .onChange(of: reduceMotion) { _ in updateSparkPulse() }
    }

    private var exitIPRow: some View {
        let isFailed: Bool = {
            if case .failed = exitIPState { return true }
            return false
        }()
        let statusAccent: Color = {
            switch exitIPState {
            case .verifying: return accent
            case .failed: return XenZTheme.amber
            case .verified, .idle: return XenZTheme.emerald
            }
        }()
        let ws1008Message: String? = {
            guard isFailed, detectedWS1008Failure else { return nil }
            return String(localized: "Server rejected tunnel (WebSocket 1008: Unavailable). Check UUID, server quota/status, or switch node.")
        }()

        return HStack(spacing: 10) {
            Button {
                guard canExpandMap else { return }
                HapticsManager.selection()
                XenZTheme.withMotion(XenZTheme.springInteractive, reduceMotion: reduceMotion) {
                    isMapExpanded.toggle()
                }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: isFailed ? "exclamationmark.triangle.fill" : "network.badge.shield.half.filled")
                        .font(.title3)
                        .foregroundStyle(statusAccent)
                        .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: 2) {
                        switch exitIPState {
                        case .verifying:
                            Text("Verifying Exit IP…")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(XenZTheme.textPrimary)
                            if let info = ipInfo, !info.isError, !info.ip.isEmpty {
                                redactedIPText(info.country.isEmpty ? info.ip : "\(info.ip) • \(info.country)", font: .caption2.monospaced(), color: XenZTheme.textSecondary)
                            } else {
                                Text("Checking public IP through active tunnel")
                                    .font(.caption2)
                                    .foregroundStyle(XenZTheme.textSecondary)
                                    .lineLimit(1)
                            }
                        case .verified(let result):
                            let label = (result.country?.isEmpty == false)
                                ? "\(result.ip) • \(result.country ?? "")"
                                : result.ip
                            redactedIPText(label, font: .subheadline.monospaced().weight(.semibold), color: XenZTheme.textPrimary)

                            if let isp = result.isp, !isp.isEmpty {
                                Text(isp)
                                    .font(.caption2)
                                    .foregroundStyle(XenZTheme.textSecondary)
                                    .lineLimit(1)
                            } else {
                                Text(
                                    (result.country ?? "").isEmpty
                                        ? String(localized: "Exit IP verified (location unavailable)")
                                        : String(localized: "Exit IP verified")
                                )
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.textSecondary)
                                .lineLimit(1)
                            }

                            if let resolvedLabel = (exitNodeLabel?.isEmpty == false ? exitNodeLabel : (result.isWARPExit ? String(localized: "WARP Exit") : nil)) {
                                let isWARP = result.isWARPExit || isWARPExitActive
                                HStack(spacing: 4) {
                                    Image(systemName: isWARP ? "bolt.shield.fill" : "arrow.triangle.branch")
                                        .font(.caption2)
                                    Text(resolvedLabel)
                                        .font(.caption2.weight(.medium))
                                        .lineLimit(1)
                                }
                                .foregroundStyle(isWARP ? accent : XenZTheme.textSecondary)
                            }
                        case .failed(let message):
                            Text("Unavailable")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(XenZTheme.amber)
                            Text(ws1008Message ?? (message.isEmpty ? String(localized: "Could not reach IP verification servers. Tap Retry.") : message))
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.textSecondary)
                                .lineLimit(3)
                        case .idle:
                            Text("Tunnel Active")
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(XenZTheme.textPrimary)
                            Text("Tap Verify IP to check your exit address")
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.textSecondary)
                                .lineLimit(1)
                        }
                    }

                    Spacer(minLength: 4)

                    if canExpandMap {
                        Image(systemName: isMapExpanded ? "chevron.up" : "map.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(accent)
                            .padding(6)
                            .background(accent.opacity(0.12), in: Circle())
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(String(localized: "Exit IP Verification"))
            .accessibilityHint(canExpandMap ? String(localized: "Tap to expand or collapse the exit location map.") : "")

            Button(action: onOpenNetworkTools) {
                Image(systemName: "waveform.path.ecg")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(accent)
                    .frame(width: 32, height: 32)
                    .background(accent.opacity(0.14), in: Circle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(String(localized: "Network Quality & Leaks"))

            Button {
                HapticsManager.selection()
                onVerifyExitIP()
            } label: {
                switch exitIPState {
                case .verifying:
                    ProgressView().tint(accent)
                        .frame(minWidth: 48)
                case .verified:
                    Text("Refresh")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(XenZTheme.emerald, in: Capsule())
                case .failed:
                    Text("Retry")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(XenZTheme.amber, in: Capsule())
                case .idle:
                    Text("Verify")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(XenZTheme.onAccent)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(XenZTheme.emerald, in: Capsule())
                }
            }
            .disabled(exitIPState == .verifying)
        }
    }

    @ViewBuilder
    private func redactedIPText(_ text: String, font: Font, color: Color) -> some View {
        if screenshotRedactionEnabled {
            Text(text)
                .font(font)
                .foregroundStyle(color)
                .lineLimit(1)
                .redacted(reason: .privacy)
                .blur(radius: 6)
                .accessibilityLabel(String(localized: "Redacted IP"))
        } else {
            Text(text)
                .font(font)
                .foregroundStyle(color)
                .lineLimit(1)
        }
    }

    private func speedMetricColumn(title: String, value: String, total: String, color: Color, icon: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(color)
                Text(title)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }
            if #available(iOS 17.0, *) {
                Text(value)
                    .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                    .monospacedDigit()
                    .contentTransition(.numericText())
                    .foregroundStyle(XenZTheme.textPrimary)
                    .lineLimit(1)
            } else {
                Text(value)
                    .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                    .monospacedDigit()
                    .foregroundStyle(XenZTheme.textPrimary)
                    .lineLimit(1)
            }
            Text("Total \(total)")
                .font(.caption2.monospacedDigit())
                .monospacedDigit()
                .foregroundStyle(XenZTheme.textSecondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func updateSparkPulse() {
        if isPowerSaving || reduceMotion {
            sparkPulse = false
        } else {
            withAnimation(.easeInOut(duration: 1.2).repeatForever(autoreverses: true)) {
                sparkPulse = true
            }
        }
    }
}

// MARK: - Preserved Standalone Telemetry & Countdown Views

struct LiveTelemetryCardView: View {
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @ObservedObject var telemetryStore: TunnelTelemetryStore
    let isPowerSaving: Bool
    let onOpenConnections: () -> Void

    @State private var sparkPulse = false

    init(
        telemetryStore: TunnelTelemetryStore,
        isPowerSaving: Bool = false,
        onOpenConnections: @escaping () -> Void
    ) {
        self.telemetryStore = telemetryStore
        self.isPowerSaving = isPowerSaving
        self.onOpenConnections = onOpenConnections
    }

    var body: some View {
        let _ = isAMOLED
        let usedBytes = max(0, telemetryStore.memoryBytes)
        let usedMB = Double(usedBytes) / (1024.0 * 1024.0)
        let memoryColor: Color = usedMB > 42.0 ? XenZTheme.rose : (usedMB >= 32.0 ? XenZTheme.amber : XenZTheme.emerald)
        let dlRate = SubscriptionUserInfo.formatRate(telemetryStore.downlinkBps)
        let ulRate = SubscriptionUserInfo.formatRate(telemetryStore.uplinkBps)

        VStack(spacing: 12) {
            HStack(spacing: 12) {
                telemetryMetric(
                    title: String(localized: "Download"),
                    value: dlRate,
                    total: SubscriptionUserInfo.formatBytes(telemetryStore.downlinkTotal),
                    color: accent,
                    icon: "arrow.down"
                )
                Divider()
                    .frame(height: 44)
                    .overlay(XenZTheme.cardBorder)
                telemetryMetric(
                    title: String(localized: "Upload"),
                    value: ulRate,
                    total: SubscriptionUserInfo.formatBytes(telemetryStore.uplinkTotal),
                    color: XenZTheme.emerald,
                    icon: "arrow.up"
                )
            }

            ZStack(alignment: .topTrailing) {
                SparklineView(
                    downlink: telemetryStore.downlinkHistory,
                    uplink: telemetryStore.uplinkHistory,
                    downlinkColor: accent
                )
                .frame(height: 54)

                Circle()
                    .fill(isPowerSaving ? XenZTheme.amber : accent)
                    .frame(width: 6, height: 6)
                    .opacity(isPowerSaving ? 0.65 : (sparkPulse ? 1.0 : 0.35))
                    .padding(7)
            }

            HStack {
                Button(action: onOpenConnections) {
                    Label("\(telemetryStore.connectionsOut) conns", systemImage: "point.3.connected.trianglepath.dotted")
                        .monospacedDigit()
                        .foregroundStyle(accent)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(String(localized: "Connections"))
                .accessibilityValue("\(telemetryStore.connectionsOut)")
                .accessibilityHint(String(localized: "Double tap to inspect active tunnel connections."))

                Spacer()
                Label(
                    usedBytes > 0 ? String(format: "%.1f MB / 50 MB", usedMB) : "Idle / 50 MB",
                    systemImage: "memorychip"
                )
                .monospacedDigit()
                .foregroundStyle(usedBytes > 0 ? memoryColor : XenZTheme.textSecondary)
            }
            .font(.caption2.monospacedDigit())
            .foregroundStyle(XenZTheme.textSecondary)
        }
        .padding(14)
        .xenZCard(cornerRadius: XenZTheme.cardRadius)
        .onAppear { updateSparkPulse() }
        .onChange(of: isPowerSaving) { _ in updateSparkPulse() }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(String(localized: "Live Traffic Telemetry"))
        .accessibilityValue("Download \(dlRate), Upload \(ulRate), \(telemetryStore.connectionsOut) active connections")
    }

    private func updateSparkPulse() {
        if isPowerSaving {
            withAnimation(.easeOut(duration: 0.2)) {
                sparkPulse = false
            }
        } else {
            withAnimation(.easeInOut(duration: 1.2).repeatForever(autoreverses: true)) {
                sparkPulse = true
            }
        }
    }

    private func telemetryMetric(title: String, value: String, total: String, color: Color, icon: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(color)
                Text(title)
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            }
            Text(value)
                .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                .monospacedDigit()
                .foregroundStyle(XenZTheme.textPrimary)
            Text("Total \(total)")
                .font(.caption2.monospacedDigit())
                .monospacedDigit()
                .foregroundStyle(XenZTheme.textSecondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct CaptivePauseCountdownView: View {
    let endDate: Date

    var body: some View {
        let now = Date()
        Text("Auto-reconnecting in \(Text(timerInterval: now...max(now, endDate), countsDown: true, showsHours: false).monospacedDigit())")
            .font(.caption.monospacedDigit())
            .monospacedDigit()
            .foregroundStyle(XenZTheme.textSecondary)
    }
}

struct QuickConnsToolButton: View {
    @ObservedObject var connectionsStore: TunnelConnectionsStore
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: "network")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(XenZTheme.violet)
                Text("Conns (\(connectionsStore.displayedConnectionCount))")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .monospacedDigit()
                    .foregroundStyle(XenZTheme.textPrimary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(XenZTheme.card, in: Capsule())
            .overlay(Capsule().stroke(XenZTheme.violet.opacity(0.38), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(String(localized: "Connections"))
        .accessibilityValue("\(connectionsStore.displayedConnectionCount)")
        .accessibilityHint(String(localized: "Double tap to inspect and manage live connections."))
    }
}

struct SparklineView: View {
    let downlink: [Double]
    let uplink: [Double]
    let downlinkColor: Color

    var body: some View {
        GeometryReader { geo in
            let maxVal = max(downlink.max() ?? 1, uplink.max() ?? 1, 1024)
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(XenZTheme.surfaceInset)
                drawPath(values: downlink, maxVal: maxVal, size: geo.size)
                    .stroke(downlinkColor, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                drawPath(values: uplink, maxVal: maxVal, size: geo.size)
                    .stroke(XenZTheme.emerald.opacity(0.85), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
            }
        }
    }

    private func drawPath(values: [Double], maxVal: Double, size: CGSize) -> Path {
        Path { path in
            guard values.count > 1 else { return }
            let stepX = size.width / CGFloat(values.count - 1)
            for (index, val) in values.enumerated() {
                let x = CGFloat(index) * stepX
                let ratio = min(1.0, max(0.0, val / maxVal))
                let y = size.height - (CGFloat(ratio) * (size.height - 8)) - 4
                if index == 0 {
                    path.move(to: CGPoint(x: x, y: y))
                } else {
                    path.addLine(to: CGPoint(x: x, y: y))
                }
            }
        }
    }
}
