import SwiftUI
import XenZCore

// MARK: - Isolated Live-Ticking Dashboard Views

/// Isolates periodic uptime ticks so `DashboardView` does not re-evaluate every second.
struct DashboardUptimeTickerView: View {
    let connectedDate: Date
    let isPowerSaving: Bool

    var body: some View {
        TimelineView(.periodic(from: .now, by: isPowerSaving ? 2 : 1)) { context in
            Text(Self.formatDuration(since: connectedDate, now: context.date))
                .font(.system(.title3, design: .monospaced).weight(.semibold))
                .monospacedDigit()
                .foregroundStyle(XenZTheme.textPrimary)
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

struct LiveTelemetryCardView: View {
    @Environment(\.xenZAccent) private var accent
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
                .foregroundStyle(usedBytes > 0 ? memoryColor : .secondary)
            }
            .font(.caption2.monospacedDigit())
            .foregroundStyle(.secondary)
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
        .onAppear {
            updateSparkPulse()
        }
        .onChange(of: isPowerSaving) { _ in
            updateSparkPulse()
        }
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
                    .foregroundStyle(.secondary)
            }
            Text(value)
                .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                .monospacedDigit()
                .foregroundStyle(XenZTheme.textPrimary)
            Text("Total \(total)")
                .font(.caption2.monospacedDigit())
                .monospacedDigit()
                .foregroundStyle(.secondary)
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
            .foregroundStyle(.secondary)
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
                RoundedRectangle(cornerRadius: 10)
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
