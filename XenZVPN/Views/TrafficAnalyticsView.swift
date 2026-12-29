import Charts
import SwiftUI
import XenZCore

private enum TrafficAnalyticsRange: Int, CaseIterable, Identifiable {
    case sevenDays = 7
    case thirtyDays = 30

    var id: Int { rawValue }

    var label: String {
        switch self {
        case .sevenDays: return "7 Days"
        case .thirtyDays: return "30 Days"
        }
    }
}

private struct TrafficChartPoint: Identifiable, Sendable {
    let id: String
    let date: Date
    let direction: String
    let megabytes: Double
}

struct TrafficAnalyticsView: View {
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var selectedRange: TrafficAnalyticsRange = .sevenDays
    @State private var records: [DailyTrafficRecord] = []
    @State private var showResetConfirm = false

    private let store = SharedContainerStore.shared

    init() {}

    private var filteredRecords: [DailyTrafficRecord] {
        let calendar = Calendar(identifier: .gregorian)
        let today = calendar.startOfDay(for: Date())
        let formatter = Self.cachedDateKeyFormatter
        let recordMap = Dictionary(
            records.map { ($0.dateKey, $0) },
            uniquingKeysWith: { lhs, rhs in
                DailyTrafficRecord(
                    dateKey: lhs.dateKey,
                    uplinkBytes: lhs.uplinkBytes &+ rhs.uplinkBytes,
                    downlinkBytes: lhs.downlinkBytes &+ rhs.downlinkBytes,
                    sessionSeconds: lhs.sessionSeconds &+ rhs.sessionSeconds
                )
            }
        )

        var output: [DailyTrafficRecord] = []
        output.reserveCapacity(selectedRange.rawValue)
        for offset in stride(from: selectedRange.rawValue - 1, through: 0, by: -1) {
            guard let day = calendar.date(byAdding: .day, value: -offset, to: today) else { continue }
            let key = formatter.string(from: day)
            if let existing = recordMap[key] {
                output.append(existing)
            } else {
                output.append(DailyTrafficRecord(dateKey: key, uplinkBytes: 0, downlinkBytes: 0, sessionSeconds: 0))
            }
        }
        return output
    }

    private var nonEmptyRecords: [DailyTrafficRecord] {
        filteredRecords.filter { $0.totalBytes > 0 || $0.sessionSeconds > 0 }
    }

    private var totalDownloadBytes: Int64 {
        filteredRecords.reduce(0) { $0 + max(0, $1.downlinkBytes) }
    }

    private var totalUploadBytes: Int64 {
        filteredRecords.reduce(0) { $0 + max(0, $1.uplinkBytes) }
    }

    private var totalBytes: Int64 {
        totalDownloadBytes + totalUploadBytes
    }

    private var totalSessionSeconds: Int {
        filteredRecords.reduce(0) { $0 + max(0, $1.sessionSeconds) }
    }

    private var activeDayCount: Int {
        max(1, filteredRecords.filter { $0.totalBytes > 0 }.count)
    }

    private var dailyAverageBytes: Int64 {
        totalBytes / Int64(activeDayCount)
    }

    private var peakDayRecord: DailyTrafficRecord? {
        filteredRecords.max(by: { $0.totalBytes < $1.totalBytes }).flatMap { $0.totalBytes > 0 ? $0 : nil }
    }

    private var chartPoints: [TrafficChartPoint] {
        let keyFmt = Self.cachedDateKeyFormatter
        var points: [TrafficChartPoint] = []
        points.reserveCapacity(filteredRecords.count * 2)
        for item in filteredRecords {
            guard let parsedDate = keyFmt.date(from: item.dateKey) else { continue }
            let downMB = Double(max(0, item.downlinkBytes)) / (1024.0 * 1024.0)
            let upMB = Double(max(0, item.uplinkBytes)) / (1024.0 * 1024.0)
            points.append(
                TrafficChartPoint(
                    id: "\(item.dateKey)-down",
                    date: parsedDate,
                    direction: "Download",
                    megabytes: downMB
                )
            )
            points.append(
                TrafficChartPoint(
                    id: "\(item.dateKey)-up",
                    date: parsedDate,
                    direction: "Upload",
                    megabytes: upMB
                )
            )
        }
        return points
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                Picker("Window", selection: $selectedRange) {
                    ForEach(TrafficAnalyticsRange.allCases) { window in
                        Text(window.label).tag(window)
                    }
                }
                .pickerStyle(.segmented)

                summaryGrid
                chartCard

                if let sub = subscriptionService.activeSubscription, let userInfo = sub.userInfo {
                    quotaBurnRateCard(subscriptionName: sub.name, userInfo: userInfo)
                }

                dailyBreakdownCard
            }
            .padding(16)
        }
        .background(XenZTheme.background)
        .navigationTitle("Traffic Analytics")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                HStack(spacing: 12) {
                    Button {
                        reloadHistory()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .accessibilityLabel("Refresh Traffic History")

                    Button(role: .destructive) {
                        showResetConfirm = true
                    } label: {
                        Image(systemName: "trash")
                    }
                    .disabled(records.isEmpty)
                    .accessibilityLabel("Reset Traffic History")
                }
            }
        }
        .onAppear {
            reloadHistory()
        }
        .confirmationDialog(
            "Reset Traffic History?",
            isPresented: $showResetConfirm,
            titleVisibility: .visible
        ) {
            Button("Reset History", role: .destructive) {
                store.clearTrafficHistory()
                records = []
                subscriptionService.showToast("Traffic history cleared")
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This clears locally recorded daily upload, download, and session totals.")
        }
    }

    private var summaryGrid: some View {
        VStack(spacing: 10) {
            HStack(spacing: 10) {
                statTile(
                    title: "Total (\(selectedRange.label))",
                    value: SubscriptionUserInfo.formatBytes(totalBytes),
                    subtitle: "↓ \(SubscriptionUserInfo.formatBytes(totalDownloadBytes))  ↑ \(SubscriptionUserInfo.formatBytes(totalUploadBytes))",
                    color: accent
                )
                statTile(
                    title: "Daily Average",
                    value: SubscriptionUserInfo.formatBytes(dailyAverageBytes),
                    subtitle: "Across \(activeDayCount) active \(activeDayCount == 1 ? "day" : "days")",
                    color: XenZTheme.emerald
                )
            }
            HStack(spacing: 10) {
                statTile(
                    title: "Connected Time",
                    value: formatDuration(totalSessionSeconds),
                    subtitle: "Recorded sessions",
                    color: XenZTheme.violet
                )
                statTile(
                    title: "Peak Day",
                    value: peakDayRecord.map { SubscriptionUserInfo.formatBytes($0.totalBytes) } ?? "0 B",
                    subtitle: peakDayRecord?.dateKey ?? "No data yet",
                    color: XenZTheme.amber
                )
            }
        }
    }

    private var chartCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Daily Usage", systemImage: "chart.bar.fill")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text("MB / day")
                    .font(.caption2.monospaced())
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            if totalBytes == 0 {
                VStack(spacing: 8) {
                    Image(systemName: "chart.bar.xaxis")
                        .font(.system(size: 32))
                        .foregroundStyle(XenZTheme.textSecondary)
                    Text("No traffic recorded in the last \(selectedRange.rawValue) days")
                        .font(.subheadline)
                        .foregroundStyle(XenZTheme.textSecondary)
                    Text("Connect VPN to automatically track daily upload and download volume.")
                        .font(.caption)
                        .foregroundStyle(XenZTheme.textSecondary)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 28)
            } else {
                Chart(chartPoints) { point in
                    BarMark(
                        x: .value("Day", point.date, unit: .day),
                        y: .value("MB", point.megabytes)
                    )
                    .foregroundStyle(by: .value("Direction", point.direction))
                    .cornerRadius(3)
                }
                .chartForegroundStyleScale([
                    "Download": accent,
                    "Upload": XenZTheme.emerald,
                ])
                .chartLegend(position: .top, alignment: .leading)
                .chartYAxis {
                    AxisMarks(position: .leading) { value in
                        AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [3, 3]))
                            .foregroundStyle(XenZTheme.cardBorder)
                        AxisValueLabel {
                            if let mb = value.as(Double.self) {
                                Text(formatAxisMB(mb))
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(XenZTheme.textSecondary)
                            }
                        }
                    }
                }
                .chartXAxis {
                    AxisMarks(values: .stride(by: .day, count: selectedRange == .sevenDays ? 1 : 5)) { value in
                        AxisValueLabel {
                            if let date = value.as(Date.self) {
                                Text(formatAxisDate(date))
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(XenZTheme.textSecondary)
                            }
                        }
                    }
                }
                .frame(height: 210)
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private func quotaBurnRateCard(subscriptionName: String, userInfo: SubscriptionUserInfo) -> some View {
        let burnRate = recentDailyBurnBytes()
        let remaining = userInfo.remainingBytes
        let projectedDays: Int? = {
            guard let remaining, burnRate > 0 else { return nil }
            return Int(remaining / burnRate)
        }()
        let willExceedBeforeExpiry: Bool = {
            guard let projectedDays, let daysLeft = userInfo.daysRemaining, daysLeft > 0 else { return false }
            return projectedDays < daysLeft
        }()

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Quota Burn-Rate Estimate", systemImage: "flame.fill")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text(subscriptionName)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(accent)
                    .lineLimit(1)
            }

            if let progress = userInfo.usageProgress {
                ProgressView(value: progress)
                    .tint(progress > 0.9 ? XenZTheme.rose : accent)
            }

            HStack {
                Text("Used: \(SubscriptionUserInfo.formatBytes(userInfo.usedBytes))")
                Spacer()
                if userInfo.total > 0 {
                    Text("Total: \(SubscriptionUserInfo.formatBytes(userInfo.total))")
                } else {
                    Text("Unlimited / Unreported")
                }
            }
            .font(.caption.monospacedDigit())
            .foregroundStyle(XenZTheme.textSecondary)

            Divider().overlay(XenZTheme.cardBorder)

            HStack(alignment: .center, spacing: 10) {
                Image(systemName: willExceedBeforeExpiry ? "exclamationmark.triangle.fill" : "gauge.medium")
                    .foregroundStyle(willExceedBeforeExpiry ? XenZTheme.amber : XenZTheme.emerald)
                VStack(alignment: .leading, spacing: 2) {
                    if burnRate > 0, let remaining {
                        Text("Recent pace: \(SubscriptionUserInfo.formatBytes(burnRate))/day")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        if let projectedDays {
                            let daysText = projectedDays == 0 ? "<1 day" : "~\(projectedDays) days"
                            let expirySuffix = userInfo.daysRemaining.map { " (plan expires in \($0)d)" } ?? ""
                            Text("Remaining \(SubscriptionUserInfo.formatBytes(remaining)) lasts \(daysText)\(expirySuffix)")
                                .font(.caption2)
                                .foregroundStyle(willExceedBeforeExpiry ? XenZTheme.amber : XenZTheme.textSecondary)
                        }
                    } else if let remaining {
                        Text("Remaining quota: \(SubscriptionUserInfo.formatBytes(remaining))")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        Text("Use VPN across one or more days to estimate quota runway.")
                            .font(.caption2)
                            .foregroundStyle(XenZTheme.textSecondary)
                    } else {
                        Text("No fixed quota cap reported by this subscription.")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.textSecondary)
                    }
                }
                Spacer()
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private var dailyBreakdownCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Daily Breakdown", systemImage: "calendar")
                    .font(.headline)
                    .foregroundStyle(XenZTheme.textPrimary)
                Spacer()
                Text("\(nonEmptyRecords.count) active")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(XenZTheme.textSecondary)
            }

            if nonEmptyRecords.isEmpty {
                Text("Daily totals will appear here once traffic passes through the VPN tunnel.")
                    .font(.caption)
                    .foregroundStyle(XenZTheme.textSecondary)
            } else {
                ForEach(nonEmptyRecords.reversed()) { item in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.dateKey)
                                .font(.subheadline.monospacedDigit().weight(.medium))
                                .foregroundStyle(XenZTheme.textPrimary)
                            Text("↓ \(SubscriptionUserInfo.formatBytes(item.downlinkBytes))  ↑ \(SubscriptionUserInfo.formatBytes(item.uplinkBytes))")
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(XenZTheme.textSecondary)
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 2) {
                            Text(SubscriptionUserInfo.formatBytes(item.totalBytes))
                                .font(.caption.monospacedDigit().weight(.semibold))
                                .foregroundStyle(accent)
                            if item.sessionSeconds > 0 {
                                Text(formatDuration(item.sessionSeconds))
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(XenZTheme.textSecondary)
                            }
                        }
                    }
                    .padding(.vertical, 4)
                    if item.id != nonEmptyRecords.first?.id {
                        Divider().overlay(XenZTheme.cardBorder.opacity(0.6))
                    }
                }
            }
        }
        .padding(14)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private func statTile(title: String, value: String, subtitle: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(XenZTheme.textSecondary)
            Text(value)
                .font(.system(.subheadline, design: .monospaced).weight(.bold))
                .foregroundStyle(color)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            Text(subtitle)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(XenZTheme.textSecondary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).stroke(XenZTheme.cardBorder, lineWidth: 1))
    }

    private func reloadHistory() {
        records = store.loadTrafficHistory().sorted { $0.dateKey < $1.dateKey }
    }

    private func recentDailyBurnBytes() -> Int64 {
        let recent = records.suffix(7).filter { $0.totalBytes > 0 }
        guard !recent.isEmpty else { return 0 }
        let sum = recent.reduce(Int64(0)) { $0 + $1.totalBytes }
        return sum / Int64(recent.count)
    }

    private func formatDuration(_ totalSeconds: Int) -> String {
        let clamped = max(0, totalSeconds)
        if clamped < 60 { return "\(clamped)s" }
        let minutes = clamped / 60
        if minutes < 60 { return "\(minutes)m" }
        let hours = minutes / 60
        let remMin = minutes % 60
        return remMin == 0 ? "\(hours)h" : "\(hours)h \(remMin)m"
    }

    private func formatAxisMB(_ mb: Double) -> String {
        if mb >= 1024 {
            return String(format: "%.1fG", mb / 1024.0)
        }
        if mb >= 100 {
            return String(format: "%.0fM", mb)
        }
        if mb >= 1 {
            return String(format: "%.1fM", mb)
        }
        return "0"
    }

    private func formatAxisDate(_ date: Date) -> String {
        if selectedRange == .sevenDays {
            return Self.cachedShortLabelFormatter.string(from: date)
        }
        return Self.cachedMonthDayFormatter.string(from: date)
    }

    @MainActor
    private static let cachedDateKeyFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter
    }()

    @MainActor
    private static let cachedShortLabelFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale.current
        formatter.dateFormat = "E"
        return formatter
    }()

    @MainActor
    private static let cachedMonthDayFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "M/d"
        return formatter
    }()
}
