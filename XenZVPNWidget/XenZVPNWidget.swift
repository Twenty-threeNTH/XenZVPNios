import ActivityKit
import AppIntents
import NetworkExtension
import SwiftUI
import WidgetKit
import XenZCore

private enum WidgetTheme {
    static let background = Color(red: 0.043, green: 0.067, blue: 0.125)
    static let card = Color(red: 0.075, green: 0.114, blue: 0.196)
    static let cyan = Color(red: 0.145, green: 0.788, blue: 0.973)
    static let emerald = Color(red: 0.16, green: 0.86, blue: 0.59)
    static let amber = Color(red: 0.98, green: 0.74, blue: 0.22)
}

struct XenZVPNWidgetEntry: TimelineEntry {
    let date: Date
    let status: WidgetVPNStatus
}

struct XenZVPNTimelineProvider: TimelineProvider {
    func placeholder(in _: Context) -> XenZVPNWidgetEntry {
        XenZVPNWidgetEntry(
            date: Date(),
            status: WidgetVPNStatus(
                isConnected: true,
                statusText: "Connected",
                activeServerName: "Singapore Reality",
                activeProtocol: "VLESS",
                routingMode: .rule,
                quotaSummary: "12 GB / 100 GB"
            )
        )
    }

    func getSnapshot(in _: Context, completion: @escaping (XenZVPNWidgetEntry) -> Void) {
        let status = SharedContainerStore.shared.loadWidgetStatus() ?? WidgetVPNStatus()
        completion(XenZVPNWidgetEntry(date: Date(), status: status))
    }

    func getTimeline(in _: Context, completion: @escaping (Timeline<XenZVPNWidgetEntry>) -> Void) {
        Task {
            let liveConnected = await VPNIntentController.currentConnectedState()
            var status = SharedContainerStore.shared.loadWidgetStatus() ?? WidgetVPNStatus()
            if status.isConnected != liveConnected {
                status.isConnected = liveConnected
                status.statusText = liveConnected ? "Connected" : "Disconnected"
            }
            let entry = XenZVPNWidgetEntry(date: Date(), status: status)
            let nextUpdate = Calendar.current.date(byAdding: .minute, value: 15, to: Date()) ?? Date().addingTimeInterval(900)
            completion(Timeline(entries: [entry], policy: .after(nextUpdate)))
        }
    }
}

struct XenZVPNStatusWidgetEntryView: View {
    @Environment(\.widgetFamily) private var family
    let entry: XenZVPNWidgetEntry

    private var accentColor: Color {
        entry.status.isConnected ? WidgetTheme.emerald : WidgetTheme.cyan
    }

    var body: some View {
        switch family {
        case .accessoryCircular:
            ZStack {
                Circle()
                    .stroke(accentColor.opacity(0.6), lineWidth: 2)
                Image(systemName: entry.status.isConnected ? "bolt.shield.fill" : "shield")
                    .font(.title3)
                    .foregroundStyle(accentColor)
            }
            .xenzWidgetBackground()

        case .accessoryRectangular:
            HStack(spacing: 8) {
                Image(systemName: entry.status.isConnected ? "bolt.shield.fill" : "shield")
                    .font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.status.isConnected ? "VPN Connected" : "VPN Off")
                        .font(.caption.weight(.bold))
                    Text(entry.status.activeServerName)
                        .font(.caption2)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .xenzWidgetBackground()

        case .systemMedium:
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(accentColor)
                            .frame(width: 8, height: 8)
                        Text(entry.status.isConnected ? "CONNECTED" : "DISCONNECTED")
                            .font(.caption2.weight(.bold))
                            .tracking(0.8)
                            .foregroundStyle(accentColor)
                    }
                    Text(entry.status.activeServerName)
                        .font(.headline)
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        if !entry.status.activeProtocol.isEmpty {
                            Text(entry.status.activeProtocol)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.white.opacity(0.8))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(WidgetTheme.card, in: Capsule())
                        }
                        Text(entry.status.routingMode.displayName)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if let quota = entry.status.quotaSummary, !quota.isEmpty {
                        Text("Quota: \(quota)")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer()
                toggleControl
            }
            .padding(14)
            .xenzWidgetBackground(color: WidgetTheme.background)

        default:
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image(systemName: entry.status.isConnected ? "bolt.shield.fill" : "shield")
                        .font(.title2)
                        .foregroundStyle(accentColor)
                    Spacer()
                    Circle()
                        .fill(accentColor)
                        .frame(width: 8, height: 8)
                }
                Spacer(minLength: 0)
                Text(entry.status.isConnected ? "Connected" : "Off")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(accentColor)
                Text(entry.status.activeServerName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.white)
                    .lineLimit(1)
                if let quota = entry.status.quotaSummary, !quota.isEmpty {
                    Text(quota)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                compactToggleControl
            }
            .padding(12)
            .xenzWidgetBackground(color: WidgetTheme.background)
        }
    }

    @ViewBuilder
    private var toggleControl: some View {
        if #available(iOS 17.0, *) {
            Button(intent: ToggleVPNIntent()) {
                Image(systemName: "power")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.black)
                    .frame(width: 52, height: 52)
                    .background(accentColor, in: Circle())
            }
            .buttonStyle(.plain)
        } else {
            Link(destination: URL(string: "xenzvpn://toggle")!) {
                Image(systemName: "power")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.black)
                    .frame(width: 52, height: 52)
                    .background(accentColor, in: Circle())
            }
        }
    }

    @ViewBuilder
    private var compactToggleControl: some View {
        if #available(iOS 17.0, *) {
            Button(intent: ToggleVPNIntent()) {
                Text(entry.status.isConnected ? "Disconnect" : "Connect")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(.black)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 5)
                    .background(accentColor, in: Capsule())
            }
            .buttonStyle(.plain)
        } else {
            Link(destination: URL(string: "xenzvpn://toggle")!) {
                Text(entry.status.isConnected ? "Disconnect" : "Connect")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(.black)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 5)
                    .background(accentColor, in: Capsule())
            }
        }
    }
}

private extension View {
    @ViewBuilder
    func xenzWidgetBackground(color: Color? = nil) -> some View {
        if #available(iOS 17.0, *) {
            if let color {
                containerBackground(for: .widget) { color }
            } else {
                containerBackground(for: .widget) { Color.clear }
            }
        } else {
            if let color {
                background(color)
            } else {
                self
            }
        }
    }
}

struct XenZVPNStatusWidget: Widget {
    let kind: String = "XenZVPNStatusWidget"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: XenZVPNTimelineProvider()) { entry in
            XenZVPNStatusWidgetEntryView(entry: entry)
        }
        .configurationDisplayName("XenZVPN Status")
        .description("View VPN status, active server, and data quota with one-tap toggle.")
        .supportedFamilies([.systemSmall, .systemMedium, .accessoryCircular, .accessoryRectangular])
    }
}

// MARK: - Live Activity & Dynamic Island

@available(iOS 16.1, *)
struct XenZVPNLiveActivityWidget: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: VPNLiveActivityAttributes.self) { context in
            HStack(spacing: 12) {
                Image(systemName: context.state.isConnected ? "bolt.shield.fill" : "shield.slash")
                    .font(.title2)
                    .foregroundStyle(context.state.isConnected ? WidgetTheme.emerald : WidgetTheme.amber)
                VStack(alignment: .leading, spacing: 2) {
                    Text(context.state.serverName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        Text(context.attributes.protocolTag)
                        Text("•")
                        Text(context.state.routingMode)
                        Text("•")
                        Text(context.attributes.connectedSince, style: .timer)
                            .monospacedDigit()
                    }
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 2) {
                    Text("↓ \(context.state.downlinkText)")
                        .foregroundStyle(WidgetTheme.cyan)
                    Text("↑ \(context.state.uplinkText)")
                        .foregroundStyle(WidgetTheme.emerald)
                }
                .font(.caption2.monospacedDigit().weight(.semibold))
            }
            .padding(14)
            .activityBackgroundTint(WidgetTheme.background)
            .activitySystemActionForegroundColor(.white)
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    HStack(spacing: 6) {
                        Image(systemName: "bolt.shield.fill")
                            .foregroundStyle(WidgetTheme.emerald)
                        Text(context.attributes.protocolTag)
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(.white)
                    }
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text(context.attributes.connectedSince, style: .timer)
                        .font(.caption2.monospacedDigit().weight(.semibold))
                        .foregroundStyle(WidgetTheme.cyan)
                }
                DynamicIslandExpandedRegion(.center) {
                    Text(context.state.serverName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    HStack {
                        Label(context.state.downlinkText, systemImage: "arrow.down")
                            .foregroundStyle(WidgetTheme.cyan)
                        Spacer()
                        Text(context.state.routingMode)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Label(context.state.uplinkText, systemImage: "arrow.up")
                            .foregroundStyle(WidgetTheme.emerald)
                    }
                    .font(.caption2.monospacedDigit().weight(.semibold))
                }
            } compactLeading: {
                Image(systemName: "bolt.shield.fill")
                    .foregroundStyle(context.state.isConnected ? WidgetTheme.emerald : WidgetTheme.amber)
            } compactTrailing: {
                Text(context.state.downlinkText)
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .foregroundStyle(WidgetTheme.cyan)
            } minimal: {
                Image(systemName: "bolt.shield.fill")
                    .foregroundStyle(context.state.isConnected ? WidgetTheme.emerald : WidgetTheme.amber)
            }
        }
    }
}

// MARK: - iOS 18 Control Center Toggle

@available(iOS 18.0, *)
struct SetVPNStateControlIntent: SetValueIntent {
    static var title: LocalizedStringResource = "Set XenZVPN Connection"

    @Parameter(title: "Connected")
    var value: Bool

    init() {}

    func perform() async throws -> some IntentResult {
        if value {
            try await VPNIntentController.connect()
        } else {
            try await VPNIntentController.disconnect()
        }
        return .result()
    }
}

@available(iOS 18.0, *)
struct VPNControlValueProvider: ControlValueProvider {
    var previewValue: Bool { false }

    func currentValue() async throws -> Bool {
        await VPNIntentController.currentConnectedState()
    }
}

@available(iOS 18.0, *)
struct XenZVPNControlWidget: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "com.xenzvpn.ios.control", provider: VPNControlValueProvider()) { isConnected in
            ControlWidgetToggle(
                "XenZVPN",
                isOn: isConnected,
                action: SetVPNStateControlIntent()
            ) { isOn in
                Label(isOn ? "On" : "Off", systemImage: isOn ? "bolt.shield.fill" : "shield")
            }
        }
        .displayName("XenZVPN")
        .description("Toggle XenZVPN tunnel from Control Center.")
    }
}

@main
struct XenZVPNWidgetBundle: WidgetBundle {
    var body: some Widget {
        XenZVPNStatusWidget()
        if #available(iOS 16.1, *) {
            XenZVPNLiveActivityWidget()
        }
        if #available(iOS 18.0, *) {
            XenZVPNControlWidget()
        }
    }
}
