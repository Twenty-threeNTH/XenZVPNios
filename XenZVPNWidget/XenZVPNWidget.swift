import ActivityKit
import AppIntents
import NetworkExtension
import SwiftUI
import WidgetKit
import XenZCore

private enum WidgetTheme {
    static let darkBackground = Color(red: 0.043, green: 0.067, blue: 0.125)
    static let lightBackground = Color(red: 0.949, green: 0.961, blue: 0.980)

    static let darkCard = Color(red: 0.075, green: 0.114, blue: 0.196)
    static let lightCard = Color(red: 1.0, green: 1.0, blue: 1.0)

    static let darkBorder = Color(red: 0.16, green: 0.27, blue: 0.42).opacity(0.6)
    static let lightBorder = Color(red: 0.769, green: 0.827, blue: 0.898).opacity(0.85)

    static func background(isDark: Bool) -> Color {
        isDark ? darkBackground : lightBackground
    }

    static func card(isDark: Bool) -> Color {
        isDark ? darkCard : lightCard
    }

    static func cardBorder(isDark: Bool) -> Color {
        isDark ? darkBorder : lightBorder
    }

    static func textPrimary(isDark: Bool) -> Color {
        isDark
            ? Color(red: 0.973, green: 0.980, blue: 0.988)
            : Color(red: 0.059, green: 0.090, blue: 0.165)
    }

    static func textSecondary(isDark: Bool) -> Color {
        isDark
            ? Color(red: 0.580, green: 0.639, blue: 0.722)
            : Color(red: 0.310, green: 0.369, blue: 0.455)
    }

    static func onAccent(isDark: Bool) -> Color {
        isDark
            ? Color(red: 0.024, green: 0.063, blue: 0.106)
            : Color.white
    }

    static func emerald(isDark: Bool) -> Color {
        isDark
            ? Color(red: 0.16, green: 0.86, blue: 0.59)
            : Color(red: 0.039, green: 0.588, blue: 0.412)
    }

    static func amber(isDark: Bool) -> Color {
        isDark
            ? Color(red: 0.98, green: 0.74, blue: 0.22)
            : Color(red: 0.780, green: 0.471, blue: 0.020)
    }

    static func accentColor(for theme: AppAccentTheme, isDark: Bool) -> Color {
        switch theme {
        case .cyan:
            return isDark
                ? Color(red: 0.145, green: 0.788, blue: 0.973)
                : Color(red: 0.000, green: 0.580, blue: 0.776)
        case .emerald:
            return emerald(isDark: isDark)
        case .violet:
            return isDark
                ? Color(red: 0.655, green: 0.545, blue: 0.980)
                : Color(red: 0.486, green: 0.227, blue: 0.929)
        case .amber:
            return amber(isDark: isDark)
        case .rose:
            return isDark
                ? Color(red: 0.960, green: 0.330, blue: 0.440)
                : Color(red: 0.867, green: 0.129, blue: 0.278)
        }
    }
}

private struct SendableWidgetCompletion<Value>: @unchecked Sendable {
    let call: (Value) -> Void
}

struct XenZVPNWidgetEntry: TimelineEntry, Sendable {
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
        let status = Self.reconciledStatus(from: SharedContainerStore.shared.loadWidgetStatus())
        completion(XenZVPNWidgetEntry(date: Date(), status: status))
    }

    func getTimeline(in _: Context, completion: @escaping (Timeline<XenZVPNWidgetEntry>) -> Void) {
        let sendCompletion = SendableWidgetCompletion(call: completion)
        Task {
            let liveConnected = await VPNIntentController.currentConnectedState()
            var status = Self.reconciledStatus(from: SharedContainerStore.shared.loadWidgetStatus())
            if status.isConnected != liveConnected {
                status.isConnected = liveConnected
                status.statusText = liveConnected ? "Connected" : "Disconnected"
            }
            let entry = XenZVPNWidgetEntry(date: Date(), status: status)
            let nextUpdate = Calendar.current.date(byAdding: .minute, value: 30, to: Date()) ?? Date().addingTimeInterval(1800)
            sendCompletion.call(Timeline(entries: [entry], policy: .after(nextUpdate)))
        }
    }

    private static func reconciledStatus(from stored: WidgetVPNStatus?) -> WidgetVPNStatus {
        let state = SharedContainerStore.shared.loadAppState()
        let allNodes = state.subscriptions.flatMap(\.nodes)
        var status = stored ?? WidgetVPNStatus(
            routingMode: state.settings.routingMode,
            appearanceMode: state.settings.appearanceMode,
            accentTheme: state.settings.accentTheme
        )
        status.routingMode = state.settings.routingMode
        status.appearanceMode = state.settings.appearanceMode
        status.accentTheme = state.settings.accentTheme

        if allNodes.isEmpty {
            status.activeServerName = "No Server Selected"
            status.activeProtocol = ""
            status.quotaSummary = nil
        } else if !state.settings.autoSelectFastest {
            let resolvedNode = state.activeNodeID.flatMap { id in
                allNodes.first(where: { $0.id == id })
            } ?? allNodes.first
            if let node = resolvedNode {
                status.activeServerName = node.displayName
                status.activeProtocol = node.protocol.shortTag
                let owningSub = node.subscriptionID.flatMap { id in
                    state.subscriptions.first(where: { $0.id == id })
                } ?? state.subscriptions.first(where: { sub in
                    sub.nodes.contains(where: { $0.id == node.id })
                }) ?? state.activeSubscriptionID.flatMap { id in
                    state.subscriptions.first(where: { $0.id == id })
                } ?? state.subscriptions.first
                status.quotaSummary = quotaSummary(for: owningSub)
            } else {
                status.activeServerName = "No Server Selected"
                status.activeProtocol = ""
                status.quotaSummary = nil
            }
        } else {
            status.activeServerName = "Auto (Fastest)"
            status.activeProtocol = "AUTO"
            let activeSub = state.activeSubscriptionID.flatMap { id in
                state.subscriptions.first(where: { $0.id == id })
            } ?? state.subscriptions.first
            status.quotaSummary = quotaSummary(for: activeSub)
        }
        return status
    }

    private static func quotaSummary(for subscription: SubscriptionProfile?) -> String? {
        guard let info = subscription?.userInfo else { return nil }
        if info.total > 0 {
            return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
        }
        return SubscriptionUserInfo.formatBytes(info.usedBytes)
    }
}

struct XenZVPNStatusWidgetEntryView: View {
    @Environment(\.widgetFamily) private var family
    @Environment(\.colorScheme) private var systemColorScheme
    let entry: XenZVPNWidgetEntry

    private var isDark: Bool {
        switch entry.status.appearanceMode {
        case .dark: return true
        case .light: return false
        case .system: return systemColorScheme == .dark
        }
    }

    private var themeAccent: Color {
        WidgetTheme.accentColor(for: entry.status.accentTheme, isDark: isDark)
    }

    private var statusAccent: Color {
        entry.status.isConnected ? WidgetTheme.emerald(isDark: isDark) : themeAccent
    }

    var body: some View {
        switch family {
        case .accessoryCircular:
            ZStack {
                Circle()
                    .stroke(statusAccent.opacity(0.6), lineWidth: 2)
                Image(systemName: entry.status.isConnected ? "bolt.shield.fill" : "shield")
                    .font(.title3)
                    .foregroundStyle(statusAccent)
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
                        Image("AppLogo")
                            .resizable()
                            .scaledToFit()
                            .frame(width: 20, height: 20)
                            .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                        Circle()
                            .fill(statusAccent)
                            .frame(width: 7, height: 7)
                        Text(entry.status.isConnected ? "CONNECTED" : "DISCONNECTED")
                            .font(.caption2.weight(.bold))
                            .tracking(0.8)
                            .foregroundStyle(statusAccent)
                    }
                    Text(entry.status.activeServerName)
                        .font(.headline)
                        .foregroundStyle(WidgetTheme.textPrimary(isDark: isDark))
                        .lineLimit(1)
                    HStack(spacing: 6) {
                        if !entry.status.activeProtocol.isEmpty {
                            Text(entry.status.activeProtocol)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(WidgetTheme.textPrimary(isDark: isDark).opacity(0.85))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(WidgetTheme.card(isDark: isDark), in: Capsule())
                                .overlay(Capsule().stroke(WidgetTheme.cardBorder(isDark: isDark), lineWidth: 0.75))
                        }
                        Text(entry.status.routingMode.displayName)
                            .font(.caption2)
                            .foregroundStyle(WidgetTheme.textSecondary(isDark: isDark))
                    }
                    if let quota = entry.status.quotaSummary, !quota.isEmpty {
                        Text("Quota: \(quota)")
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(WidgetTheme.textSecondary(isDark: isDark))
                            .lineLimit(1)
                    }
                }
                Spacer()
                toggleControl
            }
            .padding(14)
            .xenzWidgetBackground(color: WidgetTheme.background(isDark: isDark))

        default:
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Image("AppLogo")
                        .resizable()
                        .scaledToFit()
                        .frame(width: 26, height: 26)
                        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    Spacer()
                    Circle()
                        .fill(statusAccent)
                        .frame(width: 8, height: 8)
                }
                Spacer(minLength: 0)
                Text(entry.status.isConnected ? "Connected" : "Off")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(statusAccent)
                Text(entry.status.activeServerName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(WidgetTheme.textPrimary(isDark: isDark))
                    .lineLimit(1)
                if let quota = entry.status.quotaSummary, !quota.isEmpty {
                    Text(quota)
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(WidgetTheme.textSecondary(isDark: isDark))
                        .lineLimit(1)
                }
                compactToggleControl
            }
            .padding(12)
            .xenzWidgetBackground(color: WidgetTheme.background(isDark: isDark))
        }
    }

    @ViewBuilder
    private var toggleControl: some View {
        if #available(iOS 17.0, *) {
            Button(intent: ToggleVPNIntent()) {
                Image(systemName: "power")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(WidgetTheme.onAccent(isDark: isDark))
                    .frame(width: 52, height: 52)
                    .background(statusAccent, in: Circle())
            }
            .buttonStyle(.plain)
        } else {
            Link(destination: URL(string: "xenzvpn://toggle")!) {
                Image(systemName: "power")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(WidgetTheme.onAccent(isDark: isDark))
                    .frame(width: 52, height: 52)
                    .background(statusAccent, in: Circle())
            }
        }
    }

    @ViewBuilder
    private var compactToggleControl: some View {
        if #available(iOS 17.0, *) {
            Button(intent: ToggleVPNIntent()) {
                Text(entry.status.isConnected ? "Disconnect" : "Connect")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(WidgetTheme.onAccent(isDark: isDark))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 5)
                    .background(statusAccent, in: Capsule())
            }
            .buttonStyle(.plain)
        } else {
            Link(destination: URL(string: "xenzvpn://toggle")!) {
                Text(entry.status.isConnected ? "Disconnect" : "Connect")
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(WidgetTheme.onAccent(isDark: isDark))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 5)
                    .background(statusAccent, in: Capsule())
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
    private func isContextStale(_ context: ActivityViewContext<VPNLiveActivityAttributes>) -> Bool {
        if #available(iOS 16.2, *) {
            return context.isStale
        }
        return false
    }

    var body: some WidgetConfiguration {
        ActivityConfiguration(for: VPNLiveActivityAttributes.self) { context in
            let accent = WidgetTheme.accentColor(for: context.state.accentTheme, isDark: true)
            let emerald = WidgetTheme.emerald(isDark: true)
            let amber = WidgetTheme.amber(isDark: true)
            let proto = context.state.protocolTag.isEmpty ? context.attributes.protocolTag : context.state.protocolTag
            let showSpeeds = context.state.showLiveSpeeds && !isContextStale(context)

            HStack(spacing: 12) {
                ZStack(alignment: .bottomTrailing) {
                    Image("AppLogo")
                        .resizable()
                        .scaledToFit()
                        .frame(width: 34, height: 34)
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    Circle()
                        .fill(context.state.isConnected ? emerald : amber)
                        .frame(width: 10, height: 10)
                        .overlay(Circle().stroke(WidgetTheme.darkBackground, lineWidth: 1.5))
                        .offset(x: 2, y: 2)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(context.state.serverName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(WidgetTheme.textPrimary(isDark: true))
                        .lineLimit(1)
                    HStack(spacing: 5) {
                        if !proto.isEmpty {
                            Text(proto)
                            Text("•")
                        }
                        Text(context.state.routingMode)
                        Text("•")
                        if context.state.isConnected {
                            Text(context.state.connectedSince, style: .timer)
                                .monospacedDigit()
                        } else {
                            Text("Paused")
                        }
                    }
                    .font(.caption2)
                    .foregroundStyle(WidgetTheme.textSecondary(isDark: true))
                    .lineLimit(1)
                }
                Spacer(minLength: 4)
                if showSpeeds {
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("↓ \(context.state.downlinkText)")
                            .foregroundStyle(accent)
                        Text("↑ \(context.state.uplinkText)")
                            .foregroundStyle(emerald)
                    }
                    .font(.caption2.monospacedDigit().weight(.semibold))
                } else {
                    HStack(spacing: 4) {
                        Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield.slash")
                            .font(.caption2)
                        Text(context.state.isConnected ? "Protected • \(context.state.routingMode)" : "Paused")
                            .font(.caption2.weight(.semibold))
                            .lineLimit(1)
                    }
                    .foregroundStyle(context.state.isConnected ? emerald : amber)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background((context.state.isConnected ? emerald : amber).opacity(0.16), in: Capsule())
                }
            }
            .padding(14)
            .activityBackgroundTint(WidgetTheme.darkBackground)
            .activitySystemActionForegroundColor(WidgetTheme.textPrimary(isDark: true))
        } dynamicIsland: { context in
            let accent = WidgetTheme.accentColor(for: context.state.accentTheme, isDark: true)
            let emerald = WidgetTheme.emerald(isDark: true)
            let amber = WidgetTheme.amber(isDark: true)
            let proto = context.state.protocolTag.isEmpty ? context.attributes.protocolTag : context.state.protocolTag
            let showSpeeds = context.state.showLiveSpeeds && !isContextStale(context)

            return DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    HStack(spacing: 6) {
                        Image(systemName: "bolt.shield.fill")
                            .foregroundStyle(context.state.isConnected ? emerald : amber)
                        if !proto.isEmpty {
                            Text(proto)
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(WidgetTheme.textPrimary(isDark: true))
                        }
                    }
                }
                DynamicIslandExpandedRegion(.trailing) {
                    if context.state.isConnected {
                        Text(context.state.connectedSince, style: .timer)
                            .font(.caption2.monospacedDigit().weight(.semibold))
                            .foregroundStyle(accent)
                            .multilineTextAlignment(.trailing)
                    } else {
                        Text("Paused")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(amber)
                    }
                }
                DynamicIslandExpandedRegion(.center) {
                    Text(context.state.serverName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(WidgetTheme.textPrimary(isDark: true))
                        .lineLimit(1)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    if showSpeeds {
                        HStack {
                            Label(context.state.downlinkText, systemImage: "arrow.down")
                                .foregroundStyle(accent)
                            Spacer()
                            Text(context.state.routingMode)
                                .foregroundStyle(WidgetTheme.textSecondary(isDark: true))
                            Spacer()
                            Label(context.state.uplinkText, systemImage: "arrow.up")
                                .foregroundStyle(emerald)
                        }
                        .font(.caption2.monospacedDigit().weight(.semibold))
                    } else {
                        HStack(spacing: 6) {
                            Image(systemName: context.state.isConnected ? "checkmark.shield.fill" : "shield.slash")
                                .foregroundStyle(context.state.isConnected ? emerald : amber)
                            Text(context.state.isConnected ? "Protected • \(context.state.routingMode)" : "Disconnected")
                                .foregroundStyle(WidgetTheme.textPrimary(isDark: true))
                        }
                        .font(.caption2.weight(.semibold))
                    }
                }
            } compactLeading: {
                Image(systemName: "bolt.shield.fill")
                    .foregroundStyle(context.state.isConnected ? emerald : amber)
            } compactTrailing: {
                if showSpeeds {
                    Text(context.state.downlinkText)
                        .font(.caption2.monospacedDigit().weight(.semibold))
                        .foregroundStyle(accent)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                } else if context.state.isConnected {
                    Text(context.state.connectedSince, style: .timer)
                        .font(.caption2.monospacedDigit().weight(.semibold))
                        .foregroundStyle(accent)
                        .multilineTextAlignment(.trailing)
                        .frame(maxWidth: 52)
                } else {
                    Text("Off")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(amber)
                }
            } minimal: {
                Image(systemName: "bolt.shield.fill")
                    .foregroundStyle(context.state.isConnected ? emerald : amber)
            }
        }
    }
}

// MARK: - iOS 18 Control Center Toggle

@available(iOS 18.0, *)
struct SetVPNStateControlIntent: SetValueIntent {
    static let title: LocalizedStringResource = "Set XenZVPN Connection"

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
