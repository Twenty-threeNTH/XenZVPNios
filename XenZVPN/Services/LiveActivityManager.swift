import ActivityKit
import Foundation
import XenZCore

@MainActor
final class LiveActivityManager: ObservableObject {
    private var lastUpdateTime: Date = .distantPast
    private let minimumUpdateInterval: TimeInterval = 5.0
    private var lastProtocolTag: String = ""
    private var lastConnectedDate: Date = Date()
    private var lastAccentTheme: AppAccentTheme = .cyan
    private var lifecycleTask: Task<Void, Never>?
    private var lifecycleGeneration: UInt64 = 0
    private var isEnding = false

    func start(
        serverName: String,
        protocolTag: String,
        routingMode: RoutingMode,
        connectedDate: Date,
        accentTheme: AppAccentTheme = .cyan,
        enabled: Bool
    ) {
        guard enabled else {
            end()
            return
        }
        guard #available(iOS 16.1, *) else { return }
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }

        lastProtocolTag = protocolTag
        lastConnectedDate = connectedDate
        lastAccentTheme = accentTheme

        let activeActivities = Activity<VPNLiveActivityAttributes>.activities.filter { activity in
            !isEnding && activity.activityState == .active
        }
        if !activeActivities.isEmpty {
            update(
                serverName: serverName,
                protocolTag: protocolTag,
                routingMode: routingMode,
                connectedDate: connectedDate,
                downlinkBps: 0,
                uplinkBps: 0,
                isConnected: true,
                showLiveSpeeds: true,
                accentTheme: accentTheme,
                enabled: true,
                force: true
            )
            return
        }

        // Wait briefly if a previous end() is finishing before requesting a new activity.
        if isEnding {
            let pendingEnd = lifecycleTask
            lifecycleGeneration &+= 1
            let gen = lifecycleGeneration
            lifecycleTask = Task { @MainActor [weak self] in
                await pendingEnd?.value
                guard let self, self.lifecycleGeneration == gen else { return }
                self.isEnding = false
                self.requestNewActivity(
                    serverName: serverName,
                    protocolTag: protocolTag,
                    routingMode: routingMode,
                    connectedDate: connectedDate,
                    accentTheme: accentTheme
                )
            }
            return
        }

        requestNewActivity(
            serverName: serverName,
            protocolTag: protocolTag,
            routingMode: routingMode,
            connectedDate: connectedDate,
            accentTheme: accentTheme
        )
    }

    @available(iOS 16.1, *)
    private func requestNewActivity(
        serverName: String,
        protocolTag: String,
        routingMode: RoutingMode,
        connectedDate: Date,
        accentTheme: AppAccentTheme
    ) {
        let attributes = VPNLiveActivityAttributes(
            protocolTag: protocolTag,
            connectedSince: connectedDate
        )
        let state = VPNLiveActivityAttributes.ContentState(
            isConnected: true,
            serverName: serverName,
            protocolTag: protocolTag,
            routingMode: routingMode.displayName,
            connectedSince: connectedDate,
            downlinkText: "0 B/s",
            uplinkText: "0 B/s",
            showLiveSpeeds: true,
            accentTheme: accentTheme
        )

        do {
            if #available(iOS 16.2, *) {
                let staleDate = Date().addingTimeInterval(45)
                let content = ActivityContent(state: state, staleDate: staleDate)
                _ = try Activity.request(attributes: attributes, content: content, pushType: nil)
            } else {
                _ = try Activity.request(attributes: attributes, contentState: state, pushType: nil)
            }
            lastUpdateTime = Date()
        } catch {
            // Silently ignore if Live Activities are unavailable or restricted
        }
    }

    func update(
        serverName: String,
        protocolTag: String? = nil,
        routingMode: RoutingMode,
        connectedDate: Date? = nil,
        downlinkBps: Int64,
        uplinkBps: Int64,
        isConnected: Bool,
        showLiveSpeeds: Bool = true,
        accentTheme: AppAccentTheme? = nil,
        enabled: Bool,
        force: Bool = false
    ) {
        guard enabled else {
            end()
            return
        }
        guard #available(iOS 16.1, *) else { return }
        guard !isEnding else { return }

        if let protocolTag {
            lastProtocolTag = protocolTag
        }
        if let connectedDate {
            lastConnectedDate = connectedDate
        }
        if let accentTheme {
            lastAccentTheme = accentTheme
        }

        let now = Date()
        if !force && showLiveSpeeds && now.timeIntervalSince(lastUpdateTime) < minimumUpdateInterval {
            return
        }
        let activities = Activity<VPNLiveActivityAttributes>.activities.filter { $0.activityState == .active }
        guard !activities.isEmpty else { return }
        lastUpdateTime = now

        let state = VPNLiveActivityAttributes.ContentState(
            isConnected: isConnected,
            serverName: serverName,
            protocolTag: lastProtocolTag,
            routingMode: routingMode.displayName,
            connectedSince: lastConnectedDate,
            downlinkText: showLiveSpeeds ? SubscriptionUserInfo.formatRate(downlinkBps) : "",
            uplinkText: showLiveSpeeds ? SubscriptionUserInfo.formatRate(uplinkBps) : "",
            showLiveSpeeds: showLiveSpeeds,
            accentTheme: lastAccentTheme
        )

        let staleDate: Date? = showLiveSpeeds ? Date().addingTimeInterval(45) : nil
        let previous = lifecycleTask
        lifecycleGeneration &+= 1
        let gen = lifecycleGeneration
        lifecycleTask = Task { @MainActor [weak self] in
            await previous?.value
            guard let self, self.lifecycleGeneration == gen, !self.isEnding else { return }
            for activity in activities where activity.activityState == .active {
                if #available(iOS 16.2, *) {
                    await activity.update(ActivityContent(state: state, staleDate: staleDate))
                } else {
                    await activity.update(using: state)
                }
            }
        }
    }

    /// Marks the Live Activity as backgrounded so the Lock Screen and Dynamic Island hide
    /// frozen throughput rates and display the native elapsed timer without expiring as stale.
    func markBackgrounded(
        serverName: String,
        protocolTag: String? = nil,
        routingMode: RoutingMode,
        connectedDate: Date? = nil,
        accentTheme: AppAccentTheme? = nil,
        enabled: Bool
    ) {
        guard enabled else {
            end()
            return
        }
        update(
            serverName: serverName,
            protocolTag: protocolTag,
            routingMode: routingMode,
            connectedDate: connectedDate,
            downlinkBps: 0,
            uplinkBps: 0,
            isConnected: true,
            showLiveSpeeds: false,
            accentTheme: accentTheme,
            enabled: true,
            force: true
        )
    }

    /// Reconciles Live Activity state when returning to foreground — starting an activity
    /// if the tunnel was connected via Widget/Control Center/On-Demand while backgrounded,
    /// resuming live speed telemetry if already active, or ending stale activities when disconnected.
    func reconcileForeground(
        isConnected: Bool,
        serverName: String,
        protocolTag: String,
        routingMode: RoutingMode,
        connectedDate: Date,
        accentTheme: AppAccentTheme = .cyan,
        enabled: Bool
    ) {
        if isConnected && enabled {
            start(
                serverName: serverName,
                protocolTag: protocolTag,
                routingMode: routingMode,
                connectedDate: connectedDate,
                accentTheme: accentTheme,
                enabled: true
            )
        } else {
            end()
        }
    }

    func end() {
        guard #available(iOS 16.1, *) else { return }
        let activities = Activity<VPNLiveActivityAttributes>.activities
        guard !activities.isEmpty else {
            isEnding = false
            lastUpdateTime = .distantPast
            return
        }
        isEnding = true
        lastUpdateTime = .distantPast
        let previous = lifecycleTask
        lifecycleGeneration &+= 1
        let gen = lifecycleGeneration
        lifecycleTask = Task { @MainActor [weak self] in
            await previous?.value
            for activity in activities {
                if #available(iOS 16.2, *) {
                    await activity.end(nil, dismissalPolicy: .immediate)
                } else {
                    await activity.end(dismissalPolicy: .immediate)
                }
            }
            guard let self, self.lifecycleGeneration == gen else { return }
            self.isEnding = false
            self.lifecycleTask = nil
        }
    }
}
