import ActivityKit
import Foundation
import XenZCore

@MainActor
final class LiveActivityManager: ObservableObject {
    private var lastUpdateTime: Date = .distantPast
    private let minimumUpdateInterval: TimeInterval = 2.0

    func start(
        serverName: String,
        protocolTag: String,
        routingMode: RoutingMode,
        connectedDate: Date,
        enabled: Bool
    ) {
        guard enabled else {
            end()
            return
        }
        guard #available(iOS 16.1, *) else { return }
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }

        if !Activity<VPNLiveActivityAttributes>.activities.isEmpty {
            update(
                serverName: serverName,
                routingMode: routingMode,
                downlinkBps: 0,
                uplinkBps: 0,
                isConnected: true,
                enabled: true,
                force: true
            )
            return
        }

        let attributes = VPNLiveActivityAttributes(
            protocolTag: protocolTag,
            connectedSince: connectedDate
        )
        let state = VPNLiveActivityAttributes.ContentState(
            isConnected: true,
            serverName: serverName,
            routingMode: routingMode.displayName,
            downlinkText: "0 B/s",
            uplinkText: "0 B/s"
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
        routingMode: RoutingMode,
        downlinkBps: Int64,
        uplinkBps: Int64,
        isConnected: Bool,
        enabled: Bool,
        force: Bool = false
    ) {
        guard enabled else {
            end()
            return
        }
        guard #available(iOS 16.1, *) else { return }
        let now = Date()
        if !force && now.timeIntervalSince(lastUpdateTime) < minimumUpdateInterval {
            return
        }
        let activities = Activity<VPNLiveActivityAttributes>.activities
        guard !activities.isEmpty else { return }
        lastUpdateTime = now

        let state = VPNLiveActivityAttributes.ContentState(
            isConnected: isConnected,
            serverName: serverName,
            routingMode: routingMode.displayName,
            downlinkText: SubscriptionUserInfo.formatRate(downlinkBps),
            uplinkText: SubscriptionUserInfo.formatRate(uplinkBps)
        )

        Task {
            let staleDate = Date().addingTimeInterval(45)
            for activity in activities {
                if #available(iOS 16.2, *) {
                    await activity.update(ActivityContent(state: state, staleDate: staleDate))
                } else {
                    await activity.update(using: state)
                }
            }
        }
    }

    func end() {
        guard #available(iOS 16.1, *) else { return }
        let activities = Activity<VPNLiveActivityAttributes>.activities
        guard !activities.isEmpty else { return }
        Task {
            for activity in activities {
                if #available(iOS 16.2, *) {
                    await activity.end(nil, dismissalPolicy: .immediate)
                } else {
                    await activity.end(dismissalPolicy: .immediate)
                }
            }
        }
    }
}
