import Foundation
import UserNotifications
import XenZCore

@MainActor
final class SubscriptionAlertService {
    static let shared = SubscriptionAlertService()

    private let defaults = UserDefaults.standard
    private let center = UNUserNotificationCenter.current()

    private init() {}

    func requestPermissionIfNeeded() async -> Bool {
        let settings = await center.notificationSettings()
        switch settings.authorizationStatus {
        case .authorized, .provisional, .ephemeral:
            return true
        case .notDetermined:
            return (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
        default:
            return false
        }
    }

    func evaluateAlerts(subscriptions: [SubscriptionProfile], enabled: Bool) async {
        guard enabled, !subscriptions.isEmpty else { return }

        let dayFormatter = ISO8601DateFormatter()
        dayFormatter.formatOptions = [.withFullDate]
        var pending: [(key: String, title: String, body: String)] = []

        for sub in subscriptions {
            guard let userInfo = sub.userInfo else { continue }

            // Alert at >= 80% data usage; clear flags after quota resets below 70%.
            if let progress = userInfo.usageProgress {
                let key80 = "alert.usage.\(sub.id.uuidString).\(userInfo.total).80"
                let key95 = "alert.usage.\(sub.id.uuidString).\(userInfo.total).95"
                if progress < 0.70 {
                    defaults.removeObject(forKey: key80)
                    defaults.removeObject(forKey: key95)
                } else if progress >= 0.80 {
                    let key = progress >= 0.95 ? key95 : key80
                    if !defaults.bool(forKey: key) {
                        let percent = Int((progress * 100).rounded())
                        let usedStr = SubscriptionUserInfo.formatBytes(userInfo.usedBytes)
                        let totalStr = SubscriptionUserInfo.formatBytes(userInfo.total)
                        pending.append((
                            key: key,
                            title: "Data Quota Warning (\(percent)%)",
                            body: "\(sub.name): \(usedStr) of \(totalStr) used."
                        ))
                    }
                }
            }

            // Alert at <= 3 days remaining or expired
            if let expire = userInfo.expire, let days = userInfo.daysRemaining, days <= 3 {
                let expireKey = dayFormatter.string(from: expire)
                let state = userInfo.isExpired ? "expired" : "3d"
                let key = "alert.expiry.\(sub.id.uuidString).\(expireKey).\(state)"
                if !defaults.bool(forKey: key) {
                    let body = userInfo.isExpired
                        ? "\(sub.name) has expired. Renew your plan to keep connecting."
                        : "\(sub.name) expires in \(days) day\(days == 1 ? "" : "s")."
                    pending.append((
                        key: key,
                        title: userInfo.isExpired ? "Subscription Expired" : "Subscription Expiring Soon",
                        body: body
                    ))
                }
            }
        }

        guard !pending.isEmpty else { return }
        let authorized = await requestPermissionIfNeeded()
        guard authorized else { return }

        for item in pending {
            defaults.set(true, forKey: item.key)
            await postNotification(id: item.key, title: item.title, body: item.body)
        }
    }

    func notifyFailover(from oldNode: String, to newNode: String) async {
        let authorized = await requestPermissionIfNeeded()
        guard authorized else { return }
        await postNotification(
            id: "failover.\(Int(Date().timeIntervalSince1970))",
            title: "Auto-Failover Activated",
            body: "Switched from \(oldNode) to \(newNode) after connection checks failed."
        )
    }

    private func postNotification(id: String, title: String, body: String) async {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let request = UNNotificationRequest(identifier: id, content: content, trigger: nil)
        try? await center.add(request)
    }
}
