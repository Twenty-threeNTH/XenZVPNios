import Foundation
import UserNotifications
import XenZCore

/// Local notifications for data usage (80% / 100%) and upcoming expiry (3 days / expired).
enum UsageAlerts {
    static func check(_ subscription: SubscriptionProfile) {
        guard let info = subscription.userInfo else { return }
        var alerts: [(key: String, title: String, body: String)] = []
        let name = subscription.name

        if info.total > 0 {
            let ratio = Double(info.usedBytes) / Double(info.total)
            if ratio >= 1 {
                alerts.append(("full", "Data used up", "\(name) has no data left."))
            } else if ratio >= 0.8 {
                alerts.append(("80", "80% of data used", "\(name) has used \(Int(ratio * 100))% of its data."))
            }
        }
        if let expire = info.expire {
            let days = expire.timeIntervalSinceNow / 86_400
            if days <= 0 {
                alerts.append(("expired", "Subscription expired", "\(name) has expired."))
            } else if days <= 3 {
                alerts.append(("3d", "Subscription expiring soon", "\(name) expires in \(Int(days.rounded(.up))) day(s)."))
            }
        }
        guard !alerts.isEmpty else { return }

        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            guard granted else { return }
            let defaults = UserDefaults.standard
            for alert in alerts {
                // One notification per kind per subscription cycle (re-arms when status changes).
                let marker = "usageAlert.\(subscription.id.uuidString).\(alert.key).\(info.expire?.timeIntervalSince1970 ?? 0)"
                if defaults.bool(forKey: marker) { continue }
                defaults.set(true, forKey: marker)
                let content = UNMutableNotificationContent()
                content.title = alert.title
                content.body = alert.body
                content.sound = .default
                center.add(UNNotificationRequest(identifier: marker, content: content, trigger: nil))
            }
        }
    }
}
