import CoreTransferable
import Foundation
import UIKit
import UniformTypeIdentifiers

/// Write-safe pasteboard transfer wrapper for `PasteButton` (`SWIFT_VERSION = 6.0`, iOS 16+).
/// Accepts plain text strings first and falls back to URLs without reading `UIPasteboard.general`.
struct PasteableClipboardText: Transferable, Sendable {
    let text: String

    static var transferRepresentation: some TransferRepresentation {
        ProxyRepresentation(importing: { (value: String) in
            PasteableClipboardText(text: value)
        })
        ProxyRepresentation(importing: { (url: URL) in
            PasteableClipboardText(text: url.absoluteString)
        })
    }
}

/// Privacy-hardened pasteboard helper (v2.1.0, Section 4.7).
/// Copies credentials, share URIs, and unredacted configs as local-only items
/// (blocking Handoff / Universal Clipboard sync) with automatic iOS expiration.
@MainActor
enum ClipboardPrivacyHelper {
    static let defaultSensitiveExpiration: TimeInterval = 60
    private static var lastSensitiveChangeCount: Int?

    static func copySensitive(_ value: String, expireAfter seconds: TimeInterval = defaultSensitiveExpiration) {
        let clampedSeconds = max(10, min(600, seconds))
        let item: [String: Any] = [
            UTType.plainText.identifier: value,
        ]
        let options: [UIPasteboard.OptionsKey: Any] = [
            .localOnly: true,
            .expirationDate: Date().addingTimeInterval(clampedSeconds),
        ]
        UIPasteboard.general.setItems([item], options: options)
        lastSensitiveChangeCount = UIPasteboard.general.changeCount
    }

    static func clearSensitiveOnBackgroundIfNeeded(appLockEnabled: Bool) {
        guard appLockEnabled, let recorded = lastSensitiveChangeCount else { return }
        if UIPasteboard.general.changeCount == recorded {
            UIPasteboard.general.items = []
        }
        lastSensitiveChangeCount = nil
    }

    static func copyPlain(_ value: String) {
        lastSensitiveChangeCount = nil
        UIPasteboard.general.string = value
    }
}
