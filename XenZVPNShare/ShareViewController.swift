import CoreImage
import Foundation
import UIKit
import UniformTypeIdentifiers
import XenZCore

/// Lightweight iOS Share Extension (v2.1.0, Section 2.13).
/// Accepts shared URLs, plain text subscription/node links, UTF-8 config files,
/// and QR code screenshots (decoded via `CIDetectorTypeQRCode`), saves the payload
/// into the shared App Group container, and hands off to `xenzvpn://import-pending`.
final class ShareViewController: UIViewController {
    nonisolated private static let maxImportBytes = 5 * 1024 * 1024 // 5 MB safety cap

    private let statusLabel = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)
    private let closeButton = UIButton(type: .system)
    private var hasStartedProcessing = false

    override func viewDidLoad() {
        super.viewDidLoad()
        configureUI()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard !hasStartedProcessing else { return }
        hasStartedProcessing = true
        Task { @MainActor [weak self] in
            await self?.processSharedItems()
        }
    }

    private func configureUI() {
        view.backgroundColor = UIColor.black.withAlphaComponent(0.35)

        let card = UIView()
        card.translatesAutoresizingMaskIntoConstraints = false
        card.backgroundColor = UIColor.secondarySystemBackground
        card.layer.cornerRadius = 18
        card.layer.cornerCurve = .continuous

        spinner.translatesAutoresizingMaskIntoConstraints = false
        spinner.startAnimating()

        statusLabel.translatesAutoresizingMaskIntoConstraints = false
        statusLabel.text = "Importing to XenZVPN…"
        statusLabel.font = .preferredFont(forTextStyle: .subheadline)
        statusLabel.textColor = .label
        statusLabel.textAlignment = .center
        statusLabel.numberOfLines = 3

        closeButton.translatesAutoresizingMaskIntoConstraints = false
        closeButton.setTitle("Done", for: .normal)
        closeButton.titleLabel?.font = .preferredFont(forTextStyle: .headline)
        closeButton.isHidden = true
        closeButton.addTarget(self, action: #selector(dismissExtension), for: .touchUpInside)

        let stack = UIStackView(arrangedSubviews: [spinner, statusLabel, closeButton])
        stack.translatesAutoresizingMaskIntoConstraints = false
        stack.axis = .vertical
        stack.alignment = .center
        stack.spacing = 12

        card.addSubview(stack)
        view.addSubview(card)

        NSLayoutConstraint.activate([
            card.centerXAnchor.constraint(equalTo: view.centerXAnchor),
            card.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            card.widthAnchor.constraint(lessThanOrEqualToConstant: 300),
            card.leadingAnchor.constraint(greaterThanOrEqualTo: view.leadingAnchor, constant: 24),
            card.trailingAnchor.constraint(lessThanOrEqualTo: view.trailingAnchor, constant: -24),
            stack.topAnchor.constraint(equalTo: card.topAnchor, constant: 22),
            stack.bottomAnchor.constraint(equalTo: card.bottomAnchor, constant: -20),
            stack.leadingAnchor.constraint(equalTo: card.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: card.trailingAnchor, constant: -20),
        ])
    }

    @MainActor
    private func processSharedItems() async {
        guard let inputItems = extensionContext?.inputItems as? [NSExtensionItem], !inputItems.isEmpty else {
            showFailure("Nothing was shared with XenZVPN.")
            return
        }

        let providers = inputItems.flatMap { $0.attachments ?? [] }
        if providers.isEmpty {
            showFailure("No supported link, text, or QR image found.")
            return
        }

        guard let extracted = await extractPayload(from: providers),
              !extracted.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            showFailure("No VPN link, config text, or readable QR code was found.")
            return
        }

        do {
            try SharedContainerStore.shared.savePendingShareImport(extracted)
        } catch {
            showFailure("Could not stage import: \(error.localizedDescription)")
            return
        }

        statusLabel.text = "Opening XenZVPN…"
        if let handoffURL = URL(string: "xenzvpn://import-pending") {
            openHostApp(url: handoffURL)
        }

        try? await Task.sleep(nanoseconds: 200 * NSEC_PER_MSEC)
        extensionContext?.completeRequest(returningItems: nil, completionHandler: nil)
    }

    @MainActor
    private func showFailure(_ message: String) {
        spinner.stopAnimating()
        spinner.isHidden = true
        statusLabel.text = message
        closeButton.isHidden = false
    }

    @objc
    private func dismissExtension() {
        extensionContext?.completeRequest(returningItems: nil, completionHandler: nil)
    }

    @MainActor
    private func openHostApp(url: URL) {
        typealias OpenURLWithOptionsFn = @convention(c) (AnyObject, Selector, NSURL, NSDictionary, AnyObject?) -> Void
        let modernSelector = NSSelectorFromString("openURL:options:completionHandler:")
        let legacySelector = NSSelectorFromString("openURL:")

        var responder: UIResponder? = self
        while let current = responder {
            if current.responds(to: modernSelector),
               let imp = current.method(for: modernSelector)
            {
                let fn = unsafeBitCast(imp, to: OpenURLWithOptionsFn.self)
                fn(current, modernSelector, url as NSURL, NSDictionary(), nil)
                return
            }
            if current.responds(to: legacySelector) {
                _ = current.perform(legacySelector, with: url)
                return
            }
            responder = current.next
        }
        extensionContext?.open(url, completionHandler: nil)
    }

    // MARK: - Payload Extraction (URL, Text, Config File, QR Image)

    private func extractPayload(from providers: [NSItemProvider]) async -> String? {
        // 1. Prefer URLs (remote subscription / proxy deep link / config file URL)
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
            if let text = await loadURLText(from: provider), !text.isEmpty {
                return text
            }
        }

        // 2. Plain text (URI list, base64 subscription, JSON/YAML config)
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
            if let text = await loadPlainText(from: provider), !text.isEmpty {
                return text
            }
        }

        // 3. Images (screenshots / saved QR codes)
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
            if let imageData = await loadImageData(from: provider),
               let qrPayload = await Self.decodeQRCode(from: imageData),
               !qrPayload.isEmpty
            {
                return qrPayload
            }
        }

        // 4. Generic UTF-8 config files (JSON / YAML / .txt / .conf)
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.data.identifier) {
            if let text = await loadUTF8FileData(from: provider), !text.isEmpty {
                return text
            }
        }

        return nil
    }

    private func loadURLText(from provider: NSItemProvider) async -> String? {
        let extracted: (remoteURL: String?, fileText: String?, fileImageData: Data?) = await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: UTType.url.identifier, options: nil) { item, _ in
                if let url = item as? URL {
                    if url.isFileURL {
                        let accessed = url.startAccessingSecurityScopedResource()
                        defer {
                            if accessed { url.stopAccessingSecurityScopedResource() }
                        }
                        if let data = try? Data(contentsOf: url), data.count <= Self.maxImportBytes {
                            if let utf8 = String(data: data, encoding: .utf8)?
                                .trimmingCharacters(in: .whitespacesAndNewlines),
                               !utf8.isEmpty
                            {
                                continuation.resume(returning: (nil, utf8, nil))
                                return
                            }
                            continuation.resume(returning: (nil, nil, data))
                            return
                        }
                        continuation.resume(returning: (nil, nil, nil))
                        return
                    }
                    let abs = url.absoluteString.trimmingCharacters(in: .whitespacesAndNewlines)
                    continuation.resume(returning: (abs.isEmpty ? nil : abs, nil, nil))
                    return
                }
                if let str = item as? String {
                    let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
                    continuation.resume(returning: (trimmed.isEmpty ? nil : trimmed, nil, nil))
                    return
                }
                continuation.resume(returning: (nil, nil, nil))
            }
        }

        if let remote = extracted.remoteURL {
            return remote
        }
        if let fileText = extracted.fileText {
            return fileText
        }
        if let imageData = extracted.fileImageData {
            return await Self.decodeQRCode(from: imageData)
        }
        return nil
    }

    private func loadPlainText(from provider: NSItemProvider) async -> String? {
        await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: UTType.plainText.identifier, options: nil) { item, _ in
                if let text = item as? String {
                    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
                    continuation.resume(returning: trimmed.isEmpty ? nil : trimmed)
                } else if let data = item as? Data,
                          data.count <= Self.maxImportBytes,
                          let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                          !text.isEmpty
                {
                    continuation.resume(returning: text)
                } else if let url = item as? URL {
                    let abs = url.absoluteString.trimmingCharacters(in: .whitespacesAndNewlines)
                    continuation.resume(returning: abs.isEmpty ? nil : abs)
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }
    }

    private func loadImageData(from provider: NSItemProvider) async -> Data? {
        await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: UTType.image.identifier, options: nil) { item, _ in
                if let image = item as? UIImage {
                    continuation.resume(returning: image.pngData() ?? image.jpegData(compressionQuality: 0.95))
                } else if let data = item as? Data, data.count <= 20 * 1024 * 1024 {
                    continuation.resume(returning: data)
                } else if let url = item as? URL {
                    let accessed = url.startAccessingSecurityScopedResource()
                    defer {
                        if accessed { url.stopAccessingSecurityScopedResource() }
                    }
                    let data = try? Data(contentsOf: url)
                    continuation.resume(returning: (data?.count ?? Int.max) <= 20 * 1024 * 1024 ? data : nil)
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }
    }

    private func loadUTF8FileData(from provider: NSItemProvider) async -> String? {
        await withCheckedContinuation { continuation in
            provider.loadDataRepresentation(forTypeIdentifier: UTType.data.identifier) { data, _ in
                guard let data, data.count <= Self.maxImportBytes,
                      let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !text.isEmpty
                else {
                    continuation.resume(returning: nil)
                    return
                }
                continuation.resume(returning: text)
            }
        }
    }

    nonisolated private static func decodeQRCode(from imageData: Data) async -> String? {
        await Task.detached(priority: .userInitiated) {
            guard let ciImage = CIImage(data: imageData) else { return nil }
            let detector = CIDetector(
                ofType: CIDetectorTypeQRCode,
                context: nil,
                options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
            )
            let features = detector?.features(in: ciImage) ?? []
            for feature in features {
                if let qr = feature as? CIQRCodeFeature,
                   let message = qr.messageString?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !message.isEmpty
                {
                    return message
                }
            }
            return nil
        }.value
    }
}
