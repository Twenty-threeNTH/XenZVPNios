import CoreImage
import Foundation
import ImageIO
import os
import UIKit
import UniformTypeIdentifiers
import XenZCore

private struct ShareSendableBox<Value>: @unchecked Sendable {
    let value: Value
}

private final class ShareOneShotGuard<Value: Sendable>: Sendable {
    private struct State: Sendable {
        var resumed = false
        var continuation: CheckedContinuation<Value, Never>?
    }

    private let state: OSAllocatedUnfairLock<State>

    init(_ continuation: CheckedContinuation<Value, Never>) {
        self.state = OSAllocatedUnfairLock(initialState: State(resumed: false, continuation: continuation))
    }

    func resume(returning value: Value) {
        let cont = state.withLock { s -> CheckedContinuation<Value, Never>? in
            guard !s.resumed, let existing = s.continuation else { return nil }
            s.resumed = true
            s.continuation = nil
            return existing
        }
        cont?.resume(returning: value)
    }
}

/// Lightweight iOS Share Extension (v2.1.0, Section 2.13).
/// Accepts shared URLs, plain text subscription/node links, UTF-8 config files,
/// and QR code screenshots (decoded via `CIDetectorTypeQRCode`), saves the payload
/// into the shared App Group container, and hands off to `xenzvpn://import-pending`.
final class ShareViewController: UIViewController {
    nonisolated private static let logger = Logger(subsystem: "com.xenzvpn.ios.share", category: "ShareViewController")
    nonisolated private static let maxImportBytes = 5 * 1024 * 1024 // 5 MB safety cap
    nonisolated private static let maxImageBytes = 20 * 1024 * 1024 // 20 MB image cap
    nonisolated private static let maxQRPixelDimension: CGFloat = 2048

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

        guard let extracted = await extractPayload(from: providers) else {
            showFailure("No VPN link, config text, or readable QR code was found.")
            return
        }
        let sanitized = UniversalLinkResolver.sanitizeInput(extracted)
        guard !sanitized.isEmpty else {
            showFailure("No VPN link, config text, or readable QR code was found.")
            return
        }

        do {
            try SharedContainerStore.shared.savePendingShareImport(sanitized)
        } catch {
            showFailure("Could not stage import: \(error.localizedDescription)")
            return
        }

        statusLabel.text = "Opening XenZVPN…"
        guard let handoffURL = URL(string: "xenzvpn://import-pending") else {
            showFailure("Saved. Open XenZVPN to finish importing.")
            return
        }

        let launched = await openHostApp(url: handoffURL)
        if !launched {
            showFailure("Saved. Open XenZVPN to finish importing.")
            return
        }

        try? await Task.sleep(nanoseconds: 150 * NSEC_PER_MSEC)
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
    private func openHostApp(url: URL) async -> Bool {
        typealias OpenURLWithOptionsFn = @convention(c) (AnyObject, Selector, NSURL, NSDictionary, AnyObject?) -> Void
        let modernSelector = NSSelectorFromString("openURL:options:completionHandler:")

        return await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
            let guardBox = ShareOneShotGuard(continuation)
            let timeoutTask = Task {
                try? await Task.sleep(nanoseconds: 1_500 * NSEC_PER_MSEC)
                guard !Task.isCancelled else { return }
                guardBox.resume(returning: false)
            }
            let completionBlock: @convention(block) (Bool) -> Void = { success in
                timeoutTask.cancel()
                guardBox.resume(returning: success)
            }

            var responder: UIResponder? = self
            while let current = responder {
                if current.responds(to: modernSelector),
                   let imp = current.method(for: modernSelector)
                {
                    let fn = unsafeBitCast(imp, to: OpenURLWithOptionsFn.self)
                    fn(current, modernSelector, url as NSURL, NSDictionary(), completionBlock as AnyObject)
                    return
                }
                responder = current.next
            }

            guard let context = extensionContext else {
                timeoutTask.cancel()
                guardBox.resume(returning: false)
                return
            }
            context.open(url) { success in
                timeoutTask.cancel()
                guardBox.resume(returning: success)
            }
        }
    }

    // MARK: - Payload Extraction (URL, Text, Config File, QR Image)

    private func extractPayload(from providers: [NSItemProvider]) async -> String? {
        // 1. Prefer URLs (remote subscription / proxy deep link / config file URL)
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
            if let text = await loadURLText(from: provider) {
                let sanitized = UniversalLinkResolver.sanitizeInput(text)
                if !sanitized.isEmpty {
                    return sanitized
                }
            }
        }

        // 2. Plain text (URI list, base64 subscription, JSON/YAML config, or .txt/.conf file URL)
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
            if let text = await loadPlainText(from: provider) {
                let sanitized = UniversalLinkResolver.sanitizeInput(text)
                if !sanitized.isEmpty {
                    return sanitized
                }
            }
        }

        // 3. Images (screenshots / saved QR codes)
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
            if let qrPayload = await extractQRCode(from: provider) {
                let sanitized = UniversalLinkResolver.sanitizeInput(qrPayload)
                if !sanitized.isEmpty {
                    return sanitized
                }
            }
        }

        // 4. Generic UTF-8 config files (JSON / YAML / .txt / .conf); skip image providers already tried in step 3.
        for provider in providers
            where provider.hasItemConformingToTypeIdentifier(UTType.data.identifier)
            && !provider.hasItemConformingToTypeIdentifier(UTType.image.identifier)
        {
            if let text = await loadUTF8FileData(from: provider) {
                let sanitized = UniversalLinkResolver.sanitizeInput(text)
                if !sanitized.isEmpty {
                    return sanitized
                }
            }
        }

        return nil
    }

    nonisolated private static func readBoundedFileData(from url: URL, maxBytes: Int) -> Data? {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        if let fileSize = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize,
           fileSize > maxBytes
        {
            logger.warning("Skipping shared file exceeding size limit (\(fileSize) > \(maxBytes) bytes)")
            return nil
        }
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            return nil
        }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: maxBytes + 1),
              data.count <= maxBytes
        else {
            logger.warning("Skipping shared file exceeding read cap (\(maxBytes) bytes)")
            return nil
        }
        return data
    }

    private func loadURLText(from provider: NSItemProvider) async -> String? {
        let extracted: (remoteURL: String?, fileText: String?, fileImageData: Data?) = await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: UTType.url.identifier, options: nil) { item, error in
                if let error {
                    Self.logger.debug("URL item load failed: \(error.localizedDescription, privacy: .public)")
                }
                if let url = item as? URL {
                    if url.isFileURL {
                        if let data = Self.readBoundedFileData(from: url, maxBytes: Self.maxImportBytes) {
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
                if let data = item as? Data,
                   data.count <= Self.maxImportBytes,
                   let str = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !str.isEmpty
                {
                    continuation.resume(returning: (str, nil, nil))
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
            provider.loadItem(forTypeIdentifier: UTType.plainText.identifier, options: nil) { item, error in
                if let error {
                    Self.logger.debug("Plain text item load failed: \(error.localizedDescription, privacy: .public)")
                }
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
                    if url.isFileURL {
                        guard let data = Self.readBoundedFileData(from: url, maxBytes: Self.maxImportBytes),
                              let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                              !text.isEmpty
                        else {
                            continuation.resume(returning: nil)
                            return
                        }
                        continuation.resume(returning: text)
                    } else {
                        let abs = url.absoluteString.trimmingCharacters(in: .whitespacesAndNewlines)
                        continuation.resume(returning: abs.isEmpty ? nil : abs)
                    }
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }
    }

    private enum LoadedImagePayload: Sendable {
        case uiImage(ShareSendableBox<UIImage>)
        case data(Data)
    }

    private func extractQRCode(from provider: NSItemProvider) async -> String? {
        let payload: LoadedImagePayload? = await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: UTType.image.identifier, options: nil) { item, error in
                if let error {
                    Self.logger.debug("Image item load failed: \(error.localizedDescription, privacy: .public)")
                }
                if let image = item as? UIImage {
                    continuation.resume(returning: .uiImage(ShareSendableBox(value: image)))
                } else if let data = item as? Data, data.count <= Self.maxImageBytes {
                    continuation.resume(returning: .data(data))
                } else if let url = item as? URL {
                    guard let data = Self.readBoundedFileData(from: url, maxBytes: Self.maxImageBytes) else {
                        continuation.resume(returning: nil)
                        return
                    }
                    continuation.resume(returning: .data(data))
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }

        switch payload {
        case let .uiImage(box):
            return await Self.decodeQRCode(from: box)
        case let .data(data):
            return await Self.decodeQRCode(from: data)
        case nil:
            return nil
        }
    }

    private func loadUTF8FileData(from provider: NSItemProvider) async -> String? {
        await withCheckedContinuation { continuation in
            provider.loadFileRepresentation(forTypeIdentifier: UTType.data.identifier) { url, error in
                if let error {
                    Self.logger.debug("File representation load failed: \(error.localizedDescription, privacy: .public)")
                }
                guard let url,
                      let data = Self.readBoundedFileData(from: url, maxBytes: Self.maxImportBytes),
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

    nonisolated private static func decodeQRCode(from imageBox: ShareSendableBox<UIImage>) async -> String? {
        await Task.detached(priority: .userInitiated) {
            guard let baseImage = CIImage(image: imageBox.value) else { return nil }
            let ciImage = downscaledCIImage(baseImage, maxDimension: maxQRPixelDimension)
            return detectQRMessage(in: ciImage)
        }.value
    }

    nonisolated private static func decodeQRCode(from imageData: Data) async -> String? {
        await Task.detached(priority: .userInitiated) {
            guard let ciImage = makeDownsampledCIImage(from: imageData, maxDimension: maxQRPixelDimension) else {
                return nil
            }
            return detectQRMessage(in: ciImage)
        }.value
    }

    nonisolated private static func makeDownsampledCIImage(from data: Data, maxDimension: CGFloat) -> CIImage? {
        if let source = CGImageSourceCreateWithData(data as CFData, [kCGImageSourceShouldCache: false] as CFDictionary) {
            let options: [CFString: Any] = [
                kCGImageSourceCreateThumbnailFromImageAlways: true,
                kCGImageSourceCreateThumbnailWithTransform: true,
                kCGImageSourceThumbnailMaxPixelSize: Int(maxDimension),
                kCGImageSourceShouldCacheImmediately: false,
            ]
            if let thumbnail = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) {
                return CIImage(cgImage: thumbnail)
            }
        }
        guard let fallback = CIImage(data: data) else { return nil }
        return downscaledCIImage(fallback, maxDimension: maxDimension)
    }

    nonisolated private static func downscaledCIImage(_ image: CIImage, maxDimension: CGFloat) -> CIImage {
        let extent = image.extent
        let maxSide = max(extent.width, extent.height)
        guard maxSide > maxDimension, maxSide > 0 else { return image }
        let scale = maxDimension / maxSide
        return image.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
    }

    nonisolated private static func detectQRMessage(in ciImage: CIImage) -> String? {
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
    }
}
