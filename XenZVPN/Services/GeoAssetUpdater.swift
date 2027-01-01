import CryptoKit
import Foundation
import os
import XenZCore

/// Handles bounded, SHA-256 + protobuf-verified downloads of GeoIP and GeoSite assets.
/// Extracted from `SubscriptionService` with strict HTTPS downgrade and SSRF redirect blocking.
enum GeoAssetUpdater {
    static let maxGeoAssetBytes = 25 * 1024 * 1024 // 25 MB hard safety cap per .dat file
    static let minGeoAssetBytes = 64 * 1024 // Reject tiny HTML/error pages
    private static let maxChecksumBytes = 16 * 1024

    static let geoIPMirrors: [String] = [
        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat",
        "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
    ]

    static let geoSiteMirrors: [String] = [
        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat",
        "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat",
    ]

    static func geoAssetNeedsUpdate(at url: URL, maxAgeSeconds: TimeInterval) -> Bool {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path),
              let attrs = try? fm.attributesOfItem(atPath: url.path),
              let modDate = attrs[.modificationDate] as? Date,
              let size = (attrs[.size] as? NSNumber)?.int64Value,
              size >= Int64(minGeoAssetBytes)
        else {
            return true
        }
        return Date().timeIntervalSince(modDate) >= maxAgeSeconds
    }

    static func downloadGeoAssets(
        downloadIP: Bool,
        downloadSite: Bool,
        geoIPDestination: URL,
        geoSiteDestination: URL,
        tempDirectory: URL,
        userAgent: String
    ) async throws -> String {
        var parts: [String] = []
        if downloadIP {
            let ipBytes = try await downloadGeoFileAtomically(
                fileName: "geoip.dat",
                mirrors: geoIPMirrors,
                destinationURL: geoIPDestination,
                tempDirectory: tempDirectory,
                requiredEntries: ["us", "cn", "private"],
                userAgent: userAgent
            )
            parts.append(String(format: "geoip.dat (%.1f MB)", Double(ipBytes) / (1024.0 * 1024.0)))
        }
        if Task.isCancelled { throw CancellationError() }
        if downloadSite {
            let siteBytes = try await downloadGeoFileAtomically(
                fileName: "geosite.dat",
                mirrors: geoSiteMirrors,
                destinationURL: geoSiteDestination,
                tempDirectory: tempDirectory,
                requiredEntries: ["google", "cn"],
                userAgent: userAgent
            )
            parts.append(String(format: "geosite.dat (%.1f MB)", Double(siteBytes) / (1024.0 * 1024.0)))
        }
        return "Updated & verified " + parts.joined(separator: " & ")
    }

    static func fetchExpectedSHA256(
        checksumURLString: String,
        userAgent: String
    ) async -> String? {
        guard let url = URL(string: checksumURLString),
              url.scheme?.lowercased() == "https",
              !FetchRedirectDelegate.isPrivateOrLocalHost(url)
        else {
            return nil
        }
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 20
        let bounded = BoundedChecksumDelegate(maxBytes: maxChecksumBytes)
        let session = URLSession(configuration: config, delegate: bounded, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url, timeoutInterval: 15)
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")

        guard let (data, response) = try? await bounded.fetch(session: session, request: request),
              let http = response as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let text = String(data: data, encoding: .utf8)
        else {
            return nil
        }
        let firstToken = text
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: \.isWhitespace)
            .first
            .map { String($0).lowercased() } ?? ""
        guard firstToken.count == 64,
              firstToken.allSatisfy({ $0.isHexDigit })
        else {
            return nil
        }
        return firstToken
    }

    static func streamSHA256Hex(of fileURL: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var hasher = SHA256()
        let chunkSize = 64 * 1024
        while true {
            let chunk = try handle.read(upToCount: chunkSize) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    static func downloadGeoFileAtomically(
        fileName: String,
        mirrors: [String],
        destinationURL: URL,
        tempDirectory: URL,
        requiredEntries: Set<String>,
        userAgent: String
    ) async throws -> Int64 {
        let fm = FileManager.default
        try fm.createDirectory(at: tempDirectory, withIntermediateDirectories: true)

        var lastError: Error = NSError(domain: "GeoAssetDownloader", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Failed to download and verify \(fileName) from all mirrors.",
        ])

        for mirror in mirrors {
            if Task.isCancelled { throw CancellationError() }
            guard let url = URL(string: mirror),
                  url.scheme?.lowercased() == "https",
                  !FetchRedirectDelegate.isPrivateOrLocalHost(url)
            else {
                continue
            }
            let checksumURL = mirror + ".sha256sum"
            guard let expectedSHA256 = await fetchExpectedSHA256(
                checksumURLString: checksumURL,
                userAgent: userAgent
            ) else {
                if Task.isCancelled { throw CancellationError() }
                lastError = NSError(domain: "GeoAssetDownloader", code: 424, userInfo: [
                    NSLocalizedDescriptionKey: "\(fileName): failed to fetch valid SHA-256 checksum from mirror.",
                ])
                continue
            }

            let config = URLSessionConfiguration.ephemeral
            config.urlCache = nil
            config.httpCookieStorage = nil
            config.httpShouldSetCookies = false
            config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            config.tlsMinimumSupportedProtocolVersion = .TLSv12
            config.timeoutIntervalForRequest = 45
            config.timeoutIntervalForResource = 120

            let verifiedTempURL = tempDirectory.appendingPathComponent(".\(fileName).verify.\(UUID().uuidString)")
            defer { try? fm.removeItem(at: verifiedTempURL) }
            let delegate = BoundedGeoDownloadDelegate(
                maxBytes: Int64(maxGeoAssetBytes),
                destinationTempURL: verifiedTempURL
            )
            let downloadSession = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
            defer { downloadSession.finishTasksAndInvalidate() }

            var request = URLRequest(url: url, timeoutInterval: 45)
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            request.setValue(userAgent, forHTTPHeaderField: "User-Agent")

            do {
                let (downloadedURL, http) = try await delegate.download(session: downloadSession, request: request)

                guard (200...299).contains(http.statusCode) else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: http.statusCode, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName): mirror returned HTTP \(http.statusCode).",
                    ])
                    continue
                }

                let attrs = try fm.attributesOfItem(atPath: downloadedURL.path)
                let byteSize = (attrs[.size] as? NSNumber)?.int64Value ?? 0
                guard byteSize >= Int64(minGeoAssetBytes), byteSize <= Int64(maxGeoAssetBytes) else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: 422, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName) size (\(byteSize) B) is outside valid range.",
                    ])
                    continue
                }

                // Reject HTML error pages mistakenly returned with HTTP 200.
                if let handle = try? FileHandle(forReadingFrom: downloadedURL) {
                    let prefixData = (try? handle.read(upToCount: 64)) ?? Data()
                    try? handle.close()
                    if let prefixText = String(data: prefixData, encoding: .utf8)?
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased(),
                        prefixText.hasPrefix("<!doctype") || prefixText.hasPrefix("<html") || prefixText.hasPrefix("<?xml")
                    {
                        lastError = NSError(domain: "GeoAssetDownloader", code: 422, userInfo: [
                            NSLocalizedDescriptionKey: "\(fileName) mirror returned HTML instead of binary database.",
                        ])
                        continue
                    }
                }

                // Verify SHA-256 stream digest AND protobuf structure directly on downloaded file before atomic swap.
                let actualSHA256 = try streamSHA256Hex(of: downloadedURL)
                guard actualSHA256 == expectedSHA256 else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: 409, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName) SHA-256 verification failed on mirror.",
                    ])
                    continue
                }

                guard SharedContainerStore.validateGeoDataFile(
                    at: downloadedURL,
                    minEntries: 5,
                    requiredAnyOf: requiredEntries
                ) else {
                    lastError = NSError(domain: "GeoAssetDownloader", code: 422, userInfo: [
                        NSLocalizedDescriptionKey: "\(fileName) failed protobuf structural validation.",
                    ])
                    continue
                }

                let parentDir = destinationURL.deletingLastPathComponent()
                try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)
                let stagedURL = parentDir.appendingPathComponent(".\(fileName).tmp.\(UUID().uuidString)")
                defer { try? fm.removeItem(at: stagedURL) }
                try fm.moveItem(at: downloadedURL, to: stagedURL)

                if fm.fileExists(atPath: destinationURL.path) {
                    _ = try fm.replaceItemAt(destinationURL, withItemAt: stagedURL)
                } else {
                    try fm.moveItem(at: stagedURL, to: destinationURL)
                }
                return byteSize
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                if let urlErr = error as? URLError, urlErr.code == .cancelled {
                    throw CancellationError()
                }
                lastError = error
            }
        }

        throw lastError
    }
}

private final class BoundedChecksumDelegate: NSObject, URLSessionDataDelegate, URLSessionTaskDelegate, Sendable {
    private struct State {
        var buffer = Data()
        var task: URLSessionDataTask?
        var continuation: CheckedContinuation<(Data, URLResponse), Error>?
        var finished = false
        var exceededLimit = false
    }

    private let maxBytes: Int
    private let state = OSAllocatedUnfairLock(uncheckedState: State())

    init(maxBytes: Int) {
        self.maxBytes = maxBytes
    }

    func fetch(session: URLSession, request: URLRequest) async throws -> (Data, URLResponse) {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let taskToResume: URLSessionDataTask? = state.withLockUnchecked { s in
                    if s.finished || Task.isCancelled {
                        s.finished = true
                        return nil
                    }
                    s.continuation = continuation
                    let task = session.dataTask(with: request)
                    s.task = task
                    return task
                }
                if let taskToResume {
                    taskToResume.resume()
                } else {
                    continuation.resume(throwing: CancellationError())
                }
            }
        } onCancel: {
            self.cancel()
        }
    }

    private func cancel() {
        let task: URLSessionDataTask? = state.withLockUnchecked { $0.task }
        task?.cancel()
        finish(.failure(CancellationError()))
    }

    private func finish(_ result: Result<(Data, URLResponse), Error>) {
        let cont: CheckedContinuation<(Data, URLResponse), Error>? = state.withLockUnchecked { s in
            guard !s.finished, let existing = s.continuation else { return nil }
            s.finished = true
            s.continuation = nil
            s.task = nil
            return existing
        }
        cont?.resume(with: result)
    }

    func urlSession(
        _: URLSession,
        task _: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard request.url?.scheme?.lowercased() == "https" else {
            completionHandler(nil)
            return
        }
        if let nextURL = request.url, FetchRedirectDelegate.isPrivateOrLocalHost(nextURL) {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }

    func urlSession(
        _: URLSession,
        dataTask _: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        if response.expectedContentLength > Int64(maxBytes) {
            state.withLockUnchecked { $0.exceededLimit = true }
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let exceeded: Bool = state.withLockUnchecked { s in
            if s.buffer.count + data.count > maxBytes {
                s.exceededLimit = true
                s.buffer.removeAll(keepingCapacity: false)
                return true
            }
            s.buffer.append(data)
            return false
        }
        if exceeded {
            dataTask.cancel()
        }
    }

    func urlSession(_: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let snap: (exceeded: Bool, data: Data) = state.withLockUnchecked { s in
            let out = s.buffer
            s.buffer = Data()
            return (s.exceededLimit, out)
        }
        if snap.exceeded {
            finish(.failure(NSError(domain: "GeoAssetDownloader", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Checksum exceeds the safety size limit.",
            ])))
            return
        }
        if let error {
            finish(.failure(error))
            return
        }
        guard let response = task.response else {
            finish(.failure(NSError(domain: "GeoAssetDownloader", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Invalid HTTP response.",
            ])))
            return
        }
        finish(.success((snap.data, response)))
    }
}

private final class BoundedGeoDownloadDelegate: NSObject, URLSessionDownloadDelegate, URLSessionTaskDelegate, Sendable {
    private struct State {
        var task: URLSessionDownloadTask?
        var continuation: CheckedContinuation<(URL, HTTPURLResponse), Error>?
        var finished = false
        var exceededLimit = false
        var downloadedURL: URL?
    }

    private let maxBytes: Int64
    private let destinationTempURL: URL
    private let state = OSAllocatedUnfairLock(uncheckedState: State())

    init(maxBytes: Int64, destinationTempURL: URL) {
        self.maxBytes = maxBytes
        self.destinationTempURL = destinationTempURL
    }

    func download(session: URLSession, request: URLRequest) async throws -> (URL, HTTPURLResponse) {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let taskToResume: URLSessionDownloadTask? = state.withLockUnchecked { s in
                    if s.finished || Task.isCancelled {
                        s.finished = true
                        return nil
                    }
                    s.continuation = continuation
                    let task = session.downloadTask(with: request)
                    s.task = task
                    return task
                }
                if let taskToResume {
                    taskToResume.resume()
                } else {
                    continuation.resume(throwing: CancellationError())
                }
            }
        } onCancel: {
            self.cancel()
        }
    }

    private func cancel() {
        let task: URLSessionDownloadTask? = state.withLockUnchecked { $0.task }
        task?.cancel()
        finish(.failure(CancellationError()))
    }

    private func finish(_ result: Result<(URL, HTTPURLResponse), Error>) {
        let cont: CheckedContinuation<(URL, HTTPURLResponse), Error>? = state.withLockUnchecked { s in
            guard !s.finished, let existing = s.continuation else { return nil }
            s.finished = true
            s.continuation = nil
            s.task = nil
            return existing
        }
        cont?.resume(with: result)
    }

    func urlSession(
        _: URLSession,
        task _: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard request.url?.scheme?.lowercased() == "https" else {
            completionHandler(nil)
            return
        }
        if let nextURL = request.url, FetchRedirectDelegate.isPrivateOrLocalHost(nextURL) {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }

    func urlSession(
        _: URLSession,
        downloadTask: URLSessionDownloadTask,
        didWriteData _: Int64,
        totalBytesWritten: Int64,
        totalBytesExpectedToWrite: Int64
    ) {
        if totalBytesWritten > maxBytes || (totalBytesExpectedToWrite > 0 && totalBytesExpectedToWrite > maxBytes) {
            state.withLockUnchecked { $0.exceededLimit = true }
            downloadTask.cancel()
        }
    }

    func urlSession(
        _: URLSession,
        downloadTask _: URLSessionDownloadTask,
        didFinishDownloadingTo location: URL
    ) {
        let fm = FileManager.default
        try? fm.removeItem(at: destinationTempURL)
        do {
            try fm.moveItem(at: location, to: destinationTempURL)
            state.withLockUnchecked { $0.downloadedURL = destinationTempURL }
        } catch {
            // Fallback to copy across volumes if moveItem fails.
            do {
                try fm.copyItem(at: location, to: destinationTempURL)
                state.withLockUnchecked { $0.downloadedURL = destinationTempURL }
            } catch {
                finish(.failure(error))
            }
        }
    }

    func urlSession(_: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        let snap = state.withLockUnchecked { s in
            (exceeded: s.exceededLimit, url: s.downloadedURL, response: task.response as? HTTPURLResponse)
        }
        if snap.exceeded {
            try? FileManager.default.removeItem(at: destinationTempURL)
            finish(.failure(NSError(domain: "GeoAssetDownloader", code: 413, userInfo: [
                NSLocalizedDescriptionKey: "Geo asset exceeds the 25 MB safety limit.",
            ])))
            return
        }
        if let error {
            try? FileManager.default.removeItem(at: destinationTempURL)
            finish(.failure(error))
            return
        }
        guard let http = snap.response else {
            try? FileManager.default.removeItem(at: destinationTempURL)
            finish(.failure(NSError(domain: "GeoAssetDownloader", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Invalid HTTP response.",
            ])))
            return
        }
        guard let fileURL = snap.url else {
            finish(.failure(NSError(domain: "GeoAssetDownloader", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Download completed without output file.",
            ])))
            return
        }
        finish(.success((fileURL, http)))
    }
}
