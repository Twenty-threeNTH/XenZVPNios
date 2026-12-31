import Foundation
import os

private let exitIPLogger = Logger(subsystem: "com.xenzvpn.ios", category: "ExitIP")

enum ExitIPTrigger: String, Sendable {
    case freshTunnelConnect
    case liveNodeOrWarpSwitch
    case manualRefresh

    var settleDelayNs: UInt64 {
        switch self {
        case .freshTunnelConnect: return 350 * NSEC_PER_MSEC
        case .liveNodeOrWarpSwitch: return 200 * NSEC_PER_MSEC
        case .manualRefresh: return 0
        }
    }
}

struct ExitIPResult: Equatable, Sendable {
    let ip: String
    let country: String?
    let countryCode: String?
    let city: String?
    let isp: String?
    let latitude: Double?
    let longitude: Double?
    let isWARPExit: Bool
    let checkedAt: Date
}

enum ExitIPState: Equatable, Sendable {
    case idle
    case verifying
    case verified(ExitIPResult)
    case failed(String)

    var isFailed: Bool {
        if case .failed = self { return true }
        return false
    }
}

extension NetworkDiagnosticsService {
    // MARK: - Sequential Exit IP Verification Engine

    /// Verifies the active tunnel's public Exit IP through a single-flight state machine.
    /// Requires an explicit `ExitIPTrigger` and logs caller coordinates for auditability.
    /// Guarantees `exitIPState` can never remain stuck on `.verifying` across cancellations,
    /// generation changes, or tunnel status bounces.
    func verifyExitIP(
        trigger: ExitIPTrigger,
        force: Bool = false,
        nodeID: UUID? = nil,
        isWARPExit: Bool = false,
        isTunnelConnected: @MainActor @escaping () -> Bool,
        fileID: String = #fileID,
        line: Int = #line
    ) async {
        guard isTunnelConnected() else {
            cancelAndReset()
            return
        }

        if let existing = activeExitIPTask {
            if !force {
                await existing.value
                return
            }
            existing.cancel()
            activeExitIPTask = nil
        }

        if !force,
           lastVerifiedNodeID == nodeID,
           Date() < exitIPCooldownUntil,
           case .verified = exitIPState
        {
            return
        }

        exitIPLogger.info("[ExitIP] trigger=\(trigger.rawValue, privacy: .public) caller=\(fileID, privacy: .public):\(line, privacy: .public)")

        exitIPGeneration &+= 1
        let expectedGeneration = exitIPGeneration
        exitIPState = .verifying

        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.exitIPGeneration == expectedGeneration {
                    self.activeExitIPTask = nil
                    if self.exitIPState == .verifying {
                        self.exitIPState = .idle
                    }
                }
            }

            let delayNs = trigger.settleDelayNs
            if delayNs > 0 {
                try? await Task.sleep(nanoseconds: delayNs)
            }
            guard !Task.isCancelled, self.exitIPGeneration == expectedGeneration, isTunnelConnected() else {
                return
            }

            let result = await Self.probeExitIPSequential(isWARPExit: isWARPExit)

            guard !Task.isCancelled, self.exitIPGeneration == expectedGeneration, isTunnelConnected() else {
                return
            }

            if let result {
                self.exitIPState = .verified(result)
                self.lastVerifiedNodeID = nodeID
                self.exitIPCooldownUntil = Date().addingTimeInterval(Self.exitIPCooldownSeconds)
            } else {
                self.exitIPState = .failed("Could not reach IP verification servers. Tap Retry.")
            }
        }
        activeExitIPTask = task
        await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
    }

    func restoreVerifiedExitIP(_ result: ExitIPResult, nodeID: UUID?) {
        exitIPState = .verified(result)
        lastVerifiedNodeID = nodeID
        exitIPCooldownUntil = Date().addingTimeInterval(Self.exitIPCooldownSeconds)
    }

    func cancelAndReset() {
        exitIPGeneration &+= 1
        activeExitIPTask?.cancel()
        activeExitIPTask = nil
        exitIPCooldownUntil = .distantPast
        lastVerifiedNodeID = nil
        exitIPState = .idle
    }

    func resetExitIPCooldown() {
        exitIPCooldownUntil = .distantPast
        lastVerifiedNodeID = nil
    }

    /// Strictly sequential edge-first multi-cloud Exit IP probe:
    /// `speed.cloudflare.com/meta` -> `api.ip.sb/geoip` -> `ipwho.is` -> `api4.ipify.org` (primary, clears location/ISP metadata),
    /// followed by non-Cloudflare safety-net fallbacks `ipinfo.io/json` and `checkip.amazonaws.com`
    /// (clears location/ISP metadata).
    /// Uses fresh ephemeral delegate-backed URLSessions (`TLS 1.2+`, HTTP/3 off, `waitsForConnectivity = false`),
    /// always invalidating sessions in `defer`, under a hard monotonic budget with 0ms switch between distinct
    /// providers and a 500ms pause only on transport reset / Cloudflare Worker close 1013 errors.
    nonisolated static func probeExitIPSequential(
        isWARPExit: Bool = false,
        totalBudgetSeconds: TimeInterval = 11.5
    ) async -> ExitIPResult? {
        let deadline = ProcessInfo.processInfo.systemUptime + max(3.0, totalBudgetSeconds)
        let providers: [(url: String, kind: ExitIPProviderKind, accept: String)] = [
            ("https://speed.cloudflare.com/meta", .cloudflareMeta, "application/json"),
            ("https://api.ip.sb/geoip", .ipSB, "application/json"),
            ("https://ipwho.is/", .ipWhois, "application/json"),
            ("https://api4.ipify.org?format=json", .ipify, "application/json"),
            ("https://ipinfo.io/json", .ipInfo, "application/json"),
            ("https://checkip.amazonaws.com/", .plainTextIP, "text/plain, */*;q=0.8"),
        ]

        for (index, provider) in providers.enumerated() {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            if Task.isCancelled || remaining < 1.0 { return nil }
            guard let url = URL(string: provider.url) else { continue }

            let reqTimeout = min(2.5, remaining)
            let resTimeout = min(3.5, remaining)
            let request = makeExitIPRequest(url: url, timeout: reqTimeout, accept: provider.accept)

            do {
                let (data, http) = try await fetchExitIPResponse(
                    request: request,
                    requestTimeout: reqTimeout,
                    resourceTimeout: resTimeout,
                    maxBytes: 64 * 1024
                )
                guard let http, (200...299).contains(http.statusCode) else {
                    continue
                }
                if let parsed = parseExitIPResponse(kind: provider.kind, data: data, isWARPExit: isWARPExit) {
                    return parsed
                }
            } catch is CancellationError {
                return nil
            } catch {
                if Task.isCancelled {
                    return nil
                }
                if index + 1 < providers.count && shouldDelayAfterTransportReset(error) {
                    let postCheckRemaining = deadline - ProcessInfo.processInfo.systemUptime
                    if postCheckRemaining > 1.0 {
                        try? await Task.sleep(nanoseconds: 500 * NSEC_PER_MSEC)
                    }
                }
            }
        }
        return nil
    }

    nonisolated private static func shouldDelayAfterTransportReset(_ error: Error) -> Bool {
        let nsError = error as NSError
        if nsError.domain == NSURLErrorDomain && nsError.code == NSURLErrorNetworkConnectionLost {
            return true
        }
        let lower = error.localizedDescription.lowercased()
        return lower.contains("1013")
            || lower.contains("connection reset")
            || lower.contains("reset by peer")
            || lower.contains("try again later")
            || lower.contains("network connection was lost")
    }

    private enum ExitIPProviderKind: Sendable {
        case cloudflareMeta
        case ipSB
        case ipWhois
        case ipify
        case ipInfo
        case plainTextIP
    }

    nonisolated private static func numericDouble(_ value: Any?) -> Double? {
        if value is Bool { return nil }
        if let d = value as? Double { return d.isFinite ? d : nil }
        if let n = value as? NSNumber {
            let d = n.doubleValue
            return d.isFinite ? d : nil
        }
        if let s = value as? String, let d = Double(s), d.isFinite { return d }
        return nil
    }

    nonisolated private static func validLatitude(_ value: Double?) -> Double? {
        guard let value, value.isFinite, (-90.0...90.0).contains(value) else { return nil }
        return value
    }

    nonisolated private static func validLongitude(_ value: Double?) -> Double? {
        guard let value, value.isFinite, (-180.0...180.0).contains(value) else { return nil }
        return value
    }

    nonisolated private static func parseExitIPResponse(
        kind: ExitIPProviderKind,
        data: Data,
        isWARPExit: Bool
    ) -> ExitIPResult? {
        if kind == .plainTextIP {
            guard let text = String(data: data, encoding: .utf8) else { return nil }
            let firstLine = text.split(whereSeparator: \.isNewline).first.map(String.init) ?? text
            let ip = firstLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard isValidExitIP(ip) else { return nil }
            return ExitIPResult(
                ip: ip,
                country: nil,
                countryCode: nil,
                city: nil,
                isp: nil,
                latitude: nil,
                longitude: nil,
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )
        }

        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }

        let rawIP: Any? = (kind == .cloudflareMeta) ? json["clientIp"] : json["ip"]
        guard let ip = trimmedNonEmpty(rawIP),
              isValidExitIP(ip)
        else {
            return nil
        }

        switch kind {
        case .cloudflareMeta:
            let rawCountry = trimmedNonEmpty(json["country"])
            let countryCode: String? = rawCountry.flatMap { code in
                code.count == 2 ? code.uppercased() : nil
            }
            let resolved = resolvedCountry(rawCountry: rawCountry, countryCode: countryCode)
            let country: String? = resolved.isEmpty ? nil : resolved
            let isp = trimmedNonEmpty(json["asOrganization"])
            let city = trimmedNonEmpty(json["city"])
            return ExitIPResult(
                ip: ip,
                country: country,
                countryCode: countryCode,
                city: city,
                isp: isp,
                latitude: validLatitude(numericDouble(json["latitude"])),
                longitude: validLongitude(numericDouble(json["longitude"])),
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .ipInfo:
            let rawCountry = trimmedNonEmpty(json["country"])
            let countryCode: String? = rawCountry.flatMap { code in
                code.count == 2 ? code.uppercased() : nil
            }
            let resolved = resolvedCountry(rawCountry: rawCountry, countryCode: countryCode)
            let country: String? = resolved.isEmpty ? nil : resolved
            let city = trimmedNonEmpty(json["city"])
            let isp = trimmedNonEmpty(json["org"])
            var latitude: Double?
            var longitude: Double?
            if let loc = trimmedNonEmpty(json["loc"]) {
                let coords = loc.split(separator: ",", maxSplits: 1)
                if coords.count == 2 {
                    let latStr = coords[0].trimmingCharacters(in: .whitespacesAndNewlines)
                    let lonStr = coords[1].trimmingCharacters(in: .whitespacesAndNewlines)
                    latitude = validLatitude(Double(latStr))
                    longitude = validLongitude(Double(lonStr))
                }
            }
            return ExitIPResult(
                ip: ip,
                country: country,
                countryCode: countryCode,
                city: city,
                isp: isp,
                latitude: latitude,
                longitude: longitude,
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .ipWhois:
            guard (json["success"] as? Bool) != false else { return nil }
            let rawCode = trimmedNonEmpty(json["country_code"])
            let countryCode = rawCode?.uppercased()
            let rawCountry = trimmedNonEmpty(json["country"])
            let resolved = resolvedCountry(rawCountry: rawCountry, countryCode: countryCode)
            let country: String? = resolved.isEmpty ? nil : resolved
            let conn = json["connection"] as? [String: Any]
            let isp = trimmedNonEmpty(conn?["isp"])
                ?? trimmedNonEmpty(conn?["org"])
                ?? trimmedNonEmpty(json["isp"])
            let city = trimmedNonEmpty(json["city"])
            return ExitIPResult(
                ip: ip,
                country: country,
                countryCode: countryCode,
                city: city,
                isp: isp,
                latitude: validLatitude(numericDouble(json["latitude"])),
                longitude: validLongitude(numericDouble(json["longitude"])),
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .ipSB:
            let rawCode = trimmedNonEmpty(json["country_code"])
            let countryCode = rawCode?.uppercased()
            let rawCountry = trimmedNonEmpty(json["country"])
            let resolved = resolvedCountry(rawCountry: rawCountry, countryCode: countryCode)
            let country: String? = resolved.isEmpty ? nil : resolved
            let isp = trimmedNonEmpty(json["isp"])
                ?? trimmedNonEmpty(json["organization"])
                ?? trimmedNonEmpty(json["asn_organization"])
            let city = trimmedNonEmpty(json["city"])
            return ExitIPResult(
                ip: ip,
                country: country,
                countryCode: countryCode,
                city: city,
                isp: isp,
                latitude: validLatitude(numericDouble(json["latitude"])),
                longitude: validLongitude(numericDouble(json["longitude"])),
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .ipify:
            // Explicitly clear location & ISP metadata so stale fields from a previous node never remain.
            return ExitIPResult(
                ip: ip,
                country: nil,
                countryCode: nil,
                city: nil,
                isp: nil,
                latitude: nil,
                longitude: nil,
                isWARPExit: isWARPExit,
                checkedAt: Date()
            )

        case .plainTextIP:
            return nil
        }
    }
}
