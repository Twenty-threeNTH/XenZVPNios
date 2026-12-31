import Foundation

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
    // MARK: - Sequential Auto-Verify Exit IP Engine ([0.1])

    /// Verifies the active tunnel's public Exit IP through a single-flight state machine.
    /// Guarantees `exitIPState` can never remain stuck on `.verifying` across cancellations,
    /// generation changes, or tunnel status bounces.
    func verifyExitIP(
        force: Bool = false,
        waitForTunnelSettle: Bool = true,
        nodeID: UUID? = nil,
        isWARPExit: Bool = false,
        isTunnelConnected: @MainActor @escaping () -> Bool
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

            if waitForTunnelSettle {
                try? await Task.sleep(nanoseconds: Self.exitIPSettleDelayNs)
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

    /// Strictly sequential multi-cloud Exit IP probe:
    /// `ipwho.is` -> `api.ip.sb/geoip` -> `api4.ipify.org` (primary, clears location/ISP metadata),
    /// followed by non-Cloudflare safety-net fallbacks `ipinfo.io/json` and `checkip.amazonaws.com`
    /// (clears location/ISP metadata).
    /// Uses fresh ephemeral delegate-backed URLSessions (`TLS 1.2+`, HTTP/3 off, `waitsForConnectivity = false`),
    /// always invalidating sessions in `defer`, under a hard monotonic budget with immediate skip on
    /// HTTP 403/429 and across distinct fallback hosts so dead nodes fail cleanly.
    nonisolated static func probeExitIPSequential(
        isWARPExit: Bool = false,
        totalBudgetSeconds: TimeInterval = 18.5
    ) async -> ExitIPResult? {
        let deadline = ProcessInfo.processInfo.systemUptime + max(3.0, totalBudgetSeconds)
        let providers: [(url: String, kind: ExitIPProviderKind, accept: String)] = [
            ("https://ipwho.is/", .ipWhois, "application/json"),
            ("https://api.ip.sb/geoip", .ipSB, "application/json"),
            ("https://api4.ipify.org?format=json", .ipify, "application/json"),
            ("https://ipinfo.io/json", .ipInfo, "application/json"),
            ("https://checkip.amazonaws.com/", .plainTextIP, "text/plain, */*;q=0.8"),
        ]

        for provider in providers {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            if Task.isCancelled || remaining < 1.0 { return nil }
            guard let url = URL(string: provider.url) else { continue }

            let reqTimeout = min(5.0, remaining)
            let resTimeout = min(6.0, remaining)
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
            }
        }
        return nil
    }

    private enum ExitIPProviderKind: Sendable {
        case ipWhois
        case ipSB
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

        guard let ip = trimmedNonEmpty(json["ip"]),
              isValidExitIP(ip)
        else {
            return nil
        }

        switch kind {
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
