import Foundation
import Network
import UIKit
import XenZCore

/// Idle-aware active-screen failover watchdog with pre-flight `NWPathMonitor` reachability gating
/// so brief 5G dead zones or offline handoffs never increment failure counts or quarantine live nodes.
@MainActor
final class FailoverWatchdog {
    static let failoverSwapCooldownSeconds: TimeInterval = 60.0

    nonisolated(unsafe) private var failoverTask: Task<Void, Never>?
    nonisolated(unsafe) private var pathMonitor: NWPathMonitor?

    private var consecutiveFailures = 0
    private var lastAutoFailoverAt: Date = .distantPast

    deinit {
        failoverTask?.cancel()
        pathMonitor?.pathUpdateHandler = nil
        pathMonitor?.cancel()
    }

    /// Pre-flight reachability check verifying `NWPathMonitor.currentPath.status == .satisfied`
    /// before counting a probe failure or quarantining any node.
    func isNetworkPathSatisfied() -> Bool {
        guard let monitor = pathMonitor else { return false }
        return monitor.currentPath.status == .satisfied
    }

    private func startPathMonitorIfNeeded() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        let queue = DispatchQueue(label: "com.xenzvpn.ios.failover.reachability", qos: .utility)
        monitor.pathUpdateHandler = { _ in }
        pathMonitor = monitor
        monitor.start(queue: queue)
    }

    private func stopPathMonitor() {
        pathMonitor?.pathUpdateHandler = nil
        pathMonitor?.cancel()
        pathMonitor = nil
    }

    func start(
        commandClient: TunnelCommandClient,
        quarantineStore: NodeQuarantineStore,
        isTunnelConnected: @MainActor @escaping () -> Bool,
        isPowerSavingActive: @MainActor @escaping () -> Bool,
        loadedNodeTagMapProvider: @MainActor @escaping () -> [UUID: String],
        nodesProvider: @MainActor @escaping () -> [VPNNode],
        activeNodeIDProvider: @MainActor @escaping () -> UUID?,
        settingsProvider: @MainActor @escaping () -> VPNSettings,
        resetTunnelNetworkSockets: @MainActor @escaping () async -> Bool,
        onFailoverCommitted: @MainActor @escaping (_ replacement: VPNNode, _ oldNode: VPNNode) -> Void,
        onFailoverUI: @MainActor @escaping (UUID, String, String) -> Void
    ) {
        stop()
        consecutiveFailures = 0
        startPathMonitorIfNeeded()

        failoverTask = Task { @MainActor [weak self] in
            var lastDownlinkTotal: Int64 = commandClient.downlinkTotal
            var didAttemptSocketHealForCurrentStall = false

            while let self, !Task.isCancelled {
                let intervalSeconds: UInt64 = isPowerSavingActive() ? 120 : 45
                try? await Task.sleep(nanoseconds: intervalSeconds * NSEC_PER_SEC)
                guard !Task.isCancelled, isTunnelConnected() else { break }

                quarantineStore.pruneExpired()

                // Zero idle drain when app is backgrounded, device is locked, or Low Power/thermal saver is active.
                guard commandClient.isConnected,
                      UIApplication.shared.applicationState == .active,
                      UIApplication.shared.isProtectedDataAvailable
                else {
                    continue
                }

                // Pre-flight reachability check: brief 5G dead zones never trigger false failures/quarantines.
                guard self.isNetworkPathSatisfied() else {
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }

                let currentDownlink = commandClient.downlinkTotal
                if currentDownlink < lastDownlinkTotal {
                    // Counter reset (e.g., tunnel restarted); re-baseline instead of failing over.
                    lastDownlinkTotal = currentDownlink
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }
                if currentDownlink > lastDownlinkTotal {
                    lastDownlinkTotal = currentDownlink
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    if let activeID = activeNodeIDProvider() {
                        quarantineStore.recordSuccess(activeID)
                    }
                    continue
                }

                let settings = settingsProvider()
                let nodes = nodesProvider()
                guard settings.autoFailoverEnabled,
                      settings.routingMode != .direct,
                      !settings.autoSelectFastest,
                      let activeID = activeNodeIDProvider(),
                      let activeNode = nodes.first(where: { $0.id == activeID })
                else {
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }

                if isPowerSavingActive() {
                    continue
                }

                let probeURL = XrayConfigGenerator.validatedHTTPURL(settings.urlTestURL)
                let isHealthy = await Self.probeActiveTunnel(urlString: probeURL)
                guard !Task.isCancelled, isTunnelConnected() else { break }

                if isHealthy {
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    quarantineStore.recordSuccess(activeID)
                    continue
                }

                // Re-verify reachability before counting a failure so mid-probe dead zones never trip quarantine.
                guard self.isNetworkPathSatisfied() else {
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }

                self.consecutiveFailures += 1
                quarantineStore.recordFailure(activeID)

                // Stage 1 Zombie Tunnel Auto-Heal: flush stale outbound sockets before switching nodes.
                if !didAttemptSocketHealForCurrentStall {
                    didAttemptSocketHealForCurrentStall = true
                    _ = await resetTunnelNetworkSockets()
                    try? await Task.sleep(nanoseconds: 1_500 * NSEC_PER_MSEC)
                    guard !Task.isCancelled, isTunnelConnected() else { break }
                    if !self.isNetworkPathSatisfied() {
                        self.consecutiveFailures = 0
                        didAttemptSocketHealForCurrentStall = false
                        continue
                    }
                    if await Self.probeActiveTunnel(urlString: probeURL) {
                        lastDownlinkTotal = commandClient.downlinkTotal
                        self.consecutiveFailures = 0
                        didAttemptSocketHealForCurrentStall = false
                        quarantineStore.recordSuccess(activeID)
                        continue
                    }
                }

                let threshold = max(2, min(3, settings.failoverThreshold))
                guard self.consecutiveFailures >= threshold, nodes.count >= 2 else { continue }
                guard Date().timeIntervalSince(self.lastAutoFailoverAt) >= Self.failoverSwapCooldownSeconds else { continue }
                guard self.isNetworkPathSatisfied() else {
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }

                let loadedTagMap = loadedNodeTagMapProvider()
                let tagMap = loadedTagMap.isEmpty ? XrayConfigGenerator.outboundTagMap(for: nodes) : loadedTagMap
                guard let activeTag = tagMap[activeID] else { continue }

                let delays = await commandClient.runURLTest(groupTag: "auto", url: probeURL)
                guard !Task.isCancelled, isTunnelConnected() else { break }

                // Re-verify reachability and preconditions after await in case user switched node/mode/settings mid-test.
                guard self.isNetworkPathSatisfied() else {
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    continue
                }
                let latestSettings = settingsProvider()
                guard latestSettings.autoFailoverEnabled,
                      latestSettings.routingMode != .direct,
                      !latestSettings.autoSelectFastest,
                      activeNodeIDProvider() == activeID
                else {
                    self.consecutiveFailures = 0
                    continue
                }

                if let activeDelay = delays[activeTag],
                   activeDelay > 0,
                   activeDelay <= TunnelCommandClient.maxValidDelayMs
                {
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    quarantineStore.recordSuccess(activeID)
                    continue
                }

                let activeQuarantined = quarantineStore.refresh()
                let nodesByID = Dictionary(nodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
                var best: (VPNNode, String, Int, Double)?
                for backupID in latestSettings.failoverBackupNodeIDs {
                    guard backupID != activeID,
                          !activeQuarantined.contains(backupID),
                          let candidate = nodesByID[backupID],
                          let tag = tagMap[candidate.id],
                          let ms = delays[tag],
                          ms > 0,
                          ms <= TunnelCommandClient.maxValidDelayMs
                    else {
                        continue
                    }
                    let composite = candidate.quality?.qualityScore ?? max(0.0, 100.0 - Double(ms) / 10.0)
                    best = (candidate, tag, ms, composite)
                    break
                }
                if best == nil {
                    best = nodes.compactMap { candidate -> (VPNNode, String, Int, Double)? in
                        guard candidate.id != activeID,
                              !activeQuarantined.contains(candidate.id),
                              let tag = tagMap[candidate.id],
                              let ms = delays[tag],
                              ms > 0,
                              ms <= TunnelCommandClient.maxValidDelayMs
                        else {
                            return nil
                        }
                        let composite = candidate.quality?.qualityScore ?? max(0.0, 100.0 - Double(ms) / 10.0)
                        return (candidate, tag, ms, composite)
                    }.max { lhs, rhs in
                        if abs(lhs.3 - rhs.3) >= 4.0 {
                            return lhs.3 < rhs.3
                        }
                        return lhs.2 > rhs.2
                    }
                }

                guard let (replacement, replacementTag, _, _) = best else { continue }
                let switched = await commandClient.selectOutbound(groupTag: "proxy", outboundTag: replacementTag)
                guard !Task.isCancelled, isTunnelConnected() else { break }
                if switched {
                    self.lastAutoFailoverAt = Date()
                    lastDownlinkTotal = commandClient.downlinkTotal
                    self.consecutiveFailures = 0
                    didAttemptSocketHealForCurrentStall = false
                    if self.isNetworkPathSatisfied() {
                        quarantineStore.quarantine(activeID)
                    }
                    quarantineStore.recordSuccess(replacement.id)
                    onFailoverCommitted(replacement, activeNode)
                    HapticsManager.nodeSwitched(enabled: latestSettings.hapticFeedbackEnabled)
                    onFailoverUI(replacement.id, activeNode.name, replacement.name)
                    await SubscriptionAlertService.shared.notifyFailover(from: activeNode.name, to: replacement.name)
                }
            }
        }
    }

    func resetFailureCounter() {
        consecutiveFailures = 0
    }

    func stop() {
        failoverTask?.cancel()
        failoverTask = nil
        consecutiveFailures = 0
        stopPathMonitor()
    }

    nonisolated static func probeActiveTunnel(urlString: String) async -> Bool {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        let upgraded: String
        if trimmed.lowercased().hasPrefix("http://") {
            upgraded = "https://" + trimmed.dropFirst("http://".count)
        } else {
            upgraded = trimmed
        }
        let fallbackURL = "https://www.gstatic.com/generate_204"
        let candidates = (upgraded.lowercased() == fallbackURL.lowercased()) ? [upgraded] : [upgraded, fallbackURL]

        let config = URLSessionConfiguration.ephemeral
        config.waitsForConnectivity = false
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 4
        config.timeoutIntervalForResource = 5
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        for candidate in candidates {
            guard let url = URL(string: candidate) else { continue }
            var request = URLRequest(url: url, timeoutInterval: 4)
            request.httpMethod = "HEAD"
            request.assumesHTTP3Capable = false
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            if let (_, response) = try? await session.data(for: request),
               let http = response as? HTTPURLResponse,
               (200...399).contains(http.statusCode)
            {
                return true
            }
        }
        return false
    }
}
