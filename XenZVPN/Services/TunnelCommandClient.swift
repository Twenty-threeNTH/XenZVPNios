import Foundation
@preconcurrency import LibXray
import XenZCore

typealias TunnelLogEntry = TunnelLogItem

struct TunnelLogItem: Identifiable, Hashable, Sendable {
    let id: UUID
    let seq: Int64
    let level: Int32
    let message: String
    let timestamp: Date

    init(
        id: UUID = UUID(),
        seq: Int64 = 0,
        level: Int32,
        message: String,
        timestamp: Date = Date()
    ) {
        self.id = id
        self.seq = seq
        self.level = level
        self.message = message
        self.timestamp = timestamp
    }

    var levelLabel: String {
        switch level {
        case 0, 1, 2: return "ERR"
        case 3: return "WARN"
        case 4: return "INFO"
        case 5: return "DBG"
        default: return "TRC"
        }
    }
}

struct DNSQueryRecord: Codable, Identifiable, Hashable, Sendable {
    let seq: Int64
    let timestampMs: Int64
    let domain: String
    let qType: String
    let action: String
    let resolver: String
    let outbound: String
    let answer: String
    let rcode: String
    let latencyMs: Int

    var id: Int64 { seq }

    var timestamp: Date {
        timestampMs > 0
            ? Date(timeIntervalSince1970: Double(timestampMs) / 1000.0)
            : Date()
    }

    init(
        seq: Int64,
        timestampMs: Int64 = 0,
        domain: String,
        qType: String = "A",
        action: String = "resolved",
        resolver: String = "",
        outbound: String = "",
        answer: String = "",
        rcode: String = "NOERROR",
        latencyMs: Int = 0
    ) {
        self.seq = seq
        self.timestampMs = timestampMs
        self.domain = domain
        self.qType = qType
        self.action = action
        self.resolver = resolver
        self.outbound = outbound
        self.answer = answer
        self.rcode = rcode
        self.latencyMs = latencyMs
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.seq = try container.decodeIfPresent(Int64.self, forKey: .seq) ?? 0
        self.timestampMs = try container.decodeIfPresent(Int64.self, forKey: .timestampMs) ?? 0
        self.domain = try container.decodeIfPresent(String.self, forKey: .domain) ?? ""
        self.qType = try container.decodeIfPresent(String.self, forKey: .qType) ?? ""
        self.action = try container.decodeIfPresent(String.self, forKey: .action) ?? "resolved"
        self.resolver = try container.decodeIfPresent(String.self, forKey: .resolver) ?? ""
        self.outbound = try container.decodeIfPresent(String.self, forKey: .outbound) ?? ""
        self.answer = try container.decodeIfPresent(String.self, forKey: .answer) ?? ""
        self.rcode = try container.decodeIfPresent(String.self, forKey: .rcode) ?? ""
        self.latencyMs = try container.decodeIfPresent(Int.self, forKey: .latencyMs) ?? 0
    }
}

struct TunnelTelemetry: Equatable, Sendable {
    var uplinkBps: Int64 = 0
    var downlinkBps: Int64 = 0
    var uplinkTotal: Int64 = 0
    var downlinkTotal: Int64 = 0
    var memoryBytes: Int64 = 0
    var goroutines: Int32 = 0
    var connectionsIn: Int32 = 0
    var connectionsOut: Int32 = 0
    var uplinkHistory: [Double] = Array(repeating: 0, count: 30)
    var downlinkHistory: [Double] = Array(repeating: 0, count: 30)
}

struct ActiveConnectionItem: Identifiable, Hashable, Sendable {
    let id: String
    let inbound: String
    let network: String
    let source: String
    let destination: String
    let domain: String
    let protocolName: String
    let rule: String
    var outbound: String
    var outboundType: String
    let chain: [String]
    let createdAtMs: Int64
    var closedAtMs: Int64
    var uplinkBps: Int64
    var downlinkBps: Int64
    var uplinkTotal: Int64
    var downlinkTotal: Int64

    var isActive: Bool {
        closedAtMs == 0
    }

    var displayHost: String {
        if !domain.isEmpty {
            return domain
        }
        return destination
    }

    var hostOnly: String {
        if !domain.isEmpty {
            return domain
        }
        if destination.hasPrefix("["), let closeIdx = destination.firstIndex(of: "]") {
            return String(destination[destination.index(after: destination.startIndex)..<closeIdx])
        }
        if let colonIdx = destination.lastIndex(of: ":") {
            return String(destination[..<colonIdx])
        }
        return destination
    }

    func durationText(now: Date = Date()) -> String {
        guard createdAtMs > 0 else { return "-" }
        let endMs = closedAtMs > 0 ? closedAtMs : Int64(now.timeIntervalSince1970 * 1000)
        let seconds = max(0, Int((endMs - createdAtMs) / 1000))
        if seconds < 60 { return "\(seconds)s" }
        let mins = seconds / 60
        let secs = seconds % 60
        if mins < 60 { return "\(mins)m \(secs)s" }
        let hours = mins / 60
        return "\(hours)h \(mins % 60)m"
    }
}

// MARK: - Xray IPC JSON DTOs

private struct IPCStatusResponse: Decodable, Sendable {
    let running: Bool?
    let version: String?
    let goVersion: String?
    let memoryBytes: Int64?
    let goroutines: Int32?
    let uplinkBps: Int64?
    let downlinkBps: Int64?
    let uplinkTotal: Int64?
    let downlinkTotal: Int64?
    let connectionsIn: Int32?
    let connectionsOut: Int32?
    let activeMode: String?
    let selectedTag: String?
    let autoSelectedTag: String?
    let groupDelays: [String: Int]?
}

private struct IPCLogEntryDTO: Decodable, Sendable {
    let seq: Int64?
    let level: Int32?
    let timestampMs: Int64?
    let message: String?
}

private struct IPCLogsResponse: Decodable, Sendable {
    let entries: [IPCLogEntryDTO]?
    let lastSeq: Int64?
}

private struct IPCDNSQueriesResponse: Decodable, Sendable {
    let queries: [DNSQueryRecord]?
    let lastSeq: Int64?
}

private struct IPCConnectionDTO: Decodable, Sendable {
    let id: String?
    let inbound: String?
    let network: String?
    let source: String?
    let destination: String?
    let domain: String?
    let protocolName: String?
    let rule: String?
    let outbound: String?
    let outboundType: String?
    let chain: [String]?
    let createdAtMs: Int64?
    let closedAtMs: Int64?
    let uplinkBps: Int64?
    let downlinkBps: Int64?
    let uplinkTotal: Int64?
    let downlinkTotal: Int64?

    func toItem() -> ActiveConnectionItem {
        ActiveConnectionItem(
            id: id ?? UUID().uuidString,
            inbound: inbound ?? "tun-in",
            network: network ?? "tcp",
            source: source ?? "",
            destination: destination ?? "",
            domain: domain ?? "",
            protocolName: protocolName ?? "",
            rule: rule ?? "",
            outbound: outbound ?? "proxy",
            outboundType: outboundType ?? "",
            chain: chain ?? [],
            createdAtMs: createdAtMs ?? 0,
            closedAtMs: closedAtMs ?? 0,
            uplinkBps: uplinkBps ?? 0,
            downlinkBps: downlinkBps ?? 0,
            uplinkTotal: uplinkTotal ?? 0,
            downlinkTotal: downlinkTotal ?? 0
        )
    }
}

private struct IPCConnectionsResponse: Decodable, Sendable {
    let connections: [IPCConnectionDTO]?
    let activeCount: Int?
}

private struct IPCSelectResponse: Decodable, Sendable {
    let ok: Bool?
    let selectedTag: String?
}

private struct IPCModeResponse: Decodable, Sendable {
    let ok: Bool?
    let activeMode: String?
}

private struct IPCURLTestResponse: Decodable, Sendable {
    let delays: [String: Int]?
    let testedAtMs: Int64?
}

@MainActor
final class TunnelTelemetryStore: ObservableObject {
    @Published private(set) var telemetry = TunnelTelemetry()

    var uplinkBps: Int64 { telemetry.uplinkBps }
    var downlinkBps: Int64 { telemetry.downlinkBps }
    var uplinkTotal: Int64 { telemetry.uplinkTotal }
    var downlinkTotal: Int64 { telemetry.downlinkTotal }
    var memoryBytes: Int64 { telemetry.memoryBytes }
    var goroutines: Int32 { telemetry.goroutines }
    var connectionsIn: Int32 { telemetry.connectionsIn }
    var connectionsOut: Int32 { telemetry.connectionsOut }
    var uplinkHistory: [Double] { telemetry.uplinkHistory }
    var downlinkHistory: [Double] { telemetry.downlinkHistory }

    fileprivate func update(_ snapshot: TunnelTelemetry) {
        telemetry = snapshot
    }

    fileprivate func zeroRates() {
        var updated = telemetry
        updated.uplinkBps = 0
        updated.downlinkBps = 0
        telemetry = updated
    }

    fileprivate func resetAll() {
        telemetry = TunnelTelemetry()
    }
}

/// Isolated log store so 1Hz log streaming only re-renders views actively observing logs
/// (preventing unnecessary SwiftUI redraws across Dashboard, Subscriptions, Settings, and NodeList).
@MainActor
final class TunnelLogStore: ObservableObject {
    @Published private(set) var logs: [TunnelLogItem] = []

    fileprivate func replace(with items: [TunnelLogItem]) {
        logs = items
    }

    fileprivate func clear() {
        logs.removeAll()
    }
}

@MainActor
final class TunnelCommandClient: ObservableObject {
    let telemetryStore = TunnelTelemetryStore()
    let logStore = TunnelLogStore()

    @Published private(set) var isConnected = false
    @Published private(set) var availableModes: [String] = ["rule", "global", "direct"]
    @Published private(set) var activeMode: String = "rule"
    @Published private(set) var selectedGroupTag: String = ""
    @Published private(set) var autoSelectedNodeTag: String = ""
    @Published private(set) var groupItemDelays: [String: Int] = [:]
    @Published private(set) var isRunningURLTest = false
    @Published private(set) var connections: [ActiveConnectionItem] = []
    @Published private(set) var activeConnectionCount: Int = 0
    @Published private(set) var isPowerSavingActive = false

    /// Updated by the app lifecycle / RootTabView to reflect whether the VPN tunnel itself is connected.
    var shouldAutoReconnect = false

    /// Invoked when IPC receives HTTP 401 so the app can resync `ipcSecret` from NE profile / Keychain
    /// and re-apply `LibXraySetup` off `@MainActor`. Returns `true` if credentials were refreshed.
    var onAuthFailure: (@MainActor () async -> Bool)?

    // Convenient aliases matching ARCH_CONTRACT naming
    var selectedOutboundTag: String { selectedGroupTag }
    var groupDelays: [String: Int] { groupItemDelays }

    // Backward-compatible computed getters backed by dedicated sub-stores
    var logs: [TunnelLogItem] { logStore.logs }
    var telemetry: TunnelTelemetry { telemetryStore.telemetry }
    var uplinkBps: Int64 { telemetryStore.uplinkBps }
    var downlinkBps: Int64 { telemetryStore.downlinkBps }
    var uplinkTotal: Int64 { telemetryStore.uplinkTotal }
    var downlinkTotal: Int64 { telemetryStore.downlinkTotal }
    var memoryBytes: Int64 { telemetryStore.memoryBytes }
    var goroutines: Int32 { telemetryStore.goroutines }
    var connectionsIn: Int32 { telemetryStore.connectionsIn }
    var connectionsOut: Int32 { telemetryStore.connectionsOut }
    var uplinkHistory: [Double] { telemetryStore.uplinkHistory }
    var downlinkHistory: [Double] { telemetryStore.downlinkHistory }

    var displayedConnectionCount: Int {
        if connectionObserversCount > 0 && hasConnectionsSnapshot {
            return activeConnectionCount
        }
        return Int(max(0, telemetryStore.telemetry.connectionsOut))
    }

    nonisolated static let maxValidDelayMs = 65_534

    private static let maxReconnectAttempts = 5
    private static let reconnectBackoffSeconds: [Double] = [0.5, 1.0, 2.0, 4.0, 4.0]
    nonisolated private static let handshakeRetryDelaysMs: [UInt64] = [50, 100, 150, 250, 400, 500]
    nonisolated private static let maxConsecutivePollFailures = 3

    nonisolated(unsafe) private var pollTask: Task<Void, Never>?
    nonisolated(unsafe) private var reconnectTask: Task<Void, Never>?
    private var reconnectAttempt = 0
    private var connectionToken: UInt64 = 0

    private var isPausedForBackground = false
    private var lastLogSeq: Int64 = 0
    private var logClearGeneration: UInt64 = 0
    private var isClearingLogs = false
    private var logObserversCount = 0
    private let maxLogCount = 350

    private var connectionObserversCount = 0
    private var hasConnectionsSnapshot = false
    private let maxConnections = 250
    private var lastTelemetryPublishAt: Date = .distantPast
    nonisolated(unsafe) private var powerObservers: [NSObjectProtocol] = []

    // Traffic analytics delta tracking (Section 6.8)
    private let trafficPersistQueue = DispatchQueue(label: "com.xenzvpn.ios.traffic.persist", qos: .utility)
    private var lastPersistedUplinkTotal: Int64 = 0
    private var lastPersistedDownlinkTotal: Int64 = 0
    private var lastPersistedTrafficAt: Date?
    private var hasTrafficBaseline = false

    init() {
        refreshPowerSavingState()
        let center = NotificationCenter.default
        let names: [Notification.Name] = [
            ProcessInfo.thermalStateDidChangeNotification,
            Notification.Name.NSProcessInfoPowerStateDidChange,
        ]
        for name in names {
            let observer = center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.refreshPowerSavingState()
                }
            }
            powerObservers.append(observer)
        }
    }

    deinit {
        pollTask?.cancel()
        reconnectTask?.cancel()
        for observer in powerObservers {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    private func refreshPowerSavingState() {
        let thermal = ProcessInfo.processInfo.thermalState
        isPowerSavingActive = ProcessInfo.processInfo.isLowPowerModeEnabled ||
            thermal == .serious ||
            thermal == .critical
    }

    // MARK: - Low-Level IPC Transport

    nonisolated static func performIPCRequest(
        method: String,
        path: String,
        bodyJSON: String = ""
    ) throws -> Data {
        var err: NSError?
        let data = LibXrayIPCRequest(method, path, bodyJSON, &err)
        if let err {
            throw err
        }
        guard let data, !data.isEmpty else {
            throw NSError(domain: "XenZVPNIPC", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Empty response from tunnel IPC.",
            ])
        }
        return data
    }

    nonisolated private static func isUnauthorizedError(_ error: Error) -> Bool {
        let lower = error.localizedDescription.lowercased()
        return lower.contains("http 401") || lower.contains("unauthorized")
    }

    nonisolated private static func encodeJSONBody(_ dict: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: dict),
              let str = String(data: data, encoding: .utf8)
        else {
            return "{}"
        }
        return str
    }

    private func attemptAuthResync() async -> Bool {
        guard let callback = onAuthFailure else { return false }
        return await callback()
    }

    // MARK: - Lifecycle & Polling Loop

    func connect() {
        isPausedForBackground = false
        reconnectTask?.cancel()
        reconnectTask = nil
        if isConnected || pollTask != nil { return }
        connectionToken &+= 1
        let token = connectionToken

        pollTask = Task.detached(priority: .utility) { [weak self] in
            guard let self else { return }
            let decoder = JSONDecoder()

            // Progressive fast handshake retries while tunnel extension finishes starting its IPC server.
            var initialStatus: IPCStatusResponse?
            var didAttemptHandshakeAuthResync = false
            let maxAttempts = Self.handshakeRetryDelaysMs.count + 1
            for attempt in 0..<maxAttempts {
                if Task.isCancelled { return }
                let stillActive = await MainActor.run { self.connectionToken == token }
                if !stillActive { return }

                do {
                    let data = try Self.performIPCRequest(method: "GET", path: "/v1/status")
                    if let decoded = try? decoder.decode(IPCStatusResponse.self, from: data) {
                        initialStatus = decoded
                        break
                    }
                } catch {
                    if Self.isUnauthorizedError(error) && !didAttemptHandshakeAuthResync {
                        didAttemptHandshakeAuthResync = true
                        let resynced = await self.attemptAuthResync()
                        if resynced,
                           let retryData = try? Self.performIPCRequest(method: "GET", path: "/v1/status"),
                           let decoded = try? decoder.decode(IPCStatusResponse.self, from: retryData)
                        {
                            initialStatus = decoded
                            break
                        }
                    }
                }

                if attempt < Self.handshakeRetryDelaysMs.count {
                    let delayMs = Self.handshakeRetryDelaysMs[attempt]
                    try? await Task.sleep(nanoseconds: delayMs * NSEC_PER_MSEC)
                }
            }

            guard let firstStatus = initialStatus else {
                await MainActor.run {
                    if self.connectionToken == token {
                        self.isConnected = false
                        self.pollTask = nil
                        self.scheduleReconnectIfNeeded()
                    }
                }
                return
            }

            await MainActor.run {
                self.handleConnected(token: token)
                self.applyStatus(firstStatus, token: token, forcePublish: true)
            }

            var consecutiveFailures = 0
            var didAttemptSteadyAuthResync = false

            // Hydrate initial logs ONLY if a log view is actively observing.
            let (observeLogsInitial, initialLogSeq, initialClearGen, clearingInitial) = await MainActor.run {
                (
                    self.connectionToken == token && self.logObserversCount > 0 && !self.isPausedForBackground,
                    self.lastLogSeq,
                    self.logClearGeneration,
                    self.isClearingLogs
                )
            }
            if observeLogsInitial && !clearingInitial,
               let logResult = Self.fetchLogsSync(since: initialLogSeq, decoder: decoder)
            {
                await MainActor.run {
                    self.applyLogs(
                        logResult.items,
                        lastSeq: logResult.lastSeq,
                        generation: initialClearGen,
                        token: token
                    )
                }
            }

            // Hydrate initial connections ONLY if a connections view is actively observing.
            let observeConnsInitial = await MainActor.run {
                self.connectionToken == token && self.connectionObserversCount > 0 && !self.isPausedForBackground
            }
            if observeConnsInitial,
               let connResult = Self.fetchConnectionsSync(decoder: decoder)
            {
                await MainActor.run {
                    self.applyConnections(connResult.items, activeCount: connResult.activeCount, token: token)
                }
            }

            // Steady-state 1s (or 2s under Low Power / Serious Thermal) polling loop.
            while !Task.isCancelled {
                let (stillValid, paused, powerSaving) = await MainActor.run {
                    (self.connectionToken == token, self.isPausedForBackground, self.isPowerSavingActive)
                }
                if !stillValid || paused {
                    break
                }

                let sleepNs: UInt64 = powerSaving ? 2_000_000_000 : 1_000_000_000
                try? await Task.sleep(nanoseconds: sleepNs)
                if Task.isCancelled { break }

                let snapshot = await MainActor.run {
                    (
                        valid: self.connectionToken == token,
                        paused: self.isPausedForBackground,
                        observeLogs: self.logObserversCount > 0 && !self.isClearingLogs,
                        observeConns: self.connectionObserversCount > 0,
                        logSeq: self.lastLogSeq,
                        clearGen: self.logClearGeneration
                    )
                }
                if !snapshot.valid || snapshot.paused {
                    break
                }

                // 1. Poll /v1/status
                do {
                    let statusData = try Self.performIPCRequest(method: "GET", path: "/v1/status")
                    if let statusResp = try? decoder.decode(IPCStatusResponse.self, from: statusData) {
                        consecutiveFailures = 0
                        didAttemptSteadyAuthResync = false
                        await MainActor.run {
                            self.applyStatus(statusResp, token: token, forcePublish: false)
                        }
                    } else {
                        consecutiveFailures += 1
                    }
                } catch {
                    if Self.isUnauthorizedError(error) && !didAttemptSteadyAuthResync {
                        didAttemptSteadyAuthResync = true
                        if await self.attemptAuthResync(),
                           let retryData = try? Self.performIPCRequest(method: "GET", path: "/v1/status"),
                           let statusResp = try? decoder.decode(IPCStatusResponse.self, from: retryData)
                        {
                            consecutiveFailures = 0
                            await MainActor.run {
                                self.applyStatus(statusResp, token: token, forcePublish: false)
                            }
                            continue
                        }
                    }
                    consecutiveFailures += 1
                    if consecutiveFailures >= Self.maxConsecutivePollFailures {
                        await MainActor.run {
                            self.handleDisconnected(token: token)
                        }
                        return
                    }
                    continue
                }

                if Task.isCancelled { break }

                // 2. Poll /v1/logs?since=<seq> ONLY while LogsView is actively observing
                if snapshot.observeLogs,
                   let logResult = Self.fetchLogsSync(since: snapshot.logSeq, decoder: decoder)
                {
                    await MainActor.run {
                        self.applyLogs(
                            logResult.items,
                            lastSeq: logResult.lastSeq,
                            generation: snapshot.clearGen,
                            token: token
                        )
                    }
                }

                if Task.isCancelled { break }

                // 3. Poll /v1/connections ONLY while an active UI view is observing connections
                if snapshot.observeConns,
                   let connResult = Self.fetchConnectionsSync(decoder: decoder)
                {
                    await MainActor.run {
                        self.applyConnections(connResult.items, activeCount: connResult.activeCount, token: token)
                    }
                }
            }

            await MainActor.run {
                if self.connectionToken == token {
                    self.pollTask = nil
                }
            }
        }
    }

    func reconnect() {
        reconnectAttempt = 0
        isPausedForBackground = false
        closeInternal(clearRuntimeState: false)
        connect()
    }

    func disconnect() {
        isPausedForBackground = false
        reconnectAttempt = 0
        flushTrafficDelta(force: true)
        closeInternal(clearRuntimeState: true)
    }

    func setPaused(_ paused: Bool) {
        if paused {
            pauseForBackground()
        } else {
            resumeFromBackground(vpnConnected: shouldAutoReconnect)
        }
    }

    func pauseForBackground() {
        isPausedForBackground = true
        reconnectTask?.cancel()
        reconnectTask = nil
        reconnectAttempt = 0
        flushTrafficDelta(force: true)
        guard isConnected || pollTask != nil else { return }
        closeInternal(clearRuntimeState: false)
    }

    func resumeFromBackground(vpnConnected: Bool) {
        shouldAutoReconnect = vpnConnected
        guard vpnConnected else {
            isPausedForBackground = false
            return
        }
        isPausedForBackground = false
        reconnectAttempt = 0
        if !isConnected && pollTask == nil {
            connect()
        } else if isConnected {
            if logObserversCount > 0 {
                triggerImmediateLogsRefresh()
            }
            if connectionObserversCount > 0 {
                triggerImmediateConnectionsRefresh()
            }
        }
    }

    private func closeInternal(clearRuntimeState: Bool) {
        connectionToken &+= 1
        pollTask?.cancel()
        pollTask = nil
        reconnectTask?.cancel()
        reconnectTask = nil
        isConnected = false
        hasConnectionsSnapshot = false
        if clearRuntimeState {
            telemetryStore.resetAll()
            lastLogSeq = 0
            logClearGeneration &+= 1
            isClearingLogs = false
            autoSelectedNodeTag = ""
            selectedGroupTag = ""
            groupItemDelays.removeAll()
            lastTelemetryPublishAt = .distantPast
            isRunningURLTest = false
            connections.removeAll()
            activeConnectionCount = 0
            hasTrafficBaseline = false
            lastPersistedUplinkTotal = 0
            lastPersistedDownlinkTotal = 0
            lastPersistedTrafficAt = nil
        } else {
            telemetryStore.zeroRates()
        }
    }

    private func scheduleReconnectIfNeeded() {
        guard shouldAutoReconnect,
              !isPausedForBackground,
              !isConnected,
              pollTask == nil,
              reconnectTask == nil,
              reconnectAttempt < Self.maxReconnectAttempts
        else {
            return
        }
        let delaySeconds = Self.reconnectBackoffSeconds[min(reconnectAttempt, Self.reconnectBackoffSeconds.count - 1)]
        reconnectAttempt += 1
        let delayNs = UInt64(delaySeconds * Double(NSEC_PER_SEC))
        reconnectTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: delayNs)
            guard let self, !Task.isCancelled else { return }
            self.reconnectTask = nil
            guard self.shouldAutoReconnect, !self.isPausedForBackground, !self.isConnected else { return }
            self.connect()
        }
    }

    // MARK: - Sync Helpers (Detached Thread)

    nonisolated private static func fetchLogsSync(
        since seq: Int64,
        decoder: JSONDecoder
    ) -> (items: [TunnelLogItem], lastSeq: Int64)? {
        guard let data = try? performIPCRequest(method: "GET", path: "/v1/logs?since=\(max(0, seq))"),
              let resp = try? decoder.decode(IPCLogsResponse.self, from: data)
        else {
            return nil
        }
        let entries = resp.entries ?? []
        var items: [TunnelLogItem] = []
        items.reserveCapacity(entries.count)
        var maxSeq = resp.lastSeq ?? seq
        for entry in entries {
            let entrySeq = entry.seq ?? 0
            if entrySeq > maxSeq {
                maxSeq = entrySeq
            }
            let cleaned = XrayConfigGenerator.stripANSICodes(entry.message ?? "")
            let date: Date
            if let tsMs = entry.timestampMs, tsMs > 0 {
                date = Date(timeIntervalSince1970: Double(tsMs) / 1000.0)
            } else {
                date = Date()
            }
            items.append(TunnelLogItem(
                seq: entrySeq,
                level: entry.level ?? 4,
                message: cleaned,
                timestamp: date
            ))
        }
        // Handle tunnel restart where server sequence resets below our cursor.
        if let serverLastSeq = resp.lastSeq, serverLastSeq < seq {
            maxSeq = serverLastSeq
        }
        return (items, maxSeq)
    }

    nonisolated private static func fetchConnectionsSync(
        decoder: JSONDecoder
    ) -> (items: [ActiveConnectionItem], activeCount: Int)? {
        guard let data = try? performIPCRequest(method: "GET", path: "/v1/connections"),
              let resp = try? decoder.decode(IPCConnectionsResponse.self, from: data)
        else {
            return nil
        }
        let rawItems = (resp.connections ?? []).map { $0.toItem() }
        let sorted = rawItems.sorted { lhs, rhs in
            if lhs.isActive != rhs.isActive {
                return lhs.isActive && !rhs.isActive
            }
            return lhs.createdAtMs > rhs.createdAtMs
        }
        let computedActive = resp.activeCount ?? sorted.reduce(0) { $0 + ($1.isActive ? 1 : 0) }
        return (sorted, computedActive)
    }

    // MARK: - Commands

    /// Generation-fenced log clear: keeps `lastLogSeq` at its monotonic high-water mark
    /// and awaits `POST /v1/logs/clear` so concurrent polls cannot re-fetch cleared entries.
    func clearLogs() {
        logClearGeneration &+= 1
        let gen = logClearGeneration
        isClearingLogs = true
        logStore.clear()

        Task { @MainActor [weak self] in
            await Task.detached(priority: .userInitiated) {
                _ = try? Self.performIPCRequest(method: "POST", path: "/v1/logs/clear", bodyJSON: "{}")
            }.value
            guard let self, self.logClearGeneration == gen else { return }
            self.isClearingLogs = false
        }
    }

    /// Fetches live DNS query telemetry from `GET /v1/dns-queries?since=<seq>` (Section 6.3).
    func fetchDNSQueries(since seq: Int64 = 0) async -> (queries: [DNSQueryRecord], lastSeq: Int64) {
        let clampedSeq = max(0, seq)
        return await Task.detached(priority: .utility) {
            let decoder = JSONDecoder()
            guard let data = try? Self.performIPCRequest(method: "GET", path: "/v1/dns-queries?since=\(clampedSeq)"),
                  let resp = try? decoder.decode(IPCDNSQueriesResponse.self, from: data)
            else {
                return ([], clampedSeq)
            }
            let records = resp.queries ?? []
            var maxSeq = resp.lastSeq ?? clampedSeq
            for item in records where item.seq > maxSeq {
                maxSeq = item.seq
            }
            if let serverLast = resp.lastSeq, serverLast < clampedSeq {
                maxSeq = serverLast
            }
            return (records, maxSeq)
        }.value
    }

    /// Clears the Go bridge's DNS query ring buffer via `POST /v1/dns-queries/clear`.
    @discardableResult
    func clearDNSQueries() async -> Bool {
        await Task.detached(priority: .userInitiated) {
            (try? Self.performIPCRequest(method: "POST", path: "/v1/dns-queries/clear", bodyJSON: "{}")) != nil
        }.value
    }

    func setRoutingMode(_ mode: RoutingMode) {
        activeMode = mode.rawValue
        let body = Self.encodeJSONBody(["mode": mode.rawValue])
        Task.detached(priority: .userInitiated) { [weak self] in
            if let data = try? Self.performIPCRequest(method: "POST", path: "/v1/mode", bodyJSON: body),
               let resp = try? JSONDecoder().decode(IPCModeResponse.self, from: data),
               let confirmed = resp.activeMode, !confirmed.isEmpty
            {
                await MainActor.run { [weak self] in
                    self?.activeMode = confirmed
                }
            }
        }
    }

    /// Backward-compatible alias used by DashboardView.
    func setClashMode(_ mode: RoutingMode) {
        setRoutingMode(mode)
    }

    @discardableResult
    func selectOutbound(groupTag: String = "proxy", outboundTag: String) async -> Bool {
        let body = Self.encodeJSONBody(["tag": outboundTag])
        let selected: String? = await Task.detached(priority: .userInitiated) {
            guard let data = try? Self.performIPCRequest(method: "POST", path: "/v1/select", bodyJSON: body),
                  let resp = try? JSONDecoder().decode(IPCSelectResponse.self, from: data),
                  resp.ok != false
            else {
                return nil
            }
            return resp.selectedTag?.isEmpty == false ? resp.selectedTag : outboundTag
        }.value

        if let selected {
            if groupTag == "proxy" {
                selectedGroupTag = selected
            }
            return true
        }
        return false
    }

    @discardableResult
    func runURLTest(
        groupTag _: String = "auto",
        url: String? = nil,
        timeoutMs: Int = 5000,
        tags: [String]? = nil
    ) async -> [String: Int] {
        guard isConnected else { return groupItemDelays }
        isRunningURLTest = true
        defer { isRunningURLTest = false }

        var payload: [String: Any] = [
            "timeoutMs": max(1000, min(15_000, timeoutMs)),
        ]
        if let url, !url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            payload["url"] = XrayConfigGenerator.validatedHTTPURL(url)
        }
        if let tags, !tags.isEmpty {
            payload["tags"] = tags
        }
        let body = Self.encodeJSONBody(payload)

        let measured: [String: Int]? = await Task.detached(priority: .userInitiated) {
            guard let data = try? Self.performIPCRequest(method: "POST", path: "/v1/urltest", bodyJSON: body),
                  let resp = try? JSONDecoder().decode(IPCURLTestResponse.self, from: data)
            else {
                return nil
            }
            return resp.delays
        }.value

        if let measured, !measured.isEmpty {
            var updated = groupItemDelays
            for (tag, ms) in measured {
                if ms > 0 && ms <= Self.maxValidDelayMs {
                    updated[tag] = ms
                } else {
                    updated[tag] = -1
                }
            }
            groupItemDelays = updated
        }
        return groupItemDelays
    }

    func closeConnection(id: String) {
        let body = Self.encodeJSONBody(["id": id])
        Task.detached(priority: .userInitiated) { [weak self] in
            _ = try? Self.performIPCRequest(method: "POST", path: "/v1/connections/close", bodyJSON: body)
            await MainActor.run { [weak self] in
                self?.triggerImmediateConnectionsRefresh()
            }
        }
    }

    func closeAllConnections() {
        Task.detached(priority: .userInitiated) { [weak self] in
            _ = try? Self.performIPCRequest(method: "POST", path: "/v1/connections/close-all", bodyJSON: "{}")
            await MainActor.run { [weak self] in
                self?.triggerImmediateConnectionsRefresh()
            }
        }
    }

    func runTunnelSTUN(server: String, outboundTag: String = "proxy") async -> String? {
        let body = Self.encodeJSONBody([
            "server": server,
            "outboundTag": outboundTag,
        ])
        return await Task.detached(priority: .userInitiated) {
            var err: NSError?
            guard let data = LibXrayIPCRequest("POST", "/v1/stun", body, &err),
                  err == nil,
                  !data.isEmpty,
                  let text = String(data: data, encoding: .utf8)
            else {
                return nil
            }
            return text
        }.value
    }

    // MARK: - On-Demand Log Observing

    func beginObservingLogs() {
        logObserversCount += 1
        if logObserversCount == 1 && isConnected && !isPausedForBackground && !isClearingLogs {
            triggerImmediateLogsRefresh()
        }
    }

    func endObservingLogs() {
        logObserversCount = max(0, logObserversCount - 1)
    }

    /// Aliases matching `#67` contract naming.
    func beginLogsObserving() {
        beginObservingLogs()
    }

    func endLogsObserving() {
        endObservingLogs()
    }

    private func triggerImmediateLogsRefresh() {
        guard logObserversCount > 0, isConnected, !isPausedForBackground, !isClearingLogs else { return }
        let token = connectionToken
        let seq = lastLogSeq
        let clearGen = logClearGeneration
        Task.detached(priority: .utility) { [weak self] in
            let decoder = JSONDecoder()
            guard let result = Self.fetchLogsSync(since: seq, decoder: decoder) else { return }
            await MainActor.run { [weak self] in
                self?.applyLogs(result.items, lastSeq: result.lastSeq, generation: clearGen, token: token)
            }
        }
    }

    // MARK: - On-Demand Connection Observing

    func beginConnectionsObserving() {
        connectionObserversCount += 1
        if connectionObserversCount == 1 && isConnected && !isPausedForBackground {
            triggerImmediateConnectionsRefresh()
        }
    }

    func endConnectionsObserving() {
        connectionObserversCount = max(0, connectionObserversCount - 1)
        if connectionObserversCount == 0 {
            hasConnectionsSnapshot = false
            connections.removeAll()
            activeConnectionCount = 0
        }
    }

    /// Aliases matching ARCH_CONTRACT naming.
    func beginObservingConnections() {
        beginConnectionsObserving()
    }

    func endObservingConnections() {
        endConnectionsObserving()
    }

    private func triggerImmediateConnectionsRefresh() {
        guard connectionObserversCount > 0, isConnected, !isPausedForBackground else { return }
        let token = connectionToken
        Task.detached(priority: .utility) { [weak self] in
            let decoder = JSONDecoder()
            guard let result = Self.fetchConnectionsSync(decoder: decoder) else { return }
            await MainActor.run { [weak self] in
                self?.applyConnections(result.items, activeCount: result.activeCount, token: token)
            }
        }
    }

    // MARK: - Traffic Analytics Persistence (Section 6.8)

    private func trackTrafficSample(uplinkTotal: Int64, downlinkTotal: Int64, now: Date) {
        let safeUp = max(0, uplinkTotal)
        let safeDown = max(0, downlinkTotal)
        if !hasTrafficBaseline {
            hasTrafficBaseline = true
            lastPersistedUplinkTotal = safeUp
            lastPersistedDownlinkTotal = safeDown
            lastPersistedTrafficAt = now
            return
        }
        let elapsed = now.timeIntervalSince(lastPersistedTrafficAt ?? now)
        if elapsed >= 15.0 {
            flushTrafficDelta(currentUplink: safeUp, currentDownlink: safeDown, now: now, force: false)
        }
    }

    private func flushTrafficDelta(force: Bool) {
        let current = telemetryStore.telemetry
        flushTrafficDelta(
            currentUplink: max(0, current.uplinkTotal),
            currentDownlink: max(0, current.downlinkTotal),
            now: Date(),
            force: force
        )
    }

    private func flushTrafficDelta(
        currentUplink: Int64,
        currentDownlink: Int64,
        now: Date,
        force: Bool
    ) {
        guard hasTrafficBaseline else { return }
        let upDelta: Int64 = currentUplink >= lastPersistedUplinkTotal
            ? (currentUplink - lastPersistedUplinkTotal)
            : currentUplink
        let downDelta: Int64 = currentDownlink >= lastPersistedDownlinkTotal
            ? (currentDownlink - lastPersistedDownlinkTotal)
            : currentDownlink

        let rawSeconds = Int(now.timeIntervalSince(lastPersistedTrafficAt ?? now).rounded())
        let sessionSecondsDelta = max(0, min(86_400, rawSeconds))

        guard force || upDelta > 0 || downDelta > 0 || sessionSecondsDelta >= 15 else { return }
        guard upDelta > 0 || downDelta > 0 || sessionSecondsDelta > 0 else { return }

        lastPersistedUplinkTotal = currentUplink
        lastPersistedDownlinkTotal = currentDownlink
        lastPersistedTrafficAt = now

        let store = SharedContainerStore.shared
        trafficPersistQueue.async {
            store.recordTrafficDelta(
                uplinkDelta: upDelta,
                downlinkDelta: downDelta,
                sessionSecondsDelta: sessionSecondsDelta,
                date: now
            )
        }
    }

    // MARK: - MainActor State Application

    private func isCurrent(token: UInt64) -> Bool {
        connectionToken == token
    }

    private func handleConnected(token: UInt64) {
        guard isCurrent(token: token) else { return }
        isConnected = true
        reconnectAttempt = 0
        reconnectTask?.cancel()
        reconnectTask = nil
    }

    private func handleDisconnected(token: UInt64) {
        guard isCurrent(token: token) else { return }
        flushTrafficDelta(force: true)
        isConnected = false
        pollTask = nil
        hasConnectionsSnapshot = false
        telemetryStore.zeroRates()
        scheduleReconnectIfNeeded()
    }

    private func applyStatus(_ status: IPCStatusResponse, token: UInt64, forcePublish: Bool) {
        guard isCurrent(token: token) else { return }

        if let mode = status.activeMode, !mode.isEmpty, activeMode != mode {
            activeMode = mode
        }
        if let selected = status.selectedTag, !selected.isEmpty, selectedGroupTag != selected {
            selectedGroupTag = selected
        }
        if let autoSelected = status.autoSelectedTag, !autoSelected.isEmpty, autoSelectedNodeTag != autoSelected {
            autoSelectedNodeTag = autoSelected
        }
        if let delays = status.groupDelays, !delays.isEmpty {
            var merged = groupItemDelays
            var changed = false
            for (tag, ms) in delays {
                let normalized = (ms > 0 && ms <= Self.maxValidDelayMs) ? ms : -1
                if merged[tag] != normalized {
                    merged[tag] = normalized
                    changed = true
                }
            }
            if changed {
                groupItemDelays = merged
            }
        }

        let now = Date()
        let upTotal = max(0, status.uplinkTotal ?? 0)
        let downTotal = max(0, status.downlinkTotal ?? 0)
        trackTrafficSample(uplinkTotal: upTotal, downlinkTotal: downTotal, now: now)

        let currentTelemetry = telemetryStore.telemetry
        let connOut = status.connectionsOut ?? 0
        if !forcePublish && isPowerSavingActive && lastTelemetryPublishAt != .distantPast &&
            now.timeIntervalSince(lastTelemetryPublishAt) < 2.0
        {
            let connEdge = (currentTelemetry.connectionsOut == 0) != (connOut == 0)
            if !connEdge {
                return
            }
        }
        lastTelemetryPublishAt = now

        let upBps = max(0, status.uplinkBps ?? 0)
        let downBps = max(0, status.downlinkBps ?? 0)
        var snapshot = currentTelemetry
        snapshot.memoryBytes = max(0, status.memoryBytes ?? 0)
        snapshot.goroutines = max(0, status.goroutines ?? 0)
        snapshot.connectionsIn = max(0, status.connectionsIn ?? 0)
        snapshot.connectionsOut = max(0, connOut)
        snapshot.uplinkBps = upBps
        snapshot.downlinkBps = downBps
        snapshot.uplinkTotal = upTotal
        snapshot.downlinkTotal = downTotal
        snapshot.uplinkHistory.removeFirst()
        snapshot.uplinkHistory.append(Double(upBps))
        snapshot.downlinkHistory.removeFirst()
        snapshot.downlinkHistory.append(Double(downBps))
        telemetryStore.update(snapshot)
    }

    private func applyLogs(_ entries: [TunnelLogItem], lastSeq: Int64, generation: UInt64, token: UInt64) {
        guard isCurrent(token: token), generation == logClearGeneration, !isClearingLogs else { return }
        if lastSeq < lastLogSeq {
            // Log buffer reset on server (e.g., tunnel restarted)
            logStore.clear()
        }
        lastLogSeq = lastSeq
        guard !entries.isEmpty else { return }

        var buffer = logStore.logs
        buffer.append(contentsOf: entries)
        if buffer.count > maxLogCount {
            buffer.removeFirst(buffer.count - maxLogCount)
        }
        logStore.replace(with: buffer)
    }

    private func applyConnections(_ items: [ActiveConnectionItem], activeCount: Int, token: UInt64) {
        guard isCurrent(token: token), connectionObserversCount > 0 else { return }
        hasConnectionsSnapshot = true
        let capped = items.count > maxConnections ? Array(items.prefix(maxConnections)) : items
        connections = capped
        activeConnectionCount = max(0, activeCount)
    }
}
