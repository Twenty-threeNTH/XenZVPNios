import Foundation
import Libbox
import XenZCore

struct TunnelLogItem: Identifiable, Hashable {
    let id = UUID()
    let level: Int32
    let message: String
    let timestamp = Date()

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

struct TunnelTelemetry: Equatable {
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

private enum ParsedConnectionEvent: Sendable {
    case added(ActiveConnectionItem)
    case updated(id: String, uplinkDelta: Int64, downlinkDelta: Int64)
    case closed(id: String, closedAtMs: Int64, item: ActiveConnectionItem?)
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

@MainActor
final class TunnelCommandClient: ObservableObject {
    let telemetryStore = TunnelTelemetryStore()

    @Published private(set) var isConnected = false
    @Published private(set) var logs: [TunnelLogItem] = []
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

    // Backward-compatible computed getters backed by telemetryStore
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

    private static let maxReconnectAttempts = 5
    private static let reconnectBackoffSeconds: [Double] = [0.5, 1.0, 2.0, 4.0, 4.0]
    private static let maxConnectionsReconnectAttempts = 3

    private var client: LibboxCommandClient?
    private var connectTask: Task<Void, Never>?
    private var reconnectTask: Task<Void, Never>?
    private var reconnectAttempt = 0
    private var connectionToken: UInt64 = 0

    private var connectionsClient: LibboxCommandClient?
    private var connectionsConnectTask: Task<Void, Never>?
    private var connectionsReconnectTask: Task<Void, Never>?
    private var connectionsReconnectAttempt = 0
    private var connectionsToken: UInt64 = 0
    private var hasConnectionsSnapshot = false

    private var pendingLogs: [TunnelLogItem] = []
    private var logFlushTask: Task<Void, Never>?
    private var isPausedForBackground = false
    private let maxLogCount = 350
    nonisolated static let maxValidDelayMs = 65_534
    private var connectionMap: [String: ActiveConnectionItem] = [:]
    private var connectionObserversCount = 0
    private let maxConnections = 250
    private var latestURLTestTime: Int64 = 0
    private var lastURLTestUpdateSeq: UInt64 = 0
    private var lastTelemetryPublishAt: Date = .distantPast
    private var powerObservers: [NSObjectProtocol] = []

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

    private struct UncheckedClientBox: @unchecked Sendable {
        let client: LibboxCommandClient
    }

    func connect() {
        isPausedForBackground = false
        reconnectTask?.cancel()
        reconnectTask = nil
        if isConnected || connectTask != nil { return }
        connectionToken &+= 1
        let token = connectionToken

        connectTask = Task.detached { [weak self] in
            guard let self else { return }
            let options = LibboxCommandClientOptions()
            options.addCommand(LibboxCommandStatus)
            options.addCommand(LibboxCommandLog)
            options.addCommand(LibboxCommandClashMode)
            options.addCommand(LibboxCommandGroup)
            options.statusInterval = Int64(NSEC_PER_SEC)

            let maxAttempts = 6
            for attempt in 1...maxAttempts {
                if Task.isCancelled { break }
                let stillActive = await MainActor.run { self.connectionToken == token }
                if !stillActive { break }

                let handler = ClientHandler(owner: self, token: token, role: .primary)
                guard let newClient = LibboxNewCommandClient(handler, options) else {
                    break
                }

                do {
                    try newClient.connect()
                    let boxed = UncheckedClientBox(client: newClient)
                    await MainActor.run {
                        if self.connectionToken == token {
                            self.client = boxed.client
                            self.connectTask = nil
                        } else {
                            try? boxed.client.disconnect()
                        }
                    }
                    return
                } catch {
                    try? newClient.disconnect()
                    if attempt < maxAttempts {
                        try? await Task.sleep(nanoseconds: 450 * NSEC_PER_MSEC)
                    }
                }
            }

            await MainActor.run {
                if self.connectionToken == token {
                    self.isConnected = false
                    self.connectTask = nil
                    self.scheduleReconnectIfNeeded()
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
        closeInternal(clearRuntimeState: true)
    }

    func pauseForBackground() {
        isPausedForBackground = true
        reconnectTask?.cancel()
        reconnectTask = nil
        reconnectAttempt = 0
        guard isConnected || connectTask != nil || connectionsClient != nil || connectionsConnectTask != nil else { return }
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
        if !isConnected && connectTask == nil {
            connect()
        } else if isConnected {
            startConnectionsStreamIfNeeded()
        }
    }

    private func closeInternal(clearRuntimeState: Bool) {
        connectionToken &+= 1
        connectTask?.cancel()
        connectTask = nil
        reconnectTask?.cancel()
        reconnectTask = nil
        logFlushTask?.cancel()
        logFlushTask = nil
        pendingLogs.removeAll()
        try? client?.disconnect()
        client = nil
        isConnected = false
        stopConnectionsStream(clearData: clearRuntimeState)
        if clearRuntimeState {
            telemetryStore.resetAll()
            autoSelectedNodeTag = ""
            selectedGroupTag = ""
            groupItemDelays.removeAll()
            latestURLTestTime = 0
            lastURLTestUpdateSeq = 0
            lastTelemetryPublishAt = .distantPast
            isRunningURLTest = false
        } else {
            telemetryStore.zeroRates()
        }
    }

    private func scheduleReconnectIfNeeded() {
        guard shouldAutoReconnect,
              !isPausedForBackground,
              !isConnected,
              connectTask == nil,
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

    // MARK: - On-Demand Secondary Connections Client

    private func startConnectionsStreamIfNeeded() {
        guard connectionObserversCount > 0,
              isConnected,
              !isPausedForBackground,
              connectionsClient == nil,
              connectionsConnectTask == nil
        else {
            return
        }
        connectionsReconnectTask?.cancel()
        connectionsReconnectTask = nil
        connectionsToken &+= 1
        let token = connectionsToken

        connectionsConnectTask = Task.detached { [weak self] in
            guard let self else { return }
            let options = LibboxCommandClientOptions()
            options.addCommand(LibboxCommandConnections)
            options.statusInterval = Int64(NSEC_PER_SEC)

            let maxAttempts = 3
            for attempt in 1...maxAttempts {
                if Task.isCancelled { break }
                let stillEligible = await MainActor.run {
                    self.connectionsToken == token &&
                        self.connectionObserversCount > 0 &&
                        self.isConnected &&
                        !self.isPausedForBackground
                }
                if !stillEligible { break }

                let handler = ClientHandler(owner: self, token: token, role: .connections)
                guard let newClient = LibboxNewCommandClient(handler, options) else {
                    break
                }

                do {
                    try newClient.connect()
                    let boxed = UncheckedClientBox(client: newClient)
                    await MainActor.run {
                        if self.connectionsToken == token &&
                            self.connectionObserversCount > 0 &&
                            self.isConnected &&
                            !self.isPausedForBackground
                        {
                            self.connectionsClient = boxed.client
                            self.connectionsConnectTask = nil
                        } else {
                            try? boxed.client.disconnect()
                        }
                    }
                    return
                } catch {
                    try? newClient.disconnect()
                    if attempt < maxAttempts {
                        try? await Task.sleep(nanoseconds: 350 * NSEC_PER_MSEC)
                    }
                }
            }

            await MainActor.run {
                if self.connectionsToken == token {
                    self.connectionsConnectTask = nil
                    self.scheduleConnectionsReconnectIfNeeded()
                }
            }
        }
    }

    private func stopConnectionsStream(clearData: Bool) {
        connectionsToken &+= 1
        connectionsConnectTask?.cancel()
        connectionsConnectTask = nil
        connectionsReconnectTask?.cancel()
        connectionsReconnectTask = nil
        connectionsReconnectAttempt = 0
        try? connectionsClient?.disconnect()
        connectionsClient = nil
        hasConnectionsSnapshot = false
        if clearData {
            connectionMap.removeAll()
            connections.removeAll()
            activeConnectionCount = 0
        }
    }

    private func scheduleConnectionsReconnectIfNeeded() {
        guard connectionObserversCount > 0,
              isConnected,
              !isPausedForBackground,
              connectionsClient == nil,
              connectionsConnectTask == nil,
              connectionsReconnectTask == nil,
              connectionsReconnectAttempt < Self.maxConnectionsReconnectAttempts
        else {
            return
        }
        let delaySeconds = Self.reconnectBackoffSeconds[min(connectionsReconnectAttempt, Self.reconnectBackoffSeconds.count - 1)]
        connectionsReconnectAttempt += 1
        let delayNs = UInt64(delaySeconds * Double(NSEC_PER_SEC))
        connectionsReconnectTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: delayNs)
            guard let self, !Task.isCancelled else { return }
            self.connectionsReconnectTask = nil
            self.startConnectionsStreamIfNeeded()
        }
    }

    private func handleConnectionsConnected(token: UInt64) {
        guard connectionsToken == token else { return }
        connectionsReconnectAttempt = 0
        connectionsReconnectTask?.cancel()
        connectionsReconnectTask = nil
    }

    private func handleConnectionsDisconnected(token: UInt64) {
        guard connectionsToken == token else { return }
        connectionsClient = nil
        hasConnectionsSnapshot = false
        scheduleConnectionsReconnectIfNeeded()
    }

    func clearLogs() {
        logFlushTask?.cancel()
        logFlushTask = nil
        pendingLogs.removeAll()
        logs.removeAll()
        Task.detached {
            guard let standalone = LibboxNewStandaloneCommandClient() else { return }
            try? standalone.clearLogs()
            try? standalone.disconnect()
        }
    }

    func setClashMode(_ mode: RoutingMode) {
        activeMode = mode.rawValue
        Task.detached {
            guard let standalone = LibboxNewStandaloneCommandClient() else { return }
            try? standalone.setClashMode(mode.rawValue)
            try? standalone.disconnect()
        }
    }

    @discardableResult
    func selectOutbound(groupTag: String = "proxy", outboundTag: String) async -> Bool {
        let ok = await Task.detached(priority: .userInitiated) {
            guard let standalone = LibboxNewStandaloneCommandClient() else { return false }
            defer { try? standalone.disconnect() }
            do {
                try standalone.selectOutbound(groupTag, outboundTag: outboundTag)
                return true
            } catch {
                return false
            }
        }.value
        if ok, groupTag == "proxy" {
            selectedGroupTag = outboundTag
        }
        return ok
    }

    @discardableResult
    func runURLTest(groupTag: String = "auto") async -> [String: Int] {
        guard isConnected else { return groupItemDelays }
        isRunningURLTest = true
        defer { isRunningURLTest = false }

        let baselineSeq = lastURLTestUpdateSeq
        let baselineTime = latestURLTestTime
        let testSucceeded = await Task.detached(priority: .userInitiated) {
            guard let standalone = LibboxNewStandaloneCommandClient() else { return false }
            defer { try? standalone.disconnect() }
            do {
                try standalone.urlTest(groupTag)
                return true
            } catch {
                return false
            }
        }.value

        if testSucceeded {
            // Wait up to 8s (40 x 200ms) for the group stream to push updated delay measurements (including 0ms failures).
            for _ in 0..<40 {
                if latestURLTestTime > baselineTime || lastURLTestUpdateSeq != baselineSeq {
                    break
                }
                try? await Task.sleep(nanoseconds: 200 * NSEC_PER_MSEC)
            }
        }
        return groupItemDelays
    }

    func closeConnection(id: String) {
        Task.detached {
            guard let standalone = LibboxNewStandaloneCommandClient() else { return }
            defer { try? standalone.disconnect() }
            try? standalone.closeConnection(id)
        }
    }

    func closeAllConnections() {
        Task.detached {
            guard let standalone = LibboxNewStandaloneCommandClient() else { return }
            defer { try? standalone.disconnect() }
            try? standalone.closeConnections()
        }
    }

    private func isCurrent(token: UInt64) -> Bool {
        connectionToken == token
    }

    private func handleConnected(token: UInt64) {
        guard isCurrent(token: token) else { return }
        isConnected = true
        reconnectAttempt = 0
        reconnectTask?.cancel()
        reconnectTask = nil
        startConnectionsStreamIfNeeded()
    }

    private func handleDisconnected(token: UInt64) {
        guard isCurrent(token: token) else { return }
        isConnected = false
        client = nil
        stopConnectionsStream(clearData: false)
        telemetryStore.zeroRates()
        scheduleReconnectIfNeeded()
    }

    private func appendLogs(_ entries: [TunnelLogItem], token: UInt64) {
        guard isCurrent(token: token), !entries.isEmpty else { return }
        pendingLogs.append(contentsOf: entries)
        if logs.isEmpty {
            // Paint initial backlog immediately on connect
            flushPendingLogs(token: token)
            return
        }
        guard logFlushTask == nil else { return }
        logFlushTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 250 * NSEC_PER_MSEC)
            self?.flushPendingLogs(token: token)
        }
    }

    private func flushPendingLogs(token: UInt64) {
        logFlushTask = nil
        guard isCurrent(token: token), !pendingLogs.isEmpty else {
            pendingLogs.removeAll()
            return
        }
        var buffer = logs
        buffer.append(contentsOf: pendingLogs)
        pendingLogs.removeAll()
        if buffer.count > maxLogCount {
            buffer.removeFirst(buffer.count - maxLogCount)
        }
        logs = buffer
    }

    private func clearLogsLocal(token: UInt64) {
        guard isCurrent(token: token) else { return }
        logFlushTask?.cancel()
        logFlushTask = nil
        pendingLogs.removeAll()
        logs.removeAll()
    }

    private func updateStatus(
        uplink: Int64,
        downlink: Int64,
        uplinkTotal: Int64,
        downlinkTotal: Int64,
        memory: Int64,
        goroutines: Int32,
        connIn: Int32,
        connOut: Int32,
        trafficAvailable: Bool,
        token: UInt64
    ) {
        guard isCurrent(token: token) else { return }
        let now = Date()
        let currentTelemetry = telemetryStore.telemetry
        if isPowerSavingActive && lastTelemetryPublishAt != .distantPast && now.timeIntervalSince(lastTelemetryPublishAt) < 2.0 {
            let connEdge = (currentTelemetry.connectionsOut == 0) != (connOut == 0)
            if !connEdge {
                return
            }
        }
        lastTelemetryPublishAt = now

        var snapshot = currentTelemetry
        snapshot.memoryBytes = memory
        snapshot.goroutines = goroutines
        snapshot.connectionsIn = connIn
        snapshot.connectionsOut = connOut
        if trafficAvailable {
            snapshot.uplinkBps = uplink
            snapshot.downlinkBps = downlink
            snapshot.uplinkTotal = uplinkTotal
            snapshot.downlinkTotal = downlinkTotal
            snapshot.uplinkHistory.removeFirst()
            snapshot.uplinkHistory.append(Double(uplink))
            snapshot.downlinkHistory.removeFirst()
            snapshot.downlinkHistory.append(Double(downlink))
        }
        telemetryStore.update(snapshot)
    }

    private func updateClashModes(list: [String], current: String, token: UInt64) {
        guard isCurrent(token: token) else { return }
        if !list.isEmpty {
            availableModes = list
        }
        activeMode = current
    }

    private func updateClashMode(_ current: String, token: UInt64) {
        guard isCurrent(token: token) else { return }
        activeMode = current
    }

    private func updateGroups(
        proxySelected: String,
        autoSelected: String,
        hasAutoGroup: Bool,
        autoDelays: [String: Int],
        proxyDelays: [String: Int],
        maxURLTestTime: Int64,
        token: UInt64
    ) {
        guard isCurrent(token: token) else { return }
        if !proxySelected.isEmpty && selectedGroupTag != proxySelected {
            selectedGroupTag = proxySelected
        }
        if !autoSelected.isEmpty && autoSelectedNodeTag != autoSelected {
            autoSelectedNodeTag = autoSelected
        }
        if hasAutoGroup {
            let delaysChanged = autoDelays != groupItemDelays
            if delaysChanged {
                groupItemDelays = autoDelays
            }
            if maxURLTestTime > latestURLTestTime || delaysChanged {
                if maxURLTestTime > latestURLTestTime {
                    latestURLTestTime = maxURLTestTime
                }
                lastURLTestUpdateSeq &+= 1
            }
        } else if !proxyDelays.isEmpty {
            var merged = groupItemDelays
            for (k, v) in proxyDelays where v > 0 {
                merged[k] = v
            }
            if merged != groupItemDelays {
                groupItemDelays = merged
            }
            if maxURLTestTime > latestURLTestTime {
                latestURLTestTime = maxURLTestTime
                lastURLTestUpdateSeq &+= 1
            }
        }
    }

    func beginConnectionsObserving() {
        connectionObserversCount += 1
        if connectionObserversCount == 1 {
            publishConnectionsSnapshot()
            startConnectionsStreamIfNeeded()
        }
    }

    func endConnectionsObserving() {
        connectionObserversCount = max(0, connectionObserversCount - 1)
        if connectionObserversCount == 0 {
            stopConnectionsStream(clearData: true)
        }
    }

    private func publishConnectionsSnapshot() {
        var sorted = Array(connectionMap.values).sorted { $0.createdAtMs > $1.createdAtMs }
        if sorted.count > maxConnections {
            for item in sorted[maxConnections...] {
                connectionMap.removeValue(forKey: item.id)
            }
            sorted = Array(sorted.prefix(maxConnections))
        }
        connections = sorted
    }

    private func applyConnectionEvents(reset: Bool, events: [ParsedConnectionEvent], token: UInt64) {
        guard connectionsToken == token, connectionObserversCount > 0 else { return }
        hasConnectionsSnapshot = true
        if reset {
            connectionMap.removeAll()
        }

        var mutated = reset
        for event in events {
            switch event {
            case .added(let item):
                connectionMap[item.id] = item
                mutated = true
            case .updated(let id, let upDelta, let downDelta):
                if var existing = connectionMap[id] {
                    existing.uplinkBps = upDelta
                    existing.downlinkBps = downDelta
                    existing.uplinkTotal += upDelta
                    existing.downlinkTotal += downDelta
                    connectionMap[id] = existing
                    mutated = true
                }
            case .closed(let id, let closedAtMs, let snapshot):
                if var item = snapshot ?? connectionMap[id] {
                    item.closedAtMs = closedAtMs > 0 ? closedAtMs : Int64(Date().timeIntervalSince1970 * 1000)
                    item.uplinkBps = 0
                    item.downlinkBps = 0
                    connectionMap[id] = item
                    mutated = true
                }
            }
        }

        let cutoffMs = Int64(Date().timeIntervalSince1970 * 1000) - 120_000
        let countBeforeEvict = connectionMap.count
        connectionMap = connectionMap.filter { _, item in
            item.closedAtMs == 0 || item.closedAtMs >= cutoffMs
        }
        let evicted = connectionMap.count != countBeforeEvict

        guard mutated || evicted else { return }

        publishConnectionsSnapshot()

        let newActiveCount = connectionMap.values.reduce(0) { $0 + ($1.isActive ? 1 : 0) }
        if activeConnectionCount != newActiveCount {
            activeConnectionCount = newActiveCount
        }
    }

    // MARK: - ObjC LibboxCommandClientHandlerProtocol Bridge

    private enum StreamRole: Sendable {
        case primary
        case connections
    }

    private final class ClientHandler: NSObject, LibboxCommandClientHandlerProtocol, @unchecked Sendable {
        weak var owner: TunnelCommandClient?
        let token: UInt64
        let role: StreamRole

        init(owner: TunnelCommandClient, token: UInt64, role: StreamRole) {
            self.owner = owner
            self.token = token
            self.role = role
        }

        func connected() {
            let role = self.role
            Task { @MainActor [weak owner, token] in
                switch role {
                case .primary:
                    owner?.handleConnected(token: token)
                case .connections:
                    owner?.handleConnectionsConnected(token: token)
                }
            }
        }

        func disconnected(_: String?) {
            let role = self.role
            Task { @MainActor [weak owner, token] in
                switch role {
                case .primary:
                    owner?.handleDisconnected(token: token)
                case .connections:
                    owner?.handleConnectionsDisconnected(token: token)
                }
            }
        }

        func setDefaultLogLevel(_: Int32) {}

        func clearLogs() {
            guard role == .primary else { return }
            Task { @MainActor [weak owner, token] in
                owner?.clearLogsLocal(token: token)
            }
        }

        func writeLogs(_ messageList: (any LibboxLogIteratorProtocol)?) {
            guard role == .primary, let messageList else { return }
            var items: [TunnelLogItem] = []
            while messageList.hasNext() {
                if let entry = messageList.next() {
                    let cleaned = SingBoxConfigGenerator.stripANSICodes(entry.message)
                    items.append(TunnelLogItem(level: entry.level, message: cleaned))
                }
            }
            guard !items.isEmpty else { return }
            Task { @MainActor [weak owner, token] in
                owner?.appendLogs(items, token: token)
            }
        }

        func writeStatus(_ message: LibboxStatusMessage?) {
            guard role == .primary, let message else { return }
            let up = message.uplink
            let down = message.downlink
            let upTotal = message.uplinkTotal
            let downTotal = message.downlinkTotal
            let mem = message.memory
            let goroutines = message.goroutines
            let cIn = message.connectionsIn
            let cOut = message.connectionsOut
            let avail = message.trafficAvailable

            Task { @MainActor [weak owner, token] in
                owner?.updateStatus(
                    uplink: up,
                    downlink: down,
                    uplinkTotal: upTotal,
                    downlinkTotal: downTotal,
                    memory: mem,
                    goroutines: goroutines,
                    connIn: cIn,
                    connOut: cOut,
                    trafficAvailable: avail,
                    token: token
                )
            }
        }

        func writeGroups(_ groups: LibboxOutboundGroupIteratorProtocol?) {
            guard role == .primary, let groups else { return }
            var proxySelection = ""
            var autoSelection = ""
            var hasAutoGroup = false
            var autoDelays: [String: Int] = [:]
            var proxyDelays: [String: Int] = [:]
            var maxURLTestTime: Int64 = 0

            while groups.hasNext() {
                guard let group = groups.next() else { continue }
                if group.tag == "proxy" {
                    proxySelection = group.selected
                    if let items = group.getItems() {
                        while items.hasNext() {
                            guard let item = items.next() else { continue }
                            if item.urlTestTime > maxURLTestTime {
                                maxURLTestTime = item.urlTestTime
                            }
                            let raw = Int(item.urlTestDelay)
                            if raw > 0 && raw <= TunnelCommandClient.maxValidDelayMs {
                                proxyDelays[item.tag] = raw
                            }
                        }
                    }
                } else if group.tag == "auto" {
                    hasAutoGroup = true
                    autoSelection = group.selected
                    if let items = group.getItems() {
                        while items.hasNext() {
                            guard let item = items.next() else { continue }
                            if item.urlTestTime > maxURLTestTime {
                                maxURLTestTime = item.urlTestTime
                            }
                            let raw = Int(item.urlTestDelay)
                            if raw > 0 && raw <= TunnelCommandClient.maxValidDelayMs {
                                autoDelays[item.tag] = raw
                            } else if item.urlTestTime > 0 {
                                autoDelays[item.tag] = -1
                            }
                        }
                    }
                }
            }

            guard !proxySelection.isEmpty || !autoSelection.isEmpty || hasAutoGroup || !proxyDelays.isEmpty else { return }
            Task { @MainActor [weak owner, token] in
                owner?.updateGroups(
                    proxySelected: proxySelection,
                    autoSelected: autoSelection,
                    hasAutoGroup: hasAutoGroup,
                    autoDelays: autoDelays,
                    proxyDelays: proxyDelays,
                    maxURLTestTime: maxURLTestTime,
                    token: token
                )
            }
        }

        func writeOutbounds(_: (any LibboxOutboundGroupItemIteratorProtocol)?) {}

        func initializeClashMode(_ modeList: LibboxStringIteratorProtocol?, currentMode: String?) {
            guard role == .primary else { return }
            var modes: [String] = []
            if let modeList {
                while modeList.hasNext() {
                    modes.append(modeList.next())
                }
            }
            let current = currentMode ?? "rule"
            Task { @MainActor [weak owner, token] in
                owner?.updateClashModes(list: modes, current: current, token: token)
            }
        }

        func updateClashMode(_ newMode: String?) {
            guard role == .primary, let newMode else { return }
            Task { @MainActor [weak owner, token] in
                owner?.updateClashMode(newMode, token: token)
            }
        }

        func write(_ events: LibboxConnectionEvents?) {
            guard role == .connections, let events, let iter = events.iterator() else { return }
            let isReset = events.reset
            var parsed: [ParsedConnectionEvent] = []

            while iter.hasNext() {
                guard let event = iter.next() else { continue }
                switch Int64(event.type) {
                case LibboxConnectionEventNew:
                    if let c = event.connection {
                        parsed.append(.added(Self.makeItem(from: c, fallbackID: event.id_)))
                    }
                case LibboxConnectionEventUpdate:
                    parsed.append(.updated(id: event.id_, uplinkDelta: event.uplinkDelta, downlinkDelta: event.downlinkDelta))
                case LibboxConnectionEventClosed:
                    let snap = event.connection.map { Self.makeItem(from: $0, fallbackID: event.id_) }
                    parsed.append(.closed(id: event.id_, closedAtMs: event.closedAt, item: snap))
                default:
                    continue
                }
            }

            guard isReset || !parsed.isEmpty else { return }
            Task { @MainActor [weak owner, token] in
                owner?.applyConnectionEvents(reset: isReset, events: parsed, token: token)
            }
        }

        private static func makeItem(from c: LibboxConnection, fallbackID: String) -> ActiveConnectionItem {
            var chain: [String] = []
            if let chainIter = c.chain() {
                while chainIter.hasNext() {
                    chain.append(chainIter.next())
                }
            }
            let connID = c.id_.isEmpty ? fallbackID : c.id_
            return ActiveConnectionItem(
                id: connID,
                inbound: c.inbound,
                network: c.network,
                source: c.source,
                destination: c.destination,
                domain: c.domain,
                protocolName: c.`protocol`,
                rule: c.rule,
                outbound: c.outbound,
                outboundType: c.outboundType,
                chain: chain,
                createdAtMs: c.createdAt,
                closedAtMs: c.closedAt,
                uplinkBps: c.uplink,
                downlinkBps: c.downlink,
                uplinkTotal: c.uplinkTotal,
                downlinkTotal: c.downlinkTotal
            )
        }
    }
}
