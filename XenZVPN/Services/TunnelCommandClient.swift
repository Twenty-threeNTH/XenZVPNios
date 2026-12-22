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
final class TunnelCommandClient: ObservableObject {
    @Published private(set) var isConnected = false
    @Published private(set) var telemetry = TunnelTelemetry()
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

    private var client: LibboxCommandClient?
    private var connectTask: Task<Void, Never>?
    private var connectionToken: UInt64 = 0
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

    func connect() {
        isPausedForBackground = false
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
            options.addCommand(LibboxCommandConnections)
            options.statusInterval = Int64(NSEC_PER_SEC)

            let maxAttempts = 6
            for attempt in 1...maxAttempts {
                if Task.isCancelled { break }
                let stillActive = await MainActor.run { self.connectionToken == token }
                if !stillActive { break }

                let handler = ClientHandler(owner: self, token: token)
                guard let newClient = LibboxNewCommandClient(handler, options) else {
                    break
                }

                do {
                    try newClient.connect()
                    await MainActor.run {
                        if self.connectionToken == token {
                            self.client = newClient
                            self.connectTask = nil
                        } else {
                            try? newClient.disconnect()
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
                }
            }
        }
    }

    func disconnect() {
        isPausedForBackground = false
        closeInternal(clearRuntimeState: true)
    }

    func pauseForBackground() {
        guard isConnected || connectTask != nil else { return }
        isPausedForBackground = true
        closeInternal(clearRuntimeState: false)
    }

    func resumeFromBackground(vpnConnected: Bool) {
        guard isPausedForBackground, vpnConnected else {
            isPausedForBackground = false
            return
        }
        isPausedForBackground = false
        connect()
    }

    private func closeInternal(clearRuntimeState: Bool) {
        connectionToken &+= 1
        connectTask?.cancel()
        connectTask = nil
        logFlushTask?.cancel()
        logFlushTask = nil
        pendingLogs.removeAll()
        try? client?.disconnect()
        client = nil
        isConnected = false
        var updated = telemetry
        updated.uplinkBps = 0
        updated.downlinkBps = 0
        telemetry = updated
        if clearRuntimeState {
            connectionMap.removeAll()
            connections.removeAll()
            activeConnectionCount = 0
            autoSelectedNodeTag = ""
            selectedGroupTag = ""
            groupItemDelays.removeAll()
            latestURLTestTime = 0
            lastURLTestUpdateSeq = 0
            lastTelemetryPublishAt = .distantPast
            isRunningURLTest = false
        }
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
            // Wait up to 6s for the group stream to push updated delay measurements (including 0ms failures).
            for _ in 0..<30 {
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
    }

    private func handleDisconnected(token: UInt64) {
        guard isCurrent(token: token) else { return }
        isConnected = false
        var updated = telemetry
        updated.uplinkBps = 0
        updated.downlinkBps = 0
        telemetry = updated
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
        if isPowerSavingActive && lastTelemetryPublishAt != .distantPast && now.timeIntervalSince(lastTelemetryPublishAt) < 2.0 {
            let connEdge = (telemetry.connectionsOut == 0) != (connOut == 0)
            if !connEdge {
                return
            }
        }
        lastTelemetryPublishAt = now

        var snapshot = telemetry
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
        telemetry = snapshot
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
        }
    }

    func endConnectionsObserving() {
        connectionObserversCount = max(0, connectionObserversCount - 1)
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
        guard isCurrent(token: token) else { return }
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

        if connectionObserversCount > 0 {
            publishConnectionsSnapshot()
        } else if connectionMap.count > maxConnections {
            let overflowKeys = connectionMap.values
                .sorted { $0.createdAtMs > $1.createdAtMs }
                .dropFirst(maxConnections)
                .map(\.id)
            for id in overflowKeys {
                connectionMap.removeValue(forKey: id)
            }
        }

        let newActiveCount = connectionMap.values.reduce(0) { $0 + ($1.isActive ? 1 : 0) }
        if activeConnectionCount != newActiveCount {
            activeConnectionCount = newActiveCount
        }
    }

    // MARK: - ObjC LibboxCommandClientHandlerProtocol Bridge

    private final class ClientHandler: NSObject, LibboxCommandClientHandlerProtocol {
        weak var owner: TunnelCommandClient?
        let token: UInt64

        init(owner: TunnelCommandClient, token: UInt64) {
            self.owner = owner
            self.token = token
        }

        func connected() {
            Task { @MainActor [weak owner, token] in
                owner?.handleConnected(token: token)
            }
        }

        func disconnected(_: String?) {
            Task { @MainActor [weak owner, token] in
                owner?.handleDisconnected(token: token)
            }
        }

        func setDefaultLogLevel(_: Int32) {}

        func clearLogs() {
            Task { @MainActor [weak owner, token] in
                owner?.clearLogsLocal(token: token)
            }
        }

        func writeLogs(_ messageList: (any LibboxLogIteratorProtocol)?) {
            guard let messageList else { return }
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
            guard let message else { return }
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
            guard let groups else { return }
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
            guard let newMode else { return }
            Task { @MainActor [weak owner, token] in
                owner?.updateClashMode(newMode, token: token)
            }
        }

        func write(_ events: LibboxConnectionEvents?) {
            guard let events, let iter = events.iterator() else { return }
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
