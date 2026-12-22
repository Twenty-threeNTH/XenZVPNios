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
    var connectionsIn: Int32 = 0
    var connectionsOut: Int32 = 0
    var uplinkHistory: [Double] = Array(repeating: 0, count: 30)
    var downlinkHistory: [Double] = Array(repeating: 0, count: 30)
}

@MainActor
final class TunnelCommandClient: ObservableObject {
    @Published private(set) var isConnected = false
    @Published private(set) var telemetry = TunnelTelemetry()
    @Published private(set) var logs: [TunnelLogItem] = []
    @Published private(set) var availableModes: [String] = ["rule", "global", "direct"]
    @Published private(set) var activeMode: String = "rule"
    @Published private(set) var selectedGroupTag: String = ""

    var uplinkBps: Int64 { telemetry.uplinkBps }
    var downlinkBps: Int64 { telemetry.downlinkBps }
    var uplinkTotal: Int64 { telemetry.uplinkTotal }
    var downlinkTotal: Int64 { telemetry.downlinkTotal }
    var memoryBytes: Int64 { telemetry.memoryBytes }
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
        closeInternal()
    }

    func pauseForBackground() {
        guard isConnected || connectTask != nil else { return }
        isPausedForBackground = true
        closeInternal()
    }

    func resumeFromBackground(vpnConnected: Bool) {
        guard isPausedForBackground, vpnConnected else {
            isPausedForBackground = false
            return
        }
        isPausedForBackground = false
        connect()
    }

    private func closeInternal() {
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

    /// Returns true when the switch was applied in place (no tunnel restart).
    func switchNodeInPlace(nodes: [VPNNode], nodeID: UUID?) -> Bool {
        guard isConnected, let nodeID,
              let tag = SingBoxConfigGenerator.outboundTags(for: nodes)[nodeID] else { return false }
        selectOutbound(groupTag: "proxy", outboundTag: tag)
        return true
    }

    func selectOutbound(groupTag: String = "proxy", outboundTag: String) {
        Task.detached {
            guard let standalone = LibboxNewStandaloneCommandClient() else { return }
            try? standalone.selectOutbound(groupTag, outboundTag: outboundTag)
            try? standalone.disconnect()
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
        connIn: Int32,
        connOut: Int32,
        trafficAvailable: Bool,
        token: UInt64
    ) {
        guard isCurrent(token: token) else { return }
        var snapshot = telemetry
        snapshot.memoryBytes = memory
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

    private func updateSelectedProxy(_ tag: String, token: UInt64) {
        guard isCurrent(token: token) else { return }
        selectedGroupTag = tag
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
            while groups.hasNext() {
                if let group = groups.next(), group.tag == "proxy" {
                    proxySelection = group.selected
                }
            }
            guard !proxySelection.isEmpty else { return }
            Task { @MainActor [weak owner, token] in
                owner?.updateSelectedProxy(proxySelection, token: token)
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

        func write(_: LibboxConnectionEvents?) {}
    }
}
