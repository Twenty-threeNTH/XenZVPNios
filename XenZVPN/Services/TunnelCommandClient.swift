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

@MainActor
final class TunnelCommandClient: ObservableObject {
    @Published private(set) var isConnected = false
    @Published private(set) var uplinkBps: Int64 = 0
    @Published private(set) var downlinkBps: Int64 = 0
    @Published private(set) var uplinkTotal: Int64 = 0
    @Published private(set) var downlinkTotal: Int64 = 0
    @Published private(set) var memoryBytes: Int64 = 0
    @Published private(set) var connectionsIn: Int32 = 0
    @Published private(set) var connectionsOut: Int32 = 0
    @Published private(set) var uplinkHistory: [Double] = Array(repeating: 0, count: 30)
    @Published private(set) var downlinkHistory: [Double] = Array(repeating: 0, count: 30)
    @Published private(set) var logs: [TunnelLogItem] = []
    @Published private(set) var availableModes: [String] = ["rule", "global", "direct"]
    @Published private(set) var activeMode: String = "rule"
    @Published private(set) var selectedGroupTag: String = ""

    private var client: LibboxCommandClient?
    private var connectTask: Task<Void, Never>?
    private var connectionToken: UInt64 = 0
    private let maxLogCount = 400

    func connect() {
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
        connectionToken &+= 1
        connectTask?.cancel()
        connectTask = nil
        try? client?.disconnect()
        client = nil
        isConnected = false
        uplinkBps = 0
        downlinkBps = 0
    }

    func clearLogs() {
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
        uplinkBps = 0
        downlinkBps = 0
    }

    private func appendLogs(_ entries: [TunnelLogItem], token: UInt64) {
        guard isCurrent(token: token), !entries.isEmpty else { return }
        logs.append(contentsOf: entries)
        if logs.count > maxLogCount {
            logs.removeFirst(logs.count - maxLogCount)
        }
    }

    private func clearLogsLocal(token: UInt64) {
        guard isCurrent(token: token) else { return }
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
        self.memoryBytes = memory
        self.connectionsIn = connIn
        self.connectionsOut = connOut
        if trafficAvailable {
            self.uplinkBps = uplink
            self.downlinkBps = downlink
            self.uplinkTotal = uplinkTotal
            self.downlinkTotal = downlinkTotal
            var upHist = self.uplinkHistory
            upHist.removeFirst()
            upHist.append(Double(uplink))
            self.uplinkHistory = upHist

            var downHist = self.downlinkHistory
            downHist.removeFirst()
            downHist.append(Double(downlink))
            self.downlinkHistory = downHist
        }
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
                    items.append(TunnelLogItem(level: entry.level, message: entry.message))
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
