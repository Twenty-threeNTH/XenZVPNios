import Foundation
import Libbox

struct ConnectionRow: Identifiable, Hashable {
    let id: String
    let destination: String
    let outbound: String
    let network: String
    let rule: String
    let uplinkTotal: Int64
    let downlinkTotal: Int64
    let createdAt: Date
}

/// Streams live connections from the tunnel via its own lightweight command client.
@MainActor
final class ConnectionsMonitor: ObservableObject {
    @Published private(set) var rows: [ConnectionRow] = []
    @Published private(set) var isRunning = false

    private var client: LibboxCommandClient?

    func start() {
        guard client == nil else { return }
        let handler = Handler(owner: self)
        let options = LibboxCommandClientOptions()
        options.addCommand(LibboxCommandConnections)
        options.statusInterval = Int64(NSEC_PER_SEC)
        guard let newClient = LibboxNewCommandClient(handler, options) else { return }
        client = newClient
        Task.detached {
            try? newClient.connect()
        }
        isRunning = true
    }

    func stop() {
        let old = client
        client = nil
        isRunning = false
        rows = []
        Task.detached {
            try? old?.disconnect()
        }
    }

    func close(id: String) {
        guard let client else { return }
        Task.detached {
            try? client.closeConnection(id)
        }
    }

    func closeAll() {
        guard let client else { return }
        Task.detached {
            try? client.closeConnections()
        }
    }

    fileprivate func update(_ newRows: [ConnectionRow]) {
        rows = newRows
    }

    private final class Handler: NSObject, LibboxCommandClientHandlerProtocol {
        weak var owner: ConnectionsMonitor?
        private let connections = LibboxNewConnections()

        init(owner: ConnectionsMonitor) {
            self.owner = owner
        }

        func connected() {}
        func disconnected(_: String?) {}
        func setDefaultLogLevel(_: Int32) {}
        func clearLogs() {}
        func writeLogs(_: (any LibboxLogIteratorProtocol)?) {}
        func writeStatus(_: LibboxStatusMessage?) {}
        func writeGroups(_: LibboxOutboundGroupIteratorProtocol?) {}
        func writeOutbounds(_: (any LibboxOutboundGroupItemIteratorProtocol)?) {}
        func initializeClashMode(_: LibboxStringIteratorProtocol?, currentMode _: String?) {}
        func updateClashMode(_: String?) {}

        func write(_ events: LibboxConnectionEvents?) {
            guard let events, let connections else { return }
            connections.applyEvents(events)
            connections.filterState(1) // active only
            connections.sortByDate()
            guard let iterator = connections.iterator() else { return }
            var list: [ConnectionRow] = []
            while iterator.hasNext() {
                guard let c = iterator.next() else { continue }
                list.append(ConnectionRow(
                    id: c.id_,
                    destination: c.displayDestination(),
                    outbound: c.outbound,
                    network: c.network,
                    rule: c.rule,
                    uplinkTotal: c.uplinkTotal,
                    downlinkTotal: c.downlinkTotal,
                    createdAt: Date(timeIntervalSince1970: TimeInterval(c.createdAt) / 1000)
                ))
            }
            let snapshot = list
            Task { @MainActor [weak owner] in
                owner?.update(snapshot)
            }
        }
    }
}
