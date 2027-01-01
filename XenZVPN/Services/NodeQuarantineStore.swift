import Combine
import Foundation
import XenZCore

/// Manages dead-node quarantine state persisted in `SharedContainerStore` and broadcasts
/// updates without forcing `VPNConnectionManager` to duplicate observer plumbing.
@MainActor
final class NodeQuarantineStore: ObservableObject {
    @Published private(set) var quarantinedNodeIDs: Set<UUID> = []

    static let failureThreshold = SharedContainerStore.quarantineFailureThreshold
    static let durationSeconds: TimeInterval = SharedContainerStore.quarantineDurationSeconds

    private let store: SharedContainerStore
    nonisolated(unsafe) private var observerCancellable: AnyCancellable?

    init(store: SharedContainerStore = .shared) {
        self.store = store
        refresh()
        observerCancellable = NotificationCenter.default.publisher(for: Notification.Name("XenZVPN.QuarantineDidChange"))
            .sink { [weak self] _ in
                guard let strongSelf = self else { return }
                if Thread.isMainThread {
                    MainActor.assumeIsolated {
                        _ = strongSelf.refresh()
                    }
                } else {
                    Task { @MainActor [weak strongSelf] in
                        strongSelf?.refresh()
                    }
                }
            }
    }

    deinit {
        observerCancellable?.cancel()
    }

    @discardableResult
    func refresh(now: Date = Date()) -> Set<UUID> {
        let active = store.activeQuarantinedNodeIDs(now: now)
        if quarantinedNodeIDs != active {
            quarantinedNodeIDs = active
        }
        return active
    }

    @discardableResult
    func pruneExpired(now: Date = Date()) -> Set<UUID> {
        refresh(now: now)
    }

    func isQuarantined(_ nodeID: UUID, now: Date = Date()) -> Bool {
        store.isNodeQuarantined(nodeID, now: now)
    }

    func quarantine(_ nodeID: UUID, now: Date = Date()) {
        store.quarantineNode(nodeID, now: now)
        refresh(now: now)
    }

    @discardableResult
    func recordFailure(_ nodeID: UUID, now: Date = Date()) -> Bool {
        let quarantined = store.recordNodeFailure(nodeID, now: now)
        refresh(now: now)
        return quarantined
    }

    func recordSuccess(_ nodeID: UUID) {
        store.recordNodeSuccess(nodeID)
        refresh()
    }

    func clear(for nodeID: UUID? = nil) {
        store.clearQuarantine(for: nodeID)
        refresh()
    }

    func clear(for nodeIDs: Set<UUID>) {
        guard !nodeIDs.isEmpty else { return }
        store.clearQuarantine(for: nodeIDs)
        refresh()
    }
}
