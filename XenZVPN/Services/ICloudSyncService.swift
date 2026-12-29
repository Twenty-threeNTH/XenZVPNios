import Foundation
import XenZCore

@MainActor
final class ICloudSyncService: ObservableObject {
    enum SyncError: LocalizedError, Sendable {
        case unavailable
        case payloadTooLarge(bytes: Int, limit: Int)
        case noSnapshotFound
        case corruptedSnapshot
        case compressionFailed
        case syncInProgress
        case synchronizeFailed

        var errorDescription: String? {
            switch self {
            case .unavailable:
                return "Encrypted iCloud Key-Value Sync requires an iCloud-entitled App Store or Developer-signed build. On TrollStore builds, use Export/Import Encrypted Backup (.xenzbackup) via Files."
            case .payloadTooLarge(let bytes, let limit):
                let kb = bytes / 1024
                let limitKB = limit / 1024
                return "Encrypted snapshot (\(kb) KB) exceeds the iCloud Key-Value Store safety limit (\(limitKB) KB). Remove unused profiles or use .xenzbackup file export."
            case .noSnapshotFound:
                return "No encrypted XenZVPN snapshot was found in iCloud."
            case .corruptedSnapshot:
                return "The encrypted iCloud snapshot could not be decoded."
            case .compressionFailed:
                return "Failed to compress snapshot for iCloud sync."
            case .syncInProgress:
                return "An iCloud sync operation is already in progress. Please wait a moment and try again."
            case .synchronizeFailed:
                return "Could not queue snapshot with iCloud Key-Value Store. Verify iCloud is signed in and has available quota."
            }
        }
    }

    nonisolated static let maxSnapshotBytes = 900 * 1024 // 900 KB cap under Apple's 1 MiB KVS hard limit

    private static let snapshotKey = "xenzvpn.sync.snapshot.v1"
    private static let updatedAtKey = "xenzvpn.sync.updatedAt.v1"
    nonisolated private static let lzfseMagic = Data("XZLZ".utf8)

    @Published private(set) var isAvailable: Bool
    @Published private(set) var lastSyncDate: Date?
    @Published private(set) var isSyncing = false
    @Published private(set) var lastError: String?
    @Published private(set) var hasRemoteSnapshot = false
    @Published private(set) var remoteSnapshotDate: Date?
    @Published private(set) var remoteSnapshotByteCount = 0

    var onExternalChange: (@MainActor () -> Void)?

    nonisolated(unsafe) private var externalChangeObserver: NSObjectProtocol?

    init() {
        let entitled = SharedContainerStore.shared.provisioningProfile.hasICloudKVSEntitlement
        self.isAvailable = entitled
        guard entitled else { return }

        let kvStore = NSUbiquitousKeyValueStore.default
        _ = kvStore.synchronize()
        refreshMetadata(synchronizeFirst: false)

        externalChangeObserver = NotificationCenter.default.addObserver(
            forName: NSUbiquitousKeyValueStore.didChangeExternallyNotification,
            object: kvStore,
            queue: .main
        ) { @Sendable [weak self] notification in
            let reason = (notification.userInfo?[NSUbiquitousKeyValueStoreChangeReasonKey] as? NSNumber)?.intValue
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.handleExternalChange(reason: reason)
            }
        }
    }

    deinit {
        if let externalChangeObserver {
            NotificationCenter.default.removeObserver(externalChangeObserver)
        }
    }

    private func handleExternalChange(reason: Int?) {
        switch reason {
        case NSUbiquitousKeyValueStoreQuotaViolationChange:
            lastError = "iCloud Key-Value Store quota exceeded (1 MiB limit). Remove unused profiles or use .xenzbackup export."
        case NSUbiquitousKeyValueStoreAccountChange:
            lastSyncDate = nil
            lastError = "iCloud account changed. Verify your encrypted snapshot before syncing."
            refreshMetadata(synchronizeFirst: false)
        default:
            refreshMetadata(synchronizeFirst: false)
            onExternalChange?()
        }
    }

    func refreshMetadata(synchronizeFirst: Bool = true) {
        guard isAvailable else {
            hasRemoteSnapshot = false
            remoteSnapshotDate = nil
            remoteSnapshotByteCount = 0
            return
        }
        let kvStore = NSUbiquitousKeyValueStore.default
        if synchronizeFirst {
            _ = kvStore.synchronize()
        }
        if let data = kvStore.data(forKey: Self.snapshotKey), !data.isEmpty {
            hasRemoteSnapshot = true
            remoteSnapshotByteCount = data.count
            let ts = kvStore.double(forKey: Self.updatedAtKey)
            remoteSnapshotDate = ts > 0 ? Date(timeIntervalSince1970: ts) : nil
            if lastSyncDate == nil {
                lastSyncDate = remoteSnapshotDate
            }
        } else {
            hasRemoteSnapshot = false
            remoteSnapshotDate = nil
            remoteSnapshotByteCount = 0
        }
    }

    /// Compresses `PersistedAppState` JSON with LZFSE, encrypts with BackupCrypto v2 (PBKDF2 600k + AES-256-GCM AAD),
    /// enforces the 900 KB KVS cap, and writes ONLY ciphertext to iCloud KVS (password is never stored).
    func pushSnapshot(state: PersistedAppState, password: String) async throws {
        guard isAvailable else {
            lastError = SyncError.unavailable.localizedDescription
            throw SyncError.unavailable
        }
        guard !isSyncing else {
            lastError = SyncError.syncInProgress.localizedDescription
            throw SyncError.syncInProgress
        }
        isSyncing = true
        lastError = nil
        defer { isSyncing = false }

        do {
            let encrypted: Data = try await Task.detached(priority: .userInitiated) {
                let encoder = JSONEncoder()
                encoder.dateEncodingStrategy = .iso8601
                let jsonData = try encoder.encode(state)

                let compressedBody: Data
                do {
                    compressedBody = try (jsonData as NSData).compressed(using: .lzfse) as Data
                } catch {
                    throw SyncError.compressionFailed
                }

                var framed = Data(capacity: Self.lzfseMagic.count + compressedBody.count)
                framed.append(Self.lzfseMagic)
                framed.append(compressedBody)

                let sealed = try BackupCrypto.encryptData(framed, password: password)
                guard sealed.count <= Self.maxSnapshotBytes else {
                    throw SyncError.payloadTooLarge(bytes: sealed.count, limit: Self.maxSnapshotBytes)
                }
                return sealed
            }.value

            let now = Date()
            let kvStore = NSUbiquitousKeyValueStore.default
            kvStore.set(encrypted, forKey: Self.snapshotKey)
            kvStore.set(now.timeIntervalSince1970, forKey: Self.updatedAtKey)
            guard kvStore.synchronize() else {
                throw SyncError.synchronizeFailed
            }

            lastSyncDate = now
            remoteSnapshotDate = now
            remoteSnapshotByteCount = encrypted.count
            hasRemoteSnapshot = true
        } catch {
            lastError = error.localizedDescription
            throw error
        }
    }

    /// Fetches and decrypts the latest iCloud KVS snapshot using the user-supplied password.
    func pullSnapshot(password: String) async throws -> PersistedAppState? {
        guard isAvailable else {
            lastError = SyncError.unavailable.localizedDescription
            throw SyncError.unavailable
        }
        guard !isSyncing else {
            lastError = SyncError.syncInProgress.localizedDescription
            throw SyncError.syncInProgress
        }
        isSyncing = true
        lastError = nil
        defer { isSyncing = false }

        let kvStore = NSUbiquitousKeyValueStore.default
        _ = kvStore.synchronize()
        guard let encrypted = kvStore.data(forKey: Self.snapshotKey), !encrypted.isEmpty else {
            hasRemoteSnapshot = false
            remoteSnapshotDate = nil
            remoteSnapshotByteCount = 0
            return nil
        }

        do {
            let state: PersistedAppState = try await Task.detached(priority: .userInitiated) {
                let decrypted = try BackupCrypto.decryptData(encrypted, password: password)
                let jsonData: Data
                if decrypted.starts(with: Self.lzfseMagic) {
                    let compressed = decrypted.dropFirst(Self.lzfseMagic.count)
                    do {
                        jsonData = try (Data(compressed) as NSData).decompressed(using: .lzfse) as Data
                    } catch {
                        throw SyncError.corruptedSnapshot
                    }
                } else {
                    jsonData = decrypted
                }
                let decoder = JSONDecoder()
                decoder.dateDecodingStrategy = .iso8601
                do {
                    return try decoder.decode(PersistedAppState.self, from: jsonData)
                } catch {
                    throw SyncError.corruptedSnapshot
                }
            }.value

            let now = Date()
            lastSyncDate = now
            refreshMetadata(synchronizeFirst: false)
            return state
        } catch {
            lastError = error.localizedDescription
            throw error
        }
    }

    func clearRemoteSnapshot() {
        guard isAvailable else { return }
        let kvStore = NSUbiquitousKeyValueStore.default
        kvStore.removeObject(forKey: Self.snapshotKey)
        kvStore.removeObject(forKey: Self.updatedAtKey)
        _ = kvStore.synchronize()
        hasRemoteSnapshot = false
        remoteSnapshotDate = nil
        remoteSnapshotByteCount = 0
        lastError = nil
    }
}
