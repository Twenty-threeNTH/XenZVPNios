@preconcurrency import CloudKit
import Foundation
import XenZCore

@MainActor
final class PrivateCloudKitSyncService: ObservableObject {
    enum SyncError: LocalizedError, Sendable {
        case unavailable
        case syncInProgress
        case compressionFailed
        case payloadTooLarge(bytes: Int, limit: Int)
        case missingAsset
        case corruptedSnapshot

        var errorDescription: String? {
            switch self {
            case .unavailable:
                return "Private CloudKit Sync requires an iCloud CloudKit-entitled build. It is safely disabled on unsigned and TrollStore builds."
            case .syncInProgress:
                return "A CloudKit sync operation is already in progress. Please wait a moment and try again."
            case .compressionFailed:
                return "Failed to compress snapshot for Private CloudKit upload."
            case .payloadTooLarge(let bytes, let limit):
                let mb = Double(bytes) / (1024 * 1024)
                let limitMB = Double(limit) / (1024 * 1024)
                return String(format: "Encrypted snapshot (%.1f MB) exceeds the %.0f MB CloudKit asset limit.", mb, limitMB)
            case .missingAsset:
                return "The CloudKit snapshot record did not contain an encrypted asset payload."
            case .corruptedSnapshot:
                return "The encrypted Private CloudKit snapshot could not be decoded."
            }
        }
    }

    nonisolated static let maxAssetBytes = 25 * 1024 * 1024 // 25 MB safety ceiling (well above the 900 KB KVS cap)
    private static let recordType = "EncryptedSnapshot"
    private static let recordID = CKRecord.ID(recordName: "xenzvpn-snapshot-v2")
    private static let payloadField = "payload"
    private static let updatedAtField = "updatedAt"
    private static let byteCountField = "byteCount"
    private static let formatVersionField = "formatVersion"
    nonisolated private static let lzfseMagic = Data("XZLZ".utf8)

    @Published private(set) var isAvailable: Bool
    @Published private(set) var isSyncing = false
    @Published private(set) var lastSyncDate: Date?
    @Published private(set) var lastError: String?
    @Published private(set) var hasRemoteSnapshot = false
    @Published private(set) var remoteSnapshotByteCount = 0

    init() {
        // CRITICAL: Check provisioning entitlement BEFORE ever touching CKContainer.
        // Calling CKContainer.default() without CloudKit entitlement throws an uncatchable ObjC NSException.
        self.isAvailable = SharedContainerStore.shared.provisioningProfile.hasCloudKitEntitlement
    }

    private func privateDatabase() throws -> CKDatabase {
        guard isAvailable, SharedContainerStore.shared.provisioningProfile.hasCloudKitEntitlement else {
            throw SyncError.unavailable
        }
        return CKContainer.default().privateCloudDatabase
    }

    func refreshMetadata() async {
        guard isAvailable else {
            hasRemoteSnapshot = false
            remoteSnapshotByteCount = 0
            return
        }
        do {
            let db = try privateDatabase()
            let record = try await db.record(for: Self.recordID)
            hasRemoteSnapshot = record[Self.payloadField] is CKAsset
            remoteSnapshotByteCount = (record[Self.byteCountField] as? NSNumber)?.intValue ?? 0
            if let updatedAt = record[Self.updatedAtField] as? Date {
                lastSyncDate = updatedAt
            }
            lastError = nil
        } catch let ckError as CKError where ckError.code == .unknownItem {
            hasRemoteSnapshot = false
            remoteSnapshotByteCount = 0
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    /// Compresses sanitized state with LZFSE, encrypts with BackupCrypto v2 (PBKDF2 600k + AES-256-GCM AAD),
    /// and uploads it as a `CKAsset` to the user's private CloudKit database (supports snapshots > 900 KB).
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
            let (encrypted, tempURL): (Data, URL) = try await Task.detached(priority: .userInitiated) {
                let sanitized = Self.sanitizeForCloudSync(state)
                let encoder = JSONEncoder()
                encoder.dateEncodingStrategy = .iso8601
                let jsonData = try encoder.encode(sanitized)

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
                guard sealed.count <= Self.maxAssetBytes else {
                    throw SyncError.payloadTooLarge(bytes: sealed.count, limit: Self.maxAssetBytes)
                }

                let fileURL = FileManager.default.temporaryDirectory
                    .appendingPathComponent("xenzvpn-ck-\(UUID().uuidString).xenzbackup")
                try sealed.write(to: fileURL, options: [.atomic])
                return (sealed, fileURL)
            }.value

            defer {
                try? FileManager.default.removeItem(at: tempURL)
            }

            let db = try privateDatabase()
            let record: CKRecord
            do {
                record = try await db.record(for: Self.recordID)
            } catch let ckError as CKError where ckError.code == .unknownItem {
                record = CKRecord(recordType: Self.recordType, recordID: Self.recordID)
            }

            let now = Date()
            record[Self.payloadField] = CKAsset(fileURL: tempURL)
            record[Self.updatedAtField] = now as CKRecordValue
            record[Self.byteCountField] = Int64(encrypted.count) as CKRecordValue
            record[Self.formatVersionField] = Int64(BackupCrypto.currentVersion) as CKRecordValue

            _ = try await db.save(record)
            lastSyncDate = now
            hasRemoteSnapshot = true
            remoteSnapshotByteCount = encrypted.count
        } catch {
            lastError = error.localizedDescription
            throw error
        }
    }

    /// Downloads and decrypts the private CloudKit `CKAsset` snapshot using the user-supplied password.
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

        do {
            let db = try privateDatabase()
            let record: CKRecord
            do {
                record = try await db.record(for: Self.recordID)
            } catch let ckError as CKError where ckError.code == .unknownItem {
                hasRemoteSnapshot = false
                remoteSnapshotByteCount = 0
                return nil
            }

            guard let asset = record[Self.payloadField] as? CKAsset,
                  let assetURL = asset.fileURL
            else {
                throw SyncError.missingAsset
            }

            let recordDate = record[Self.updatedAtField] as? Date
            var state: PersistedAppState = try await Task.detached(priority: .userInitiated) {
                if let fileSize = (try? assetURL.resourceValues(forKeys: [.fileSizeKey]))?.fileSize,
                   fileSize > Self.maxAssetBytes
                {
                    throw SyncError.payloadTooLarge(bytes: fileSize, limit: Self.maxAssetBytes)
                }
                let encrypted = try Data(contentsOf: assetURL)
                guard encrypted.count <= Self.maxAssetBytes else {
                    throw SyncError.payloadTooLarge(bytes: encrypted.count, limit: Self.maxAssetBytes)
                }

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

            // Preserve device-local consent and onboarding flags instead of overwriting them on restore.
            let localSettings = SharedContainerStore.shared.loadSettings()
            state.settings.hasAcceptedVPNPrivacyConsent = localSettings.hasAcceptedVPNPrivacyConsent
            state.settings.hasCompletedOnboarding = localSettings.hasCompletedOnboarding

            hasRemoteSnapshot = true
            remoteSnapshotByteCount = (record[Self.byteCountField] as? NSNumber)?.intValue ?? 0
            lastSyncDate = recordDate ?? Date()
            return state
        } catch {
            lastError = error.localizedDescription
            throw error
        }
    }

    /// Deletes the remote encrypted CloudKit snapshot record without affecting local profiles.
    func deleteRemoteSnapshot() async throws {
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
            let db = try privateDatabase()
            do {
                _ = try await db.deleteRecord(withID: Self.recordID)
            } catch let ckError as CKError where ckError.code == .unknownItem {
                // Already deleted remotely.
            }
            hasRemoteSnapshot = false
            remoteSnapshotByteCount = 0
            lastSyncDate = nil
        } catch {
            lastError = error.localizedDescription
            throw error
        }
    }

    nonisolated private static func sanitizeForCloudSync(_ state: PersistedAppState) -> PersistedAppState {
        var sanitized = state
        sanitized.settings.hasAcceptedVPNPrivacyConsent = false
        sanitized.settings.hasCompletedOnboarding = false
        sanitized.settings.remoteRuleSets = sanitized.settings.remoteRuleSets.map { ruleSet in
            var copy = ruleSet
            copy.cachedDomains = []
            copy.cachedCIDRs = []
            copy.ruleCount = 0
            copy.lastUpdated = nil
            return copy
        }
        sanitized.subscriptions = sanitized.subscriptions.compactMap { sub in
            if sub.nodes.isEmpty && sub.rawXrayConfig != nil {
                return nil
            }
            var copy = sub
            copy.rawXrayConfig = nil
            copy.useRawConfig = false
            copy.lastError = nil
            copy.userInfo = nil
            copy.nodes = copy.nodes.map { node in
                var nodeCopy = node
                nodeCopy.latencyMs = nil
                nodeCopy.quality = nil
                nodeCopy.originalURI = nil
                return nodeCopy
            }
            return copy
        }
        if let activeSubID = sanitized.activeSubscriptionID,
           !sanitized.subscriptions.contains(where: { $0.id == activeSubID })
        {
            sanitized.activeSubscriptionID = sanitized.subscriptions.first?.id
            sanitized.activeNodeID = sanitized.subscriptions.first?.nodes.first?.id
        }
        return sanitized
    }
}
