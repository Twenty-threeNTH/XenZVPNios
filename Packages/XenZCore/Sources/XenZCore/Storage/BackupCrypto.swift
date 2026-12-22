import CommonCrypto
import CryptoKit
import Foundation
import Security

public enum BackupCryptoError: LocalizedError {
    case passwordTooShort
    case encryptionFailed
    case invalidFormat
    case invalidPasswordOrCorrupted

    public var errorDescription: String? {
        switch self {
        case .passwordTooShort:
            return "Use a password of at least 6 characters to protect your backup."
        case .encryptionFailed:
            return "Failed to encrypt backup data."
        case .invalidFormat:
            return "This file is not a valid XenZVPN encrypted backup."
        case .invalidPasswordOrCorrupted:
            return "Incorrect password or corrupted backup file."
        }
    }
}

public struct EncryptedBackupEnvelope: Codable, Sendable {
    public var version: Int
    public var createdAt: Date
    public var salt: String
    public var iterations: Int
    public var ciphertext: String

    public init(version: Int = 1, createdAt: Date = Date(), salt: String, iterations: Int, ciphertext: String) {
        self.version = version
        self.createdAt = createdAt
        self.salt = salt
        self.iterations = iterations
        self.ciphertext = ciphertext
    }
}

public enum BackupCrypto {
    public static let currentVersion = 1
    public static let defaultIterations = 120_000
    public static let minimumPasswordLength = 6

    public static func encrypt(state: PersistedAppState, password: String) throws -> Data {
        let trimmed = password
        guard trimmed.count >= minimumPasswordLength else {
            throw BackupCryptoError.passwordTooShort
        }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let plaintext = try encoder.encode(state)

        var salt = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, salt.count, &salt) == errSecSuccess else {
            throw BackupCryptoError.encryptionFailed
        }
        let saltData = Data(salt)
        let key = try deriveKey(password: trimmed, salt: saltData, iterations: defaultIterations)

        let sealedBox = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealedBox.combined else {
            throw BackupCryptoError.encryptionFailed
        }

        let envelope = EncryptedBackupEnvelope(
            version: currentVersion,
            createdAt: Date(),
            salt: saltData.base64EncodedString(),
            iterations: defaultIterations,
            ciphertext: combined.base64EncodedString()
        )
        return try encoder.encode(envelope)
    }

    public static func decrypt(data: Data, password: String) throws -> PersistedAppState {
        guard !password.isEmpty else {
            throw BackupCryptoError.invalidPasswordOrCorrupted
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        guard let envelope = try? decoder.decode(EncryptedBackupEnvelope.self, from: data),
              envelope.version == currentVersion,
              envelope.iterations >= 10_000,
              envelope.iterations <= 1_000_000,
              let saltData = Data(base64Encoded: envelope.salt),
              saltData.count >= 16,
              let combined = Data(base64Encoded: envelope.ciphertext)
        else {
            throw BackupCryptoError.invalidFormat
        }

        let key = try deriveKey(password: password, salt: saltData, iterations: envelope.iterations)
        guard let sealedBox = try? AES.GCM.SealedBox(combined: combined),
              let plaintext = try? AES.GCM.open(sealedBox, using: key)
        else {
            throw BackupCryptoError.invalidPasswordOrCorrupted
        }

        do {
            return try decoder.decode(PersistedAppState.self, from: plaintext)
        } catch {
            throw BackupCryptoError.invalidPasswordOrCorrupted
        }
    }

    private static func deriveKey(password: String, salt: Data, iterations: Int) throws -> SymmetricKey {
        let passwordData = Data(password.utf8)
        var derived = [UInt8](repeating: 0, count: 32)
        defer {
            _ = derived.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
        }
        let status = passwordData.withUnsafeBytes { passPtr in
            salt.withUnsafeBytes { saltPtr in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passPtr.bindMemory(to: Int8.self).baseAddress,
                    passwordData.count,
                    saltPtr.bindMemory(to: UInt8.self).baseAddress,
                    salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    &derived,
                    derived.count
                )
            }
        }
        guard status == kCCSuccess else {
            throw BackupCryptoError.encryptionFailed
        }
        return SymmetricKey(data: derived)
    }
}
