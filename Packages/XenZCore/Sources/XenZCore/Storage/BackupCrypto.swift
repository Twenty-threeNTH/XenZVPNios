import CommonCrypto
import CryptoKit
import Foundation
#if canImport(Security)
import Security
#endif

public enum BackupCryptoError: LocalizedError, Equatable, Sendable {
    case passwordTooShort
    case encryptionFailed
    case invalidFormat
    case invalidPasswordOrCorrupted

    public var errorDescription: String? {
        switch self {
        case .passwordTooShort:
            return "Use a password of at least 8 characters to protect your backup."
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

    public init(
        version: Int = BackupCrypto.currentVersion,
        createdAt: Date = Date(),
        salt: String,
        iterations: Int,
        ciphertext: String
    ) {
        self.version = version
        self.createdAt = createdAt
        self.salt = salt
        self.iterations = iterations
        self.ciphertext = ciphertext
    }
}

public enum BackupCrypto {
    public static let currentVersion = 2
    public static let defaultIterations = 600_000
    public static let minimumPasswordLength = 8

    /// Encrypts arbitrary raw payload bytes with BackupCrypto v2 (PBKDF2-HMAC-SHA256 600k + AES-256-GCM with canonical AAD).
    public static func encryptData(_ plaintext: Data, password: String) throws -> Data {
        guard password.count >= minimumPasswordLength else {
            throw BackupCryptoError.passwordTooShort
        }

        let saltData = try randomSalt(byteCount: 32)
        let saltBase64 = saltData.base64EncodedString()
        let key = try deriveKey(password: password, salt: saltData, iterations: defaultIterations)
        let aad = makeAAD(version: currentVersion, iterations: defaultIterations, saltBase64: saltBase64)

        let sealedBox = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        guard let combined = sealedBox.combined else {
            throw BackupCryptoError.encryptionFailed
        }

        let envelope = EncryptedBackupEnvelope(
            version: currentVersion,
            createdAt: Date(),
            salt: saltBase64,
            iterations: defaultIterations,
            ciphertext: combined.base64EncodedString()
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(envelope)
    }

    /// Decrypts a BackupCrypto v2 (authenticated with canonical AAD) or legacy v1 (unauthenticated header) payload.
    public static func decryptData(_ encryptedData: Data, password: String) throws -> Data {
        guard !password.isEmpty else {
            throw BackupCryptoError.invalidPasswordOrCorrupted
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        guard let envelope = try? decoder.decode(EncryptedBackupEnvelope.self, from: encryptedData),
              let saltData = Data(base64Encoded: envelope.salt),
              saltData.count >= 16,
              let combined = Data(base64Encoded: envelope.ciphertext)
        else {
            throw BackupCryptoError.invalidFormat
        }

        let useAAD: Bool
        switch envelope.version {
        case 1:
            guard (10_000...1_000_000).contains(envelope.iterations) else {
                throw BackupCryptoError.invalidFormat
            }
            useAAD = false
        case 2:
            guard (100_000...2_000_000).contains(envelope.iterations) else {
                throw BackupCryptoError.invalidFormat
            }
            useAAD = true
        default:
            throw BackupCryptoError.invalidFormat
        }

        let key = try deriveKey(password: password, salt: saltData, iterations: envelope.iterations)
        guard let sealedBox = try? AES.GCM.SealedBox(combined: combined) else {
            throw BackupCryptoError.invalidPasswordOrCorrupted
        }

        let plaintext: Data
        do {
            if useAAD {
                let aad = makeAAD(version: envelope.version, iterations: envelope.iterations, saltBase64: envelope.salt)
                plaintext = try AES.GCM.open(sealedBox, using: key, authenticating: aad)
            } else {
                plaintext = try AES.GCM.open(sealedBox, using: key)
            }
        } catch {
            throw BackupCryptoError.invalidPasswordOrCorrupted
        }

        return plaintext
    }

    public static func encrypt(state: PersistedAppState, password: String) throws -> Data {
        guard password.count >= minimumPasswordLength else {
            throw BackupCryptoError.passwordTooShort
        }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let plaintext = try encoder.encode(state)
        return try encryptData(plaintext, password: password)
    }

    public static func decrypt(data: Data, password: String) throws -> PersistedAppState {
        let plaintext = try decryptData(data, password: password)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        do {
            return try decoder.decode(PersistedAppState.self, from: plaintext)
        } catch {
            throw BackupCryptoError.invalidPasswordOrCorrupted
        }
    }

    private static func makeAAD(version: Int, iterations: Int, saltBase64: String) -> Data {
        Data("XenZVPN-Backup-v\(version)|\(iterations)|\(saltBase64)".utf8)
    }

    private static func randomSalt(byteCount: Int) throws -> Data {
        var salt = [UInt8](repeating: 0, count: byteCount)
        #if canImport(Security)
        guard SecRandomCopyBytes(kSecRandomDefault, salt.count, &salt) == errSecSuccess else {
            throw BackupCryptoError.encryptionFailed
        }
        #else
        var generator = SystemRandomNumberGenerator()
        for idx in salt.indices {
            salt[idx] = UInt8.random(in: 0...255, using: &generator)
        }
        #endif
        return Data(salt)
    }

    private static func deriveKey(password: String, salt: Data, iterations: Int) throws -> SymmetricKey {
        var passwordBytes = Array(password.utf8)
        let passwordCount = passwordBytes.count
        var derived = [UInt8](repeating: 0, count: 32)
        let derivedCount = derived.count
        defer {
            _ = passwordBytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
            _ = derived.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0) }
        }
        let status = passwordBytes.withUnsafeBytes { passPtr in
            salt.withUnsafeBytes { saltPtr in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passPtr.bindMemory(to: Int8.self).baseAddress,
                    passwordCount,
                    saltPtr.bindMemory(to: UInt8.self).baseAddress,
                    salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    &derived,
                    derivedCount
                )
            }
        }
        guard status == kCCSuccess else {
            throw BackupCryptoError.encryptionFailed
        }
        return SymmetricKey(data: derived)
    }
}
