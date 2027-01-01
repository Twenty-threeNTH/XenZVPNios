import CryptoKit
import Foundation
import LocalAuthentication
import Security
import UIKit
import XenZCore

@MainActor
final class BiometricAuthManager: ObservableObject {
    @Published private(set) var isLocked = false
    @Published private(set) var biometryType: LABiometryType = .none
    @Published private(set) var lastError: String?
    @Published private(set) var enrollmentChangedWarning = false

    /// Convenience alias matching error presentation bindings.
    var authError: String? { lastError }

    static let minimumInactiveLockSeconds: TimeInterval = 3.0
    private static let biometricKeychainService = "com.xenzvpn.ios.biometric"
    private static let domainStateKeychainAccount = "domain_state_sha256_v1"

    private var isAuthenticating = false
    private var inactiveSinceUptime: TimeInterval?

    init() {
        refreshBiometryType()
    }

    var biometryDisplayName: String {
        if #available(iOS 17.0, *), biometryType == .opticID {
            return "Optic ID"
        }
        switch biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        default: return "Passcode"
        }
    }

    var biometryIcon: String {
        if #available(iOS 17.0, *), biometryType == .opticID {
            return "opticid"
        }
        switch biometryType {
        case .faceID: return "faceid"
        case .touchID: return "touchid"
        default: return "lock.fill"
        }
    }

    var canAuthenticateDevice: Bool {
        let context = LAContext()
        var error: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error)
    }

    /// Evaluates whether the device can safely enable App Lock or Secret Lock,
    /// explicitly reporting `LAError.passcodeNotSet` during setup.
    func validateSetupAvailability() -> (allowed: Bool, message: String?) {
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
            biometryType = context.biometryType
            lastError = nil
            return (true, nil)
        }
        let message = Self.describeEvaluationError(error, isSetupCheck: true)
        lastError = message
        return (false, message)
    }

    func refreshBiometryType() {
        let context = LAContext()
        var error: NSError?
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        biometryType = context.biometryType
    }

    func noteInactive() {
        if !isLocked && !isAuthenticating && inactiveSinceUptime == nil {
            inactiveSinceUptime = ProcessInfo.processInfo.systemUptime
        }
    }

    func lockIfInactiveTooLong(appLockEnabled: Bool, timeout: AppLockTimeout = .immediate) {
        defer { inactiveSinceUptime = nil }
        guard appLockEnabled, !isLocked, !isAuthenticating, let since = inactiveSinceUptime else { return }
        guard let threshold = timeout.seconds else { return } // .never
        let elapsed = ProcessInfo.processInfo.systemUptime - since
        if threshold <= 0 || elapsed >= threshold {
            isLocked = true
            lastError = nil
        }
    }

    func lockIfNeeded(appLockEnabled: Bool, timeout: AppLockTimeout = .immediate) {
        guard appLockEnabled else {
            inactiveSinceUptime = nil
            return
        }
        guard let threshold = timeout.seconds else {
            // .never: never auto-lock on background/inactive
            inactiveSinceUptime = nil
            return
        }
        if threshold <= 0 {
            inactiveSinceUptime = nil
            isLocked = true
            lastError = nil
            return
        }
        if let since = inactiveSinceUptime {
            if ProcessInfo.processInfo.systemUptime - since >= threshold {
                inactiveSinceUptime = nil
                isLocked = true
                lastError = nil
            }
        } else if !isLocked && !isAuthenticating && UIApplication.shared.applicationState != .active {
            inactiveSinceUptime = ProcessInfo.processInfo.systemUptime
        }
    }

    func unlock() async {
        let ok = await authenticate(reason: "Unlock XenZVPN to access your servers and settings.")
        if ok {
            inactiveSinceUptime = nil
            isLocked = false
            lastError = nil
        }
    }

    /// Always fails CLOSED when `.deviceOwnerAuthentication` cannot be evaluated or fails.
    /// Verifies biometric enrollment domain state hash against Keychain and requires
    /// device Passcode re-verification when enrollment has changed.
    func authenticate(reason: String) async -> Bool {
        guard !isAuthenticating else { return false }
        isAuthenticating = true
        defer { isAuthenticating = false }

        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            lastError = Self.describeEvaluationError(error, isSetupCheck: false)
            return false
        }
        biometryType = context.biometryType

        let currentDomainHash = Self.currentBiometricDomainStateHash()
        let storedDomainHash = Self.loadStoredDomainStateHash()
        let enrollmentChanged: Bool = {
            guard let storedDomainHash, let currentDomainHash else { return false }
            return storedDomainHash != currentDomainHash
        }()

        let effectiveReason: String
        if enrollmentChanged {
            enrollmentChangedWarning = true
            context.localizedFallbackTitle = "Enter Passcode"
            context.touchIDAuthenticationAllowableReuseDuration = 0
            effectiveReason = "Biometric enrollment changed. Enter your device Passcode to confirm."
        } else {
            effectiveReason = reason
        }

        do {
            let success = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: effectiveReason)
            guard success else {
                lastError = "Authentication failed. Please try again."
                return false
            }
            if let currentDomainHash {
                if storedDomainHash == nil || enrollmentChanged {
                    let saved = Self.saveDomainStateHash(currentDomainHash)
                    if enrollmentChanged && saved {
                        enrollmentChangedWarning = false
                    }
                }
            }
            lastError = nil
            return true
        } catch let laError as LAError {
            lastError = Self.describeLAError(laError, isSetupCheck: false)
            return false
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    // MARK: - Biometric Enrollment Guard (Keychain)

    private static func currentBiometricDomainStateHash() -> String? {
        let bioContext = LAContext()
        var bioError: NSError?
        _ = bioContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioError)
        guard let domainState = bioContext.evaluatedPolicyDomainState, !domainState.isEmpty else {
            return nil
        }
        let digest = SHA256.hash(data: domainState)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private static func domainStateKeychainQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: biometricKeychainService,
            kSecAttrAccount as String: domainStateKeychainAccount,
        ]
    }

    private static func loadStoredDomainStateHash() -> String? {
        var query = domainStateKeychainQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let data = item as? Data,
              let hash = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              hash.count == 64
        else {
            return nil
        }
        return hash
    }

    @discardableResult
    private static func saveDomainStateHash(_ hash: String) -> Bool {
        guard let data = hash.data(using: .utf8) else { return false }
        let query = domainStateKeychainQuery()
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            return SecItemAdd(addQuery as CFDictionary, nil) == errSecSuccess
        }
        return updateStatus == errSecSuccess
    }

    private static func describeEvaluationError(_ error: NSError?, isSetupCheck: Bool) -> String {
        if let error, error.domain == LAErrorDomain, let code = LAError.Code(rawValue: error.code) {
            return describeLAErrorCode(code, isSetupCheck: isSetupCheck, fallback: error.localizedDescription)
        }
        if isSetupCheck {
            return "Set an iOS device Passcode in Settings → Face ID & Passcode before enabling App Lock."
        }
        return error?.localizedDescription ?? "Device authentication is unavailable. Configure an iOS Passcode in Settings to unlock."
    }

    private static func describeLAError(_ error: LAError, isSetupCheck: Bool) -> String {
        describeLAErrorCode(error.code, isSetupCheck: isSetupCheck, fallback: error.localizedDescription)
    }

    private static func describeLAErrorCode(_ code: LAError.Code, isSetupCheck: Bool, fallback: String) -> String {
        switch code {
        case .passcodeNotSet:
            return isSetupCheck
                ? "Cannot enable App Lock: no iOS device Passcode is set. Set a Passcode in iOS Settings first."
                : "Authentication blocked: no iOS device Passcode is set. Configure a Passcode in iOS Settings to unlock."
        case .biometryLockout:
            return "Biometrics temporarily locked. Enter your iOS device Passcode to unlock."
        case .biometryNotEnrolled:
            return "Biometrics not enrolled. Use your iOS device Passcode to authenticate."
        case .biometryNotAvailable:
            return "Biometrics unavailable on this device. Ensure an iOS Passcode is enabled."
        case .userCancel, .appCancel, .systemCancel:
            return "Authentication was canceled."
        default:
            return fallback.isEmpty ? "Device authentication failed." : fallback
        }
    }
}
