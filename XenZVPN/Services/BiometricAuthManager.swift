import Foundation
import LocalAuthentication

@MainActor
final class BiometricAuthManager: ObservableObject {
    @Published private(set) var isLocked = false
    @Published private(set) var biometryType: LABiometryType = .none
    @Published private(set) var lastError: String?

    /// Convenience alias matching error presentation bindings.
    var authError: String? { lastError }

    static let minimumInactiveLockSeconds: TimeInterval = 3.0

    private var isAuthenticating = false
    private var inactiveSince: Date?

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
        if !isLocked && !isAuthenticating && inactiveSince == nil {
            inactiveSince = Date()
        }
    }

    func lockIfInactiveTooLong(appLockEnabled: Bool) {
        defer { inactiveSince = nil }
        guard appLockEnabled, !isLocked, !isAuthenticating, let since = inactiveSince else { return }
        if Date().timeIntervalSince(since) >= Self.minimumInactiveLockSeconds {
            isLocked = true
            lastError = nil
        }
    }

    func lockIfNeeded(appLockEnabled: Bool) {
        inactiveSince = nil
        if appLockEnabled {
            isLocked = true
            lastError = nil
        }
    }

    func unlock() async {
        let ok = await authenticate(reason: "Unlock XenZVPN to access your servers and settings.")
        if ok {
            inactiveSince = nil
            isLocked = false
            lastError = nil
        }
    }

    /// Always fails CLOSED when `.deviceOwnerAuthentication` cannot be evaluated or fails.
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

        do {
            let success = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            lastError = success ? nil : "Authentication failed. Please try again."
            return success
        } catch let laError as LAError {
            lastError = Self.describeLAError(laError, isSetupCheck: false)
            return false
        } catch {
            lastError = error.localizedDescription
            return false
        }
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
