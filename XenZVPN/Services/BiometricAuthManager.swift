import Foundation
import LocalAuthentication

@MainActor
final class BiometricAuthManager: ObservableObject {
    @Published private(set) var isLocked = false
    @Published private(set) var biometryType: LABiometryType = .none
    @Published private(set) var lastError: String?

    private var isAuthenticating = false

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

    func refreshBiometryType() {
        let context = LAContext()
        var error: NSError?
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        biometryType = context.biometryType
    }

    func lockIfNeeded(appLockEnabled: Bool) {
        if appLockEnabled {
            isLocked = true
            lastError = nil
        }
    }

    func unlock() async {
        let ok = await authenticate(reason: "Unlock XenZVPN to access your servers and settings.")
        if ok {
            isLocked = false
            lastError = nil
        }
    }

    func authenticate(reason: String) async -> Bool {
        guard !isAuthenticating else { return false }
        isAuthenticating = true
        defer { isAuthenticating = false }

        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            lastError = error?.localizedDescription ?? "Device authentication unavailable."
            return true
        }
        biometryType = context.biometryType

        do {
            let success = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            lastError = success ? nil : "Authentication failed."
            return success
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }
}
