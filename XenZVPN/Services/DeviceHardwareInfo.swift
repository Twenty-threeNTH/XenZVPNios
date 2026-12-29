import Darwin
import Foundation
import LocalAuthentication
import Network
import os
import UIKit
import XenZCore

struct HardwareTuningRecommendation: Sendable {
    let tunStack: TUNStack
    let tunMTU: Int
    let urlTestIntervalSeconds: Int
    let liveActivityEnabled: Bool
    let summary: String
}

enum DeviceHardwareInfo {
    static let networkExtensionMemoryBudgetBytes: Int64 = 50 * 1024 * 1024 // 50 MiB iOS Jetsam cap

    private final class CellularProbeBox: Sendable {
        private struct State {
            var resumed = false
            var cancelledBeforeAttach = false
            var monitor: NWPathMonitor?
            var continuation: CheckedContinuation<Bool, Never>?
            var timeoutWorkItem: DispatchWorkItem?
        }

        private let state: OSAllocatedUnfairLock<State>

        init(monitor: NWPathMonitor) {
            self.state = OSAllocatedUnfairLock(uncheckedState: State(monitor: monitor))
        }

        func attach(continuation: CheckedContinuation<Bool, Never>, timeout: TimeInterval, queue: DispatchQueue) {
            let workItem = DispatchWorkItem { [weak self] in
                self?.finish(false)
            }
            let monitorToStart: NWPathMonitor? = state.withLockUnchecked { s in
                if s.resumed || s.cancelledBeforeAttach || Task.isCancelled {
                    s.resumed = true
                    let mon = s.monitor
                    s.monitor = nil
                    mon?.pathUpdateHandler = nil
                    mon?.cancel()
                    return nil
                }
                s.continuation = continuation
                s.timeoutWorkItem = workItem
                return s.monitor
            }
            guard let monitorToStart else {
                continuation.resume(returning: false)
                return
            }
            monitorToStart.pathUpdateHandler = { [weak self] path in
                let isCellular = path.usesInterfaceType(.cellular)
                    && !path.usesInterfaceType(.wifi)
                    && !path.usesInterfaceType(.wiredEthernet)
                self?.finish(isCellular)
            }
            monitorToStart.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout, execute: workItem)
        }

        func cancel() {
            state.withLockUnchecked { s in
                s.cancelledBeforeAttach = true
            }
            finish(false)
        }

        func finish(_ isCellular: Bool) {
            let pending: (NWPathMonitor?, CheckedContinuation<Bool, Never>?, DispatchWorkItem?)? = state.withLockUnchecked { s in
                guard !s.resumed else { return nil }
                s.resumed = true
                let cont = s.continuation
                s.continuation = nil
                let mon = s.monitor
                s.monitor = nil
                let work = s.timeoutWorkItem
                s.timeoutWorkItem = nil
                return (mon, cont, work)
            }
            guard let (monitor, cont, workItem) = pending else { return }
            workItem?.cancel()
            monitor?.pathUpdateHandler = nil
            monitor?.cancel()
            cont?.resume(returning: isCellular)
        }
    }

    struct Snapshot: Sendable {
        let machineIdentifier: String
        let marketingName: String
        let chipName: String
        let architecture: String
        let totalCores: Int
        let performanceCores: Int
        let efficiencyCores: Int
        let physicalMemoryBytes: Int64
        let cryptoFeatures: [String]
        let thermalState: ProcessInfo.ThermalState
        let isLowPowerMode: Bool
        let maxDisplayFPS: Int
        let biometryLabel: String

        var cpuSummary: String {
            if performanceCores > 0 && efficiencyCores > 0 {
                return "\(totalCores) cores (\(performanceCores)P + \(efficiencyCores)E)"
            }
            return "\(totalCores) cores"
        }

        var cryptoSummary: String {
            cryptoFeatures.isEmpty ? "ARMv8 Crypto" : cryptoFeatures.joined(separator: " • ")
        }

        var thermalLabel: String {
            switch thermalState {
            case .nominal: return "Nominal"
            case .fair: return "Fair"
            case .serious: return "Serious"
            case .critical: return "Critical"
            @unknown default: return "Unknown"
            }
        }

        var displaySummary: String {
            maxDisplayFPS >= 120 ? "\(maxDisplayFPS) Hz (ProMotion)" : "\(maxDisplayFPS) Hz"
        }
    }

    static func current() -> Snapshot {
        let id = machineIdentifier()
        let (marketing, chip) = deviceProfile(for: id)
        let arch = detectArchitecture()
        let totalCores = ProcessInfo.processInfo.activeProcessorCount
        let pCores = sysctlInt("hw.perflevel0.physicalcpu") ?? 0
        let eCores = sysctlInt("hw.perflevel1.physicalcpu") ?? 0
        let ramBytes = Int64(ProcessInfo.processInfo.physicalMemory)
        let crypto = detectCryptoFeatures()
        let thermal = ProcessInfo.processInfo.thermalState
        let lowPower = ProcessInfo.processInfo.isLowPowerModeEnabled
        let fps = detectMaxDisplayFPS()
        let biometry = detectBiometryLabel()

        return Snapshot(
            machineIdentifier: id,
            marketingName: marketing,
            chipName: chip,
            architecture: arch,
            totalCores: totalCores,
            performanceCores: pCores,
            efficiencyCores: eCores,
            physicalMemoryBytes: ramBytes,
            cryptoFeatures: crypto,
            thermalState: thermal,
            isLowPowerMode: lowPower,
            maxDisplayFPS: fps,
            biometryLabel: biometry
        )
    }

    static func detectIsCellular() async -> Bool {
        let monitor = NWPathMonitor()
        let queue = DispatchQueue(label: "com.xenzvpn.ios.cellularprobe", qos: .utility)
        let box = CellularProbeBox(monitor: monitor)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                box.attach(continuation: continuation, timeout: 1.5, queue: queue)
            }
        } onCancel: {
            box.cancel()
        }
    }

    static func recommendedTuning(isCellular: Bool = false) -> HardwareTuningRecommendation {
        let ramBytes = Int64(ProcessInfo.processInfo.physicalMemory)
        let lowPower = ProcessInfo.processInfo.isLowPowerModeEnabled
        let thermal = ProcessInfo.processInfo.thermalState
        let constrainedHardware = ramBytes < (4 * 1024 * 1024 * 1024) || lowPower || thermal == .serious || thermal == .critical

        let mtu = isCellular ? 1360 : 0
        let mtuLabel = isCellular ? "1360 (Cellular)" : "Auto (4064)"
        if constrainedHardware {
            return HardwareTuningRecommendation(
                tunStack: .system,
                tunMTU: mtu,
                urlTestIntervalSeconds: 600,
                liveActivityEnabled: false,
                summary: "Tuned for lower memory & power usage: Xray-core v26.12.22 lightweight TUN stack, MTU \(mtuLabel), 10m urltest, Live Activity off."
            )
        }
        return HardwareTuningRecommendation(
            tunStack: .system,
            tunMTU: mtu,
            urlTestIntervalSeconds: 300,
            liveActivityEnabled: true,
            summary: "Tuned for Apple Silicon performance: Xray-core v26.12.22 lightweight TUN stack, MTU \(mtuLabel), 5m urltest."
        )
    }

    static func platformMetadataJSON() -> String {
        let id = machineIdentifier()
        let (marketing, chip) = deviceProfile(for: id)
        let ramMB = Int(ProcessInfo.processInfo.physicalMemory / (1024 * 1024))
        let payload: [String: Any] = [
            "device": marketing,
            "model": id,
            "chip": chip,
            "arch": detectArchitecture(),
            "ios": ProcessInfo.processInfo.operatingSystemVersionString,
            "ram_mb": ramMB,
            "cores": ProcessInfo.processInfo.activeProcessorCount,
            "crypto": detectCryptoFeatures(),
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]),
              let json = String(data: data, encoding: .utf8)
        else {
            return "{}"
        }
        return json
    }

    static func machineIdentifier() -> String {
        var systemInfo = utsname()
        uname(&systemInfo)
        let mirror = Mirror(reflecting: systemInfo.machine)
        let id = mirror.children.reduce(into: "") { result, element in
            guard let value = element.value as? Int8, value != 0 else { return }
            result.append(Character(UnicodeScalar(UInt8(value))))
        }
        return id.isEmpty ? "arm64" : id
    }

    private static func sysctlInt(_ name: String) -> Int? {
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctlbyname(name, &value, &size, nil, 0) == 0 else {
            return nil
        }
        return Int(value)
    }

    private static func detectArchitecture() -> String {
        if let subtype = sysctlInt("hw.cpusubtype"), (subtype & 0x00FF_FFFF) == 2 {
            return "arm64e"
        }
        return "arm64"
    }

    private static func detectCryptoFeatures() -> [String] {
        let candidates: [(key: String, label: String)] = [
            ("hw.optional.arm.FEAT_AES", "AES-GCM"),
            ("hw.optional.arm.FEAT_PMULL", "PMULL"),
            ("hw.optional.arm.FEAT_SHA256", "SHA-256"),
            ("hw.optional.arm.FEAT_SHA512", "SHA-512"),
            ("hw.optional.arm.FEAT_SHA3", "SHA-3"),
        ]
        return candidates.compactMap { entry in
            (sysctlInt(entry.key) ?? 0) > 0 ? entry.label : nil
        }
    }

    private static func detectMaxDisplayFPS() -> Int {
        guard Thread.isMainThread else { return 60 }
        return MainActor.assumeIsolated {
            if let windowScene = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene })
                .first
            {
                return max(60, windowScene.screen.maximumFramesPerSecond)
            }
            return 60
        }
    }

    private static func detectBiometryLabel() -> String {
        let context = LAContext()
        var error: NSError?
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        if #available(iOS 17.0, *), context.biometryType == .opticID {
            return "Optic ID"
        }
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        default: return "Passcode"
        }
    }

    private static func deviceProfile(for identifier: String) -> (marketing: String, chip: String) {
        switch identifier {
        case "i386", "x86_64", "arm64":
            return ("iOS Simulator", "Host Silicon")

        // iPhone 13 series (A15)
        case "iPhone14,4": return ("iPhone 13 mini", "Apple A15 Bionic")
        case "iPhone14,5": return ("iPhone 13", "Apple A15 Bionic")
        case "iPhone14,2": return ("iPhone 13 Pro", "Apple A15 Bionic")
        case "iPhone14,3": return ("iPhone 13 Pro Max", "Apple A15 Bionic")
        case "iPhone14,6": return ("iPhone SE (3rd gen)", "Apple A15 Bionic")

        // iPhone 14 series (A15 / A16)
        case "iPhone14,7": return ("iPhone 14", "Apple A15 Bionic")
        case "iPhone14,8": return ("iPhone 14 Plus", "Apple A15 Bionic")
        case "iPhone15,2": return ("iPhone 14 Pro", "Apple A16 Bionic")
        case "iPhone15,3": return ("iPhone 14 Pro Max", "Apple A16 Bionic")

        // iPhone 15 series (A16 / A17 Pro)
        case "iPhone15,4": return ("iPhone 15", "Apple A16 Bionic")
        case "iPhone15,5": return ("iPhone 15 Plus", "Apple A16 Bionic")
        case "iPhone16,1": return ("iPhone 15 Pro", "Apple A17 Pro")
        case "iPhone16,2": return ("iPhone 15 Pro Max", "Apple A17 Pro")

        // iPhone 16 series (A18 / A18 Pro)
        case "iPhone17,3": return ("iPhone 16", "Apple A18")
        case "iPhone17,4": return ("iPhone 16 Plus", "Apple A18")
        case "iPhone17,1": return ("iPhone 16 Pro", "Apple A18 Pro")
        case "iPhone17,2": return ("iPhone 16 Pro Max", "Apple A18 Pro")
        case "iPhone17,5": return ("iPhone 16e", "Apple A18")

        // iPhone 17 / Air series (A19 / A19 Pro)
        case "iPhone18,3": return ("iPhone 17", "Apple A19")
        case "iPhone18,4": return ("iPhone Air", "Apple A19 Pro")
        case "iPhone18,1": return ("iPhone 17 Pro", "Apple A19 Pro")
        case "iPhone18,2": return ("iPhone 17 Pro Max", "Apple A19 Pro")

        // Modern iPad Pro / Air / mini
        case "iPad13,4", "iPad13,5", "iPad13,6", "iPad13,7": return ("iPad Pro 11\" (M1)", "Apple M1")
        case "iPad13,8", "iPad13,9", "iPad13,10", "iPad13,11": return ("iPad Pro 12.9\" (M1)", "Apple M1")
        case "iPad13,16", "iPad13,17": return ("iPad Air (M1)", "Apple M1")
        case "iPad14,1", "iPad14,2": return ("iPad mini (6th gen)", "Apple A15 Bionic")
        case "iPad14,3", "iPad14,4": return ("iPad Pro 11\" (M2)", "Apple M2")
        case "iPad14,5", "iPad14,6": return ("iPad Pro 12.9\" (M2)", "Apple M2")
        case "iPad14,8", "iPad14,9": return ("iPad Air 11\" (M2)", "Apple M2")
        case "iPad14,10", "iPad14,11": return ("iPad Air 13\" (M2)", "Apple M2")
        case "iPad15,3", "iPad15,4": return ("iPad Air 11\" (M3)", "Apple M3")
        case "iPad15,5", "iPad15,6": return ("iPad Air 13\" (M3)", "Apple M3")
        case "iPad16,1", "iPad16,2": return ("iPad mini (A17 Pro)", "Apple A17 Pro")
        case "iPad16,3", "iPad16,4": return ("iPad Pro 11\" (M4)", "Apple M4")
        case "iPad16,5", "iPad16,6": return ("iPad Pro 13\" (M4)", "Apple M4")

        default:
            if identifier.hasPrefix("iPhone18,") { return (identifier, "Apple A19 Series") }
            if identifier.hasPrefix("iPhone17,") { return (identifier, "Apple A18 Series") }
            if identifier.hasPrefix("iPhone") { return (identifier, "Apple Silicon (arm64)") }
            if identifier.hasPrefix("iPad") { return (identifier, "Apple Silicon (arm64)") }
            return (identifier, "Apple Silicon (arm64)")
        }
    }
}
