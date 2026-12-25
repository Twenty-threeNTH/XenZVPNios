import Darwin
import Foundation
import LibXray
import NetworkExtension
import os.log
import XenZCore

public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.xenzvpn.ios.tunnel", category: "PacketTunnelProvider")
    private static let clearDNSCacheCommand = "CLEAR_DNS_CACHE"
    private static let resetNetworkCommand = "RESET_NETWORK"

    private let stateLock = NSLock()
    private let serviceQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.service")
    private let maintenanceQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.maintenance", qos: .utility)
    private let store = SharedContainerStore.shared

    private var storedPlatformInterface: TunnelPlatformInterface?
    private var platformInterface: TunnelPlatformInterface {
        withStateLock {
            if let existing = storedPlatformInterface {
                return existing
            }
            let created = TunnelPlatformInterface(self)
            storedPlatformInterface = created
            return created
        }
    }

    private var storedServiceStopped = false
    var isServiceStopped: Bool {
        get { withStateLock { storedServiceStopped } }
        set { withStateLock { storedServiceStopped = newValue } }
    }

    private var storedIPCStarted = false
    private var storedActiveTunFD: Int32 = -1
    private var storedActiveMTU: Int = 0
    private var storedActiveIPv6 = false
    private var activeConfigContent: String?
    private var memoryPressureSource: DispatchSourceMemoryPressure?
    private var lastNetworkResetAt: CFAbsoluteTime = 0
    private var lastWarningPressureAt: CFAbsoluteTime = 0
    private var lastCriticalPressureAt: CFAbsoluteTime = 0
    private var isSleeping = false
    private var pendingWakeNetworkReset = false

    override public init() {
        super.init()
    }

    deinit {
        cancelMemoryPressureMonitor()
    }

    private func withStateLock<T>(_ body: () -> T) -> T {
        stateLock.lock()
        defer { stateLock.unlock() }
        return body()
    }

    // MARK: - Tunnel Lifecycle

    override public func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let providedConfig = options?["configContent"] as? String
        let providedIPCSecret = options?["ipcSecret"] as? String
        let protoConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let protoConfigContent = protoConfig?["configContent"] as? String
        let protoUseLoopback = (protoConfig?["useLoopbackIPC"] as? Bool) == true
        let protoIPCSecret = protoConfig?["ipcSecret"] as? String
        let completionBox = UncheckedSendable(completionHandler)

        Task { [self] in
            do {
                try await startTunnelAsync(
                    providedConfig: providedConfig,
                    protoConfigContent: protoConfigContent,
                    providedIPCSecret: providedIPCSecret,
                    protoIPCSecret: protoIPCSecret,
                    protoUseLoopback: protoUseLoopback
                )
                completionBox.value(nil)
            } catch {
                store.saveLastTunnelError(error.localizedDescription)
                Self.logger.error("startTunnel failed: \(error.localizedDescription, privacy: .public)")
                completionBox.value(error)
            }
        }
    }

    private func startTunnelAsync(
        providedConfig: String?,
        protoConfigContent: String?,
        providedIPCSecret: String?,
        protoIPCSecret: String?,
        protoUseLoopback: Bool
    ) async throws {
        store.ensureDirectories()

        let configContent: String
        if let provided = providedConfig, !provided.isEmpty {
            configContent = provided
            try? store.saveActiveConfig(provided)
        } else if let fromProto = protoConfigContent, !fromProto.isEmpty {
            configContent = fromProto
            try? store.saveActiveConfig(fromProto)
        } else if let persisted = store.loadActiveConfig(), !persisted.isEmpty {
            configContent = persisted
        } else {
            throw makeError("Missing VPN configuration. Open XenZVPN and select a server node.")
        }

        let useLoopback = store.usesLoopbackIPC || protoUseLoopback
        let ipcSecret: String?
        if useLoopback {
            ipcSecret = providedIPCSecret.flatMap { $0.isEmpty ? nil : $0 }
                ?? protoIPCSecret.flatMap { $0.isEmpty ? nil : $0 }
                ?? store.loadOrCreateIPCSecret()
        } else {
            ipcSecret = nil
        }

        let (desiredMTU, desiredIPv6) = extractTunnelParameters(from: configContent)

        try await runOnServiceQueue { [self] () -> Void in
            store.clearLastTunnelError()
            cancelMemoryPressureMonitor()

            stopEngineLocked()
            if withStateLock({ storedIPCStarted }) {
                LibXrayStopIPCServer()
                withStateLock { storedIPCStarted = false }
            }

            isServiceStopped = false

            let setupOptions = LibXraySetupOptions()
            setupOptions.basePath = store.baseDirectory.path
            setupOptions.workingPath = store.workingDirectory.path
            setupOptions.tempPath = store.tempDirectory.path
            setupOptions.assetPath = store.workingDirectory.path
            setupOptions.ipcSocketPath = useLoopback ? "" : store.ipcSocketURL.path
            setupOptions.ipcListenPort = useLoopback ? SharedContainerStore.loopbackCommandPort : 0
            setupOptions.ipcSecret = useLoopback ? (ipcSecret ?? "") : ""
            setupOptions.logMaxLines = 350
            // 38 MiB Go soft limit leaves ~12 MiB headroom inside iOS Network Extension's 50 MiB Jetsam budget.
            setupOptions.memoryLimitMB = 38
            setupOptions.gcPercent = 50
            setupOptions.crashReportSource = "tunnel"

            var setupError: NSError?
            let setupOK = LibXraySetup(setupOptions, &setupError)
            if !setupOK || setupError != nil {
                isServiceStopped = true
                let reason = setupError?.localizedDescription ?? "unknown error"
                throw makeError("LibXray setup failed: \(reason)")
            }

            var ipcError: NSError?
            let ipcOK = LibXrayStartIPCServer(&ipcError)
            if !ipcOK || ipcError != nil {
                isServiceStopped = true
                let reason = ipcError?.localizedDescription ?? "unknown error"
                throw makeError("Failed to start Xray IPC server: \(reason)")
            }
            withStateLock { storedIPCStarted = true }

            let iface = platformInterface
            let tunFD: Int32
            do {
                tunFD = try runBlocking(timeout: 8.0) {
                    try await iface.configureTunnelNetworkSettings(mtu: desiredMTU, enableIPv6: desiredIPv6)
                }
            } catch {
                LibXrayStopIPCServer()
                withStateLock {
                    storedIPCStarted = false
                    storedServiceStopped = true
                }
                iface.reset()
                throw makeError("Failed to configure tunnel network settings: \(error.localizedDescription)")
            }

            var startError: NSError?
            let startOK = LibXrayStart(configContent, tunFD, &startError)
            if !startOK || startError != nil {
                LibXrayStopIPCServer()
                withStateLock {
                    storedIPCStarted = false
                    storedServiceStopped = true
                    storedActiveTunFD = -1
                    storedActiveMTU = 0
                    storedActiveIPv6 = false
                }
                iface.reset()
                let reason = startError?.localizedDescription ?? "unknown error"
                throw makeError("Failed to start Xray-core service: \(reason)")
            }

            withStateLock {
                activeConfigContent = configContent
                storedActiveTunFD = tunFD
                storedActiveMTU = desiredMTU
                storedActiveIPv6 = desiredIPv6
                isSleeping = false
                pendingWakeNetworkReset = false
            }

            iface.startNetworkPathMonitor()
            installMemoryPressureMonitor()
            writeMessage(
                "(XenZVPN) Tunnel started with Xray-core \(LibXrayVersion()) (\(LibXrayGoVersion())) [MTU: \(desiredMTU), IPv6: \(desiredIPv6 ? "on" : "off"), IPC: \(useLoopback ? "TCP" : "Unix")]"
            )
            persistWidgetStatus(isConnected: true, statusText: "Connected")
        }
    }

    override public func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let completionBox = UncheckedSendable(completionHandler)
        Task { [self] in
            writeMessage("(XenZVPN) stopping tunnel, reason: \(reason.rawValue)")
            let hadIPCServer = (try? await runOnServiceQueue { [self] () -> Bool in
                isServiceStopped = true
                cancelMemoryPressureMonitor()
                stopEngineLocked()
                persistWidgetStatus(isConnected: false, statusText: "Disconnected")
                return withStateLock { storedIPCStarted }
            }) ?? false

            if hadIPCServer {
                try? await Task.sleep(nanoseconds: 100 * NSEC_PER_MSEC)
                _ = try? await runOnServiceQueue { [self] () -> Void in
                    let shouldStop = withStateLock { () -> Bool in
                        guard storedServiceStopped, storedIPCStarted else { return false }
                        storedIPCStarted = false
                        return true
                    }
                    if shouldStop {
                        LibXrayStopIPCServer()
                    }
                }
            }
            completionBox.value()
        }
    }

    // MARK: - App Messages & Zero-Teardown Hot-Reload

    override public func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let completionBox = UncheckedSendable(completionHandler)
        Task { [self] in
            do {
                guard let rawPayload = String(data: messageData, encoding: .utf8) else {
                    completionBox.value?("Invalid UTF-8 payload".data(using: .utf8))
                    return
                }
                let trimmed = rawPayload.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else {
                    completionBox.value?("Empty configuration payload".data(using: .utf8))
                    return
                }

                if matchesControlCommand(trimmed, expected: Self.clearDNSCacheCommand) {
                    guard !isServiceStopped else {
                        completionBox.value?("Tunnel service is already stopped.".data(using: .utf8))
                        return
                    }
                    writeMessage("(XenZVPN) Clearing DNS cache on app request")
                    platformInterface.clearDNSCache()
                    _ = await resetNetworkOnMaintenanceQueue()
                    completionBox.value?(nil)
                    return
                }

                if matchesControlCommand(trimmed, expected: Self.resetNetworkCommand) {
                    guard !isServiceStopped else {
                        completionBox.value?("Tunnel service is already stopped.".data(using: .utf8))
                        return
                    }
                    writeMessage("(XenZVPN) Resetting network sockets on app request")
                    if let errorMessage = await resetNetworkOnMaintenanceQueue() {
                        completionBox.value?(errorMessage.data(using: .utf8))
                    } else {
                        completionBox.value?(nil)
                    }
                    return
                }

                try await reloadService(newConfig: rawPayload)
                completionBox.value?(nil)
            } catch {
                completionBox.value?(error.localizedDescription.data(using: .utf8))
            }
        }
    }

    func reloadService(newConfig: String? = nil) async throws {
        try await runOnServiceQueue { [self] () -> Void in
            guard !isServiceStopped else {
                throw makeError("Service is already stopped.")
            }
            if let newConfig {
                withStateLock { activeConfigContent = newConfig }
                try? store.saveActiveConfig(newConfig)
            }
            guard let configContent = withStateLock({ activeConfigContent }) ?? store.loadActiveConfig() else {
                throw makeError("Missing configuration for reload.")
            }

            let (desiredMTU, desiredIPv6) = extractTunnelParameters(from: configContent)
            let current = withStateLock {
                (tunFD: storedActiveTunFD, mtu: storedActiveMTU, ipv6: storedActiveIPv6)
            }
            let needsNetworkSettingsUpdate = current.tunFD < 0
                || current.mtu != desiredMTU
                || current.ipv6 != desiredIPv6

            let targetTunFD: Int32
            if needsNetworkSettingsUpdate {
                reasserting = true
                defer { reasserting = false }
                let iface = platformInterface
                targetTunFD = try runBlocking(timeout: 8.0) {
                    try await iface.configureTunnelNetworkSettings(mtu: desiredMTU, enableIPv6: desiredIPv6)
                }
            } else {
                // Fast zero-teardown hot-reload: Xray duplicates tunFD via F_DUPFD_CLOEXEC,
                // so utun remains intact and reloads in ~35ms without dropping system routes.
                let liveFD = platformInterface.resolveTunnelFileDescriptor()
                targetTunFD = liveFD >= 0 ? liveFD : current.tunFD
            }

            var reloadError: NSError?
            let reloadOK = LibXrayReload(configContent, targetTunFD, &reloadError)
            if !reloadOK || reloadError != nil {
                let reason = reloadError?.localizedDescription ?? "unknown error"
                throw makeError("Failed to reload Xray-core service: \(reason)")
            }

            withStateLock {
                storedActiveTunFD = targetTunFD
                storedActiveMTU = desiredMTU
                storedActiveIPv6 = desiredIPv6
            }
            writeMessage(
                "(XenZVPN) Xray-core reloaded [mode: \(needsNetworkSettingsUpdate ? "network-reconfigure" : "fast-hot-reload"), MTU: \(desiredMTU), IPv6: \(desiredIPv6 ? "on" : "off")]"
            )
        }
    }

    func stopService() {
        serviceQueue.sync {
            isServiceStopped = true
            cancelMemoryPressureMonitor()
            stopEngineLocked()
        }
    }

    private func stopEngineLocked() {
        if LibXrayIsRunning() {
            var stopError: NSError?
            let stopped = LibXrayStop(&stopError)
            if !stopped, let stopError {
                writeMessage("(XenZVPN) stop service warning: \(stopError.localizedDescription)", level: 3)
            }
        }
        withStateLock {
            storedActiveTunFD = -1
            storedActiveMTU = 0
            storedActiveIPv6 = false
            isSleeping = false
            pendingWakeNetworkReset = false
        }
        platformInterface.reset()
    }

    // MARK: - Sleep / Wake & Network Path Changes

    override public func sleep(completionHandler: @escaping () -> Void) {
        withStateLock {
            isSleeping = true
            pendingWakeNetworkReset = false
        }
        let completionBox = UncheckedSendable(completionHandler)
        maintenanceQueue.async { [self] in
            if !isServiceStopped {
                LibXrayFreeMemory()
            }
            completionBox.value()
        }
    }

    override public func wake() {
        let shouldReset = withStateLock { () -> Bool in
            isSleeping = false
            let pending = pendingWakeNetworkReset
            pendingWakeNetworkReset = false
            return pending && !storedServiceStopped
        }
        if shouldReset {
            resetNetworkDebounced(reason: "wake after network change")
        }
    }

    func handleNetworkPathChange(reason: String) {
        let sleeping = withStateLock { () -> Bool in
            guard !storedServiceStopped else { return true }
            if isSleeping {
                pendingWakeNetworkReset = true
                return true
            }
            return false
        }
        if !sleeping {
            resetNetworkDebounced(reason: reason)
        }
    }

    func resetNetworkDebounced(reason: String = "network path change") {
        let now = CFAbsoluteTimeGetCurrent()
        let shouldReset = withStateLock { () -> Bool in
            guard !storedServiceStopped,
                  now - lastNetworkResetAt >= 1.5
            else {
                return false
            }
            lastNetworkResetAt = now
            return true
        }
        guard shouldReset else { return }

        maintenanceQueue.async { [self] in
            guard !isServiceStopped else { return }
            writeMessage("(XenZVPN) Resetting outbound sockets (\(reason))")
            _ = LibXrayResetNetwork(nil)
        }
    }

    private func resetNetworkOnMaintenanceQueue() async -> String? {
        await withCheckedContinuation { (continuation: CheckedContinuation<String?, Never>) in
            maintenanceQueue.async {
                var resetError: NSError?
                let ok = LibXrayResetNetwork(&resetError)
                if !ok || resetError != nil {
                    continuation.resume(returning: resetError?.localizedDescription ?? "Failed to reset network sockets.")
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }
    }

    // MARK: - Memory Pressure Guard (50 MiB Jetsam Budget)

    private static func currentMemoryFootprintBytes() -> UInt64? {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        guard result == KERN_SUCCESS else { return nil }
        return info.phys_footprint
    }

    private func installMemoryPressureMonitor() {
        let source = DispatchSource.makeMemoryPressureSource(
            eventMask: [.warning, .critical],
            queue: maintenanceQueue
        )
        source.setEventHandler { [weak self] in
            self?.handleMemoryPressureEvent()
        }
        let previous = withStateLock { () -> DispatchSourceMemoryPressure? in
            let old = memoryPressureSource
            memoryPressureSource = source
            return old
        }
        previous?.cancel()
        source.resume()
    }

    private func cancelMemoryPressureMonitor() {
        let source = withStateLock { () -> DispatchSourceMemoryPressure? in
            let existing = memoryPressureSource
            memoryPressureSource = nil
            return existing
        }
        source?.cancel()
    }

    private func handleMemoryPressureEvent() {
        let event = withStateLock { () -> DispatchSource.MemoryPressureEvent? in
            guard !storedServiceStopped, let source = memoryPressureSource else {
                return nil
            }
            return source.data
        }
        guard let event else { return }
        handleMemoryPressure(event)
    }

    private func handleMemoryPressure(_ event: DispatchSource.MemoryPressureEvent) {
        let now = CFAbsoluteTimeGetCurrent()
        let criticalFootprintThreshold: UInt64 = 43 * 1024 * 1024
        let footprint = Self.currentMemoryFootprintBytes()
        let footprintLabel = footprint.map { String(format: "%.1f MB", Double($0) / (1024 * 1024)) } ?? "unknown"

        if event.contains(.critical) {
            guard !isServiceStopped else { return }

            // Always reclaim idle Go heap pages on critical pressure (non-destructive).
            LibXrayFreeMemory()

            if let footprint, footprint >= criticalFootprintThreshold {
                let shouldReset = withStateLock { () -> Bool in
                    guard !storedServiceStopped,
                          now - lastCriticalPressureAt >= 15.0
                    else {
                        return false
                    }
                    lastCriticalPressureAt = now
                    return true
                }
                guard shouldReset else { return }

                let message = "High tunnel memory footprint (\(footprintLabel)); preemptively reset tunnel sockets to prevent iOS Jetsam termination."
                Self.logger.error("\(message, privacy: .public)")
                store.saveLastTunnelError(message)
                writeMessage("(XenZVPN) Critical tunnel memory pressure (\(footprintLabel)) — resetting network sockets to preempt iOS Jetsam OOM", level: 2)
                _ = LibXrayResetNetwork(nil)
                LibXrayFreeMemory()
                return
            }

            // System-wide iOS critical pressure while the tunnel itself has headroom (< 43 MiB, e.g. foreground Speedtest).
            let shouldLog = withStateLock { () -> Bool in
                guard !storedServiceStopped, now - lastWarningPressureAt >= 10.0 else {
                    return false
                }
                lastWarningPressureAt = now
                return true
            }
            guard shouldLog else { return }

            Self.logger.warning("System critical memory pressure received, but tunnel footprint is \(footprintLabel, privacy: .public) (< 43 MB); freed Go memory and kept active sockets alive.")
            writeMessage("(XenZVPN) System memory pressure (tunnel \(footprintLabel)) — freed Go memory, keeping active sockets alive", level: 3)
            return
        }

        if event.contains(.warning) {
            let shouldFree = withStateLock { () -> Bool in
                guard !storedServiceStopped, now - lastWarningPressureAt >= 10.0 else {
                    return false
                }
                lastWarningPressureAt = now
                return true
            }
            guard shouldFree else { return }

            LibXrayFreeMemory()
            Self.logger.warning("Memory pressure warning received (tunnel \(footprintLabel, privacy: .public)); triggered Xray-core FreeMemory (38 MiB soft limit active).")
            writeMessage("(XenZVPN) Memory pressure warning (tunnel \(footprintLabel)) — freed Go memory (38 MiB soft limit active)", level: 3)
        }
    }

    // MARK: - Config Parsing & Helpers

    private func extractTunnelParameters(from configContent: String) -> (mtu: Int, enableIPv6: Bool) {
        let settings = store.loadSettings()
        var resolvedMTU = XrayConfigGenerator.effectiveTUNMTU(for: settings)
        var resolvedIPv6 = settings.enableIPv6

        guard let data = configContent.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return (resolvedMTU, resolvedIPv6)
        }

        if let inbounds = root["inbounds"] as? [[String: Any]] {
            let tunInbound = inbounds.first(where: { ($0["protocol"] as? String)?.lowercased() == "tun" })
                ?? inbounds.first(where: { ($0["tag"] as? String) == "tun-in" })
            if let tunSettings = tunInbound?["settings"] as? [String: Any],
               let rawMTU = (tunSettings["mtu"] as? NSNumber)?.intValue,
               rawMTU > 0
            {
                resolvedMTU = max(1280, min(9000, rawMTU))
            }
        }

        if let dns = root["dns"] as? [String: Any],
           let queryStrategy = (dns["queryStrategy"] as? String)?
               .trimmingCharacters(in: .whitespacesAndNewlines)
               .lowercased(),
           !queryStrategy.isEmpty
        {
            switch queryStrategy {
            case "useipv4", "useip4":
                resolvedIPv6 = false
            case "useip", "useipv6", "useip6":
                resolvedIPv6 = true
            default:
                break
            }
        } else if let fakeDnsList = (root["fakeDns"] as? [[String: Any]]) ?? (root["fakedns"] as? [[String: Any]]) {
            if fakeDnsList.contains(where: { ($0["ipPool"] as? String)?.contains(":") == true }) {
                resolvedIPv6 = true
            }
        }

        return (resolvedMTU, resolvedIPv6)
    }

    private func matchesControlCommand(_ trimmed: String, expected: String) -> Bool {
        if trimmed == expected {
            return true
        }
        guard trimmed.hasPrefix("{"),
              let data = trimmed.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return false
        }
        let command = (object["cmd"] as? String)
            ?? (object["command"] as? String)
            ?? (object["action"] as? String)
        return command == expected
    }

    func writeMessage(_ message: String, level: Int32 = 4) {
        LibXrayWriteLog(level, message)
    }

    private func persistWidgetStatus(isConnected: Bool, statusText: String) {
        if let existing = store.loadWidgetStatus() {
            store.saveWidgetStatus(WidgetVPNStatus(
                isConnected: isConnected,
                statusText: statusText,
                activeServerName: existing.activeServerName,
                activeProtocol: existing.activeProtocol,
                routingMode: existing.routingMode,
                quotaSummary: existing.quotaSummary,
                updatedAt: Date()
            ))
            return
        }
        let state = store.loadAppState()
        let activeNode = state.activeNodeID.flatMap { id in
            state.subscriptions.flatMap(\.nodes).first(where: { $0.id == id })
        }
        let activeSub = state.activeSubscriptionID.flatMap { id in
            state.subscriptions.first(where: { $0.id == id })
        } ?? state.subscriptions.first
        let quotaSummary: String? = {
            guard let info = activeSub?.userInfo else { return nil }
            if info.total > 0 {
                return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
            }
            return SubscriptionUserInfo.formatBytes(info.usedBytes)
        }()
        let serverName = state.settings.autoSelectFastest
            ? "Auto (Fastest)"
            : (activeNode?.name ?? "XenZVPN")
        let protocolTag = state.settings.autoSelectFastest
            ? "AUTO"
            : (activeNode?.protocol.shortTag ?? "")
        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: isConnected,
            statusText: statusText,
            activeServerName: serverName,
            activeProtocol: protocolTag,
            routingMode: state.settings.routingMode,
            quotaSummary: quotaSummary,
            updatedAt: Date()
        ))
    }

    private func runOnServiceQueue<T: Sendable>(_ body: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            serviceQueue.async {
                continuation.resume(with: Result { try body() })
            }
        }
    }

    private func makeError(_ message: String) -> NSError {
        NSError(domain: "com.xenzvpn.ios.tunnel", code: 1, userInfo: [
            NSLocalizedDescriptionKey: message,
        ])
    }
}
