import Darwin
import Foundation
@preconcurrency import LibXray
@preconcurrency import NetworkExtension
import os
import XenZCore

public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.xenzvpn.ios.tunnel", category: "PacketTunnelProvider")
    private static let clearDNSCacheCommand = "CLEAR_DNS_CACHE"
    private static let resetNetworkCommand = "RESET_NETWORK"

    // Jetsam memory guard budget inside iOS Network Extension's 50 MiB ceiling.
    private static let xrayMemoryLimitMB: Int32 = 30
    private static let xrayGCPercent: Int32 = 30
    private static let proactiveFootprintThresholdBytes: UInt64 = 36 * 1024 * 1024
    private static let criticalFootprintThresholdBytes: UInt64 = 42 * 1024 * 1024
    private static let footprintCheckIntervalSeconds: Int = 15
    private static let proactiveFreeCooldownSeconds: CFAbsoluteTime = 15.0
    private static let criticalResetCooldownSeconds: CFAbsoluteTime = 15.0
    private static let warningPressureCooldownSeconds: CFAbsoluteTime = 10.0

    private struct TunnelParameters: Equatable, Sendable {
        let mtu: Int
        let enableIPv6: Bool
        let bypassAPNs: Bool
        let blockIPv6Leaks: Bool
    }

    private struct ActiveNetworkState: Sendable {
        let tunFD: Int32
        let mtu: Int
        let enableIPv6: Bool
        let bypassAPNs: Bool
        let blockIPv6Leaks: Bool
    }

    private struct MemoryMonitorsSnapshot: Sendable {
        let pressureSource: UncheckedSendable<any DispatchSourceMemoryPressure>?
        let footprintTimer: UncheckedSendable<any DispatchSourceTimer>?
    }

    private struct TunnelState: Sendable {
        var platformInterface: TunnelPlatformInterface?
        var isServiceStopped = false
        var ipcStarted = false
        var activeTunFD: Int32 = -1
        var activeMTU: Int = 0
        var activeIPv6 = false
        var activeBypassAPNs = true
        var activeBlockIPv6Leaks = true
        var activeConfigContent: String?
        var memoryPressureSource: UncheckedSendable<any DispatchSourceMemoryPressure>?
        var footprintTimer: UncheckedSendable<any DispatchSourceTimer>?
        var lastNetworkResetAt: CFAbsoluteTime = 0
        var lastProactiveFreeAt: CFAbsoluteTime = 0
        var lastWarningPressureAt: CFAbsoluteTime = 0
        var lastCriticalPressureAt: CFAbsoluteTime = 0
        var isSleeping = false
        var pendingWakeNetworkReset = false
    }

    private let state = OSAllocatedUnfairLock(initialState: TunnelState())
    private let serviceQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.service")
    private let maintenanceQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.maintenance", qos: .utility)
    private let store = SharedContainerStore.shared

    private var platformInterface: TunnelPlatformInterface {
        state.withLock { state in
            if let existing = state.platformInterface {
                return existing
            }
            let created = TunnelPlatformInterface(self)
            state.platformInterface = created
            return created
        }
    }

    var isServiceStopped: Bool {
        get { state.withLock { $0.isServiceStopped } }
        set { state.withLock { $0.isServiceStopped = newValue } }
    }

    override public init() {
        super.init()
    }

    deinit {
        cancelMemoryMonitors()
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
        let resolvedIPCSecret = resolveIPCSecret(
            providedIPCSecret: providedIPCSecret,
            protoIPCSecret: protoIPCSecret
        )
        let desired = extractTunnelParameters(from: configContent)

        try await runOnServiceQueue { [self] () -> Void in
            store.clearLastTunnelError()
            cancelMemoryMonitors()

            stopEngineLocked()
            let shouldStopExistingIPC = state.withLock { state -> Bool in
                guard state.ipcStarted else { return false }
                state.ipcStarted = false
                return true
            }
            if shouldStopExistingIPC {
                LibXrayStopIPCServer()
            }

            isServiceStopped = false

            let setupOptions = LibXraySetupOptions()
            setupOptions.basePath = store.baseDirectory.path
            setupOptions.workingPath = store.workingDirectory.path
            setupOptions.tempPath = store.tempDirectory.path
            setupOptions.assetPath = store.workingDirectory.path
            setupOptions.ipcSocketPath = useLoopback ? "" : store.ipcSocketURL.path
            setupOptions.ipcListenPort = useLoopback ? SharedContainerStore.loopbackCommandPort : 0
            // Always enforce Bearer authentication for both Unix domain socket and loopback TCP IPC.
            setupOptions.ipcSecret = resolvedIPCSecret
            setupOptions.logMaxLines = 350
            // 30 MiB Go soft limit + 30% GC leaves ~20 MiB headroom inside iOS Network Extension's 50 MiB Jetsam budget.
            setupOptions.memoryLimitMB = Self.xrayMemoryLimitMB
            setupOptions.gcPercent = Self.xrayGCPercent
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
            state.withLock { $0.ipcStarted = true }

            let iface = platformInterface
            let tunFD: Int32
            do {
                tunFD = try runBlocking(timeout: 8.0) {
                    try await iface.configureTunnelNetworkSettings(
                        mtu: desired.mtu,
                        enableIPv6: desired.enableIPv6,
                        bypassAPNs: desired.bypassAPNs,
                        blockIPv6Leaks: desired.blockIPv6Leaks
                    )
                }
            } catch {
                LibXrayStopIPCServer()
                state.withLock { state in
                    state.ipcStarted = false
                    state.isServiceStopped = true
                }
                iface.reset()
                throw makeError("Failed to configure tunnel network settings: \(error.localizedDescription)")
            }

            var startError: NSError?
            let startOK = LibXrayStart(configContent, tunFD, &startError)
            if !startOK || startError != nil {
                LibXrayStopIPCServer()
                state.withLock { state in
                    state.ipcStarted = false
                    state.isServiceStopped = true
                    state.activeTunFD = -1
                    state.activeMTU = 0
                    state.activeIPv6 = false
                    state.activeBypassAPNs = true
                    state.activeBlockIPv6Leaks = true
                }
                iface.reset()
                let reason = startError?.localizedDescription ?? "unknown error"
                throw makeError("Failed to start Xray-core service: \(reason)")
            }

            state.withLock { state in
                state.activeConfigContent = configContent
                state.activeTunFD = tunFD
                state.activeMTU = desired.mtu
                state.activeIPv6 = desired.enableIPv6
                state.activeBypassAPNs = desired.bypassAPNs
                state.activeBlockIPv6Leaks = desired.blockIPv6Leaks
                state.isSleeping = false
                state.pendingWakeNetworkReset = false
            }

            iface.startNetworkPathMonitor()
            installMemoryMonitors()
            let ipv6Summary = desired.enableIPv6 ? "on" : (desired.blockIPv6Leaks ? "sinkhole" : "off")
            writeMessage(
                "(XenZVPN) Tunnel started with Xray-core \(LibXrayVersion()) (\(LibXrayGoVersion())) [MTU: \(desired.mtu), IPv6: \(ipv6Summary), APNs bypass: \(desired.bypassAPNs ? "on" : "off"), IPC: \(useLoopback ? "TCP" : "Unix")]"
            )
            persistWidgetStatus(isConnected: true, statusText: "Connected")
        }
    }

    override public func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let reasonCode = reason.rawValue
        let completionBox = UncheckedSendable(completionHandler)
        Task { [self] in
            writeMessage("(XenZVPN) stopping tunnel, reason: \(reasonCode)")
            let hadIPCServer = (try? await runOnServiceQueue { [self] () -> Bool in
                isServiceStopped = true
                cancelMemoryMonitors()
                stopEngineLocked()
                persistWidgetStatus(isConnected: false, statusText: "Disconnected")
                return state.withLock { $0.ipcStarted }
            }) ?? false

            if hadIPCServer {
                try? await Task.sleep(nanoseconds: 100 * NSEC_PER_MSEC)
                _ = try? await runOnServiceQueue { [self] () -> Void in
                    let shouldStop = state.withLock { state -> Bool in
                        guard state.isServiceStopped, state.ipcStarted else { return false }
                        state.ipcStarted = false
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
                    try await clearDNSCacheSerialized()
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

    private func clearDNSCacheSerialized() async throws {
        try await runOnServiceQueue { [self] () -> Void in
            guard !isServiceStopped else {
                throw makeError("Tunnel service is already stopped.")
            }
            writeMessage("(XenZVPN) Clearing DNS cache on app request")

            let iface = platformInterface
            let flushed = runBlocking(timeout: 8.0) {
                await iface.performDNSCacheFlush()
                return true
            }
            if flushed == nil {
                Self.logger.warning("DNS cache flush timed out after 8.0s; continuing with network socket reset.")
            }

            guard !isServiceStopped else {
                throw makeError("Tunnel service is already stopped.")
            }

            let refreshedFD = iface.resolveTunnelFileDescriptor()
            if refreshedFD >= 0 {
                let previousFD = state.withLock { state -> Int32 in
                    let old = state.activeTunFD
                    if !state.isServiceStopped, old != refreshedFD {
                        state.activeTunFD = refreshedFD
                    }
                    return old
                }
                if previousFD != refreshedFD {
                    Self.logger.info("Updated active TUN file descriptor after DNS flush: \(previousFD) -> \(refreshedFD)")
                }
            }

            let resetErrorMessage: String? = maintenanceQueue.sync {
                guard !isServiceStopped else { return nil }
                var resetError: NSError?
                let ok = LibXrayResetNetwork(&resetError)
                if !ok || resetError != nil {
                    return resetError?.localizedDescription ?? "Failed to reset network sockets."
                }
                return nil
            }
            if let resetErrorMessage {
                Self.logger.warning("Post-DNS-flush network reset warning: \(resetErrorMessage, privacy: .public)")
            }
        }
    }

    func reloadService(newConfig: String? = nil) async throws {
        try await runOnServiceQueue { [self] () -> Void in
            guard !isServiceStopped else {
                throw makeError("Service is already stopped.")
            }
            if let newConfig {
                state.withLock { $0.activeConfigContent = newConfig }
                try? store.saveActiveConfig(newConfig)
            }
            guard let configContent = state.withLock({ $0.activeConfigContent }) ?? store.loadActiveConfig() else {
                throw makeError("Missing configuration for reload.")
            }

            let desired = extractTunnelParameters(from: configContent)
            let current = state.withLock { state in
                ActiveNetworkState(
                    tunFD: state.activeTunFD,
                    mtu: state.activeMTU,
                    enableIPv6: state.activeIPv6,
                    bypassAPNs: state.activeBypassAPNs,
                    blockIPv6Leaks: state.activeBlockIPv6Leaks
                )
            }
            let needsNetworkSettingsUpdate = current.tunFD < 0
                || current.mtu != desired.mtu
                || current.enableIPv6 != desired.enableIPv6
                || current.bypassAPNs != desired.bypassAPNs
                || current.blockIPv6Leaks != desired.blockIPv6Leaks

            let targetTunFD: Int32
            if needsNetworkSettingsUpdate {
                reasserting = true
                defer { reasserting = false }
                let iface = platformInterface
                targetTunFD = try runBlocking(timeout: 8.0) {
                    try await iface.configureTunnelNetworkSettings(
                        mtu: desired.mtu,
                        enableIPv6: desired.enableIPv6,
                        bypassAPNs: desired.bypassAPNs,
                        blockIPv6Leaks: desired.blockIPv6Leaks
                    )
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

            state.withLock { state in
                state.activeTunFD = targetTunFD
                state.activeMTU = desired.mtu
                state.activeIPv6 = desired.enableIPv6
                state.activeBypassAPNs = desired.bypassAPNs
                state.activeBlockIPv6Leaks = desired.blockIPv6Leaks
            }
            let ipv6Summary = desired.enableIPv6 ? "on" : (desired.blockIPv6Leaks ? "sinkhole" : "off")
            writeMessage(
                "(XenZVPN) Xray-core reloaded [mode: \(needsNetworkSettingsUpdate ? "network-reconfigure" : "fast-hot-reload"), MTU: \(desired.mtu), IPv6: \(ipv6Summary), APNs bypass: \(desired.bypassAPNs ? "on" : "off")]"
            )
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
        state.withLock { state in
            state.activeTunFD = -1
            state.activeMTU = 0
            state.activeIPv6 = false
            state.activeBypassAPNs = true
            state.activeBlockIPv6Leaks = true
            state.isSleeping = false
            state.pendingWakeNetworkReset = false
        }
        platformInterface.reset()
    }

    // MARK: - Sleep / Wake & Network Path Changes

    override public func sleep(completionHandler: @escaping () -> Void) {
        state.withLock { state in
            state.isSleeping = true
            state.pendingWakeNetworkReset = false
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
        let shouldReset = state.withLock { state -> Bool in
            state.isSleeping = false
            let pending = state.pendingWakeNetworkReset
            state.pendingWakeNetworkReset = false
            return pending && !state.isServiceStopped
        }
        if shouldReset {
            resetNetworkDebounced(reason: "wake after network change")
        }
    }

    func handleNetworkPathChange(reason: String) {
        let sleeping = state.withLock { state -> Bool in
            guard !state.isServiceStopped else { return true }
            if state.isSleeping {
                state.pendingWakeNetworkReset = true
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
        let shouldReset = state.withLock { state -> Bool in
            guard !state.isServiceStopped,
                  now - state.lastNetworkResetAt >= 1.5
            else {
                return false
            }
            state.lastNetworkResetAt = now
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
            maintenanceQueue.async { [self] in
                guard !isServiceStopped else {
                    continuation.resume(returning: "Tunnel service is already stopped.")
                    return
                }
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

    // MARK: - Memory Pressure Guard & Proactive Footprint Watchdog (50 MiB Jetsam Budget)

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

    private static func formatMemoryMB(_ bytes: UInt64) -> String {
        String(format: "%.1f MB", Double(bytes) / (1024 * 1024))
    }

    private func installMemoryMonitors() {
        let pressureSource = DispatchSource.makeMemoryPressureSource(
            eventMask: [.warning, .critical],
            queue: maintenanceQueue
        )
        pressureSource.setEventHandler { [weak self] in
            self?.handleMemoryPressureEvent()
        }

        let footprintTimer = DispatchSource.makeTimerSource(queue: maintenanceQueue)
        footprintTimer.schedule(
            deadline: .now() + .seconds(Self.footprintCheckIntervalSeconds),
            repeating: .seconds(Self.footprintCheckIntervalSeconds),
            leeway: .seconds(2)
        )
        footprintTimer.setEventHandler { [weak self] in
            self?.handleProactiveFootprintCheck()
        }

        let pressureBox = UncheckedSendable<any DispatchSourceMemoryPressure>(pressureSource)
        let timerBox = UncheckedSendable<any DispatchSourceTimer>(footprintTimer)
        let previous = state.withLock { state -> MemoryMonitorsSnapshot in
            let oldPressure = state.memoryPressureSource
            let oldTimer = state.footprintTimer
            state.memoryPressureSource = pressureBox
            state.footprintTimer = timerBox
            return MemoryMonitorsSnapshot(pressureSource: oldPressure, footprintTimer: oldTimer)
        }
        previous.pressureSource?.value.cancel()
        previous.footprintTimer?.value.cancel()
        pressureSource.resume()
        footprintTimer.resume()
    }

    private func cancelMemoryMonitors() {
        let monitors = state.withLock { state -> MemoryMonitorsSnapshot in
            let existingPressure = state.memoryPressureSource
            let existingTimer = state.footprintTimer
            state.memoryPressureSource = nil
            state.footprintTimer = nil
            return MemoryMonitorsSnapshot(pressureSource: existingPressure, footprintTimer: existingTimer)
        }
        monitors.pressureSource?.value.cancel()
        monitors.footprintTimer?.value.cancel()
    }

    private func handleProactiveFootprintCheck() {
        guard !isServiceStopped else { return }
        guard let footprint = Self.currentMemoryFootprintBytes(),
              footprint >= Self.proactiveFootprintThresholdBytes
        else {
            return
        }

        let now = CFAbsoluteTimeGetCurrent()
        let shouldFree = state.withLock { state -> Bool in
            guard !state.isServiceStopped,
                  now - state.lastProactiveFreeAt >= Self.proactiveFreeCooldownSeconds
            else {
                return false
            }
            state.lastProactiveFreeAt = now
            return true
        }
        guard shouldFree else { return }

        LibXrayFreeMemory()
        let footprintLabel = Self.formatMemoryMB(footprint)
        Self.logger.info("Proactive memory trim triggered (tunnel \(footprintLabel, privacy: .public) >= 36 MB); freed Go heap without dropping sockets.")
        writeMessage("(XenZVPN) Proactive memory trim (\(footprintLabel)) — freed Go memory, keeping active sockets alive", level: 4)
    }

    private func handleMemoryPressureEvent() {
        let rawEvent = state.withLock { state -> UInt? in
            guard !state.isServiceStopped, let source = state.memoryPressureSource else {
                return nil
            }
            return source.value.data.rawValue
        }
        guard let rawEvent else { return }
        handleMemoryPressure(DispatchSource.MemoryPressureEvent(rawValue: rawEvent))
    }

    private func handleMemoryPressure(_ event: DispatchSource.MemoryPressureEvent) {
        let now = CFAbsoluteTimeGetCurrent()
        let footprint = Self.currentMemoryFootprintBytes()
        let footprintLabel = footprint.map(Self.formatMemoryMB) ?? "unknown"

        if event.contains(.critical) {
            guard !isServiceStopped else { return }

            // Always reclaim idle Go heap pages on critical pressure (non-destructive).
            LibXrayFreeMemory()

            if let footprint, footprint >= Self.criticalFootprintThresholdBytes {
                let shouldReset = state.withLock { state -> Bool in
                    guard !state.isServiceStopped,
                          now - state.lastCriticalPressureAt >= Self.criticalResetCooldownSeconds
                    else {
                        return false
                    }
                    state.lastCriticalPressureAt = now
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

            // System-wide iOS critical pressure while the tunnel itself has headroom (< 42 MiB, e.g. foreground Speedtest).
            let shouldLog = state.withLock { state -> Bool in
                guard !state.isServiceStopped,
                      now - state.lastWarningPressureAt >= Self.warningPressureCooldownSeconds
                else {
                    return false
                }
                state.lastWarningPressureAt = now
                return true
            }
            guard shouldLog else { return }

            Self.logger.warning("System critical memory pressure received, but tunnel footprint is \(footprintLabel, privacy: .public) (< 42 MB); freed Go memory and kept active sockets alive.")
            writeMessage("(XenZVPN) System memory pressure (tunnel \(footprintLabel)) — freed Go memory, keeping active sockets alive", level: 3)
            return
        }

        if event.contains(.warning) {
            let shouldFree = state.withLock { state -> Bool in
                guard !state.isServiceStopped,
                      now - state.lastWarningPressureAt >= Self.warningPressureCooldownSeconds
                else {
                    return false
                }
                state.lastWarningPressureAt = now
                return true
            }
            guard shouldFree else { return }

            LibXrayFreeMemory()
            Self.logger.warning("Memory pressure warning received (tunnel \(footprintLabel, privacy: .public)); triggered Xray-core FreeMemory (30 MiB soft limit active).")
            writeMessage("(XenZVPN) Memory pressure warning (tunnel \(footprintLabel)) — freed Go memory (30 MiB soft limit active)", level: 3)
        }
    }

    // MARK: - Config Parsing & Helpers

    private func resolveIPCSecret(
        providedIPCSecret: String?,
        protoIPCSecret: String?
    ) -> String {
        if let incoming = providedIPCSecret?.trimmingCharacters(in: .whitespacesAndNewlines),
           !incoming.isEmpty
        {
            store.saveIPCSecret(incoming)
            return incoming
        }
        if let fromProto = protoIPCSecret?.trimmingCharacters(in: .whitespacesAndNewlines),
           !fromProto.isEmpty
        {
            store.saveIPCSecret(fromProto)
            return fromProto
        }
        return store.loadOrCreateIPCSecret()
    }

    private func extractTunnelParameters(from configContent: String) -> TunnelParameters {
        let settings = store.loadSettings()
        var resolvedMTU = XrayConfigGenerator.effectiveTUNMTU(for: settings)
        var resolvedIPv6 = settings.enableIPv6
        var resolvedBypassAPNs = settings.bypassAPNs
        var resolvedBlockIPv6Leaks = settings.blockIPv6Leaks

        guard let data = configContent.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return TunnelParameters(
                mtu: resolvedMTU,
                enableIPv6: resolvedIPv6,
                bypassAPNs: resolvedBypassAPNs,
                blockIPv6Leaks: resolvedBlockIPv6Leaks
            )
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

        if let routing = root["routing"] as? [String: Any],
           let rules = routing["rules"] as? [[String: Any]]
        {
            let ruleTags = Set(rules.compactMap { ($0["ruleTag"] as? String)?.lowercased() })
            let hasGeneratedProxyRule = ruleTags.contains("default-proxy") || ruleTags.contains("global-proxy")
            let hasAPNsRule = ruleTags.contains("apple-ota-apns")
                || ruleTags.contains("apns-ports")
                || ruleTags.contains("apns-ip")
                || ruleTags.contains("apns-5223")
            let hasBlockIPv6LeakRule = ruleTags.contains("block-ipv6-leak")
                || rules.contains { rule in
                    guard (rule["outboundTag"] as? String)?.lowercased() == "block",
                          let ips = rule["ip"] as? [String]
                    else {
                        return false
                    }
                    return ips.contains { $0.trimmingCharacters(in: .whitespacesAndNewlines) == "::/0" }
                }

            if hasGeneratedProxyRule {
                resolvedBypassAPNs = hasAPNsRule
                if !resolvedIPv6 {
                    resolvedBlockIPv6Leaks = hasBlockIPv6LeakRule
                }
            } else {
                if hasAPNsRule {
                    resolvedBypassAPNs = true
                }
                if !resolvedIPv6 && hasBlockIPv6LeakRule {
                    resolvedBlockIPv6Leaks = true
                }
            }
        }

        return TunnelParameters(
            mtu: resolvedMTU,
            enableIPv6: resolvedIPv6,
            bypassAPNs: resolvedBypassAPNs,
            blockIPv6Leaks: resolvedBlockIPv6Leaks
        )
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
        let settings = store.loadSettings()
        if let existing = store.loadWidgetStatus() {
            store.saveWidgetStatus(WidgetVPNStatus(
                isConnected: isConnected,
                statusText: statusText,
                activeServerName: existing.activeServerName,
                activeProtocol: existing.activeProtocol,
                routingMode: existing.routingMode,
                quotaSummary: existing.quotaSummary,
                updatedAt: Date(),
                appearanceMode: settings.appearanceMode,
                accentTheme: settings.accentTheme
            ))
            return
        }
        let appState = store.loadAppState()
        let activeNode = appState.activeNodeID.flatMap { id in
            appState.subscriptions.flatMap(\.nodes).first(where: { $0.id == id })
        }
        let activeSub = appState.activeSubscriptionID.flatMap { id in
            appState.subscriptions.first(where: { $0.id == id })
        } ?? appState.subscriptions.first
        let quotaSummary: String? = {
            guard let info = activeSub?.userInfo else { return nil }
            if info.total > 0 {
                return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
            }
            return SubscriptionUserInfo.formatBytes(info.usedBytes)
        }()
        let serverName = appState.settings.autoSelectFastest
            ? "Auto (Fastest)"
            : (activeNode?.displayName ?? "XenZVPN")
        let protocolTag = appState.settings.autoSelectFastest
            ? "AUTO"
            : (activeNode?.protocol.shortTag ?? "")
        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: isConnected,
            statusText: statusText,
            activeServerName: serverName,
            activeProtocol: protocolTag,
            routingMode: appState.settings.routingMode,
            quotaSummary: quotaSummary,
            updatedAt: Date(),
            appearanceMode: settings.appearanceMode,
            accentTheme: settings.accentTheme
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
