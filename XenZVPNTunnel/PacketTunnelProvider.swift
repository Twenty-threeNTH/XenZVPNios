import Darwin
import Foundation
import Libbox
import NetworkExtension
import os.log
import XenZCore

public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.xenzvpn.ios.tunnel", category: "PacketTunnelProvider")
    private static let clearDNSCacheCommand = "CLEAR_DNS_CACHE"

    private let stateLock = NSLock()
    private let serviceQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.service")
    private let maintenanceQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.maintenance", qos: .utility)
    private let store = SharedContainerStore.shared

    private var storedPlatformInterface: TunnelPlatformInterface?
    private var platformInterface: TunnelPlatformInterface {
        stateLock.lock()
        defer { stateLock.unlock() }
        if let existing = storedPlatformInterface {
            return existing
        }
        let created = TunnelPlatformInterface(self)
        storedPlatformInterface = created
        return created
    }

    private var storedCommandServer: LibboxCommandServer?
    private var commandServer: LibboxCommandServer? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return storedCommandServer
        }
        set {
            stateLock.lock()
            defer { stateLock.unlock() }
            storedCommandServer = newValue
        }
    }

    private var storedServiceStopped = false
    var isServiceStopped: Bool {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return storedServiceStopped
        }
        set {
            stateLock.lock()
            defer { stateLock.unlock() }
            storedServiceStopped = newValue
        }
    }

    private var activeConfigContent: String?
    private var memoryPressureSource: DispatchSourceMemoryPressure?
    private var lastNetworkResetAt: CFAbsoluteTime = 0
    private var lastWarningPressureAt: CFAbsoluteTime = 0
    private var lastCriticalPressureAt: CFAbsoluteTime = 0

    override public init() {
        LibboxPrepareCrashSignalHandlers()
        LibboxReinstallCrashSignalHandlers()
        super.init()
    }

    deinit {
        cancelMemoryPressureMonitor()
    }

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

        try await runOnServiceQueue { [self] () -> Void in
            store.clearLastTunnelError()
            cancelMemoryPressureMonitor()

            if let previousServer = commandServer {
                try? previousServer.closeService()
                previousServer.close()
                commandServer = nil
                platformInterface.reset()
            }

            isServiceStopped = false

            let setupOptions = LibboxSetupOptions()
            setupOptions.basePath = store.baseDirectory.path
            setupOptions.workingPath = store.workingDirectory.path
            setupOptions.tempPath = store.tempDirectory.path
            setupOptions.logMaxLines = 300
            // In sing-box v1.14.10, oomKillerEnabled = true with oomMemoryLimit = 0 automatically
            // enforces the iOS Network Extension 50 MiB limit (40 MiB Go soft limit + GCPercent 50).
            setupOptions.oomKillerEnabled = true
            setupOptions.oomMemoryLimit = 0
            setupOptions.crashReportSource = "tunnel"
            setupOptions.debug = false
            setupOptions.appVersion = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "15"
            setupOptions.appMarketingVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.4.6"
            let tunnelMeta: [String: Any] = [
                "source": "tunnel",
                "ios": ProcessInfo.processInfo.operatingSystemVersionString,
                "ram_mb": Int(ProcessInfo.processInfo.physicalMemory / (1024 * 1024)),
                "cores": ProcessInfo.processInfo.activeProcessorCount,
            ]
            if let metaData = try? JSONSerialization.data(withJSONObject: tunnelMeta, options: [.sortedKeys]),
               let metaJSON = String(data: metaData, encoding: .utf8)
            {
                setupOptions.platformMetadata = metaJSON
            }

            if useLoopback, let ipcSecret {
                setupOptions.commandServerListenPort = SharedContainerStore.loopbackCommandPort
                setupOptions.commandServerSecret = ipcSecret
            }

            var setupError: NSError?
            LibboxSetup(setupOptions, &setupError)
            if let setupError {
                isServiceStopped = true
                throw makeError("Libbox setup failed: \(setupError.localizedDescription)")
            }
            LibboxPromoteOOMDraft()
            LibboxDiscardPowerReportDraft()

            let iface = platformInterface
            var serverError: NSError?
            guard let server = LibboxNewCommandServer(iface, iface, &serverError) else {
                isServiceStopped = true
                let reason = serverError?.localizedDescription ?? "unknown error"
                throw makeError("Failed to create command server: \(reason)")
            }
            commandServer = server

            do {
                try server.start()
            } catch {
                commandServer = nil
                isServiceStopped = true
                throw makeError("Failed to start command server: \(error.localizedDescription)")
            }

            do {
                activeConfigContent = configContent
                try startServiceLocked(configContent: configContent)
            } catch {
                server.close()
                commandServer = nil
                isServiceStopped = true
                iface.reset()
                throw error
            }

            installMemoryPressureMonitor()
            writeMessage("(XenZVPN) Tunnel started with sing-box \(LibboxVersion()) [IPC: \(useLoopback ? "TCP" : "Unix")]")
            persistWidgetStatus(isConnected: true, statusText: "Connected")
        }
    }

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
        stateLock.lock()
        let previous = memoryPressureSource
        memoryPressureSource = source
        stateLock.unlock()
        previous?.cancel()
        source.resume()
    }

    private func cancelMemoryPressureMonitor() {
        stateLock.lock()
        let source = memoryPressureSource
        memoryPressureSource = nil
        stateLock.unlock()
        source?.cancel()
    }

    private func handleMemoryPressureEvent() {
        stateLock.lock()
        guard !storedServiceStopped, let source = memoryPressureSource else {
            stateLock.unlock()
            return
        }
        let event = source.data
        stateLock.unlock()
        handleMemoryPressure(event)
    }

    private func handleMemoryPressure(_ event: DispatchSource.MemoryPressureEvent) {
        let now = CFAbsoluteTimeGetCurrent()
        let criticalFootprintThreshold: UInt64 = 43 * 1024 * 1024
        let footprint = Self.currentMemoryFootprintBytes()
        let footprintLabel = footprint.map { String(format: "%.1f MB", Double($0) / (1024 * 1024)) } ?? "unknown"

        if event.contains(.critical) {
            if let footprint, footprint >= criticalFootprintThreshold {
                stateLock.lock()
                guard !storedServiceStopped,
                      let server = storedCommandServer,
                      now - lastCriticalPressureAt >= 15.0
                else {
                    stateLock.unlock()
                    return
                }
                lastCriticalPressureAt = now
                stateLock.unlock()

                let message = "High tunnel memory footprint (\(footprintLabel)); preemptively reset tunnel sockets to prevent iOS Jetsam termination."
                Self.logger.error("\(message, privacy: .public)")
                store.saveLastTunnelError(message)
                writeMessage("(XenZVPN) Critical tunnel memory pressure (\(footprintLabel)) — resetting network sockets to preempt iOS Jetsam OOM", level: 2)
                server.resetNetwork()
                return
            }

            // System-wide iOS critical pressure while the tunnel itself has headroom (e.g. heavy foreground app like Speedtest).
            stateLock.lock()
            guard !storedServiceStopped, now - lastWarningPressureAt >= 10.0 else {
                stateLock.unlock()
                return
            }
            lastWarningPressureAt = now
            stateLock.unlock()

            Self.logger.warning("System critical memory pressure received, but tunnel footprint is \(footprintLabel, privacy: .public) (< 43 MB); keeping active sockets alive.")
            writeMessage("(XenZVPN) System memory pressure (tunnel \(footprintLabel)) — keeping active sockets alive", level: 3)
            return
        }

        if event.contains(.warning) {
            stateLock.lock()
            guard !storedServiceStopped, now - lastWarningPressureAt >= 10.0 else {
                stateLock.unlock()
                return
            }
            lastWarningPressureAt = now
            stateLock.unlock()

            Self.logger.warning("Memory pressure warning received (tunnel \(footprintLabel, privacy: .public)); sing-box 40 MiB soft limit / OOM guard active.")
            writeMessage("(XenZVPN) Memory pressure warning (tunnel \(footprintLabel)) — sing-box 40 MiB soft limit / OOM guard active", level: 3)
        }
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

    private func startServiceLocked(configContent: String) throws {
        guard let server = commandServer else {
            throw makeError("Command server is not running.")
        }
        let overrideOptions = LibboxOverrideOptions()
        do {
            try server.startOrReloadService(configContent, options: overrideOptions)
        } catch {
            throw makeError("Failed to start sing-box service: \(error.localizedDescription)")
        }
    }

    private func stopServiceLocked() {
        do {
            try commandServer?.closeService()
        } catch {
            writeMessage("(XenZVPN) stop service warning: \(error.localizedDescription)", level: 3)
        }
        platformInterface.reset()
    }

    func stopService() {
        serviceQueue.sync {
            isServiceStopped = true
            cancelMemoryPressureMonitor()
            stopServiceLocked()
        }
    }

    func reloadService(newConfig: String? = nil) async throws {
        try await runOnServiceQueue { [self] () -> Void in
            guard !isServiceStopped else {
                throw makeError("Service is already stopped.")
            }
            if let newConfig {
                activeConfigContent = newConfig
                try? store.saveActiveConfig(newConfig)
            }
            guard let configContent = activeConfigContent ?? store.loadActiveConfig() else {
                throw makeError("Missing configuration for reload.")
            }
            reasserting = true
            defer { reasserting = false }
            try startServiceLocked(configContent: configContent)
        }
    }

    func writeMessage(_ message: String, level: Int32 = 4) {
        commandServer?.writeMessage(level, message: message)
    }

    override public func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let completionBox = UncheckedSendable(completionHandler)
        Task { [self] in
            writeMessage("(XenZVPN) stopping tunnel, reason: \(reason.rawValue)")
            let detachedServerBox = (try? await runOnServiceQueue { [self] () -> UncheckedSendable<LibboxCommandServer?> in
                isServiceStopped = true
                cancelMemoryPressureMonitor()
                stopServiceLocked()
                let server = commandServer
                commandServer = nil
                persistWidgetStatus(isConnected: false, statusText: "Disconnected")
                return UncheckedSendable(server)
            }) ?? UncheckedSendable<LibboxCommandServer?>(nil)

            if let server = detachedServerBox.value {
                try? await Task.sleep(nanoseconds: 100 * NSEC_PER_MSEC)
                server.close()
            }
            completionBox.value()
        }
    }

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

                if isClearDNSCacheCommand(trimmed) {
                    guard !isServiceStopped else {
                        completionBox.value?("Tunnel service is already stopped.".data(using: .utf8))
                        return
                    }
                    writeMessage("(XenZVPN) Clearing DNS cache on app request")
                    platformInterface.clearDNSCache()
                    completionBox.value?(nil)
                    return
                }

                try await reloadService(newConfig: rawPayload)
                completionBox.value?(nil)
            } catch {
                completionBox.value?(error.localizedDescription.data(using: .utf8))
            }
        }
    }

    private func isClearDNSCacheCommand(_ trimmed: String) -> Bool {
        if trimmed == Self.clearDNSCacheCommand {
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
        return command == Self.clearDNSCacheCommand
    }

    override public func sleep(completionHandler: @escaping () -> Void) {
        commandServer?.pause()
        completionHandler()
    }

    override public func wake() {
        commandServer?.wake()
        commandServer?.wakeNow()
    }

    func resetNetworkDebounced() {
        let now = CFAbsoluteTimeGetCurrent()
        stateLock.lock()
        guard !storedServiceStopped,
              now - lastNetworkResetAt >= 1.5,
              let server = storedCommandServer
        else {
            stateLock.unlock()
            return
        }
        lastNetworkResetAt = now
        stateLock.unlock()
        let serverBox = UncheckedSendable(server)
        maintenanceQueue.async {
            serverBox.value.resetNetwork()
        }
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
