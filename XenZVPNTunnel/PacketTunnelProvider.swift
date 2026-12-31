import Darwin
import Foundation
@preconcurrency import LibXray
@preconcurrency import NetworkExtension
import os
import UserNotifications
import XenZCore

public final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private static let logger = Logger(subsystem: "com.xenzvpn.ios.tunnel", category: "PacketTunnelProvider")
    private static let clearDNSCacheCommand = "CLEAR_DNS_CACHE"
    private static let resetNetworkCommand = "RESET_NETWORK"

    // Dual-profile Jetsam memory guard budgets (Standard ~50 MiB vs TrollStore 192 MiB).
    private struct MemoryProfile: Sendable {
        let name: String
        let xrayMemoryLimitMB: Int32
        let xrayGCPercent: Int32
        let proactiveFootprintThresholdBytes: UInt64
        let criticalFootprintThresholdBytes: UInt64

        static let standard = MemoryProfile(
            name: "standard",
            xrayMemoryLimitMB: 28,
            xrayGCPercent: 25,
            proactiveFootprintThresholdBytes: 31 * 1024 * 1024,
            criticalFootprintThresholdBytes: 40 * 1024 * 1024
        )

        static let trollStore = MemoryProfile(
            name: "trollstore",
            xrayMemoryLimitMB: 128,
            xrayGCPercent: 50,
            proactiveFootprintThresholdBytes: 140 * 1024 * 1024,
            criticalFootprintThresholdBytes: 170 * 1024 * 1024
        )
    }

    #if !APP_STORE
    private static let memorystatusCmdSetJetsamTaskLimit: Int32 = 6
    private static let trollStoreJetsamLimitMB: Int32 = 192
    private static let trollStoreAvailableThresholdBytes: UInt64 = 120 * 1024 * 1024
    #endif

    private static let footprintCheckIntervalSeconds: Int = 15
    private static let proactiveFreeCooldownSeconds: TimeInterval = 15.0
    private static let criticalResetCooldownSeconds: TimeInterval = 15.0
    private static let criticalFreeCooldownSeconds: TimeInterval = 5.0
    private static let warningPressureCooldownSeconds: TimeInterval = 10.0
    private static let networkResetCooldownSeconds: TimeInterval = 1.5
    private static let networkResetTrailingDelaySeconds: TimeInterval = 0.3

    private struct TunnelParameters: Equatable, Sendable {
        let mtu: Int
        let enableIPv6: Bool
        let bypassAPNs: Bool
        let blockIPv6Leaks: Bool
        let networkHasIPv4: Bool
    }

    private struct ActiveNetworkState: Sendable {
        let tunFD: Int32
        let mtu: Int
        let enableIPv6: Bool
        let bypassAPNs: Bool
        let blockIPv6Leaks: Bool
        let networkHasIPv4: Bool
    }

    private struct MemoryMonitorsSnapshot: Sendable {
        let pressureSource: UncheckedSendable<any DispatchSourceMemoryPressure>?
        let footprintTimer: UncheckedSendable<any DispatchSourceTimer>?
    }

    private struct TunnelState: Sendable {
        var platformInterface: TunnelPlatformInterface?
        var sessionGeneration: UInt64 = 0
        var isServiceStopped = false
        var hasStartedSession = false
        var ipcStarted = false
        var activeTunFD: Int32 = -1
        var activeMTU: Int = 0
        var activeIPv6 = false
        var activeBypassAPNs = true
        var activeBlockIPv6Leaks = true
        var activeNetworkHasIPv4 = true
        var activeConfigContent: String?
        var activeMemoryProfile: MemoryProfile = .standard
        var memoryPressureSource: UncheckedSendable<any DispatchSourceMemoryPressure>?
        var footprintTimer: UncheckedSendable<any DispatchSourceTimer>?
        var lastNetworkResetAt: TimeInterval = 0
        var trailingNetworkResetScheduled = false
        var pendingNetworkResetReason: String?
        var lastProactiveFreeAt: TimeInterval = 0
        var lastWarningPressureAt: TimeInterval = 0
        var lastCriticalFreeAt: TimeInterval = 0
        var lastCriticalPressureAt: TimeInterval = 0
        var isSleeping = false
        var pendingWakeNetworkReset = false
    }

    private let state = OSAllocatedUnfairLock(initialState: TunnelState())
    private let serviceGate = AsyncSerialGate()
    private let maintenanceQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.maintenance", qos: .utility)
    private let engine: any ProxyEngineProtocol = LibXrayProxyEngine()
    private let store = SharedContainerStore.shared

    private var platformInterface: TunnelPlatformInterface {
        state.withLock { state in
            if let existing = state.platformInterface {
                return existing
            }
            let created = TunnelPlatformInterface(self, engine: engine)
            state.platformInterface = created
            return created
        }
    }

    var isServiceStopped: Bool {
        get { state.withLock { $0.isServiceStopped } }
        set { state.withLock { $0.isServiceStopped = newValue } }
    }

    private static func monotonicNow() -> TimeInterval {
        ProcessInfo.processInfo.systemUptime
    }

    override public init() {
        super.init()
    }

    deinit {
        cancelMemoryMonitors()
        state.withLock { $0.platformInterface }?.reset()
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
                persistTunnelError(error.localizedDescription)
                completionBox.value(error)
            }
        }
    }

    private func persistTunnelError(_ message: String) {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        let engineDetail = engine.lastError().trimmingCharacters(in: .whitespacesAndNewlines)
        let finalMessage: String
        if trimmed.isEmpty {
            finalMessage = engineDetail.isEmpty ? "Tunnel failed to start." : engineDetail
        } else if !engineDetail.isEmpty,
                  !trimmed.localizedCaseInsensitiveContains(engineDetail),
                  !engineDetail.localizedCaseInsensitiveContains(trimmed)
        {
            finalMessage = "\(trimmed) (\(engineDetail))"
        } else {
            finalMessage = trimmed
        }
        store.saveLastTunnelError(finalMessage)
        writeMessage("(XenZVPN) \(finalMessage)", level: 2)
        Self.logger.error("\(finalMessage, privacy: .public)")
    }

    private func startTunnelAsync(
        providedConfig: String?,
        protoConfigContent: String?,
        providedIPCSecret: String?,
        protoIPCSecret: String?,
        protoUseLoopback: Bool
    ) async throws {
        store.ensureDirectories()
        _ = store.migrateSecretsToKeychainIfNeeded()

        // Prefer explicit start options, then the latest persisted hot-reload config in App Group
        // (avoids stale NETunnelProviderProtocol configContent on On-Demand restarts).
        let primaryConfigContent: String
        let initialShouldPersistConfig: Bool
        if let provided = providedConfig, !provided.isEmpty {
            primaryConfigContent = provided
            initialShouldPersistConfig = true
        } else if let persisted = store.loadActiveConfig(), !persisted.isEmpty {
            primaryConfigContent = persisted
            initialShouldPersistConfig = false
        } else if let fromProto = protoConfigContent, !fromProto.isEmpty {
            primaryConfigContent = fromProto
            initialShouldPersistConfig = true
        } else {
            throw makeError("Missing VPN configuration. Open XenZVPN and select a server node.")
        }

        let crashLoopMessage = "XenZVPN paused automatic startup after repeated crashes (3 in 60s). Open XenZVPN to check diagnostics before reconnecting."
        let configContent: String
        let shouldPersistConfig: Bool
        let isCrashLoopFallbackAttempt: Bool

        if store.recordTunnelStartupAndCheckCrashLoop() {
            let tripStamp = store.crashLoopTrippedAt?.timeIntervalSince1970
            let alreadyAttempted = tripStamp != nil && loadLastCrashLoopFallbackTripStamp() == tripStamp
            if !alreadyAttempted,
               let lastGood = store.loadLastKnownGoodConfig(),
               !lastGood.isEmpty,
               lastGood != primaryConfigContent
            {
                if let tripStamp {
                    saveLastCrashLoopFallbackTripStamp(tripStamp)
                }
                Self.logger.warning("Crash-loop breaker tripped; attempting one fallback start with last-known-good config.")
                configContent = lastGood
                shouldPersistConfig = false
                isCrashLoopFallbackAttempt = true
            } else {
                Self.logger.error("\(crashLoopMessage, privacy: .public)")
                postCrashLoopNotification(message: crashLoopMessage)
                throw makeError(crashLoopMessage)
            }
        } else {
            configContent = primaryConfigContent
            shouldPersistConfig = initialShouldPersistConfig
            isCrashLoopFallbackAttempt = false
        }

        let useLoopback = store.usesLoopbackIPC || protoUseLoopback
        let resolvedIPCSecret = resolveIPCSecret(
            providedIPCSecret: providedIPCSecret,
            protoIPCSecret: protoIPCSecret
        )
        let memoryProfile = Self.detectAndConfigureMemoryProfile()

        let sessionGeneration: UInt64 = try await serviceGate.withLock { [self] () -> UInt64 in
            store.clearLastTunnelError()
            cancelMemoryMonitors()

            stopEngineLocked()
            let shouldStopExistingIPC = state.withLock { state -> Bool in
                guard state.ipcStarted else { return false }
                state.ipcStarted = false
                return true
            }
            if shouldStopExistingIPC {
                engine.stopIPCServer()
            }

            let generation = state.withLock { state -> UInt64 in
                state.sessionGeneration &+= 1
                state.isServiceStopped = false
                state.hasStartedSession = false
                state.activeMemoryProfile = memoryProfile
                state.lastProactiveFreeAt = 0
                state.lastWarningPressureAt = 0
                state.lastCriticalFreeAt = 0
                state.lastCriticalPressureAt = 0
                state.lastNetworkResetAt = 0
                state.trailingNetworkResetScheduled = false
                state.pendingNetworkResetReason = nil
                return state.sessionGeneration
            }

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
            setupOptions.memoryLimitMB = memoryProfile.xrayMemoryLimitMB
            setupOptions.gcPercent = memoryProfile.xrayGCPercent
            setupOptions.crashReportSource = "tunnel"

            do {
                try engine.setup(setupOptions)
            } catch {
                isServiceStopped = true
                if isCrashLoopFallbackAttempt {
                    Self.logger.error("\(crashLoopMessage, privacy: .public)")
                    postCrashLoopNotification(message: crashLoopMessage)
                    throw makeError("\(crashLoopMessage) Last error: \(error.localizedDescription)")
                }
                throw makeError("LibXray setup failed: \(error.localizedDescription)")
            }
            return generation
        }

        // Resolve initial network path capability (bounded 400ms wait, fallback to getifaddrs probe)
        // before extracting tunnel parameters, applying TUN settings, or starting Xray-core.
        let iface = platformInterface
        let detectedIPv4 = await iface.awaitInitialPathSnapshot(timeoutSeconds: 0.4)

        try await serviceGate.withLock { [self] () -> Void in
            guard isSessionActive(sessionGeneration) else {
                throw makeError("Tunnel startup was cancelled.")
            }

            let settings = store.loadSettings()
            let isFromPersistedOrProto = isCrashLoopFallbackAttempt || providedConfig == nil || providedConfig?.isEmpty == true
            let primaryAdaptation = adaptConfigForIPv4Availability(
                configContent,
                settings: settings,
                networkHasIPv4: detectedIPv4,
                isFromPersistedOrProto: isFromPersistedOrProto
            )

            // Pre-flight validation before starting IPC or applying system network settings.
            let selectedConfig: String
            let baseSelectedConfig: String
            let configToPersist: String?
            do {
                try engine.checkConfig(primaryAdaptation.config)
                selectedConfig = primaryAdaptation.config
                baseSelectedConfig = primaryAdaptation.wasTransientAdaptation ? configContent : primaryAdaptation.config
                if isCrashLoopFallbackAttempt {
                    configToPersist = nil
                } else if primaryAdaptation.wasTransientAdaptation {
                    configToPersist = shouldPersistConfig ? configContent : nil
                } else {
                    configToPersist = (shouldPersistConfig || primaryAdaptation.wasRegenerated)
                        ? primaryAdaptation.config
                        : nil
                }
            } catch {
                if isCrashLoopFallbackAttempt {
                    isServiceStopped = true
                    iface.reset()
                    Self.logger.error("\(crashLoopMessage, privacy: .public)")
                    postCrashLoopNotification(message: crashLoopMessage)
                    throw makeError("\(crashLoopMessage) Last error: \(error.localizedDescription)")
                }
                if let fallbackProto = protoConfigContent,
                   !fallbackProto.isEmpty,
                   fallbackProto != configContent
                {
                    let protoAdaptation = adaptConfigForIPv4Availability(
                        fallbackProto,
                        settings: settings,
                        networkHasIPv4: detectedIPv4,
                        isFromPersistedOrProto: true
                    )
                    if (try? engine.checkConfig(protoAdaptation.config)) != nil {
                        Self.logger.warning("Primary tunnel config failed pre-flight check; falling back to profile config.")
                        selectedConfig = protoAdaptation.config
                        baseSelectedConfig = protoAdaptation.wasTransientAdaptation ? fallbackProto : protoAdaptation.config
                        configToPersist = protoAdaptation.wasTransientAdaptation ? fallbackProto : protoAdaptation.config
                    } else {
                        isServiceStopped = true
                        iface.reset()
                        throw makeError("Invalid Xray configuration: \(error.localizedDescription)")
                    }
                } else {
                    isServiceStopped = true
                    iface.reset()
                    throw makeError("Invalid Xray configuration: \(error.localizedDescription)")
                }
            }

            let desired = extractTunnelParameters(from: selectedConfig, networkHasIPv4: detectedIPv4)

            do {
                try engine.startIPCServer()
            } catch {
                isServiceStopped = true
                iface.reset()
                if isCrashLoopFallbackAttempt {
                    Self.logger.error("\(crashLoopMessage, privacy: .public)")
                    postCrashLoopNotification(message: crashLoopMessage)
                    throw makeError("\(crashLoopMessage) Last error: \(error.localizedDescription)")
                }
                throw makeError("Failed to start Xray IPC server: \(error.localizedDescription)")
            }
            state.withLock { $0.ipcStarted = true }

            let tunFD: Int32
            do {
                tunFD = try await withAsyncTimeout(seconds: 8.0) {
                    try await iface.configureTunnelNetworkSettings(
                        mtu: desired.mtu,
                        enableIPv6: desired.enableIPv6,
                        bypassAPNs: desired.bypassAPNs,
                        blockIPv6Leaks: desired.blockIPv6Leaks,
                        networkHasIPv4: desired.networkHasIPv4
                    )
                }
            } catch {
                engine.stopIPCServer()
                state.withLock { state in
                    state.ipcStarted = false
                    state.isServiceStopped = true
                    state.activeTunFD = -1
                }
                iface.reset()
                if isCrashLoopFallbackAttempt {
                    Self.logger.error("\(crashLoopMessage, privacy: .public)")
                    postCrashLoopNotification(message: crashLoopMessage)
                    throw makeError("\(crashLoopMessage) Last error: \(error.localizedDescription)")
                }
                throw makeError("Failed to configure tunnel network settings: \(error.localizedDescription)")
            }

            // Persist NE's original utun FD BEFORE starting Xray so subsequent reloads never scan Xray's dup.
            state.withLock { state in
                guard state.sessionGeneration == sessionGeneration else { return }
                state.activeTunFD = tunFD
            }

            let runtimeConfig = Self.rewritingTUNInboundMTU(desired.mtu, in: selectedConfig)
            do {
                try engine.start(configJSON: runtimeConfig, tunFD: tunFD)
            } catch {
                engine.stopIPCServer()
                state.withLock { state in
                    state.ipcStarted = false
                    state.isServiceStopped = true
                    state.activeTunFD = -1
                    state.activeMTU = 0
                    state.activeIPv6 = false
                    state.activeBypassAPNs = true
                    state.activeBlockIPv6Leaks = true
                    state.activeNetworkHasIPv4 = true
                }
                iface.reset()
                if isCrashLoopFallbackAttempt {
                    Self.logger.error("\(crashLoopMessage, privacy: .public)")
                    postCrashLoopNotification(message: crashLoopMessage)
                    throw makeError("\(crashLoopMessage) Last error: \(error.localizedDescription)")
                }
                throw makeError("Failed to start Xray-core service: \(error.localizedDescription)")
            }

            if let configToPersist {
                try? store.saveActiveConfig(configToPersist)
            }
            // Record last-known-good config ONLY after engine.start(...) succeeds.
            store.saveLastKnownGoodConfig(baseSelectedConfig)
            store.clearLastTunnelError()

            state.withLock { state in
                state.hasStartedSession = true
                state.activeConfigContent = baseSelectedConfig
                state.activeTunFD = tunFD
                state.activeMTU = desired.mtu
                state.activeIPv6 = desired.enableIPv6
                state.activeBypassAPNs = desired.bypassAPNs
                state.activeBlockIPv6Leaks = desired.blockIPv6Leaks
                state.activeNetworkHasIPv4 = desired.networkHasIPv4
                state.isSleeping = false
                state.pendingWakeNetworkReset = false
            }

            iface.startNetworkPathMonitor()
            installMemoryMonitors(generation: sessionGeneration)
            let ipv6Summary = desired.enableIPv6 ? "on" : ((desired.blockIPv6Leaks && desired.networkHasIPv4) ? "sinkhole" : "off")
            if isCrashLoopFallbackAttempt {
                writeMessage("(XenZVPN) Recovered from crash loop using last-known-good configuration", level: 3)
            }
            writeMessage(
                "(XenZVPN) Tunnel started with Xray-core \(engine.version()) (\(engine.goVersion())) [Profile: \(memoryProfile.name)/\(memoryProfile.xrayMemoryLimitMB)MB, MTU: \(desired.mtu), IPv6: \(ipv6Summary), IPv4: \(desired.networkHasIPv4 ? "yes" : "no"), APNs bypass: \(desired.bypassAPNs ? "on" : "off"), IPC: \(useLoopback ? "TCP" : "Unix")]"
            )
            persistWidgetStatus(isConnected: true, statusText: "Connected")
        }
    }

    override public func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        let reasonCode = reason.rawValue
        let completionBox = UncheckedSendable(completionHandler)
        Task { [self] in
            writeMessage("(XenZVPN) stopping tunnel, reason: \(reasonCode)")
            let stopSnapshot: (hadIPCServer: Bool, generation: UInt64) = await serviceGate.run { [self] () -> (Bool, UInt64) in
                store.markTunnelCleanShutdown()
                let generation = state.withLock { state -> UInt64 in
                    state.isServiceStopped = true
                    state.hasStartedSession = false
                    return state.sessionGeneration
                }
                cancelMemoryMonitors()
                stopEngineLocked()
                persistWidgetStatus(isConnected: false, statusText: "Disconnected")
                return (state.withLock { $0.ipcStarted }, generation)
            }

            if stopSnapshot.hadIPCServer {
                try? await Task.sleep(nanoseconds: 100 * NSEC_PER_MSEC)
                await serviceGate.run { [self] () -> Void in
                    let shouldStop = state.withLock { state -> Bool in
                        guard state.isServiceStopped,
                              state.ipcStarted,
                              state.sessionGeneration == stopSnapshot.generation
                        else {
                            return false
                        }
                        state.ipcStarted = false
                        return true
                    }
                    if shouldStop {
                        engine.stopIPCServer()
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
                    let generation = state.withLock { state -> UInt64? in
                        guard state.hasStartedSession, !state.isServiceStopped else { return nil }
                        return state.sessionGeneration
                    }
                    guard let generation else {
                        completionBox.value?("Tunnel service is already stopped.".data(using: .utf8))
                        return
                    }
                    writeMessage("(XenZVPN) Resetting network sockets on app request")
                    if let errorMessage = await resetNetworkOnMaintenanceQueue(generation: generation) {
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
        try await serviceGate.withLock { [self] () -> Void in
            let generation = state.withLock { state -> UInt64? in
                guard state.hasStartedSession, !state.isServiceStopped else { return nil }
                return state.sessionGeneration
            }
            guard let generation else {
                throw makeError("Tunnel service is already stopped.")
            }
            writeMessage("(XenZVPN) Clearing DNS cache on app request")

            let savedTunFD = state.withLock { $0.activeTunFD }
            let iface = platformInterface
            do {
                try await withAsyncTimeout(seconds: 8.0) {
                    await iface.performDNSCacheFlush()
                }
            } catch is TunnelTimeoutError {
                Self.logger.warning("DNS cache flush timed out after 8.0s; serialized settings gate keeps subsequent updates safe.")
            }

            guard isSessionActive(generation) else {
                throw makeError("Tunnel service is already stopped.")
            }

            if TunnelPlatformInterface.isValidFileDescriptor(savedTunFD) {
                // Reuse NE's saved utun FD without scanning for the lowest FD while Xray holds its dup.
                state.withLock { state in
                    guard !state.isServiceStopped, state.sessionGeneration == generation else { return }
                    if state.activeTunFD != savedTunFD {
                        state.activeTunFD = savedTunFD
                    }
                }
            } else if !engine.isRunning() {
                let resolvedFD = iface.resolveTunnelFileDescriptor()
                state.withLock { state in
                    guard !state.isServiceStopped, state.sessionGeneration == generation else { return }
                    state.activeTunFD = resolvedFD
                }
            } else {
                Self.logger.warning("Saved active TUN file descriptor (\(savedTunFD)) is invalid after DNS flush; clearing cached FD without scanning while Xray is running.")
                state.withLock { state in
                    guard !state.isServiceStopped, state.sessionGeneration == generation else { return }
                    state.activeTunFD = -1
                }
            }

            if let resetErrorMessage = await resetNetworkOnMaintenanceQueue(generation: generation),
               isSessionActive(generation)
            {
                Self.logger.warning("Post-DNS-flush network reset warning: \(resetErrorMessage, privacy: .public)")
            }
        }
    }

    @discardableResult
    func reloadService(newConfig: String? = nil, onlyIfNetworkParamsChanged: Bool = false) async throws -> Bool {
        return try await serviceGate.withLock { [self] () -> Bool in
            let generation = state.withLock { state -> UInt64? in
                guard state.hasStartedSession, !state.isServiceStopped else { return nil }
                return state.sessionGeneration
            }
            guard let generation else {
                throw makeError("Service is already stopped.")
            }
            let previousConfig = state.withLock { $0.activeConfigContent }
            let persistedConfig = store.loadActiveConfig().flatMap { $0.isEmpty ? nil : $0 }
            guard let baseConfig = newConfig ?? persistedConfig ?? previousConfig else {
                throw makeError("Missing configuration for reload.")
            }

            let settings = store.loadSettings()
            let detectedIPv4 = platformInterface.currentNetworkHasIPv4
            let adaptation = adaptConfigForIPv4Availability(
                baseConfig,
                settings: settings,
                networkHasIPv4: detectedIPv4,
                isFromPersistedOrProto: newConfig == nil
            )
            let configContent = adaptation.config

            // Pre-flight validate before touching NEPacketTunnelNetworkSettings, active config, or disk.
            do {
                try engine.checkConfig(configContent)
            } catch {
                let wrapped = makeError("Invalid Xray configuration for reload: \(error.localizedDescription)")
                persistTunnelError(wrapped.localizedDescription)
                throw wrapped
            }

            let desired = extractTunnelParameters(from: configContent, networkHasIPv4: detectedIPv4)
            let current = state.withLock { state in
                ActiveNetworkState(
                    tunFD: state.activeTunFD,
                    mtu: state.activeMTU,
                    enableIPv6: state.activeIPv6,
                    bypassAPNs: state.activeBypassAPNs,
                    blockIPv6Leaks: state.activeBlockIPv6Leaks,
                    networkHasIPv4: state.activeNetworkHasIPv4
                )
            }
            let hasValidSavedTunFD = TunnelPlatformInterface.isValidFileDescriptor(current.tunFD)
            let needsNetworkSettingsUpdate = !hasValidSavedTunFD
                || current.mtu != desired.mtu
                || current.enableIPv6 != desired.enableIPv6
                || current.bypassAPNs != desired.bypassAPNs
                || current.blockIPv6Leaks != desired.blockIPv6Leaks
                || current.networkHasIPv4 != desired.networkHasIPv4

            if onlyIfNetworkParamsChanged && !needsNetworkSettingsUpdate {
                return false
            }

            let targetTunFD: Int32
            if needsNetworkSettingsUpdate {
                if !hasValidSavedTunFD {
                    state.withLock { state in
                        guard state.sessionGeneration == generation else { return }
                        state.activeTunFD = -1
                    }
                    // Ensure Xray releases any duplicated utun FD before re-scanning for NE's descriptor.
                    if engine.isRunning() {
                        try? engine.stop()
                    }
                }
                let iface = platformInterface
                let existingFD: Int32 = hasValidSavedTunFD ? current.tunFD : -1
                do {
                    targetTunFD = try await withAsyncTimeout(seconds: 8.0) {
                        try await iface.configureTunnelNetworkSettings(
                            mtu: desired.mtu,
                            enableIPv6: desired.enableIPv6,
                            bypassAPNs: desired.bypassAPNs,
                            blockIPv6Leaks: desired.blockIPv6Leaks,
                            networkHasIPv4: desired.networkHasIPv4,
                            markReasserting: true,
                            existingTunFD: existingFD
                        )
                    }
                } catch {
                    let wrapped = makeError("Failed to configure tunnel network settings: \(error.localizedDescription)")
                    persistTunnelError(wrapped.localizedDescription)
                    if !engine.isRunning() {
                        Self.logger.error("Xray-core is stopped after failed network reconfigure; cancelling tunnel to avoid blackhole.")
                        state.withLock { state in
                            guard state.sessionGeneration == generation else { return }
                            state.isServiceStopped = true
                            state.hasStartedSession = false
                            state.activeTunFD = -1
                        }
                        cancelMemoryMonitors()
                        if state.withLock({ state -> Bool in
                            guard state.ipcStarted else { return false }
                            state.ipcStarted = false
                            return true
                        }) {
                            engine.stopIPCServer()
                        }
                        platformInterface.reset()
                        cancelTunnelWithError(wrapped)
                    }
                    throw wrapped
                }
                // Immediately reflect the newly applied OS network settings until engine reload succeeds or rolls back.
                state.withLock { state in
                    guard state.sessionGeneration == generation else { return }
                    state.activeTunFD = targetTunFD
                    state.activeMTU = desired.mtu
                    state.activeIPv6 = desired.enableIPv6
                    state.activeBypassAPNs = desired.bypassAPNs
                    state.activeBlockIPv6Leaks = desired.blockIPv6Leaks
                    state.activeNetworkHasIPv4 = desired.networkHasIPv4
                }
            } else {
                // Fast zero-teardown hot-reload: reuse NE's saved original utun FD without scanning
                // while Xray holds its F_DUPFD_CLOEXEC duplicate.
                targetTunFD = current.tunFD
            }

            let runtimeConfig = Self.rewritingTUNInboundMTU(desired.mtu, in: configContent)
            do {
                try engine.reload(configJSON: runtimeConfig, tunFD: targetTunFD)
            } catch {
                let wrapped = makeError("Failed to reload Xray-core service: \(error.localizedDescription)")
                persistTunnelError(wrapped.localizedDescription)
                if !engine.isRunning() {
                    Self.logger.error("Xray-core stopped after failed reload; cancelling tunnel to avoid blackhole.")
                    state.withLock { state in
                        guard state.sessionGeneration == generation else { return }
                        state.isServiceStopped = true
                        state.hasStartedSession = false
                        state.activeTunFD = -1
                    }
                    cancelMemoryMonitors()
                    if state.withLock({ state -> Bool in
                        guard state.ipcStarted else { return false }
                        state.ipcStarted = false
                        return true
                    }) {
                        engine.stopIPCServer()
                    }
                    platformInterface.reset()
                    cancelTunnelWithError(wrapped)
                } else if needsNetworkSettingsUpdate && isSessionActive(generation) {
                    let iface = platformInterface
                    let rollbackFD: Int32 = TunnelPlatformInterface.isValidFileDescriptor(current.tunFD)
                        ? current.tunFD
                        : (TunnelPlatformInterface.isValidFileDescriptor(targetTunFD) ? targetTunFD : -1)
                    do {
                        let restoredTunFD = try await withAsyncTimeout(seconds: 8.0) {
                            try await iface.configureTunnelNetworkSettings(
                                mtu: current.mtu,
                                enableIPv6: current.enableIPv6,
                                bypassAPNs: current.bypassAPNs,
                                blockIPv6Leaks: current.blockIPv6Leaks,
                                networkHasIPv4: current.networkHasIPv4,
                                markReasserting: true,
                                existingTunFD: rollbackFD
                            )
                        }
                        state.withLock { state in
                            guard state.sessionGeneration == generation else { return }
                            state.activeTunFD = restoredTunFD
                            state.activeMTU = current.mtu
                            state.activeIPv6 = current.enableIPv6
                            state.activeBypassAPNs = current.bypassAPNs
                            state.activeBlockIPv6Leaks = current.blockIPv6Leaks
                            state.activeNetworkHasIPv4 = current.networkHasIPv4
                        }
                    } catch {
                        Self.logger.error("Failed to roll back tunnel network settings after reload failure: \(error.localizedDescription, privacy: .public)")
                    }
                }
                throw wrapped
            }

            if newConfig != nil {
                try? store.saveActiveConfig(baseConfig)
            }
            state.withLock { state in
                guard state.sessionGeneration == generation else { return }
                state.activeConfigContent = adaptation.wasTransientAdaptation ? baseConfig : configContent
                state.activeTunFD = targetTunFD
                state.activeMTU = desired.mtu
                state.activeIPv6 = desired.enableIPv6
                state.activeBypassAPNs = desired.bypassAPNs
                state.activeBlockIPv6Leaks = desired.blockIPv6Leaks
                state.activeNetworkHasIPv4 = desired.networkHasIPv4
            }

            let shouldFlushDNS = settings.enableFakeIP
                || Self.configUsesFakeIP(configContent)
                || Self.configDNSSectionChanged(from: previousConfig, to: configContent)
            if shouldFlushDNS && isSessionActive(generation) {
                let iface = platformInterface
                do {
                    try await withAsyncTimeout(seconds: 3.0) {
                        await iface.performDNSCacheFlush()
                    }
                } catch is TunnelTimeoutError {
                    Self.logger.warning("Post-reload DNS cache flush timed out after 3.0s.")
                } catch {
                    Self.logger.debug("Post-reload DNS cache flush skipped: \(error.localizedDescription, privacy: .public)")
                }
            }

            let ipv6Summary = desired.enableIPv6 ? "on" : ((desired.blockIPv6Leaks && desired.networkHasIPv4) ? "sinkhole" : "off")
            writeMessage(
                "(XenZVPN) Xray-core reloaded [mode: \(needsNetworkSettingsUpdate ? "network-reconfigure" : "fast-hot-reload"), MTU: \(desired.mtu), IPv6: \(ipv6Summary), IPv4: \(desired.networkHasIPv4 ? "yes" : "no"), APNs bypass: \(desired.bypassAPNs ? "on" : "off")]"
            )
            return true
        }
    }

    private func isSessionActive(_ generation: UInt64) -> Bool {
        state.withLock { !$0.isServiceStopped && $0.sessionGeneration == generation }
    }

    private func stopEngineLocked() {
        if engine.isRunning() {
            do {
                try engine.stop()
            } catch {
                writeMessage("(XenZVPN) stop service warning: \(error.localizedDescription)", level: 3)
            }
        }
        state.withLock { state in
            state.hasStartedSession = false
            state.activeTunFD = -1
            state.activeMTU = 0
            state.activeIPv6 = false
            state.activeBypassAPNs = true
            state.activeBlockIPv6Leaks = true
            state.activeNetworkHasIPv4 = true
            state.trailingNetworkResetScheduled = false
            state.pendingNetworkResetReason = nil
            state.isSleeping = false
            state.pendingWakeNetworkReset = false
        }
        platformInterface.reset()
    }

    // MARK: - Sleep / Wake & Network Path Changes

    override public func sleep(completionHandler: @escaping () -> Void) {
        let generation = state.withLock { state -> UInt64 in
            state.isSleeping = true
            state.pendingWakeNetworkReset = false
            return state.sessionGeneration
        }
        let completionBox = UncheckedSendable(completionHandler)
        maintenanceQueue.async { [self] in
            if isSessionActive(generation) {
                engine.freeMemory()
            }
            completionBox.value()
        }
    }

    override public func wake() {
        let shouldHandle = state.withLock { state -> Bool in
            state.isSleeping = false
            let pending = state.pendingWakeNetworkReset
            state.pendingWakeNetworkReset = false
            return pending && !state.isServiceStopped
        }
        if shouldHandle {
            handleNetworkPathChange(reason: "wake after network change")
        }
    }

    func handleNetworkPathChange(reason: String) {
        let snapshot = state.withLock { state -> (stopped: Bool, sleeping: Bool, generation: UInt64, activeConfig: String?, activeMTU: Int, activeNetworkHasIPv4: Bool) in
            guard state.hasStartedSession, !state.isServiceStopped else {
                return (true, false, state.sessionGeneration, nil, 0, true)
            }
            if state.isSleeping {
                state.pendingWakeNetworkReset = true
                return (false, true, state.sessionGeneration, nil, 0, true)
            }
            return (
                false,
                false,
                state.sessionGeneration,
                state.activeConfigContent,
                state.activeMTU,
                state.activeNetworkHasIPv4
            )
        }
        guard !snapshot.stopped, !snapshot.sleeping else { return }

        let networkHasIPv4 = platformInterface.currentNetworkHasIPv4
        let persistedConfig = store.loadActiveConfig().flatMap { $0.isEmpty ? nil : $0 }
        if let configContent = persistedConfig ?? snapshot.activeConfig {
            let desired = extractTunnelParameters(from: configContent, networkHasIPv4: networkHasIPv4)
            if desired.mtu != snapshot.activeMTU || desired.networkHasIPv4 != snapshot.activeNetworkHasIPv4 {
                let generation = snapshot.generation
                let previousMTU = snapshot.activeMTU
                let previousIPv4Label = snapshot.activeNetworkHasIPv4 ? "yes" : "no"
                let nextIPv4Label = desired.networkHasIPv4 ? "yes" : "no"
                Task { [weak self] in
                    guard let self, self.isSessionActive(generation) else { return }
                    Self.logger.info(
                        "Network path changed (\(reason, privacy: .public)); reloading tunnel (MTU \(previousMTU) -> \(desired.mtu), IPv4 \(previousIPv4Label, privacy: .public) -> \(nextIPv4Label, privacy: .public))."
                    )
                    do {
                        let reloaded = try await self.reloadService(newConfig: nil, onlyIfNetworkParamsChanged: true)
                        if !reloaded, self.isSessionActive(generation) {
                            self.resetNetworkDebounced(reason: reason)
                        }
                    } catch {
                        Self.logger.warning("Dynamic network parameter reload failed: \(error.localizedDescription, privacy: .public)")
                        if self.isSessionActive(generation) {
                            self.resetNetworkDebounced(reason: reason)
                        }
                    }
                }
                return
            }
        }

        resetNetworkDebounced(reason: reason)
    }

    func resetNetworkDebounced(reason: String = "network path change") {
        let now = Self.monotonicNow()
        enum ResetAction: Sendable {
            case ignore
            case immediate(UInt64)
            case scheduleTrailing(UInt64)
            case coalesced
        }
        let action = state.withLock { state -> ResetAction in
            guard !state.isServiceStopped else { return .ignore }
            if now - state.lastNetworkResetAt >= Self.networkResetCooldownSeconds {
                state.lastNetworkResetAt = now
                state.trailingNetworkResetScheduled = false
                state.pendingNetworkResetReason = nil
                return .immediate(state.sessionGeneration)
            }
            state.pendingNetworkResetReason = reason
            if state.trailingNetworkResetScheduled {
                return .coalesced
            }
            state.trailingNetworkResetScheduled = true
            return .scheduleTrailing(state.sessionGeneration)
        }

        switch action {
        case .ignore, .coalesced:
            return
        case .immediate(let generation):
            maintenanceQueue.async { [self] in
                performNetworkResetAndDNSFlush(generation: generation, reason: reason)
            }
        case .scheduleTrailing(let generation):
            maintenanceQueue.asyncAfter(deadline: .now() + Self.networkResetTrailingDelaySeconds) { [weak self] in
                guard let self else { return }
                let pendingReason = self.state.withLock { state -> String? in
                    guard state.sessionGeneration == generation else { return nil }
                    state.trailingNetworkResetScheduled = false
                    let captured = state.pendingNetworkResetReason
                    state.pendingNetworkResetReason = nil
                    guard !state.isServiceStopped, let captured else { return nil }
                    state.lastNetworkResetAt = Self.monotonicNow()
                    return captured
                }
                guard let pendingReason else { return }
                self.performNetworkResetAndDNSFlush(generation: generation, reason: pendingReason)
            }
        }
    }

    private func performNetworkResetAndDNSFlush(generation: UInt64, reason: String) {
        guard isSessionActive(generation) else { return }
        writeMessage("(XenZVPN) Resetting outbound sockets (\(reason))")
        try? engine.resetNetwork()
        flushDNSCacheAsync(generation: generation, reason: reason)
    }

    private func flushDNSCacheAsync(generation: UInt64, reason: String) {
        Task { [weak self] in
            guard let self else { return }
            await self.serviceGate.run { [self] () -> Void in
                guard self.isSessionActive(generation) else { return }
                let iface = self.platformInterface
                do {
                    try await withAsyncTimeout(seconds: 4.0) {
                        await iface.performDNSCacheFlush()
                    }
                } catch is TunnelTimeoutError {
                    Self.logger.warning("DNS cache flush on \(reason, privacy: .public) timed out after 4.0s.")
                } catch {
                    Self.logger.debug("DNS cache flush on \(reason, privacy: .public) skipped: \(error.localizedDescription, privacy: .public)")
                }
            }
        }
    }

    private func resetNetworkOnMaintenanceQueue(generation: UInt64) async -> String? {
        await withCheckedContinuation { (continuation: CheckedContinuation<String?, Never>) in
            maintenanceQueue.async { [self] in
                guard isSessionActive(generation) else {
                    continuation.resume(returning: "Tunnel service is already stopped.")
                    return
                }
                do {
                    try engine.resetNetwork()
                    continuation.resume(returning: nil)
                } catch {
                    continuation.resume(returning: error.localizedDescription)
                }
            }
        }
    }

    // MARK: - Dual-Profile Memory Pressure Guard & Proactive Footprint Watchdog

    private static func detectAndConfigureMemoryProfile() -> MemoryProfile {
        #if APP_STORE
        return .standard
        #else
        var raisedViaMemorystatus = false
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        if let sym = dlsym(rtldDefault, "memorystatus_control") {
            typealias MemorystatusControlFn = @convention(c) (Int32, pid_t, UInt32, UnsafeMutableRawPointer?, Int) -> Int32
            let fn = unsafeBitCast(sym, to: MemorystatusControlFn.self)
            let rc = fn(memorystatusCmdSetJetsamTaskLimit, getpid(), UInt32(trollStoreJetsamLimitMB), nil, 0)
            if rc == 0 {
                raisedViaMemorystatus = true
                logger.info("Raised Jetsam task limit to \(trollStoreJetsamLimitMB) MB via memorystatus_control.")
            }
        }

        let footprint = currentMemoryFootprintBytes() ?? 0
        let available = UInt64(clamping: os_proc_available_memory())
        let totalBudget = footprint &+ available
        return (raisedViaMemorystatus && totalBudget >= trollStoreAvailableThresholdBytes) ? .trollStore : .standard
        #endif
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

    private static func formatMemoryMB(_ bytes: UInt64) -> String {
        String(format: "%.1f MB", Double(bytes) / (1024 * 1024))
    }

    private func installMemoryMonitors(generation: UInt64) {
        let pressureSource = DispatchSource.makeMemoryPressureSource(
            eventMask: [.warning, .critical],
            queue: maintenanceQueue
        )
        pressureSource.setEventHandler { [weak self] in
            self?.handleMemoryPressureEvent(generation: generation)
        }

        let footprintTimer = DispatchSource.makeTimerSource(queue: maintenanceQueue)
        footprintTimer.schedule(
            deadline: .now() + .seconds(Self.footprintCheckIntervalSeconds),
            repeating: .seconds(Self.footprintCheckIntervalSeconds),
            leeway: .seconds(2)
        )
        footprintTimer.setEventHandler { [weak self] in
            self?.handleProactiveFootprintCheck(generation: generation)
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

    private func handleProactiveFootprintCheck(generation: UInt64) {
        guard isSessionActive(generation) else { return }
        let profile = state.withLock { $0.activeMemoryProfile }
        guard let footprint = Self.currentMemoryFootprintBytes(),
              footprint >= profile.proactiveFootprintThresholdBytes
        else {
            return
        }

        let now = Self.monotonicNow()
        let shouldFree = state.withLock { state -> Bool in
            guard !state.isServiceStopped,
                  state.sessionGeneration == generation,
                  now - state.lastProactiveFreeAt >= Self.proactiveFreeCooldownSeconds
            else {
                return false
            }
            state.lastProactiveFreeAt = now
            return true
        }
        guard shouldFree else { return }

        engine.freeMemory()
        let footprintLabel = Self.formatMemoryMB(footprint)
        let thresholdMB = profile.proactiveFootprintThresholdBytes / (1024 * 1024)
        Self.logger.info("Proactive memory trim triggered (tunnel \(footprintLabel, privacy: .public) >= \(thresholdMB) MB); freed Go heap without dropping sockets.")
        writeMessage("(XenZVPN) Proactive memory trim (\(footprintLabel), \(profile.name) profile) — freed Go memory, keeping active sockets alive", level: 4)
    }

    private func handleMemoryPressureEvent(generation: UInt64) {
        let rawEvent = state.withLock { state -> UInt? in
            guard !state.isServiceStopped,
                  state.sessionGeneration == generation,
                  let source = state.memoryPressureSource
            else {
                return nil
            }
            return source.value.data.rawValue
        }
        guard let rawEvent else { return }
        handleMemoryPressure(DispatchSource.MemoryPressureEvent(rawValue: rawEvent), generation: generation)
    }

    private func handleMemoryPressure(_ event: DispatchSource.MemoryPressureEvent, generation: UInt64) {
        guard isSessionActive(generation) else { return }
        let now = Self.monotonicNow()
        let profile = state.withLock { $0.activeMemoryProfile }
        let footprint = Self.currentMemoryFootprintBytes()
        let footprintLabel = footprint.map(Self.formatMemoryMB) ?? "unknown"

        if event.contains(.critical) {
            if let footprint, footprint >= profile.criticalFootprintThresholdBytes {
                let action = state.withLock { state -> Int in
                    guard !state.isServiceStopped, state.sessionGeneration == generation else { return 0 }
                    if now - state.lastCriticalPressureAt >= Self.criticalResetCooldownSeconds {
                        state.lastCriticalPressureAt = now
                        state.lastCriticalFreeAt = now
                        return 2 // reset (also calls freeOSMemory inside Go)
                    }
                    if now - state.lastCriticalFreeAt >= Self.criticalFreeCooldownSeconds {
                        state.lastCriticalFreeAt = now
                        return 1 // throttled free only
                    }
                    return 0
                }
                if action == 2 {
                    let message = "High tunnel memory footprint (\(footprintLabel)); preemptively reset tunnel sockets to prevent iOS Jetsam termination."
                    Self.logger.error("\(message, privacy: .public)")
                    writeMessage("(XenZVPN) Critical tunnel memory pressure (\(footprintLabel)) — resetting network sockets to preempt iOS Jetsam OOM", level: 2)
                    // engine.resetNetwork() already calls freeOSMemory() in GoXrayBridge; avoid duplicate STW GC.
                    try? engine.resetNetwork()
                } else if action == 1 {
                    engine.freeMemory()
                }
                return
            }

            // System-wide critical pressure while the tunnel has headroom; throttle freeMemory + logging
            // so rapid pressure bursts cannot cause STW GC stalls.
            let shouldFreeAndLog = state.withLock { state -> Bool in
                guard !state.isServiceStopped,
                      state.sessionGeneration == generation,
                      now - state.lastWarningPressureAt >= Self.warningPressureCooldownSeconds
                else {
                    return false
                }
                state.lastWarningPressureAt = now
                state.lastCriticalFreeAt = now
                return true
            }
            guard shouldFreeAndLog else { return }

            engine.freeMemory()
            let criticalMB = profile.criticalFootprintThresholdBytes / (1024 * 1024)
            Self.logger.warning("System critical memory pressure received, but tunnel footprint is \(footprintLabel, privacy: .public) (< \(criticalMB) MB); freed Go memory and kept active sockets alive.")
            writeMessage("(XenZVPN) System memory pressure (tunnel \(footprintLabel)) — freed Go memory, keeping active sockets alive", level: 3)
            return
        }

        if event.contains(.warning) {
            let shouldFree = state.withLock { state -> Bool in
                guard !state.isServiceStopped,
                      state.sessionGeneration == generation,
                      now - state.lastWarningPressureAt >= Self.warningPressureCooldownSeconds
                else {
                    return false
                }
                state.lastWarningPressureAt = now
                return true
            }
            guard shouldFree else { return }

            engine.freeMemory()
            Self.logger.warning("Memory pressure warning received (tunnel \(footprintLabel, privacy: .public)); triggered Xray-core FreeMemory (\(profile.xrayMemoryLimitMB) MiB soft limit active).")
            writeMessage("(XenZVPN) Memory pressure warning (tunnel \(footprintLabel)) — freed Go memory (\(profile.xrayMemoryLimitMB) MiB soft limit active)", level: 3)
        }
    }

    // MARK: - Crash-Loop Notification

    private func postCrashLoopNotification(message: String) {
        let content = UNMutableNotificationContent()
        content.title = "XenZVPN Startup Paused"
        content.body = message
        content.sound = .default
        let request = UNNotificationRequest(
            identifier: "com.xenzvpn.ios.tunnel.crashloop",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request) { error in
            if let error {
                Self.logger.debug("Crash-loop notification skipped: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    private var crashLoopFallbackTripURL: URL {
        store.baseDirectory.appendingPathComponent("crash_loop_fallback_trip.txt")
    }

    private func loadLastCrashLoopFallbackTripStamp() -> TimeInterval? {
        guard let data = try? Data(contentsOf: crashLoopFallbackTripURL),
              let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              let value = TimeInterval(text)
        else {
            return nil
        }
        return value
    }

    private func saveLastCrashLoopFallbackTripStamp(_ stamp: TimeInterval) {
        let text = String(stamp)
        guard let data = text.data(using: .utf8) else { return }
        try? data.write(to: crashLoopFallbackTripURL, options: .atomic)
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

    private struct ConfigAdaptation: Sendable {
        let config: String
        let wasTransientAdaptation: Bool
        let wasRegenerated: Bool
    }

    private func adaptConfigForIPv4Availability(
        _ configJSON: String,
        settings: VPNSettings,
        networkHasIPv4: Bool,
        isFromPersistedOrProto: Bool
    ) -> ConfigAdaptation {
        guard let data = configJSON.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return ConfigAdaptation(config: configJSON, wasTransientAdaptation: false, wasRegenerated: false)
        }

        if !networkHasIPv4 {
            guard configNeedsIPv6OnlyRelaxation(root) else {
                return ConfigAdaptation(config: configJSON, wasTransientAdaptation: false, wasRegenerated: false)
            }
            do {
                let adapted = try XrayConfigGenerator.normalizeRawXrayConfig(
                    configJSON,
                    settings: settings,
                    geoAssets: store.geoAssetAvailability,
                    networkHasIPv4: false
                )
                Self.logger.info("Adapted tunnel config for IPv6-only network (relaxed IPv4-only DNS/routing gates).")
                return ConfigAdaptation(config: adapted, wasTransientAdaptation: true, wasRegenerated: false)
            } catch {
                Self.logger.warning("Failed to adapt config for IPv6-only network: \(error.localizedDescription, privacy: .public)")
                return ConfigAdaptation(config: configJSON, wasTransientAdaptation: false, wasRegenerated: false)
            }
        }

        // When IPv4 is available again on cold start from a persisted/profile non-raw config
        // that was previously relaxed for IPv6-only (`UseIP` while IPv6 is disabled), regenerate
        // so `UseIPv4`, `block-ipv6-leak`, and `qType: "28"` return rules are restored.
        guard isFromPersistedOrProto,
              !settings.enableIPv6,
              configLooksRelaxedForIPv6Only(root)
        else {
            return ConfigAdaptation(config: configJSON, wasTransientAdaptation: false, wasRegenerated: false)
        }

        let appState = store.loadAppState()
        let activeSub = appState.activeSubscriptionID.flatMap { id in
            appState.subscriptions.first(where: { $0.id == id })
        } ?? appState.subscriptions.first
        if let activeSub, activeSub.useRawConfig {
            return ConfigAdaptation(config: configJSON, wasTransientAdaptation: false, wasRegenerated: false)
        }

        let allNodes = appState.subscriptions.flatMap(\.nodes)
        var nodes = (activeSub?.nodes.isEmpty == false) ? activeSub!.nodes : allNodes
        if activeSub?.nodes.isEmpty == false {
            var includedIDs = Set(nodes.map(\.id))
            let allByID = Dictionary(allNodes.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            var pendingDetours = nodes.compactMap(\.detourNodeID)
            while let targetID = pendingDetours.popLast() {
                guard !includedIDs.contains(targetID), let targetNode = allByID[targetID] else {
                    continue
                }
                includedIDs.insert(targetID)
                nodes.append(targetNode)
                if let chainedID = targetNode.detourNodeID {
                    pendingDetours.append(chainedID)
                }
            }
        }
        guard !nodes.isEmpty else {
            return ConfigAdaptation(config: configJSON, wasTransientAdaptation: false, wasRegenerated: false)
        }
        do {
            let regenerated = try XrayConfigGenerator.generate(
                nodes: nodes,
                activeNodeID: appState.activeNodeID,
                settings: appState.settings,
                geoAssets: store.geoAssetAvailability,
                networkHasIPv4: true,
                quarantinedNodeIDs: store.activeQuarantinedNodeIDs()
            )
            Self.logger.info("Regenerated tunnel config with IPv4 gating restored after cold-start path probe.")
            return ConfigAdaptation(config: regenerated, wasTransientAdaptation: false, wasRegenerated: true)
        } catch {
            Self.logger.warning("Failed to regenerate config for IPv4 network: \(error.localizedDescription, privacy: .public)")
            return ConfigAdaptation(config: configJSON, wasTransientAdaptation: false, wasRegenerated: false)
        }
    }

    private func configNeedsIPv6OnlyRelaxation(_ root: [String: Any]) -> Bool {
        if let dns = root["dns"] as? [String: Any],
           let strategy = (dns["queryStrategy"] as? String)?
               .trimmingCharacters(in: .whitespacesAndNewlines)
               .lowercased(),
           strategy == "useipv4" || strategy == "useip4"
        {
            return true
        }
        if let routing = root["routing"] as? [String: Any],
           let rules = routing["rules"] as? [[String: Any]],
           rules.contains(where: { rule in
               if (rule["ruleTag"] as? String)?.lowercased() == "block-ipv6-leak" {
                   return true
               }
               guard (rule["outboundTag"] as? String)?.lowercased() == "block",
                     let ips = rule["ip"] as? [String]
               else {
                   return false
               }
               return ips.contains { $0.trimmingCharacters(in: .whitespacesAndNewlines) == "::/0" }
           })
        {
            return true
        }
        if let outbounds = root["outbounds"] as? [[String: Any]],
           outbounds.contains(where: { outbound in
               guard (outbound["protocol"] as? String)?.lowercased() == "dns",
                     let dnsSettings = outbound["settings"] as? [String: Any],
                     let rules = dnsSettings["rules"] as? [[String: Any]]
               else {
                   return false
               }
               return rules.contains { rule in
                   guard (rule["action"] as? String)?.lowercased() == "return" else { return false }
                   if let qType = rule["qType"] as? String {
                       return qType.split(separator: ",").contains { $0.trimmingCharacters(in: .whitespaces) == "28" }
                   }
                   if let qTypeNum = (rule["qType"] as? NSNumber)?.intValue {
                       return qTypeNum == 28
                   }
                   return false
               }
           })
        {
            return true
        }
        return false
    }

    private func configLooksRelaxedForIPv6Only(_ root: [String: Any]) -> Bool {
        guard let dns = root["dns"] as? [String: Any],
              let strategy = (dns["queryStrategy"] as? String)?
                  .trimmingCharacters(in: .whitespacesAndNewlines)
                  .lowercased()
        else {
            return false
        }
        return strategy == "useip"
    }

    private static func fakeDNSEntries(in root: [String: Any]) -> [[String: Any]] {
        root.compactMap { key, value -> [[String: Any]]? in
            guard key.lowercased() == "fakedns" else { return nil }
            if let list = value as? [[String: Any]] {
                return list
            }
            if let object = value as? [String: Any] {
                return [object]
            }
            return nil
        }
        .flatMap { $0 }
    }

    private static func configUsesFakeIP(_ configJSON: String) -> Bool {
        guard let data = configJSON.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return false
        }
        if !fakeDNSEntries(in: root).isEmpty {
            return true
        }
        if let dns = root["dns"] as? [String: Any],
           let servers = dns["servers"] as? [Any]
        {
            return servers.contains { entry in
                if let value = entry as? String {
                    return value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "fakedns"
                }
                if let dict = entry as? [String: Any],
                   let address = dict["address"] as? String
                {
                    return address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "fakedns"
                }
                return false
            }
        }
        return false
    }

    private static func dnsConfigSnapshotData(from configJSON: String) -> Data? {
        guard let data = configJSON.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return nil
        }
        let fakeDNSValue = root["fakeDns"]
            ?? root["fakedns"]
            ?? root.first(where: { $0.key.lowercased() == "fakedns" })?.value
            ?? NSNull()
        let payload: [String: Any] = [
            "dns": root["dns"] ?? NSNull(),
            "fakeDns": fakeDNSValue,
        ]
        return try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
    }

    private static func configDNSSectionChanged(from previousConfig: String?, to nextConfig: String) -> Bool {
        guard let previousConfig, previousConfig != nextConfig else { return false }
        return dnsConfigSnapshotData(from: previousConfig) != dnsConfigSnapshotData(from: nextConfig)
    }

    private func extractTunnelParameters(from configContent: String, networkHasIPv4: Bool? = nil) -> TunnelParameters {
        let settings = store.loadSettings()
        let resolvedNetworkHasIPv4 = networkHasIPv4 ?? platformInterface.currentNetworkHasIPv4
        var resolvedMTU = settings.tunMTU == 0
            ? platformInterface.recommendedAutoMTU(isWARPMultiHop: false)
            : max(1280, min(9000, settings.tunMTU))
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
                blockIPv6Leaks: resolvedBlockIPv6Leaks,
                networkHasIPv4: resolvedNetworkHasIPv4
            )
        }

        let requiresWireGuardMTU: Bool = {
            guard let outbounds = root["outbounds"] as? [[String: Any]], !outbounds.isEmpty else {
                return false
            }
            guard outbounds.contains(where: { ($0["protocol"] as? String)?.lowercased() == "wireguard" }) else {
                return false
            }
            let wireguardTags = Set(outbounds.compactMap { outbound -> String? in
                guard (outbound["protocol"] as? String)?.lowercased() == "wireguard",
                      let tag = outbound["tag"] as? String,
                      !tag.isEmpty
                else {
                    return nil
                }
                return tag
            })
            // Multi-hop WARP/WireGuard chain (either hop is WireGuard).
            let hasWireGuardChain = outbounds.contains { outbound in
                let dialerProxy = ((outbound["streamSettings"] as? [String: Any])?["sockopt"] as? [String: Any])?["dialerProxy"] as? String
                guard let dp = dialerProxy?.trimmingCharacters(in: .whitespacesAndNewlines), !dp.isEmpty else {
                    return false
                }
                let isWG = (outbound["protocol"] as? String)?.lowercased() == "wireguard"
                return isWG || wireguardTags.contains(dp)
            }
            if hasWireGuardChain {
                return true
            }
            // First (default) outbound is WireGuard (also covers untagged single-hop raw configs).
            if (outbounds.first?["protocol"] as? String)?.lowercased() == "wireguard" {
                return true
            }
            // Any routing rule targeting a WireGuard outbound (default-proxy, global-proxy, selective-warp, etc.)
            // or a balancer whose selector/fallbackTag can select a WireGuard outbound.
            if let routing = root["routing"] as? [String: Any] {
                let rules = (routing["rules"] as? [[String: Any]]) ?? []
                let referencedTags = Set(rules.compactMap { $0["outboundTag"] as? String })
                if !wireguardTags.isDisjoint(with: referencedTags) {
                    return true
                }
                let referencedBalancers = Set(rules.compactMap { $0["balancerTag"] as? String })
                if !referencedBalancers.isEmpty, let balancers = routing["balancers"] as? [[String: Any]] {
                    for balancer in balancers {
                        guard let tag = balancer["tag"] as? String, referencedBalancers.contains(tag) else {
                            continue
                        }
                        if let fallback = balancer["fallbackTag"] as? String, wireguardTags.contains(fallback) {
                            return true
                        }
                        if let selectors = balancer["selector"] as? [String],
                           selectors.contains(where: { sel in !sel.isEmpty && wireguardTags.contains(where: { $0.hasPrefix(sel) }) })
                        {
                            return true
                        }
                    }
                }
            }
            return false
        }()

        if settings.tunMTU == 0 {
            resolvedMTU = platformInterface.recommendedAutoMTU(isWARPMultiHop: requiresWireGuardMTU)
        }

        if let inbounds = root["inbounds"] as? [[String: Any]] {
            let tunInbound = inbounds.first(where: { ($0["tag"] as? String) == "tun-in" })
                ?? inbounds.first(where: { ($0["protocol"] as? String)?.lowercased() == "tun" })
            if let tunSettings = tunInbound?["settings"] as? [String: Any],
               let rawMTUKey = tunSettings.keys.first(where: { $0.lowercased() == "mtu" }),
               let rawMTU = (tunSettings[rawMTUKey] as? NSNumber)?.intValue,
               rawMTU > 0
            {
                // Treat Auto sentinels (1400 and legacy 4064) as dynamic MTU when user left MTU on Auto (0).
                if settings.tunMTU == 0 && (rawMTU == TunnelPlatformInterface.autoMTUWiFi || rawMTU == 4064) {
                    resolvedMTU = platformInterface.recommendedAutoMTU(isWARPMultiHop: requiresWireGuardMTU)
                } else {
                    resolvedMTU = max(1280, min(9000, rawMTU))
                }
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
            case "useipv6", "useip6":
                resolvedIPv6 = true
            case "useip":
                // `UseIP` can come from IPv6-only fallback (`!networkHasIPv4`); never force IPv6 on when disabled in settings.
                resolvedIPv6 = settings.enableIPv6
            default:
                break
            }
        } else {
            let fakeDnsList = Self.fakeDNSEntries(in: root)
            if fakeDnsList.contains(where: { entry in
                entry.contains { key, value in
                    key.lowercased() == "ippool" && (value as? String)?.contains(":") == true
                }
            }) {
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
            blockIPv6Leaks: resolvedBlockIPv6Leaks,
            networkHasIPv4: resolvedNetworkHasIPv4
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
        engine.writeLog(level: level, message: message)
    }

    private func persistWidgetStatus(isConnected: Bool, statusText: String) {
        let settings = store.loadSettings()
        let state = store.loadAppState()
        let allNodes = state.subscriptions.flatMap(\.nodes)
        let serverName: String
        let protocolTag: String
        let quotaSummary: String?

        if allNodes.isEmpty {
            serverName = "No Server Selected"
            protocolTag = ""
            quotaSummary = nil
        } else {
            let activeNode = state.activeNodeID.flatMap { id in
                allNodes.first(where: { $0.id == id })
            } ?? allNodes.first
            let owningSub = activeNode.flatMap { node in
                state.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == node.id }) })
            } ?? state.activeSubscriptionID.flatMap { id in
                state.subscriptions.first(where: { $0.id == id })
            } ?? state.subscriptions.first
            quotaSummary = owningSub?.userInfo.map { info in
                if info.total > 0 {
                    return "\(SubscriptionUserInfo.formatBytes(info.usedBytes)) / \(SubscriptionUserInfo.formatBytes(info.total))"
                }
                return SubscriptionUserInfo.formatBytes(info.usedBytes)
            }
            if state.settings.autoSelectFastest {
                serverName = "Auto (Fastest)"
                protocolTag = "AUTO"
            } else {
                serverName = activeNode?.displayName ?? "No Server Selected"
                protocolTag = activeNode?.protocol.shortTag ?? ""
            }
        }

        store.saveWidgetStatus(WidgetVPNStatus(
            isConnected: isConnected,
            statusText: statusText,
            activeServerName: serverName,
            activeProtocol: protocolTag,
            routingMode: state.settings.routingMode,
            quotaSummary: quotaSummary,
            updatedAt: Date(),
            appearanceMode: settings.appearanceMode,
            accentTheme: settings.accentTheme
        ))
    }

    private static func rewritingTUNInboundMTU(_ mtu: Int, in configJSON: String) -> String {
        guard let data = configJSON.data(using: .utf8),
              var root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              var inbounds = root["inbounds"] as? [[String: Any]]
        else {
            return configJSON
        }
        guard let tunIndex = inbounds.firstIndex(where: {
            ($0["tag"] as? String) == "tun-in"
        }) ?? inbounds.firstIndex(where: {
            ($0["protocol"] as? String)?.lowercased() == "tun"
        }) else {
            return configJSON
        }
        var tunInbound = inbounds[tunIndex]
        var tunSettings = (tunInbound["settings"] as? [String: Any]) ?? [:]
        let clampedMTU = max(1280, min(9000, mtu))
        // Preserve existing non-lowercase key if used alone, and never emit duplicate case keys.
        let existingAltKeys = tunSettings.keys.filter { $0 != "mtu" && $0.lowercased() == "mtu" }
        if tunSettings["mtu"] == nil, let firstAltKey = existingAltKeys.first {
            tunSettings[firstAltKey] = clampedMTU
            for extraKey in existingAltKeys.dropFirst() {
                tunSettings.removeValue(forKey: extraKey)
            }
        } else {
            for altKey in existingAltKeys {
                tunSettings.removeValue(forKey: altKey)
            }
            tunSettings["mtu"] = clampedMTU
        }
        tunInbound["settings"] = tunSettings
        inbounds[tunIndex] = tunInbound
        root["inbounds"] = inbounds
        guard let rewritten = try? JSONSerialization.data(withJSONObject: root),
              let output = String(data: rewritten, encoding: .utf8)
        else {
            return configJSON
        }
        return output
    }

    private func makeError(_ message: String) -> NSError {
        NSError(domain: "com.xenzvpn.ios.tunnel", code: 1, userInfo: [
            NSLocalizedDescriptionKey: message,
        ])
    }
}
