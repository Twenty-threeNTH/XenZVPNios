import Foundation
import Libbox
import NetworkExtension
import os.log
import XenZCore

public final class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let logger = Logger(subsystem: "com.xenzvpn.ios.tunnel", category: "PacketTunnelProvider")

    private let stateLock = NSLock()
    private let serviceQueue = DispatchQueue(label: "com.xenzvpn.ios.tunnel.service")
    private let store = SharedContainerStore.shared
    private lazy var platformInterface = TunnelPlatformInterface(self)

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

    private var activeConfigContent: String?
    private var serviceStopped = false

    override public init() {
        LibboxPrepareCrashSignalHandlers()
        LibboxReinstallCrashSignalHandlers()
        super.init()
    }

    override public func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        Task {
            do {
                try await startTunnelAsync(options: options)
                completionHandler(nil)
            } catch {
                store.saveLastTunnelError(error.localizedDescription)
                Self.logger.error("startTunnel failed: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
            }
        }
    }

    private func startTunnelAsync(options: [String: NSObject]?) async throws {
        store.ensureDirectories()
        store.clearLastTunnelError()
        serviceStopped = false

        let protoConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let configContent: String
        if let provided = options?["configContent"] as? String, !provided.isEmpty {
            configContent = provided
            try? store.saveActiveConfig(provided)
        } else if let fromProto = protoConfig?["configContent"] as? String, !fromProto.isEmpty {
            configContent = fromProto
            try? store.saveActiveConfig(fromProto)
        } else if let persisted = store.loadActiveConfig(), !persisted.isEmpty {
            configContent = persisted
        } else {
            throw makeError("Missing VPN configuration. Open XenZVPN and select a server node.")
        }

        let setupOptions = LibboxSetupOptions()
        setupOptions.basePath = store.baseDirectory.path
        setupOptions.workingPath = store.workingDirectory.path
        setupOptions.tempPath = store.tempDirectory.path
        setupOptions.logMaxLines = 300
        setupOptions.oomKillerEnabled = true
        setupOptions.crashReportSource = "tunnel"
        setupOptions.debug = false
        setupOptions.appVersion = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "10"
        setupOptions.appMarketingVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.4.1"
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

        let useLoopback = store.usesLoopbackIPC || ((protoConfig?["useLoopbackIPC"] as? Bool) == true)
        if useLoopback {
            let ipcSecret = (options?["ipcSecret"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (protoConfig?["ipcSecret"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? store.loadOrCreateIPCSecret()
            setupOptions.commandServerListenPort = SharedContainerStore.loopbackCommandPort
            setupOptions.commandServerSecret = ipcSecret
        }

        var setupError: NSError?
        LibboxSetup(setupOptions, &setupError)
        if let setupError {
            throw makeError("Libbox setup failed: \(setupError.localizedDescription)")
        }
        LibboxPromoteOOMDraft()
        LibboxDiscardPowerReportDraft()

        var serverError: NSError?
        guard let server = LibboxNewCommandServer(platformInterface, platformInterface, &serverError) else {
            let reason = serverError?.localizedDescription ?? "unknown error"
            throw makeError("Failed to create command server: \(reason)")
        }
        commandServer = server

        do {
            try server.start()
        } catch {
            commandServer = nil
            throw makeError("Failed to start command server: \(error.localizedDescription)")
        }

        do {
            try await runOnServiceQueue { [self] in
                activeConfigContent = configContent
                try startServiceLocked(configContent: configContent)
            }
        } catch {
            server.close()
            commandServer = nil
            throw error
        }

        writeMessage("(XenZVPN) Tunnel started with sing-box \(LibboxVersion()) [IPC: \(useLoopback ? "TCP" : "Unix")]")
        persistWidgetStatus(isConnected: true, statusText: "Connected")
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

    func stopService() {
        do {
            try commandServer?.closeService()
        } catch {
            writeMessage("(XenZVPN) stop service warning: \(error.localizedDescription)")
        }
        platformInterface.reset()
    }

    func reloadService(newConfig: String? = nil) async throws {
        try await runOnServiceQueue { [self] in
            guard !serviceStopped else {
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
        Task {
            writeMessage("(XenZVPN) stopping tunnel, reason: \(reason.rawValue)")
            try? await runOnServiceQueue { [self] in
                serviceStopped = true
                stopService()
            }
            if let server = commandServer {
                try? await Task.sleep(nanoseconds: 100 * NSEC_PER_MSEC)
                server.close()
                commandServer = nil
            }
            persistWidgetStatus(isConnected: false, statusText: "Disconnected")
            completionHandler()
        }
    }

    override public func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        Task {
            do {
                guard let configContent = String(data: messageData, encoding: .utf8), !configContent.isEmpty else {
                    completionHandler?("Empty configuration payload".data(using: .utf8))
                    return
                }
                try await reloadService(newConfig: configContent)
                completionHandler?(nil)
            } catch {
                completionHandler?(error.localizedDescription.data(using: .utf8))
            }
        }
    }

    override public func sleep(completionHandler: @escaping () -> Void) {
        commandServer?.pause()
        completionHandler()
    }

    override public func wake() {
        commandServer?.wake()
    }

    private func runOnServiceQueue<T>(_ body: @escaping () throws -> T) async throws -> T {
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
