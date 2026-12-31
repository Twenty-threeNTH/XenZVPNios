import CoreImage.CIFilterBuiltins
import Darwin
import SwiftUI
import UIKit
import UserNotifications
import XenZCore

struct SettingsSharingSyncView: View {
    private static let qrContext = CIContext()

    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var iCloudSyncService: ICloudSyncService
    @ObservedObject var applyCoordinator: SettingsApplyCoordinator

    private enum SharingSyncField: Hashable {
        case lanSharingUsername
        case lanSharingPassword
        case iCloudSyncPassword
    }

    @State private var showBackupSheet = false
    @State private var showClearICloudDialog = false
    @State private var notificationStatus: UNAuthorizationStatus = .notDetermined
    @State private var wifiIPv4Address: String?
    @State private var lanQRImage: UIImage?
    @State private var iCloudSyncPassword = ""
    @State private var iCloudStatusMessage: String?
    @State private var iCloudStatusIsError = false
    @FocusState private var focusedField: SharingSyncField?

    var body: some View {
        Form {
            if vpnManager.isConnected {
                SettingsApplyChangesBanner(applyCoordinator: applyCoordinator)
            }

            lanSharingSection
            iCloudSyncSection
            subscriptionsAndLiveActivitySection
        }
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.interactively)
        .background(XenZTheme.background)
        .navigationTitle("Sharing & Sync")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            wifiIPv4Address = Self.currentWiFiIPv4Address()
            iCloudSyncService.refreshMetadata()
            Task {
                notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
            }
        }
        .onChange(of: scenePhase) { newPhase in
            if newPhase == .active {
                wifiIPv4Address = Self.currentWiFiIPv4Address()
                iCloudSyncService.refreshMetadata()
                Task {
                    notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                }
            }
        }
        .onDisappear {
            focusedField = nil
            subscriptionService.save()
        }
        .sheet(isPresented: $showBackupSheet) {
            BackupRestoreSheet()
        }
        .confirmationDialog(
            Text("Clear iCloud Snapshot?"),
            isPresented: $showClearICloudDialog,
            titleVisibility: .visible
        ) {
            Button("Clear iCloud Snapshot", role: .destructive) {
                iCloudSyncService.clearRemoteSnapshot()
                iCloudStatusIsError = false
                iCloudStatusMessage = String(localized: "Encrypted iCloud snapshot removed.")
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Removes the encrypted snapshot stored in iCloud Key-Value Store. Local profiles on this device are not affected.")
        }
    }

    private var lanSharingSection: some View {
        let port = max(1024, min(65535, subscriptionService.settings.lanSharingPort))
        let trimmedUser = subscriptionService.settings.lanSharingUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPass = subscriptionService.settings.lanSharingPassword.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasCredentials = !trimmedUser.isEmpty && !trimmedPass.isEmpty

        return Section {
            Toggle("Share VPN on Wi-Fi", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.lanSharingEnabled))

            if subscriptionService.settings.lanSharingEnabled {
                HStack {
                    Text("Device Wi-Fi IP")
                    Spacer()
                    if let ip = wifiIPv4Address {
                        Button {
                            ClipboardPrivacyHelper.copyPlain("\(ip):\(port)")
                            HapticsManager.selection()
                            subscriptionService.showToast("Copied \(ip):\(port)")
                        } label: {
                            HStack(spacing: 4) {
                                Text("\(ip):\(port)")
                                    .font(.caption.monospaced().weight(.semibold))
                                Image(systemName: "doc.on.doc")
                                    .font(.caption2)
                            }
                            .foregroundStyle(accent)
                        }
                        .buttonStyle(.plain)
                    } else {
                        Text("Not connected to Wi-Fi")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Stepper(
                    "Proxy Port: \(port)",
                    value: Binding(
                        get: { port },
                        set: { newPort in
                            subscriptionService.updateSettings { $0.lanSharingPort = newPort }
                        }
                    ),
                    in: 1024...65535,
                    step: 1
                )

                HStack {
                    Text("Username (optional)")
                    Spacer()
                    TextField("noauth", text: SettingsSharedHelpers.debouncedBinding(for: subscriptionService, \.lanSharingUsername))
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .lanSharingUsername)
                        .font(.subheadline.monospaced())
                }

                HStack {
                    Text("Password (optional)")
                    Spacer()
                    SecureField("optional", text: SettingsSharedHelpers.debouncedBinding(for: subscriptionService, \.lanSharingPassword))
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .lanSharingPassword)
                        .font(.subheadline.monospaced())
                }

                Toggle(
                    "Auto-Shutoff on Wi-Fi Change",
                    isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.lanSharingAutoShutoffOnWiFiChange)
                )

                if let ip = wifiIPv4Address {
                    let httpEndpoint = "http://\(ip):\(port)"
                    let socksEndpoint = "socks5://\(ip):\(port)"
                    let qrURI = Self.makeLANProxyURI(ip: ip, port: port, username: trimmedUser, password: trimmedPass)
                    let pacSnippet = "function FindProxyForURL(url, host) { return \"PROXY \(ip):\(port); SOCKS5 \(ip):\(port); DIRECT\"; }"

                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 6) {
                            Image(systemName: "network")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(accent)
                            Text("RFC1918 Gateway")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(XenZTheme.textPrimary)
                            Spacer()
                            Text("Private Wi-Fi")
                                .font(.system(size: 9, weight: .bold))
                                .foregroundStyle(XenZTheme.emerald)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(XenZTheme.emerald.opacity(0.14), in: Capsule())
                        }

                        gatewayCopyRow(label: "HTTP", value: httpEndpoint)
                        gatewayCopyRow(label: "SOCKS5", value: socksEndpoint)

                        if let lanQRImage {
                            VStack(spacing: 6) {
                                Image(uiImage: lanQRImage)
                                    .interpolation(.none)
                                    .resizable()
                                    .scaledToFit()
                                    .frame(width: 140, height: 140)
                                    .padding(8)
                                    .background(Color.white, in: RoundedRectangle(cornerRadius: 10))
                                Text(hasCredentials ? "Scan HTTP proxy QR (includes credentials)" : "Scan HTTP proxy QR")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 4)
                        }

                        Button {
                            ClipboardPrivacyHelper.copyPlain(pacSnippet)
                            HapticsManager.selection()
                            subscriptionService.showToast(String(localized: "PAC snippet copied"))
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "doc.on.doc")
                                Text("Copy PAC Snippet")
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 8)
                            .background(accent, in: RoundedRectangle(cornerRadius: 10))
                        }
                        .buttonStyle(.plain)

                        Text("PlayStation / Apple TV / macOS: set HTTP or SOCKS5 host & port above, or paste the PAC snippet into Automatic Proxy Configuration.")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(10)
                    .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 12))
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(XenZTheme.cardBorder, lineWidth: 1))
                    .padding(.vertical, 2)
                    .task(id: qrURI) {
                        lanQRImage = makeQRCodeImage(from: qrURI)
                    }
                }
            }
        } header: {
            Text("LAN Sharing (Wi-Fi Proxy Hotspot)")
        } footer: {
            Text("Binds a mixed SOCKS5 & HTTP proxy strictly to your private RFC1918 Wi-Fi address on port \(port). Configure other devices on the same Wi-Fi network, then tap Apply Changes or reconnect.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private func gatewayCopyRow(label: String, value: String) -> some View {
        Button {
            ClipboardPrivacyHelper.copyPlain(value)
            HapticsManager.selection()
            subscriptionService.showToast("Copied \(value)")
        } label: {
            HStack(spacing: 8) {
                Text(label)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(XenZTheme.textSecondary)
                    .frame(width: 48, alignment: .leading)
                Text(value)
                    .font(.caption.monospaced().weight(.medium))
                    .foregroundStyle(XenZTheme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                Image(systemName: "doc.on.doc")
                    .font(.caption2)
                    .foregroundStyle(accent)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
    }

    private var iCloudSyncSection: some View {
        Section {
            if iCloudSyncService.isAvailable {
                SecureField(
                    String(localized: "Sync Password (min \(BackupCrypto.minimumPasswordLength) chars)"),
                    text: $iCloudSyncPassword
                )
                .focused($focusedField, equals: .iCloudSyncPassword)

                Button {
                    pushICloudSnapshot()
                } label: {
                    HStack {
                        Label("Push Encrypted Snapshot", systemImage: "icloud.and.arrow.up")
                            .foregroundStyle(accent)
                        Spacer()
                        if iCloudSyncService.isSyncing {
                            ProgressView().tint(accent)
                        }
                    }
                }
                .disabled(iCloudSyncService.isSyncing || iCloudSyncPassword.count < BackupCrypto.minimumPasswordLength)

                if iCloudSyncService.hasRemoteSnapshot {
                    Button {
                        pullICloudSnapshot()
                    } label: {
                        Label("Pull & Restore Snapshot", systemImage: "icloud.and.arrow.down")
                            .foregroundStyle(XenZTheme.emerald)
                    }
                    .disabled(iCloudSyncService.isSyncing || iCloudSyncPassword.isEmpty)

                    if let syncedAt = iCloudSyncService.remoteSnapshotDate {
                        HStack {
                            Text("Last Synced")
                            Spacer()
                            Text(syncedAt, style: .relative)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    }

                    if iCloudSyncService.remoteSnapshotByteCount > 0 {
                        SettingsSharedHelpers.infoRow(
                            "Snapshot Size",
                            SubscriptionUserInfo.formatBytes(Int64(iCloudSyncService.remoteSnapshotByteCount))
                        )
                    }

                    Button(role: .destructive) {
                        focusedField = nil
                        showClearICloudDialog = true
                    } label: {
                        Label("Clear iCloud Snapshot", systemImage: "trash")
                    }
                    .disabled(iCloudSyncService.isSyncing)
                }

                if let message = iCloudStatusMessage {
                    Text(message)
                        .font(.caption)
                        .foregroundStyle(iCloudStatusIsError ? XenZTheme.rose : XenZTheme.emerald)
                }
                if let serviceError = iCloudSyncService.lastError, serviceError != iCloudStatusMessage {
                    Text(serviceError)
                        .font(.caption)
                        .foregroundStyle(XenZTheme.rose)
                }
            } else {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "icloud.slash")
                        .font(.title3)
                        .foregroundStyle(XenZTheme.amber)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Unavailable on Unsigned / TrollStore Builds")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                        Text("iCloud Key-Value Sync requires an iCloud-entitled App Store or Developer-signed build. Use Encrypted Backup (.xenzbackup) below to transfer profiles securely via Files or AirDrop.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 2)
            }

            Button {
                focusedField = nil
                showBackupSheet = true
            } label: {
                Label("Open Encrypted Backup (.xenzbackup)", systemImage: "externaldrive.badge.icloud")
                    .foregroundStyle(accent)
            }
        } header: {
            Text("Encrypted iCloud Sync")
        } footer: {
            if iCloudSyncService.isAvailable {
                Text("Profiles are LZFSE-compressed and encrypted with 600,000 PBKDF2-HMAC-SHA256 + AES-256-GCM AAD before upload. Your password is never stored in iCloud.")
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var subscriptionsAndLiveActivitySection: some View {
        Section {
            Toggle("Auto-Update on Launch", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.autoUpdateOnLaunch))
            Toggle("Usage (80%) & Expiry (3d) Alerts", isOn: Binding(
                get: { subscriptionService.settings.usageAlertsEnabled },
                set: { enabled in
                    subscriptionService.updateSettings { $0.usageAlertsEnabled = enabled }
                    if enabled {
                        Task {
                            _ = await SubscriptionAlertService.shared.requestPermissionIfNeeded()
                            notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                        }
                    }
                }
            ))

            if subscriptionService.settings.usageAlertsEnabled {
                HStack {
                    Text("Notification Permission")
                        .font(.subheadline)
                    Spacer()
                    Text(notificationStatusLabel)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(notificationStatusColor)
                }

                if notificationStatus == .denied {
                    Button {
                        if let settingsURL = URL(string: UIApplication.openSettingsURLString) {
                            UIApplication.shared.open(settingsURL)
                        }
                    } label: {
                        Label("Open iOS Settings", systemImage: "gear")
                            .foregroundStyle(XenZTheme.amber)
                    }
                } else {
                    Button {
                        Task {
                            let sent = await SubscriptionAlertService.shared.sendTestNotification()
                            notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                            subscriptionService.showToast(
                                sent ? String(localized: "Test notification sent") : String(localized: "Enable notifications in iOS Settings")
                            )
                        }
                    } label: {
                        Label("Send Test Notification", systemImage: "bell.badge")
                            .foregroundStyle(accent)
                    }
                }
            }

            Toggle("Live Activity / Dynamic Island", isOn: SettingsSharedHelpers.binding(for: subscriptionService, \.liveActivityEnabled))
            Picker("Log Level", selection: SettingsSharedHelpers.binding(for: subscriptionService, \.logLevel)) {
                Text("Trace").tag("trace")
                Text("Debug").tag("debug")
                Text("Info").tag("info")
                Text("Warn").tag("warning")
                Text("Error").tag("error")
            }
        } header: {
            Text("Subscriptions, Alerts & Live Activity")
        }
        .listRowBackground(XenZTheme.card)
    }

    private func pushICloudSnapshot() {
        focusedField = nil
        let password = iCloudSyncPassword
        let snapshot = subscriptionService.currentAppStateSnapshot()
        iCloudStatusMessage = nil
        iCloudStatusIsError = false
        Task {
            do {
                try await iCloudSyncService.pushSnapshot(state: snapshot, password: password)
                iCloudStatusIsError = false
                iCloudStatusMessage = String(localized: "Encrypted snapshot synced to iCloud.")
                HapticsManager.connectSuccess()
            } catch {
                iCloudStatusIsError = true
                iCloudStatusMessage = error.localizedDescription
                HapticsManager.error()
            }
        }
    }

    private func pullICloudSnapshot() {
        focusedField = nil
        let password = iCloudSyncPassword
        iCloudStatusMessage = nil
        iCloudStatusIsError = false
        Task {
            do {
                if let restored = try await iCloudSyncService.pullSnapshot(password: password) {
                    subscriptionService.applyRestoredState(restored)
                    iCloudStatusIsError = false
                    iCloudStatusMessage = String(localized: "Profiles and settings restored from iCloud.")
                    HapticsManager.connectSuccess()
                } else {
                    iCloudStatusIsError = true
                    iCloudStatusMessage = String(localized: "No encrypted snapshot found in iCloud.")
                }
            } catch {
                iCloudStatusIsError = true
                iCloudStatusMessage = error.localizedDescription
                HapticsManager.error()
            }
        }
    }

    private var notificationStatusLabel: String {
        switch notificationStatus {
        case .authorized: return String(localized: "Enabled")
        case .provisional: return String(localized: "Provisional")
        case .ephemeral: return String(localized: "Ephemeral")
        case .denied: return String(localized: "Denied")
        case .notDetermined: return String(localized: "Not Requested")
        @unknown default: return String(localized: "Unknown")
        }
    }

    private var notificationStatusColor: Color {
        switch notificationStatus {
        case .authorized, .provisional, .ephemeral: return XenZTheme.emerald
        case .denied: return XenZTheme.rose
        default: return XenZTheme.amber
        }
    }

    private static func makeLANProxyURI(ip: String, port: Int, username: String, password: String) -> String {
        guard !username.isEmpty, !password.isEmpty else {
            return "http://\(ip):\(port)"
        }
        let userInfoAllowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        let encodedUser = username.addingPercentEncoding(withAllowedCharacters: userInfoAllowed) ?? username
        let encodedPass = password.addingPercentEncoding(withAllowedCharacters: userInfoAllowed) ?? password
        return "http://\(encodedUser):\(encodedPass)@\(ip):\(port)"
    }

    private func makeQRCodeImage(from string: String) -> UIImage? {
        guard let data = string.data(using: .utf8) else { return nil }
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = Self.qrContext.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }

    private static func currentWiFiIPv4Address() -> String? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else { return nil }
        defer { freeifaddrs(firstAddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = ptr {
            defer { ptr = current.pointee.ifa_next }
            let flags = Int32(current.pointee.ifa_flags)
            guard (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING),
                  (flags & IFF_LOOPBACK) == 0,
                  let addr = current.pointee.ifa_addr,
                  addr.pointee.sa_family == UInt8(AF_INET)
            else {
                continue
            }
            let name = String(cString: current.pointee.ifa_name)
            guard name == "en0" else { continue }

            var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let result = getnameinfo(
                addr,
                socklen_t(addr.pointee.sa_len),
                &hostBuffer,
                socklen_t(hostBuffer.count),
                nil,
                0,
                NI_NUMERICHOST
            )
            if result == 0 {
                let ip = String(decoding: hostBuffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                if !ip.isEmpty && XrayConfigGenerator.isRFC1918IPv4(ip) {
                    return ip
                }
            }
        }
        return nil
    }
}
