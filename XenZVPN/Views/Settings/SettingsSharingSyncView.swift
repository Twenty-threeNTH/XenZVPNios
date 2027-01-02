import CoreImage.CIFilterBuiltins
import Darwin
import Security
import SwiftUI
import UIKit
import UserNotifications
import XenZCore

struct SettingsSharingSyncView: View {
    private static let qrContext = CIContext()

    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager
    @EnvironmentObject private var iCloudSyncService: ICloudSyncService
    @ObservedObject var applyCoordinator: SettingsApplyCoordinator

    @StateObject private var cloudKitSyncService = PrivateCloudKitSyncService()
    @StateObject private var peerSharingService = NearbyPeerSharingService()

    private enum SharingSyncField: Hashable {
        case lanSharingUsername
        case lanSharingPassword
        case iCloudSyncPassword
        case peerSharePassword
    }

    @State private var showBackupSheet = false
    @State private var showClearICloudDialog = false
    @State private var showClearCloudKitDialog = false
    @State private var showResetConfirmation = false
    @State private var showLANPassword = false
    @State private var notificationStatus: UNAuthorizationStatus = .notDetermined
    @State private var wifiIPv4Address: String?
    @State private var lanQRImage: UIImage?
    @State private var iCloudSyncPassword = ""
    @State private var iCloudStatusMessage: String?
    @State private var iCloudStatusIsError = false
    @State private var cloudKitStatusMessage: String?
    @State private var cloudKitStatusIsError = false
    @State private var peerSharePassword = ""
    @State private var peerActionBusy = false
    @FocusState private var focusedField: SharingSyncField?

    var body: some View {
        let _ = isAMOLED
        Form {
            if vpnManager.isConnected && !subscriptionService.settings.autoApplySettingsLive {
                SettingsApplyChangesBanner(applyCoordinator: applyCoordinator)
            }

            lanSharingSection
            iCloudSyncSection
            nearbyPeerSharingSection
            subscriptionsAndLiveActivitySection
            resetSection
        }
        .scrollContentBackground(.hidden)
        .scrollDismissesKeyboard(.interactively)
        .background(XenZTheme.background)
        .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
        .toolbarBackground(.visible, for: .navigationBar)
        .navigationTitle("Sharing & Sync")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            wifiIPv4Address = Self.currentWiFiIPv4Address()
            iCloudSyncService.refreshMetadata()
            Task {
                notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                if cloudKitSyncService.isAvailable {
                    await cloudKitSyncService.refreshMetadata()
                }
            }
        }
        .onChange(of: scenePhase) { newPhase in
            if newPhase == .active {
                wifiIPv4Address = Self.currentWiFiIPv4Address()
                iCloudSyncService.refreshMetadata()
                Task {
                    notificationStatus = await SubscriptionAlertService.shared.authorizationStatus()
                    if cloudKitSyncService.isAvailable {
                        await cloudKitSyncService.refreshMetadata()
                    }
                }
            }
        }
        .onDisappear {
            focusedField = nil
            if peerSharingService.airDropExportItem == nil {
                peerSharingService.stopAll()
            }
            subscriptionService.save()
        }
        .sheet(isPresented: $showBackupSheet) {
            BackupRestoreSheet()
        }
        .sheet(item: $peerSharingService.airDropExportItem, onDismiss: {
            peerSharingService.cleanupAirDropFile()
        }) { item in
            NearbyAirDropShareSheet(url: item.url) {
                peerSharingService.cleanupAirDropFile()
            }
        }
        .sheet(item: $peerSharingService.pendingReceivedPayload) { payload in
            NearbyPayloadConfirmSheet(
                payload: payload,
                peerSharingService: peerSharingService,
                defaultPassword: peerSharePassword
            )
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
        .confirmationDialog(
            Text("Delete Private CloudKit Snapshot?"),
            isPresented: $showClearCloudKitDialog,
            titleVisibility: .visible
        ) {
            Button("Delete CloudKit Snapshot", role: .destructive) {
                deleteCloudKitSnapshot()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Removes the encrypted CKAsset backup from your private CloudKit database. Local profiles are not affected.")
        }
        .confirmationDialog(
            Text("Accept Nearby Connection?"),
            isPresented: Binding(
                get: { peerSharingService.pendingIncomingInvitation != nil },
                set: { isPresented in
                    if !isPresented {
                        peerSharingService.respondToInvitation(accept: false)
                    }
                }
            ),
            titleVisibility: .visible
        ) {
            Button("Accept Connection") {
                peerSharingService.respondToInvitation(accept: true)
            }
            Button("Decline", role: .cancel) {
                peerSharingService.respondToInvitation(accept: false)
            }
        } message: {
            if let invitation = peerSharingService.pendingIncomingInvitation {
                Text("\"\(invitation.peerName)\" wants to send encrypted XenZVPN data over local peer-to-peer Wi-Fi/Bluetooth.")
            }
        }
        .confirmationDialog(
            Text("Reset Sharing Settings?"),
            isPresented: $showResetConfirmation,
            titleVisibility: .visible
        ) {
            Button("Reset Sharing to Defaults", role: .destructive) {
                subscriptionService.updateSettings { $0.resetSharingSectionDefaults() }
                HapticsManager.selection()
                subscriptionService.showToast(String(localized: "Sharing settings reset to recommended defaults"))
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Disables LAN Sharing and resets port, credentials, Auto-Off Timer, and sharing defaults.")
        }
    }

    private var lanSharingSection: some View {
        let port = max(1024, min(65535, subscriptionService.settings.lanSharingPort))
        let trimmedUser = subscriptionService.settings.lanSharingUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPass = subscriptionService.settings.lanSharingPassword.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasCredentials = !trimmedUser.isEmpty && !trimmedPass.isEmpty

        return Section {
            Toggle("Share VPN on Wi-Fi", isOn: Binding(
                get: { subscriptionService.settings.lanSharingEnabled },
                set: { enabled in
                    HapticsManager.selection()
                    subscriptionService.updateSettings { s in
                        s.lanSharingEnabled = enabled
                        if enabled {
                            let existingUser = s.lanSharingUsername.trimmingCharacters(in: .whitespacesAndNewlines)
                            let existingPass = s.lanSharingPassword.trimmingCharacters(in: .whitespacesAndNewlines)
                            if existingUser.isEmpty {
                                s.lanSharingUsername = Self.generateAlphanumericSecret(length: 12)
                            }
                            if existingPass.isEmpty {
                                s.lanSharingPassword = Self.generateAlphanumericSecret(length: 12)
                            }
                        }
                    }
                }
            ))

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
                            .foregroundStyle(XenZTheme.textSecondary)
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
                    Text("Username")
                    Spacer()
                    TextField("noauth", text: SettingsSharedHelpers.debouncedBinding(for: subscriptionService, \.lanSharingUsername))
                        .multilineTextAlignment(.trailing)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .focused($focusedField, equals: .lanSharingUsername)
                        .font(.subheadline.monospaced())
                }

                HStack {
                    Text("Password")
                    Spacer()
                    Group {
                        if showLANPassword {
                            TextField("optional", text: SettingsSharedHelpers.debouncedBinding(for: subscriptionService, \.lanSharingPassword))
                        } else {
                            SecureField("optional", text: SettingsSharedHelpers.debouncedBinding(for: subscriptionService, \.lanSharingPassword))
                        }
                    }
                    .multilineTextAlignment(.trailing)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .focused($focusedField, equals: .lanSharingPassword)
                    .font(.subheadline.monospaced())

                    Button {
                        showLANPassword.toggle()
                    } label: {
                        Image(systemName: showLANPassword ? "eye.slash" : "eye")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.textSecondary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(showLANPassword ? String(localized: "Hide Password") : String(localized: "Show Password"))
                }

                if !hasCredentials {
                    Label(
                        "Unauthenticated LAN sharing lets any device on this Wi-Fi use your VPN.",
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .font(.caption2)
                    .foregroundStyle(XenZTheme.amber)
                }

                Button {
                    HapticsManager.selection()
                    subscriptionService.updateSettings { s in
                        s.lanSharingUsername = Self.generateAlphanumericSecret(length: 12)
                        s.lanSharingPassword = Self.generateAlphanumericSecret(length: 12)
                    }
                    subscriptionService.showToast(String(localized: "Generated new LAN proxy credentials"))
                } label: {
                    Label("Regenerate Credentials", systemImage: "key.fill")
                        .foregroundStyle(accent)
                }

                Picker("Auto-Off Timer", selection: Binding(
                    get: { subscriptionService.settings.lanSharingAutoOffMode },
                    set: { mode in
                        HapticsManager.selection()
                        subscriptionService.updateSettings { s in
                            s.lanSharingAutoOffMode = mode
                            s.lanSharingAutoShutoffOnWiFiChange = (mode == .onWiFiChange)
                        }
                    }
                )) {
                    ForEach(LANSharingAutoOffMode.allCases) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }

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
                                    .foregroundStyle(XenZTheme.textSecondary)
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
                            .foregroundStyle(XenZTheme.textSecondary)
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
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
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
                                .foregroundStyle(XenZTheme.textSecondary)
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
                            .foregroundStyle(XenZTheme.textSecondary)
                    }
                }
                .padding(.vertical, 2)
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("Private CloudKit Sync", systemImage: cloudKitSyncService.isAvailable ? "icloud.fill" : "icloud.slash")
                        .foregroundStyle(XenZTheme.textPrimary)
                    Spacer()
                    Text(cloudKitSyncService.isAvailable ? String(localized: "Entitled") : String(localized: "Unavailable"))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(cloudKitSyncService.isAvailable ? XenZTheme.emerald : XenZTheme.amber)
                }

                if cloudKitSyncService.isAvailable {
                    if !iCloudSyncService.isAvailable {
                        SecureField(
                            String(localized: "Sync Password (min \(BackupCrypto.minimumPasswordLength) chars)"),
                            text: $iCloudSyncPassword
                        )
                        .focused($focusedField, equals: .iCloudSyncPassword)
                    }

                    Text("Stores LZFSE-compressed BackupCrypto v2 snapshots as CKAsset (no 900 KB KVS cap).")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.textSecondary)

                    HStack(spacing: 10) {
                        Button {
                            pushCloudKitSnapshot()
                        } label: {
                            HStack(spacing: 5) {
                                if cloudKitSyncService.isSyncing {
                                    ProgressView().tint(XenZTheme.onAccent)
                                } else {
                                    Image(systemName: "icloud.and.arrow.up")
                                }
                                Text("Push CKAsset")
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.onAccent)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 7)
                            .background(accent, in: RoundedRectangle(cornerRadius: 8))
                        }
                        .buttonStyle(.plain)
                        .disabled(cloudKitSyncService.isSyncing || iCloudSyncPassword.count < BackupCrypto.minimumPasswordLength)

                        Button {
                            pullCloudKitSnapshot()
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "icloud.and.arrow.down")
                                Text("Pull")
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.textPrimary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 7)
                            .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 8))
                        }
                        .buttonStyle(.plain)
                        .disabled(cloudKitSyncService.isSyncing || iCloudSyncPassword.isEmpty)
                    }

                    if cloudKitSyncService.hasRemoteSnapshot {
                        HStack {
                            if let syncedAt = cloudKitSyncService.lastSyncDate {
                                Text("CloudKit: \(syncedAt, style: .relative)")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(XenZTheme.textSecondary)
                            }
                            if cloudKitSyncService.remoteSnapshotByteCount > 0 {
                                Text("• \(SubscriptionUserInfo.formatBytes(Int64(cloudKitSyncService.remoteSnapshotByteCount)))")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(XenZTheme.textSecondary)
                            }
                            Spacer()
                            Button("Delete", role: .destructive) {
                                focusedField = nil
                                showClearCloudKitDialog = true
                            }
                            .font(.caption2.weight(.semibold))
                            .disabled(cloudKitSyncService.isSyncing)
                        }
                    }

                    if let ckMsg = cloudKitStatusMessage {
                        Text(ckMsg)
                            .font(.caption2)
                            .foregroundStyle(cloudKitStatusIsError ? XenZTheme.rose : XenZTheme.emerald)
                    }
                    if let ckErr = cloudKitSyncService.lastError, ckErr != cloudKitStatusMessage {
                        Text(ckErr)
                            .font(.caption2)
                            .foregroundStyle(XenZTheme.rose)
                    }
                } else {
                    Text("Private CloudKit DB sync (CKAsset > 900 KB) is safely disabled when CloudKit entitlements are absent.")
                        .font(.caption2)
                        .foregroundStyle(XenZTheme.textSecondary)
                }
            }
            .padding(.vertical, 2)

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
            if iCloudSyncService.isAvailable || cloudKitSyncService.isAvailable {
                Text("Profiles are LZFSE-compressed and encrypted with 600,000 PBKDF2-HMAC-SHA256 + AES-256-GCM AAD before upload. Your password is never stored in iCloud.")
            }
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var nearbyPeerSharingSection: some View {
        let passphraseValid = peerSharePassword.count >= BackupCrypto.minimumPasswordLength

        return Section {
            SecureField(
                String(localized: "Transfer Passphrase (min \(BackupCrypto.minimumPasswordLength) chars)"),
                text: $peerSharePassword
            )
            .focused($focusedField, equals: .peerSharePassword)

            HStack(spacing: 10) {
                Button {
                    HapticsManager.selection()
                    peerSharingService.toggleBrowsing()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: peerSharingService.isBrowsing ? "antenna.radiowaves.left.and.right.slash" : "magnifyingglass")
                        Text(peerSharingService.isBrowsing ? "Stop Scan" : "Find Nearby")
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(peerSharingService.isBrowsing ? XenZTheme.onAccent : XenZTheme.textPrimary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .background(peerSharingService.isBrowsing ? accent : XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)

                Button {
                    HapticsManager.selection()
                    peerSharingService.toggleHosting()
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: peerSharingService.isHosting ? "tray.and.arrow.down.fill" : "tray.and.arrow.down")
                        Text(peerSharingService.isHosting ? "Receiving…" : "Receive Mode")
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(peerSharingService.isHosting ? XenZTheme.onAccent : XenZTheme.textPrimary)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .background(peerSharingService.isHosting ? XenZTheme.emerald : XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
                }
                .buttonStyle(.plain)
            }

            if !peerSharingService.discoveredPeers.isEmpty {
                ForEach(peerSharingService.discoveredPeers, id: \.self) { peer in
                    let isConnected = peerSharingService.connectedPeers.contains(peer)
                    HStack {
                        Image(systemName: isConnected ? "iphone.radiowaves.left.and.right" : "iphone")
                            .foregroundStyle(isConnected ? XenZTheme.emerald : accent)
                        Text(peer.displayName)
                            .font(.subheadline)
                            .foregroundStyle(XenZTheme.textPrimary)
                            .lineLimit(1)
                        Spacer()
                        if isConnected {
                            Text("Connected")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(XenZTheme.emerald)
                        } else {
                            Button("Connect") {
                                peerSharingService.invitePeer(peer)
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(accent)
                        }
                    }
                }
            }

            if !peerSharingService.connectedPeers.isEmpty {
                if let activeNode = subscriptionService.activeNode {
                    Button {
                        sendActiveNodeToPeers(activeNode)
                    } label: {
                        Label("Send Active Node (\(activeNode.displayName))", systemImage: "paperplane.fill")
                            .foregroundStyle(accent)
                    }
                    .disabled(!passphraseValid || peerActionBusy)
                }

                Button {
                    sendFullProfileToPeers()
                } label: {
                    Label("Send Encrypted Profile to Connected Device(s)", systemImage: "lock.rotation.open")
                        .foregroundStyle(XenZTheme.emerald)
                }
                .disabled(!passphraseValid || peerActionBusy)
            }

            Button {
                shareViaAirDropFallback()
            } label: {
                HStack {
                    Label("Share Encrypted Backup via AirDrop", systemImage: "airplayaudio")
                        .foregroundStyle(accent)
                    Spacer()
                    if peerActionBusy {
                        ProgressView().tint(accent)
                    }
                }
            }
            .disabled(!passphraseValid || peerActionBusy)

            if let status = peerSharingService.statusMessage {
                Text(status)
                    .font(.caption2)
                    .foregroundStyle(XenZTheme.textSecondary)
            }
            if let error = peerSharingService.lastError {
                Text(error)
                    .font(.caption2)
                    .foregroundStyle(XenZTheme.rose)
            }
        } header: {
            Text("Nearby Peer Sharing (P2P & AirDrop)")
        } footer: {
            Text("Transfers use MultipeerConnectivity (`xenzvpn-p2p`) with required link encryption plus BackupCrypto v2 (PBKDF2 600k + AES-256-GCM). Receiving devices must confirm before importing.")
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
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
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
    }

    private var resetSection: some View {
        Section {
            Button(role: .destructive) {
                showResetConfirmation = true
            } label: {
                Label("Reset Sharing to Recommended Defaults", systemImage: "arrow.counterclockwise")
            }
        }
        .listRowBackground(XenZTheme.card)
        .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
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

    private func pushCloudKitSnapshot() {
        focusedField = nil
        let password = iCloudSyncPassword
        let snapshot = subscriptionService.currentAppStateSnapshot()
        cloudKitStatusMessage = nil
        cloudKitStatusIsError = false
        Task {
            do {
                try await cloudKitSyncService.pushSnapshot(state: snapshot, password: password)
                cloudKitStatusIsError = false
                cloudKitStatusMessage = String(localized: "Encrypted CKAsset snapshot synced to Private CloudKit.")
                HapticsManager.connectSuccess()
            } catch {
                cloudKitStatusIsError = true
                cloudKitStatusMessage = error.localizedDescription
                HapticsManager.error()
            }
        }
    }

    private func pullCloudKitSnapshot() {
        focusedField = nil
        let password = iCloudSyncPassword
        cloudKitStatusMessage = nil
        cloudKitStatusIsError = false
        Task {
            do {
                if let restored = try await cloudKitSyncService.pullSnapshot(password: password) {
                    subscriptionService.applyRestoredState(restored)
                    cloudKitStatusIsError = false
                    cloudKitStatusMessage = String(localized: "Profiles and settings restored from Private CloudKit.")
                    HapticsManager.connectSuccess()
                } else {
                    cloudKitStatusIsError = true
                    cloudKitStatusMessage = String(localized: "No encrypted snapshot found in Private CloudKit.")
                }
            } catch {
                cloudKitStatusIsError = true
                cloudKitStatusMessage = error.localizedDescription
                HapticsManager.error()
            }
        }
    }

    private func deleteCloudKitSnapshot() {
        cloudKitStatusMessage = nil
        cloudKitStatusIsError = false
        Task {
            do {
                try await cloudKitSyncService.deleteRemoteSnapshot()
                cloudKitStatusIsError = false
                cloudKitStatusMessage = String(localized: "Private CloudKit snapshot deleted.")
                HapticsManager.selection()
            } catch {
                cloudKitStatusIsError = true
                cloudKitStatusMessage = error.localizedDescription
                HapticsManager.error()
            }
        }
    }

    private func sendActiveNodeToPeers(_ node: VPNNode) {
        focusedField = nil
        guard !peerActionBusy else { return }
        peerActionBusy = true
        let password = peerSharePassword
        let groupName = subscriptionService.activeSubscription?.name ?? "Nearby Shared"
        Task {
            defer { peerActionBusy = false }
            do {
                try await peerSharingService.sendNodes([node], profileName: groupName, password: password)
                HapticsManager.connectSuccess()
                subscriptionService.showToast(String(localized: "Sent encrypted node over nearby P2P"))
            } catch {
                HapticsManager.error()
                subscriptionService.showToast(error.localizedDescription)
            }
        }
    }

    private func sendFullProfileToPeers() {
        focusedField = nil
        guard !peerActionBusy else { return }
        peerActionBusy = true
        let password = peerSharePassword
        let snapshot = subscriptionService.currentAppStateSnapshot()
        Task {
            defer { peerActionBusy = false }
            do {
                try await peerSharingService.sendProfileSnapshot(snapshot, password: password)
                HapticsManager.connectSuccess()
                subscriptionService.showToast(String(localized: "Sent encrypted profile over nearby P2P"))
            } catch {
                HapticsManager.error()
                subscriptionService.showToast(error.localizedDescription)
            }
        }
    }

    private func shareViaAirDropFallback() {
        focusedField = nil
        guard !peerActionBusy else { return }
        peerActionBusy = true
        let password = peerSharePassword
        let snapshot = subscriptionService.currentAppStateSnapshot()
        Task {
            defer { peerActionBusy = false }
            do {
                _ = try await peerSharingService.prepareAirDropExport(state: snapshot, password: password)
                HapticsManager.selection()
            } catch {
                HapticsManager.error()
                subscriptionService.showToast(error.localizedDescription)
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

    private static func generateAlphanumericSecret(length: Int = 12) -> String {
        let alphabet = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        var result = ""
        result.reserveCapacity(length)
        var bytes = [UInt8](repeating: 0, count: length)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess {
            var index = 0
            while result.count < length {
                let byte: UInt8
                if index < bytes.count {
                    byte = bytes[index]
                    index += 1
                } else {
                    var single: UInt8 = 0
                    if SecRandomCopyBytes(kSecRandomDefault, 1, &single) == errSecSuccess {
                        byte = single
                    } else {
                        var rng = SystemRandomNumberGenerator()
                        byte = UInt8.random(in: 0...255, using: &rng)
                    }
                }
                // 62 * 4 = 248 gives uniform, unbiased sampling.
                if byte < 248 {
                    result.append(alphabet[Int(byte) % alphabet.count])
                }
            }
        } else {
            var rng = SystemRandomNumberGenerator()
            for _ in 0..<length {
                result.append(alphabet[Int.random(in: 0..<alphabet.count, using: &rng)])
            }
        }
        return result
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

private struct NearbyPayloadConfirmSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @EnvironmentObject private var subscriptionService: SubscriptionService

    let payload: NearbyPeerSharingService.PendingPeerPayload
    let peerSharingService: NearbyPeerSharingService
    let defaultPassword: String

    @State private var password = ""
    @State private var isDecrypting = false
    @State private var errorMessage: String?

    var body: some View {
        let _ = isAMOLED
        NavigationStack {
            Form {
                Section("Incoming Encrypted Transfer") {
                    SettingsSharedHelpers.infoRow("From Device", payload.senderPeerName)
                    SettingsSharedHelpers.infoRow("Sender Label", payload.envelope.senderName)
                    SettingsSharedHelpers.infoRow("Content Type", payload.envelope.kind.displayName)
                    SettingsSharedHelpers.infoRow("Nodes Included", "\(payload.envelope.itemCount)")
                    if let profileName = payload.envelope.profileName, !profileName.isEmpty {
                        SettingsSharedHelpers.infoRow("Profile Name", profileName)
                    }
                    SettingsSharedHelpers.infoRow("Encryption", "BackupCrypto v\(payload.envelope.version)")
                }
                .listRowBackground(XenZTheme.card)
                .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))

                Section {
                    SecureField("Transfer Passphrase", text: $password)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    Text("Decrypt & Confirm Import")
                } footer: {
                    Text(payload.envelope.kind == .fullProfile
                        ? "Importing a full profile backup replaces your current subscriptions and settings."
                        : "Nodes will be merged into a local profile without overwriting existing settings.")
                }
                .listRowBackground(XenZTheme.card)
                .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.caption)
                            .foregroundStyle(XenZTheme.rose)
                    }
                    .listRowBackground(XenZTheme.card)
                    .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
                }

                Section {
                    Button {
                        confirmAndImport()
                    } label: {
                        HStack {
                            Spacer()
                            if isDecrypting {
                                ProgressView().tint(accent)
                                Text("Decrypting…")
                            } else {
                                Label("Confirm & Import", systemImage: "checkmark.shield.fill")
                                    .font(.headline)
                            }
                            Spacer()
                        }
                        .foregroundStyle(accent)
                    }
                    .disabled(isDecrypting || password.isEmpty)
                }
                .listRowBackground(XenZTheme.card)
                .listRowSeparatorTint(XenZTheme.cardBorder.opacity(0.6))
            }
            .scrollContentBackground(.hidden)
            .background(XenZTheme.background)
            .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
            .navigationTitle("Confirm Nearby Import")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                if password.isEmpty && !defaultPassword.isEmpty {
                    password = defaultPassword
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Decline", role: .destructive) {
                        peerSharingService.dismissPendingPayload()
                        dismiss()
                    }
                    .disabled(isDecrypting)
                }
            }
        }
    }

    private func confirmAndImport() {
        guard !isDecrypting else { return }
        isDecrypting = true
        errorMessage = nil
        let passphrase = password
        let envelope = payload.envelope
        Task {
            defer { isDecrypting = false }
            do {
                switch envelope.kind {
                case .nodes:
                    let decoded = try await peerSharingService.decryptNodesPayload(envelope: envelope, password: passphrase)
                    let result = subscriptionService.addOrMergeManualNodes(decoded.nodes, groupName: decoded.profileName)
                    subscriptionService.showToast("Imported \(result.added) node(s) from \(payload.senderPeerName)")
                case .fullProfile:
                    let restored = try await peerSharingService.decryptFullProfilePayload(envelope: envelope, password: passphrase)
                    subscriptionService.applyRestoredState(restored)
                }
                HapticsManager.connectSuccess()
                peerSharingService.dismissPendingPayload()
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
                HapticsManager.error()
            }
        }
    }
}

