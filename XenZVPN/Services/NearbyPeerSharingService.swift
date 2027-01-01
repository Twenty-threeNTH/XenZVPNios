import Foundation
@preconcurrency import MultipeerConnectivity
import os
import SwiftUI
import UIKit
import XenZCore

private final class PeerInvitationHandlerBox: @unchecked Sendable {
    private let handler: OSAllocatedUnfairLock<((Bool, MCSession?) -> Void)?>

    init(_ handler: @escaping (Bool, MCSession?) -> Void) {
        self.handler = OSAllocatedUnfairLock(uncheckedState: handler)
    }

    func respond(accept: Bool, session: MCSession?) {
        let callback = handler.withLockUnchecked { current -> ((Bool, MCSession?) -> Void)? in
            let next = current
            current = nil
            return next
        }
        callback?(accept, session)
    }
}

private struct PeerIDBox: @unchecked Sendable {
    let value: MCPeerID
}

private struct PeerListBox: @unchecked Sendable {
    let value: [MCPeerID]
}

@MainActor
final class NearbyPeerSharingService: NSObject, ObservableObject {
    enum ShareError: LocalizedError, Sendable {
        case noConnectedPeers
        case payloadTooLarge
        case invalidEnvelope
        case passwordTooShort

        var errorDescription: String? {
            switch self {
            case .noConnectedPeers:
                return "Connect to a nearby device first before sending."
            case .payloadTooLarge:
                return "Shared payload exceeds the 5 MB safety limit."
            case .invalidEnvelope:
                return "Received nearby payload is invalid or corrupted."
            case .passwordTooShort:
                return "Use a shared passphrase of at least \(BackupCrypto.minimumPasswordLength) characters."
            }
        }
    }

    enum PayloadKind: String, Codable, Sendable {
        case nodes
        case fullProfile

        var displayName: String {
            switch self {
            case .nodes: return "VPN Nodes"
            case .fullProfile: return "Full Profile Backup"
            }
        }
    }

    struct PeerShareEnvelope: Codable, Sendable {
        let version: Int
        let kind: PayloadKind
        let senderName: String
        let profileName: String?
        let itemCount: Int
        let createdAt: Date
        let encryptedData: Data
    }

    struct DecodedNodesPayload: Codable, Sendable {
        let profileName: String
        let nodes: [VPNNode]
    }

    struct IncomingPeerInvitation: Identifiable {
        let id = UUID()
        let peerID: MCPeerID
        let peerName: String
        fileprivate let handlerBox: PeerInvitationHandlerBox
    }

    struct PendingPeerPayload: Identifiable {
        let id = UUID()
        let senderPeerName: String
        let envelope: PeerShareEnvelope
    }

    struct AirDropExportItem: Identifiable {
        let id = UUID()
        let url: URL
    }

    nonisolated static let serviceType = "xenzvpn-p2p"
    nonisolated static let maxPayloadBytes = 5 * 1024 * 1024

    @Published private(set) var isHosting = false
    @Published private(set) var isBrowsing = false
    @Published private(set) var discoveredPeers: [MCPeerID] = []
    @Published private(set) var connectedPeers: [MCPeerID] = []
    @Published private(set) var statusMessage: String?
    @Published private(set) var lastError: String?
    @Published var pendingIncomingInvitation: IncomingPeerInvitation?
    @Published var pendingReceivedPayload: PendingPeerPayload?
    @Published var airDropExportItem: AirDropExportItem?

    private let localPeerID: MCPeerID
    nonisolated(unsafe) private var session: MCSession?
    nonisolated(unsafe) private var advertiser: MCNearbyServiceAdvertiser?
    nonisolated(unsafe) private var browser: MCNearbyServiceBrowser?

    override init() {
        let rawName = UIDevice.current.name.trimmingCharacters(in: .whitespacesAndNewlines)
        self.localPeerID = MCPeerID(displayName: Self.clampedPeerDisplayName(rawName))
        super.init()
    }

    deinit {
        advertiser?.delegate = nil
        advertiser?.stopAdvertisingPeer()
        browser?.delegate = nil
        browser?.stopBrowsingForPeers()
        session?.delegate = nil
        session?.disconnect()
    }

    private static func clampedPeerDisplayName(_ raw: String) -> String {
        let fallback = "XenZVPN Device"
        let source = raw.isEmpty ? fallback : raw
        var bytes: [UInt8] = []
        bytes.reserveCapacity(63)
        for ch in source {
            let encoded = Array(String(ch).utf8)
            if bytes.count + encoded.count > 63 { break }
            bytes.append(contentsOf: encoded)
        }
        let result = String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return result.isEmpty ? fallback : result
    }

    private func ensureSession() -> MCSession {
        if let existing = session {
            return existing
        }
        let created = MCSession(
            peer: localPeerID,
            securityIdentity: nil,
            encryptionPreference: .required
        )
        created.delegate = self
        session = created
        return created
    }

    // MARK: - Advertising & Browsing

    func toggleHosting() {
        if isHosting {
            stopHosting()
        } else {
            startHosting()
        }
    }

    func startHosting() {
        lastError = nil
        _ = ensureSession()
        advertiser?.delegate = nil
        advertiser?.stopAdvertisingPeer()

        let newAdvertiser = MCNearbyServiceAdvertiser(
            peer: localPeerID,
            discoveryInfo: ["app": "XenZVPN", "v": "2"],
            serviceType: Self.serviceType
        )
        newAdvertiser.delegate = self
        newAdvertiser.startAdvertisingPeer()
        advertiser = newAdvertiser
        isHosting = true
        statusMessage = "Waiting for nearby senders as \"\(localPeerID.displayName)\"…"
    }

    func stopHosting() {
        advertiser?.delegate = nil
        advertiser?.stopAdvertisingPeer()
        advertiser = nil
        isHosting = false
        if let pending = pendingIncomingInvitation {
            pending.handlerBox.respond(accept: false, session: nil)
            pendingIncomingInvitation = nil
        }
        if !isBrowsing && connectedPeers.isEmpty {
            statusMessage = nil
        }
    }

    func toggleBrowsing() {
        if isBrowsing {
            stopBrowsing()
        } else {
            startBrowsing()
        }
    }

    func startBrowsing() {
        lastError = nil
        _ = ensureSession()
        browser?.delegate = nil
        browser?.stopBrowsingForPeers()
        discoveredPeers.removeAll()

        let newBrowser = MCNearbyServiceBrowser(
            peer: localPeerID,
            serviceType: Self.serviceType
        )
        newBrowser.delegate = self
        newBrowser.startBrowsingForPeers()
        browser = newBrowser
        isBrowsing = true
        statusMessage = "Searching for nearby XenZVPN devices…"
    }

    func stopBrowsing() {
        browser?.delegate = nil
        browser?.stopBrowsingForPeers()
        browser = nil
        isBrowsing = false
        discoveredPeers.removeAll()
        if !isHosting && connectedPeers.isEmpty {
            statusMessage = nil
        }
    }

    func invitePeer(_ peerID: MCPeerID) {
        lastError = nil
        let activeSession = ensureSession()
        if browser == nil {
            startBrowsing()
        }
        browser?.invitePeer(peerID, to: activeSession, withContext: nil, timeout: 25)
        statusMessage = "Connecting to \(peerID.displayName)…"
    }

    func respondToInvitation(accept: Bool) {
        guard let invitation = pendingIncomingInvitation else { return }
        pendingIncomingInvitation = nil
        if accept {
            invitation.handlerBox.respond(accept: true, session: ensureSession())
            statusMessage = "Accepted connection from \(invitation.peerName)."
        } else {
            invitation.handlerBox.respond(accept: false, session: nil)
            statusMessage = "Declined connection from \(invitation.peerName)."
        }
    }

    func stopAll() {
        stopHosting()
        stopBrowsing()
        session?.delegate = nil
        session?.disconnect()
        session = nil
        connectedPeers.removeAll()
        statusMessage = nil
    }

    // MARK: - Encrypted Sending (Multipeer & AirDrop Fallback)

    func sendNodes(
        _ nodes: [VPNNode],
        profileName: String,
        password: String,
        to targetPeer: MCPeerID? = nil
    ) async throws {
        guard password.count >= BackupCrypto.minimumPasswordLength else {
            lastError = ShareError.passwordTooShort.localizedDescription
            throw ShareError.passwordTooShort
        }
        let recipients: [MCPeerID] = targetPeer.map { [$0] } ?? connectedPeers
        guard !recipients.isEmpty, let activeSession = session else {
            lastError = ShareError.noConnectedPeers.localizedDescription
            throw ShareError.noConnectedPeers
        }

        let senderName = localPeerID.displayName
        let envelopeData = try await Task.detached(priority: .userInitiated) {
            let cleanNodes = nodes.map { node -> VPNNode in
                var copy = node
                copy.latencyMs = nil
                copy.quality = nil
                copy.originalURI = nil
                return copy
            }
            let inner = DecodedNodesPayload(profileName: profileName, nodes: cleanNodes)
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let plaintext = try encoder.encode(inner)
            let encrypted = try BackupCrypto.encryptData(plaintext, password: password)
            let envelope = PeerShareEnvelope(
                version: BackupCrypto.currentVersion,
                kind: .nodes,
                senderName: senderName,
                profileName: profileName,
                itemCount: cleanNodes.count,
                createdAt: Date(),
                encryptedData: encrypted
            )
            let wireData = try encoder.encode(envelope)
            guard wireData.count <= Self.maxPayloadBytes else {
                throw ShareError.payloadTooLarge
            }
            return wireData
        }.value

        try activeSession.send(envelopeData, toPeers: recipients, with: .reliable)
        lastError = nil
        statusMessage = "Sent \(nodes.count) encrypted node(s) to \(recipients.count) device(s)."
    }

    func sendProfileSnapshot(
        _ state: PersistedAppState,
        password: String,
        to targetPeer: MCPeerID? = nil
    ) async throws {
        guard password.count >= BackupCrypto.minimumPasswordLength else {
            lastError = ShareError.passwordTooShort.localizedDescription
            throw ShareError.passwordTooShort
        }
        let recipients: [MCPeerID] = targetPeer.map { [$0] } ?? connectedPeers
        guard !recipients.isEmpty, let activeSession = session else {
            lastError = ShareError.noConnectedPeers.localizedDescription
            throw ShareError.noConnectedPeers
        }

        let senderName = localPeerID.displayName
        let totalNodes = state.subscriptions.reduce(0) { $0 + $1.nodes.count }
        let envelopeData = try await Task.detached(priority: .userInitiated) {
            let encrypted = try BackupCrypto.encrypt(state: state, password: password)
            let envelope = PeerShareEnvelope(
                version: BackupCrypto.currentVersion,
                kind: .fullProfile,
                senderName: senderName,
                profileName: nil,
                itemCount: totalNodes,
                createdAt: Date(),
                encryptedData: encrypted
            )
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let wireData = try encoder.encode(envelope)
            guard wireData.count <= Self.maxPayloadBytes else {
                throw ShareError.payloadTooLarge
            }
            return wireData
        }.value

        try activeSession.send(envelopeData, toPeers: recipients, with: .reliable)
        lastError = nil
        statusMessage = "Sent encrypted profile (\(totalNodes) node(s)) to \(recipients.count) device(s)."
    }

    func prepareAirDropExport(state: PersistedAppState, password: String) async throws -> URL {
        guard password.count >= BackupCrypto.minimumPasswordLength else {
            lastError = ShareError.passwordTooShort.localizedDescription
            throw ShareError.passwordTooShort
        }
        let fileURL = try await Task.detached(priority: .userInitiated) {
            let encrypted = try BackupCrypto.encrypt(state: state, password: password)
            guard encrypted.count <= Self.maxPayloadBytes else {
                throw ShareError.payloadTooLarge
            }
            let url = FileManager.default.temporaryDirectory
                .appendingPathComponent("XenZVPN-Nearby-\(Int(Date().timeIntervalSince1970)).xenzbackup")
            try encrypted.write(to: url, options: [.atomic])
            return url
        }.value
        airDropExportItem = AirDropExportItem(url: fileURL)
        lastError = nil
        return fileURL
    }

    func cleanupAirDropFile() {
        if let url = airDropExportItem?.url {
            try? FileManager.default.removeItem(at: url)
        }
        airDropExportItem = nil
    }

    // MARK: - Explicit Confirmation Decryption

    func decryptNodesPayload(envelope: PeerShareEnvelope, password: String) async throws -> DecodedNodesPayload {
        try await Task.detached(priority: .userInitiated) {
            let plaintext = try BackupCrypto.decryptData(envelope.encryptedData, password: password)
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            return try decoder.decode(DecodedNodesPayload.self, from: plaintext)
        }.value
    }

    func decryptFullProfilePayload(envelope: PeerShareEnvelope, password: String) async throws -> PersistedAppState {
        try await Task.detached(priority: .userInitiated) {
            var restored = try BackupCrypto.decrypt(data: envelope.encryptedData, password: password)
            let localSettings = SharedContainerStore.shared.loadSettings()
            restored.settings.hasAcceptedVPNPrivacyConsent = localSettings.hasAcceptedVPNPrivacyConsent
            restored.settings.hasCompletedOnboarding = localSettings.hasCompletedOnboarding
            return restored
        }.value
    }

    func dismissPendingPayload() {
        pendingReceivedPayload = nil
    }
}

// MARK: - MCSessionDelegate

extension NearbyPeerSharingService: MCSessionDelegate {
    nonisolated func session(_ session: MCSession, peer peerID: MCPeerID, didChange state: MCSessionState) {
        let peersBox = PeerListBox(value: session.connectedPeers)
        let peerName = peerID.displayName
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.connectedPeers = peersBox.value
            switch state {
            case .connected:
                self.statusMessage = "Connected to \(peerName)."
            case .connecting:
                self.statusMessage = "Connecting to \(peerName)…"
            case .notConnected:
                if self.connectedPeers.isEmpty && !self.isHosting && !self.isBrowsing {
                    self.statusMessage = "Disconnected from \(peerName)."
                }
            @unknown default:
                break
            }
        }
    }

    nonisolated func session(_ session: MCSession, didReceive data: Data, fromPeer peerID: MCPeerID) {
        guard data.count <= Self.maxPayloadBytes else {
            Task { @MainActor [weak self] in
                self?.lastError = ShareError.payloadTooLarge.localizedDescription
            }
            return
        }
        let senderPeerName = peerID.displayName
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let envelope = try? decoder.decode(PeerShareEnvelope.self, from: data) else {
            Task { @MainActor [weak self] in
                self?.lastError = ShareError.invalidEnvelope.localizedDescription
            }
            return
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.lastError = nil
            self.pendingReceivedPayload = PendingPeerPayload(
                senderPeerName: senderPeerName,
                envelope: envelope
            )
            self.statusMessage = "Received encrypted \(envelope.kind.displayName.lowercased()) from \(senderPeerName)."
        }
    }

    nonisolated func session(
        _ session: MCSession,
        didReceive stream: InputStream,
        withName streamName: String,
        fromPeer peerID: MCPeerID
    ) {}

    nonisolated func session(
        _ session: MCSession,
        didStartReceivingResourceWithName resourceName: String,
        fromPeer peerID: MCPeerID,
        with progress: Progress
    ) {}

    nonisolated func session(
        _ session: MCSession,
        didFinishReceivingResourceWithName resourceName: String,
        fromPeer peerID: MCPeerID,
        at localURL: URL?,
        withError error: Error?
    ) {}
}

// MARK: - MCNearbyServiceAdvertiserDelegate

extension NearbyPeerSharingService: MCNearbyServiceAdvertiserDelegate {
    nonisolated func advertiser(
        _ advertiser: MCNearbyServiceAdvertiser,
        didReceiveInvitationFromPeer peerID: MCPeerID,
        withContext context: Data?,
        invitationHandler: @escaping (Bool, MCSession?) -> Void
    ) {
        let box = PeerInvitationHandlerBox(invitationHandler)
        let peerBox = PeerIDBox(value: peerID)
        let peerName = peerID.displayName
        Task { @MainActor [weak self] in
            guard let self else {
                box.respond(accept: false, session: nil)
                return
            }
            if let existing = self.pendingIncomingInvitation {
                existing.handlerBox.respond(accept: false, session: nil)
            }
            self.pendingIncomingInvitation = IncomingPeerInvitation(
                peerID: peerBox.value,
                peerName: peerName,
                handlerBox: box
            )
        }
    }

    nonisolated func advertiser(
        _ advertiser: MCNearbyServiceAdvertiser,
        didNotStartAdvertisingPeer error: Error
    ) {
        let message = error.localizedDescription
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.isHosting = false
            self.lastError = "Unable to start Receive Mode: \(message)"
        }
    }
}

// MARK: - MCNearbyServiceBrowserDelegate

extension NearbyPeerSharingService: MCNearbyServiceBrowserDelegate {
    nonisolated func browser(
        _ browser: MCNearbyServiceBrowser,
        foundPeer peerID: MCPeerID,
        withDiscoveryInfo info: [String: String]?
    ) {
        let peerBox = PeerIDBox(value: peerID)
        Task { @MainActor [weak self] in
            guard let self else { return }
            if !self.discoveredPeers.contains(peerBox.value) {
                self.discoveredPeers.append(peerBox.value)
            }
        }
    }

    nonisolated func browser(
        _ browser: MCNearbyServiceBrowser,
        lostPeer peerID: MCPeerID
    ) {
        let peerBox = PeerIDBox(value: peerID)
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.discoveredPeers.removeAll { $0 == peerBox.value }
        }
    }

    nonisolated func browser(
        _ browser: MCNearbyServiceBrowser,
        didNotStartBrowsingForPeers error: Error
    ) {
        let message = error.localizedDescription
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.isBrowsing = false
            self.lastError = "Unable to browse nearby devices: \(message)"
        }
    }
}

// MARK: - AirDrop / Share Sheet Fallback

struct NearbyAirDropShareSheet: UIViewControllerRepresentable {
    let url: URL
    let onComplete: () -> Void

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: [url], applicationActivities: nil)
        controller.completionWithItemsHandler = { _, _, _, _ in
            onComplete()
        }
        return controller
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
