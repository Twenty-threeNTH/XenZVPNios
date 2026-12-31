import SwiftUI
import UIKit
import XenZCore

struct NodeEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    let editingNode: VPNNode?
    let subscriptionID: UUID?

    @State private var name = ""
    @State private var selectedProtocol: VPNProtocol = .vless
    @State private var server = ""
    @State private var portText = "443"

    // Credentials
    @State private var uuid = ""
    @State private var username = ""
    @State private var password = ""
    @State private var flow = "xtls-rprx-vision"
    @State private var vlessEncryption = ""
    @State private var vmessSecurity = "auto"
    @State private var vmessAlterId = "0"
    @State private var method = "aes-256-gcm"
    @State private var obfsPassword = ""
    @State private var upMbps = ""
    @State private var downMbps = ""

    // Legacy TUIC / AnyTLS / ShadowTLS
    @State private var congestionControl = "bbr"
    @State private var udpRelayMode = "native"
    @State private var zeroRTTHandshake = false
    @State private var heartbeat = ""
    @State private var idleCheckInterval = ""
    @State private var idleTimeout = ""
    @State private var minIdleSession = ""
    @State private var shadowTLSVersion = 3

    // TLS / Reality / Certificate Pinning
    @State private var tlsEnabled = true
    @State private var sni = ""
    @State private var insecure = false
    @State private var useSystemCA = false
    @State private var pinnedPeerCertSha256 = ""
    @State private var verifyPeerCertByName = ""
    @State private var alpnText = ""
    @State private var fingerprint = "chrome"
    @State private var realityPublicKey = ""
    @State private var realityShortId = ""
    @State private var realitySpiderX = ""
    @State private var realityMldsa65Verify = ""
    @State private var echConfigList = ""
    @State private var echForceQuery = ""

    // Transport
    @State private var transportType: VPNTransportType = .tcp
    @State private var transportPath = "/"
    @State private var transportHost = ""
    @State private var grpcServiceName = ""
    @State private var wsEarlyData = ""
    @State private var xhttpMode = "auto"
    @State private var xhttpExtra = ""
    @State private var xhttpDisableChromeParrot = false
    @State private var splitDownloadEnabled = false
    @State private var splitDownloadAddress = ""
    @State private var splitDownloadPort = ""
    @State private var splitDownloadSNI = ""
    @State private var kcpSeed = ""
    @State private var kcpHeaderType = "none"

    // WireGuard / SSH key
    @State private var wgPrivateKey = ""
    @State private var wgPublicKey = ""
    @State private var wgPSK = ""
    @State private var wgAddress = "10.0.0.2/32"
    @State private var wgMTU = "1280"
    @State private var wgReserved = ""
    @State private var sshPrivateKey = ""

    // Proxy Chaining (Detour)
    @State private var detourNodeID: UUID?

    @State private var isTLSExpanded = false
    @State private var isTransportExpanded = false
    @State private var isChainExpanded = false
    @State private var didPopulate = false
    @State private var initialSnapshot = ""
    @State private var showDiscardConfirm = false

    @State private var errorMessage: String?

    init(editingNode: VPNNode? = nil, subscriptionID: UUID? = nil) {
        self.editingNode = editingNode
        self.subscriptionID = subscriptionID
    }

    private var candidateDetourNodes: [VPNNode] {
        let pool: [VPNNode]
        if let subID = subscriptionID ?? editingNode?.subscriptionID,
           let sub = subscriptionService.subscriptions.first(where: { $0.id == subID })
        {
            pool = sub.nodes
        } else {
            pool = subscriptionService.activeNodesForConfig
        }
        return pool.filter { candidate in
            guard candidate.isXraySupported else { return false }
            guard let currentID = editingNode?.id else { return true }
            return !XrayConfigGenerator.wouldCreateDetourCycle(
                nodeID: currentID,
                proposedDetourID: candidate.id,
                in: pool
            )
        }
    }

    private var selectedDetourNode: VPNNode? {
        guard let detourNodeID else { return nil }
        return candidateDetourNodes.first(where: { $0.id == detourNodeID })
    }

    private var quickPairRelays: [VPNNode] {
        let ranked = candidateDetourNodes
            .filter { $0.protocol != .wireguard }
            .sorted { lhs, rhs in
                let lScore = lhs.quality?.qualityScore ?? -1
                let rScore = rhs.quality?.qualityScore ?? -1
                if lScore != rScore, (lScore > 0 || rScore > 0) {
                    return lScore > rScore
                }
                let lMs = (lhs.latencyMs ?? -1) > 0 ? (lhs.latencyMs ?? .max) : .max
                let rMs = (rhs.latencyMs ?? -1) > 0 ? (rhs.latencyMs ?? .max) : .max
                if lMs != rMs {
                    return lMs < rMs
                }
                if lhs.isFavorite != rhs.isFavorite {
                    return lhs.isFavorite && !rhs.isFavorite
                }
                return lhs.displayName.localizedCaseInsensitiveCompare(rhs.displayName) == .orderedAscending
            }
        if !ranked.isEmpty {
            return Array(ranked.prefix(3))
        }
        return Array(candidateDetourNodes.prefix(3))
    }

    private var isUnsupportedLegacyProtocol: Bool {
        selectedProtocol == .tuic || selectedProtocol == .anytls || selectedProtocol == .shadowtls || selectedProtocol == .ssh
    }

    private var isUnsupportedLegacyTransport: Bool {
        supportsTransport && transportType == .http
    }

    private var supportsTLS: Bool {
        selectedProtocol != .shadowsocks && selectedProtocol != .wireguard && selectedProtocol != .socks && selectedProtocol != .ssh
    }

    private var requiresTLS: Bool {
        selectedProtocol == .trojan || selectedProtocol == .hysteria2 || selectedProtocol == .tuic ||
            selectedProtocol == .anytls || selectedProtocol == .shadowtls
    }

    private var supportsTransport: Bool {
        selectedProtocol == .vless || selectedProtocol == .vmess || selectedProtocol == .trojan
    }

    private var supportsReality: Bool {
        selectedProtocol == .vless || selectedProtocol == .trojan || selectedProtocol == .vmess
    }

    private var supportsVisionFlow: Bool {
        selectedProtocol == .vless && transportType == .tcp && tlsEnabled
    }

    private var hasRealitySNIWarning: Bool {
        guard supportsReality,
              tlsEnabled || requiresTLS,
              !realityPublicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            return false
        }
        let trimmedSNI = VPNNode.normalizeHost(sni)
        if !trimmedSNI.isEmpty {
            return XrayConfigGenerator.isIPAddress(trimmedSNI)
        }
        let trimmedServer = VPNNode.normalizeHost(server)
        return trimmedServer.isEmpty || XrayConfigGenerator.isIPAddress(trimmedServer)
    }

    private var hasXHTTPDownloadSettingsHint: Bool {
        guard transportType == .xhttp else { return false }
        let raw = xhttpExtra.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty,
              let data = raw.data(using: .utf8),
              let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let downloadSettings = json["downloadSettings"] as? [String: Any]
        else {
            return false
        }
        return !downloadSettings.isEmpty
    }

    private var isEditingWARPNode: Bool {
        guard selectedProtocol == .wireguard else { return false }
        let trimmedServer = server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmedServer.contains("cloudflareclient.com")
            || trimmedServer.hasPrefix("162.159.")
            || name.localizedCaseInsensitiveContains("warp")
            || wgPublicKey.trimmingCharacters(in: .whitespacesAndNewlines) == VPNNode.cloudflareWARPDefaultPublicKey
    }

    private var hasValidWGReservedInput: Bool {
        guard let parsed = parseWireGuardReserved(wgReserved) else { return false }
        return parsed.count == 3 && parsed.allSatisfy { (0...255).contains($0) }
    }

    private func transportLabel(_ type: VPNTransportType) -> String {
        switch type {
        case .tcp: return "TCP (RAW)"
        case .xhttp: return "XHTTP (SplitHTTP)"
        case .ws: return "WebSocket (WS)"
        case .httpupgrade: return "HTTPUpgrade"
        case .grpc: return "gRPC"
        case .kcp: return "mKCP"
        case .http: return "HTTP/2 (Legacy • Unsupported)"
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                if isUnsupportedLegacyProtocol || isUnsupportedLegacyTransport {
                    Section {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(XenZTheme.rose)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(isUnsupportedLegacyProtocol ? "Legacy Protocol Unsupported by Xray-core" : "Legacy HTTP Transport Removed in Xray-core v26")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(XenZTheme.rose)
                                Text(
                                    isUnsupportedLegacyProtocol
                                        ? "\(selectedProtocol.displayName) is kept for profile compatibility only and is skipped by Xray-core v26.12.22. Use VLESS, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, SOCKS5, or HTTP instead."
                                        : "Legacy HTTP/2 (http/h2) transport was removed in Xray-core v26. Switch Transport to XHTTP (SplitHTTP), WebSocket, HTTPUpgrade, gRPC, or TCP (RAW)."
                                )
                                .font(.caption2)
                                .foregroundStyle(XenZTheme.textPrimary.opacity(0.9))
                            }
                        }
                        .padding(.vertical, 2)
                    }
                    .listRowBackground(XenZTheme.rose.opacity(0.14))
                }

                Section("Server") {
                    TextField("Name (e.g. Singapore 01)", text: $name)
                    Picker("Protocol", selection: $selectedProtocol) {
                        ForEach(VPNProtocol.allCases) { proto in
                            let legacy = proto == .tuic || proto == .anytls || proto == .shadowtls || proto == .ssh
                            Text(legacy ? "\(proto.displayName) (Legacy)" : proto.displayName).tag(proto)
                        }
                    }
                    TextField("Server Host / IP", text: $server)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Port", text: $portText)
                        .keyboardType(.numberPad)
                }
                .listRowBackground(XenZTheme.card)

                if selectedProtocol == .wireguard {
                    Section("WireGuard Keys") {
                        TextField("Private Key", text: $wgPrivateKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Peer Public Key", text: $wgPublicKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Pre-Shared Key (optional)", text: $wgPSK)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Local Address (10.0.0.2/32)", text: $wgAddress)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("MTU (1280)", text: $wgMTU)
                            .keyboardType(.numberPad)
                        TextField("Reserved (optional, e.g. 1,2,3 or Base64)", text: $wgReserved)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        if isEditingWARPNode && !hasValidWGReservedInput {
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .font(.caption)
                                    .foregroundStyle(XenZTheme.amber)
                                    .padding(.top, 1)
                                Text("Cloudflare WARP requires a 3-byte reserved array decoded from client_id; otherwise handshakes silently time out.")
                                    .font(.caption2)
                                    .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                    .listRowBackground(XenZTheme.card)
                } else {
                    authSection

                    if supportsTLS {
                        tlsSection
                    }

                    if supportsTransport {
                        transportSection
                    }
                }

                if !candidateDetourNodes.isEmpty {
                    multiHopChainSection
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(XenZTheme.rose)
                    }
                    .listRowBackground(XenZTheme.card)
                }
            }
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle(editingNode == nil ? "New Server" : "Edit Server")
            .navigationBarTitleDisplayMode(.inline)
            .interactiveDismissDisabled(isDirty)
            .onAppear {
                if !didPopulate {
                    didPopulate = true
                    populateIfEditing()
                    initialSnapshot = currentFormSnapshot
                }
            }
            .onDisappear {
                dismissKeyboard()
            }
            .onChange(of: scenePhase) { newPhase in
                if newPhase != .active {
                    dismissKeyboard()
                }
            }
            .onChange(of: transportType) { _ in
                if !supportsVisionFlow && flow.lowercased().contains("vision") {
                    flow = ""
                }
            }
            .onChange(of: tlsEnabled) { _ in
                if !supportsVisionFlow && flow.lowercased().contains("vision") {
                    flow = ""
                }
            }
            .onChange(of: selectedProtocol) { _ in
                if !supportsVisionFlow && flow.lowercased().contains("vision") {
                    flow = ""
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        dismissKeyboard()
                        if isDirty {
                            showDiscardConfirm = true
                        } else {
                            dismiss()
                        }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        dismissKeyboard()
                        saveNode()
                    }
                }
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button("Done") {
                        dismissKeyboard()
                    }
                }
            }
            .confirmationDialog(
                "Discard Unsaved Changes?",
                isPresented: $showDiscardConfirm,
                titleVisibility: .visible
            ) {
                Button("Discard Changes", role: .destructive) {
                    dismissKeyboard()
                    dismiss()
                }
                Button("Keep Editing", role: .cancel) {}
            }
        }
    }

    private func dismissKeyboard() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }

    private var isDirty: Bool {
        didPopulate && currentFormSnapshot != initialSnapshot
    }

    private var currentFormSnapshot: String {
        [
            name, selectedProtocol.rawValue, server, portText, uuid, username, password,
            flow, vlessEncryption, vmessSecurity, vmessAlterId, method, obfsPassword,
            upMbps, downMbps, congestionControl, udpRelayMode, String(zeroRTTHandshake),
            heartbeat, idleCheckInterval, idleTimeout, minIdleSession, String(shadowTLSVersion),
            String(tlsEnabled), sni, String(insecure), String(useSystemCA),
            pinnedPeerCertSha256, verifyPeerCertByName, alpnText, fingerprint,
            realityPublicKey, realityShortId, realitySpiderX, realityMldsa65Verify,
            echConfigList, echForceQuery,
            transportType.rawValue, transportPath, transportHost, grpcServiceName,
            wsEarlyData, xhttpMode, xhttpExtra, String(xhttpDisableChromeParrot),
            String(splitDownloadEnabled), splitDownloadAddress, splitDownloadPort, splitDownloadSNI,
            kcpSeed, kcpHeaderType, wgPrivateKey, wgPublicKey, wgPSK, wgAddress,
            wgMTU, wgReserved, sshPrivateKey, detourNodeID?.uuidString ?? "",
        ].joined(separator: "\u{1F}")
    }

    private var authSection: some View {
        Section("Authentication & Options") {
            if selectedProtocol == .vless || selectedProtocol == .vmess || selectedProtocol == .tuic {
                TextField("UUID", text: $uuid)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.subheadline.monospaced())
            }
            if selectedProtocol == .socks || selectedProtocol == .http || selectedProtocol == .ssh {
                TextField(selectedProtocol == .ssh ? "Username" : "Username (optional)", text: $username)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            if selectedProtocol == .vless {
                TextField("Flow (optional, e.g. xtls-rprx-vision)", text: $flow)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("VLESS Encryption (optional, default none)", text: $vlessEncryption)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.caption.monospaced())
                Text("Leave VLESS Encryption blank for \"none\", or paste Xray PQ encryption string (e.g. mlkem768x25519plus.*).")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            if selectedProtocol == .vmess {
                Picker("Cipher", selection: $vmessSecurity) {
                    ForEach(["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"], id: \.self) { cipher in
                        Text(cipher).tag(cipher)
                    }
                }
                TextField("Alter ID (0)", text: $vmessAlterId)
                    .keyboardType(.numberPad)
            }
            if selectedProtocol == .trojan || selectedProtocol == .shadowsocks ||
                selectedProtocol == .hysteria2 || selectedProtocol == .tuic ||
                selectedProtocol == .anytls || (selectedProtocol == .shadowtls && shadowTLSVersion >= 2) ||
                selectedProtocol == .socks || selectedProtocol == .http || selectedProtocol == .ssh
            {
                TextField(
                    (selectedProtocol == .socks || selectedProtocol == .http || selectedProtocol == .shadowtls || selectedProtocol == .ssh)
                        ? "Password (optional)"
                        : "Password",
                    text: $password
                )
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            }
            if selectedProtocol == .ssh {
                TextField("Private Key (optional, PEM)", text: $sshPrivateKey)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.caption.monospaced())
            }
            if selectedProtocol == .shadowsocks {
                TextField("Cipher Method (aes-256-gcm or 2022-blake3-*)", text: $method)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            if selectedProtocol == .hysteria2 {
                TextField("Salamander Obfs Password (optional)", text: $obfsPassword)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Upload Bandwidth Mbps (optional)", text: $upMbps)
                    .keyboardType(.numberPad)
                TextField("Download Bandwidth Mbps (optional)", text: $downMbps)
                    .keyboardType(.numberPad)
            }
            if selectedProtocol == .tuic {
                Picker("Congestion Control", selection: $congestionControl) {
                    Text("BBR").tag("bbr")
                    Text("Cubic").tag("cubic")
                    Text("New Reno").tag("new_reno")
                }
                Picker("UDP Relay Mode", selection: $udpRelayMode) {
                    Text("Native").tag("native")
                    Text("QUIC").tag("quic")
                }
                Toggle("0-RTT Handshake", isOn: $zeroRTTHandshake)
                TextField("Heartbeat (optional, e.g. 10s)", text: $heartbeat)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            if selectedProtocol == .anytls {
                TextField("Idle Check Interval (optional, e.g. 30s)", text: $idleCheckInterval)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Idle Session Timeout (optional, e.g. 30s)", text: $idleTimeout)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Min Idle Sessions (optional)", text: $minIdleSession)
                    .keyboardType(.numberPad)
            }
            if selectedProtocol == .shadowtls {
                Picker("ShadowTLS Version", selection: $shadowTLSVersion) {
                    Text("v1").tag(1)
                    Text("v2").tag(2)
                    Text("v3").tag(3)
                }
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var tlsSection: some View {
        Section {
            DisclosureGroup(isExpanded: $isTLSExpanded) {
                if !requiresTLS {
                    Toggle("Enable TLS", isOn: $tlsEnabled)
                }
                if tlsEnabled || requiresTLS {
                    TextField("SNI (defaults to server)", text: $sni)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("ALPN (comma-separated, e.g. h2,http/1.1)", text: $alpnText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Toggle("Use System Root CAs", isOn: $useSystemCA)
                    TextField("Pinned Cert SHA-256 (pcs, optional)", text: $pinnedPeerCertSha256)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.caption.monospaced())
                    TextField("Verify Cert Name (vcn, optional)", text: $verifyPeerCertByName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.caption.monospaced())
                    if insecure {
                        Toggle("Legacy Allow Insecure (Removed in Xray v26)", isOn: $insecure)
                        if pinnedPeerCertSha256.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            Label(
                                "Xray-core v26 removed allowInsecure=true. Set Pinned Cert SHA-256 (pcs) or Verify Cert Name (vcn) for self-signed certificates.",
                                systemImage: "exclamationmark.triangle.fill"
                            )
                            .font(.caption2)
                            .foregroundStyle(XenZTheme.amber)
                        }
                    }
                    if selectedProtocol == .vless || selectedProtocol == .vmess || selectedProtocol == .anytls || selectedProtocol == .shadowtls || selectedProtocol == .trojan {
                        TextField("uTLS Fingerprint (chrome)", text: $fingerprint)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                    TextField("ECH Config List (optional)", text: $echConfigList)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.caption.monospaced())
                    Picker("ECH Force Query", selection: $echForceQuery) {
                        Text("Default").tag("")
                        Text("None").tag("none")
                        Text("Half").tag("half")
                        Text("Full").tag("full")
                    }
                    if supportsReality {
                        TextField("REALITY Public Key (pbk, optional)", text: $realityPublicKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.caption.monospaced())
                        TextField("REALITY Short ID (sid, optional)", text: $realityShortId)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.caption.monospaced())
                        TextField("REALITY SpiderX (spx, optional, e.g. /)", text: $realitySpiderX)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.caption.monospaced())
                        TextField("REALITY ML-DSA-65 Verify (pqv, optional)", text: $realityMldsa65Verify)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.caption.monospaced())
                        if hasRealitySNIWarning {
                            VStack(alignment: .leading, spacing: 6) {
                                HStack(alignment: .top, spacing: 8) {
                                    Image(systemName: "exclamationmark.triangle.fill")
                                        .font(.caption)
                                        .foregroundStyle(XenZTheme.amber)
                                        .padding(.top, 1)
                                    Text("REALITY requires a domain SNI (e.g. www.microsoft.com). Empty or IP SNI is flagged by modern DPI detectors.")
                                        .font(.caption2)
                                        .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                Button {
                                    sni = "www.microsoft.com"
                                } label: {
                                    Label("Use www.microsoft.com", systemImage: "wand.and.stars")
                                        .font(.caption2.weight(.semibold))
                                        .foregroundStyle(XenZTheme.onAccent)
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 5)
                                        .background(XenZTheme.amber, in: Capsule())
                                }
                                .buttonStyle(.borderless)
                            }
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(XenZTheme.amber.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(XenZTheme.amber.opacity(0.45), lineWidth: 1))
                        }
                    }
                }
            } label: {
                HStack {
                    Text("TLS / REALITY & Certificate Pinning")
                        .font(.subheadline.weight(.medium))
                    Spacer()
                    Text((tlsEnabled || requiresTLS) ? (realityPublicKey.isEmpty ? "TLS" : "REALITY") : "Off")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        } footer: {
            Text("For self-signed certificates on Xray-core v26, pin the leaf certificate SHA-256 (pcs) instead of legacy allowInsecure.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private var transportSection: some View {
        Section {
            DisclosureGroup(isExpanded: $isTransportExpanded) {
                Picker("Type", selection: $transportType) {
                    ForEach(VPNTransportType.allCases, id: \.self) { t in
                        Text(transportLabel(t)).tag(t)
                    }
                }
                if transportType == .xhttp {
                    Picker("XHTTP Mode", selection: $xhttpMode) {
                        Text("Auto").tag("auto")
                        Text("Packet Up").tag("packet-up")
                        Text("Stream Up").tag("stream-up")
                        Text("Stream One").tag("stream-one")
                    }
                    Toggle("Disable Chrome Parrot (XHTTP)", isOn: $xhttpDisableChromeParrot)
                    TextField("Path (/)", text: $transportPath)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Host Header (optional)", text: $transportHost)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField(
                        "XHTTP Extra JSON (optional)",
                        text: Binding(
                            get: { xhttpExtra },
                            set: { newValue in
                                xhttpExtra = newValue
                                loadSplitDownloadSettingsIfValidJSON(from: newValue)
                            }
                        )
                    )
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .font(.caption.monospaced())
                    DisclosureGroup("Split Upload/Download (downloadSettings)") {
                        Toggle(
                            "Enable Split Download",
                            isOn: Binding(
                                get: { splitDownloadEnabled },
                                set: { enabled in
                                    splitDownloadEnabled = enabled
                                    syncSplitDownloadIntoXHTTPExtra()
                                }
                            )
                        )
                        if splitDownloadEnabled {
                            TextField(
                                "Download Address (optional)",
                                text: Binding(
                                    get: { splitDownloadAddress },
                                    set: { newValue in
                                        splitDownloadAddress = newValue
                                        syncSplitDownloadIntoXHTTPExtra()
                                    }
                                )
                            )
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.caption.monospaced())
                            TextField(
                                "Download Port (optional, 1-65535)",
                                text: Binding(
                                    get: { splitDownloadPort },
                                    set: { newValue in
                                        splitDownloadPort = newValue
                                        syncSplitDownloadIntoXHTTPExtra()
                                    }
                                )
                            )
                            .keyboardType(.numberPad)
                            .font(.caption.monospaced())
                            TextField(
                                "Download SNI (optional)",
                                text: Binding(
                                    get: { splitDownloadSNI },
                                    set: { newValue in
                                        splitDownloadSNI = newValue
                                        syncSplitDownloadIntoXHTTPExtra()
                                    }
                                )
                            )
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.caption.monospaced())
                            Text("Preserves any other keys inside XHTTP Extra JSON.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    if hasXHTTPDownloadSettingsHint {
                        Label(
                            "downloadSettings detected — XHTTP mode will automatically use 'auto' for split upload/download.",
                            systemImage: "info.circle.fill"
                        )
                        .font(.caption2)
                        .foregroundStyle(accent)
                    }
                } else if transportType == .ws || transportType == .http || transportType == .httpupgrade {
                    TextField("Path (/)", text: $transportPath)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Host Header (optional)", text: $transportHost)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    if transportType == .ws {
                        TextField("Max Early Data bytes (optional, e.g. 2048)", text: $wsEarlyData)
                            .keyboardType(.numberPad)
                    }
                } else if transportType == .grpc {
                    TextField("gRPC Service Name", text: $grpcServiceName)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("gRPC Authority (Optional)", text: $transportHost)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } else if transportType == .kcp {
                    Picker("mKCP Header", selection: $kcpHeaderType) {
                        Text("None").tag("none")
                        Text("SRTP").tag("srtp")
                        Text("uTP").tag("utp")
                        Text("WeChat Video").tag("wechat-video")
                        Text("DTLS").tag("dtls")
                        Text("WireGuard").tag("wireguard")
                        Text("DNS").tag("dns")
                    }
                    TextField("mKCP Seed (optional)", text: $kcpSeed)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
            } label: {
                HStack {
                    Text("Transport")
                        .font(.subheadline.weight(.medium))
                    Spacer()
                    Text(transportType.rawValue.uppercased())
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .listRowBackground(XenZTheme.card)
    }

    private var multiHopChainSection: some View {
        let exitTitle = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? (server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "This Server" : server.trimmingCharacters(in: .whitespacesAndNewlines))
            : name.trimmingCharacters(in: .whitespacesAndNewlines)

        return Section {
            DisclosureGroup(isExpanded: $isChainExpanded) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 6) {
                        chainHopBadge(
                            icon: "iphone",
                            title: "Device",
                            subtitle: "TUN",
                            tint: XenZTheme.textSecondary,
                            highlighted: false
                        )
                        Image(systemName: "arrow.right")
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(selectedDetourNode != nil ? accent : XenZTheme.textSecondary)

                        if let entry = selectedDetourNode {
                            chainHopBadge(
                                icon: "arrow.triangle.branch",
                                title: entry.displayName,
                                subtitle: "Entry • \(entry.protocol.shortTag)",
                                tint: accent,
                                highlighted: true
                            )
                            Image(systemName: "arrow.right")
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(accent)
                        }

                        chainHopBadge(
                            icon: "globe",
                            title: exitTitle,
                            subtitle: "Exit • \(selectedProtocol.shortTag)",
                            tint: XenZTheme.emerald,
                            highlighted: selectedDetourNode != nil
                        )
                    }

                    if !subscriptionService.settings.savedRelayPresets.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Saved Relay Presets")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(XenZTheme.textSecondary)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    ForEach(subscriptionService.settings.savedRelayPresets) { preset in
                                        let isValidCandidate = candidateDetourNodes.contains(where: { $0.id == preset.entryNodeID })
                                        let isApplied = detourNodeID == preset.entryNodeID
                                        HStack(spacing: 4) {
                                            Button {
                                                if isValidCandidate {
                                                    detourNodeID = preset.entryNodeID
                                                    HapticsManager.selection()
                                                } else {
                                                    subscriptionService.showToast(String(localized: "Preset entry node is unavailable or cyclic."))
                                                }
                                            } label: {
                                                Text(preset.name)
                                                    .font(.caption2.weight(.semibold))
                                                    .foregroundStyle(isApplied ? XenZTheme.onAccent : (isValidCandidate ? XenZTheme.textPrimary : XenZTheme.textSecondary))
                                                    .lineLimit(1)
                                            }
                                            .buttonStyle(.plain)

                                            Button {
                                                deleteRelayPreset(preset.id)
                                            } label: {
                                                Image(systemName: "xmark")
                                                    .font(.system(size: 8, weight: .bold))
                                                    .foregroundStyle(isApplied ? XenZTheme.onAccent.opacity(0.85) : XenZTheme.textSecondary)
                                                    .padding(2)
                                            }
                                            .buttonStyle(.plain)
                                            .accessibilityLabel("Delete Preset \(preset.name)")
                                        }
                                        .padding(.leading, 10)
                                        .padding(.trailing, 7)
                                        .padding(.vertical, 5)
                                        .background(isApplied ? accent : XenZTheme.surfaceInset, in: Capsule())
                                        .overlay(
                                            Capsule().stroke(isApplied ? Color.clear : XenZTheme.cardBorder, lineWidth: 1)
                                        )
                                        .contextMenu {
                                            if isValidCandidate {
                                                Button {
                                                    detourNodeID = preset.entryNodeID
                                                    HapticsManager.selection()
                                                } label: {
                                                    Label("Apply Preset", systemImage: "arrow.triangle.branch")
                                                }
                                            }
                                            Button(role: .destructive) {
                                                deleteRelayPreset(preset.id)
                                            } label: {
                                                Label("Delete Preset", systemImage: "trash")
                                            }
                                        }
                                    }
                                }
                                .padding(.vertical, 1)
                            }
                        }
                    }

                    if !quickPairRelays.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Quick 2-Tap Relay Pairing")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(XenZTheme.textSecondary)
                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 8) {
                                    Button {
                                        detourNodeID = nil
                                    } label: {
                                        Text("Direct")
                                            .font(.caption2.weight(.semibold))
                                            .foregroundStyle(detourNodeID == nil ? XenZTheme.onAccent : XenZTheme.textPrimary)
                                            .padding(.horizontal, 10)
                                            .padding(.vertical, 5)
                                            .background(detourNodeID == nil ? accent : XenZTheme.surfaceInset, in: Capsule())
                                    }
                                    .buttonStyle(.plain)

                                    ForEach(quickPairRelays) { relay in
                                        let isChosen = detourNodeID == relay.id
                                        let msSuffix = (relay.latencyMs ?? -1) > 0 ? " • \(relay.latencyMs ?? 0)ms" : ""
                                        Button {
                                            detourNodeID = relay.id
                                        } label: {
                                            Text("\(relay.displayName)\(msSuffix)")
                                                .font(.caption2.weight(.semibold))
                                                .foregroundStyle(isChosen ? XenZTheme.onAccent : XenZTheme.textPrimary)
                                                .lineLimit(1)
                                                .padding(.horizontal, 10)
                                                .padding(.vertical, 5)
                                                .background(isChosen ? accent : XenZTheme.surfaceInset, in: Capsule())
                                                .overlay(
                                                    Capsule().stroke(isChosen ? Color.clear : XenZTheme.cardBorder, lineWidth: 1)
                                                )
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                                .padding(.vertical, 1)
                            }
                        }
                    }
                }
                .padding(.vertical, 4)

                Picker("Entry Node (Detour)", selection: $detourNodeID) {
                    Text("None (Direct)").tag(UUID?.none)
                    ForEach(candidateDetourNodes) { candidate in
                        Text("\(candidate.displayName) (\(candidate.protocol.shortTag))")
                            .tag(Optional(candidate.id))
                    }
                }

                if selectedProtocol == .wireguard,
                   let entry = selectedDetourNode
                {
                    let trimmedServer = server.trimmingCharacters(in: .whitespacesAndNewlines)
                    let probe = VPNNode(
                        name: name,
                        protocol: .wireguard,
                        server: trimmedServer.isEmpty ? "162.159.192.1" : trimmedServer,
                        port: Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 2408
                    )
                    if let warning = probe.warpDetourCompatibilityWarning(entryNode: entry) {
                        let tint: Color = (entry.protocol == .http || entry.isLikelyCloudflareWorkerOrCDN)
                            ? XenZTheme.rose
                            : XenZTheme.amber
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(tint)
                            Text(warning)
                                .font(.caption)
                                .foregroundStyle(XenZTheme.textPrimary.opacity(0.9))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .padding(10)
                        .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(tint.opacity(0.45), lineWidth: 1))
                    }
                }

                if let entryID = detourNodeID, let currentEditing = editingNode, let entry = selectedDetourNode {
                    Button {
                        saveRelayPreset(entryID: entryID, entryName: entry.displayName, exitID: currentEditing.id, exitTitle: exitTitle)
                    } label: {
                        Label("Save Relay Preset", systemImage: "bookmark.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(accent)
                    }
                    .buttonStyle(.borderless)
                }

                if detourNodeID != nil {
                    Button {
                        detourNodeID = nil
                    } label: {
                        Label("Clear Entry", systemImage: "xmark.circle.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(XenZTheme.rose)
                    }
                    .buttonStyle(.borderless)
                }

                Text("Any saved node can be chained as Entry → Exit via Xray dialerProxy (not limited to WARP).")
                    .font(.caption2)
                    .foregroundStyle(XenZTheme.textSecondary)
            } label: {
                HStack {
                    Text("Visual Multi-Hop / Proxy Chain")
                        .font(.subheadline.weight(.medium))
                    Spacer()
                    Text(selectedDetourNode?.displayName ?? String(localized: "Direct"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        } footer: {
            Text("Pairs an Entry Node → Exit Node via Xray dialerProxy (e.g. fast relay → Cloudflare WARP). Cycle-checked automatically.")
        }
        .listRowBackground(XenZTheme.card)
    }

    private func chainHopBadge(
        icon: String,
        title: String,
        subtitle: String,
        tint: Color,
        highlighted: Bool
    ) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 4) {
                Image(systemName: icon)
                    .font(.caption2)
                    .foregroundStyle(tint)
                Text(subtitle)
                    .font(.system(size: 9, weight: .bold))
                    .foregroundStyle(tint)
                    .lineLimit(1)
            }
            Text(title)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(XenZTheme.textPrimary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 8)
        .padding(.vertical, 7)
        .background(XenZTheme.surfaceInset, in: RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(highlighted ? tint.opacity(0.65) : XenZTheme.cardBorder, lineWidth: 1)
        )
    }

    private func saveRelayPreset(entryID: UUID, entryName: String, exitID: UUID, exitTitle: String) {
        let presetName = "\(entryName) → \(exitTitle)"
        subscriptionService.updateSettings { s in
            s.savedRelayPresets.removeAll { $0.entryNodeID == entryID && $0.exitNodeID == exitID }
            s.savedRelayPresets.insert(
                MultiHopRelayPreset(
                    name: presetName,
                    entryNodeID: entryID,
                    exitNodeID: exitID
                ),
                at: 0
            )
        }
        HapticsManager.selection()
        subscriptionService.showToast("Saved preset: \(presetName)")
    }

    private func deleteRelayPreset(_ id: UUID) {
        subscriptionService.updateSettings { s in
            s.savedRelayPresets.removeAll { $0.id == id }
        }
        HapticsManager.selection()
    }

    private func loadSplitDownloadSettingsIfValidJSON(from raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            splitDownloadEnabled = false
            splitDownloadAddress = ""
            splitDownloadPort = ""
            splitDownloadSNI = ""
            return
        }
        guard let data = trimmed.data(using: .utf8),
              let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else {
            return
        }
        let dlKey = dict.keys.first { $0.lowercased() == "downloadsettings" || $0.lowercased() == "download-settings" }
        guard let dlKey, let dl = dict[dlKey] as? [String: Any], !dl.isEmpty else {
            splitDownloadEnabled = false
            splitDownloadAddress = ""
            splitDownloadPort = ""
            splitDownloadSNI = ""
            return
        }
        splitDownloadEnabled = true
        splitDownloadAddress = (dl["address"] as? String) ?? ""
        if let intPort = dl["port"] as? Int {
            splitDownloadPort = String(intPort)
        } else if let strPort = dl["port"] as? String {
            splitDownloadPort = strPort
        } else {
            splitDownloadPort = ""
        }
        if let tlsDict = dl["tlsSettings"] as? [String: Any],
           let serverName = tlsDict["serverName"] as? String
        {
            splitDownloadSNI = serverName
        } else {
            splitDownloadSNI = ""
        }
    }

    private func syncSplitDownloadIntoXHTTPExtra() {
        let trimmedRaw = xhttpExtra.trimmingCharacters(in: .whitespacesAndNewlines)
        var root: [String: Any] = [:]
        if !trimmedRaw.isEmpty {
            guard let data = trimmedRaw.data(using: .utf8),
                  let parsed = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            else {
                return
            }
            root = parsed
        }

        let existingKeys = root.keys.filter {
            let lower = $0.lowercased()
            return lower == "downloadsettings" || lower == "download-settings"
        }

        if !splitDownloadEnabled {
            for key in existingKeys {
                root.removeValue(forKey: key)
            }
        } else {
            var dl: [String: Any] = existingKeys.first.flatMap { root[$0] as? [String: Any] } ?? [:]
            for key in existingKeys where key != "downloadSettings" {
                root.removeValue(forKey: key)
            }

            let cleanAddr = splitDownloadAddress.trimmingCharacters(in: .whitespacesAndNewlines)
            if cleanAddr.isEmpty {
                dl.removeValue(forKey: "address")
            } else {
                dl["address"] = cleanAddr
            }

            let cleanPortStr = splitDownloadPort.trimmingCharacters(in: .whitespacesAndNewlines)
            if let port = Int(cleanPortStr), (1...65535).contains(port) {
                dl["port"] = port
            } else {
                dl.removeValue(forKey: "port")
            }

            let cleanSNI = splitDownloadSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            if cleanSNI.isEmpty {
                if var tlsDict = dl["tlsSettings"] as? [String: Any] {
                    tlsDict.removeValue(forKey: "serverName")
                    if tlsDict.isEmpty {
                        dl.removeValue(forKey: "tlsSettings")
                    } else {
                        dl["tlsSettings"] = tlsDict
                    }
                }
            } else {
                var tlsDict = (dl["tlsSettings"] as? [String: Any]) ?? [:]
                tlsDict["serverName"] = cleanSNI
                dl["tlsSettings"] = tlsDict
            }

            if dl.isEmpty {
                root.removeValue(forKey: "downloadSettings")
            } else {
                root["downloadSettings"] = dl
            }
        }

        if root.isEmpty {
            xhttpExtra = ""
        } else if JSONSerialization.isValidJSONObject(root),
                  let data = try? JSONSerialization.data(withJSONObject: root, options: [.sortedKeys, .withoutEscapingSlashes]),
                  let json = String(data: data, encoding: .utf8)
        {
            xhttpExtra = json
        }
    }

    private func populateIfEditing() {
        guard let node = editingNode else { return }
        name = node.displayName
        selectedProtocol = node.protocol
        server = node.server
        portText = String(node.port)
        uuid = node.uuid ?? ""
        username = node.username ?? ""
        password = node.password ?? ""
        flow = node.flow ?? ""
        vlessEncryption = node.vlessEncryption ?? ""
        vmessSecurity = node.security ?? "auto"
        vmessAlterId = String(node.alterId ?? 0)
        method = node.method ?? "aes-256-gcm"
        obfsPassword = node.obfsPassword ?? ""
        upMbps = node.upMbps.map(String.init) ?? ""
        downMbps = node.downMbps.map(String.init) ?? ""
        congestionControl = node.congestionControl ?? "bbr"
        udpRelayMode = node.udpRelayMode ?? "native"
        zeroRTTHandshake = node.zeroRTTHandshake ?? false
        heartbeat = node.heartbeat ?? ""
        idleCheckInterval = node.idleSessionCheckInterval ?? ""
        idleTimeout = node.idleSessionTimeout ?? ""
        minIdleSession = node.minIdleSession.map(String.init) ?? ""
        shadowTLSVersion = node.shadowTLSVersion ?? 3

        tlsEnabled = node.tls?.enabled ?? requiresTLS
        sni = node.tls?.serverName ?? ""
        insecure = node.tls?.insecure ?? false
        useSystemCA = node.useSystemCA ?? false
        pinnedPeerCertSha256 = node.tls?.pinnedPeerCertSha256 ?? ""
        verifyPeerCertByName = node.tls?.verifyPeerCertByName ?? ""
        alpnText = node.tls?.alpn.joined(separator: ", ") ?? ""
        fingerprint = node.tls?.fingerprint ?? ""
        realityPublicKey = node.tls?.realityPublicKey ?? ""
        realityShortId = node.tls?.realityShortId ?? ""
        realitySpiderX = node.tls?.realitySpiderX ?? ""
        realityMldsa65Verify = node.tls?.realityMldsa65Verify ?? ""
        echConfigList = node.tls?.echConfigList ?? ""
        echForceQuery = node.tls?.echForceQuery?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""

        transportType = node.transport?.type ?? .tcp
        transportPath = node.transport?.path ?? "/"
        transportHost = node.transport?.host ?? ""
        grpcServiceName = node.transport?.serviceName ?? ""
        wsEarlyData = (node.wsEarlyData ?? node.transport?.maxEarlyData).map(String.init) ?? ""
        xhttpMode = node.transport?.xhttpMode ?? "auto"
        xhttpExtra = node.transport?.xhttpExtra ?? ""
        loadSplitDownloadSettingsIfValidJSON(from: xhttpExtra)
        xhttpDisableChromeParrot = node.xhttpDisableChromeParrot ?? false
        kcpSeed = node.transport?.kcpSeed ?? ""
        kcpHeaderType = node.transport?.kcpHeaderType ?? "none"

        wgPrivateKey = node.protocol == .wireguard ? (node.privateKey ?? "") : ""
        sshPrivateKey = node.protocol == .ssh ? (node.privateKey ?? "") : ""
        wgPublicKey = node.publicKey ?? ""
        wgPSK = node.preSharedKey ?? ""
        wgAddress = node.localAddresses?.joined(separator: ", ") ?? "10.0.0.2/32"
        wgMTU = String(node.mtu ?? 1280)
        wgReserved = node.reserved?.map(String.init).joined(separator: ",") ?? ""
        detourNodeID = node.detourNodeID
    }

    private func nonEmpty(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func saveNode() {
        let host = VPNNode.normalizeHost(server)
        guard !host.isEmpty else {
            errorMessage = "Enter a server host or IP address."
            return
        }
        guard let port = Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)), (1...65535).contains(port) else {
            errorMessage = "Enter a valid port between 1 and 65535."
            return
        }

        let displayName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "\(selectedProtocol.displayName) \(host)"
            : name.trimmingCharacters(in: .whitespacesAndNewlines)

        let earlyDataInt = Int(wsEarlyData.trimmingCharacters(in: .whitespacesAndNewlines))
        let cleanTransportPath = transportPath.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanTransportHost = transportHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanGRPCService = grpcServiceName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanXHTTPMode = xhttpMode.trimmingCharacters(in: .whitespacesAndNewlines)
        let sanitizedXHTTPExtra = XrayConfigGenerator.sanitizeXHTTPExtraJSON(xhttpExtra)
        let cleanKCPSeed = kcpSeed.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanKCPHeader = kcpHeaderType.trimmingCharacters(in: .whitespacesAndNewlines)

        let alpnList = alpnText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        let cleanSNI = VPNNode.normalizeHost(sni)
        let cleanFP = fingerprint.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanPCS = pinnedPeerCertSha256.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanVCN = verifyPeerCertByName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanRealityPub = realityPublicKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanRealitySid = realityShortId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanRealitySpx = realitySpiderX.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanRealityPQV = realityMldsa65Verify.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanECHConfigList = echConfigList.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanECHForceQuery = echForceQuery.trimmingCharacters(in: .whitespacesAndNewlines)

        let tls: VPNTLSConfig?
        if !supportsTLS {
            tls = nil
        } else if tlsEnabled || requiresTLS {
            let finalALPN = (selectedProtocol == .tuic && alpnList.isEmpty) ? ["h3"] : alpnList
            var builtTLS = VPNTLSConfig(
                enabled: true,
                serverName: cleanSNI.isEmpty ? nil : cleanSNI,
                insecure: insecure,
                alpn: finalALPN,
                fingerprint: cleanFP.isEmpty ? nil : cleanFP,
                realityPublicKey: (supportsReality && !cleanRealityPub.isEmpty) ? cleanRealityPub : nil,
                realityShortId: (supportsReality && !cleanRealitySid.isEmpty) ? cleanRealitySid : nil
            )
            builtTLS.pinnedPeerCertSha256 = cleanPCS.isEmpty ? nil : cleanPCS
            builtTLS.verifyPeerCertByName = cleanVCN.isEmpty ? nil : cleanVCN
            builtTLS.realitySpiderX = (supportsReality && !cleanRealitySpx.isEmpty) ? cleanRealitySpx : nil
            builtTLS.realityMldsa65Verify = (supportsReality && !cleanRealityPQV.isEmpty) ? cleanRealityPQV : nil
            builtTLS.echConfigList = cleanECHConfigList.isEmpty ? nil : cleanECHConfigList
            builtTLS.echForceQuery = cleanECHForceQuery.isEmpty ? nil : cleanECHForceQuery
            tls = builtTLS
        } else {
            tls = nil
        }

        let addrs = wgAddress.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        let parsedReserved: [Int]? = selectedProtocol == .wireguard ? parseWireGuardReserved(wgReserved) : nil
        let cleanReserved = wgReserved.trimmingCharacters(in: .whitespacesAndNewlines)
        if selectedProtocol == .wireguard && !cleanReserved.isEmpty && parsedReserved == nil {
            errorMessage = "WireGuard Reserved must be 3 bytes (e.g. 1,2,3) or a 3-byte Base64 string."
            return
        }
        let cleanUUID = uuid.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanVLESSEncryption = vlessEncryption.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanMethod = method.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanObfsPassword = obfsPassword.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanHeartbeat = heartbeat.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanIdleCheck = idleCheckInterval.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanIdleTimeout = idleTimeout.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSSHPrivateKey = sshPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let keepPassword = selectedProtocol != .wireguard &&
            selectedProtocol != .vless &&
            selectedProtocol != .vmess &&
            !(selectedProtocol == .shadowtls && shadowTLSVersion == 1)
        let savedFlow = supportsVisionFlow ? nonEmpty(flow) : nil
        let savedObfsType: String? = {
            guard selectedProtocol == .hysteria2, !cleanObfsPassword.isEmpty else { return nil }
            if editingNode?.protocol == .hysteria2,
               let existingObfs = editingNode?.obfsType?.trimmingCharacters(in: .whitespacesAndNewlines),
               !existingObfs.isEmpty
            {
                return existingObfs
            }
            return "salamander"
        }()
        let preservedHeaders = (editingNode?.transport?.type == transportType) ? editingNode?.transport?.headers : nil
        let preservedEarlyDataHeader: String? = (transportType == .ws && (earlyDataInt ?? 0) > 0)
            ? (editingNode?.transport?.earlyDataHeaderName ?? "Sec-WebSocket-Protocol")
            : nil
        let finalTransport: VPNTransportConfig?
        if !supportsTransport {
            finalTransport = nil
        } else if transportType == .tcp {
            if editingNode?.transport?.type == .tcp,
               let tcpHeader = editingNode?.transport?.tcpHeaderType,
               !tcpHeader.isEmpty
            {
                finalTransport = editingNode?.transport
            } else {
                finalTransport = nil
            }
        } else {
            let needsPath = transportType == .ws || transportType == .http || transportType == .httpupgrade || transportType == .xhttp
            let needsHost = needsPath || transportType == .grpc
            var builtTransport = VPNTransportConfig(
                type: transportType,
                path: needsPath ? (cleanTransportPath.isEmpty ? "/" : cleanTransportPath) : nil,
                host: needsHost ? (cleanTransportHost.isEmpty ? nil : cleanTransportHost) : nil,
                serviceName: transportType == .grpc ? cleanGRPCService : nil,
                headers: preservedHeaders,
                maxEarlyData: (transportType == .ws && (earlyDataInt ?? 0) > 0) ? earlyDataInt : nil,
                earlyDataHeaderName: preservedEarlyDataHeader
            )
            if transportType == .xhttp {
                builtTransport.xhttpMode = cleanXHTTPMode.isEmpty ? "auto" : cleanXHTTPMode
                builtTransport.xhttpExtra = sanitizedXHTTPExtra
            } else if transportType == .kcp {
                builtTransport.kcpSeed = cleanKCPSeed.isEmpty ? nil : cleanKCPSeed
                builtTransport.kcpHeaderType = (cleanKCPHeader.isEmpty || cleanKCPHeader == "none") ? nil : cleanKCPHeader
            }
            finalTransport = builtTransport
        }

        let endpointChanged: Bool = {
            guard let existing = editingNode else { return false }
            return existing.server != host || existing.port != port || existing.protocol != selectedProtocol
        }()

        let savedMethod: String? = {
            if selectedProtocol == .shadowsocks {
                return cleanMethod.isEmpty ? "aes-256-gcm" : cleanMethod
            }
            if selectedProtocol == .socks, editingNode?.protocol == .socks {
                return editingNode?.method
            }
            return nil
        }()

        let savedPrivateKey: String? = {
            if selectedProtocol == .wireguard {
                return wgPrivateKey.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if selectedProtocol == .ssh && !cleanSSHPrivateKey.isEmpty {
                return cleanSSHPrivateKey
            }
            return nil
        }()

        let resolvedTargetSubID: UUID? = editingNode.flatMap { existing in
            subscriptionID
                ?? existing.subscriptionID
                ?? subscriptionService.subscriptions.first(where: { $0.nodes.contains(where: { $0.id == existing.id }) })?.id
        }

        let savedName: String
        let savedCustomDisplayName: String?
        if let existing = editingNode,
           let existingCustom = existing.customDisplayName,
           !existingCustom.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           displayName == existing.displayName
        {
            savedName = existing.name
            savedCustomDisplayName = existingCustom
        } else {
            savedName = displayName
            savedCustomDisplayName = nil
        }

        var node = VPNNode(
            id: editingNode?.id ?? UUID(),
            name: savedName,
            protocol: selectedProtocol,
            server: host,
            port: port,
            uuid: (selectedProtocol == .vless || selectedProtocol == .vmess || selectedProtocol == .tuic) ? cleanUUID : nil,
            flow: savedFlow,
            security: selectedProtocol == .vmess ? vmessSecurity : nil,
            alterId: selectedProtocol == .vmess ? (Int(vmessAlterId.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0) : nil,
            packetEncoding: (editingNode?.protocol == selectedProtocol) ? editingNode?.packetEncoding : nil,
            password: keepPassword ? (password.isEmpty ? nil : password) : nil,
            method: savedMethod,
            obfsType: savedObfsType,
            obfsPassword: (selectedProtocol == .hysteria2 && !cleanObfsPassword.isEmpty) ? cleanObfsPassword : nil,
            upMbps: selectedProtocol == .hysteria2 ? Int(upMbps.trimmingCharacters(in: .whitespacesAndNewlines)) : nil,
            downMbps: selectedProtocol == .hysteria2 ? Int(downMbps.trimmingCharacters(in: .whitespacesAndNewlines)) : nil,
            privateKey: savedPrivateKey,
            publicKey: selectedProtocol == .wireguard ? wgPublicKey.trimmingCharacters(in: .whitespacesAndNewlines) : nil,
            preSharedKey: (selectedProtocol == .wireguard && !wgPSK.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty) ? wgPSK.trimmingCharacters(in: .whitespacesAndNewlines) : nil,
            localAddresses: selectedProtocol == .wireguard ? (addrs.isEmpty ? ["10.0.0.2/32"] : addrs) : nil,
            mtu: selectedProtocol == .wireguard ? (Int(wgMTU.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 1280) : nil,
            reserved: parsedReserved,
            allowedIPs: selectedProtocol == .wireguard ? (editingNode?.allowedIPs ?? ["0.0.0.0/0", "::/0"]) : nil,
            username: ((selectedProtocol == .socks || selectedProtocol == .http || selectedProtocol == .ssh) && !cleanUser.isEmpty) ? cleanUser : nil,
            congestionControl: selectedProtocol == .tuic ? congestionControl : nil,
            udpRelayMode: selectedProtocol == .tuic ? udpRelayMode : nil,
            zeroRTTHandshake: selectedProtocol == .tuic ? zeroRTTHandshake : nil,
            heartbeat: (selectedProtocol == .tuic && !cleanHeartbeat.isEmpty) ? cleanHeartbeat : nil,
            idleSessionCheckInterval: (selectedProtocol == .anytls && !cleanIdleCheck.isEmpty) ? cleanIdleCheck : nil,
            idleSessionTimeout: (selectedProtocol == .anytls && !cleanIdleTimeout.isEmpty) ? cleanIdleTimeout : nil,
            minIdleSession: selectedProtocol == .anytls ? Int(minIdleSession.trimmingCharacters(in: .whitespacesAndNewlines)) : nil,
            shadowTLSVersion: selectedProtocol == .shadowtls ? shadowTLSVersion : nil,
            detourNodeID: detourNodeID,
            transport: finalTransport,
            tls: tls,
            subscriptionID: resolvedTargetSubID ?? subscriptionID ?? editingNode?.subscriptionID,
            latencyMs: endpointChanged ? nil : editingNode?.latencyMs,
            originalURI: nil,
            isFavorite: editingNode?.isFavorite ?? false,
            quality: endpointChanged ? nil : editingNode?.quality,
            customDisplayName: savedCustomDisplayName
        )
        if selectedProtocol == .vless, !cleanVLESSEncryption.isEmpty, cleanVLESSEncryption.lowercased() != "none" {
            node.vlessEncryption = cleanVLESSEncryption
        } else {
            node.vlessEncryption = nil
        }
        node.useSystemCA = (supportsTLS && (tlsEnabled || requiresTLS) && useSystemCA) ? true : nil
        node.wsEarlyData = (supportsTransport && transportType == .ws && (earlyDataInt ?? 0) > 0) ? earlyDataInt : nil
        node.xhttpDisableChromeParrot = (supportsTransport && transportType == .xhttp && xhttpDisableChromeParrot) ? true : nil

        let connectionConfigChanged: Bool = {
            guard let existing = editingNode else { return false }
            return existing.server != host ||
                existing.port != port ||
                existing.protocol != selectedProtocol ||
                existing.uuid != node.uuid ||
                existing.password != node.password ||
                existing.flow != node.flow ||
                existing.vlessEncryption != node.vlessEncryption ||
                existing.security != node.security ||
                existing.alterId != node.alterId ||
                existing.method != node.method ||
                existing.obfsType != node.obfsType ||
                existing.obfsPassword != node.obfsPassword ||
                existing.privateKey != node.privateKey ||
                existing.publicKey != node.publicKey ||
                existing.preSharedKey != node.preSharedKey ||
                existing.localAddresses != node.localAddresses ||
                existing.mtu != node.mtu ||
                existing.reserved != node.reserved ||
                existing.username != node.username ||
                existing.detourNodeID != node.detourNodeID ||
                existing.transport != node.transport ||
                existing.tls != node.tls ||
                existing.useSystemCA != node.useSystemCA ||
                existing.wsEarlyData != node.wsEarlyData ||
                existing.xhttpDisableChromeParrot != node.xhttpDisableChromeParrot
        }()

        if editingNode != nil, let targetSubID = resolvedTargetSubID {
            let wasInActiveConfig = subscriptionService.activeNodesForConfig.contains(where: { $0.id == node.id })
            subscriptionService.updateNode(node, in: targetSubID)
            if connectionConfigChanged {
                vpnManager.clearQuarantine(for: [node.id])
            }
            let affectsRunningTunnel = subscriptionService.activeSubscription?.id == targetSubID ||
                subscriptionService.activeNodeID == node.id ||
                vpnManager.loadedActiveNodeID == node.id ||
                wasInActiveConfig ||
                subscriptionService.activeNodesForConfig.contains(where: { $0.id == node.id })
            if (vpnManager.isConnected || vpnManager.status == .reasserting) && affectsRunningTunnel {
                Task {
                    await vpnManager.hotReload(
                        nodes: subscriptionService.activeNodesForConfig,
                        activeNodeID: subscriptionService.activeNodeID,
                        activeSubscription: subscriptionService.activeSubscription,
                        settings: subscriptionService.settings
                    )
                }
            }
        } else {
            subscriptionService.addManualNode(node)
        }
        dismissKeyboard()
        dismiss()
    }

    private func parseWireGuardReserved(_ raw: String) -> [Int]? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.contains(",") {
            let parts = trimmed.split(separator: ",").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            guard parts.count == 3 else { return nil }
            let ints = parts.compactMap(Int.init).filter { (0...255).contains($0) }
            return ints.count == 3 ? ints : nil
        }
        if let data = Base64Helper.decodeData(trimmed), data.count == 3 {
            return data.map(Int.init)
        }
        return nil
    }
}
