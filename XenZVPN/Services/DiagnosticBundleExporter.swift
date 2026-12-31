import Foundation
@preconcurrency import LibXray
import XenZCore

extension NetworkDiagnosticsService {
    // MARK: - Redacted Diagnostic Bundle Export (Section 6.11)

    /// Builds a redacted, secret-free diagnostic bundle file in `temporaryDirectory` ready for `ShareLink`.
    func buildRedactedDiagnosticBundle(
        activeConfigJSON: String = "",
        logs: [TunnelLogItem] = [],
        vpnStatus: String = "Unknown",
        activeServer: String? = nil,
        routingMode: String = "rule",
        additionalNotes: String? = nil
    ) -> URL? {
        let store = SharedContainerStore.shared
        let profile = store.provisioningProfile
        let hw = DeviceHardwareInfo.current()
        let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "2.1.1"
        let buildNumber = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "21"
        let iso = ISO8601DateFormatter()
        let now = Date()

        var sections: [String] = []
        sections.append("""
        ========================================
        XenZVPN Diagnostic Bundle (Redacted)
        ========================================
        Generated: \(iso.string(from: now))
        App Version: \(appVersion) (Build \(buildNumber))
        Xray-core: \(LibXrayVersion())
        Go Runtime: \(LibXrayGoVersion())
        VPN Status: \(vpnStatus)
        Routing Mode: \(routingMode)
        Active Server: \(Self.redactFreeformSecrets(activeServer ?? "None"))
        """)

        sections.append("""
        [Device & Hardware]
        Device: \(hw.marketingName) (\(hw.machineIdentifier))
        Chip: \(hw.chipName) (\(hw.architecture))
        CPU: \(hw.cpuSummary)
        RAM: \(hw.physicalMemoryBytes / (1024 * 1024)) MB
        Crypto: \(hw.cryptoSummary)
        Thermal: \(hw.thermalLabel) | Low Power: \(hw.isLowPowerMode)
        Display: \(hw.displaySummary)
        """)

        sections.append("""
        [App Group & Signing]
        Bundle ID: \(store.baseBundleIdentifier)
        Tunnel ID: \(store.tunnelBundleIdentifier)
        Tunnel Bundled: \(store.isTunnelExtensionBundled)
        Using App Group: \(store.isUsingAppGroup) | Loopback IPC: \(store.usesLoopbackIPC)
        Provisioning Present: \(profile.isPresent)
        Packet Tunnel Entitlement: \(profile.hasPacketTunnelEntitlement)
        iCloud KVS Entitlement: \(profile.hasICloudKVSEntitlement)
        """)

        if let leak = leakResult {
            sections.append("""
            [Leak Test]
            Verdict: \(leak.verdict.title)
            IPv4: \(leak.ipv4 ?? "-") | IPv6: \(leak.ipv6 ?? "-")
            Country: \(leak.country ?? "-") | ISP: \(leak.isp ?? "-") | ASN: \(leak.asn ?? "-")
            DNS Resolver: \(leak.dnsIP ?? "-") (\(leak.dnsGeo ?? "-")) | Protocol: \(leak.dnsProtocol)
            Summary: \(leak.explanation)
            """)
        }

        if !unlockResults.isEmpty {
            let lines = unlockResults.map { item in
                let regionPart = item.region.map { " [\($0)]" } ?? ""
                let msPart = item.latencyMs.map { " (\($0) ms)" } ?? ""
                return "- \(item.name): \(item.status.rawValue)\(regionPart)\(msPart) — \(item.detail)"
            }
            sections.append("[Media & AI Unlock Checks]\n" + lines.joined(separator: "\n"))
        }

        if let mtu = lastRecommendedMTU, let mtuSummary = lastMTUProbeSummary {
            sections.append("[MTU Path Probe]\nRecommended MTU: \(mtu)\n\(mtuSummary)")
        }

        if let warp = warpChainHealth {
            sections.append("""
            [WARP Chain Health]
            Status: \(warp.status.rawValue)
            Exit: \(warp.exitLabel) | Entry: \(warp.entryNodeName ?? "Direct")
            Detail: \(Self.redactFreeformSecrets(warp.detail))
            """)
        }

        if nqDownloadMbps > 0 || nqUploadMbps > 0 || nqIdleLatencyMs > 0 {
            sections.append("""
            [Network Quality (RPM)]
            Download: \(String(format: "%.2f", nqDownloadMbps)) Mbps (RPM \(nqDownloadRPM))
            Upload: \(String(format: "%.2f", nqUploadMbps)) Mbps (RPM \(nqUploadRPM))
            Idle Latency: \(nqIdleLatencyMs) ms
            """)
        }

        if let stunAddr = stunExternalAddr {
            sections.append("""
            [STUN / NAT]
            External: \(stunAddr) (\(stunLatencyMs) ms)
            Mapping: \(stunNATMapping ?? "-") | Filtering: \(stunNATFiltering ?? "-")
            """)
        }

        if let notes = additionalNotes?.trimmingCharacters(in: .whitespacesAndNewlines), !notes.isEmpty {
            sections.append("[Additional Diagnostics]\n" + Self.redactFreeformSecrets(notes))
        }

        if let lastTunnelErr = store.loadLastTunnelError(), !lastTunnelErr.isEmpty {
            sections.append("[Last Tunnel Error]\n" + Self.redactFreeformSecrets(lastTunnelErr))
        }

        if let crashTail = store.loadCrashReportTail(), !crashTail.isEmpty {
            sections.append("[Tunnel Crash Log Tail]\n" + Self.redactFreeformSecrets(crashTail))
        }

        if !logs.isEmpty {
            let recentLines = logs.suffix(200).map { entry in
                "[\(iso.string(from: entry.timestamp))] [\(entry.levelLabel)] \(Self.redactFreeformSecrets(entry.message))"
            }
            sections.append("[Recent Tunnel Logs (\(recentLines.count))]\n" + recentLines.joined(separator: "\n"))
        }

        let trimmedConfig = activeConfigJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedConfig.isEmpty {
            let redactedConfig = XrayConfigGenerator.redactSecrets(in: trimmedConfig)
            sections.append("[Active Xray Config (Redacted)]\n" + redactedConfig)
        }

        let reportText = sections.joined(separator: "\n\n") + "\n"
        let tmpDir = FileManager.default.temporaryDirectory
        // Prune previous diagnostic bundles so tmp/ does not accumulate exports.
        if let existing = try? FileManager.default.contentsOfDirectory(at: tmpDir, includingPropertiesForKeys: nil) {
            for item in existing where item.lastPathComponent.hasPrefix("XenZVPN-Diagnostics-") && item.pathExtension == "txt" {
                try? FileManager.default.removeItem(at: item)
            }
        }
        let stamp = Int(now.timeIntervalSince1970)
        let fileURL = tmpDir.appendingPathComponent("XenZVPN-Diagnostics-\(stamp).txt")
        do {
            try Data(reportText.utf8).write(to: fileURL, options: [.atomic])
            return fileURL
        } catch {
            return nil
        }
    }

    nonisolated private static func redactFreeformSecrets(_ input: String) -> String {
        var output = XrayConfigGenerator.redactSecrets(in: input)
        let patterns: [(String, String)] = [
            (#"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"#, "$1<REDACTED>"),
            (#"(?i)((?:vless|vmess|trojan|ss|hy2|hysteria2|hysteria|tuic|wg|wireguard|anytls|shadowtls|socks|socks5|ssh)://)[^\s\"']+"#, "$1<REDACTED>"),
            (#"(?i)(https?://)[^@\s/]+:[^@\s/]+@"#, "$1<CRED-REDACTED>@"),
            (#"(?i)([?&](?:token|key|secret|auth|password|pass|uuid)=)[^&\s\"']+"#, "$1<REDACTED>"),
            (#"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"#, "<UUID-REDACTED>"),
        ]
        for (pattern, replacement) in patterns {
            if let regex = try? NSRegularExpression(pattern: pattern, options: []) {
                let range = NSRange(output.startIndex..., in: output)
                output = regex.stringByReplacingMatches(in: output, options: [], range: range, withTemplate: replacement)
            }
        }
        return output
    }
}
