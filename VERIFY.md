# XenZVPN v2.1.1 (Build 18) — Verification Checklist

Local rollback baseline tag: `backup-v2.1.0-b17` (`ad61b37`).

Re-check these invariants after every change before tagging a release:

- [ ] **Exit IP (`[0.1]`)**: Single outbound request (`ipwho.is` → `api.ip.sb` → `api4.ipify.org`) fires ~1.5s after connect (never from `DashboardView` `.onAppear`/`.task`/`.onChange`); hot-swaps, Wi-Fi↔5G handoffs, and WARP chain toggles refresh cleanly; stale country/ISP/flag clears on `ipify` fallback; manual Refresh button works; no Worker `1013`/`1011` bursts.
- [ ] **Tunnel RAM (`[0.2]`, `[2.1]`)**: Standard iOS (`28 MiB` Go limit, `GOGC=25`) stays 18–26 MiB during sustained downloads and concurrent XHTTP uploads (well under 50 MiB Jetsam cap). TrollStore (`128 MiB` Go limit, `GOGC=50`, `com.apple.private.memorystatus` ONLY in `Scripts/entitlements-trollstore-tunnel.plist`) trims at `140 MiB` / resets at `170 MiB`. Go 1.27 HTTP/2 `MaxReadFrameSize` (16 KiB) and XHTTP upload scratch buffer (64 KiB) patches verified.
- [ ] **Latency, Schema & Logs (`[0.3]`–`[0.6]`)**: `LibXrayCheckConfig` reports 0 errors / 0 deprecation warnings across all generated shapes (`freedom` firewall `delay: "0", logLevel: "none"`, no `geosite:category-ads-all`, static KH CIDRs, UDP-only `dns-hijack`, unique DNS tags, `"hosts"` bootstrap pins, no `"address": "localhost"`, policy levels `0`/`1`, `loglevel: warning`, `tcpMptcp` omitted, default TCP fragment off, `fakeDns.poolSize: 4096`).
- [ ] **Handoff & Leak Prevention (`[0.5]`, `[0.6]`)**: `NEDNSSettings.matchDomains = [""]` prevents carrier DNS leaks without `mDNSResponder` loop; RFC1918/link-local/APNs `excludedRoutes` never overlap `172.19.0.0/30` or `fdfe:dcba:9876::/126`; IPv6-only NAT64/DNS64 networks keep connectivity (`networkHasIPv4` gates `UseIPv4` / `qType: "28"` / `block-ipv6-leak`); Wi-Fi↔5G recovers in < 3s.
- [ ] **Resilience**: On-Demand crash-loop circuit breaker trips after 3 crashes in 60s; dead nodes quarantine for 30 min after 3 consecutive failures; failed `LibXrayReload` leaves the healthy tunnel and persisted config untouched.
- [ ] **UX, Privacy & Localization**: 120 Hz smooth Dashboard (no 1Hz root redraw amplification); `< 50 ms` `NodeEditorSheet` open; Guideline 5.4 VPN privacy/data consent shown before first profile install; `QRScannerView` downsamples photos to 2048px and stops session cleanly; no background IPC polling; App Lock gates deep links & share imports; all `Localizable.xcstrings` keys present in `en`/`km`/`zh-Hans` with 0 format mismatches.
- [ ] **Entitlements & CI**: `Config/Base.xcconfig` = `2.1.1` / `18`, `SWIFT_VERSION = 6.0`, `SWIFT_STRICT_CONCURRENCY = complete`, `IPHONEOS_DEPLOYMENT_TARGET = 16.0`, `PRO_UNLOCKED_BY_DEFAULT` kept; `XenZVPNTunnel.entitlements` & `XenZVPN-AppStore.entitlements` contain zero `com.apple.private.`, zero `platform-application`, zero `TEAMID.`; `APP_ENTITLEMENTS` override scopes strictly to `XenZVPN`; `build-ipa.yml` uses Node 24 majors on `macos-15-intel` with SHA-256-verified `XcodeGen 2.49.1` & `ldid v2.1.5-procursus8`.
- [ ] **Tests & Static Checks**:
  - `(cd GoXrayBridge && go test -v -race -count=1 ./... && go vet ./... && GOOS=darwin GOARCH=arm64 go vet ./...)`
  - `swift test --package-path Packages/XenZCore` (when macOS/Swift toolchain is available)
  - `bash -n Scripts/build_libxray.sh Scripts/package_ipa.sh`
  - `ruby -ryaml -e "YAML.load_file('project.yml'); YAML.load_file('.github/workflows/build-ipa.yml')"`
