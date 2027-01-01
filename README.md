# XenZVPN Pro (`XenZVPN.ipa`) — v2.2.0 (Build 27)

100% unlocked **Pro-Only Edition** native iOS/iPadOS VPN client (`iOS 16.0+`, **Swift 6.0** complete strict concurrency) powered by a **Unified Dual-Core Engine** — **`XTLS/Xray-core v26.12.22`** (primary) + **`sing-box v1.14.13`** (secondary) compiled into a single **`LibXray.xcframework`** Go runtime — featuring Strict Single-Active-Core on Standard iOS (`50 MiB` Jetsam), Lazy Loopback Sidecar Multi-Active-Core on TrollStore (`192 MiB`) & macOS with **7 mandatory safeguards**, Precision Cyber-Minimalism UX/UI with **AMOLED Pure Black**, **4-state animated Power Ring**, **4-tab Inspect Hub**, **Easy Settings** (Auto-Apply Live + Simple/Advanced Mode), deep **Security Hardening**, **1,312 localized keys (`en` / `km` / `zh-Hans`)**, and **Apple Silicon macOS / Apple TV 4K** companions.

---

## What's New in v2.2.0 (Build 27)

### 1. Pro-Only Edition & App Store / Build Hardening
- **Zero-Overhead Pro-Only Unlock (`Config/Base.xcconfig`, `StoreKitManager.swift`, `PaywallView.swift`)**: Bumped to **`2.2.0` (Build `27`)**. `proUnlockedByDefault = true` across Debug, Release, TrollStore, and App Store builds; `init()` sets `isPro = true` immediately (skipping `Transaction.updates`, `Product.products(for:)`, and Keychain cache reads). Displays clean **XenZVPN Pro** / **Unlocked** crown status with zero Upgrade, Subscribe, Free Trial, or Restore Purchases gates.
- **Captive Portal ATS Fix & HTTPS Upgrade (`XenZVPN/Info.plist`, `SubscriptionService.swift`)**: Added narrow `NSExceptionDomains.captive.apple.com` (`NSExceptionAllowsInsecureHTTPLoads = true`, `NSIncludesSubdomains = false`), `ITSAppUsesNonExemptEncryption = true`, `NSLocalNetworkUsageDescription`, and `_xenzvpn-p2p._tcp`. Non-local `http://` subscriptions auto-attempt HTTPS upgrade first with strict anti-SSRF private/loopback/link-local redirect blocking and a 10 MB streaming cap.
- **Dedicated App Store Scheme & Binary Verification (`project.yml`, `Scripts/verify_appstore_binary.sh`, `docs/privacy.html`)**: Added `XenZVPN-AppStore` scheme (all 4 targets, archive config `AppStore`, `APP_STORE` active without `PRO_UNLOCKED_BY_DEFAULT`), standalone HTTPS privacy policy (`https://twenty-threenth.github.io/XenZVPNios/privacy.html`), and automated verification script asserting all 4 `PrivacyInfo.xcprivacy` manifests, zero `socket.fileDescriptor` / `memorystatus_control` symbols or strings, ATS exception, export compliance, and `com.apple.developer.ubiquity-kvstore-identifier`.

### 2. Unified Dual-Core Engine (`Xray-core v26.12.22` + `sing-box v1.14.13`)
- **Single Go Runtime (`GoXrayBridge/`, `Scripts/build_libxray.sh`)**: Compiled with `-tags "with_gvisor,with_quic,with_utls,with_wireguard"` (stdlib ECH on Go 1.27.5 — no `with_ech`), `-trimpath`, `-ldflags="-s -w -buildid="`, ARMv8-A hardware crypto patch (`STRICT_CPU_PATCH=1`), and `16 KiB` / `64 KiB` HTTP/2 memory clamps. Reuses `ipc.go` (`sync.Pool` 8 KiB JSON buffers), `memory.go`, `logbuf.go`, `tun_fd_darwin.go`, and `30s` closed-connection retention on Standard `50 MiB` builds.
- **Core Modes & Generators (`SingBoxConfigGenerator.swift`, `DualCorePlanner.swift`)**: **Auto (Smart Select)**, **Prefer Xray-core**, and **Prefer sing-box** with live `[XRAY]` / `[SING-BOX]` / `[DUAL]` badges. Full sing-box `1.14.13` schema parity (`endpoints` for WireGuard/WARP+, typed DNS + FakeIP, rule `action`s, APNs `17.0.0.0/8`, binary `.srs` rule-sets, TUIC v5, AnyTLS, ShadowTLS v3, SSH, NaiveProxy, Tailscale).
- **7 Mandatory Sidecar Safeguards (`dualcore.go`, `sidecar.go`, `PacketTunnelProvider.swift`)**: (1) Ephemeral `127.0.0.1:0` loopback SOCKS5 with 256-bit `crypto/rand` credentials; (2) `127.0.0.1/8` & `::1/128` direct rule + Darwin `IP_BOUND_IF`/`IPV6_BOUND_IF` physical interface binding; (3) Gaming Mode UDP bypass directly on `utun`; (4) Synchronized `ResetNetwork()` across both Xray and active sing-box/sidecar; (5) Memory-pressure auto-shedding (`ShedSidecar()` + `FreeOSMemory()`) & 5-minute idle auto-stop; (6) Zero double-counting telemetry with `["xray", "sing-box", "<NodeName>"]` hop attribution; (7) Deterministic start/stop ordering.
- **Verified Stress Testing**: `GoXrayBridge` **72/72 PASS** (`41` top-level + `31` subtests under `-race`, `0` data races). 10-cycle Xray ↔ sing-box stress test: goroutines `7 → 7` (delta `0`), `inUse` `6.86 → 6.88 MiB`, `physical` `12.84 → 12.87 MiB`.

### 3. Precision Cyber-Minimalism UX/UI & Easy Settings
- **Theme & Navigation (`XenZTheme.swift`, `RootTabView.swift`, `InspectHubView.swift`)**: Added **AMOLED Pure Black** (`#000000` / `#0B0F19` / `#1B2436`), 1pt specular rim highlights on Dark/AMOLED cards, Khmer-friendly line height, Reduce Motion support, `.monospacedDigit()` + numeric transitions, **4-tab layout** (`Connect`, `Servers`, `Inspect` [Connections / DNS / Logs], `Settings`), **Floating Mini-Status Bar**, and **2.5s Floating Top Toast Banner**.
- **Hero Dashboard & Pro Views (`DashboardView.swift`, `NodeListView.swift`, `ConnectionsView.swift`, `RawConfigEditorSheet.swift`)**: **4-state animated XenZ Power Ring** with long-press menu (Pause 5m/15m/30m, Reset Sockets, Panic Wipe), half-height `QuickNodePickerSheet`, 2-column Bento Grid, self-healing Geo fallback banner, 3-step Onboarding, high-signal node cards with **24h stability sparklines**, auto-cleaned names, per-node Mbps test, Smart Auto-Rename & Cross-Sub Deduplicate, **Raw Xray/sing-box JSON Editor**, **Visual Hop Chain** connection detail sheet, and Pause/Resume unread badges in DNS Inspector & Logs.
- **Easy Settings (`SettingsView.swift`, `Settings/*`)**: Default-ON **Auto-Apply Changes Live** (`600ms` debounce), **Simple vs Advanced Mode**, **SpeedPreset highlight bug fix** (matches strictly on transport/TUN fields), 4 one-tap **Scenario Presets**, per-section **Reset to Recommended Defaults**, and inline conflict hints.

### 4. Security Hardening, Performance & Full v2.2.0 Pro Suite
- **Security**: Monotonic `systemUptime` `BiometricAuthManager` with configurable timeout (`Immediate`/`30s`/`1m`/`5m`/`Never`) + Keychain SHA-256 `evaluatedPolicyDomainState` enrollment guard, global **Strict TLS Verification** toggle, default 12-char LAN proxy credentials + Auto-Off timer, background sensitive clipboard wipe, optional **Screenshot Redaction**, and HTTPS-only Geo asset redirects.
- **Performance & Modularization**: Sub-400ms cold connect (parallel DNS pre-warm + SHA-256 skip + persisted IPC transport), adaptive polling (`1s`/`3s`/`5s`/`0s` background), `500ms` coalesced saves, `FailoverWatchdog` pre-flight `NWPathMonitor` reachability check, self-healing non-Geo fallback, and sub-store modularization (`ExitIPStore`, `LatencyStore`, `BufferbloatStore`, `UnlockMatrixStore`, `CaptivePortalMonitor`, `NodeQuarantineStore`, `FailoverWatchdog`, `GeoAssetUpdater`, `RuleSetParser`).
- **Pro Suite & Apple Ecosystem**: `PrivacyLeakAuditView`, `NodeSecurityScannerView`, Policy Groups (incl. `.banking` + sing-box nodes), **Per-Network Auto-Profiles**, **Split DNS per Domain**, Cambodia & SEA direct bypass packs, 3 **Stealth App Icons** (`Calculator`/`Notes`/`Weather`), entitlement-gated `PrivateCloudKitSyncService` (`CKAsset`), `NearbyPeerSharingService` (`MultipeerConnectivity` + AirDrop), 2nd iOS 18 **Control Center Widget**, **StandBy Mode**, interactive **Live Activity** controls, 10 **Shortcuts / Action Button** intents, **`XenZVPNMac`** & **`XenZVPNTV`** companions, and **1,312 localized strings (`en` / `km` / `zh-Hans`)**.

---

## Previous Highlight: v2.1.1 (Build 26)

### `GoXrayBridge` Polymorphic `outboundRawSpec` Startup Crash Fix
- **Protocol-Safe Outbound Metadata Parsing (`GoXrayBridge/engine.go`)**: Refactored `outboundRawSpec.Settings` and `outboundRawSpec.StreamSettings` to `json.RawMessage` to fix the `xray start: parse metadata: json: cannot unmarshal array into Go struct field outboundRawSpec.settings.address of type string` crash whenever a WireGuard/WARP outbound (`"address": ["172.16.0.2/32"]`) coexists with flat Xray-core 26.12.22 outbounds (`vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http`, `hysteria`).
- **Per-Protocol Host Extraction & Tolerant Stream Settings (`GoXrayBridge/engine.go`)**: Added `extractSettingsProxyHost` (extracting WireGuard/WARP `peers[].endpoint` while ignoring interface CIDR arrays, safely skipping `freedom`/`blackhole`/`dns`/`loopback`, and checking `vnext` → `servers` → string-only `address` → `peers` for proxy protocols) and `parseOutboundStreamSettings` (decoding each transport sub-object independently and tolerating array-valued `wsSettings.headers["Host"]` without losing `sockopt.dialerProxy`). Also excluded `loopback` protocol outbounds in `isReservedOutboundTag`.
- **Regression Unit & Lifecycle Tests (`GoXrayBridge/bridge_test.go`)**: Added `TestParseConfigMetadataFlatVLESSAndWireGuardWARP` and `TestEngineStartAndReloadFlatVLESSWithWireGuardWARP` verifying combined flat VLESS + WireGuard/WARP metadata parsing, `selectTestOutboundTagAndHost`, `Start`, `Reload`, and `Stop` (`37` top-level tests + `26` subtests = `63` total PASS under `-race`).

---

## Previous Highlight: v2.1.1 (Build 25)

### Xray-core 26.12.22 Connection Failure Fixes & Exact Error Reporting
- **Complete Flat Outbound Migration & Raw JSON Normalizer (`XrayConfigGenerator.swift`, `SubscriptionParser.swift`)**: Strips all case-insensitive removed keys (`vnext`, `servers`, `transport`, `reverse`, `proxySettings`, `mux`, `allowInsecure`, `allowInsecureIfPinnedPeerCertificate`, freedom `blockDelay`/`noise`/`noises`/`fragment`/`ipsBlocked`/`proxyProtocol`), even when `vnext`/`servers` arrays are empty `[]`. Preserves `multiplex`/`experiments`/`uot`/`ivCheck`, migrates `finalRules` → `firewall` and `wireguard.domainStrategy` → `sockopt`, enforces `wireguard.noKernelTun = true`, strips removed VLESS flows outside `xtls-rprx-vision`, upgrades `security: "xtls"` → `"tls"` and `network: "h2"/"h3"/"http"` → `"xhttp"` (`mode: "stream-one"`, including nested `downloadSettings`), and drops removed `"quic"` outbounds (throwing a clear error if QUIC was the sole proxy). `SubscriptionParser` now handles empty `vnext`/`servers`, parses `xtls`/`xtlsSettings` as TLS, extracts `echConfigList`/`echForceQuery`, and skips removed `"quic"` outbounds.
- **DNS Bootstrap Deadlock Prevention (`XrayConfigGenerator.swift`, `VPNConnectionManager.swift`)**: Expands `wellKnownDNSBootstrapHosts` with 9 additional DoH resolvers (`dns.adguard.com`, `family.cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `doh.dns.sb`, `dns.mullvad.net`, `doh.opendns.com`, `dns.alidns.com`, `doh.pub`, `doh.cleanbrowsing.org`), pre-resolves custom DoH hostnames in `VPNConnectionManager.preResolveNodes` (including raw configs), pins them into `dns.hosts`, auto-injects a scoped direct-IP `dns-bootstrap` entry for any unpinned DoH hostname in raw JSON, and enforces UDP-only `network: "udp"` on port-53 rules targeting any `protocol: "dns"` outbound tag.
- **Exact Tunnel Startup & Reload Error Reporting (`GoXrayBridge`, `PacketTunnelProvider.swift`, `VPNConnectionManager.swift`)**: Exports `LibXrayLastError()` (`LastError() string`), logs and atomically persists exact Xray validation/startup/reload errors to `last_xray_error.txt` (`0o600`), clears them on successful `Start`/`Reload`, persists errors in `PacketTunnelProvider` on `startTunnel`/`reloadService`/crash-loop failures, captures fast `<50ms` connect failures before `.connecting`, and surfaces exact Xray errors first instead of generic Apple `NEVPNConnectionErrorDomain` wrappers. Also eliminates the deprecated `String(cString:)` warning in `VPNConnectionManager.swift`.
- **Unit Test Coverage**: Added 3 Go bridge tests (`61` total Go test/subtest passes with `-race`) and 4 new `XenZCore` tests (`51` total `XenZCore` tests).

---

## Previous Highlight: v2.1.1 (Build 24)

### Cloudflare WARP / WARP+ & Multi-Hop `dialerProxy` Fixes
- **Multi-Hop Mux Suppression & Clean WireGuard Transport**: Automatically disables outbound `multiplex` on VLESS and VMess entry hops inside WireGuard `dialerProxy` chains (in both `generate(...)` and `generateSingleNodeTestConfig(...)`) so WireGuard UDP handshakes are never broken by Mux framing, and omits `finalmask.udp` noise when WireGuard is detoured through an encrypted entry proxy.
- **Xray-core v26.12.22 WireGuard Hardening**: Switches WireGuard `sockopt.domainStrategy` from `UseIPv4`/`UseIP` to `ForceIPv4` (IPv4-only / IPv6 Leak Guard) and `ForceIPv4v6` (dual-stack), filters IPv6 interface addresses and `::/0` `allowedIPs` when IPv6 Leak Guard is active, enforces `noKernelTun: true`, `mtu: 1280`, `keepAlive: 25`, and falls back to Cloudflare's static peer public key (`bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=`).
- **Protected WARP Routing Rules**: Emits `warp-api-allow` (`domain:api.cloudflareclient.com`) above `adblock` and `block-quic`, and `warp-endpoint-direct` (standalone WARP endpoint UDP ports `500,1701,2408,4500`, including `162.159.192.0/21` when applicable) strictly above `block-ipv6-leak` and `block-quic`.
- **Registration, `client_id` / 3-Byte `reserved` & License Binding Fixes**: Defaults `WARPRegistrationService` to clean IPv4 `162.159.192.1:2408`, sets `request.assumesHTTP3Capable = false` on all `api.cloudflareclient.com` requests, persists `clientID` in Keychain (backward-compatible), refuses to save missing/invalid `reserved` headers, auto-re-registers stale credentials lacking valid 3-byte `reserved`, surfaces clear **5-device limit**, **invalid/expired key**, and **HTTP 429** errors, and adds `testWARPNodeWithFallback(...)` across `162.159.192.1`/`193.1`/`195.1` and ports `2408, 500, 1701, 4500`.
- **Compatibility Warnings & Auto-Endpoint Scanner UI**: Added `VPNNode.isCloudflareWARPNode`, `hasMissingWARPReservedBytes`, `isLikelyCloudflareWorkerOrCDN`, and `warpDetourCompatibilityWarning(entryNode:)` with inline warnings in `WARPGeneratorSheet` (`SubscriptionsView`), `NodeEditorSheet`, and `DashboardView`, pre-connect checks in `VPNConnectionManager`, and one-tap **Auto-Find Clean Endpoint & Port** in `SubscriptionsView`.
- **Unit Test Coverage**: Updated WireGuard assertions and added 4 new `XenZCore` tests (`47` total tests across `XenZCore`).

---

## Previous Highlight: v2.1.1 (Build 23)

### 1. One-Shot Exit IP Verification Latch & Edge-First Probes
- **Strict `ExitIPTrigger` & `armedForConnectVerification` Lockdown**: Eliminated all 10 hidden automatic Exit IP triggers (`didBecomeActive`, `loadManager`, `refreshStatus`, `NWPathMonitor`, `onAutoSelectedNodeChanged`, `startFailoverMonitor`, unguarded `observe(_:)`, unconditional `performHotReload`, missing `.dropFirst()`, and legacy wrappers). Only `.freshTunnelConnect` (350 ms settle), `.liveNodeOrWarpSwitch` (200 ms settle, strictly when node or WARP exit actually changes), and `.manualRefresh` (0 ms settle) can run verification.
- **Force-Quit Session Cache (`CachedExitIPSession`)**: Persists verified Exit IP + `(connectedDate, activeNodeID, isWARPChained)` in `SharedContainerStore` with a `2.0s` timestamp tolerance so reopening or force-quitting the app restores the verified badge instantly with zero network calls.
- **Edge-First Sequential Fallback**: Added `"speed.cloudflare.com"` to `AdBlockRules.exitIPProbeDomains` and switched verification order to `speed.cloudflare.com/meta` → `api.ip.sb/geoip` → `ipwho.is` → `api4.ipify.org` (with non-CF safety nets `ipinfo.io/json` → `checkip.amazonaws.com`), `2.5s`/`3.5s` timeouts, `11.5s` total budget, and `0 ms` provider switching (`500 ms` only on transport reset / worker close `1013`).

### 2. Flagship VPN & Diagnostic Functions (Part 1)
- **Multi-Node Policy Groups (`serviceRoutingNodeIDs`)**: Assign specific Xray-supported nodes to individual services (AI, Streaming, Gaming, etc.) inside one config (`service-<group>-node`), respecting `.direct`/`.block` precedence, `simulateRouteMatch`, and Rule Pack export/import.
- **Silent Auto-Failover Group (`failoverBackupNodeIDs`)**: Configure ordered **Backup Node 1** and **Backup Node 2** in Settings → Network; failover tries Primary → Backup 1 → Backup 2 before quality fallback, quarantines dead nodes for 30 minutes, and avoids background Exit IP probing.
- **RFC1918 LAN Proxy Gateway**: Binds LAN mixed SOCKS5/HTTP proxy to the active RFC1918 Wi-Fi IPv4 (`en0`), displays an RFC1918 Gateway Card with scannable CoreImage QR code + copyable PAC snippet for PlayStation/Apple TV/macOS, and automatically shuts off on Wi-Fi disconnect or gateway change (`lanSharingAutoShutoffOnWiFiChange`).
- **Any-to-Any Multi-Hop Relay Presets & Visual XHTTP `downloadSettings`**: Save/apply reusable `MultiHopRelayPreset` chips and edit split download endpoints (`address`, `port`, `sni`) visually in `NodeEditorSheet`, alongside **ECH** (`echConfigList` / `echForceQuery`) parsing, emission, and URI round-trip.
- **Post-Quantum & Stealth Health Inspector**: Surfaces `ML-KEM-768`, `0-RTT`/`1-RTT`, `Padding`, XHTTP mode, `Split DL`, `ECH`, `REALITY OK`, and `Cert Pin` badges on `NodeListView` and `NodeDetailSheet`, plus non-blocking `preConnectStealthWarning` banners on `DashboardView` and `NodeDetailSheet`.
- **Bufferbloat Jitter Delta & Batch Unlock Matrix**: Added `unloadedJitterMs`, `loadedJitterMs`, and `jitterDeltaMs` to `BufferbloatTester`, expanded `NetworkToolsView` unlock checks from 6 → **8** (adding **Claude** and **Residential vs. Datacenter IP**), and added a capped 2-concurrent on-demand `NodeUnlockMatrixService` batch checker in `NodeListView`.
- **Test & Warning Cleanup**: Fixed all 8 redundant `internal(set)` warnings in `NetworkDiagnosticsService.swift` and added 6 new `XenZCore` unit tests (**43 total tests**).

---

## Previous Highlight: v2.1.1 (Build 22)

### Modularization, Performance & New Diagnostics Tools
- **Codebase Decomposition for Faster Builds & 120 Hz UI**:
  - Split `NetworkDiagnosticsService.swift` (`3,560` → `2,577` lines) into focused extensions: `ExitIPVerifier.swift`, `UnlockProbeService.swift`, `DiagnosticBundleExporter.swift`, and `BufferbloatTester.swift`.
  - Split `SettingsView.swift` (`1,821` → `715` lines) into a compact searchable 5-section hub with 6 modular sub-views (`SettingsAppearanceView`, `SettingsNetworkView`, `SettingsDNSPrivacyView`, `SettingsAntiDPIView`, `SettingsSharingSyncView`, `SettingsDiagnosticsView`) and 200ms debounced keyword search. Also aligned the Log Level picker `.tag("warning")` with `VPNSettings.logLevel`'s default and used iOS 13+ SF Symbol `"wifi"`.
  - Extracted `DashboardLiveCards.swift` (with isolated `DashboardUptimeTickerView` throttling to 1 Hz normal / 0.5 Hz power-saving and `.monospacedDigit()`) and `ExitLocationMapCard.swift` from `DashboardView.swift` (`2,186` → `1,738` lines).
  - Split `XenZCoreTests.swift` (`4,116` lines, 33 tests) into 5 domain suites (`ParserTests`, `DNSTests`, `RoutingTests`, `OutboundTests`, `CoreModelsAndStorageTests`) + `TestHelpers.swift`, adding 4 regression tests (**37 total tests**).
- **Loaded Bufferbloat Grade (`A+`–`F`)**: New test card in `NetworkToolsView` comparing unloaded `HEAD` baseline RTT against a 5-second zero-buffering `URLSessionDataDelegate` multi-mirror download burst (`Apple CDN → OVH → Cloudflare → CacheFly`) with actionable tuning advice.
- **One-Tap "Fix Broken App / Domain"**: New `FixBrokenDomainSheet` wired into `DNSInspectorView` (context menu, trailing swipe, and inline `Fix` pill on blocked/dropped/error rows) and `ConnectionsView` (context menu + leading swipe) showing live `simulateRouteMatch` diagnostics and offering instant hot-reloaded Bypass Direct, 3-Layer AdBlock Allowlist, or Force Proxy rules.
- **Protocol & Memory Hardening**:
  - Added `VPNNode.hasMissingRealitySNI` and `VPNNode.hasXHTTPDownloadSettings` with non-blocking warnings/badges, 1-tap `www.microsoft.com` quick-fill in `NodeEditorSheet`, never emitting raw IP literals as `realitySettings.serverName`, and auto-forcing XHTTP `mode: "auto"` when `downloadSettings` is present.
  - Polished the custom Multi-Hop Relay Builder (`dialerProxy`) with clear Entry → Exit labeling and a quick `Clear Entry` control for chaining any two saved nodes.
  - Aligned `policy.levels["0"]` (`handshake: 4`, `connIdle: 90`, `uplinkOnly: 2`, `downlinkOnly: 5`, `bufferSize: 64` standard / `256` high-memory) across generated, single-node test, and normalized raw configs; capped `LatencyTester.measureAll` concurrency to `4` max; and tuned `TunnelCommandClient` ring buffers to `400` logs / `300` connections.

---

## Previous Highlight: v2.1.1 (Build 21)

### 1. Core Reliability, Exit IP Verification & Push Notifications
- **Multi-Cloud Single-Flight Exit IP & Leak Test**: Single-flight `ExitIPState` machine (`VPNConnectionManager` + `NetworkDiagnosticsService` + `DashboardView`) with 15s same-node cooldown, foreground/handoff re-verification, and a 7-provider, 4-cloud sequential fallback chain (`ipinfo.io` [GCP] → `api.ipapi.is` [Hetzner/Akamai SG] → `ipwho.is` → `api.ip.sb` → `checkip.amazonaws.com` [AWS] → `ifconfig.me` [GCP] → `api4.ipify.org`) so Cloudflare Worker VLESS nodes verify reliably without getting stuck on `Verifying…`.
- **Protected `dns-speedtest` & Path Monitor Filtering**: Routes Exit IP & speedtest probe domains through `https://dns.google/dns-query` with pinned bootstrap hosts when using Cloudflare or filtering DoH DNS, pins DoH bootstrap hosts in `normalizeRawXrayConfig`, and filters `utun`/`.other`/`.loopback` churn out of `TunnelPlatformInterface` `NWPathMonitor`.
- **Unbreakable Apple Push (APNs) & OTA Bypass**: Kernel-level `NEIPv4Settings`/`NEIPv6Settings` `excludedRoutes` (`17.0.0.0/8` + Apple APNs IPv6 CIDRs), `NEVPNProtocol.excludeAPNs`, Xray routing bypass for ports `2197,5223`, `10-minute` (`connIdle: 600`) persistent socket keepalive, and Global-mode rule preservation so push notifications arrive reliably in both Rule and Global modes.
- **Fast Connection Path & Serialized DNS Flush**: Fingerprinted `NEVPNManager` saves (skipping redundant `nehelper` round-trips), 500ms-bounded priority DNS pre-resolution with a 60s cache, skipped redundant config checks on generated configs, and async-serialized `CLEAR_DNS_CACHE` (`performDNSCacheFlush` before socket reset).
- **Real WARP+ / WireGuard / Hysteria2 / mKCP Probing (`LibXrayTestNode`)**: Ephemeral zero-TUN Xray-core probe supporting WireGuard/WARP+ (`cdn-cgi/trace` `warp=plus` verification), Salamander Hysteria2, mKCP, and multi-hop `dialerProxy` chains without disturbing an active tunnel or global log handler.
- **Universal Link & Log Robustness**: Fixed `ajk://` percent-encoded Base64 and VMess JSON unwrapping (`ajk://config/`, `v2ray/`, `share/`, `install-proxy/`, `import-remote-profile/`), monotonic log ring buffer cursor reset across extension restarts, and race-free awaited `POST /v1/logs/clear`.

### 2. UX, Design, Localization & System Integration
- **Adaptive Themes & Metallic-X Branding**: System / Dark / Light appearance modes, 5 live accent palettes, refreshed `1024×1024` metallic-X `AppIcon` & `AppLogo` across App, Onboarding, Paywall, Privacy Shield, and Widgets.
- **Multilingual Localization (`Localizable.xcstrings`)**: Native **English (`en`)**, **Khmer (`km` / ខ្មែរ)**, and **Chinese Simplified (`zh-Hans` / 中文)** across both the main app and Widget extension.
- **iOS Share Extension (`XenZVPNShare`)**: Share subscription URLs, proxy URIs, or QR screenshots directly from Safari, Telegram, or Photos into XenZVPN (`xenzvpn://import-pending` App Group handoff).
- **Guided 3-Step Onboarding, Dark-Mode Exit Map & Smart Controls**: First-run setup flow, iOS 16+ `MapKit` dark-mode Exit Location Map card, Captive Portal Auto-Pause banner (2-min countdown + auto-reconnect), One-Tap Live Connection Rules (swipe/context Direct, Proxy, or Block + instant ~35ms hot-reload), Node Favorites / Country Grouping / Quality Sort, Smart Subscription Refresh (deduplication + favorite/rename preservation + diff summary), Haptics & VoiceOver accessibility, and Encrypted iCloud Key-Value Sync (`NSUbiquitousKeyValueStore` on entitled App Store builds).

### 3. Performance & 50 MiB Jetsam Engineering
- **Zero-STW Go Memory & Lazy Routing Telemetry**: Replaced STW `runtime.ReadMemStats` with lock-free `runtime/metrics`; eliminated duplicate hot-path `PickRoute` calls via lazy, epoch-aware `ruleTag` memoization (`SkipDNSResolve = true`).
- **Tuned 50 MiB Jetsam Headroom**: Lowered Go soft memory limit to **28 MiB** (`GCPercent = 25`), added a 15-second `phys_footprint` watchdog (`>= 36 MiB` proactive `LibXrayFreeMemory()`, `>= 42 MiB` critical reset), isolated `TunnelLogStore` & 1Hz `TunnelTelemetryStore` updates, and added **Zombie Tunnel Auto-Heal**, **MTU Path Probe**, **Node Quality Score** (median RTT, jitter, loss), and **Adaptive Battery & Thermal Saver**.

### 4. Security, Privacy & App Store Readiness
- **Hardened IPC (`4.12`)**: Mandatory `Authorization: Bearer <secret>` (`subtle.ConstantTimeCompare`) on **both** `0600` Unix domain socket and loopback TCP, strict `127.0.0.1:<port>` / `localhost:<port>` `Host` header check (`403 Forbidden` against DNS-rebinding), and per-client 401 rate-limiting (`429 Too Many Requests`, `Retry-After: 5` after 5 consecutive failures in 30s).
- **Encryption & Key Management (`4.3`, `4.8`)**: Upgraded `.xenzbackup` to **`BackupCrypto v2`** (`600,000` PBKDF2-HMAC-SHA256 iterations + AES-256-GCM AAD with backward-compatible v1 decrypt); added transparent AES-256-GCM **At-Rest Encryption** for `subscriptions.json` and `active_config.json`; shared Keychain Access Group storage with automatic `0o600` file fallback on TrollStore/unsigned builds.
- **App Security & Privacy Manifests (`4.1`–`4.13`)**: Apple **`PrivacyInfo.xcprivacy`** manifests embedded in all 4 targets (`XenZVPN`, `XenZVPNTunnel`, `XenZVPNWidget`, `XenZVPNShare`), App Store build configuration (`Config/AppStore.xcconfig`) compiling out private KVC (`#if !APP_STORE`), fail-closed Face ID / Touch ID lock + App Switcher privacy shield, local-only 60s-expiring sensitive clipboard (`ClipboardPrivacyHelper`), **IPv6 Leak Sinkhole** (`block-ipv6-leak` + kernel `NEIPv6Settings`), **TLS 1.2 minimum**, cleartext `http://` subscription confirmation alert, and SHA-256 + protobuf verification for `geoip.dat` / `geosite.dat`.

### 5. Swift 6.0 & Strict CI Verification
- **Swift 6.0 Complete Concurrency**: Upgraded `Packages/XenZCore` and all 4 Xcode targets to `SWIFT_VERSION = 6.0` and `SWIFT_STRICT_CONCURRENCY = complete`, migrating `NSLock` state guards to `OSAllocatedUnfairLock`.
- **Strict Hardware Crypto Patch Gate**: `Scripts/build_libxray.sh` dry-runs `Scripts/go_ios_cpu_features.patch`, verifies `ARM64.HasAES = true` and `CGO_ENABLED=0 GOOS=ios GOARCH=arm64 go list -f '{{.GoFiles}}' internal/cpu` includes `cpu_arm64_ios.go` and excludes `cpu_arm64_other.go`, failing CI (`STRICT_CPU_PATCH=1`) if hardware AES is ever lost.

### 6. Pro Capabilities & Apple Ecosystem Roadmap
- **Anti-DPI `finalmask` (`6.1`)**: Zero-warning Xray-core v26.12.22 `streamSettings.finalmask.tcp` TLS ClientHello fragmentation and `streamSettings.finalmask.udp` UDP noise (`Off / Balanced / Aggressive / Custom`).
- **Live DNS Query Inspector (`6.3`) & Curated DNS Presets**: Zero-overhead port-53 query/response ring buffer (`GET /v1/dns-queries`, `POST /v1/dns-queries/clear`) detecting `resolved`, `fakedns` (`198.18.0.0/15`, `fc00::/18`), `blocked`, `dropped`, and `error` — paired with Cloudflare, Cloudflare Malware (`1.1.1.2`), Google, Quad9, AdGuard, NextDNS, ControlD, and Custom DoH presets.
- **One-Tap Gaming Mode (`6.2`), Visual Multi-Hop Chain Builder (`6.4`), Per-Service Routing Groups & Remote Rule-Sets (`6.5`), Media & AI Unlock Checker (`6.6`), LAN Sharing Wi-Fi Proxy Hotspot (`6.7`), 7/30-Day Traffic Analytics (`6.8`), Expanded Siri Shortcuts (`6.9`), and Redacted Diagnostic Bundle Export (`6.11`)**.
- **Apple Ecosystem Expansion (`6.10`)**: See [`Docs/APPLE_ECOSYSTEM.md`](Docs/APPLE_ECOSYSTEM.md) for the shared `GoXrayBridge` + `XenZCore` expansion architecture for **Apple Silicon macOS** and **Apple TV (`tvOS 17+`)**.

---

## Supported Protocols & Transports (`XTLS/Xray-core v26.12.22`)

- **VLESS** (XTLS-Vision, REALITY `spx`/`pqv` ML-DSA-65, Post-Quantum VLESS Encryption `mlkem768x25519plus.*`, XHTTP/SplitHTTP, mKCP, RAW/TCP, WS + Early Data, HTTPUpgrade, gRPC, cert pinning `pcs`/`vcn`)
- **VMess** (v26 flat settings, RAW/XHTTP/WS/HTTPUpgrade/gRPC/mKCP)
- **Trojan** (TLS 1.2+, REALITY, uTLS, RAW/XHTTP/WS/HTTPUpgrade/gRPC)
- **Shadowsocks** (AEAD & Shadowsocks-2022 `2022-blake3-*`)
- **Hysteria2** (native `hysteria` v2 with `finalmask.udp` Salamander + noise + `quicParams`)
- **WireGuard & Cloudflare WARP / WARP+** (`noKernelTun: true`, on-device Curve25519 registration, `v0a5641` API, real `LibXrayTestNode` RTT + trace verification, multi-hop `dialerProxy`)
- **SOCKS5** & **HTTP / HTTPS** proxies

---

## Getting `XenZVPN.ipa` (GitHub Actions)

Every push, pull request, and manual dispatch runs `.github/workflows/build-ipa.yml` on `macos-15-intel`:

1. Selects the newest stable Xcode installation.
2. Runs Go bridge unit & race tests (`cd GoXrayBridge && go test -v -race ./...`) on **Go 1.27.5**.
3. Runs `swift test --package-path Packages/XenZCore` under Swift 6.0 (`Yams 6.4.1`).
4. Builds (or restores from cache) `Frameworks/LibXray.xcframework` from `GoXrayBridge/` with `STRICT_CPU_PATCH=1` verifying Go's iOS ARM64 hardware crypto (`AES`, `PMULL`, `SHA1`, `SHA2`).
5. Runs `xcodegen generate`, archives `XenZVPN.app` + `XenZVPNTunnel.appex` + `XenZVPNWidget.appex` + `XenZVPNShare.appex` unsigned, verifies all 4 `PrivacyInfo.xcprivacy` manifests, embeds resolved clean TrollStore entitlements with `ldid`, verifies all 4 binaries, and outputs `dist/XenZVPN.ipa` + `dist/XenZVPN.ipa.sha256`.
6. Download **`XenZVPN-ipa`** from **GitHub → Actions → latest run → Artifacts** (or GitHub Releases on `v*` tags).

---

## Installation & Signing Requirements

> **Important:** iOS requires `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`) and `com.apple.security.application-groups` entitlements for a working VPN tunnel.

- **TrollStore** (supported iOS builds): Install `XenZVPN.ipa` directly. The CI script embeds clean TrollStore entitlements via `ldid` across the app, tunnel, widget, and share extensions (zero `platform-application`, zero `TEAMID.`).
- **Paid Apple Developer / App Store Signing**: Re-sign `<bundle_id>`, `<bundle_id>.tunnel`, `<bundle_id>.widget`, and `<bundle_id>.share` with App Group `group.<bundle_id>` and shared Keychain Access Group `$(AppIdentifierPrefix)<bundle_id>.shared`. For App Store builds, pass `-xcconfig Config/AppStore.xcconfig` (or use the `AppStore` build configuration in `project.yml`) to set `SWIFT_ACTIVE_COMPILATION_CONDITIONS = APP_STORE` (without inheriting `PRO_UNLOCKED_BY_DEFAULT`, compiling out non-App-Store KVC and StoreKit unlock overrides) and `XenZVPN/XenZVPN-AppStore.entitlements` (enabling iCloud Key-Value Sync).
- **App Store Guideline 5.4 Requirement**: Submitting a VPN (`NEPacketTunnelProvider`) app to the App Store requires a **mandatory Organization (non-Individual, D-U-N-S verified) Apple Developer Account**, and the app must present the pre-install privacy/data consent screen before installing a VPN configuration profile.

---

## Building Locally on macOS

Requirements: Xcode 16+ (Swift 6.0), Go 1.27.5, `xcodegen`, `ldid`.

```bash
brew install xcodegen ldid
chmod +x Scripts/build_libxray.sh Scripts/package_ipa.sh

# Run Go bridge unit & race tests
(cd GoXrayBridge && go test -v -race -count=1 ./...)

# Build LibXray.xcframework with strict iOS ARM64 hardware crypto verification
STRICT_CPU_PATCH=1 ./Scripts/build_libxray.sh

# Run XenZCore Swift 6 unit tests
swift test --package-path Packages/XenZCore

# Generate XenZVPN.xcodeproj, archive all 4 targets, verify PrivacyInfo.xcprivacy, sign with ldid, and build dist/XenZVPN.ipa
./Scripts/package_ipa.sh
```

---

## Repository Layout

```text
Config/Base.xcconfig                     # Bundle ID, App Group, v2.1.1 / Build 23, Swift 6.0 complete concurrency
Config/AppStore.xcconfig                 # App Store override (APP_STORE flag + XenZVPN-AppStore.entitlements)
project.yml                              # XcodeGen spec (XenZVPN, XenZVPNTunnel, XenZVPNWidget, XenZVPNShare + 4 PrivacyInfo.xcprivacy)
GoXrayBridge/                            # Zero-fork Go Xray-core v26.12.22 bridge (IPC hardening, DNS inspector, TestNode, runtime/metrics)
Packages/XenZCore/                       # Shared Swift 6.0 package (models, universal links, BackupCrypto v2, At-Rest crypto, Xray v26 generator, 5 domain test suites)
XenZVPN/                                 # Main SwiftUI iOS app (Theme, Localizable.xcstrings, modular Services & Settings/Dashboard Views, Intents, PrivacyInfo.xcprivacy)
XenZVPNTunnel/                           # NEPacketTunnelProvider Network Extension (APNs bypass, IPv6 sinkhole, 28 MiB Go / 50 MiB Jetsam guard)
XenZVPNWidget/                           # Home/Lock Screen Widgets, Live Activity, Control Center toggle, Localizable.xcstrings
XenZVPNShare/                            # iOS Share Extension for links & QR screenshot handoff (App Group only)
Scripts/                                 # build_libxray.sh, go_ios_cpu_features.patch, package_ipa.sh, TrollStore entitlement templates
Docs/APPLE_ECOSYSTEM.md                  # Architecture guide for Apple Silicon macOS & tvOS 17+ expansion
.github/workflows/build-ipa.yml          # Automated macOS CI building and verifying XenZVPN.ipa
```
