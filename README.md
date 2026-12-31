# XenZVPN (`XenZVPN.ipa`) — v2.1.1 (Build 22)

Multi-protocol iOS VPN client (`iOS 16.0+`, **Swift 6.0** with complete strict concurrency) powered by **`XTLS/Xray-core v26.12.22`** (`LibXray.xcframework`) inside a native iOS **`NEPacketTunnelProvider`** Network Extension — featuring kernel-level Apple APNs push reliability, Anti-DPI `finalmask`, Live DNS Query Inspector with one-tap remediation, Loaded Bufferbloat Grading (`A+`–`F`), Share Extension import, 30-day Traffic Analytics, Khmer & Chinese localization, adaptive Light/Dark themes, and hardened zero-trust local IPC & encryption.

---

## What's New in v2.1.1 (Build 22)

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
Config/Base.xcconfig                     # Bundle ID, App Group, v2.1.1 / Build 22, Swift 6.0 complete concurrency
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
