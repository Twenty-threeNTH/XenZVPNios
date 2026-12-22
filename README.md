# XenZVPN (`XenZVPN.ipa`) — v1.4.3

Multi-protocol iOS VPN client (`iOS 16.0+`) with full subscription management, speed/protocol tuning, smart routing, real-time diagnostics, widgets/Live Activity, and Apple Silicon hardware optimization, powered by **`sing-box v1.14.10`** (`Libbox.xcframework`) inside a native iOS **`NEPacketTunnelProvider`** Network Extension.

---

## Features

- **11 Proxy Protocols (`sing-box v1.14.10`)**:
  - **VLESS** (XTLS-Vision & Reality with TLS/TCP guard, WS + Early Data `?ed=`, gRPC, HTTP, HTTPUpgrade, `xudp` default)
  - **VMess** (V2RayN Base64 JSON & URI)
  - **Trojan** (TLS, uTLS fingerprint, WS/gRPC)
  - **Shadowsocks** (SIP002 & legacy Base64)
  - **Hysteria2** (Salamander obfs & bandwidth hints)
  - **TUIC v5** (BBR/Cubic/New Reno, Native/QUIC UDP relay, 0-RTT, heartbeat)
  - **AnyTLS** (idle session pool tuning)
  - **ShadowTLS** (v1 / v2 / v3)
  - **WireGuard** (top-level `sing-box` `endpoints`, URI & `.conf` INI, `udp_fragment`)
  - **SOCKS5** & **HTTP / HTTPS** proxies
  - **Chained Proxies (`detour`)**: cycle-safe multi-hop entry → exit routing across any nodes
- **Speed Profiles, DNS Cache & Protocol Tuning**:
  - One-tap **Speed Profiles** (**Low Latency** / **Balanced** / **Compat**) plus individual toggles for **Block QUIC** (default on, evaluated before global routing), **FakeIP** instant DNS (auto-disabled with WireGuard), **TCP Fast Open** (safely excluded on AnyTLS, UDP protocols, and detoured hops), and **`h2mux` Multiplex** (VLESS without flow, VMess, Trojan, Shadowsocks).
  - Optimized defaults: **TUN MTU 1400**, `udp_timeout: 5m`, `urltest.idle_timeout: 30m`, `sniff` timeout `150ms`, `udp_fragment: true`, DNS `cache_capacity: 4096` with **optimistic caching** enabled.
  - **DNS Presets** (`8.8.8.8 TCP`, `1.1.1.1 TCP`, `1.1.1.1 DoH`, `8.8.8.8 DoH`, `Quad9 DoH`, `1.1.1.1 UDP`), persistent `cache_file`, and a **Flush DNS Cache** button.
  - Top-level **Apply Changes to Active Tunnel** button with 12-second IPC timeout protection.
- **Smart Routing & Subscriptions**:
  - Remote subscription URLs (**Base64 / plaintext URI lists**, **Clash / Mihomo YAML via `Yams 6.4.1`**, **sing-box JSON**, and **WireGuard `.conf`**).
  - HTTP header parsing (`Subscription-Userinfo`, `profile-title`, `profile-update-interval`, `profile-web-page-url`, `support-url`).
  - Remote binary `.srs` rule sets (`geosite-ads` + regional direct bypass for KH/CN/VN/TH/SG/JP/KR/ID/US/RU/IR) paired with an **offline `AdBlockRules` fallback**, custom bypass domains in both DNS and route rules, and validated custom routing rules.
  - **Node Edit & Duplicate**, instant in-tunnel switching (`selectOutbound`), real in-tunnel `urltest` ping times (with UDP probes for WireGuard/Hysteria2/TUIC), **Auto-Failover** with notifications, and **80% quota / 3-day expiry alerts** (auto re-arm on quota reset).
  - **Encrypted Backup & iCloud Sync** (PBKDF2-SHA256 120k rounds + CryptoKit AES-256-GCM `.xenzbackup` with key-buffer zeroing and direct open-in support).
- **Network Quality, Security & Live Monitoring**:
  - **Live Connections Monitor** with per-connection host, outbound, speed, shared duration timer, unified search, close connection, and one-tap Direct/Proxy/Block rule creation.
  - **Apple-style Network Quality Test (RPM)** via native `Libbox` (`mensura.cdn-apple.com`), plus **STUN / NAT Type Test** (RFC 5780 mapping & filtering), **DNS / IP / ASN / IPv6 Leak Test**, **Service Reachability**, and chunked **Cloudflare Throughput Test**.
  - **Kill Switch** (`includeAllNetworks`) with trade-offs warning & **On-Demand Rules** (Always On, Untrusted Wi-Fi SSIDs, Wi-Fi Only, Cellular Only, Captive Portal Probe).
  - **Face ID / Touch ID / Optic ID** app lock & secrets/QR protection (auto-unlock prompt + auth required to toggle security settings).
- **iOS System Integration**:
  - Home Screen & Lock Screen **Widgets** with quota display & one-tap toggle.
  - **Live Activity / Dynamic Island** live throughput & server ticker (`iOS 16.1+`).
  - **Control Center Toggle** (`iOS 18.0+`) synced with `ControlCenter.shared.reloadAllControls()`.
  - **Siri Shortcuts / App Intents** (Toggle, Connect, Disconnect, Restart, Set Routing Mode).
- **Hardware Engine & Optimization**:
  - Apple Silicon SoC detection (`A15`–`A19 Pro`, `M1`–`M4`), `arm64e`, P/E core topology, hardware crypto ISA probes (`AES-GCM`, `PMULL`, `SHA-256`, `SHA-512`, `SHA-3`), thermal & Low Power Mode adaptive telemetry throttling, **50 MiB Jetsam memory budget gauge**, live Go goroutine count, and one-tap **Optimize for This Device** tuning.
- **StoreKit 2 Scaffolding**:
  - Ready-to-test **XenZVPN Pro** paywall backed by `XenZVPN/Resources/Products.storekit`.

---

## Getting `XenZVPN.ipa` (GitHub Actions)

Every push, pull request, and manual dispatch runs `.github/workflows/build-ipa.yml` on `macos-15`:

1. Dynamically selects the newest stable Xcode installation.
2. Runs `swift test --package-path Packages/XenZCore` (`Yams 6.4.1`).
3. Builds (or restores from cache) `Frameworks/Libbox.xcframework` from pinned `SagerNet/sing-box v1.14.10` (`ios/arm64`).
4. Generates `XenZVPN.xcodeproj` with `xcodegen`, archives `XenZVPN.app` + `PlugIns/XenZVPNTunnel.appex` + `PlugIns/XenZVPNWidget.appex` unsigned, embeds resolved TrollStore entitlements with `ldid`, verifies all three binaries, and outputs `dist/XenZVPN.ipa` + `dist/XenZVPN.ipa.sha256`.
5. Download **`XenZVPN-ipa`** from **GitHub → Actions → latest run → Artifacts**.
6. Pushing a `v*` tag automatically attaches `XenZVPN.ipa` to a GitHub Release.

---

## Installation & Signing Requirements

> **Important:** iOS requires `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`) and `com.apple.security.application-groups` entitlements for a working VPN tunnel.

- **TrollStore** (supported iOS builds): Install `XenZVPN.ipa` directly. The CI script embeds resolved TrollStore entitlements with `ldid` across the app, tunnel, and widget extensions.
- **Non-TrollStore Devices** (ESign / Sideloadly / Xcode): A **free Apple ID cannot sign `packet-tunnel-provider`**. Re-sign with a **paid Apple Developer Program certificate** matching `<bundle_id>`, `<bundle_id>.tunnel`, `<bundle_id>.widget`, and App Group `group.<bundle_id>`.

---

## Building Locally on macOS

Requirements: Xcode 16+ (or 26.x), Go 1.26, `xcodegen`, `ldid`.

```bash
brew install xcodegen ldid
chmod +x Scripts/build_libbox.sh Scripts/package_ipa.sh

# Build Libbox.xcframework (add --with-simulator if testing in iOS Simulator)
./Scripts/build_libbox.sh

# Run core parser, crypto & config generator tests
swift test --package-path Packages/XenZCore

# Generate XenZVPN.xcodeproj, archive, sign entitlements with ldid, and build dist/XenZVPN.ipa
./Scripts/package_ipa.sh
```

---

## Repository Layout

```text
Config/Base.xcconfig                     # Bundle ID, App Group, version (1.4.3), deployment target
project.yml                              # XcodeGen project specification (App, Tunnel, Widget)
Packages/XenZCore/                       # Shared Swift package (models, parsers, crypto, ad rules, sing-box v1.14 generator, tests)
XenZVPN/                                 # Main SwiftUI iOS app, services, hardware engine, intents, views, StoreKit 2
XenZVPNTunnel/                           # NEPacketTunnelProvider Network Extension + Libbox platform bridge
XenZVPNWidget/                           # Home/Lock Screen Widgets, Live Activity, iOS 18 Control Center toggle
Scripts/                                 # build_libbox.sh, package_ipa.sh, TrollStore entitlement templates
.github/workflows/build-ipa.yml          # Automated macOS CI building XenZVPN.ipa
```

---

## v1.4.3 Checkup, Accurate Latency & Stability Fixes

- **Eliminated fake `1 ms` pings on inactive profiles**: Prohibited VPN (`.other`) interface types and added `.waiting` terminal error fail-fast checks in `LatencyTester`, honored Kill Switch during connected probes, avoided overwriting blocked inactive profile latencies with timeouts, excluded active profile nodes by ID, and distinguished explicit `urltest` timeouts (`-1`) from untested nodes in `TunnelCommandClient`.
- **ATS failover fix, atomic hot-reload & foreground sync**: Upgraded HTTP failover probes to HTTPS (with `https://www.gstatic.com/generate_204` fallback) so iOS ATS never blocks idle checks with `-1022`; made `hotReload` atomic with a `Bool` result checked by `SettingsView` and `RoutingRulesView`; synced `includeAllNetworks`, `excludeLocalNetworks`, and On-Demand rules immediately; and refreshed tunnel status/IPC when returning from background.
- **UI, picker, diagnostics & Cloudflare DNS polish**: Rebuilt `Select Server` rows with plain button styling, card backgrounds, protocol pills, color-coded latency/Timeout badges, active profile header badge, and live `Auto` latency; scoped **Fastest** to the active profile while connected; added **`8.8.8.8 TCP`** DNS preset + Cloudflare CDN guidance; enhanced `DiagnosticsView` with in-tunnel URLTest alongside direct probes; fixed credentialed `http(s)://` proxy URI imports and `EditSubscriptionSheet` URL validation; and listed all 11 protocols consistently.
- **Editor, camera, async I/O, entitlements & parser hardening**: Preserved `allowedIPs`, `packetEncoding`, `transport.headers`, and `earlyDataHeaderName` in `NodeEditorSheet` plus added WireGuard `Reserved` bytes, default MTU `1380`, and VMess uTLS fingerprint; serialized `QRScannerView` camera start/stop and guarded torch locking; moved incoming file/backup reads and iCloud checks off the main actor; deferred notification permission prompts until alerts fire; added `com.apple.developer.networking.wifi-info` to the app entitlements; and hardened `SubscriptionParser` and `SingBoxConfigGenerator` (port/server bounds, disabled `utls`/`reality` flags, WS early-data round-trip, case-insensitive `Host` dedup, and `httpupgrade` custom headers).

---

## v1.4.2 Low-Latency & Performance Fixes

- **Lower latency & zero ping spikes**: Suppressed redundant `AAAA` (when IPv6 is off) and `HTTPS`/`SVCB` DNS queries with `predefined` `NOERROR`, lowered `sniff` timeout from `300ms` to `150ms`, added `connect_timeout: "5s"` across outbounds/direct/WireGuard, enabled `endpoint_independent_nat` on `mixed`/`gvisor` TUN stacks, set `interrupt_exist_connections: false` on `urltest`, defaulted `urlTestURL` to HTTP `http://cp.cloudflare.com/generate_204`, lowered omitted WireGuard MTU fallback to `1380` (and cellular recommended MTU to `1360`), and replaced the 45s multi-node failover `urltest` storm with an idle-aware single `HEAD` probe every 60s.
- **Accurate RTT probes & expanded pre-resolve**: Fixed `LatencyTester.measureTCP` to resolve IP and lock IP family before starting the timer, replaced the fake connectionless UDP `.ready` probe with a real RFC 9000 QUIC Version Negotiation probe (skipping silent UDP protocols like WireGuard and obfs Hysteria2), expanded `preResolveNodes` up to 24 prioritized hostnames with bounded concurrency, fixed the `1.1.1.1 UDP` preset to emit `udp://1.1.1.1`, added `tcp://1.1.1.1` + URLTest presets, and replaced **Turbo** (`h2mux`) with **Low Latency** (no `h2mux` HoL blocking).
- **Bug fixes & CPU/UI overhead**: Fixed `DashboardView` active connection badge (`activeConnectionCount`), cached `activeOutboundTagMap` in `SubscriptionService` (reused in `DashboardView` and `NodeListView`), replaced `ByteCountFormatter` allocations with a pure-Swift `formatBytes`, skipped empty `@MainActor` IPC wakeups and unchanged group publishes in `TunnelCommandClient`, debounced `SettingsView` text fields, added upload socket TLS warmup, and shortened IPv6 leak check timeout when IPv6 is disabled.

---

## v1.4.1 Reliability & Optimization Fixes

- **DNS bootstrap & parser correctness**: Added `system-bootstrap` local resolver for hostname-based `directDNS`, support for `h3://`/`tcp://`/bare `host:port`/bracketed IPv6 DNS, SIP002 trailing `/` stripping before `?plugin=`, implicit Reality TLS when `pbk=`/`reality-opts` is set, strict `1...65535` port validation, WireGuard 3-byte Base64/CSV `reserved` support, and Clash `httpupgrade` + 2-pass `dialer-proxy` detour chaining.
- **Non-blocking DNS & tunnel stability**: Replaced blocking `getaddrinfo` inside Swift `withTaskGroup` with a cancellable GCD `DNSProbeBox`, pre-resolved chained `detourNodeID` entry hops, closed `commandServer` on failed tunnel startup, serialized `activeConfigContent` mutations on `serviceQueue`, avoided decoding `subscriptions.json` in `persistWidgetStatus` inside the 50 MiB Jetsam limit, and checked notification authorization status before posting from the extension.
- **UI, widget & backup performance**: Deduplicated unchanged `WidgetCenter`/`ControlCenter` reloads, gated connection sorting/publishing behind observer refcounting with a cached `activeConnectionCount`, cached `ConfigPreviewSheet` raw/redacted output, debounced `RoutingRulesView` bypass domain writes, cleared dangling `detourNodeID` references on deletion, capped imported backups at 20 MB, and moved PBKDF2-SHA256 encryption/decryption off the main actor.
