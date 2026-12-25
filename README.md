# XenZVPN (`XenZVPN.ipa`) — v2.0.0

Multi-protocol iOS VPN client (`iOS 16.0+`) with full subscription management, universal link & QR photo import, native Cloudflare WARP / WARP+, speed/protocol tuning, smart routing, real-time diagnostics, widgets/Live Activity, and Apple Silicon hardware optimization, powered by **`XTLS/Xray-core v26.12.22`** (`LibXray.xcframework`) inside a native iOS **`NEPacketTunnelProvider`** Network Extension.

---

## Features

- **Native Xray-core v26.12.22 Protocol & Transport Engine**:
  - **VLESS** (XTLS-Vision `xtls-rprx-vision`, **REALITY** with `spx` / `pqv` ML-DSA-65 verification, **VLESS Encryption** `mlkem768x25519plus.*`, **XHTTP / SplitHTTP**, **mKCP**, RAW/TCP, WS + Early Data `?ed=`, HTTPUpgrade with `http/1.1` ALPN normalization, gRPC, and certificate pinning `pcs` / `vcn`)
  - **VMess** (flat v26 settings, RAW/XHTTP/WS/HTTPUpgrade/gRPC/mKCP, V2RayN Base64 JSON, URI, and Shadowrocket query links)
  - **Trojan** (TLS, REALITY, uTLS fingerprint, RAW/XHTTP/WS/HTTPUpgrade/gRPC)
  - **Shadowsocks** (AEAD & **Shadowsocks-2022** `2022-blake3-*`, SIP002 & legacy Base64)
  - **Hysteria2** (native Xray `hysteria` v2 with `finalmask.udp` Salamander obfuscation & `finalmask.quicParams` Brutal bandwidth hints)
  - **WireGuard & Native Cloudflare WARP / WARP+** (`noKernelTun: true`, 3-byte `reserved` decoding, `keepAlive: 25`, fallback MTU `1280`, on-device `CryptoKit` Curve25519 registration, WARP+ license binding, clean IP endpoint picker, and multi-hop `dialerProxy` chaining)
  - **SOCKS5** & **HTTP / HTTPS** proxies
  - **Chained Proxies (`dialerProxy`)**: cycle-safe multi-hop entry → exit routing across any supported nodes
  - **Graceful Legacy Compatibility Badges**: legacy protocols/transports (`TUIC`, `AnyTLS`, `ShadowTLS`, `SSH`, removed `h2`/`http` transport, deprecated `allowInsecure` without `pcs`) decode cleanly from existing backups and display clear compatibility badges in the UI without crashing config generation.
- **Xray Lightweight TUN Stack, Zero-Drop Reload & DNS Optimization**:
  - Native iOS **Xray Lightweight TUN Stack (`utun` + `kqueue`)** with `F_DUPFD_CLOEXEC` file descriptor duplication — enabling **~35ms zero-teardown hot-reloads** on the same `utun` interface and **0ms DNS/NTP sniff latency** (port 53/123 sniff bypass).
  - One-tap **Speed & Gaming Profiles**: **Low Latency / Gaming** (MTU `1360`, FakeIP, Block QUIC, `tcp://8.8.8.8`), **Balanced** (Auto MTU `4064`, Block QUIC, `https://dns.google/dns-query`), and **Compat** (MTU `1280`, `tcp://8.8.8.8`) — plus individual toggles for **Block QUIC**, **FakeIP** (auto-disabled with WireGuard), **TCP Fast Open**, and **Xray Multiplex**.
  - Optimized defaults: **Auto TUN MTU (`4064`)** (Gaming `1360`, WireGuard fallback `1280`), `serveStale` DNS caching (`serveExpiredTTL: 86400`), automatic `tls://` / `h3://` DNS normalization to `https://` (`+local` for direct), `dns.hosts` bootstrap to eliminate DNS loops, and automatic **Apple Software Update (OTA), APNs (TCP `5223`), and NTP (`123`) bypass**.
  - **Auto-Verify Exit IP** with multi-endpoint fallback (`api.ip.sb`, `ipwho.is`, Cloudflare trace, `api4.ipify.org`) and serialized **Apply Changes to Active Tunnel** with IPC timeout protection.
- **Universal Links, GeoIP/GeoSite `.dat` Routing & Subscriptions**:
  - **Universal Link & Client Import**: native unwrapping for **`xray://`**, **V2Box** (`v2box://`), **Happ** (`happ://`), **AJK** (`ajk://`), **Cloudflare WARP** (`warp://`), `xenzvpn://`, `sing-box://`, `hiddify://`, `shadowrocket://`, `sub://`, `clash://`, `clashmeta://`, `v2ray*://`, `streisand://`, `karing://`, `nekobox://`, direct protocol URIs (with **XHTTP/SplitHTTP**, **mKCP**, and **VLESS Encryption** unlocked), messy multi-line chat pastes, **Xray JSON / XTLS JSON arrays**, **Clash / Mihomo YAML (`Yams 6.4.1`)**, and **WireGuard `.conf`** — with User-Agent fallback, SSRF loopback blocking, and **QR scanning from camera and Photo Library**.
  - **On-Device GeoIP / GeoSite (`.dat`) Routing**: 100% offline-safe private LAN CIDRs, curated regional direct domains (including Cambodia `.kh` banking/telecom/commerce), offline `AdBlockRules` fallback, and one-tap **`geoip.dat` / `geosite.dat`** downloads streamed in 64 KB chunks by Xray-core v26.
  - **Live Node Switching & In-Tunnel URLTest**: sub-millisecond zero-drop node & mode switching (`Rule` / `Global` / `Direct`) via `Router.ReloadRules` / balancer override, bounded-concurrency in-tunnel `core.Dial` URLTest probes (zero extra RAM spike), **Auto-Failover** with notifications, and **80% quota / 3-day expiry alerts**.
  - **Encrypted Backup & iCloud Sync** (PBKDF2-SHA256 120k rounds + CryptoKit AES-256-GCM `.xenzbackup` with key-buffer zeroing and direct open-in support).
- **Network Quality, Security & Live Monitoring**:
  - **Live Connections Monitor** backed by zero-fork `trackingDispatcher` over local authenticated IPC (`0600` Unix socket or loopback Bearer TCP), with per-connection host, sniffed domain/protocol, matched rule, outbound chain, speed, close connection, and one-tap Direct/Proxy/Block rule creation.
  - **Apple-style Network Quality Test (RPM)** in pure Swift (`URLSession` against `mensura.cdn-apple.com`, zero tunnel RAM overhead), **RFC 5389 / 5780 STUN & NAT Type Test** (both in-tunnel via `core.DialUDP` and direct via `pion/stun/v3`), **DNS / IP / ASN / IPv6 Leak Test**, **Service Reachability**, and multi-mirror **Quick Throughput Test**.
  - **Kill Switch** (`includeAllNetworks`) & **On-Demand Rules** (Always On, Untrusted Wi-Fi SSIDs, Wi-Fi Only, Cellular Only, Captive Portal Probe).
  - **Face ID / Touch ID / Optic ID** app lock & secrets/QR protection.
- **iOS System Integration**:
  - Home Screen & Lock Screen **Widgets** with quota display & one-tap toggle.
  - **Live Activity / Dynamic Island** live throughput & server ticker (`iOS 16.1+`).
  - **Control Center Toggle** (`iOS 18.0+`) synced with `ControlCenter.shared.reloadAllControls()`.
  - **Siri Shortcuts / App Intents** (Toggle, Connect, Disconnect, Restart, Set Routing Mode).
- **Hardware Engine & 50 MiB Jetsam Optimization**:
  - Apple Silicon SoC detection (`A15`–`A19 Pro`, `M1`–`M4`), `arm64e`, P/E core topology, hardware crypto ISA probes (`AES-GCM`, `PMULL`, `SHA-256`, `SHA-512`, `SHA-3`), **Go 1.27.5 iOS ARM64 hardware crypto patch**, thermal & Low Power Mode adaptive telemetry throttling, **38 MiB Go soft memory limit** (`debug.SetMemoryLimit`) inside iOS's **50 MiB Jetsam budget**, `task_vm_info` `phys_footprint` (`>= 43 MiB`) memory pressure guard, weak-pointer TCP/UDP `connTracker` for instant gateway recovery, and one-tap **Optimize for This Device** tuning.
- **StoreKit 2 Scaffolding**:
  - Ready-to-test **XenZVPN Pro** paywall backed by `XenZVPN/Resources/Products.storekit`.

---

## Getting `XenZVPN.ipa` (GitHub Actions)

Every push, pull request, and manual dispatch runs `.github/workflows/build-ipa.yml` on `macos-15`:

1. Dynamically selects the newest stable Xcode installation.
2. Runs Go bridge unit & race tests (`cd GoXrayBridge && go test -v -race ./...`) on **Go 1.27.5**.
3. Runs `swift test --package-path Packages/XenZCore` (`Yams 6.4.1`).
4. Builds (or restores from cache) `Frameworks/LibXray.xcframework` from `GoXrayBridge/` pinning **`XTLS/Xray-core v26.12.22`** (`ios/arm64`) using **Go 1.27.5**, `sagernet/gomobile@v0.1.13`, `-trimpath`, `-s -w -buildid=`, and `Scripts/go_ios_cpu_features.patch`.
5. Generates `XenZVPN.xcodeproj` with `xcodegen`, archives `XenZVPN.app` + `PlugIns/XenZVPNTunnel.appex` + `PlugIns/XenZVPNWidget.appex` unsigned, embeds resolved TrollStore entitlements with `ldid`, verifies all three binaries, and outputs `dist/XenZVPN.ipa` + `dist/XenZVPN.ipa.sha256`.
6. Download **`XenZVPN-ipa`** from **GitHub → Actions → latest run → Artifacts**.
7. Pushing a `v*` tag automatically attaches `XenZVPN.ipa` to a GitHub Release.

---

## Installation & Signing Requirements

> **Important:** iOS requires `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`) and `com.apple.security.application-groups` entitlements for a working VPN tunnel.

- **TrollStore** (supported iOS builds): Install `XenZVPN.ipa` directly. The CI script embeds resolved TrollStore entitlements with `ldid` across the app, tunnel, and widget extensions.
- **Non-TrollStore Devices** (ESign / Sideloadly / Xcode): A **free Apple ID cannot sign `packet-tunnel-provider`**. Re-sign with a **paid Apple Developer Program certificate** matching `<bundle_id>`, `<bundle_id>.tunnel`, `<bundle_id>.widget`, and App Group `group.<bundle_id>`.

---

## Building Locally on macOS

Requirements: Xcode 16+ (or 26.x), Go 1.27.5 (Go 1.27+), `xcodegen`, `ldid`.

```bash
brew install xcodegen ldid
chmod +x Scripts/build_libxray.sh Scripts/package_ipa.sh

# Run Go bridge tests
(cd GoXrayBridge && go test -v -race ./...)

# Build LibXray.xcframework (add --with-simulator if testing in iOS Simulator)
./Scripts/build_libxray.sh

# Run core parser, crypto & Xray config generator tests
swift test --package-path Packages/XenZCore

# Generate XenZVPN.xcodeproj, archive, sign entitlements with ldid, and build dist/XenZVPN.ipa
./Scripts/package_ipa.sh
```

---

## Repository Layout

```text
Config/Base.xcconfig                     # Bundle ID, App Group, version (2.0.0 / Build 16), SWIFT_STRICT_CONCURRENCY=targeted
project.yml                              # XcodeGen project specification (App, Tunnel, Widget)
GoXrayBridge/                            # Lean Go Xray-core v26.12.22 iOS bridge compiled to LibXray.xcframework
Packages/XenZCore/                       # Shared Swift package (models, universal links, parsers, crypto, ad rules, Xray v26.12.22 generator, tests)
XenZVPN/                                 # Main SwiftUI iOS app, services, WARP registration, hardware engine, intents, views, StoreKit 2
XenZVPNTunnel/                           # NEPacketTunnelProvider Network Extension + LibXray platform bridge
XenZVPNWidget/                           # Home/Lock Screen Widgets, Live Activity, iOS 18 Control Center toggle
Scripts/                                 # build_libxray.sh, go_ios_cpu_features.patch, package_ipa.sh, TrollStore entitlement templates
.github/workflows/build-ipa.yml          # Automated macOS CI building XenZVPN.ipa
```

---

## v2.0.0 (Build 16) — Xray-core v26.12.22 Engine Migration

- **Full core migration from `sing-box` to `XTLS/Xray-core v26.12.22` (`LibXray.xcframework`)**: Built a lean, zero-fork Go bridge (`GoXrayBridge/`) compiled via `sagernet/gomobile@v0.1.13` and **Go 1.27.5** with the iOS ARM64 hardware crypto patch (`AES`, `PMULL`, `SHA1`, `SHA2`).
- **New Xray-core protocols & transports**: Unlocked **XHTTP / SplitHTTP**, **mKCP**, **VLESS Encryption (`mlkem768x25519plus.*`)**, **REALITY `spx`/`pqv`**, **TLS cert pinning (`pcs`/`vcn`)**, **`xray://` universal links**, native **Hysteria2 (`finalmask`)**, and **WireGuard/WARP `noKernelTun`** with `dialerProxy` multi-hop chaining.
- **Zero-teardown hot-reload & 0ms DNS sniff bypass**: Native iOS Xray `utun` (`kqueue` + `F_DUPFD_CLOEXEC`) keeps the `utun` fd alive across ~35ms hot-reloads; `trackingDispatcher` disables sniffing on ports `53` and `123` for 0ms DNS/NTP latency and provides live per-connection telemetry and cancellation without forking Xray-core.
- **Authenticated local IPC & 50 MiB Jetsam guard**: Replaced the legacy command server with an authenticated local HTTP IPC bridge (`0600` Unix socket or `127.0.0.1:18976` Bearer token with `subtle.ConstantTimeCompare`), 38 MiB Go soft memory limit + 15s idle scavenger, `task_vm_info` 43 MiB memory pressure gate, pure Swift Apple Mensura RPM Network Quality test, in-tunnel RFC 5780 STUN/NAT test, and on-device `geoip.dat`/`geosite.dat` manager.

---

## v1.4.5 Stability, Universal Links, WARP & Performance Release

- **Tunnel resilience, memory guard & strict concurrency**: Enabled `SWIFT_STRICT_CONCURRENCY = targeted` across all targets; hardened `RunBlocking` with an `NSLock`-protected `ResultBox` and bounded timeouts; added `DispatchSourceMemoryPressure` monitoring; serialized tunnel start/reload/stop lifecycle; and upgraded CI to **Go 1.27.5** with iOS ARM64 crypto patch support.
- **Universal Links, QR Photo Import & Cloudflare WARP / WARP+**: Added `UniversalLinkResolver` supporting V2Box, Happ, AJK, WARP, Hiddify, Shadowrocket, Clash, Photo Library QR import (`PhotosPicker` + `CIDetector`), and native Cloudflare WARP / WARP+ registration with Keychain storage.
- **App UX & Telemetry**: Isolated 1-second telemetry updates into `TunnelTelemetryStore`, moved connection streaming on-demand, added bounded IPC auto-reconnect, Auto-Flush DNS, upgraded Auto-Verify Exit IP and multi-mirror Quick Speed Test, rolling Live Activity stale dates, and `NSFileCoordinator` multi-process container I/O.
