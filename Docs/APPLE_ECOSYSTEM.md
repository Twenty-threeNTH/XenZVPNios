# XenZVPN Apple Ecosystem Expansion Architecture (macOS & tvOS)

XenZVPN v2.1.0 is intentionally split into two platform-agnostic core layers — **`GoXrayBridge/`** (Go / Xray-core v26.12.22) and **`Packages/XenZCore/`** (Swift 6.0) — so expanding from iOS/iPadOS to **Apple Silicon macOS** and **Apple TV (`tvOS 17+`)** requires zero engine rewrites and preserves 100% config, backup, routing, and sync parity.

---

## 1. Shared Core Reuse Matrix

| Layer | iOS / iPadOS (Shipped) | Apple Silicon macOS (`13.0+`) | Apple TV (`tvOS 17.0+`) |
| --- | --- | --- | --- |
| **`GoXrayBridge/`** | `LibXray.xcframework` (`ios/arm64`) | Static `c-archive` / XCFramework (`macos/arm64`) | `LibXray.xcframework` (`tvos/arm64`) |
| **`tun_fd_darwin.go`** | `AF_SYSTEM` + `utun_control` (`//go:build darwin`) | Identical (`utun` + `kqueue` works unchanged) | Identical (`NEPacketTunnelProvider` `utun`) |
| **`Packages/XenZCore/`** | Swift 6.0 SPM (`iOS 16+`) | Already compiles & runs `swift test` on macOS (`macOS 13+`) | Add `.tvOS(.v17)` to `Package.swift` (zero `UIKit` imports!) |
| **Config & Routing** | `XrayConfigGenerator` (Xray v26.12.22) | 100% shared (Rule/Global/Direct, Anti-DPI, LAN `mixed`, DNS presets) | 100% shared (plus optional LAN gateway mode) |
| **Encryption & Sync** | `BackupCrypto v2` + At-Rest AES-GCM + Keychain + iCloud KVS | Shared `.xenzbackup` & iCloud KVS (`NSUbiquitousKeyValueStore`) | iCloud KVS + iPhone QR Pairing handoff |
| **IPC & Telemetry** | Authenticated `0600` Unix socket / loopback Bearer TCP | Same `0600` Unix socket (App Group) or loopback TCP | Same `0600` Unix socket (App Group) |

---

## 2. Apple Silicon macOS (`macOS 13.0+` / `arm64`)

### Target Architecture
1. **Menu Bar & SwiftUI Companion (`XenZVPNMac`)**:
   - Uses SwiftUI `MenuBarExtra` for one-click Connect / Disconnect, live throughput ticker, routing mode (`Rule` / `Global` / `Direct`), and pinned Favorite node switching, alongside a full multi-column `NavigationSplitView` settings & diagnostics window.
   - Reuses `Packages/XenZCore` directly — `BackupCrypto v2`, `UniversalLinkResolver`, `SubscriptionParser`, `XrayConfigGenerator`, `NodeCountryResolver`, and `SharedContainerStore` already compile cleanly on macOS 13+ with `OSAllocatedUnfairLock` and `#if canImport(Security)` guards.
2. **Two Tunneling Modes**:
   - **System Proxy Mode (Zero System Extension Friction — Ideal for Direct / DMG Distribution)**:
     - Runs `GoXrayBridge` in-process (compiled via `CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -buildmode=c-archive` or `gomobile bind -target macos/arm64`) listening on loopback `mixed` SOCKS5/HTTP (`127.0.0.1:10808`) without requiring a System Extension approval prompt.
     - Automatically configures macOS per-service HTTP/HTTPS/SOCKS proxy settings via `SystemConfiguration` (`SCPreferences`) and restores original proxy state on clean disconnect or `SIGTERM`.
   - **Full TUN Mode (`NEPacketTunnelProvider` App Extension / System Extension — Ideal for Mac App Store & Developer ID)**:
     - Embeds `XenZVPNTunnelMac` (`NEPacketTunnelProvider`) sharing the same `PacketTunnelProvider` & `TunnelPlatformInterface` logic (`APNs 17.0.0.0/8` excluded routes, IPv6 leak sinkhole, `LibXrayGetTunnelFileDescriptor` via `tun_fd_darwin.go`).
     - Benefits from macOS's generous Network Extension memory ceiling (no 50 MiB iOS Jetsam cliff — allows raising `memoryLimitMB` to `128–256 MiB` and larger `bufferSize` for multi-gigabit Apple Silicon throughput with native ARMv8-A `AES`/`PMULL`/`SHA2` already enabled in standard Go `darwin/arm64`).
3. **Zero-Friction Sync with iPhone**:
   - Because macOS and iOS share the same `com.apple.developer.ubiquity-kvstore-identifier` schema (`xenzvpn.sync.snapshot.v1`, LZFSE + `BackupCrypto v2` AES-256-GCM AAD), subscriptions, favorites, routing overrides, and WARP+ configs sync seamlessly across iPhone, iPad, and Mac.

---

## 3. Apple TV (`tvOS 17.0+` / `arm64`)

### Target Architecture
1. **Native `tvOS 17+` `NEPacketTunnelProvider` (`XenZVPNTV` + `XenZVPNTunnelTV`)**:
   - Apple introduced full `NEPacketTunnelProvider` support in **tvOS 17.0**, allowing native on-device VPN tunnels for Apple TV 4K (`arm64`) without needing router-level proxying.
   - `GoXrayBridge` cross-compiles to `tvos/arm64` using the same `utun` + `kqueue` stack and Apple Silicon hardware crypto patch (`//go:build arm64 && (ios || tvos)` adaptation of `Scripts/go_ios_cpu_features.patch`).
   - Keeps the strict **30 MiB Go soft memory limit (`GCPercent = 30`)** + 15s `phys_footprint` watchdog so the tvOS Network Extension stays well below Apple TV's memory cap while streaming 4K HDR video.
2. **Focus-Driven SwiftUI TV Interface (`XenZVPNTV`)**:
   - Minimal, Siri-Remote-friendly 3-tab UI: **Connect** (hero Power button, active region/exit IP, Media & AI Unlock badges), **Servers** (Favorites & Country-grouped nodes with latency & quality scores), and **Sync / Settings** (Routing Mode, Streaming Service Routing Groups, DNS Preset, Anti-DPI toggle).
   - Imports `Packages/XenZCore` directly after adding `.tvOS(.v17)` to `Package.swift` (all UIKit/iOS-only APIs already live outside `XenZCore`).
3. **QR Code Pairing & Local Handoff (Zero Typing on Siri Remote)**:
   - Typing long `vless://`, `hysteria2://`, or subscription URLs on an Apple TV remote is painful. XenZVPNTV solves this with two complementary zero-typing provisioning flows:
     1. **Encrypted iCloud KVS Sync**: Signed-in Apple TVs sharing the same Apple ID automatically pull the encrypted `BackupCrypto v2` snapshot from `NSUbiquitousKeyValueStore` (prompting once for the user's sync passphrase or device-paired key).
     2. **Local LAN QR Pairing**: `XenZVPNTV` opens an ephemeral authenticated local HTTP receiver (`_xenzvpn-pair._tcp` / local IPv4 + random port + one-time 256-bit pairing token) and displays a QR code on the TV screen (`xenzvpn://pair-tv?endpoint=http://<tv-ip>:<port>&token=<one-time-secret>&fp=<ephemeral-key>`). Scanning the TV screen from **XenZVPN iOS** (`QRScannerView`) encrypts the active subscription/nodes with the one-time key and pushes them directly over local Wi-Fi in one tap — zero cloud dependency required!

---

## 4. Incremental Implementation Checklist

1. **XCFramework Multi-Platform Build (`Scripts/build_libxray.sh`)**:
   - Add `--with-macos` (`macos/arm64`) and `--with-tvos` (`tvos/arm64`, extending `go_ios_cpu_features.patch` build tag to `arm64 && (ios || tvos)`) flags to bundle multi-platform slices inside `Frameworks/LibXray.xcframework`.
2. **`Packages/XenZCore/Package.swift`**:
   - Add `.tvOS(.v17)` alongside `.iOS(.v16)` and `.macOS(.v13)` in `platforms:`.
3. **XcodeGen Specs (`project.yml` or `project-macos.yml` / `project-tvos.yml`)**:
   - Share `Packages/XenZCore`, `Frameworks/LibXray.xcframework`, and `PrivacyInfo.xcprivacy` manifests across all Apple platforms, keeping strict `SWIFT_VERSION = 6.0` and `SWIFT_STRICT_CONCURRENCY = complete`.
4. **App Store Guideline 5.4 Compliance**:
   - Distributing any VPN (`NEPacketTunnelProvider`) app on the App Store (iOS, macOS, or tvOS) requires an **Organization** (non-Individual, D-U-N-S verified) Apple Developer Account and must display the pre-install privacy/data consent screen before installing a VPN configuration profile.
