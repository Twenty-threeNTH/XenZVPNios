# XenZVPN (`XenZVPN.ipa`)

Real multi-protocol iOS VPN client (`iOS 16.0+`) with full VPN configuration subscription support, powered by **`sing-box v1.14.10`** (`Libbox.xcframework`) inside a native iOS **`NEPacketTunnelProvider`** Network Extension.

---

## Features

- **Multi-Protocol Engine (`sing-box v1.14.10`)**:
  - **VLESS** (including XTLS-Vision & Reality, WS, gRPC, HTTP, HTTPUpgrade)
  - **VMess** (V2RayN Base64 JSON & URI)
  - **Trojan** (TLS, uTLS fingerprint, WS/gRPC)
  - **Shadowsocks** (SIP002 & legacy Base64)
  - **Hysteria2** (including Salamander obfs & bandwidth hints)
  - **WireGuard** (top-level `sing-box` `endpoints`, URI & `.conf` INI)
- **VPN Configuration Subscriptions**:
  - Remote subscription URLs supporting **Base64 / plaintext URI lists**, **Clash / Mihomo YAML**, **sing-box JSON** (with optional raw passthrough), and **WireGuard `.conf`**.
  - Automatic HTTP header parsing: `Subscription-Userinfo` (`upload`, `download`, `total`, `expire`), `profile-title` (plain & `base64:`), `profile-update-interval`, `content-disposition`, `profile-web-page-url`, and `support-url`.
  - Auto-update on launch when `profile-update-interval` has elapsed, plus pull-to-refresh.
  - Deep-link import via `xenzvpn://import?url=<encoded_url>&name=<optional_name>` and `sing-box://`.
- **Import Options**:
  - Subscription URL sheet, Clipboard paste, `AVFoundation` QR code scanner, Files app document picker, and raw text/URI editor.
- **Performance & Controls**:
  - Concurrent TCP latency testing (`NWConnection`) & one-tap **Fastest Server** selection (`auto` / `urltest`).
  - Live upload/download throughput sparkline, session totals, active connections, and extension memory usage via `LibboxCommandClient`.
  - Live **Rule / Global / Direct** routing mode switching without disconnecting.
  - Filterable live `sing-box` log console and active JSON config preview.
- **Speed & Features (v1.3.0)**:
  - Speed Profiles (Balanced / Turbo / Compatibility), MTU 1400 default, cached + optimistic DNS, optional FakeIP, TCP Fast Open and multiplexing.
  - QUIC blocking, built-in ad blocker, custom direct / proxy / block routing rules.
  - Seamless node switching without restarting the tunnel, plus an in-app speed test (ping, download, upload).
- **StoreKit 2 Scaffolding**:
  - Ready-to-test **XenZVPN Pro** paywall backed by `XenZVPN/Resources/Products.storekit` (`com.xenzvpn.ios.pro.monthly` and `com.xenzvpn.ios.pro.yearly` placeholder IDs). All core VPN features remain unlocked so you can test immediately.

---

## Getting `XenZVPN.ipa` (GitHub Actions)

Every push, pull request, and manual dispatch runs `.github/workflows/build-ipa.yml` on `macos-15`:

1. Runs `swift test --package-path Packages/XenZCore`.
2. Builds (or restores from cache) `Frameworks/Libbox.xcframework` from pinned `SagerNet/sing-box v1.14.10` (`ios/arm64`).
3. Generates `XenZVPN.xcodeproj` with `xcodegen`, archives `XenZVPN.app` + `PlugIns/XenZVPNTunnel.appex` unsigned, embeds resolved TrollStore entitlements with `ldid`, and outputs `dist/XenZVPN.ipa` + `dist/XenZVPN.ipa.sha256`.
4. Download **`XenZVPN-ipa`** from **GitHub → Actions → latest run → Artifacts**.
5. Pushing a `v*` tag (e.g., `git tag v1.0.0 && git push --tags`) automatically attaches `XenZVPN.ipa` to a GitHub Release.

---

## Installation & Signing Requirements

> **Important:** iOS requires `com.apple.developer.networking.networkextension` (`packet-tunnel-provider`) and `com.apple.security.application-groups` entitlements for a working VPN tunnel.

- **TrollStore** (supported iOS builds): Install `XenZVPN.ipa` directly. The CI script embeds the resolved TrollStore entitlements using `ldid` so the Network Extension and App Group work out of the box.
- **Non-TrollStore Devices** (ESign / Sideloadly / Xcode): A **free Apple ID cannot sign `packet-tunnel-provider`**. Re-sign `XenZVPN.ipa` with a **paid Apple Developer Program certificate** (or Enterprise/Distribution certificate) configured with matching App IDs (`<bundle_id>` and `<bundle_id>.tunnel`), the **Network Extensions (Packet Tunnel)** capability, and the **App Group** (`group.<bundle_id>`).

---

## Customization

1. **Bundle ID & App Group**: Edit `Config/Base.xcconfig` (`BASE_BUNDLE_IDENTIFIER` — default `com.xenzvpn.ios`). Both targets and `SharedContainerStore` automatically derive `<id>.tunnel` and `group.<id>` from `Info.plist`. You can also override `bundle_id` in GitHub Actions **Run workflow**.
2. **StoreKit 2 Product IDs**: Update `XenZVPN/Resources/Products.storekit`, `StoreKitManager.productIDs`, and `PaywallView.swift` with your real App Store Connect subscription IDs before App Store release.

---

## Building Locally on macOS

Requirements: Xcode 16+, Go 1.26, `xcodegen`, `ldid`.

```bash
brew install xcodegen ldid
chmod +x Scripts/build_libbox.sh Scripts/package_ipa.sh

# Build Libbox.xcframework (add --with-simulator if testing in iOS Simulator)
./Scripts/build_libbox.sh

# Run core parser & config generator tests
swift test --package-path Packages/XenZCore

# Generate XenZVPN.xcodeproj, archive, sign entitlements with ldid, and build dist/XenZVPN.ipa
./Scripts/package_ipa.sh
```

---

## Repository Layout

```text
Config/Base.xcconfig                     # Bundle ID, App Group, version, deployment target
project.yml                              # XcodeGen project specification
Packages/XenZCore/                       # Shared Swift package (models, parsers, sing-box v1.14 generator, tests)
XenZVPN/                                 # Main SwiftUI iOS app, services, views, StoreKit 2, assets
XenZVPNTunnel/                           # NEPacketTunnelProvider Network Extension + Libbox platform bridge
Scripts/                                 # build_libbox.sh, package_ipa.sh, TrollStore entitlement templates
.github/workflows/build-ipa.yml          # Automated macOS CI building XenZVPN.ipa
```
