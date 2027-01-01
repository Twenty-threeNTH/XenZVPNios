import StoreKit
import SwiftUI
import UIKit

struct PaywallView: View {
    private static let termsOfUseURL = URL(string: "https://www.apple.com/legal/internet-services/itunes/dev/stdeula/")!
    private static let privacyPolicyURL = URL(string: "https://twenty-threenth.github.io/XenZVPNios/privacy.html")!

    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var storeKitManager: StoreKitManager

    @State private var selectedProductID: String = "com.xenzvpn.ios.pro.yearly"

    private var showsUnlockedView: Bool {
        StoreKitManager.proUnlockedByDefault || storeKitManager.isPro
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 22) {
                    VStack(spacing: 12) {
                        ZStack(alignment: .bottomTrailing) {
                            Image("AppLogo")
                                .resizable()
                                .scaledToFit()
                                .frame(width: 78, height: 78)
                                .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
                                .shadow(color: accent.opacity(0.4), radius: 14)

                            if showsUnlockedView {
                                Image(systemName: "crown.fill")
                                    .font(.caption.weight(.bold))
                                    .foregroundStyle(XenZTheme.onAccent)
                                    .padding(6)
                                    .background(XenZTheme.amber, in: Circle())
                                    .overlay(Circle().stroke(XenZTheme.background, lineWidth: 2))
                                    .offset(x: 6, y: 6)
                            }
                        }

                        Text("XenZVPN Pro")
                            .font(.largeTitle.weight(.bold))
                            .foregroundStyle(XenZTheme.textPrimary)

                        if showsUnlockedView {
                            Label("PRO UNLOCKED", systemImage: "checkmark.seal.fill")
                                .font(.caption.weight(.bold))
                                .tracking(0.8)
                                .foregroundStyle(XenZTheme.onAccent)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 5)
                                .background(XenZTheme.emerald, in: Capsule())
                            Text(StoreKitManager.proUnlockedByDefault ? "All Pro features unlocked" : "All Pro features are unlocked on this device.")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                                .padding(.horizontal)
                        } else {
                            Text("Unlock unlimited subscriptions, encrypted iCloud sync, advanced routing rules, and live network diagnostics.")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                                .padding(.horizontal)
                        }
                    }
                    .padding(.top, 12)

                    VStack(alignment: .leading, spacing: 12) {
                        featureRow("bolt.fill", "Unlimited subscription profiles & background auto-refresh", unlocked: showsUnlockedView)
                        featureRow("shield.checkered", "VLESS REALITY, XHTTP, VMess, Trojan, Shadowsocks, Hysteria2 & Cloudflare WARP+", unlocked: showsUnlockedView)
                        featureRow("speedometer", "Concurrent latency testing, node quality scoring & auto-failover", unlocked: showsUnlockedView)
                        featureRow("waveform.path.ecg", "DNS Query Inspector, Traffic Analytics, Anti-DPI & LAN Proxy Sharing", unlocked: showsUnlockedView)
                    }
                    .padding(16)
                    .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))

                    if showsUnlockedView {
                        VStack(spacing: 12) {
                            membershipRow("Plan", storeKitManager.planDescription, valueColor: XenZTheme.textPrimary)
                            Divider().overlay(XenZTheme.cardBorder)
                            membershipRow("Status", String(localized: "Active"), valueColor: XenZTheme.emerald)
                            Divider().overlay(XenZTheme.cardBorder)
                            membershipRow(
                                "Renewal",
                                storeKitManager.renewalStatusDescription,
                                valueColor: accent
                            )
                        }
                        .padding(16)
                        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
                        .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.emerald.opacity(0.45), lineWidth: 1))

                        if !StoreKitManager.proUnlockedByDefault {
                            Button {
                                openManageSubscriptions()
                            } label: {
                                Label("Manage Subscriptions", systemImage: "creditcard")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(accent)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 12)
                                    .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
                                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(accent.opacity(0.45), lineWidth: 1))
                            }
                        }

                        Button {
                            dismiss()
                        } label: {
                            Text("Done")
                                .font(.headline)
                                .foregroundStyle(XenZTheme.onAccent)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 14)
                                .background(XenZTheme.emerald, in: RoundedRectangle(cornerRadius: 14))
                        }
                        .padding(.top, 4)
                    } else {
                        if storeKitManager.products.isEmpty {
                            VStack(spacing: 12) {
                                if storeKitManager.isLoading {
                                    ProgressView()
                                        .tint(accent)
                                        .padding(.vertical, 12)
                                    Text("Loading subscription plans…")
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                } else {
                                    Text("Subscription plans are currently unavailable from the App Store. Check your internet connection and try again.")
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                        .multilineTextAlignment(.center)
                                    Button {
                                        Task { await storeKitManager.loadProducts() }
                                    } label: {
                                        Label("Retry Loading Plans", systemImage: "arrow.clockwise")
                                            .font(.subheadline.weight(.semibold))
                                            .foregroundStyle(XenZTheme.onAccent)
                                            .padding(.horizontal, 18)
                                            .padding(.vertical, 10)
                                            .background(accent, in: Capsule())
                                    }
                                }
                            }
                            .frame(maxWidth: .infinity)
                            .padding(18)
                            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
                            .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))
                        } else {
                            VStack(spacing: 10) {
                                ForEach(storeKitManager.products) { product in
                                    Button {
                                        selectedProductID = product.id
                                    } label: {
                                        HStack {
                                            VStack(alignment: .leading, spacing: 4) {
                                                Text(product.displayName)
                                                    .font(.headline)
                                                    .foregroundStyle(XenZTheme.textPrimary)
                                                Text(product.description)
                                                    .font(.caption)
                                                    .foregroundStyle(.secondary)
                                            }
                                            Spacer()
                                            Text(product.displayPrice)
                                                .font(.headline.monospacedDigit())
                                                .foregroundStyle(accent)
                                        }
                                        .padding(16)
                                        .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 14)
                                                .stroke(
                                                    selectedProductID == product.id ? accent : XenZTheme.cardBorder,
                                                    lineWidth: selectedProductID == product.id ? 2 : 1
                                                )
                                        )
                                    }
                                    .buttonStyle(.plain)
                                }
                            }

                            Button {
                                if let chosen = storeKitManager.products.first(where: { $0.id == selectedProductID }) ?? storeKitManager.products.first {
                                    Task { await storeKitManager.purchase(chosen) }
                                }
                            } label: {
                                Group {
                                    if storeKitManager.isLoading {
                                        ProgressView().tint(XenZTheme.onAccent)
                                    } else {
                                        Text("Subscribe")
                                            .font(.headline)
                                            .foregroundStyle(XenZTheme.onAccent)
                                    }
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 14)
                                .background(accent, in: RoundedRectangle(cornerRadius: 14))
                            }
                            .disabled(storeKitManager.isLoading)
                        }

                        if let status = storeKitManager.statusMessage {
                            Text(status)
                                .font(.footnote)
                                .foregroundStyle(accent)
                                .multilineTextAlignment(.center)
                        }

                        HStack(spacing: 18) {
                            Button("Restore Purchases") {
                                Task { await storeKitManager.restorePurchases() }
                            }
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(accent)

                            if !StoreKitManager.proUnlockedByDefault {
                                Button("Manage Subscriptions") {
                                    openManageSubscriptions()
                                }
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.secondary)
                            }
                        }
                    }

                    legalFooter
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 20)
            }
            .background(XenZTheme.background.ignoresSafeArea())
            .navigationTitle(showsUnlockedView ? "XenZVPN Pro" : "Upgrade")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    private var legalFooter: some View {
        VStack(spacing: 8) {
            if !StoreKitManager.proUnlockedByDefault {
                Text("Payment is charged to your Apple Account at confirmation of purchase. Subscriptions automatically renew unless canceled at least 24 hours before the end of the current period. Manage or cancel anytime in App Store Account Settings.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 6)
            }

            HStack(spacing: 16) {
                Link("Terms of Use", destination: Self.termsOfUseURL)
                Text("•").foregroundStyle(.secondary)
                Link("Privacy Policy", destination: Self.privacyPolicyURL)
            }
            .font(.caption.weight(.medium))
            .foregroundStyle(accent)
        }
        .padding(.top, 4)
    }

    private func openManageSubscriptions() {
        Task { @MainActor in
            guard let scene = UIApplication.shared.connectedScenes
                .compactMap({ $0 as? UIWindowScene })
                .first(where: { $0.activationState == .foregroundActive })
                ?? UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first
            else {
                return
            }
            do {
                try await AppStore.showManageSubscriptions(in: scene)
                await storeKitManager.refreshEntitlements()
            } catch {
                storeKitManager.statusMessage = error.localizedDescription
            }
        }
    }

    private func featureRow(_ icon: String, _ text: LocalizedStringKey, unlocked: Bool) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(accent)
                .frame(width: 22)
            Text(text)
                .font(.subheadline)
                .foregroundStyle(XenZTheme.textPrimary.opacity(0.92))
            Spacer()
            if unlocked {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(XenZTheme.emerald)
            }
        }
    }

    private func membershipRow(_ title: LocalizedStringKey, _ value: String, valueColor: Color) -> some View {
        HStack {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(valueColor)
        }
    }
}
