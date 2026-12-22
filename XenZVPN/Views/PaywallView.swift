import StoreKit
import SwiftUI

struct PaywallView: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var storeKitManager: StoreKitManager

    @State private var selectedProductID: String = "com.xenzvpn.ios.pro.yearly"

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 22) {
                    VStack(spacing: 10) {
                        Image(systemName: "crown.fill")
                            .font(.system(size: 52))
                            .foregroundStyle(XenZTheme.amber)
                            .shadow(color: XenZTheme.amber.opacity(0.45), radius: 12)
                        Text("XenZVPN Pro")
                            .font(.largeTitle.weight(.bold))
                            .foregroundStyle(.white)
                        Text("StoreKit 2 subscription scaffolding using local placeholder product IDs. All core VPN features remain unlocked during testing.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal)
                    }
                    .padding(.top, 12)

                    VStack(alignment: .leading, spacing: 12) {
                        featureRow("bolt.fill", "Unlimited subscription profiles & auto-refresh")
                        featureRow("shield.checkered", "VLESS Reality, VMess, Trojan, SS, HY2 & WireGuard")
                        featureRow("speedometer", "Concurrent latency testing & automatic failover")
                        featureRow("terminal.fill", "Live packet-tunnel diagnostics & log streaming")
                    }
                    .padding(16)
                    .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 16))
                    .overlay(RoundedRectangle(cornerRadius: 16).stroke(XenZTheme.cardBorder, lineWidth: 1))

                    if storeKitManager.products.isEmpty {
                        VStack(spacing: 10) {
                            planPlaceholderCard(
                                title: "Pro Yearly",
                                price: "$39.99 / year",
                                badge: "SAVE 33%",
                                id: "com.xenzvpn.ios.pro.yearly"
                            )
                            planPlaceholderCard(
                                title: "Pro Monthly",
                                price: "$4.99 / month",
                                badge: nil,
                                id: "com.xenzvpn.ios.pro.monthly"
                            )
                            Text("To test purchases, open XenZVPN in Xcode with Products.storekit attached to the run scheme, or replace product IDs with your App Store Connect IDs.")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                                .padding(.top, 4)
                        }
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
                                                .foregroundStyle(.white)
                                            Text(product.description)
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        Text(product.displayPrice)
                                            .font(.headline.monospacedDigit())
                                            .foregroundStyle(XenZTheme.cyan)
                                    }
                                    .padding(16)
                                    .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 14)
                                            .stroke(
                                                selectedProductID == product.id ? XenZTheme.cyan : XenZTheme.cardBorder,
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
                                    ProgressView().tint(.black)
                                } else {
                                    Text("Subscribe")
                                        .font(.headline)
                                        .foregroundStyle(.black)
                                }
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                            .background(XenZTheme.cyan, in: RoundedRectangle(cornerRadius: 14))
                        }
                        .disabled(storeKitManager.isLoading)
                    }

                    if let status = storeKitManager.statusMessage {
                        Text(status)
                            .font(.footnote)
                            .foregroundStyle(XenZTheme.cyan)
                            .multilineTextAlignment(.center)
                    }

                    Button("Restore Purchases") {
                        Task { await storeKitManager.restorePurchases() }
                    }
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(.bottom, 16)
                }
                .padding(.horizontal, 16)
            }
            .background(XenZTheme.background.ignoresSafeArea())
            .navigationTitle("Upgrade")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    private func featureRow(_ icon: String, _ text: String) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .foregroundStyle(XenZTheme.cyan)
                .frame(width: 22)
            Text(text)
                .font(.subheadline)
                .foregroundStyle(.white.opacity(0.92))
            Spacer()
        }
    }

    private func planPlaceholderCard(title: String, price: String, badge: String?, id: String) -> some View {
        Button {
            selectedProductID = id
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(title)
                            .font(.headline)
                            .foregroundStyle(.white)
                        if let badge {
                            Text(badge)
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(.black)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(XenZTheme.amber, in: Capsule())
                        }
                    }
                    Text(id)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text(price)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(XenZTheme.cyan)
            }
            .padding(16)
            .background(XenZTheme.card, in: RoundedRectangle(cornerRadius: 14))
            .overlay(
                RoundedRectangle(cornerRadius: 14)
                    .stroke(selectedProductID == id ? XenZTheme.cyan : XenZTheme.cardBorder, lineWidth: selectedProductID == id ? 2 : 1)
            )
        }
        .buttonStyle(.plain)
    }
}
