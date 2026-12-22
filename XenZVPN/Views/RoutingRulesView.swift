import SwiftUI
import XenZCore

struct RoutingRulesView: View {
    @EnvironmentObject private var subscriptionService: SubscriptionService

    var body: some View {
        Form {
            ruleSection("Direct (Bypass VPN)", \.directRules)
            ruleSection("Proxy (Force VPN)", \.proxyRules)
            ruleSection("Block", \.blockRules)
        }
        .scrollContentBackground(.hidden)
        .background(XenZTheme.background)
        .navigationTitle("Routing Rules")
    }

    private func ruleSection(_ title: String, _ keyPath: WritableKeyPath<VPNSettings, [String]>) -> some View {
        Section {
            TextField("domain.com, 1.2.3.0/24, 8.8.8.8", text: Binding(
                get: { subscriptionService.settings[keyPath: keyPath].joined(separator: ", ") },
                set: { text in
                    let items = text.split(whereSeparator: { $0 == "," || $0 == "\n" })
                        .map { $0.trimmingCharacters(in: .whitespaces) }
                        .filter { !$0.isEmpty }
                    subscriptionService.updateSettings { $0[keyPath: keyPath] = items }
                }
            ), axis: .vertical)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .font(.subheadline.monospaced())
        } header: {
            Text(title)
        } footer: {
            Text("Domains match their subdomains; IPs and CIDR ranges are detected automatically.")
        }
        .listRowBackground(XenZTheme.card)
    }
}
