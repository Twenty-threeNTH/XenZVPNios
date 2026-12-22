import SwiftUI
import XenZCore

struct NodeEditSheet: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService
    @State var node: VPNNode
    @State private var portText = ""
    @State private var secret = ""

    private var usesUUID: Bool { node.protocol == .vless || node.protocol == .vmess }
    private var hasSecret: Bool { node.protocol != .wireguard }

    var body: some View {
        NavigationStack {
            Form {
                Section("Node") {
                    TextField("Name", text: $node.name)
                    TextField("Server", text: $node.server)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    TextField("Port", text: $portText).keyboardType(.numberPad)
                }
                if hasSecret {
                    Section(usesUUID ? "UUID" : "Password") {
                        TextField(usesUUID ? "UUID" : "Password", text: $secret)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                            .font(.footnote.monospaced())
                    }
                }
            }
            .navigationTitle("Edit Node")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        guard let port = Int(portText), (1...65535).contains(port),
                              !node.server.trimmingCharacters(in: .whitespaces).isEmpty else {
                            subscriptionService.showToast("Invalid server or port")
                            return
                        }
                        node.port = port
                        node.latencyMs = nil
                        if usesUUID { node.uuid = secret } else if hasSecret { node.password = secret }
                        subscriptionService.updateNode(node)
                        dismiss()
                    }
                }
            }
            .onAppear {
                portText = String(node.port)
                secret = (usesUUID ? node.uuid : node.password) ?? ""
            }
        }
    }
}
