import SwiftUI

struct ConnectionsView: View {
    @EnvironmentObject private var commandClient: TunnelCommandClient
    @StateObject private var monitor = ConnectionsMonitor()
    @State private var search = ""

    private var filtered: [ConnectionRow] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return monitor.rows }
        return monitor.rows.filter {
            $0.destination.lowercased().contains(q) || $0.outbound.lowercased().contains(q) || $0.rule.lowercased().contains(q)
        }
    }

    var body: some View {
        List {
            if !commandClient.isConnected {
                Text("Connect the VPN to see live connections.")
                    .foregroundStyle(.secondary)
                    .listRowBackground(XenZTheme.card)
            } else if filtered.isEmpty {
                Text("No active connections")
                    .foregroundStyle(.secondary)
                    .listRowBackground(XenZTheme.card)
            }
            ForEach(filtered) { row in
                VStack(alignment: .leading, spacing: 4) {
                    Text(row.destination)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    HStack(spacing: 8) {
                        Text(row.network.uppercased())
                        Text(row.outbound)
                        if !row.rule.isEmpty { Text(row.rule).lineLimit(1) }
                        Spacer()
                        Text("↑\(Self.bytes(row.uplinkTotal)) ↓\(Self.bytes(row.downlinkTotal))")
                        Text(row.createdAt, style: .relative)
                    }
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                }
                .listRowBackground(XenZTheme.card)
                .swipeActions(edge: .trailing) {
                    Button(role: .destructive) {
                        monitor.close(id: row.id)
                    } label: {
                        Label("Close", systemImage: "xmark")
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .scrollContentBackground(.hidden)
        .background(XenZTheme.background)
        .navigationTitle("Connections (\(monitor.rows.count))")
        .searchable(text: $search, prompt: "Filter host, node, rule")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("Close All", role: .destructive) { monitor.closeAll() }
                    .disabled(monitor.rows.isEmpty)
            }
        }
        .onAppear { if commandClient.isConnected { monitor.start() } }
        .onChange(of: commandClient.isConnected) { connected in
            if connected { monitor.start() } else { monitor.stop() }
        }
        .onDisappear { monitor.stop() }
    }

    private static func bytes(_ value: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: value, countStyle: .binary)
    }
}
