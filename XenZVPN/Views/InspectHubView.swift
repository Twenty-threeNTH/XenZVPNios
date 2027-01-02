import SwiftUI
import XenZCore

private enum InspectSection: String, CaseIterable, Identifiable {
    case connections
    case dns
    case logs

    var id: String { rawValue }

    var title: LocalizedStringKey {
        switch self {
        case .connections: return "Connections"
        case .dns: return "DNS"
        case .logs: return "Logs"
        }
    }

    var systemImage: String {
        switch self {
        case .connections: return "network"
        case .dns: return "magnifyingglass.circle"
        case .logs: return "terminal"
        }
    }
}

struct InspectHubView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.xenZAccent) private var accent
    @Environment(\.xenZIsAMOLED) private var isAMOLED
    @EnvironmentObject private var commandClient: TunnelCommandClient

    @Namespace private var segmentNamespace
    @State private var selectedSection: InspectSection = .connections
    @State private var connectionsSearchText = ""

    var body: some View {
        let _ = isAMOLED
        VStack(spacing: 0) {
            InspectSegmentBar(
                selectedSection: $selectedSection,
                connectionsStore: commandClient.connectionsStore,
                namespace: segmentNamespace,
                accent: accent,
                reduceMotion: reduceMotion
            )
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 8)
            .background(XenZTheme.background)
            .overlay(alignment: .bottom) {
                Rectangle()
                    .fill(XenZTheme.cardBorder.opacity(isAMOLED ? 0.85 : 0.45))
                    .frame(height: 0.5)
            }

            Group {
                switch selectedSection {
                case .connections:
                    NavigationStack {
                        ConnectionsContentView(searchText: $connectionsSearchText)
                            .background(XenZTheme.background)
                            .navigationTitle("Connections")
                            .navigationBarTitleDisplayMode(.inline)
                            .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
                            .toolbarBackground(.visible, for: .navigationBar)
                            .searchable(text: $connectionsSearchText, prompt: "Filter host, outbound, or rule")
                            .toolbar {
                                ToolbarItem(placement: .primaryAction) {
                                    InspectCloseAllButton(
                                        commandClient: commandClient,
                                        connectionsStore: commandClient.connectionsStore
                                    )
                                }
                            }
                    }
                case .dns:
                    NavigationStack {
                        DNSInspectorView()
                            .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
                            .toolbarBackground(.visible, for: .navigationBar)
                    }
                case .logs:
                    NavigationStack {
                        LogsView(embedded: true)
                            .toolbarBackground(XenZTheme.background.opacity(0.94), for: .navigationBar)
                            .toolbarBackground(.visible, for: .navigationBar)
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(XenZTheme.background.ignoresSafeArea())
    }
}

private struct InspectSegmentBar: View {
    @Binding var selectedSection: InspectSection
    @ObservedObject var connectionsStore: TunnelConnectionsStore
    let namespace: Namespace.ID
    let accent: Color
    let reduceMotion: Bool

    var body: some View {
        HStack(spacing: 4) {
            ForEach(InspectSection.allCases) { section in
                let isSelected = selectedSection == section
                Button {
                    guard selectedSection != section else { return }
                    HapticsManager.selection()
                    XenZTheme.withMotion(XenZTheme.springInteractive, reduceMotion: reduceMotion) {
                        selectedSection = section
                    }
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: section.systemImage)
                            .font(.caption.weight(.semibold))
                        Text(section.title)
                            .font(.caption.weight(.semibold))
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                        if section == .connections && connectionsStore.displayedConnectionCount > 0 {
                            Text("\(connectionsStore.displayedConnectionCount)")
                                .font(.system(size: 10, weight: .bold).monospacedDigit())
                                .monospacedDigit()
                                .foregroundStyle(isSelected ? accent : XenZTheme.textSecondary)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1.5)
                                .background(
                                    (isSelected ? XenZTheme.onAccent.opacity(0.9) : XenZTheme.surfaceInset),
                                    in: Capsule()
                                )
                        }
                    }
                    .foregroundStyle(isSelected ? XenZTheme.onAccent : XenZTheme.textSecondary)
                    .frame(maxWidth: .infinity, minHeight: 38)
                    .contentShape(Capsule())
                    .background {
                        if isSelected {
                            Capsule()
                                .fill(accent)
                                .matchedGeometryEffect(id: "inspect_active_segment", in: namespace)
                        }
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(section.title)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(4)
        .background(XenZTheme.surfaceInset, in: Capsule())
        .overlay(Capsule().stroke(XenZTheme.cardBorder, lineWidth: 0.85))
    }
}

private struct InspectCloseAllButton: View {
    let commandClient: TunnelCommandClient
    @ObservedObject var connectionsStore: TunnelConnectionsStore

    var body: some View {
        Button(role: .destructive) {
            HapticsManager.selection()
            commandClient.closeAllConnections()
        } label: {
            Image(systemName: "xmark.circle")
        }
        .disabled(connectionsStore.displayedConnectionCount == 0)
        .accessibilityLabel(String(localized: "Close All Connections"))
    }
}
