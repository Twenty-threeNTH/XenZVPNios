import SwiftUI
import XenZCore

@MainActor
final class SpeedTestModel: ObservableObject {
    @Published var running = false
    @Published var pingMs: Int?
    @Published var downMbps: Double = 0
    @Published var upMbps: Double = 0
    @Published var phase = "Ready"
    private var task: Task<Void, Never>?

    func start() {
        guard !running else { return }
        running = true; pingMs = nil; downMbps = 0; upMbps = 0
        task = Task { [weak self] in
            await self?.run()
            self?.running = false
        }
    }

    func cancel() { task?.cancel(); running = false; phase = "Cancelled" }

    private func session() -> URLSession {
        let c = URLSessionConfiguration.ephemeral
        c.urlCache = nil
        c.tlsMinimumSupportedProtocolVersion = .TLSv12
        c.timeoutIntervalForRequest = 20
        return URLSession(configuration: c)
    }

    private func run() async {
        let s = session()
        defer { s.finishTasksAndInvalidate() }
        phase = "Measuring latency…"
        var samples: [Double] = []
        for _ in 0..<4 {
            if Task.isCancelled { return }
            var r = URLRequest(url: URL(string: "https://speed.cloudflare.com/__down?bytes=0")!)
            r.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            let t = Date()
            if (try? await s.data(for: r)) != nil { samples.append(Date().timeIntervalSince(t) * 1000) }
        }
        if let m = samples.min() { pingMs = Int(m) }

        phase = "Testing download…"
        let t0 = Date()
        var bytes = 0
        await withTaskGroup(of: Int.self) { group in
            for _ in 0..<4 {
                group.addTask {
                    var r = URLRequest(url: URL(string: "https://speed.cloudflare.com/__down?bytes=25000000")!)
                    r.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
                    return (try? await s.data(for: r).0.count) ?? 0
                }
            }
            for await n in group {
                bytes += n
                downMbps = Double(bytes) * 8 / max(0.001, Date().timeIntervalSince(t0)) / 1_000_000
            }
        }
        if Task.isCancelled { return }

        phase = "Testing upload…"
        let payload = Data(count: 5_000_000)
        let t1 = Date()
        var sent = 0
        await withTaskGroup(of: Int.self) { group in
            for _ in 0..<3 {
                group.addTask {
                    var r = URLRequest(url: URL(string: "https://speed.cloudflare.com/__up")!)
                    r.httpMethod = "POST"
                    return ((try? await s.upload(for: r, from: payload)) != nil) ? payload.count : 0
                }
            }
            for await n in group {
                sent += n
                upMbps = Double(sent) * 8 / max(0.001, Date().timeIntervalSince(t1)) / 1_000_000
            }
        }
        phase = "Done"
    }
}

struct SpeedTestView: View {
    @StateObject private var model = SpeedTestModel()
    @EnvironmentObject private var vpnManager: VPNConnectionManager

    var body: some View {
        VStack(spacing: 22) {
            Text(vpnManager.isConnected ? "Through VPN tunnel" : "Direct connection (VPN off)")
                .font(.caption).foregroundStyle(.secondary)
            metric("Ping", model.pingMs.map { "\($0) ms" } ?? "—")
            metric("Download", String(format: "%.1f Mbps", model.downMbps))
            metric("Upload", String(format: "%.1f Mbps", model.upMbps))
            Text(model.phase).foregroundStyle(XenZTheme.amber)
            Button(model.running ? "Cancel" : "Start Test") {
                model.running ? model.cancel() : model.start()
            }
            .buttonStyle(.borderedProminent)
            .tint(XenZTheme.cyan)
            Spacer()
        }
        .padding()
        .frame(maxWidth: .infinity)
        .background(XenZTheme.background.ignoresSafeArea())
        .navigationTitle("Speed Test")
        .onDisappear { model.cancel() }
    }

    private func metric(_ title: String, _ value: String) -> some View {
        VStack(spacing: 4) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.system(.title, design: .monospaced).weight(.semibold)).foregroundStyle(.white)
        }
    }
}
