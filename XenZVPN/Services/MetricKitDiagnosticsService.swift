import Combine
import Foundation
@preconcurrency import MetricKit

fileprivate struct MetricKitPayloadSummary: Sendable {
    let key: String
    let memoryExceptionCount: Int
    let timeStampEnd: Date
}

private final class MetricKitSubscriberShim: NSObject, MXMetricManagerSubscriber, @unchecked Sendable {
    private let onDiagnosticsReceived: @Sendable ([MetricKitPayloadSummary]) -> Void

    init(onDiagnosticsReceived: @escaping @Sendable ([MetricKitPayloadSummary]) -> Void) {
        self.onDiagnosticsReceived = onDiagnosticsReceived
        super.init()
    }

    @objc nonisolated func didReceive(_ payloads: [MXMetricPayload]) {}

    @objc nonisolated func didReceive(_ payloads: [MXDiagnosticPayload]) {
        let summaries = MetricKitDiagnosticsService.summarize(payloads)
        guard !summaries.isEmpty else { return }
        onDiagnosticsReceived(summaries)
    }
}

@MainActor
final class MetricKitDiagnosticsService: ObservableObject {
    static let shared = MetricKitDiagnosticsService()

    @Published private(set) var pastDiagnosticCount: Int = 0
    @Published private(set) var memoryExceptionCount: Int = 0
    @Published private(set) var lastMemoryExceptionDate: Date?
    @Published private(set) var isSubscribed: Bool = false

    private var subscriber: MetricKitSubscriberShim?
    private var seenPayloadKeys: Set<String> = []
    private var memoryExceptionsByKey: [String: (count: Int, endDate: Date)] = [:]

    private init() {}

    func start() {
        guard !isSubscribed else {
            refreshCounts()
            return
        }
        let shim = MetricKitSubscriberShim { [weak self] summaries in
            Task { @MainActor [weak self] in
                self?.merge(summaries)
            }
        }
        subscriber = shim
        MXMetricManager.shared.add(shim)
        isSubscribed = true
        refreshCounts()
    }

    func refreshCounts() {
        let summaries = Self.summarize(MXMetricManager.shared.pastDiagnosticPayloads)
        merge(summaries)
    }

    private func merge(_ summaries: [MetricKitPayloadSummary]) {
        for summary in summaries {
            seenPayloadKeys.insert(summary.key)
            if summary.memoryExceptionCount > 0 {
                let existing = memoryExceptionsByKey[summary.key]
                let mergedCount = max(existing?.count ?? 0, summary.memoryExceptionCount)
                let mergedDate = existing.map { max($0.endDate, summary.timeStampEnd) } ?? summary.timeStampEnd
                memoryExceptionsByKey[summary.key] = (count: mergedCount, endDate: mergedDate)
            }
        }

        let nextPastCount = seenPayloadKeys.count
        if pastDiagnosticCount != nextPastCount {
            pastDiagnosticCount = nextPastCount
        }

        let nextMemoryCount = memoryExceptionsByKey.values.reduce(0) { $0 + $1.count }
        if memoryExceptionCount != nextMemoryCount {
            memoryExceptionCount = nextMemoryCount
        }

        let nextLastDate = memoryExceptionsByKey.values.map(\.endDate).max()
        if lastMemoryExceptionDate != nextLastDate {
            lastMemoryExceptionDate = nextLastDate
        }
    }

    nonisolated fileprivate static func summarize(_ payloads: [MXDiagnosticPayload]) -> [MetricKitPayloadSummary] {
        guard !payloads.isEmpty else { return [] }
        return payloads.map { payload in
            let appVersion = payload.crashDiagnostics?.first?.applicationVersion
                ?? payload.hangDiagnostics?.first?.applicationVersion
                ?? payload.cpuExceptionDiagnostics?.first?.applicationVersion
                ?? payload.diskWriteExceptionDiagnostics?.first?.applicationVersion
                ?? ""
            let key = "\(payload.timeStampBegin.timeIntervalSince1970)-\(payload.timeStampEnd.timeIntervalSince1970)-\(appVersion)"
            var memoryCount = 0
            // Gate iOS 27+ MemoryExceptionDiagnostic via Objective-C selector reflection so this
            // compiles cleanly on Xcode 16, Xcode 26, and Xcode 27 without hard SDK symbol coupling.
            if #available(iOS 27.0, *) {
                let selector = NSSelectorFromString("memoryExceptionDiagnostics")
                if payload.responds(to: selector),
                   let diagnostics = payload.perform(selector)?.takeUnretainedValue() as? [Any]
                {
                    memoryCount = diagnostics.count
                }
            }
            return MetricKitPayloadSummary(
                key: key,
                memoryExceptionCount: memoryCount,
                timeStampEnd: payload.timeStampEnd
            )
        }
    }
}
