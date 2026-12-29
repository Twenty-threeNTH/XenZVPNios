import Foundation
import StoreKit

@MainActor
final class StoreKitManager: ObservableObject {
    static let productIDs = [
        "com.xenzvpn.ios.pro.monthly",
        "com.xenzvpn.ios.pro.yearly",
    ]

#if APP_STORE
    static let proUnlockedByDefault = false
#elseif PRO_UNLOCKED_BY_DEFAULT || DEBUG
    static let proUnlockedByDefault = true
#else
    static let proUnlockedByDefault = false
#endif

    @Published private(set) var products: [Product] = []
    @Published private(set) var isPro = StoreKitManager.proUnlockedByDefault
    @Published private(set) var isLoading = false
    @Published var statusMessage: String?

    var planDescription: String {
        if Self.proUnlockedByDefault {
            return "Lifetime Pro (Unlocked)"
        }
        return isPro ? "Active Subscription" : "Free"
    }

    nonisolated(unsafe) private var updatesTask: Task<Void, Never>?

    init() {
        guard !Self.proUnlockedByDefault else { return }
        updatesTask = Task {
            await listenForTransactions()
        }
        Task {
            await loadProducts()
            await refreshEntitlements()
        }
    }

    deinit {
        updatesTask?.cancel()
    }

    func loadProducts() async {
        isLoading = true
        defer { isLoading = false }
        do {
            let fetched = try await Product.products(for: Self.productIDs)
            products = fetched.sorted { $0.price < $1.price }
        } catch {
            statusMessage = "StoreKit products unavailable: \(error.localizedDescription)"
        }
    }

    func purchase(_ product: Product) async {
        isLoading = true
        statusMessage = nil
        defer { isLoading = false }

        do {
            let result = try await product.purchase()
            switch result {
            case .success(let verification):
                let transaction = try checkVerified(verification)
                await transaction.finish()
                await refreshEntitlements()
                statusMessage = "XenZVPN Pro activated."
            case .userCancelled:
                break
            case .pending:
                statusMessage = "Purchase is pending approval."
            @unknown default:
                break
            }
        } catch {
            statusMessage = "Purchase failed: \(error.localizedDescription)"
        }
    }

    func restorePurchases() async {
        isLoading = true
        statusMessage = nil
        defer { isLoading = false }
        do {
            try await AppStore.sync()
            await refreshEntitlements()
            statusMessage = isPro ? "Pro subscription restored." : "No active purchases found."
        } catch {
            statusMessage = "Restore failed: \(error.localizedDescription)"
        }
    }

    func refreshEntitlements() async {
        var hasActive = false
        for await result in Transaction.currentEntitlements {
            if case .verified(let transaction) = result,
               Self.productIDs.contains(transaction.productID),
               transaction.revocationDate == nil
            {
                hasActive = true
            }
        }
        isPro = Self.proUnlockedByDefault || hasActive
    }

    private func listenForTransactions() async {
        for await result in Transaction.updates {
            if case .verified(let transaction) = result {
                await transaction.finish()
                await refreshEntitlements()
            }
        }
    }

    private func checkVerified<T>(_ result: VerificationResult<T>) throws -> T {
        switch result {
        case .unverified:
            throw NSError(domain: "StoreKitManager", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Transaction verification failed.",
            ])
        case .verified(let safe):
            return safe
        }
    }
}
