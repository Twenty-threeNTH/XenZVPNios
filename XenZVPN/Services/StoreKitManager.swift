import Foundation
import Security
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

    private struct CachedEntitlement: Codable, Sendable {
        let productID: String
        let expirationDate: Date?
        let verifiedAt: Date
    }

    private static let cacheService = "com.xenzvpn.ios.storekit"
    private static let cacheAccount = "pro_entitlement_cache_v1"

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
    nonisolated(unsafe) private var startupTask: Task<Void, Never>?
    private var loadingCount = 0
    private var isTransactionInFlight = false

    init() {
        guard !Self.proUnlockedByDefault else { return }
        if let cached = Self.loadCachedEntitlement(),
           cached.expirationDate.map({ $0 > Date() }) ?? true
        {
            isPro = true
        }
        updatesTask = Task { [weak self] in
            guard let self else { return }
            await self.listenForTransactions()
        }
        startupTask = Task { [weak self] in
            guard let self else { return }
            await self.loadProducts()
            await self.refreshEntitlements()
        }
    }

    deinit {
        updatesTask?.cancel()
        startupTask?.cancel()
    }

    private func beginLoading() {
        loadingCount += 1
        isLoading = true
    }

    private func endLoading() {
        loadingCount = max(0, loadingCount - 1)
        isLoading = loadingCount > 0
    }

    func loadProducts() async {
        beginLoading()
        defer { endLoading() }
        do {
            let fetched = try await Product.products(for: Self.productIDs)
            products = fetched.sorted { $0.price < $1.price }
        } catch {
            statusMessage = "StoreKit products unavailable: \(error.localizedDescription)"
        }
    }

    func purchase(_ product: Product) async {
        guard !isTransactionInFlight else { return }
        isTransactionInFlight = true
        beginLoading()
        statusMessage = nil
        defer {
            isTransactionInFlight = false
            endLoading()
        }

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
        guard !isTransactionInFlight else { return }
        isTransactionInFlight = true
        beginLoading()
        statusMessage = nil
        defer {
            isTransactionInFlight = false
            endLoading()
        }
        do {
            try await AppStore.sync()
            await refreshEntitlements()
            statusMessage = isPro ? "Pro subscription restored." : "No active purchases found."
        } catch {
            statusMessage = "Restore failed: \(error.localizedDescription)"
        }
    }

    func refreshEntitlements() async {
        var activeEntry: CachedEntitlement?
        let now = Date()
        for await result in Transaction.currentEntitlements {
            if case .verified(let transaction) = result,
               Self.productIDs.contains(transaction.productID),
               transaction.revocationDate == nil
            {
                let candidate = CachedEntitlement(
                    productID: transaction.productID,
                    expirationDate: transaction.expirationDate,
                    verifiedAt: now
                )
                if let current = activeEntry {
                    let curExp = current.expirationDate ?? .distantFuture
                    let newExp = candidate.expirationDate ?? .distantFuture
                    if newExp > curExp {
                        activeEntry = candidate
                    }
                } else {
                    activeEntry = candidate
                }
            }
        }
        if let activeEntry {
            Self.saveCachedEntitlement(activeEntry)
            isPro = true
        } else {
            Self.clearCachedEntitlement()
            isPro = Self.proUnlockedByDefault
        }
    }

    private func listenForTransactions() async {
        for await result in Transaction.updates {
            if Task.isCancelled { break }
            if case .verified(let transaction) = result {
                await transaction.finish()
                if Self.productIDs.contains(transaction.productID) {
                    await refreshEntitlements()
                }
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

    // MARK: - Keychain Offline Entitlement Cache

    private static func loadCachedEntitlement() -> CachedEntitlement? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: cacheService,
            kSecAttrAccount as String: cacheAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data
        else {
            return nil
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let cached = try? decoder.decode(CachedEntitlement.self, from: data),
              productIDs.contains(cached.productID)
        else {
            return nil
        }
        return cached
    }

    private static func saveCachedEntitlement(_ entry: CachedEntitlement) {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(entry) else { return }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: cacheService,
            kSecAttrAccount as String: cacheAccount,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            SecItemAdd(addQuery as CFDictionary, nil)
        }
    }

    private static func clearCachedEntitlement() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: cacheService,
            kSecAttrAccount as String: cacheAccount,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
