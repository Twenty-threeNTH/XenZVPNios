import SwiftUI
import UniformTypeIdentifiers
import XenZCore

struct BackupFileDocument: FileDocument, Sendable {
    static var readableContentTypes: [UTType] { [.data, .json] }

    var data: Data

    init(data: Data = Data()) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        guard let content = configuration.file.regularFileContents else {
            throw CocoaError(.fileReadCorruptFile)
        }
        data = content
    }

    func fileWrapper(configuration _: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

struct BackupRestoreSheet: View {
    private static let maxBackupBytes = 20 * 1024 * 1024

    @Environment(\.dismiss) private var dismiss
    @Environment(\.xenZAccent) private var accent
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var exportPassword = ""
    @State private var confirmPassword = ""
    @State private var exportDocument: BackupFileDocument?
    @State private var showExporter = false

    @State private var pendingImportData: Data?
    @State private var importPassword = ""
    @State private var showImporter = false
    @State private var showImportPasswordAlert = false

    @State private var isWorking = false
    @State private var feedbackMessage: String?
    @State private var isError = false

    private enum Field: Hashable {
        case password
        case confirm
    }

    @State private var iCloudAvailable = false
    @FocusState private var focusedField: Field?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField(
                        String(localized: "Backup Password (min \(BackupCrypto.minimumPasswordLength) chars)"),
                        text: $exportPassword
                    )
                    .focused($focusedField, equals: .password)
                    SecureField("Confirm Password", text: $confirmPassword)
                        .focused($focusedField, equals: .confirm)
                    if !exportPassword.isEmpty && exportPassword.count < BackupCrypto.minimumPasswordLength {
                        Text("Password must be at least \(BackupCrypto.minimumPasswordLength) characters.")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.amber)
                    } else if !confirmPassword.isEmpty && exportPassword != confirmPassword {
                        Text("Passwords do not match.")
                            .font(.caption)
                            .foregroundStyle(XenZTheme.rose)
                    }
                    Button {
                        focusedField = nil
                        prepareExport()
                    } label: {
                        HStack(spacing: 8) {
                            Label("Export Encrypted Backup (.xenzbackup)", systemImage: "square.and.arrow.up")
                                .foregroundStyle(accent)
                            if isWorking {
                                Spacer()
                                ProgressView()
                                    .tint(accent)
                            }
                        }
                    }
                    .disabled(isWorking || exportPassword.count < BackupCrypto.minimumPasswordLength || exportPassword != confirmPassword)

                    if iCloudAvailable {
                        Button {
                            focusedField = nil
                            saveDirectToiCloud()
                        } label: {
                            Label("Sync Backup to iCloud Container", systemImage: "icloud.and.arrow.up")
                                .foregroundStyle(XenZTheme.emerald)
                        }
                        .disabled(isWorking || exportPassword.count < BackupCrypto.minimumPasswordLength || exportPassword != confirmPassword)
                    }
                } header: {
                    Text("Export (AES-256-GCM)")
                } footer: {
                    Text("Encrypted with 600,000 PBKDF2-HMAC-SHA256 + AES-GCM AAD (v2). Backward compatible with v1 backups. Save directly to iCloud Drive, Files, or AirDrop.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Button {
                        focusedField = nil
                        showImporter = true
                    } label: {
                        Label("Restore from Files / iCloud Drive", systemImage: "square.and.arrow.down")
                            .foregroundStyle(XenZTheme.amber)
                    }
                    .disabled(isWorking)
                } header: {
                    Text("Restore")
                } footer: {
                    Text("Restoring replaces current subscriptions, active selection, routing rules, and settings.")
                }
                .listRowBackground(XenZTheme.card)

                if let feedbackMessage {
                    Section {
                        Text(feedbackMessage)
                            .font(.footnote)
                            .foregroundStyle(isError ? XenZTheme.rose : XenZTheme.emerald)
                    }
                    .listRowBackground(XenZTheme.card)
                }
            }
            .scrollContentBackground(.hidden)
            .scrollDismissesKeyboard(.interactively)
            .background(XenZTheme.background)
            .navigationTitle("Backup & Sync")
            .navigationBarTitleDisplayMode(.inline)
            .task {
                let avail = await Task.detached(priority: .utility) {
                    FileManager.default.url(forUbiquityContainerIdentifier: nil) != nil
                }.value
                iCloudAvailable = avail
            }
            .onAppear {
                consumePendingBackupIfNeeded()
            }
            .onDisappear {
                focusedField = nil
            }
            .onChange(of: subscriptionService.pendingBackupImportData) { _ in
                consumePendingBackupIfNeeded()
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") {
                        focusedField = nil
                        dismiss()
                    }
                }
            }
            .fileExporter(
                isPresented: $showExporter,
                document: exportDocument,
                contentType: .data,
                defaultFilename: "XenZVPN-Backup.xenzbackup"
            ) { result in
                switch result {
                case .success:
                    isError = false
                    feedbackMessage = "Encrypted backup saved."
                case .failure(let error):
                    isError = true
                    feedbackMessage = error.localizedDescription
                }
            }
            .fileImporter(
                isPresented: $showImporter,
                allowedContentTypes: [.data, .json],
                allowsMultipleSelection: false
            ) { result in
                switch result {
                case .success(let urls):
                    guard let url = urls.first else { return }
                    let maxBytes = Self.maxBackupBytes
                    isWorking = true
                    isError = false
                    feedbackMessage = nil
                    Task {
                        do {
                            let data = try await Task.detached(priority: .userInitiated) { () -> Data in
                                let accessed = url.startAccessingSecurityScopedResource()
                                defer {
                                    if accessed { url.stopAccessingSecurityScopedResource() }
                                }
                                if let fileSize = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize,
                                   fileSize > maxBytes
                                {
                                    throw NSError(domain: "BackupRestoreSheet", code: 413, userInfo: [
                                        NSLocalizedDescriptionKey: "Backup file exceeds the 20 MB safety limit.",
                                    ])
                                }
                                let content = try Data(contentsOf: url)
                                guard content.count <= maxBytes else {
                                    throw NSError(domain: "BackupRestoreSheet", code: 413, userInfo: [
                                        NSLocalizedDescriptionKey: "Backup file exceeds the 20 MB safety limit.",
                                    ])
                                }
                                return content
                            }.value
                            pendingImportData = data
                            importPassword = ""
                            showImportPasswordAlert = true
                        } catch {
                            isError = true
                            feedbackMessage = error.localizedDescription
                        }
                        isWorking = false
                    }
                case .failure(let error):
                    isError = true
                    feedbackMessage = error.localizedDescription
                }
            }
            .alert("Enter Backup Password", isPresented: $showImportPasswordAlert) {
                SecureField("Password", text: $importPassword)
                Button("Restore") {
                    restorePendingBackup()
                }
                Button("Cancel", role: .cancel) {
                    pendingImportData = nil
                }
            } message: {
                Text("Decrypt this XenZVPN backup to restore your profiles and settings.")
            }
        }
    }

    private func consumePendingBackupIfNeeded() {
        guard let incoming = subscriptionService.pendingBackupImportData else { return }
        pendingImportData = incoming
        subscriptionService.pendingBackupImportData = nil
        importPassword = ""
        showImportPasswordAlert = true
    }

    private func currentStateSnapshot() -> PersistedAppState {
        PersistedAppState(
            subscriptions: subscriptionService.subscriptions,
            activeNodeID: subscriptionService.activeNodeID,
            activeSubscriptionID: subscriptionService.activeSubscriptionID,
            settings: subscriptionService.settings
        )
    }

    private func prepareExport() {
        guard !isWorking else { return }
        let snapshot = currentStateSnapshot()
        let password = exportPassword
        isWorking = true
        isError = false
        feedbackMessage = nil
        Task {
            do {
                let encrypted = try await Task.detached(priority: .userInitiated) {
                    try BackupCrypto.encrypt(state: snapshot, password: password)
                }.value
                exportDocument = BackupFileDocument(data: encrypted)
                showExporter = true
            } catch {
                isError = true
                feedbackMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    private func saveDirectToiCloud() {
        guard !isWorking else { return }
        let snapshot = currentStateSnapshot()
        let password = exportPassword
        isWorking = true
        isError = false
        feedbackMessage = nil
        Task {
            do {
                let fileName = try await Task.detached(priority: .userInitiated) { () -> String in
                    guard let root = FileManager.default.url(forUbiquityContainerIdentifier: nil) else {
                        throw NSError(domain: "BackupRestoreSheet", code: 404, userInfo: [
                            NSLocalizedDescriptionKey: "iCloud container is unavailable on this build. Use Export Backup to save directly to iCloud Drive in Files.",
                        ])
                    }
                    let dir = root.appendingPathComponent("Documents", isDirectory: true)
                    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                    let url = dir.appendingPathComponent("XenZVPN.xenzbackup")
                    let encrypted = try BackupCrypto.encrypt(state: snapshot, password: password)
                    try encrypted.write(to: url, options: [.atomic])
                    return url.lastPathComponent
                }.value
                exportPassword = ""
                confirmPassword = ""
                feedbackMessage = "Synced encrypted backup to \(fileName)."
            } catch {
                isError = true
                feedbackMessage = error.localizedDescription
            }
            isWorking = false
        }
    }

    private func restorePendingBackup() {
        guard !isWorking, let data = pendingImportData else { return }
        let password = importPassword
        isWorking = true
        isError = false
        feedbackMessage = nil
        Task {
            do {
                let restored = try await Task.detached(priority: .userInitiated) {
                    try BackupCrypto.decrypt(data: data, password: password)
                }.value
                subscriptionService.applyRestoredState(restored)
                feedbackMessage = "Backup restored successfully."
                pendingImportData = nil
                importPassword = ""
            } catch {
                isError = true
                feedbackMessage = error.localizedDescription
            }
            isWorking = false
        }
    }
}
