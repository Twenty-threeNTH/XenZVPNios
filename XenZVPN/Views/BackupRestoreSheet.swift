import SwiftUI
import UniformTypeIdentifiers
import XenZCore

struct BackupFileDocument: FileDocument {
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
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var subscriptionService: SubscriptionService

    @State private var exportPassword = ""
    @State private var confirmPassword = ""
    @State private var exportDocument: BackupFileDocument?
    @State private var showExporter = false

    @State private var pendingImportData: Data?
    @State private var importPassword = ""
    @State private var showImporter = false
    @State private var showImportPasswordAlert = false

    @State private var feedbackMessage: String?
    @State private var isError = false

    private var iCloudAvailable: Bool {
        subscriptionService.iCloudBackupURL() != nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("Backup Password (min 6 chars)", text: $exportPassword)
                    SecureField("Confirm Password", text: $confirmPassword)
                    Button {
                        prepareExport()
                    } label: {
                        Label("Export Encrypted Backup (.xenzbackup)", systemImage: "square.and.arrow.up")
                            .foregroundStyle(XenZTheme.cyan)
                    }
                    .disabled(exportPassword.count < BackupCrypto.minimumPasswordLength || exportPassword != confirmPassword)

                    if iCloudAvailable {
                        Button {
                            saveDirectToiCloud()
                        } label: {
                            Label("Sync Backup to iCloud Container", systemImage: "icloud.and.arrow.up")
                                .foregroundStyle(XenZTheme.emerald)
                        }
                        .disabled(exportPassword.count < BackupCrypto.minimumPasswordLength || exportPassword != confirmPassword)
                    }
                } header: {
                    Text("Export (AES-256-GCM)")
                } footer: {
                    Text("Encrypted with PBKDF2-SHA256 (120,000 rounds) + AES-256-GCM. You can save directly to iCloud Drive, Files, or AirDrop.")
                }
                .listRowBackground(XenZTheme.card)

                Section {
                    Button {
                        showImporter = true
                    } label: {
                        Label("Restore from Files / iCloud Drive", systemImage: "square.and.arrow.down")
                            .foregroundStyle(XenZTheme.amber)
                    }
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
            .background(XenZTheme.background)
            .navigationTitle("Backup & Sync")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                if let incoming = subscriptionService.pendingBackupImportData {
                    pendingImportData = incoming
                    subscriptionService.pendingBackupImportData = nil
                    importPassword = ""
                    showImportPasswordAlert = true
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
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
                    let accessed = url.startAccessingSecurityScopedResource()
                    defer {
                        if accessed { url.stopAccessingSecurityScopedResource() }
                    }
                    do {
                        pendingImportData = try Data(contentsOf: url)
                        importPassword = ""
                        showImportPasswordAlert = true
                    } catch {
                        isError = true
                        feedbackMessage = error.localizedDescription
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

    private func prepareExport() {
        do {
            let encrypted = try subscriptionService.exportEncryptedBackup(password: exportPassword)
            exportDocument = BackupFileDocument(data: encrypted)
            showExporter = true
            isError = false
            feedbackMessage = nil
        } catch {
            isError = true
            feedbackMessage = error.localizedDescription
        }
    }

    private func saveDirectToiCloud() {
        do {
            let url = try subscriptionService.saveBackupToiCloud(password: exportPassword)
            isError = false
            feedbackMessage = "Synced encrypted backup to \(url.lastPathComponent)."
        } catch {
            isError = true
            feedbackMessage = error.localizedDescription
        }
    }

    private func restorePendingBackup() {
        guard let data = pendingImportData else { return }
        do {
            try subscriptionService.importEncryptedBackup(data: data, password: importPassword)
            isError = false
            feedbackMessage = "Backup restored successfully."
            pendingImportData = nil
        } catch {
            isError = true
            feedbackMessage = error.localizedDescription
        }
    }
}
