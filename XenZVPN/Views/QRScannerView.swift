@preconcurrency import AVFoundation
import CoreImage
import ImageIO
@preconcurrency import PhotosUI
import SwiftUI
import UIKit

struct QRScannerSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.xenZAccent) private var accent
    let onScan: (String) -> Void

    @State private var torchEnabled = false
    @State private var errorMessage: String?
    @State private var selectedPhotoItem: PhotosPickerItem?
    @State private var isDecodingPhoto = false
    @State private var scanResetToken = 0
    @State private var didDeliverScan = false

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                #if targetEnvironment(simulator)
                VStack(spacing: 12) {
                    Image(systemName: "qrcode.viewfinder")
                        .font(.system(size: 56))
                        .foregroundStyle(accent)
                    Text("Camera QR scanning requires a physical iOS device.\nTap the photo icon above to import a QR code from your library.")
                        .foregroundStyle(.white.opacity(0.78))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)
                }
                #else
                QRScannerRepresentable(
                    torchEnabled: $torchEnabled,
                    isPaused: isDecodingPhoto || didDeliverScan || scenePhase != .active,
                    resetToken: scanResetToken
                ) { code in
                    guard !isDecodingPhoto, !didDeliverScan else { return }
                    didDeliverScan = true
                    onScan(code)
                    dismiss()
                } onError: { message in
                    errorMessage = message
                }
                .ignoresSafeArea()

                RoundedRectangle(cornerRadius: 20)
                    .stroke(accent, lineWidth: 3)
                    .frame(width: 240, height: 240)
                #endif

                if isDecodingPhoto {
                    VStack(spacing: 10) {
                        ProgressView()
                            .tint(accent)
                            .scaleEffect(1.2)
                        Text("Scanning photo…")
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(.white)
                    }
                    .padding(18)
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14))
                }

                if let errorMessage {
                    VStack {
                        Spacer()
                        HStack(spacing: 10) {
                            Text(errorMessage)
                                .font(.footnote)
                                .foregroundStyle(.white)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Button("Retry") {
                                self.errorMessage = nil
                                scanResetToken &+= 1
                            }
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(Color.white.opacity(0.2), in: Capsule())
                        }
                        .padding(12)
                        .background(XenZTheme.rose.opacity(0.9), in: RoundedRectangle(cornerRadius: 10))
                        .padding()
                    }
                }
            }
            .navigationTitle("Scan QR Code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarColorScheme(.dark, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItemGroup(placement: .primaryAction) {
                    PhotosPicker(selection: $selectedPhotoItem, matching: .images) {
                        Image(systemName: "photo.on.rectangle")
                    }
                    .disabled(isDecodingPhoto)
                    .accessibilityLabel("Import QR from Photos")

                    #if !targetEnvironment(simulator)
                    Button {
                        torchEnabled.toggle()
                    } label: {
                        Image(systemName: torchEnabled ? "flashlight.on.fill" : "flashlight.off.fill")
                    }
                    .accessibilityLabel(torchEnabled ? "Turn Off Flashlight" : "Turn On Flashlight")
                    #endif
                }
            }
            .onChange(of: selectedPhotoItem) { newItem in
                guard let newItem else { return }
                selectedPhotoItem = nil
                decodeSelectedPhoto(newItem)
            }
        }
    }

    @MainActor
    private func decodeSelectedPhoto(_ item: PhotosPickerItem) {
        isDecodingPhoto = true
        errorMessage = nil
        Task {
            let imageData = try? await item.loadTransferable(type: Data.self)
            let decoded: String?
            if let imageData, !imageData.isEmpty {
                decoded = await Task.detached(priority: .userInitiated) {
                    Self.decodeQRCode(from: imageData)
                }.value
            } else {
                decoded = nil
            }
            isDecodingPhoto = false
            if let code = decoded, !code.isEmpty {
                guard !didDeliverScan else { return }
                didDeliverScan = true
                let haptic = UINotificationFeedbackGenerator()
                haptic.notificationOccurred(.success)
                onScan(code)
                dismiss()
            } else {
                errorMessage = "No QR code found in the selected photo."
                scanResetToken &+= 1
            }
        }
    }

    private nonisolated static func decodeQRCode(from data: Data) -> String? {
        let maxPixelSize = 2048
        let thumbnailOptions: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: false,
            kCGImageSourceThumbnailMaxPixelSize: maxPixelSize,
        ]
        let ciImage: CIImage?
        if let source = CGImageSourceCreateWithData(data as CFData, nil),
           let cgImage = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbnailOptions as CFDictionary)
        {
            ciImage = CIImage(cgImage: cgImage)
        } else {
            ciImage = CIImage(data: data, options: [.applyOrientationProperty: true])
                ?? UIImage(data: data).flatMap({ CIImage(image: $0) })
        }
        guard let ciImage else {
            return nil
        }
        let detector = CIDetector(
            ofType: CIDetectorTypeQRCode,
            context: nil,
            options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
        )
        let features = detector?.features(in: ciImage) ?? []
        for case let qrFeature as CIQRCodeFeature in features {
            if let message = qrFeature.messageString?.trimmingCharacters(in: .whitespacesAndNewlines),
               !message.isEmpty
            {
                return message
            }
        }
        return nil
    }
}

/// Manages `AVCaptureSession` lifecycle and mutable state exclusively on the serial `sessionQueue`.
private final class QRCaptureSessionController: @unchecked Sendable {
    let session = AVCaptureSession()
    let sessionQueue = DispatchQueue(label: "com.xenzvpn.ios.qr.session", qos: .userInitiated)
    private var isConfigured = false
    private var shouldRun = false
    private var lastTorchEnabled: Bool?

    func configureAndPrepare(
        delegate: QRScannerViewController,
        onReady: @escaping @Sendable () -> Void,
        onError: @escaping @Sendable (String) -> Void
    ) {
        sessionQueue.async { [weak self, weak delegate] in
            guard let self else { return }
            self.shouldRun = true

            if !self.isConfigured {
                guard let device = AVCaptureDevice.default(for: .video) else {
                    onError("Camera unavailable on this device.")
                    return
                }
                if (device.isFocusModeSupported(.continuousAutoFocus) || device.isExposureModeSupported(.continuousAutoExposure)),
                   (try? device.lockForConfiguration()) != nil
                {
                    defer { device.unlockForConfiguration() }
                    if device.isFocusModeSupported(.continuousAutoFocus) {
                        device.focusMode = .continuousAutoFocus
                    }
                    if device.isExposureModeSupported(.continuousAutoExposure) {
                        device.exposureMode = .continuousAutoExposure
                    }
                }

                self.session.beginConfiguration()
                var failureMessage: String?
                do {
                    let input = try AVCaptureDeviceInput(device: device)
                    if self.session.canAddInput(input) {
                        self.session.addInput(input)
                    } else {
                        failureMessage = "Unable to add camera input."
                    }

                    if failureMessage == nil {
                        let output = AVCaptureMetadataOutput()
                        if self.session.canAddOutput(output) {
                            self.session.addOutput(output)
                            if let delegate {
                                output.setMetadataObjectsDelegate(delegate, queue: .main)
                            }
                            if output.availableMetadataObjectTypes.contains(.qr) {
                                output.metadataObjectTypes = [.qr]
                            } else {
                                failureMessage = "QR code scanning is not supported on this camera."
                            }
                        } else {
                            failureMessage = "Unable to add QR metadata output."
                        }
                    }
                } catch {
                    failureMessage = "Camera error: \(error.localizedDescription)"
                }
                self.session.commitConfiguration()

                if let failureMessage {
                    onError(failureMessage)
                    return
                }
                self.isConfigured = true
            }

            onReady()
        }
    }

    func startRunning() {
        sessionQueue.async { [weak self] in
            guard let self, self.isConfigured, self.shouldRun, !self.session.isRunning else { return }
            self.session.startRunning()
        }
    }

    func resumeRunning() {
        sessionQueue.async { [weak self] in
            guard let self, self.isConfigured else { return }
            self.shouldRun = true
            if !self.session.isRunning {
                self.session.startRunning()
            }
        }
    }

    func stopRunning() {
        sessionQueue.async {
            self.shouldRun = false
            self.lastTorchEnabled = false
            if self.session.isRunning {
                self.session.stopRunning()
            }
        }
    }

    func setTorch(_ enabled: Bool) {
        sessionQueue.async { [weak self] in
            guard let self, self.lastTorchEnabled != enabled else { return }
            guard let device = AVCaptureDevice.default(for: .video),
                  device.hasTorch
            else {
                self.lastTorchEnabled = enabled
                return
            }
            let targetMode: AVCaptureDevice.TorchMode = enabled ? .on : .off
            guard device.torchMode != targetMode else {
                self.lastTorchEnabled = enabled
                return
            }
            guard (try? device.lockForConfiguration()) != nil else { return }
            defer { device.unlockForConfiguration() }
            device.torchMode = targetMode
            self.lastTorchEnabled = enabled
        }
    }
}

private final class QRScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onScan: ((String) -> Void)?
    var onError: ((String) -> Void)?
    var lastAppliedResetToken = 0
    var lastAppliedTorchEnabled = false
    var isPaused = false

    private let sessionController = QRCaptureSessionController()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var hasDeliveredResult = false
    private var isViewVisible = false
    private var lastDetectedValue: String?
    private var lastDetectedTime: Date = .distantPast
    private let duplicateDebounceInterval: TimeInterval = 1.5

    deinit {
        sessionController.stopRunning()
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        isViewVisible = true
        if !isPaused {
            requestPermissionAndConfigure()
        }
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        isViewVisible = true
        hasDeliveredResult = false
        if previewLayer != nil && !isPaused {
            sessionController.resumeRunning()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.layer.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        isViewVisible = false
        sessionController.stopRunning()
    }

    func setTorch(_ enabled: Bool) {
        guard lastAppliedTorchEnabled != enabled else { return }
        lastAppliedTorchEnabled = enabled
        sessionController.setTorch(enabled)
    }

    func setPaused(_ paused: Bool) {
        guard isPaused != paused else { return }
        isPaused = paused
        if paused {
            sessionController.stopRunning()
        } else if isViewVisible {
            if previewLayer != nil {
                if !hasDeliveredResult {
                    sessionController.resumeRunning()
                }
            } else {
                requestPermissionAndConfigure()
            }
        }
    }

    func resetAndResumeScanning() {
        hasDeliveredResult = false
        lastDetectedValue = nil
        lastDetectedTime = .distantPast
        if isPaused { return }
        if previewLayer != nil {
            sessionController.resumeRunning()
        } else {
            requestPermissionAndConfigure()
        }
    }

    private func requestPermissionAndConfigure() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configureCameraSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if granted {
                        if !self.isPaused && self.isViewVisible {
                            self.configureCameraSession()
                        }
                    } else {
                        self.hasDeliveredResult = false
                        self.onError?("Camera permission denied. Enable Camera access for XenZVPN in Settings.")
                    }
                }
            }
        case .denied, .restricted:
            hasDeliveredResult = false
            onError?("Camera access is restricted or denied. Enable it in iOS Settings to scan QR codes.")
        @unknown default:
            hasDeliveredResult = false
            onError?("Camera permission unavailable.")
        }
    }

    private func configureCameraSession() {
        sessionController.configureAndPrepare(
            delegate: self,
            onReady: { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self, self.isViewVisible, !self.isPaused else { return }
                    if self.previewLayer == nil {
                        let preview = AVCaptureVideoPreviewLayer(session: self.sessionController.session)
                        preview.frame = self.view.layer.bounds
                        preview.videoGravity = .resizeAspectFill
                        self.view.layer.insertSublayer(preview, at: 0)
                        self.previewLayer = preview
                    } else {
                        self.previewLayer?.frame = self.view.layer.bounds
                    }
                    self.sessionController.startRunning()
                }
            },
            onError: { [weak self] message in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.hasDeliveredResult = false
                    self.onError?(message)
                }
            }
        )
    }

    nonisolated func metadataOutput(
        _: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from _: AVCaptureConnection
    ) {
        let value = metadataObjects
            .compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first { !$0.isEmpty }
        guard let value else { return }
        Task { @MainActor [weak self] in
            self?.handleDetectedValue(value)
        }
    }

    private func handleDetectedValue(_ value: String) {
        guard !isPaused else { return }
        let now = Date()
        if value == lastDetectedValue && now.timeIntervalSince(lastDetectedTime) < duplicateDebounceInterval {
            return
        }
        guard !hasDeliveredResult else { return }
        hasDeliveredResult = true
        lastDetectedValue = value
        lastDetectedTime = now

        let haptic = UINotificationFeedbackGenerator()
        haptic.notificationOccurred(.success)
        sessionController.stopRunning()
        onScan?(value)
    }
}

private struct QRScannerRepresentable: UIViewControllerRepresentable {
    @Binding var torchEnabled: Bool
    let isPaused: Bool
    let resetToken: Int
    let onScan: (String) -> Void
    let onError: (String) -> Void

    func makeUIViewController(context: Context) -> QRScannerViewController {
        let controller = QRScannerViewController()
        controller.onScan = onScan
        controller.onError = onError
        controller.isPaused = isPaused
        controller.lastAppliedTorchEnabled = torchEnabled
        controller.lastAppliedResetToken = resetToken
        return controller
    }

    func updateUIViewController(_ uiViewController: QRScannerViewController, context: Context) {
        uiViewController.onScan = onScan
        uiViewController.onError = onError
        uiViewController.setPaused(isPaused)
        uiViewController.setTorch(torchEnabled)
        if uiViewController.lastAppliedResetToken != resetToken {
            uiViewController.lastAppliedResetToken = resetToken
            uiViewController.resetAndResumeScanning()
        }
    }
}
