import AVFoundation
import SwiftUI
import UIKit

struct QRScannerSheet: View {
    @Environment(\.dismiss) private var dismiss
    let onScan: (String) -> Void

    @State private var torchEnabled = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                #if targetEnvironment(simulator)
                VStack(spacing: 12) {
                    Image(systemName: "qrcode.viewfinder")
                        .font(.system(size: 56))
                        .foregroundStyle(XenZTheme.cyan)
                    Text("Camera QR scanning requires a physical iOS device.")
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)
                }
                #else
                QRScannerRepresentable(torchEnabled: $torchEnabled) { code in
                    onScan(code)
                    dismiss()
                } onError: { message in
                    errorMessage = message
                }
                .ignoresSafeArea()

                RoundedRectangle(cornerRadius: 20)
                    .stroke(XenZTheme.cyan, lineWidth: 3)
                    .frame(width: 240, height: 240)
                #endif

                if let errorMessage {
                    VStack {
                        Spacer()
                        Text(errorMessage)
                            .font(.footnote)
                            .foregroundStyle(.white)
                            .padding(12)
                            .background(XenZTheme.rose.opacity(0.85), in: RoundedRectangle(cornerRadius: 10))
                            .padding()
                    }
                }
            }
            .navigationTitle("Scan QR Code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        torchEnabled.toggle()
                    } label: {
                        Image(systemName: torchEnabled ? "flashlight.on.fill" : "flashlight.off.fill")
                    }
                }
            }
        }
    }
}

private struct QRScannerRepresentable: UIViewControllerRepresentable {
    @Binding var torchEnabled: Bool
    let onScan: (String) -> Void
    let onError: (String) -> Void

    func makeUIViewController(context: Context) -> ScannerViewController {
        let controller = ScannerViewController()
        controller.onScan = onScan
        controller.onError = onError
        return controller
    }

    func updateUIViewController(_ uiViewController: ScannerViewController, context: Context) {
        uiViewController.setTorch(torchEnabled)
    }

    final class ScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
        var onScan: ((String) -> Void)?
        var onError: ((String) -> Void)?

        private let session = AVCaptureSession()
        private let sessionQueue = DispatchQueue(label: "com.xenzvpn.ios.qr.session", qos: .userInitiated)
        private var previewLayer: AVCaptureVideoPreviewLayer?
        private var hasDeliveredResult = false

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black

            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized:
                configureCameraSession()
            case .notDetermined:
                AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                    DispatchQueue.main.async {
                        if granted {
                            self?.configureCameraSession()
                        } else {
                            self?.onError?("Camera permission denied. Enable Camera access for XenZVPN in Settings.")
                        }
                    }
                }
            case .denied, .restricted:
                onError?("Camera access is restricted or denied. Enable it in iOS Settings to scan QR codes.")
            @unknown default:
                onError?("Camera permission unavailable.")
            }
        }

        private func configureCameraSession() {
            guard let device = AVCaptureDevice.default(for: .video) else {
                onError?("Camera unavailable on this device.")
                return
            }
            do {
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
                let input = try AVCaptureDeviceInput(device: device)
                if session.canAddInput(input) {
                    session.addInput(input)
                }
                let output = AVCaptureMetadataOutput()
                if session.canAddOutput(output) {
                    session.addOutput(output)
                    output.setMetadataObjectsDelegate(self, queue: .main)
                    output.metadataObjectTypes = [.qr]
                }
                let preview = AVCaptureVideoPreviewLayer(session: session)
                preview.frame = view.layer.bounds
                preview.videoGravity = .resizeAspectFill
                view.layer.addSublayer(preview)
                previewLayer = preview

                sessionQueue.async { [weak self] in
                    guard let self, !self.session.isRunning else { return }
                    self.session.startRunning()
                }
            } catch {
                onError?("Camera error: \(error.localizedDescription)")
            }
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            previewLayer?.frame = view.layer.bounds
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            sessionQueue.async { [weak self] in
                guard let self, self.session.isRunning else { return }
                self.session.stopRunning()
            }
        }

        func setTorch(_ enabled: Bool) {
            guard let device = AVCaptureDevice.default(for: .video),
                  device.hasTorch,
                  (try? device.lockForConfiguration()) != nil
            else {
                return
            }
            defer { device.unlockForConfiguration() }
            device.torchMode = enabled ? .on : .off
        }

        func metadataOutput(_: AVCaptureMetadataOutput, didOutput metadataObjects: [AVMetadataObject], from _: AVCaptureConnection) {
            guard !hasDeliveredResult,
                  let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
                  let value = obj.stringValue, !value.isEmpty
            else {
                return
            }
            hasDeliveredResult = true
            let haptic = UINotificationFeedbackGenerator()
            haptic.notificationOccurred(.success)
            sessionQueue.async { [weak self] in
                guard let self, self.session.isRunning else { return }
                self.session.stopRunning()
            }
            onScan?(value)
        }
    }
}
