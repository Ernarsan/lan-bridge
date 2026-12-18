import AVFoundation
import CoreImage.CIFilterBuiltins
import SwiftUI
import UIKit

/// Renders a scannable QR code image for a `lanbridge://pair?...` URI using CoreImage.
public struct QRCodeImageView: View {
    public let payload: String
    private let context = CIContext()
    private let filter = CIFilter.qrCodeGenerator()

    public init(payload: String) {
        self.payload = payload
    }

    public var body: some View {
        let cardShape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        if let image = generateQR(from: payload) {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .padding(14)
                .background(Color(red: 244 / 255, green: 239 / 255, blue: 230 / 255))
                .overlay(
                    cardShape.stroke(SiroccoPalette.gold.opacity(0.45), lineWidth: 1.5)
                )
                .clipShape(cardShape)
                .shadow(color: SiroccoPalette.gold.opacity(0.14), radius: 14, x: 0, y: 6)
        } else {
            Text("Не удалось сформировать QR")
                .font(.footnote)
                .foregroundStyle(SiroccoPalette.textSecondary)
                .padding(24)
                .background(SiroccoPalette.bgInput)
                .clipShape(cardShape)
        }
    }

    private func generateQR(from string: String) -> UIImage? {
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let outputImage = filter.outputImage else { return nil }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}

/// Camera-based QR scanner using `AVFoundation` with vignette cutout, corner brackets,
/// animated scan line, torch toggle, and graceful simulator/permission fallback.
public struct QRScannerView: View {
    public let onScan: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var errorText: String?
    @State private var torchOn = false
    @State private var torchAvailable = false
    @State private var scanBeamUp = false

    private let cutoutSize: CGFloat = 252
    private let cutoutRadius: CGFloat = 22

    public init(onScan: @escaping (String) -> Void) {
        self.onScan = onScan
    }

    public var body: some View {
        ZStack {
            SiroccoPalette.bgChrome.ignoresSafeArea()

            if let errorText {
                fallbackView(message: errorText)
            } else {
                CameraCaptureRepresentable(
                    torchOn: torchOn,
                    onCode: { code in
                        onScan(code)
                        dismiss()
                    },
                    onFailure: { message in
                        errorText = message
                    },
                    onTorchAvailability: { available in
                        torchAvailable = available
                    }
                )
                .ignoresSafeArea()

                scannerMaskOverlay

                viewfinderOverlay
            }

            VStack {
                topBar
                Spacer()
                if errorText == nil {
                    bottomHint
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    private var topBar: some View {
        HStack {
            Button {
                SiroccoHaptics.light()
                dismiss()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "xmark")
                        .font(.system(size: 13, weight: .bold))
                    Text("Закрыть")
                        .font(.system(size: 13, weight: .semibold))
                }
                .foregroundStyle(SiroccoPalette.textPrimary)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(SiroccoPalette.bgChrome.opacity(0.86))
                .overlay(Capsule().stroke(SiroccoPalette.borderInput, lineWidth: 1))
                .clipShape(Capsule())
            }
            .buttonStyle(.plain)

            Spacer()

            Text("Сканирование QR")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(SiroccoPalette.textPrimary)
                .padding(.horizontal, 14)
                .padding(.vertical, 7)
                .background(SiroccoPalette.bgChrome.opacity(0.75))
                .clipShape(Capsule())

            Spacer()

            Button {
                SiroccoHaptics.light()
                torchOn.toggle()
            } label: {
                Image(systemName: torchOn ? "flashlight.on.fill" : "flashlight.off.fill")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(torchOn ? SiroccoPalette.textOnGold : SiroccoPalette.gold)
                    .frame(width: 38, height: 38)
                    .background(torchOn ? SiroccoPalette.gold : SiroccoPalette.bgChrome.opacity(0.86))
                    .overlay(
                        Circle().stroke(
                            torchOn ? SiroccoPalette.goldBright : SiroccoPalette.borderInput,
                            lineWidth: 1
                        )
                    )
                    .clipShape(Circle())
            }
            .buttonStyle(.plain)
            .opacity(torchAvailable && errorText == nil ? 1 : 0)
            .disabled(!torchAvailable || errorText != nil)
        }
        .padding(.horizontal, 18)
        .padding(.top, 16)
    }

    private var scannerMaskOverlay: some View {
        GeometryReader { geo in
            let rect = CGRect(
                x: (geo.size.width - cutoutSize) * 0.5,
                y: (geo.size.height - cutoutSize) * 0.5,
                width: cutoutSize,
                height: cutoutSize
            )
            Path { path in
                path.addRect(CGRect(origin: .zero, size: geo.size))
                path.addRoundedRect(
                    in: rect,
                    cornerSize: CGSize(width: cutoutRadius, height: cutoutRadius),
                    style: .continuous
                )
            }
            .fill(Color.black.opacity(0.62), style: FillStyle(eoFill: true))
        }
        .ignoresSafeArea()
        .allowsHitTesting(false)
    }

    private var viewfinderOverlay: some View {
        ZStack {
            RoundedRectangle(cornerRadius: cutoutRadius, style: .continuous)
                .stroke(SiroccoPalette.borderInput.opacity(0.75), lineWidth: 1)
                .frame(width: cutoutSize, height: cutoutSize)

            ScannerCornerBrackets(cornerRadius: cutoutRadius, legLength: 30)
                .stroke(
                    SiroccoPalette.gold,
                    style: StrokeStyle(lineWidth: 3.5, lineCap: .round, lineJoin: .round)
                )
                .frame(width: cutoutSize, height: cutoutSize)
                .shadow(color: SiroccoPalette.gold.opacity(0.35), radius: 8)

            Rectangle()
                .fill(
                    LinearGradient(
                        colors: [.clear, SiroccoPalette.goldBright, .clear],
                        startPoint: .leading,
                        endPoint: .trailing
                    )
                )
                .frame(width: cutoutSize - 28, height: 2.5)
                .shadow(color: SiroccoPalette.gold.opacity(0.65), radius: 6, x: 0, y: 0)
                .offset(y: scanBeamUp ? -(cutoutSize * 0.40) : (cutoutSize * 0.40))
                .onAppear {
                    withAnimation(.easeInOut(duration: 2.0).repeatForever(autoreverses: true)) {
                        scanBeamUp = true
                    }
                }
        }
        .allowsHitTesting(false)
    }

    private var bottomHint: some View {
        HStack(spacing: 8) {
            Image(systemName: "qrcode.viewfinder")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(SiroccoPalette.gold)
            Text("Наведите камеру на QR-код в окне LAN Bridge на ПК")
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(SiroccoPalette.textPrimary)
                .multilineTextAlignment(.center)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
        .background(SiroccoPalette.bgChrome.opacity(0.90))
        .overlay(Capsule().stroke(SiroccoPalette.borderInput, lineWidth: 1))
        .clipShape(Capsule())
        .padding(.horizontal, 20)
        .padding(.bottom, 34)
    }

    private func fallbackView(message: String) -> some View {
        VStack(spacing: 16) {
            ZStack {
                Circle()
                    .fill(SiroccoPalette.gold.opacity(0.12))
                    .frame(width: 76, height: 76)
                Image(systemName: "camera.viewfinder")
                    .font(.system(size: 34, weight: .semibold))
                    .foregroundStyle(SiroccoPalette.gold)
            }

            Text(message)
                .font(.system(size: 16, weight: .semibold))
                .multilineTextAlignment(.center)
                .foregroundStyle(SiroccoPalette.textPrimary)

            Text("Вы также можете скопировать URI сопряжения на ПК и вставить его вручную во вкладке «Устройства».")
                .font(.system(size: 13))
                .multilineTextAlignment(.center)
                .foregroundStyle(SiroccoPalette.textSecondary)

            Button("Вернуться") {
                dismiss()
            }
            .buttonStyle(SiroccoPrimaryButtonStyle())
            .padding(.top, 6)
        }
        .padding(24)
        .frame(maxWidth: 320)
        .background(SiroccoPalette.bgCardTop)
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .stroke(SiroccoPalette.borderSubtle, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
        .padding(.horizontal, 24)
    }
}

private struct ScannerCornerBrackets: Shape {
    let cornerRadius: CGFloat
    let legLength: CGFloat

    func path(in rect: CGRect) -> Path {
        var path = Path()
        let r = min(cornerRadius, min(rect.width, rect.height) * 0.25)
        let l = legLength

        // Top-Left
        path.move(to: CGPoint(x: rect.minX, y: rect.minY + l))
        path.addLine(to: CGPoint(x: rect.minX, y: rect.minY + r))
        path.addQuadCurve(
            to: CGPoint(x: rect.minX + r, y: rect.minY),
            control: CGPoint(x: rect.minX, y: rect.minY)
        )
        path.addLine(to: CGPoint(x: rect.minX + l, y: rect.minY))

        // Top-Right
        path.move(to: CGPoint(x: rect.maxX - l, y: rect.minY))
        path.addLine(to: CGPoint(x: rect.maxX - r, y: rect.minY))
        path.addQuadCurve(
            to: CGPoint(x: rect.maxX, y: rect.minY + r),
            control: CGPoint(x: rect.maxX, y: rect.minY)
        )
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.minY + l))

        // Bottom-Right
        path.move(to: CGPoint(x: rect.maxX, y: rect.maxY - l))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY - r))
        path.addQuadCurve(
            to: CGPoint(x: rect.maxX - r, y: rect.maxY),
            control: CGPoint(x: rect.maxX, y: rect.maxY)
        )
        path.addLine(to: CGPoint(x: rect.maxX - l, y: rect.maxY))

        // Bottom-Left
        path.move(to: CGPoint(x: rect.minX + l, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.minX + r, y: rect.maxY))
        path.addQuadCurve(
            to: CGPoint(x: rect.minX, y: rect.maxY - r),
            control: CGPoint(x: rect.minX, y: rect.maxY)
        )
        path.addLine(to: CGPoint(x: rect.minX, y: rect.maxY - l))

        return path
    }
}

private struct CameraCaptureRepresentable: UIViewControllerRepresentable {
    let torchOn: Bool
    let onCode: (String) -> Void
    let onFailure: (String) -> Void
    let onTorchAvailability: (Bool) -> Void

    func makeUIViewController(context: Context) -> ScannerViewController {
        let vc = ScannerViewController()
        vc.onCode = onCode
        vc.onFailure = onFailure
        vc.onTorchAvailability = onTorchAvailability
        return vc
    }

    func updateUIViewController(_ uiViewController: ScannerViewController, context: Context) {
        uiViewController.setTorch(enabled: torchOn)
    }
}

private final class ScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCode: ((String) -> Void)?
    var onFailure: ((String) -> Void)?
    var onTorchAvailability: ((Bool) -> Void)?

    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var captureDevice: AVCaptureDevice?
    private var didEmit = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configureSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    if granted {
                        self?.configureSession()
                    } else {
                        self?.onFailure?("Доступ к камере отклонён в настройках iOS.")
                    }
                }
            }
        default:
            DispatchQueue.main.async { [weak self] in
                self?.onFailure?("Нет доступа к камере. Разрешите доступ в Настройках → LAN Bridge.")
            }
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        setTorch(enabled: false)
        if session.isRunning {
            DispatchQueue.global(qos: .userInitiated).async { [session] in
                session.stopRunning()
            }
        }
    }

    func setTorch(enabled: Bool) {
        guard let device = captureDevice, device.hasTorch else { return }
        do {
            try device.lockForConfiguration()
            if enabled && device.isTorchModeSupported(.on) {
                try device.setTorchModeOn(level: AVCaptureDevice.maxAvailableTorchLevel)
            } else if device.isTorchModeSupported(.off) {
                device.torchMode = .off
            }
            device.unlockForConfiguration()
        } catch {
            // Ignore transient torch lock errors
        }
    }

    private func configureSession() {
        guard let device = AVCaptureDevice.default(for: .video) else {
            DispatchQueue.main.async { [weak self] in
                self?.onFailure?("Камера недоступна на этом устройстве.")
            }
            return
        }
        captureDevice = device
        let hasTorch = device.hasTorch
        DispatchQueue.main.async { [weak self] in
            self?.onTorchAvailability?(hasTorch)
        }

        session.automaticallyConfiguresApplicationAudioSession = false
        session.beginConfiguration()
        var committed = false
        defer {
            if !committed {
                session.commitConfiguration()
            }
        }

        do {
            let input = try AVCaptureDeviceInput(device: device)
            guard session.canAddInput(input) else {
                DispatchQueue.main.async { [weak self] in
                    self?.onFailure?("Не удалось подключить камеру.")
                }
                return
            }
            session.addInput(input)

            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else {
                DispatchQueue.main.async { [weak self] in
                    self?.onFailure?("Не удалось настроить сканер QR.")
                }
                return
            }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: .main)
            guard output.availableMetadataObjectTypes.contains(.qr) else {
                DispatchQueue.main.async { [weak self] in
                    self?.onFailure?("Сканирование QR не поддерживается камерой этого устройства.")
                }
                return
            }
            output.metadataObjectTypes = [.qr]

            session.commitConfiguration()
            committed = true

            let preview = AVCaptureVideoPreviewLayer(session: session)
            preview.videoGravity = .resizeAspectFill
            preview.frame = view.bounds
            view.layer.addSublayer(preview)
            previewLayer = preview

            DispatchQueue.global(qos: .userInitiated).async { [session] in
                session.startRunning()
            }
        } catch {
            DispatchQueue.main.async { [weak self] in
                self?.onFailure?("Ошибка камеры: \(error.localizedDescription)")
            }
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !didEmit,
              let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              obj.type == .qr,
              let value = obj.stringValue
        else {
            return
        }
        didEmit = true
        DispatchQueue.global(qos: .userInitiated).async { [session] in
            if session.isRunning {
                session.stopRunning()
            }
        }
        SiroccoHaptics.success()
        onCode?(value)
    }
}
