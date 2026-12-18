import AVFoundation
import Combine
import Foundation
import UIKit

/// Keeps LAN Bridge alive in iOS memory across app switching and screen lock
/// by playing a zero-amplitude PCM loop mixed non-intrusively with other audio.
@MainActor
public final class BackgroundKeepAlive: NSObject, ObservableObject {
    @Published public private(set) var isActive: Bool = false
    @Published public private(set) var lastError: String?

    private var isEnabled: Bool = false
    private var player: AVAudioPlayer?
    private var observersInstalled: Bool = false

    public override init() {
        super.init()
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
    }

    /// Generates an uncompressed 16-bit mono PCM WAV filled with zeros.
    nonisolated public static func makeSilentWavData(durationSeconds: Int = 1, sampleRate: UInt32 = 8000) -> Data {
        let secs = UInt32(max(1, durationSeconds))
        let channels: UInt16 = 1
        let bitsPerSample: UInt16 = 16
        let blockAlign = channels * (bitsPerSample / 8)
        let byteRate = sampleRate * UInt32(blockAlign)
        let dataSize = byteRate * secs
        let riffSize = UInt32(36) + dataSize

        var data = Data()
        data.reserveCapacity(44 + Int(dataSize))

        data.append(contentsOf: "RIFF".utf8)
        appendLE32(riffSize, to: &data)
        data.append(contentsOf: "WAVE".utf8)
        data.append(contentsOf: "fmt ".utf8)
        appendLE32(16, to: &data)           // PCM fmt chunk size
        appendLE16(1, to: &data)            // PCM format
        appendLE16(channels, to: &data)
        appendLE32(sampleRate, to: &data)
        appendLE32(byteRate, to: &data)
        appendLE16(blockAlign, to: &data)
        appendLE16(bitsPerSample, to: &data)
        data.append(contentsOf: "data".utf8)
        appendLE32(dataSize, to: &data)
        data.append(Data(count: Int(dataSize)))
        return data
    }

    public func start() {
        isEnabled = true
        installObserversIfNeeded()
        startSilentPlayback()
    }

    public func stop() {
        isEnabled = false
        player?.stop()
        player = nil
        do {
            try AVAudioSession.sharedInstance().setActive(false, options: [.notifyOthersOnDeactivation])
        } catch {
            // Non-fatal if session wasn't active
        }
        isActive = false
        lastError = nil
    }

    public func ensureRunning() {
        guard isEnabled else { return }
        if let p = player, p.isPlaying {
            if !isActive {
                isActive = true
            }
            return
        }
        startSilentPlayback()
    }

    private func startSilentPlayback() {
        guard isEnabled else { return }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)

            if player == nil {
                let wav = Self.makeSilentWavData(durationSeconds: 1, sampleRate: 8000)
                let newPlayer = try AVAudioPlayer(data: wav, fileTypeHint: AVFileType.wav.rawValue)
                newPlayer.numberOfLoops = -1
                newPlayer.volume = 0.01
                newPlayer.prepareToPlay()
                player = newPlayer
            }

            let started = player?.play() ?? false
            isActive = started
            lastError = started ? nil : "Не удалось запустить фоновый режим"
        } catch {
            isActive = false
            lastError = error.localizedDescription
        }
    }

    private func installObserversIfNeeded() {
        guard !observersInstalled else { return }
        observersInstalled = true
        let nc = NotificationCenter.default
        nc.addObserver(
            self,
            selector: #selector(handleAudioInterruption(_:)),
            name: AVAudioSession.interruptionNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleRouteChange(_:)),
            name: AVAudioSession.routeChangeNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleMediaReset(_:)),
            name: AVAudioSession.mediaServicesWereResetNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleAppLifecycle(_:)),
            name: UIApplication.didEnterBackgroundNotification,
            object: nil
        )
        nc.addObserver(
            self,
            selector: #selector(handleAppLifecycle(_:)),
            name: UIApplication.willEnterForegroundNotification,
            object: nil
        )
    }

    @objc
    nonisolated private func handleAudioInterruption(_ notification: Notification) {
        let rawType = notification.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt
        Task { @MainActor [weak self] in
            guard let self else { return }
            if let raw = rawType, let type = AVAudioSession.InterruptionType(rawValue: raw) {
                switch type {
                case .began:
                    self.isActive = false
                case .ended:
                    self.ensureRunning()
                @unknown default:
                    break
                }
            }
        }
    }

    @objc
    nonisolated private func handleRouteChange(_ notification: Notification) {
        let rawReason = notification.userInfo?[AVAudioSessionRouteChangeReasonKey] as? UInt
        Task { @MainActor [weak self] in
            guard let self else { return }
            if let raw = rawReason,
               let reason = AVAudioSession.RouteChangeReason(rawValue: raw),
               reason == .oldDeviceUnavailable
            {
                self.ensureRunning()
            }
        }
    }

    @objc
    nonisolated private func handleMediaReset(_ notification: Notification) {
        Task { @MainActor [weak self] in
            guard let self else { return }
            self.player = nil
            self.ensureRunning()
        }
    }

    @objc
    nonisolated private func handleAppLifecycle(_ notification: Notification) {
        Task { @MainActor [weak self] in
            self?.ensureRunning()
        }
    }

    nonisolated private static func appendLE16(_ v: UInt16, to data: inout Data) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    nonisolated private static func appendLE32(_ v: UInt32, to data: inout Data) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
}
