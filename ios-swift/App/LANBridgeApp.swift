import Combine
import Foundation
import Network
import SwiftUI
import UIKit

public struct ReceivedTextItem: Identifiable {
    public let id = UUID()
    public let time: String
    public let peerFingerprint: String
    public let text: String
}

public struct ReceivedFileItem: Identifiable {
    public let id = UUID()
    public let time: String
    public let name: String
    public let size: UInt64
    public let resumeOffset: UInt64
    public let sha256Short: String
    public let url: URL
}

public final class ChatPersistenceBox: @unchecked Sendable {
    private let lock = NSLock()
    private let fileURL: URL
    private var store: ChatStoreData

    public init(fileURL: URL) {
        self.fileURL = fileURL
        self.store = ChatStoreData.load(from: fileURL)
    }

    public func currentMessages() -> [ChatMessage] {
        lock.lock()
        let msgs = store.messages
        lock.unlock()
        return msgs
    }

    @discardableResult
    public func appendLocal(senderFP: String, senderName: String, text: String) -> [ChatMessage] {
        lock.lock()
        store.appendLocal(senderFP: senderFP, senderName: senderName, text: text)
        store.save(to: fileURL)
        let msgs = store.messages
        lock.unlock()
        return msgs
    }

    public func mergeAndMakeReply(remote: ChatEnvelope) -> (messages: [ChatMessage], reply: ChatEnvelope) {
        lock.lock()
        store.merge(remoteMessages: remote.messages, remoteClearedBeforeMs: remote.cleared_before_ms)
        store.save(to: fileURL)
        let msgs = store.messages
        let reply = store.makeEnvelope(kind: "sync_res")
        lock.unlock()
        return (msgs, reply)
    }

    public func encodeSyncRequest() throws -> String {
        lock.lock()
        defer { lock.unlock() }
        return try store.encodeEnvelope(kind: "sync_req")
    }

    @discardableResult
    public func clearNow() -> [ChatMessage] {
        lock.lock()
        store.clearNow()
        store.save(to: fileURL)
        let msgs = store.messages
        lock.unlock()
        return msgs
    }
}

@MainActor
public final class AppState: ObservableObject {
    private static let keepAliveDefaultsKey = "lanbridge.keepAliveInBackground"

    @Published public var identity: IdentityKeyPair
    @Published public var deviceName: String
    @Published public var trustedDevices: [TrustedDevice]

    @Published public var targetHost: String = ""
    @Published public var targetPortText: String = "7878"
    @Published public var selectedBonjourPeer: DiscoveredBonjourPeer?

    @Published public var isListenerActive: Bool = false
    @Published public var listenerPort: UInt16 = 0

    @Published public var chunkSizeKB: Double = 256
    @Published public var keepScreenAwake: Bool = true
    @Published public var clearTextAfterSend: Bool = true
    @Published public var keepAliveInBackground: Bool = true
    @Published public private(set) var isBackgroundKeepAliveActive: Bool = false

    @Published public var isBusy: Bool = false
    @Published public var isPairing: Bool = false
    @Published public var isSyncingChat: Bool = false
    @Published public var progressFraction: Double?
    @Published public var progressDetail: String?
    @Published public var statusDetail: String?
    @Published public var statusBanner: (ok: Bool, text: String)?
    @Published public var lastPingRTT: String?

    @Published public var chatMessages: [ChatMessage] = []
    @Published public var receivedTexts: [ReceivedTextItem] = []
    @Published public var receivedFiles: [ReceivedFileItem] = []
    @Published public var logs: [String] = []

    public let bonjourBrowser = BonjourBrowser()
    private let bonjourListener = BonjourListener()
    private let backgroundKeepAlive = BackgroundKeepAlive()
    private let chatBox: ChatPersistenceBox
    private var cancellables: Set<AnyCancellable> = []
    private var toastDismissTask: Task<Void, Never>?
    private var userPausedListener: Bool = false

    public init() {
        let loadedId = KeychainStore.loadOrCreateIdentity()
        self.identity = loadedId
        self.deviceName = UIDevice.current.name
        let loadedPeers = KeychainStore.loadTrustedDevices()
        self.trustedDevices = loadedPeers

        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let chatFileURL = docs.appendingPathComponent("LANBridge", isDirectory: true)
            .appendingPathComponent("chat_history.json")
        let box = ChatPersistenceBox(fileURL: chatFileURL)
        self.chatBox = box
        self.chatMessages = box.currentMessages()

        let savedKeepAlive = UserDefaults.standard.object(forKey: Self.keepAliveDefaultsKey) as? Bool ?? true
        self.keepAliveInBackground = savedKeepAlive

        if let first = loadedPeers.first {
            if let h = first.lastHost, !h.isEmpty {
                self.targetHost = h
            }
            if let p = first.lastPort, p > 0 {
                self.targetPortText = "\(p)"
            }
        }

        appendLog("Инициализирован профиль (fp=\(loadedId.fingerprintHex))")
        backgroundKeepAlive.$isActive
            .receive(on: RunLoop.main)
            .sink { [weak self] active in
                self?.isBackgroundKeepAliveActive = active
            }
            .store(in: &cancellables)
        bonjourBrowser.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.objectWillChange.send()
            }
            .store(in: &cancellables)
        bonjourBrowser.$peers
            .receive(on: RunLoop.main)
            .sink { [weak self] peers in
                self?.autoSelectMatchingBonjourPeer(peers)
            }
            .store(in: &cancellables)
        bonjourBrowser.start(excludeFingerprint: loadedId.fingerprintHex)

        if !loadedPeers.isEmpty {
            startListener()
        }
        if savedKeepAlive {
            backgroundKeepAlive.start()
            appendLog("Фоновый режим (в памяти) активен")
        }
    }

    private func autoSelectMatchingBonjourPeer(_ peers: [DiscoveredBonjourPeer]) {
        if let current = selectedBonjourPeer, !peers.contains(current) {
            selectedBonjourPeer = nil
        }
        guard !peers.isEmpty, selectedBonjourPeer == nil else { return }
        let trustedFPs = Set(trustedDevices.map { $0.fingerprintHex })
        if let matched = peers.first(where: { trustedFPs.contains($0.fingerprint) }) {
            selectedBonjourPeer = matched
            appendLog("Найден в Wi-Fi: \(matched.name)")
        }
    }

    public var primaryDeviceName: String? {
        if let peer = selectedBonjourPeer {
            return peer.name
        }
        if let dev = trustedDevices.first(where: { $0.lastHost == targetHost }) {
            return dev.name
        }
        return trustedDevices.first?.name
    }

    public var trustedPublicKeySet: Set<Data> {
        Set(trustedDevices.compactMap { Data(hexString: $0.pubkeyHex) }.filter { $0.count == 32 })
    }

    public var outputDirectory: URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return docs.appendingPathComponent("LANBridge", isDirectory: true)
    }

    public var localPairingURI: String {
        PairingPayload.buildURI(identity: identity, name: deviceName, host: nil, port: isListenerActive ? listenerPort : nil)
    }

    public func appendLog(_ message: String) {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        let line = "[\(formatter.string(from: Date()))] \(message)"
        logs.append(line)
        if logs.count > 300 {
            logs.removeFirst(logs.count - 300)
        }
    }

    public func showBanner(ok: Bool, text: String) {
        toastDismissTask?.cancel()
        statusBanner = (ok, text)
        toastDismissTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            guard !Task.isCancelled else { return }
            self?.statusBanner = nil
        }
    }

    public func dismissBanner() {
        toastDismissTask?.cancel()
        toastDismissTask = nil
        statusBanner = nil
    }

    public func selectBonjourPeer(_ peer: DiscoveredBonjourPeer) {
        selectedBonjourPeer = peer
        showBanner(ok: true, text: "Выбран Wi-Fi узел: \(peer.name)")
        appendLog("Выбран Bonjour-узел \(peer.name) (fp=\(peer.fingerprint))")
    }

    public func selectTrustedDevice(_ dev: TrustedDevice) {
        targetHost = dev.lastHost ?? ""
        targetPortText = "\(dev.lastPort ?? 7878)"
        selectedBonjourPeer = nil
        showBanner(ok: true, text: "Выбран ПК: \(dev.name)")
        appendLog("Выбрано доверенное устройство \(dev.name)")
    }

    public func clearLogs() {
        logs.removeAll()
        appendLog("Журнал очищен")
    }

    public func restartDiscovery() {
        bonjourBrowser.start(excludeFingerprint: identity.fingerprintHex)
        showBanner(ok: true, text: "Поиск устройств в Wi-Fi обновлён")
        appendLog("Перезапущен поиск Bonjour (_drop._tcp)")
    }

    public func pairFromQR(_ scanned: String) {
        do {
            let payload = try PairingPayload.parse(scanned)
            let resolvedName = registerTrustedPayload(payload, customName: nil)

            if !isListenerActive {
                startListener()
            }

            guard let tokenHex = payload.tokenHex,
                  let tokenData = Data(hexString: tokenHex),
                  tokenData.count == 16,
                  let host = payload.host, !host.isEmpty,
                  let port = payload.port, port > 0
            else {
                showBanner(ok: true, text: "ПК «\(resolvedName)» добавлен")
                return
            }

            isPairing = true
            statusDetail = "Подключаем к \(resolvedName)…"
            showBanner(ok: true, text: "Подключаем к \(resolvedName)…")
            let id = identity
            let devName = deviceName

            Task {
                // Brief wait so NWListener populates its ephemeral port when just started
                if await MainActor.run(body: { self.listenerPort == 0 }) {
                    try? await Task.sleep(nanoseconds: 250_000_000)
                }
                let localPort = await MainActor.run { self.listenerPort }
                do {
                    try await SecureConnection.sendOneStepPairing(
                        host: host,
                        port: port,
                        token: tokenData,
                        identity: id,
                        deviceName: devName,
                        listenPort: localPort
                    )
                    await MainActor.run {
                        self.isPairing = false
                        self.statusDetail = nil
                        self.showBanner(ok: true, text: "Подключено к \(resolvedName)! Можно отправлять файлы")
                        self.appendLog("Двустороннее QR-сопряжение с \(resolvedName) завершено")
                        self.syncChat(silent: true)
                    }
                } catch {
                    await MainActor.run {
                        self.isPairing = false
                        self.statusDetail = nil
                        self.showBanner(
                            ok: false,
                            text: "Ключ ПК сохранён, но нет связи с \(host):\(port). Проверьте Wi-Fi и Брандмауэр Windows."
                        )
                        self.appendLog("QR-автоподключение не удалось: \(error.localizedDescription)")
                    }
                }
            }
        } catch {
            showBanner(ok: false, text: error.localizedDescription)
            appendLog("Ошибка QR-кода: \(error.localizedDescription)")
        }
    }

    @discardableResult
    private func registerTrustedPayload(_ payload: PairingPayload, customName: String?) -> String {
        let hexKey = payload.pubkey.hexString
        let fp = IdentityKeyPair.fingerprintHex(of: payload.pubkey)
        let resolvedName: String
        if let custom = customName?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            resolvedName = custom
        } else if let n = payload.name, !n.isEmpty {
            resolvedName = n
        } else {
            resolvedName = "PC-\(fp.prefix(6))"
        }

        if let idx = trustedDevices.firstIndex(where: { $0.pubkeyHex == hexKey }) {
            trustedDevices[idx].name = resolvedName
            if let h = payload.host { trustedDevices[idx].lastHost = h }
            if let p = payload.port { trustedDevices[idx].lastPort = p }
        } else {
            trustedDevices.append(
                TrustedDevice(
                    name: resolvedName,
                    pubkeyHex: hexKey,
                    lastHost: payload.host,
                    lastPort: payload.port
                )
            )
        }

        if let h = payload.host, !h.isEmpty {
            targetHost = h
            selectedBonjourPeer = nil
        }
        if let p = payload.port, p > 0 {
            targetPortText = "\(p)"
        }

        KeychainStore.saveTrustedDevices(trustedDevices)
        bonjourListener.updateTrustedPublicKeys(trustedPublicKeySet)
        return resolvedName
    }

    public func addPairedInput(_ input: String, customName: String? = nil) {
        do {
            let payload = try PairingPayload.parse(input)
            let resolvedName = registerTrustedPayload(payload, customName: customName)
            if !isListenerActive {
                startListener()
            }
            let fp = IdentityKeyPair.fingerprintHex(of: payload.pubkey)
            let msg = "Добавлен: \(resolvedName) (\(fp))"
            showBanner(ok: true, text: msg)
            appendLog(msg)
        } catch {
            showBanner(ok: false, text: error.localizedDescription)
            appendLog("Ошибка сопряжения: \(error.localizedDescription)")
        }
    }

    public func removeTrustedDevice(at offsets: IndexSet) {
        trustedDevices.remove(atOffsets: offsets)
        KeychainStore.saveTrustedDevices(trustedDevices)
        bonjourListener.updateTrustedPublicKeys(trustedPublicKeySet)
    }

    public func setKeepAliveInBackground(_ enabled: Bool) {
        keepAliveInBackground = enabled
        UserDefaults.standard.set(enabled, forKey: Self.keepAliveDefaultsKey)
        if enabled {
            backgroundKeepAlive.start()
            if let err = backgroundKeepAlive.lastError {
                showBanner(ok: false, text: "Фоновый режим: \(err)")
                appendLog("Ошибка фонового режима: \(err)")
            } else {
                showBanner(ok: true, text: "Фоновый режим включён (приложение остаётся в памяти)")
                appendLog("Фоновый режим (в памяти) включён")
            }
        } else {
            backgroundKeepAlive.stop()
            showBanner(ok: true, text: "Фоновый режим выключен")
            appendLog("Фоновый режим (в памяти) выключен")
        }
    }

    public func handleScenePhaseChange(_ phase: ScenePhase) {
        switch phase {
        case .background:
            if keepAliveInBackground {
                backgroundKeepAlive.ensureRunning()
            }
        case .active:
            if keepAliveInBackground {
                backgroundKeepAlive.ensureRunning()
            }
            if !trustedDevices.isEmpty {
                if !isListenerActive && !userPausedListener {
                    startListener()
                }
                syncChat(silent: true)
            }
        default:
            break
        }
    }

    public func regenerateIdentity() {
        identity = KeychainStore.regenerateIdentity()
        bonjourBrowser.start(excludeFingerprint: identity.fingerprintHex)
        if isListenerActive {
            stopListener(byUser: false)
            startListener()
        }
        showBanner(ok: true, text: "Новый ключ (fp=\(identity.fingerprintHex))")
        appendLog("Сгенерирован новый ключ Ed25519 (fp=\(identity.fingerprintHex))")
    }

    public func toggleListener() {
        if isListenerActive {
            stopListener()
        } else {
            startListener()
        }
    }

    public func startListener() {
        userPausedListener = false
        let trusted = trustedPublicKeySet
        guard !trusted.isEmpty else {
            showBanner(ok: false, text: "Добавьте ПК во вкладке «Устройства» перед запуском приёма")
            return
        }

        let box = chatBox
        bonjourListener.start(
            deviceName: deviceName,
            identity: identity,
            trustedPublicKeys: trusted,
            outputDirectory: outputDirectory,
            onChatSync: { [weak self] remoteEnv in
                let (msgs, reply) = box.mergeAndMakeReply(remote: remoteEnv)
                Task { @MainActor [weak self] in
                    self?.chatMessages = msgs
                }
                return reply
            }
        ) { [weak self] event in
            Task { @MainActor [weak self] in
                guard let self else { return }
                switch event {
                case .started(let port):
                    self.isListenerActive = true
                    self.listenerPort = port
                    self.appendLog("Сервер приёма запущен на порту \(port) (_drop._tcp)")
                case .stopped:
                    self.isListenerActive = false
                    self.listenerPort = 0
                    UIApplication.shared.isIdleTimerDisabled = false
                    self.appendLog("Сервер приёма остановлен")
                case .failed(let msg):
                    self.isListenerActive = false
                    self.listenerPort = 0
                    UIApplication.shared.isIdleTimerDisabled = false
                    self.showBanner(ok: false, text: "Сервер: \(msg)")
                    self.appendLog("Ошибка сервера: \(msg)")
                case .log(let line):
                    self.appendLog(line)
                case .textReceived(let fp, let text):
                    let msgs = self.chatBox.appendLocal(senderFP: fp, senderName: "ПК", text: text)
                    self.chatMessages = msgs
                    let item = ReceivedTextItem(time: Self.nowHMS(), peerFingerprint: fp, text: text)
                    self.receivedTexts.insert(item, at: 0)
                    self.showBanner(ok: true, text: "Получено сообщение от \(fp)")
                    self.appendLog("Получен текст (\(text.utf8.count) Б) от \(fp)")
                case .fileProgress(let name, let done, let total):
                    if self.keepScreenAwake {
                        UIApplication.shared.isIdleTimerDisabled = true
                    }
                    let frac = total == 0 ? 1.0 : Double(done) / Double(total)
                    self.progressFraction = min(max(frac, 0), 1)
                    self.progressDetail = "\(name): \(Self.formatBytes(done)) / \(Self.formatBytes(total))"
                case .fileCompleted(let summary):
                    UIApplication.shared.isIdleTimerDisabled = false
                    self.progressFraction = nil
                    self.progressDetail = nil
                    if let url = summary.savedURL {
                        let item = ReceivedFileItem(
                            time: Self.nowHMS(),
                            name: summary.fileName,
                            size: summary.fileSize,
                            resumeOffset: summary.resumeOffset,
                            sha256Short: summary.fileSHA256.subdataZeroBased(offset: 0, count: 6).hexString,
                            url: url
                        )
                        self.receivedFiles.insert(item, at: 0)
                    }
                    let msg = "Принят файл \(summary.fileName) (\(Self.formatBytes(summary.fileSize)))"
                    self.showBanner(ok: true, text: msg)
                    self.appendLog(msg)
                }
            }
        }
    }

    public func stopListener(byUser: Bool = true) {
        if byUser {
            userPausedListener = true
        }
        bonjourListener.stop()
        isListenerActive = false
        listenerPort = 0
        UIApplication.shared.isIdleTimerDisabled = false
    }

    private func resolveTargetEndpoint() throws -> NWEndpoint {
        if let peer = selectedBonjourPeer {
            return peer.endpoint
        }
        let hostTrimmed = targetHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !hostTrimmed.isEmpty else {
            throw ProtocolFailure.networkError("Укажите IP-адрес ПК или выберите узел из Wi-Fi")
        }
        guard let portNum = UInt16(targetPortText.trimmingCharacters(in: .whitespacesAndNewlines)),
              let nwPort = NWEndpoint.Port(rawValue: portNum),
              portNum > 0
        else {
            throw ProtocolFailure.networkError("Некорректный TCP-порт")
        }
        return NWEndpoint.hostPort(host: NWEndpoint.Host(hostTrimmed), port: nwPort)
    }

    public func sendPing() {
        guard !isBusy else { return }
        let trusted = trustedPublicKeySet
        guard !trusted.isEmpty else {
            showBanner(ok: false, text: "Добавьте ПК во вкладке «Устройства»")
            return
        }
        let endpoint: NWEndpoint
        do {
            endpoint = try resolveTargetEndpoint()
        } catch {
            showBanner(ok: false, text: error.localizedDescription)
            return
        }

        isBusy = true
        dismissBanner()
        let id = identity

        Task {
            defer { Task { @MainActor in self.isBusy = false } }
            do {
                let conn = try await SecureConnection.connectInitiator(
                    endpoint: endpoint,
                    identity: id,
                    trustedPublicKeys: trusted
                )
                defer { conn.close() }

                let ts = UInt64(Date().timeIntervalSince1970 * 1000)
                let start = Date()
                try await conn.sendMessage(.ping(timestamp: ts))
                guard case .pong(let echo) = try await conn.recvMessage(), echo == ts else {
                    throw TransferFailure.unexpectedMessage("ожидался PONG")
                }
                let rttMs = Date().timeIntervalSince(start) * 1000.0
                let rttStr = String(format: "%.2f мс", rttMs)
                await MainActor.run {
                    self.lastPingRTT = rttStr
                    self.showBanner(ok: true, text: "PONG: \(rttStr)")
                    self.appendLog("PONG от \(conn.peerFingerprint) за \(rttStr)")
                }
            } catch {
                await MainActor.run {
                    self.showBanner(ok: false, text: error.localizedDescription)
                    self.appendLog("Ошибка PING: \(error.localizedDescription)")
                }
            }
        }
    }

    public func sendChatMessage(_ text: String, onSent: @escaping () -> Void) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            showBanner(ok: false, text: "Введите текст сообщения")
            return
        }
        chatMessages = chatBox.appendLocal(
            senderFP: identity.fingerprintHex,
            senderName: deviceName,
            text: trimmed
        )
        onSent()

        if trustedPublicKeySet.isEmpty {
            showBanner(ok: true, text: "Сохранено в чате (подключите ПК для синхронизации)")
            return
        }
        syncChat(silent: false)
    }

    public func syncChat(silent: Bool = false) {
        guard !isSyncingChat else { return }
        let trusted = trustedPublicKeySet
        guard !trusted.isEmpty else {
            if !silent {
                showBanner(ok: false, text: "Добавьте ПК во вкладке «Устройства»")
            }
            return
        }
        let endpoint: NWEndpoint
        do {
            endpoint = try resolveTargetEndpoint()
        } catch {
            if !silent {
                showBanner(ok: false, text: error.localizedDescription)
            }
            return
        }

        isSyncingChat = true
        let id = identity
        let box = chatBox

        Task {
            defer { Task { @MainActor in self.isSyncingChat = false } }
            do {
                let conn = try await SecureConnection.connectInitiator(
                    endpoint: endpoint,
                    identity: id,
                    trustedPublicKeys: trusted
                )
                defer { conn.close() }

                let reqWire = try box.encodeSyncRequest()
                try await conn.sendMessage(.text(reqWire))

                if case .text(let replyRaw) = try await conn.recvMessage(),
                   let replyEnv = ChatProtocol.decodeEnvelope(replyRaw)
                {
                    let (msgs, _) = box.mergeAndMakeReply(remote: replyEnv)
                    await MainActor.run {
                        self.chatMessages = msgs
                        if !silent {
                            self.showBanner(ok: true, text: "Чат синхронизирован (\(msgs.count))")
                        }
                        self.appendLog("Чат синхронизирован с \(conn.peerFingerprint) (\(msgs.count) сообщ.)")
                    }
                }
            } catch {
                await MainActor.run {
                    if !silent {
                        self.showBanner(ok: false, text: Self.friendlyErrorText(error))
                    }
                    self.appendLog("Синхронизация чата: \(error.localizedDescription)")
                }
            }
        }
    }

    public func clearChat() {
        chatMessages = chatBox.clearNow()
        showBanner(ok: true, text: "Чат очищен")
        if !trustedPublicKeySet.isEmpty {
            syncChat(silent: true)
        }
    }

    public func sendText(_ text: String, onSuccess: @escaping () -> Void) {
        sendChatMessage(text, onSent: onSuccess)
    }

    public func sendFile(url: URL, deleteTempAfter: Bool = false) {
        guard !isBusy else { return }
        let trusted = trustedPublicKeySet
        guard !trusted.isEmpty else {
            showBanner(ok: false, text: "Добавьте ПК во вкладке «Устройства»")
            return
        }
        let endpoint: NWEndpoint
        do {
            endpoint = try resolveTargetEndpoint()
        } catch {
            showBanner(ok: false, text: error.localizedDescription)
            return
        }

        isBusy = true
        progressFraction = 0
        progressDetail = "Подключение к ПК… (\(url.lastPathComponent))"
        statusDetail = "Подключение к ПК…"
        dismissBanner()
        if keepScreenAwake {
            UIApplication.shared.isIdleTimerDisabled = true
        }
        let id = identity
        let chunkBytes = UInt32(max(64, min(1024, Int(chunkSizeKB)))) * 1024

        Task {
            defer {
                if deleteTempAfter {
                    try? FileManager.default.removeItem(at: url)
                }
                Task { @MainActor in
                    self.isBusy = false
                    self.progressFraction = nil
                    self.progressDetail = nil
                    self.statusDetail = nil
                    UIApplication.shared.isIdleTimerDisabled = false
                }
            }
            do {
                let conn = try await SecureConnection.connectInitiator(
                    endpoint: endpoint,
                    identity: id,
                    trustedPublicKeys: trusted
                )
                defer { conn.close() }
                await MainActor.run {
                    self.statusDetail = "Отправка \(url.lastPathComponent)…"
                    self.progressDetail = "\(url.lastPathComponent): подготовка…"
                }
                let summary = try await FileTransfer.sendFile(
                    connection: conn,
                    fileURL: url,
                    chunkSize: chunkBytes
                ) { done, total in
                    Task { @MainActor in
                        let frac = total == 0 ? 1.0 : Double(done) / Double(total)
                        self.progressFraction = min(max(frac, 0), 1)
                        self.progressDetail = "\(url.lastPathComponent): \(Self.formatBytes(done)) / \(Self.formatBytes(total))"
                    }
                }
                await MainActor.run {
                    let msg = summary.resumeOffset > 0
                        ? "Файл \(summary.fileName) докачан (\(Self.formatBytes(summary.fileSize)))"
                        : "Файл \(summary.fileName) доставлен (\(Self.formatBytes(summary.fileSize)))"
                    self.showBanner(ok: true, text: msg)
                    self.appendLog(msg)
                }
            } catch {
                await MainActor.run {
                    self.showBanner(ok: false, text: Self.friendlyErrorText(error))
                    self.appendLog("Ошибка отправки файла: \(error.localizedDescription)")
                }
            }
        }
    }

    private static func friendlyErrorText(_ error: Error) -> String {
        let desc = error.localizedDescription
        let lower = desc.lowercased()
        if lower.contains("eof") || lower.contains("reset") {
            return "ПК разорвал соединение — возможно, на ПК не добавлен ключ iPhone. Отсканируйте QR на ПК заново."
        }
        return desc
    }

    public static func formatBytes(_ bytes: UInt64) -> String {
        let b = Double(bytes)
        if b >= 1_073_741_824 { return String(format: "%.2f ГБ", b / 1_073_741_824) }
        if b >= 1_048_576 { return String(format: "%.2f МБ", b / 1_048_576) }
        if b >= 1024 { return String(format: "%.1f КБ", b / 1024) }
        return "\(bytes) Б"
    }

    private static func nowHMS() -> String {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f.string(from: Date())
    }
}

@main
public struct LANBridgeApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var state = AppState()

    public init() {}

    public var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(state)
                .preferredColorScheme(.dark)
                .onChange(of: scenePhase) { _, newPhase in
                    state.handleScenePhaseChange(newPhase)
                }
        }
    }
}
