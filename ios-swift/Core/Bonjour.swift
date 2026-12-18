import Foundation
import Network

public struct DiscoveredBonjourPeer: Identifiable, Equatable {
    public let id: String
    public let endpoint: NWEndpoint
    public let name: String
    public let fingerprint: String
    public let version: String
}

/// Discovers nearby LAN Bridge devices on Wi-Fi via Bonjour (`_drop._tcp`).
@MainActor
public final class BonjourBrowser: ObservableObject {
    @Published public private(set) var peers: [DiscoveredBonjourPeer] = []
    @Published public private(set) var isRunning: Bool = false

    private var browser: NWBrowser?
    private let queue = DispatchQueue(label: "com.lanbridge.bonjour.browser")
    private var excludeFingerprint: String = ""

    public init() {}

    public func start(excludeFingerprint: String) {
        stop()
        self.excludeFingerprint = excludeFingerprint
        let params = NWParameters.tcp
        params.includePeerToPeer = true
        let browser = NWBrowser(
            for: .bonjourWithTXTRecord(type: "_drop._tcp", domain: nil),
            using: params
        )

        browser.stateUpdateHandler = { [weak self] state in
            Task { @MainActor [weak self] in
                switch state {
                case .ready:
                    self?.isRunning = true
                case .failed, .cancelled:
                    self?.isRunning = false
                default:
                    break
                }
            }
        }

        browser.browseResultsChangedHandler = { [weak self] results, _ in
            let parsed: [DiscoveredBonjourPeer] = results.compactMap { result in
                var name = "LAN Bridge"
                var fp = ""
                var ver = "1"
                if case .bonjour(let txt) = result.metadata {
                    if let n = txt["name"], !n.isEmpty { name = n }
                    if let f = txt["fp"] { fp = f }
                    if let v = txt["v"], !v.isEmpty { ver = v }
                }
                if case .service(let svcName, _, _, _) = result.endpoint, name == "LAN Bridge" {
                    name = svcName
                }
                return DiscoveredBonjourPeer(
                    id: "\(result.endpoint)",
                    endpoint: result.endpoint,
                    name: name,
                    fingerprint: fp,
                    version: ver
                )
            }

            Task { @MainActor [weak self] in
                guard let self else { return }
                let filtered = parsed.filter {
                    self.excludeFingerprint.isEmpty || $0.fingerprint != self.excludeFingerprint
                }
                self.peers = filtered.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            }
        }

        self.browser = browser
        browser.start(queue: queue)
    }

    public func stop() {
        browser?.cancel()
        browser = nil
        isRunning = false
        peers = []
    }
}

public enum BonjourListenerEvent {
    case started(port: UInt16)
    case stopped
    case failed(String)
    case log(String)
    case textReceived(peerFingerprint: String, text: String)
    case fileProgress(fileName: String, received: UInt64, total: UInt64)
    case fileCompleted(TransferSummary)
}

/// TCP + Bonjour (`_drop._tcp`) Responder accepting mutually authenticated transfers.
public final class BonjourListener: @unchecked Sendable {
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "com.lanbridge.bonjour.listener")
    private let stateLock = NSLock()
    private var activeConnections: [ObjectIdentifier: SecureConnection] = [:]
    private var trustedPublicKeys: Set<Data> = []

    public init() {}

    public func updateTrustedPublicKeys(_ keys: Set<Data>) {
        stateLock.lock()
        trustedPublicKeys = keys
        stateLock.unlock()
    }

    private func currentTrustedKeys() -> Set<Data> {
        stateLock.lock()
        let copy = trustedPublicKeys
        stateLock.unlock()
        return copy
    }

    public func start(
        deviceName: String,
        identity: IdentityKeyPair,
        trustedPublicKeys: Set<Data>,
        outputDirectory: URL,
        onChatSync: (@Sendable (ChatEnvelope) -> ChatEnvelope)? = nil,
        onEvent: @escaping @Sendable (BonjourListenerEvent) -> Void
    ) {
        stop()
        updateTrustedPublicKeys(trustedPublicKeys)

        do {
            let params = SecureConnection.tcpParameters()
            params.includePeerToPeer = true
            let listener = try NWListener(using: params)

            var txt = NWTXTRecord()
            txt["v"] = "1"
            txt["name"] = deviceName
            txt["fp"] = identity.fingerprintHex

            let instanceName = "\(deviceName)-\(identity.fingerprintHex.prefix(6))"
            listener.service = NWListener.Service(
                name: instanceName,
                type: "_drop._tcp",
                domain: nil,
                txtRecord: txt
            )

            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let port = listener.port?.rawValue ?? 0
                    onEvent(.started(port: port))
                case .failed(let err):
                    onEvent(.failed(err.localizedDescription))
                case .cancelled:
                    onEvent(.stopped)
                default:
                    break
                }
            }

            listener.newConnectionHandler = { [weak self] conn in
                guard let self else {
                    conn.cancel()
                    return
                }
                Task {
                    await self.handleConnection(
                        conn,
                        identity: identity,
                        outputDirectory: outputDirectory,
                        onChatSync: onChatSync,
                        onEvent: onEvent
                    )
                }
            }

            self.listener = listener
            listener.start(queue: queue)
        } catch {
            onEvent(.failed(error.localizedDescription))
        }
    }

    public func stop() {
        listener?.cancel()
        listener = nil
        stateLock.lock()
        let connections = Array(activeConnections.values)
        activeConnections.removeAll()
        stateLock.unlock()
        for conn in connections {
            conn.close()
        }
    }

    private func handleConnection(
        _ rawConn: NWConnection,
        identity: IdentityKeyPair,
        outputDirectory: URL,
        onChatSync: (@Sendable (ChatEnvelope) -> ChatEnvelope)?,
        onEvent: @escaping @Sendable (BonjourListenerEvent) -> Void
    ) async {
        do {
            let trusted = currentTrustedKeys()
            let secure = try await SecureConnection.acceptResponder(
                connection: rawConn,
                identity: identity,
                trustedPublicKeys: trusted
            )
            let key = ObjectIdentifier(secure)
            stateLock.lock()
            activeConnections[key] = secure
            stateLock.unlock()
            defer {
                stateLock.lock()
                activeConnections.removeValue(forKey: key)
                stateLock.unlock()
                secure.close()
            }

            let peerFP = secure.peerFingerprint
            onEvent(.log("Хендшейк OK (peer fp=\(peerFP))"))

            while let msg = try await secure.recvMessage() {
                switch msg {
                case .ping(let ts):
                    try await secure.sendMessage(.pong(timestamp: ts))
                case .text(let text):
                    if let env = ChatProtocol.decodeEnvelope(text), let onChatSync {
                        let reply = onChatSync(env)
                        if env.kind == "sync_req" {
                            let replyWire = try ChatProtocol.encodeEnvelope(reply)
                            try await secure.sendMessage(.text(replyWire))
                        }
                    } else {
                        onEvent(.textReceived(peerFingerprint: peerFP, text: text))
                    }
                case .fileOffer(let tid, let name, let size, let chunkSize, let sha):
                    onEvent(.log("Приём файла \(name) (\(size) байт)..."))
                    let offer = FileOfferInfo(
                        transferId: tid,
                        name: name,
                        fileSize: size,
                        chunkSize: chunkSize,
                        fileSHA256: sha
                    )
                    let summary = try await FileTransfer.receiveFile(
                        connection: secure,
                        offer: offer,
                        outputDirectory: outputDirectory
                    ) { done, total in
                        onEvent(.fileProgress(fileName: name, received: done, total: total))
                    }
                    onEvent(.fileCompleted(summary))
                case .error(let code, let text):
                    onEvent(.log("Ошибка партнёра (\(code)): \(text)"))
                default:
                    break
                }
            }
        } catch {
            onEvent(.log("Сессия завершена: \(error.localizedDescription)"))
        }
    }
}
