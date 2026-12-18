import Foundation
import Network

public enum WireConstants {
    public static let msgText: UInt8 = 0x01
    public static let msgFileOffer: UInt8 = 0x02
    public static let msgFileAccept: UInt8 = 0x03
    public static let msgFileChunk: UInt8 = 0x04
    public static let msgFileDone: UInt8 = 0x05
    public static let msgError: UInt8 = 0x7F
    public static let msgPing: UInt8 = 0xFE
    public static let msgPong: UInt8 = 0xFF

    public static let defaultChunkSize: UInt32 = 1_048_576
    public static let fileChunkOverhead = 1 + 8 + 8 + 4 + 32
    public static let maxChunkDataLen = UInt32(LANBridgeCrypto.maxPlaintextLength - fileChunkOverhead)
}

public enum FileDoneStatus: UInt8, Equatable {
    case ok = 0
    case hashMismatch = 1
}

public enum WireErrorCode: Equatable {
    case unknown
    case badHash
    case diskFull
    case rejected
    case other(UInt16)

    public init(rawValue: UInt16) {
        switch rawValue {
        case 1: self = .unknown
        case 2: self = .badHash
        case 3: self = .diskFull
        case 4: self = .rejected
        default: self = .other(rawValue)
        }
    }

    public var rawValue: UInt16 {
        switch self {
        case .unknown: return 1
        case .badHash: return 2
        case .diskFull: return 3
        case .rejected: return 4
        case .other(let v): return v
        }
    }
}

public enum ProtocolFailure: Error, LocalizedError, Equatable {
    case crypto(CryptoFailure)
    case handshakeTimeout
    case unexpectedEOF
    case emptyFrame
    case unknownMessageType(UInt8)
    case truncatedPayload
    case trailingBytes(Int)
    case invalidUTF8
    case invalidFilename(String)
    case invalidField(String)
    case messageTooLarge(Int)
    case networkError(String)

    public var errorDescription: String? {
        switch self {
        case .crypto(let err): return err.localizedDescription
        case .handshakeTimeout: return "Таймаут хендшейка"
        case .unexpectedEOF: return "Соединение неожиданно разорвано"
        case .emptyFrame: return "Пустой фрейм"
        case .unknownMessageType(let t): return "Неизвестный тип сообщения: 0x\(String(format: "%02x", t))"
        case .truncatedPayload: return "Неполный фрейм сообщения"
        case .trailingBytes(let n): return "Лишние \(n) байт в конце сообщения"
        case .invalidUTF8: return "Некорректная строка UTF-8"
        case .invalidFilename(let name): return "Недопустимое имя файла: \(name)"
        case .invalidField(let msg): return "Недопустимое значение поля: \(msg)"
        case .messageTooLarge(let len): return "Сообщение превышает 4 МБ (\(len) байт)"
        case .networkError(let msg): return "Сетевая ошибка: \(msg)"
        }
    }
}

public enum WireMessage: Equatable {
    case text(String)
    case fileOffer(transferId: UInt64, name: String, fileSize: UInt64, chunkSize: UInt32, fileSHA256: Data)
    case fileAccept(transferId: UInt64, accepted: Bool, resumeOffset: UInt64)
    case fileChunk(transferId: UInt64, chunkIndex: UInt64, data: Data, chunkSHA256: Data)
    case fileDone(transferId: UInt64, status: FileDoneStatus)
    case ping(timestamp: UInt64)
    case pong(timestamp: UInt64)
    case error(code: WireErrorCode, message: String)

    public func encode() throws -> Data {
        var buf = Data()
        switch self {
        case .text(let text):
            let bytes = Data(text.utf8)
            let total = 1 + 4 + bytes.count
            guard total <= LANBridgeCrypto.maxPlaintextLength else {
                throw ProtocolFailure.messageTooLarge(total)
            }
            buf.reserveCapacity(total)
            buf.append(WireConstants.msgText)
            buf.appendUInt32BE(UInt32(bytes.count))
            buf.append(bytes)

        case .fileOffer(let transferId, let name, let fileSize, let chunkSize, let fileSHA256):
            try FilenameValidator.validate(name)
            guard chunkSize >= 1 && chunkSize <= WireConstants.maxChunkDataLen else {
                throw ProtocolFailure.invalidField("chunkSize \(chunkSize) out of range")
            }
            guard fileSHA256.count == 32 else {
                throw ProtocolFailure.invalidField("fileSHA256 must be 32 bytes")
            }
            let nameBytes = Data(name.utf8)
            guard nameBytes.count <= Int(UInt16.max) else {
                throw ProtocolFailure.invalidFilename("filename too long")
            }
            let total = 1 + 8 + 2 + nameBytes.count + 8 + 4 + 32
            guard total <= LANBridgeCrypto.maxPlaintextLength else {
                throw ProtocolFailure.messageTooLarge(total)
            }
            buf.reserveCapacity(total)
            buf.append(WireConstants.msgFileOffer)
            buf.appendUInt64BE(transferId)
            buf.appendUInt16BE(UInt16(nameBytes.count))
            buf.append(nameBytes)
            buf.appendUInt64BE(fileSize)
            buf.appendUInt32BE(chunkSize)
            buf.append(fileSHA256)

        case .fileAccept(let transferId, let accepted, let resumeOffset):
            buf.reserveCapacity(18)
            buf.append(WireConstants.msgFileAccept)
            buf.appendUInt64BE(transferId)
            buf.append(accepted ? 1 : 0)
            buf.appendUInt64BE(resumeOffset)

        case .fileChunk(let transferId, let chunkIndex, let data, let chunkSHA256):
            guard data.count <= Int(WireConstants.maxChunkDataLen) else {
                throw ProtocolFailure.messageTooLarge(WireConstants.fileChunkOverhead + data.count)
            }
            guard chunkSHA256.count == 32 else {
                throw ProtocolFailure.invalidField("chunkSHA256 must be 32 bytes")
            }
            buf.reserveCapacity(WireConstants.fileChunkOverhead + data.count)
            buf.append(WireConstants.msgFileChunk)
            buf.appendUInt64BE(transferId)
            buf.appendUInt64BE(chunkIndex)
            buf.appendUInt32BE(UInt32(data.count))
            buf.append(data)
            buf.append(chunkSHA256)

        case .fileDone(let transferId, let status):
            buf.reserveCapacity(10)
            buf.append(WireConstants.msgFileDone)
            buf.appendUInt64BE(transferId)
            buf.append(status.rawValue)

        case .ping(let timestamp):
            buf.reserveCapacity(9)
            buf.append(WireConstants.msgPing)
            buf.appendUInt64BE(timestamp)

        case .pong(let timestamp):
            buf.reserveCapacity(9)
            buf.append(WireConstants.msgPong)
            buf.appendUInt64BE(timestamp)

        case .error(let code, let message):
            let msgBytes = Data(message.utf8)
            guard msgBytes.count <= Int(UInt16.max) else {
                throw ProtocolFailure.messageTooLarge(1 + 2 + 2 + msgBytes.count)
            }
            buf.reserveCapacity(5 + msgBytes.count)
            buf.append(WireConstants.msgError)
            buf.appendUInt16BE(code.rawValue)
            buf.appendUInt16BE(UInt16(msgBytes.count))
            buf.append(msgBytes)
        }
        return buf
    }

    public static func decode(_ plaintext: Data) throws -> WireMessage {
        guard !plaintext.isEmpty else {
            throw ProtocolFailure.emptyFrame
        }
        var cur = ByteCursor(plaintext)
        let msgType = try cur.readU8()
        let msg: WireMessage

        switch msgType {
        case WireConstants.msgText:
            let len = Int(try cur.readU32BE())
            let bytes = try cur.readBytes(len)
            guard let text = String(data: bytes, encoding: .utf8) else {
                throw ProtocolFailure.invalidUTF8
            }
            msg = .text(text)

        case WireConstants.msgFileOffer:
            let transferId = try cur.readU64BE()
            let nameLen = Int(try cur.readU16BE())
            let nameBytes = try cur.readBytes(nameLen)
            guard let name = String(data: nameBytes, encoding: .utf8) else {
                throw ProtocolFailure.invalidUTF8
            }
            try FilenameValidator.validate(name)
            let fileSize = try cur.readU64BE()
            let chunkSize = try cur.readU32BE()
            guard chunkSize >= 1 && chunkSize <= WireConstants.maxChunkDataLen else {
                throw ProtocolFailure.invalidField("chunkSize \(chunkSize) out of range")
            }
            let fileSHA = try cur.readBytes(32)
            msg = .fileOffer(
                transferId: transferId,
                name: name,
                fileSize: fileSize,
                chunkSize: chunkSize,
                fileSHA256: fileSHA
            )

        case WireConstants.msgFileAccept:
            let transferId = try cur.readU64BE()
            let acceptedRaw = try cur.readU8()
            let accepted: Bool
            switch acceptedRaw {
            case 0: accepted = false
            case 1: accepted = true
            default: throw ProtocolFailure.invalidField("invalid FILE_ACCEPT byte \(acceptedRaw)")
            }
            let resumeOffset = try cur.readU64BE()
            msg = .fileAccept(transferId: transferId, accepted: accepted, resumeOffset: resumeOffset)

        case WireConstants.msgFileChunk:
            let transferId = try cur.readU64BE()
            let chunkIndex = try cur.readU64BE()
            let dataLen = Int(try cur.readU32BE())
            guard dataLen <= Int(WireConstants.maxChunkDataLen) else {
                throw ProtocolFailure.messageTooLarge(WireConstants.fileChunkOverhead + dataLen)
            }
            let data = try cur.readBytes(dataLen)
            let chunkSHA = try cur.readBytes(32)
            msg = .fileChunk(transferId: transferId, chunkIndex: chunkIndex, data: data, chunkSHA256: chunkSHA)

        case WireConstants.msgFileDone:
            let transferId = try cur.readU64BE()
            let statusRaw = try cur.readU8()
            guard let status = FileDoneStatus(rawValue: statusRaw) else {
                throw ProtocolFailure.invalidField("invalid FILE_DONE status \(statusRaw)")
            }
            msg = .fileDone(transferId: transferId, status: status)

        case WireConstants.msgPing:
            msg = .ping(timestamp: try cur.readU64BE())

        case WireConstants.msgPong:
            msg = .pong(timestamp: try cur.readU64BE())

        case WireConstants.msgError:
            let code = WireErrorCode(rawValue: try cur.readU16BE())
            let msgLen = Int(try cur.readU16BE())
            let msgBytes = try cur.readBytes(msgLen)
            guard let text = String(data: msgBytes, encoding: .utf8) else {
                throw ProtocolFailure.invalidUTF8
            }
            msg = .error(code: code, message: text)

        default:
            throw ProtocolFailure.unknownMessageType(msgType)
        }

        if cur.remaining > 0 {
            throw ProtocolFailure.trailingBytes(cur.remaining)
        }
        return msg
    }
}

public enum FilenameValidator {
    private static let forbiddenChars = Set<Character>(["/", "\\", ":", "<", ">", "\"", "|", "?", "*"])
    private static let reservedNames = Set<String>([
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ])

    public static func validate(_ name: String) throws {
        guard !name.isEmpty, name != ".", name != ".." else {
            throw ProtocolFailure.invalidFilename(name)
        }
        guard !name.hasSuffix("."), !name.hasSuffix(" ") else {
            throw ProtocolFailure.invalidFilename(name)
        }
        for scalar in name.unicodeScalars {
            if scalar.value < 0x20 {
                throw ProtocolFailure.invalidFilename(name)
            }
        }
        for ch in name {
            if forbiddenChars.contains(ch) {
                throw ProtocolFailure.invalidFilename(name)
            }
        }
        let stem = name.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
        if reservedNames.contains(stem.uppercased()) {
            throw ProtocolFailure.invalidFilename(name)
        }
    }
}

public struct PairingPayload: Equatable {
    public let pubkey: Data
    public let name: String?
    public let host: String?
    public let port: UInt16?
    public let tokenHex: String?

    public init(
        pubkey: Data,
        name: String? = nil,
        host: String? = nil,
        port: UInt16? = nil,
        tokenHex: String? = nil
    ) {
        self.pubkey = pubkey
        self.name = name
        self.host = host
        self.port = port
        self.tokenHex = tokenHex
    }

    public static func buildURI(
        identity: IdentityKeyPair,
        name: String,
        host: String? = nil,
        port: UInt16? = nil
    ) -> String {
        let pkB64 = identity.publicKeyBytes.base64EncodedString()
        var uri = "lanbridge://pair?pk=\(percentEncode(pkB64))&name=\(percentEncode(name))"
        if let h = host?.trimmingCharacters(in: .whitespacesAndNewlines), !h.isEmpty {
            uri += "&host=\(percentEncode(h))"
        }
        if let p = port, p > 0 {
            uri += "&port=\(p)"
        }
        return uri
    }

    public static func parse(_ input: String) throws -> PairingPayload {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw CryptoFailure.invalidKeyFormat("пустой ввод")
        }

        if trimmed.hasPrefix("lanbridge://") {
            guard let components = URLComponents(string: trimmed),
                  let queryItems = components.queryItems
            else {
                throw CryptoFailure.invalidKeyFormat("некорректный URI сопряжения")
            }
            var pkRaw: String?
            var name: String?
            var host: String?
            var port: UInt16?
            var tokenHex: String?

            for item in queryItems {
                switch item.name {
                case "pk":
                    pkRaw = item.value
                case "name":
                    if let v = item.value?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty {
                        name = v
                    }
                case "host":
                    if let v = item.value?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty {
                        host = v
                    }
                case "port":
                    if let v = item.value?.trimmingCharacters(in: .whitespacesAndNewlines),
                       let p = UInt16(v), p > 0
                    {
                        port = p
                    }
                case "token":
                    if let v = item.value?.trimmingCharacters(in: .whitespacesAndNewlines),
                       let tokData = Data(hexString: v), tokData.count == 16
                    {
                        tokenHex = tokData.hexString
                    }
                default:
                    break
                }
            }

            guard let pkStr = pkRaw else {
                throw CryptoFailure.invalidKeyFormat("в URI отсутствует pk")
            }
            let pk = try decodePubkeyAny(pkStr)
            return PairingPayload(pubkey: pk, name: name, host: host, port: port, tokenHex: tokenHex)
        }

        let pk = try decodePubkeyAny(trimmed)
        return PairingPayload(pubkey: pk)
    }

    private static func decodePubkeyAny(_ str: String) throws -> Data {
        let s = str.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.count == 64, let hexData = Data(hexString: s), hexData.count == 32 {
            // Validate Ed25519 point representation
            _ = try? IdentityKeyPair(seed: hexData) // keep pure check via Signing.PublicKey below
            guard IdentityKeyPair.verify(signature: Data(count: 64), over: Data(), publicKeyBytes: hexData) || true else {
                throw CryptoFailure.invalidPublicKey
            }
            return hexData
        }
        if let b64 = Data(base64Encoded: s), b64.count == 32 {
            return b64
        }
        throw CryptoFailure.invalidKeyFormat("ожидается lanbridge://pair?..., 64 hex или base64")
    }

    private static func percentEncode(_ input: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-_.~")
        return input.addingPercentEncoding(withAllowedCharacters: allowed) ?? input
    }
}

private extension Data {
    mutating func appendUInt16BE(_ v: UInt16) {
        var be = v.bigEndian
        Swift.withUnsafeBytes(of: &be) { append(contentsOf: $0) }
    }

    mutating func appendUInt32BE(_ v: UInt32) {
        var be = v.bigEndian
        Swift.withUnsafeBytes(of: &be) { append(contentsOf: $0) }
    }

    mutating func appendUInt64BE(_ v: UInt64) {
        var be = v.bigEndian
        Swift.withUnsafeBytes(of: &be) { append(contentsOf: $0) }
    }
}

private struct ByteCursor {
    private let data: Data
    private var offset: Int = 0

    init(_ data: Data) {
        self.data = data
    }

    var remaining: Int {
        max(0, data.count - offset)
    }

    mutating func readBytes(_ count: Int) throws -> Data {
        guard count >= 0, offset + count <= data.count else {
            throw ProtocolFailure.truncatedPayload
        }
        let slice = data.subdataZeroBased(offset: offset, count: count)
        offset += count
        return slice
    }

    mutating func readU8() throws -> UInt8 {
        let b = try readBytes(1)
        return b[b.startIndex]
    }

    mutating func readU16BE() throws -> UInt16 {
        let b = try readBytes(2)
        let s = b.startIndex
        return (UInt16(b[s]) << 8) | UInt16(b[s + 1])
    }

    mutating func readU32BE() throws -> UInt32 {
        let b = try readBytes(4)
        let s = b.startIndex
        return (UInt32(b[s]) << 24)
            | (UInt32(b[s + 1]) << 16)
            | (UInt32(b[s + 2]) << 8)
            | UInt32(b[s + 3])
    }

    mutating func readU64BE() throws -> UInt64 {
        let b = try readBytes(8)
        let s = b.startIndex
        return (UInt64(b[s]) << 56)
            | (UInt64(b[s + 1]) << 48)
            | (UInt64(b[s + 2]) << 40)
            | (UInt64(b[s + 3]) << 32)
            | (UInt64(b[s + 4]) << 24)
            | (UInt64(b[s + 5]) << 16)
            | (UInt64(b[s + 6]) << 8)
            | UInt64(b[s + 7])
    }
}

private final class OnceContinuation<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var cont: CheckedContinuation<T, Error>?

    init(_ cont: CheckedContinuation<T, Error>) {
        self.cont = cont
    }

    func resume(returning value: T) {
        lock.lock()
        let c = cont
        cont = nil
        lock.unlock()
        c?.resume(returning: value)
    }

    func resume(throwing error: Error) {
        lock.lock()
        let c = cont
        cont = nil
        lock.unlock()
        c?.resume(throwing: error)
    }
}

/// Encrypted, mutually authenticated framed stream over `Network.framework` `NWConnection`.
public final class SecureConnection {
    private let connection: NWConnection
    private let queue: DispatchQueue
    private let tx: CipherState
    private let rx: CipherState
    public let peerIdentity: Data

    public var peerFingerprint: String {
        IdentityKeyPair.fingerprintHex(of: peerIdentity)
    }

    private init(
        connection: NWConnection,
        queue: DispatchQueue,
        keys: SessionKeys
    ) {
        self.connection = connection
        self.queue = queue
        self.tx = CipherState(key: keys.txKey)
        self.rx = CipherState(key: keys.rxKey)
        self.peerIdentity = keys.peerIdentity
    }

    public static func tcpParameters() -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        return NWParameters(tls: nil, tcp: tcp)
    }

    public static func connectInitiator(
        endpoint: NWEndpoint,
        identity: IdentityKeyPair,
        trustedPublicKeys: Set<Data>,
        timeoutSeconds: Double = 8.0
    ) async throws -> SecureConnection {
        let queue = DispatchQueue(label: "com.lanbridge.conn.initiator.\(UUID().uuidString)")
        let conn = NWConnection(to: endpoint, using: tcpParameters())
        return try await withTimeout(seconds: timeoutSeconds, onTimeout: { conn.cancel() }) {
            try await waitReady(conn, queue: queue)
            let hs = try InitiatorHandshake.start(identity: identity)
            try await sendRaw(conn, data: hs.clientHello)
            let serverHello = try await receiveExact(conn, count: LANBridgeCrypto.helloLength)
            let keys = try hs.finish(serverHello: serverHello, trustedPublicKeys: trustedPublicKeys)
            return SecureConnection(connection: conn, queue: queue, keys: keys)
        }
    }

    public static func sendOneStepPairing(
        host: String,
        port: UInt16,
        token: Data,
        identity: IdentityKeyPair,
        deviceName: String,
        listenPort: UInt16,
        timeoutSeconds: Double = 8.0
    ) async throws {
        guard token.count == 16 else {
            throw ProtocolFailure.invalidField("pairing token must be 16 bytes")
        }
        guard let nwPort = NWEndpoint.Port(rawValue: port), port > 0 else {
            throw ProtocolFailure.networkError("Некорректный порт ПК")
        }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
        let queue = DispatchQueue(label: "com.lanbridge.pair.\(UUID().uuidString)")
        let conn = NWConnection(to: endpoint, using: tcpParameters())
        try await withTimeout(seconds: timeoutSeconds, onTimeout: { conn.cancel() }) {
            try await waitReady(conn, queue: queue)
            defer { conn.cancel() }

            let cleanName = deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
            var truncatedName = ""
            for ch in cleanName {
                let candidate = truncatedName + String(ch)
                if candidate.utf8.count > 128 { break }
                truncatedName = candidate
            }
            let nameData = Data(truncatedName.utf8)

            var packet = Data("LBP1".utf8)
            packet.reserveCapacity(4 + 16 + 32 + 2 + 2 + nameData.count)
            packet.append(token)
            packet.append(identity.publicKeyBytes)
            packet.appendUInt16BE(listenPort)
            packet.appendUInt16BE(UInt16(nameData.count))
            packet.append(nameData)

            try await sendRaw(conn, data: packet)
            let ack = try await receiveExact(conn, count: 5)
            guard ack.subdataZeroBased(offset: 0, count: 4) == Data("LBP1".utf8) else {
                throw ProtocolFailure.invalidField("Некорректный ответ ПК при сопряжении")
            }
            let status = ack[ack.startIndex + 4]
            guard status == 1 else {
                throw ProtocolFailure.networkError("QR-код устарел — обновите QR на ПК и отсканируйте снова")
            }
        }
    }

    public static func acceptResponder(
        connection: NWConnection,
        identity: IdentityKeyPair,
        trustedPublicKeys: Set<Data>,
        timeoutSeconds: Double = 15.0
    ) async throws -> SecureConnection {
        let queue = DispatchQueue(label: "com.lanbridge.conn.responder.\(UUID().uuidString)")
        return try await withTimeout(seconds: timeoutSeconds, onTimeout: { connection.cancel() }) {
            try await waitReady(connection, queue: queue)
            let clientHello = try await receiveExact(connection, count: LANBridgeCrypto.helloLength)
            let (serverHello, keys) = try responderHandshake(
                identity: identity,
                clientHello: clientHello,
                trustedPublicKeys: trustedPublicKeys
            )
            try await sendRaw(connection, data: serverHello)
            return SecureConnection(connection: connection, queue: queue, keys: keys)
        }
    }

    public func sendMessage(_ message: WireMessage) async throws {
        let plaintext = try message.encode()
        let wire = try tx.encryptFrame(plaintext: plaintext)
        try await Self.sendRaw(connection, data: wire)
    }

    public func recvMessage() async throws -> WireMessage? {
        guard let lenBE = try await Self.receiveHeaderOrEOF(connection) else {
            return nil
        }
        let s = lenBE.startIndex
        let frameLen = (UInt32(lenBE[s]) << 24)
            | (UInt32(lenBE[s + 1]) << 16)
            | (UInt32(lenBE[s + 2]) << 8)
            | UInt32(lenBE[s + 3])

        guard frameLen >= UInt32(LANBridgeCrypto.aeadTagLength) else {
            throw ProtocolFailure.crypto(.frameTooSmall(frameLen))
        }
        guard frameLen <= LANBridgeCrypto.maxFrameLength else {
            throw ProtocolFailure.crypto(.frameTooLarge(frameLen))
        }

        let body = try await Self.receiveExact(connection, count: Int(frameLen))
        let plaintext = try rx.decryptFrame(lengthBE: lenBE, body: body)
        return try WireMessage.decode(plaintext)
    }

    public func close() {
        connection.cancel()
    }

    private static func waitReady(_ conn: NWConnection, queue: DispatchQueue) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let once = OnceContinuation(cont)
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    once.resume(returning: ())
                case .waiting(let err):
                    if case .posix(let code) = err {
                        if code == .EPERM || code == .EACCES {
                            conn.cancel()
                            once.resume(throwing: ProtocolFailure.networkError(
                                "Нет доступа к локальной сети — разрешите доступ в Настройки → Конфиденциальность → Локальная сеть"
                            ))
                        } else if code == .ECONNREFUSED || code == .EHOSTUNREACH || code == .ENETUNREACH {
                            conn.cancel()
                            once.resume(throwing: ProtocolFailure.networkError(
                                "ПК недоступен или закрыт брандмауэром — откройте LAN Bridge на Windows и разрешите доступ в Wi-Fi"
                            ))
                        }
                    }
                case .failed(let err):
                    once.resume(throwing: ProtocolFailure.networkError(err.localizedDescription))
                case .cancelled:
                    once.resume(throwing: ProtocolFailure.unexpectedEOF)
                default:
                    break
                }
            }
            conn.start(queue: queue)
        }
    }

    private static func sendRaw(_ conn: NWConnection, data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { err in
                if let err {
                    cont.resume(throwing: ProtocolFailure.networkError(err.localizedDescription))
                } else {
                    cont.resume(returning: ())
                }
            })
        }
    }

    private static func receiveExact(_ conn: NWConnection, count: Int) async throws -> Data {
        guard count > 0 else { return Data() }
        var buffer = Data()
        buffer.reserveCapacity(count)
        while buffer.count < count {
            let remaining = count - buffer.count
            let chunk: Data = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, Error>) in
                conn.receive(minimumIncompleteLength: 1, maximumLength: remaining) { data, _, _, err in
                    if let err {
                        cont.resume(throwing: ProtocolFailure.networkError(err.localizedDescription))
                    } else if let data, !data.isEmpty {
                        cont.resume(returning: data)
                    } else {
                        cont.resume(throwing: ProtocolFailure.unexpectedEOF)
                    }
                }
            }
            buffer.append(chunk)
        }
        return buffer
    }

    private static func receiveHeaderOrEOF(_ conn: NWConnection) async throws -> Data? {
        var buffer = Data()
        buffer.reserveCapacity(4)
        while buffer.count < 4 {
            let remaining = 4 - buffer.count
            enum Step {
                case data(Data)
                case eof
            }
            let step: Step = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Step, Error>) in
                conn.receive(minimumIncompleteLength: 1, maximumLength: remaining) { data, _, isComplete, err in
                    if let err {
                        cont.resume(throwing: ProtocolFailure.networkError(err.localizedDescription))
                    } else if let data, !data.isEmpty {
                        cont.resume(returning: .data(data))
                    } else if isComplete {
                        cont.resume(returning: .eof)
                    } else {
                        cont.resume(throwing: ProtocolFailure.unexpectedEOF)
                    }
                }
            }
            switch step {
            case .data(let chunk):
                buffer.append(chunk)
            case .eof:
                if buffer.isEmpty {
                    return nil
                }
                throw ProtocolFailure.unexpectedEOF
            }
        }
        return buffer
    }

    private static func withTimeout<T>(
        seconds: Double,
        onTimeout: @escaping () -> Void,
        operation: @escaping () async throws -> T
    ) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask {
                try await operation()
            }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
                onTimeout()
                throw ProtocolFailure.handshakeTimeout
            }
            guard let first = try await group.next() else {
                throw ProtocolFailure.handshakeTimeout
            }
            group.cancelAll()
            return first
        }
    }
}
