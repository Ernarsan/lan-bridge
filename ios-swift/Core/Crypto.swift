import CryptoKit
import Foundation
import Security

public enum LANBridgeCrypto {
    public static let magic = Data([0x4C, 0x42, 0x52, 0x31]) // "LBR1"
    public static let clientSigDomain = Data("LBR1-C".utf8)
    public static let serverSigDomain = Data("LBR1-S".utf8)
    public static let helloLength = 132
    public static let hkdfInfoC2S = Data("lanbridge-v1-c2s".utf8)
    public static let hkdfInfoS2C = Data("lanbridge-v1-s2c".utf8)
    public static let aeadTagLength = 16
    public static let maxFrameLength: UInt32 = 4_194_304
    public static let maxPlaintextLength = Int(maxFrameLength) - aeadTagLength
}

public enum CryptoFailure: Error, LocalizedError, Equatable {
    case invalidHelloLength(Int)
    case invalidMagic(Data)
    case untrustedPeer(String)
    case invalidPublicKey
    case invalidSignature
    case nonContributorySharedSecret
    case frameTooLarge(UInt32)
    case frameTooSmall(UInt32)
    case aeadEncryptFailed
    case aeadDecryptFailed
    case nonceOverflow
    case invalidKeyFormat(String)

    public var errorDescription: String? {
        switch self {
        case .invalidHelloLength(let len):
            return "Неверная длина HELLO: \(len) байт"
        case .invalidMagic(let magic):
            return "Неверный magic протокола: \(magic.hexString)"
        case .untrustedPeer(let fp):
            return "Неизвестное устройство (fp=\(fp))"
        case .invalidPublicKey:
            return "Некорректный публичный ключ"
        case .invalidSignature:
            return "Ошибка проверки подписи Ed25519"
        case .nonContributorySharedSecret:
            return "Вырожденный общий секрет X25519"
        case .frameTooLarge(let len):
            return "Фрейм слишком большой: \(len) байт"
        case .frameTooSmall(let len):
            return "Фрейм слишком маленький: \(len) байт"
        case .aeadEncryptFailed:
            return "Ошибка шифрования ChaCha20-Poly1305"
        case .aeadDecryptFailed:
            return "Ошибка расшифровки или проверки тега ChaCha20-Poly1305"
        case .nonceOverflow:
            return "Переполнение счётчика nonce"
        case .invalidKeyFormat(let msg):
            return "Некорректный формат ключа: \(msg)"
        }
    }
}

public extension Data {
    /// Safe zero-based slicing helper immune to non-zero `startIndex` on `Data` slices.
    func subdataZeroBased(offset: Int, count: Int) -> Data {
        let s = startIndex
        return Data(self[(s + offset) ..< (s + offset + count)])
    }

    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }

    init?(hexString: String) {
        let cleaned = hexString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count % 2 == 0 else { return nil }
        var bytes = Data()
        bytes.reserveCapacity(cleaned.count / 2)
        var idx = cleaned.startIndex
        while idx < cleaned.endIndex {
            let nextIdx = cleaned.index(idx, offsetBy: 2)
            guard let byte = UInt8(cleaned[idx..<nextIdx], radix: 16) else {
                return nil
            }
            bytes.append(byte)
            idx = nextIdx
        }
        self = bytes
    }
}

/// Long-term Ed25519 device identity key pair (TOFU).
public struct IdentityKeyPair {
    private let signingKey: Curve25519.Signing.PrivateKey

    public init() {
        self.signingKey = Curve25519.Signing.PrivateKey()
    }

    public init(seed: Data) throws {
        guard seed.count == 32 else {
            throw CryptoFailure.invalidKeyFormat("seed должен быть 32 байта")
        }
        do {
            self.signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        } catch {
            throw CryptoFailure.invalidKeyFormat(error.localizedDescription)
        }
    }

    public var seedBytes: Data {
        signingKey.rawRepresentation
    }

    public var publicKeyBytes: Data {
        signingKey.publicKey.rawRepresentation
    }

    public var fingerprintHex: String {
        Self.fingerprintHex(of: publicKeyBytes)
    }

    public func sign(_ message: Data) throws -> Data {
        try signingKey.signature(for: message)
    }

    public static func verify(signature: Data, over message: Data, publicKeyBytes: Data) -> Bool {
        guard publicKeyBytes.count == 32, signature.count == 64 else {
            return false
        }
        guard let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyBytes) else {
            return false
        }
        return pub.isValidSignature(signature, for: message)
    }

    public static func fingerprintHex(of publicKeyBytes: Data) -> String {
        let digest = sha256(publicKeyBytes)
        return digest.subdataZeroBased(offset: 0, count: 8).hexString
    }

    public static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }
}

public struct SessionKeys {
    public let txKey: SymmetricKey
    public let rxKey: SymmetricKey
    public let peerIdentity: Data

    public init(txKey: SymmetricKey, rxKey: SymmetricKey, peerIdentity: Data) {
        self.txKey = txKey
        self.rxKey = rxKey
        self.peerIdentity = peerIdentity
    }
}

/// Initiator side of the 2-message LAN Bridge v1 handshake.
public final class InitiatorHandshake {
    private let ephemeralSecret: Curve25519.KeyAgreement.PrivateKey
    public let ephemeralPublicKey: Data
    public let clientHello: Data

    private init(
        ephemeralSecret: Curve25519.KeyAgreement.PrivateKey,
        ephemeralPublicKey: Data,
        clientHello: Data
    ) {
        self.ephemeralSecret = ephemeralSecret
        self.ephemeralPublicKey = ephemeralPublicKey
        self.clientHello = clientHello
    }

    public static func start(
        identity: IdentityKeyPair,
        ephemeralPrivateKey: Curve25519.KeyAgreement.PrivateKey = Curve25519.KeyAgreement.PrivateKey()
    ) throws -> InitiatorHandshake {
        let ePub = ephemeralPrivateKey.publicKey.rawRepresentation
        let ikPub = identity.publicKeyBytes

        var sigInput = Data()
        sigInput.reserveCapacity(70)
        sigInput.append(LANBridgeCrypto.clientSigDomain)
        sigInput.append(ikPub)
        sigInput.append(ePub)
        let sigI = try identity.sign(sigInput)

        var hello = Data()
        hello.reserveCapacity(LANBridgeCrypto.helloLength)
        hello.append(LANBridgeCrypto.magic)
        hello.append(ikPub)
        hello.append(ePub)
        hello.append(sigI)

        return InitiatorHandshake(
            ephemeralSecret: ephemeralPrivateKey,
            ephemeralPublicKey: ePub,
            clientHello: hello
        )
    }

    public func finish(serverHello: Data, trustedPublicKeys: Set<Data>) throws -> SessionKeys {
        guard serverHello.count == LANBridgeCrypto.helloLength else {
            throw CryptoFailure.invalidHelloLength(serverHello.count)
        }
        let magic = serverHello.subdataZeroBased(offset: 0, count: 4)
        guard magic == LANBridgeCrypto.magic else {
            throw CryptoFailure.invalidMagic(magic)
        }

        let ikRPub = serverHello.subdataZeroBased(offset: 4, count: 32)
        let eRPub = serverHello.subdataZeroBased(offset: 36, count: 32)
        let sigR = serverHello.subdataZeroBased(offset: 68, count: 64)

        guard trustedPublicKeys.contains(ikRPub) else {
            throw CryptoFailure.untrustedPeer(IdentityKeyPair.fingerprintHex(of: ikRPub))
        }

        var sigInput = Data()
        sigInput.reserveCapacity(102)
        sigInput.append(LANBridgeCrypto.serverSigDomain)
        sigInput.append(ikRPub)
        sigInput.append(eRPub)
        sigInput.append(ephemeralPublicKey)

        guard IdentityKeyPair.verify(signature: sigR, over: sigInput, publicKeyBytes: ikRPub) else {
            throw CryptoFailure.invalidSignature
        }

        let peerEphemeral: Curve25519.KeyAgreement.PublicKey
        do {
            peerEphemeral = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: eRPub)
        } catch {
            throw CryptoFailure.invalidPublicKey
        }

        let shared = try ephemeralSecret.sharedSecretFromKeyAgreement(with: peerEphemeral)
        let nonZero = shared.withUnsafeBytes { raw in raw.contains(where: { $0 != 0 }) }
        guard nonZero else {
            throw CryptoFailure.nonContributorySharedSecret
        }

        let (kC2S, kS2C) = deriveSessionKeys(
            sharedSecret: shared,
            clientHello: clientHello,
            serverHello: serverHello
        )
        return SessionKeys(txKey: kC2S, rxKey: kS2C, peerIdentity: ikRPub)
    }
}

/// Executes the Responder side of the handshake given a received `CLIENT_HELLO`.
public func responderHandshake(
    identity: IdentityKeyPair,
    clientHello: Data,
    trustedPublicKeys: Set<Data>,
    ephemeralPrivateKey: Curve25519.KeyAgreement.PrivateKey = Curve25519.KeyAgreement.PrivateKey()
) throws -> (serverHello: Data, keys: SessionKeys) {
    guard clientHello.count == LANBridgeCrypto.helloLength else {
        throw CryptoFailure.invalidHelloLength(clientHello.count)
    }
    let magic = clientHello.subdataZeroBased(offset: 0, count: 4)
    guard magic == LANBridgeCrypto.magic else {
        throw CryptoFailure.invalidMagic(magic)
    }

    let ikIPub = clientHello.subdataZeroBased(offset: 4, count: 32)
    let eIPub = clientHello.subdataZeroBased(offset: 36, count: 32)
    let sigI = clientHello.subdataZeroBased(offset: 68, count: 64)

    guard trustedPublicKeys.contains(ikIPub) else {
        throw CryptoFailure.untrustedPeer(IdentityKeyPair.fingerprintHex(of: ikIPub))
    }

    var clientSigInput = Data()
    clientSigInput.reserveCapacity(70)
    clientSigInput.append(LANBridgeCrypto.clientSigDomain)
    clientSigInput.append(ikIPub)
    clientSigInput.append(eIPub)

    guard IdentityKeyPair.verify(signature: sigI, over: clientSigInput, publicKeyBytes: ikIPub) else {
        throw CryptoFailure.invalidSignature
    }

    let eRPub = ephemeralPrivateKey.publicKey.rawRepresentation
    let ikRPub = identity.publicKeyBytes

    var serverSigInput = Data()
    serverSigInput.reserveCapacity(102)
    serverSigInput.append(LANBridgeCrypto.serverSigDomain)
    serverSigInput.append(ikRPub)
    serverSigInput.append(eRPub)
    serverSigInput.append(eIPub)
    let sigR = try identity.sign(serverSigInput)

    var serverHello = Data()
    serverHello.reserveCapacity(LANBridgeCrypto.helloLength)
    serverHello.append(LANBridgeCrypto.magic)
    serverHello.append(ikRPub)
    serverHello.append(eRPub)
    serverHello.append(sigR)

    let peerEphemeral: Curve25519.KeyAgreement.PublicKey
    do {
        peerEphemeral = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: eIPub)
    } catch {
        throw CryptoFailure.invalidPublicKey
    }

    let shared = try ephemeralPrivateKey.sharedSecretFromKeyAgreement(with: peerEphemeral)
    let nonZero = shared.withUnsafeBytes { raw in raw.contains(where: { $0 != 0 }) }
    guard nonZero else {
        throw CryptoFailure.nonContributorySharedSecret
    }

    let (kC2S, kS2C) = deriveSessionKeys(
        sharedSecret: shared,
        clientHello: clientHello,
        serverHello: serverHello
    )
    return (
        serverHello: serverHello,
        keys: SessionKeys(txKey: kS2C, rxKey: kC2S, peerIdentity: ikIPub)
    )
}

public func deriveSessionKeys(
    sharedSecret: SharedSecret,
    clientHello: Data,
    serverHello: Data
) -> (kC2S: SymmetricKey, kS2C: SymmetricKey) {
    var transcript = Data()
    transcript.reserveCapacity(clientHello.count + serverHello.count)
    transcript.append(clientHello)
    transcript.append(serverHello)
    let transcriptHash = IdentityKeyPair.sha256(transcript)

    let kC2S = sharedSecret.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: transcriptHash,
        sharedInfo: LANBridgeCrypto.hkdfInfoC2S,
        outputByteCount: 32
    )
    let kS2C = sharedSecret.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: transcriptHash,
        sharedInfo: LANBridgeCrypto.hkdfInfoS2C,
        outputByteCount: 32
    )
    return (kC2S, kS2C)
}

/// Directional IETF ChaCha20-Poly1305 AEAD state with monotonic 64-bit counter.
public final class CipherState {
    private let key: SymmetricKey
    public private(set) var counter: UInt64 = 0

    public init(key: SymmetricKey) {
        self.key = key
    }

    public static func makeNonce(counter: UInt64) throws -> ChaChaPoly.Nonce {
        var bytes = Data(repeating: 0, count: 12)
        var be = counter.bigEndian
        withUnsafeBytes(of: &be) { raw in
            bytes.replaceSubrange(4..<12, with: raw)
        }
        return try ChaChaPoly.Nonce(data: bytes)
    }

    /// Encrypts `plaintext` into `[lengthBE(4) || ciphertext || tag(16)]` with `lengthBE` as AAD.
    public func encryptFrame(plaintext: Data) throws -> Data {
        guard plaintext.count <= LANBridgeCrypto.maxPlaintextLength else {
            let total = min(
                UInt64(plaintext.count) + UInt64(LANBridgeCrypto.aeadTagLength),
                UInt64(UInt32.max)
            )
            throw CryptoFailure.frameTooLarge(UInt32(total))
        }
        guard counter < UInt64.max else {
            throw CryptoFailure.nonceOverflow
        }

        let frameLen = UInt32(plaintext.count + LANBridgeCrypto.aeadTagLength)
        var lengthBE = Data(count: 4)
        var beLen = frameLen.bigEndian
        withUnsafeBytes(of: &beLen) { raw in
            lengthBE.replaceSubrange(0..<4, with: raw)
        }

        let nonce = try Self.makeNonce(counter: counter)
        counter += 1

        let sealed: ChaChaPoly.SealedBox
        do {
            sealed = try ChaChaPoly.seal(
                plaintext,
                using: key,
                nonce: nonce,
                authenticating: lengthBE
            )
        } catch {
            throw CryptoFailure.aeadEncryptFailed
        }

        var wire = Data()
        wire.reserveCapacity(4 + Int(frameLen))
        wire.append(lengthBE)
        wire.append(sealed.ciphertext)
        wire.append(sealed.tag)
        return wire
    }

    /// Decrypts `[ciphertext || tag(16)]` using `lengthBE` (4 bytes) as AAD.
    public func decryptFrame(lengthBE: Data, body: Data) throws -> Data {
        guard lengthBE.count == 4 else {
            throw CryptoFailure.aeadDecryptFailed
        }
        let s = lengthBE.startIndex
        let frameLen = (UInt32(lengthBE[s]) << 24)
            | (UInt32(lengthBE[s + 1]) << 16)
            | (UInt32(lengthBE[s + 2]) << 8)
            | UInt32(lengthBE[s + 3])

        guard frameLen >= UInt32(LANBridgeCrypto.aeadTagLength) else {
            throw CryptoFailure.frameTooSmall(frameLen)
        }
        guard frameLen <= LANBridgeCrypto.maxFrameLength else {
            throw CryptoFailure.frameTooLarge(frameLen)
        }
        guard body.count == Int(frameLen) else {
            throw CryptoFailure.aeadDecryptFailed
        }
        guard counter < UInt64.max else {
            throw CryptoFailure.nonceOverflow
        }

        let nonce = try Self.makeNonce(counter: counter)
        counter += 1

        let ptLen = body.count - LANBridgeCrypto.aeadTagLength
        let ciphertext = body.subdataZeroBased(offset: 0, count: ptLen)
        let tag = body.subdataZeroBased(offset: ptLen, count: LANBridgeCrypto.aeadTagLength)

        do {
            let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            return try ChaChaPoly.open(box, using: key, authenticating: lengthBE)
        } catch {
            throw CryptoFailure.aeadDecryptFailed
        }
    }
}

public struct TrustedDevice: Codable, Identifiable, Equatable {
    public var id: String { pubkeyHex }
    public var name: String
    public var pubkeyHex: String
    public var lastHost: String?
    public var lastPort: UInt16?

    public var fingerprintHex: String {
        guard let raw = Data(hexString: pubkeyHex), raw.count == 32 else {
            return "invalid"
        }
        return IdentityKeyPair.fingerprintHex(of: raw)
    }

    public init(name: String, pubkeyHex: String, lastHost: String? = nil, lastPort: UInt16? = nil) {
        self.name = name
        self.pubkeyHex = pubkeyHex.lowercased()
        self.lastHost = lastHost
        self.lastPort = lastPort
    }
}

/// Keychain storage for device Ed25519 identity and TOFU trusted peers,
/// falling back to `UserDefaults` if entitlements are unavailable (unsigned simulator tests).
public enum KeychainStore {
    private static let service = "com.lanbridge.app"
    private static let identityAccount = "identity_ed25519_seed"
    private static let trustedAccount = "trusted_devices_v1"

    public static func loadOrCreateIdentity() -> IdentityKeyPair {
        if let seed = readData(account: identityAccount),
           let id = try? IdentityKeyPair(seed: seed)
        {
            return id
        }
        let fresh = IdentityKeyPair()
        saveData(fresh.seedBytes, account: identityAccount)
        return fresh
    }

    public static func regenerateIdentity() -> IdentityKeyPair {
        let fresh = IdentityKeyPair()
        saveData(fresh.seedBytes, account: identityAccount)
        return fresh
    }

    public static func loadTrustedDevices() -> [TrustedDevice] {
        guard let data = readData(account: trustedAccount),
              let decoded = try? JSONDecoder().decode([TrustedDevice].self, from: data)
        else {
            return []
        }
        return decoded
    }

    public static func saveTrustedDevices(_ devices: [TrustedDevice]) {
        guard let data = try? JSONEncoder().encode(devices) else { return }
        saveData(data, account: trustedAccount)
    }

    private static func readData(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess, let data = result as? Data {
            return data
        }
        if status == errSecMissingEntitlement {
            return UserDefaults.standard.data(forKey: "\(service).\(account)")
        }
        return nil
    }

    private static func saveData(_ data: Data, account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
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
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            if addStatus == errSecMissingEntitlement {
                UserDefaults.standard.set(data, forKey: "\(service).\(account)")
            }
        } else if updateStatus == errSecMissingEntitlement {
            UserDefaults.standard.set(data, forKey: "\(service).\(account)")
        }
    }
}
