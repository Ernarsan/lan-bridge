import CryptoKit
import Foundation
import XCTest
@testable import LANBridge

private struct TestVectorsV1: Decodable {
    let protocol_version: Int
    let magic_hex: String
    let mdns_service_type: String
    let identities: IdentityVectors
    let pairing: PairingVector
    let handshake: HandshakeVectors
    let messages: MessageVectors
    let aead_frames: [AeadFrameVector]
}

private struct IdentityVectors: Decodable {
    let initiator_seed_hex: String
    let initiator_pubkey_hex: String
    let initiator_fingerprint: String
    let responder_seed_hex: String
    let responder_pubkey_hex: String
    let responder_fingerprint: String
}

private struct PairingVector: Decodable {
    let uri: String
    let pubkey_hex: String
    let name: String
    let host: String
    let port: UInt16
}

private struct HandshakeVectors: Decodable {
    let e_i_priv_hex: String
    let e_i_pub_hex: String
    let e_r_priv_hex: String
    let e_r_pub_hex: String
    let client_sig_input_hex: String
    let sig_i_hex: String
    let client_hello_hex: String
    let server_sig_input_hex: String
    let sig_r_hex: String
    let server_hello_hex: String
    let shared_secret_hex: String
    let transcript_hash_hex: String
    let k_c2s_hex: String
    let k_s2c_hex: String
}

private struct TextVector: Decodable {
    let text: String
    let plaintext_hex: String
}

private struct FileOfferVector: Decodable {
    let transfer_id: UInt64
    let name: String
    let file_size: UInt64
    let chunk_size: UInt32
    let file_sha256_hex: String
    let plaintext_hex: String
}

private struct FileAcceptVector: Decodable {
    let transfer_id: UInt64
    let accepted: Bool
    let resume_offset: UInt64
    let plaintext_hex: String
}

private struct FileChunkVector: Decodable {
    let transfer_id: UInt64
    let chunk_index: UInt64
    let data_hex: String
    let chunk_sha256_hex: String
    let plaintext_hex: String
}

private struct FileDoneVector: Decodable {
    let transfer_id: UInt64
    let status: UInt8
    let plaintext_hex: String
}

private struct PingPongVector: Decodable {
    let timestamp: UInt64
    let plaintext_hex: String
}

private struct ErrorVector: Decodable {
    let code: UInt16
    let message: String
    let plaintext_hex: String
}

private struct MessageVectors: Decodable {
    let text: TextVector
    let file_offer: FileOfferVector
    let file_accept: FileAcceptVector
    let file_chunk: FileChunkVector
    let file_done_ok: FileDoneVector
    let file_done_mismatch: FileDoneVector
    let ping: PingPongVector
    let pong: PingPongVector
    let error: ErrorVector
}

private struct AeadFrameVector: Decodable {
    let direction: String
    let counter: UInt64
    let nonce_hex: String
    let aad_hex: String
    let plaintext_hex: String
    let wire_frame_hex: String
    let message_kind: String
}

final class LANBridgeVectorTests: XCTestCase {
    private func loadVectors() throws -> TestVectorsV1 {
        let bundle = Bundle(for: LANBridgeVectorTests.self)
        let url = try XCTUnwrap(
            bundle.url(forResource: "lanbridge_v1_vectors", withExtension: "json"),
            "lanbridge_v1_vectors.json missing from test bundle"
        )
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(TestVectorsV1.self, from: data)
    }

    private func dataFromHex(_ hex: String) throws -> Data {
        try XCTUnwrap(Data(hexString: hex), "invalid hex: \(hex)")
    }

    private func keyBytes(_ key: SymmetricKey) -> Data {
        key.withUnsafeBytes { Data($0) }
    }

    func testIdentityAndFingerprintsMatchRust() throws {
        let v = try loadVectors()
        XCTAssertEqual(v.protocol_version, 1)
        XCTAssertEqual(v.magic_hex, LANBridgeCrypto.magic.hexString)
        XCTAssertEqual(v.mdns_service_type, "_drop._tcp")

        let initId = try IdentityKeyPair(seed: try dataFromHex(v.identities.initiator_seed_hex))
        let respId = try IdentityKeyPair(seed: try dataFromHex(v.identities.responder_seed_hex))

        XCTAssertEqual(initId.publicKeyBytes.hexString, v.identities.initiator_pubkey_hex)
        XCTAssertEqual(initId.fingerprintHex, v.identities.initiator_fingerprint)
        XCTAssertEqual(respId.publicKeyBytes.hexString, v.identities.responder_pubkey_hex)
        XCTAssertEqual(respId.fingerprintHex, v.identities.responder_fingerprint)
    }

    func testPairingURIParsingMatchesRust() throws {
        let v = try loadVectors()
        let parsed = try PairingPayload.parse(v.pairing.uri)
        XCTAssertEqual(parsed.pubkey.hexString, v.pairing.pubkey_hex)
        XCTAssertEqual(parsed.name, v.pairing.name)
        XCTAssertEqual(parsed.host, v.pairing.host)
        XCTAssertEqual(parsed.port, v.pairing.port)

        // Also accept raw hex and base64
        let fromHex = try PairingPayload.parse(v.pairing.pubkey_hex)
        XCTAssertEqual(fromHex.pubkey.hexString, v.pairing.pubkey_hex)
        let fromB64 = try PairingPayload.parse(parsed.pubkey.base64EncodedString())
        XCTAssertEqual(fromB64.pubkey.hexString, v.pairing.pubkey_hex)
    }

    func testHandshakeExactBytesAndHKDFKeysMatchRust() throws {
        let v = try loadVectors()
        let initId = try IdentityKeyPair(seed: try dataFromHex(v.identities.initiator_seed_hex))
        let respId = try IdentityKeyPair(seed: try dataFromHex(v.identities.responder_seed_hex))

        let eI = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: try dataFromHex(v.handshake.e_i_priv_hex))
        let eR = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: try dataFromHex(v.handshake.e_r_priv_hex))

        XCTAssertEqual(eI.publicKey.rawRepresentation.hexString, v.handshake.e_i_pub_hex)
        XCTAssertEqual(eR.publicKey.rawRepresentation.hexString, v.handshake.e_r_pub_hex)

        let rustClientHello = try dataFromHex(v.handshake.client_hello_hex)
        let rustServerHello = try dataFromHex(v.handshake.server_hello_hex)
        let rustClientSigInput = try dataFromHex(v.handshake.client_sig_input_hex)
        let rustServerSigInput = try dataFromHex(v.handshake.server_sig_input_hex)
        let rustSigI = try dataFromHex(v.handshake.sig_i_hex)
        let rustSigR = try dataFromHex(v.handshake.sig_r_hex)

        // Verify Rust's deterministic RFC 8032 Ed25519 signatures in Swift CryptoKit
        XCTAssertTrue(IdentityKeyPair.verify(signature: rustSigI, over: rustClientSigInput, publicKeyBytes: initId.publicKeyBytes))
        XCTAssertTrue(IdentityKeyPair.verify(signature: rustSigR, over: rustServerSigInput, publicKeyBytes: respId.publicKeyBytes))

        // Note: CryptoKit uses hedged/randomized Ed25519 signing, so signature bytes [68..<132]
        // differ per call while prefix [0..<68] matches bit-for-bit and both sides verify each other.
        let initHs = try InitiatorHandshake.start(identity: initId, ephemeralPrivateKey: eI)
        XCTAssertEqual(initHs.clientHello.count, 132)
        XCTAssertEqual(
            initHs.clientHello.subdataZeroBased(offset: 0, count: 68),
            rustClientHello.subdataZeroBased(offset: 0, count: 68)
        )
        XCTAssertTrue(
            IdentityKeyPair.verify(
                signature: initHs.clientHello.subdataZeroBased(offset: 68, count: 64),
                over: rustClientSigInput,
                publicKeyBytes: initId.publicKeyBytes
            )
        )

        // Cross-side verification: Swift initiator verifies Rust SERVER_HELLO; Swift responder verifies Rust CLIENT_HELLO
        _ = try initHs.finish(serverHello: rustServerHello, trustedPublicKeys: [respId.publicKeyBytes])
        let (swiftServerHello, _) = try responderHandshake(
            identity: respId,
            clientHello: rustClientHello,
            trustedPublicKeys: [initId.publicKeyBytes],
            ephemeralPrivateKey: eR
        )
        XCTAssertEqual(swiftServerHello.count, 132)
        XCTAssertEqual(
            swiftServerHello.subdataZeroBased(offset: 0, count: 68),
            rustServerHello.subdataZeroBased(offset: 0, count: 68)
        )
        XCTAssertTrue(
            IdentityKeyPair.verify(
                signature: swiftServerHello.subdataZeroBased(offset: 68, count: 64),
                over: rustServerSigInput,
                publicKeyBytes: respId.publicKeyBytes
            )
        )

        // Exact X25519 shared secret, transcript hash, and HKDF session keys on Rust's exact transcript
        let shared = try eI.sharedSecretFromKeyAgreement(with: eR.publicKey)
        let sharedBytes = shared.withUnsafeBytes { Data($0) }
        XCTAssertEqual(sharedBytes.hexString, v.handshake.shared_secret_hex)

        var rustTranscript = Data()
        rustTranscript.append(rustClientHello)
        rustTranscript.append(rustServerHello)
        XCTAssertEqual(IdentityKeyPair.sha256(rustTranscript).hexString, v.handshake.transcript_hash_hex)

        let (kC2S, kS2C) = deriveSessionKeys(
            sharedSecret: shared,
            clientHello: rustClientHello,
            serverHello: rustServerHello
        )
        XCTAssertEqual(keyBytes(kC2S).hexString, v.handshake.k_c2s_hex)
        XCTAssertEqual(keyBytes(kS2C).hexString, v.handshake.k_s2c_hex)

        // End-to-end Swift-to-Swift agreement produces matching opposing session keys
        let (e2eServerHello, respKeys) = try responderHandshake(
            identity: respId,
            clientHello: initHs.clientHello,
            trustedPublicKeys: [initId.publicKeyBytes],
            ephemeralPrivateKey: eR
        )
        let initKeys = try initHs.finish(
            serverHello: e2eServerHello,
            trustedPublicKeys: [respId.publicKeyBytes]
        )
        XCTAssertEqual(keyBytes(initKeys.txKey), keyBytes(respKeys.rxKey))
        XCTAssertEqual(keyBytes(initKeys.rxKey), keyBytes(respKeys.txKey))
    }

    func testHandshakeRejectsUntrustedAndTampered() throws {
        let v = try loadVectors()
        let initId = try IdentityKeyPair(seed: try dataFromHex(v.identities.initiator_seed_hex))
        let respId = try IdentityKeyPair(seed: try dataFromHex(v.identities.responder_seed_hex))

        let initHs = try InitiatorHandshake.start(identity: initId)
        XCTAssertThrowsError(
            try responderHandshake(
                identity: respId,
                clientHello: initHs.clientHello,
                trustedPublicKeys: []
            )
        ) { err in
            XCTAssertEqual(err as? CryptoFailure, .untrustedPeer(initId.fingerprintHex))
        }

        // Tamper E_i_pub -> invalidSignature
        var badCH = initHs.clientHello
        badCH[36] ^= 0x01
        XCTAssertThrowsError(
            try responderHandshake(
                identity: respId,
                clientHello: badCH,
                trustedPublicKeys: [initId.publicKeyBytes]
            )
        ) { err in
            XCTAssertEqual(err as? CryptoFailure, .invalidSignature)
        }

        // Replay SERVER_HELLO against a fresh InitiatorHandshake -> invalidSignature
        let initHs2 = try InitiatorHandshake.start(identity: initId)
        let (serverHelloFor1, _) = try responderHandshake(
            identity: respId,
            clientHello: initHs.clientHello,
            trustedPublicKeys: [initId.publicKeyBytes]
        )
        XCTAssertThrowsError(
            try initHs2.finish(
                serverHello: serverHelloFor1,
                trustedPublicKeys: [respId.publicKeyBytes]
            )
        ) { err in
            XCTAssertEqual(err as? CryptoFailure, .invalidSignature)
        }
    }

    func testAllEightMessagesEncodeDecodeMatchRust() throws {
        let v = try loadVectors()

        let textMsg = WireMessage.text(v.messages.text.text)
        XCTAssertEqual(try textMsg.encode().hexString, v.messages.text.plaintext_hex)
        XCTAssertEqual(try WireMessage.decode(try dataFromHex(v.messages.text.plaintext_hex)), textMsg)

        let offerMsg = WireMessage.fileOffer(
            transferId: v.messages.file_offer.transfer_id,
            name: v.messages.file_offer.name,
            fileSize: v.messages.file_offer.file_size,
            chunkSize: v.messages.file_offer.chunk_size,
            fileSHA256: try dataFromHex(v.messages.file_offer.file_sha256_hex)
        )
        XCTAssertEqual(try offerMsg.encode().hexString, v.messages.file_offer.plaintext_hex)
        XCTAssertEqual(try WireMessage.decode(try dataFromHex(v.messages.file_offer.plaintext_hex)), offerMsg)

        let acceptMsg = WireMessage.fileAccept(
            transferId: v.messages.file_accept.transfer_id,
            accepted: v.messages.file_accept.accepted,
            resumeOffset: v.messages.file_accept.resume_offset
        )
        XCTAssertEqual(try acceptMsg.encode().hexString, v.messages.file_accept.plaintext_hex)
        XCTAssertEqual(try WireMessage.decode(try dataFromHex(v.messages.file_accept.plaintext_hex)), acceptMsg)

        let chunkMsg = WireMessage.fileChunk(
            transferId: v.messages.file_chunk.transfer_id,
            chunkIndex: v.messages.file_chunk.chunk_index,
            data: try dataFromHex(v.messages.file_chunk.data_hex),
            chunkSHA256: try dataFromHex(v.messages.file_chunk.chunk_sha256_hex)
        )
        XCTAssertEqual(try chunkMsg.encode().hexString, v.messages.file_chunk.plaintext_hex)
        XCTAssertEqual(try WireMessage.decode(try dataFromHex(v.messages.file_chunk.plaintext_hex)), chunkMsg)

        let doneOk = WireMessage.fileDone(transferId: v.messages.file_done_ok.transfer_id, status: .ok)
        XCTAssertEqual(try doneOk.encode().hexString, v.messages.file_done_ok.plaintext_hex)
        XCTAssertEqual(try WireMessage.decode(try dataFromHex(v.messages.file_done_ok.plaintext_hex)), doneOk)

        let doneErr = WireMessage.fileDone(transferId: v.messages.file_done_mismatch.transfer_id, status: .hashMismatch)
        XCTAssertEqual(try doneErr.encode().hexString, v.messages.file_done_mismatch.plaintext_hex)
        XCTAssertEqual(try WireMessage.decode(try dataFromHex(v.messages.file_done_mismatch.plaintext_hex)), doneErr)

        let pingMsg = WireMessage.ping(timestamp: v.messages.ping.timestamp)
        XCTAssertEqual(try pingMsg.encode().hexString, v.messages.ping.plaintext_hex)
        XCTAssertEqual(try WireMessage.decode(try dataFromHex(v.messages.ping.plaintext_hex)), pingMsg)

        let pongMsg = WireMessage.pong(timestamp: v.messages.pong.timestamp)
        XCTAssertEqual(try pongMsg.encode().hexString, v.messages.pong.plaintext_hex)
        XCTAssertEqual(try WireMessage.decode(try dataFromHex(v.messages.pong.plaintext_hex)), pongMsg)

        let errMsg = WireMessage.error(
            code: WireErrorCode(rawValue: v.messages.error.code),
            message: v.messages.error.message
        )
        XCTAssertEqual(try errMsg.encode().hexString, v.messages.error.plaintext_hex)
        XCTAssertEqual(try WireMessage.decode(try dataFromHex(v.messages.error.plaintext_hex)), errMsg)
    }

    func testAEADFramesBitExactEncryptDecryptAndTamperReject() throws {
        let v = try loadVectors()
        let kC2S = SymmetricKey(data: try dataFromHex(v.handshake.k_c2s_hex))
        let kS2C = SymmetricKey(data: try dataFromHex(v.handshake.k_s2c_hex))

        let txC2S = CipherState(key: kC2S)
        let rxC2S = CipherState(key: kC2S)
        let txS2C = CipherState(key: kS2C)
        let rxS2C = CipherState(key: kS2C)

        for frame in v.aead_frames {
            let pt = try dataFromHex(frame.plaintext_hex)
            let wire = try dataFromHex(frame.wire_frame_hex)
            let lenBE = wire.subdataZeroBased(offset: 0, count: 4)
            let body = wire.subdataZeroBased(offset: 4, count: wire.count - 4)
            XCTAssertEqual(lenBE.hexString, frame.aad_hex)

            let (tx, rx) = frame.direction == "c2s" ? (txC2S, rxC2S) : (txS2C, rxS2C)
            XCTAssertEqual(tx.counter, frame.counter)

            let sealedWire = try tx.encryptFrame(plaintext: pt)
            XCTAssertEqual(sealedWire.hexString, frame.wire_frame_hex)

            let decrypted = try rx.decryptFrame(lengthBE: lenBE, body: body)
            XCTAssertEqual(decrypted.hexString, frame.plaintext_hex)
            _ = try WireMessage.decode(decrypted)
        }

        // Tampered AAD must fail authentication
        let first = try XCTUnwrap(v.aead_frames.first)
        let firstWire = try dataFromHex(first.wire_frame_hex)
        var badLen = firstWire.subdataZeroBased(offset: 0, count: 4)
        badLen[badLen.startIndex + 3] ^= 0x01
        let firstBody = firstWire.subdataZeroBased(offset: 4, count: firstWire.count - 4)
        let badRx = CipherState(key: kC2S)
        XCTAssertThrowsError(try badRx.decryptFrame(lengthBE: badLen, body: firstBody))
    }

    func testFilenameValidationMatchesRust() throws {
        XCTAssertNoThrow(try FilenameValidator.validate("photo.jpg"))
        XCTAssertNoThrow(try FilenameValidator.validate("Отчёт 2026 (финал).pdf"))
        for bad in ["", ".", "..", "../secret", "a/b", "a\\b", "C:file.txt", "CON", "nul.txt", "com1.bin", "file.", "file "] {
            XCTAssertThrowsError(try FilenameValidator.validate(bad), "expected rejection for \(bad)")
        }
    }

    func testResumeOffsetAlignmentRules() {
        let cs: UInt32 = 1_048_576
        XCTAssertEqual(FileTransfer.alignedResumeOffset(partLen: 0, fileSize: 5_500_000, chunkSize: cs), 0)
        XCTAssertEqual(FileTransfer.alignedResumeOffset(partLen: 1_048_576, fileSize: 5_500_000, chunkSize: cs), 1_048_576)
        XCTAssertEqual(FileTransfer.alignedResumeOffset(partLen: 3 * 1_048_576 + 12_345, fileSize: 5_500_000, chunkSize: cs), 3 * 1_048_576)
        XCTAssertEqual(FileTransfer.alignedResumeOffset(partLen: 6_000_000, fileSize: 5_500_000, chunkSize: cs), 0)
        XCTAssertEqual(FileTransfer.alignedResumeOffset(partLen: 5_500_000, fileSize: 5_500_000, chunkSize: cs), 5 * 1_048_576)
        XCTAssertEqual(FileTransfer.alignedResumeOffset(partLen: 2 * 1_048_576, fileSize: 2 * 1_048_576, chunkSize: cs), 2 * 1_048_576)
    }

    func testChatEnvelopeAndCRDTMerge() throws {
        var pc = ChatStoreData(
            messages: [
                ChatMessage(id: "m1", ts_ms: 1000, sender_fp: "pc1", sender_name: "PC", text: "Привет"),
                ChatMessage(id: "m2", ts_ms: 3000, sender_fp: "pc1", sender_name: "PC", text: "После очистки"),
            ],
            cleared_before_ms: 0
        )
        var phone = ChatStoreData(
            messages: [
                ChatMessage(id: "m1", ts_ms: 1000, sender_fp: "pc1", sender_name: "PC", text: "Привет"),
                ChatMessage(id: "m3", ts_ms: 2500, sender_fp: "ip1", sender_name: "iPhone", text: "С iPhone"),
            ],
            cleared_before_ms: 1500
        )

        let wire = try phone.encodeEnvelope(kind: "sync_req")
        XCTAssertTrue(wire.hasPrefix(ChatProtocol.prefix))
        let decoded = try XCTUnwrap(ChatProtocol.decodeEnvelope(wire))
        XCTAssertEqual(decoded.kind, "sync_req")
        XCTAssertEqual(decoded.cleared_before_ms, 1500)
        XCTAssertEqual(decoded.messages.map(\.id), ["m3"])

        pc.merge(remoteMessages: decoded.messages, remoteClearedBeforeMs: decoded.cleared_before_ms)
        phone.merge(remoteMessages: pc.messages, remoteClearedBeforeMs: pc.cleared_before_ms)

        XCTAssertEqual(pc, phone)
        XCTAssertEqual(pc.messages.map(\.id), ["m3", "m2"])
        XCTAssertNil(ChatProtocol.decodeEnvelope("просто текст"))
    }

    func testSilentKeepAliveWavHeaderAndSilence() {
        let wav = BackgroundKeepAlive.makeSilentWavData(durationSeconds: 1, sampleRate: 8000)
        XCTAssertEqual(wav.count, 44 + 16000)
        XCTAssertEqual(String(data: wav.subdata(in: 0..<4), encoding: .ascii), "RIFF")
        XCTAssertEqual(String(data: wav.subdata(in: 8..<12), encoding: .ascii), "WAVE")
        XCTAssertEqual(String(data: wav.subdata(in: 12..<16), encoding: .ascii), "fmt ")
        XCTAssertEqual(String(data: wav.subdata(in: 36..<40), encoding: .ascii), "data")
        let samples = wav.subdata(in: 44..<wav.count)
        XCTAssertTrue(samples.allSatisfy { $0 == 0 })
    }
}
