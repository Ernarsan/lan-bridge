use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::config::build_pairing_uri_with_endpoint;
use crate::crypto::{
    derive_session_keys, fingerprint_hex, sha256, CipherState, IdentityKeyPair,
    CLIENT_SIG_DOMAIN, HELLO_LEN, MAGIC, SERVER_SIG_DOMAIN,
};
use crate::protocol::{ErrorCode, FileDoneStatus, Message, DEFAULT_CHUNK_SIZE};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityVectors {
    pub initiator_seed_hex: String,
    pub initiator_pubkey_hex: String,
    pub initiator_fingerprint: String,
    pub responder_seed_hex: String,
    pub responder_pubkey_hex: String,
    pub responder_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingVector {
    pub uri: String,
    pub pubkey_hex: String,
    pub name: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandshakeVectors {
    pub e_i_priv_hex: String,
    pub e_i_pub_hex: String,
    pub e_r_priv_hex: String,
    pub e_r_pub_hex: String,
    pub client_sig_input_hex: String,
    pub sig_i_hex: String,
    pub client_hello_hex: String,
    pub server_sig_input_hex: String,
    pub sig_r_hex: String,
    pub server_hello_hex: String,
    pub shared_secret_hex: String,
    pub transcript_hash_hex: String,
    pub k_c2s_hex: String,
    pub k_s2c_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TextVector {
    pub text: String,
    pub plaintext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileOfferVector {
    pub transfer_id: u64,
    pub name: String,
    pub file_size: u64,
    pub chunk_size: u32,
    pub file_sha256_hex: String,
    pub plaintext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileAcceptVector {
    pub transfer_id: u64,
    pub accepted: bool,
    pub resume_offset: u64,
    pub plaintext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileChunkVector {
    pub transfer_id: u64,
    pub chunk_index: u64,
    pub data_hex: String,
    pub chunk_sha256_hex: String,
    pub plaintext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileDoneVector {
    pub transfer_id: u64,
    pub status: u8,
    pub plaintext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingPongVector {
    pub timestamp: u64,
    pub plaintext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorVector {
    pub code: u16,
    pub message: String,
    pub plaintext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageVectors {
    pub text: TextVector,
    pub file_offer: FileOfferVector,
    pub file_accept: FileAcceptVector,
    pub file_chunk: FileChunkVector,
    pub file_done_ok: FileDoneVector,
    pub file_done_mismatch: FileDoneVector,
    pub ping: PingPongVector,
    pub pong: PingPongVector,
    pub error: ErrorVector,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AeadFrameVector {
    pub direction: String,
    pub counter: u64,
    pub nonce_hex: String,
    pub aad_hex: String,
    pub plaintext_hex: String,
    pub wire_frame_hex: String,
    pub message_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestVectorsV1 {
    pub protocol_version: u32,
    pub magic_hex: String,
    pub mdns_service_type: String,
    pub identities: IdentityVectors,
    pub pairing: PairingVector,
    pub handshake: HandshakeVectors,
    pub messages: MessageVectors,
    pub aead_frames: Vec<AeadFrameVector>,
}

/// Generates deterministic cross-platform v1 test vectors for Rust <-> Swift `CryptoKit` verification.
pub fn generate_v1_vectors() -> TestVectorsV1 {
    let init_seed = [0x01u8; 32];
    let resp_seed = [0x02u8; 32];
    let init_id = IdentityKeyPair::from_seed(init_seed);
    let resp_id = IdentityKeyPair::from_seed(resp_seed);

    let e_i_priv = [0x03u8; 32];
    let e_r_priv = [0x04u8; 32];
    let e_i_sec = StaticSecret::from(e_i_priv);
    let e_r_sec = StaticSecret::from(e_r_priv);
    let e_i_pub = PublicKey::from(&e_i_sec).to_bytes();
    let e_r_pub = PublicKey::from(&e_r_sec).to_bytes();

    let mut client_sig_input = Vec::with_capacity(70);
    client_sig_input.extend_from_slice(CLIENT_SIG_DOMAIN);
    client_sig_input.extend_from_slice(&init_id.public_key_bytes());
    client_sig_input.extend_from_slice(&e_i_pub);
    let sig_i = init_id.sign(&client_sig_input);

    let mut client_hello = [0u8; HELLO_LEN];
    client_hello[0..4].copy_from_slice(&MAGIC);
    client_hello[4..36].copy_from_slice(&init_id.public_key_bytes());
    client_hello[36..68].copy_from_slice(&e_i_pub);
    client_hello[68..132].copy_from_slice(&sig_i);

    let mut server_sig_input = Vec::with_capacity(102);
    server_sig_input.extend_from_slice(SERVER_SIG_DOMAIN);
    server_sig_input.extend_from_slice(&resp_id.public_key_bytes());
    server_sig_input.extend_from_slice(&e_r_pub);
    server_sig_input.extend_from_slice(&e_i_pub);
    let sig_r = resp_id.sign(&server_sig_input);

    let mut server_hello = [0u8; HELLO_LEN];
    server_hello[0..4].copy_from_slice(&MAGIC);
    server_hello[4..36].copy_from_slice(&resp_id.public_key_bytes());
    server_hello[36..68].copy_from_slice(&e_r_pub);
    server_hello[68..132].copy_from_slice(&sig_r);

    let shared = e_i_sec.diffie_hellman(&PublicKey::from(e_r_pub));
    assert!(shared.was_contributory());

    let mut transcript_input = Vec::with_capacity(HELLO_LEN * 2);
    transcript_input.extend_from_slice(&client_hello);
    transcript_input.extend_from_slice(&server_hello);
    let transcript_hash = sha256(&transcript_input);

    let (k_c2s, k_s2c) =
        derive_session_keys(shared.as_bytes(), &client_hello, &server_hello).expect("hkdf");

    let pairing_name = "Win11-PC";
    let pairing_host = "192.168.1.42";
    let pairing_port = 7878u16;
    let pairing_uri = build_pairing_uri_with_endpoint(
        &resp_id,
        pairing_name,
        Some(pairing_host),
        Some(pairing_port),
    );

    let transfer_id = 0x0123_4567_89AB_CDEFu64;
    let file_sha256 = sha256(b"lanbridge-v1-sample-file-digest");
    let chunk_data: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect();
    let chunk_sha256 = sha256(&chunk_data);
    let timestamp = 1_700_000_000_123u64;

    let msg_text = Message::Text("Привет, iPhone 15! 🚀".to_owned());
    let msg_offer = Message::FileOffer {
        transfer_id,
        name: "Отчёт_2026.bin".to_owned(),
        file_size: 5_563_880,
        chunk_size: DEFAULT_CHUNK_SIZE,
        file_sha256,
    };
    let msg_accept = Message::FileAccept {
        transfer_id,
        accepted: true,
        resume_offset: 2_097_152,
    };
    let msg_chunk = Message::FileChunk {
        transfer_id,
        chunk_index: 2,
        data: chunk_data.clone(),
        chunk_sha256,
    };
    let msg_done_ok = Message::FileDone {
        transfer_id,
        status: FileDoneStatus::Ok,
    };
    let msg_done_err = Message::FileDone {
        transfer_id,
        status: FileDoneStatus::HashMismatch,
    };
    let msg_ping = Message::Ping { timestamp };
    let msg_pong = Message::Pong { timestamp };
    let msg_error = Message::Error {
        code: ErrorCode::BadHash,
        message: "chunk 2 SHA-256 mismatch".to_owned(),
    };

    let pt_text = msg_text.encode().unwrap();
    let pt_offer = msg_offer.encode().unwrap();
    let pt_accept = msg_accept.encode().unwrap();
    let pt_chunk = msg_chunk.encode().unwrap();
    let pt_done_ok = msg_done_ok.encode().unwrap();
    let pt_done_err = msg_done_err.encode().unwrap();
    let pt_ping = msg_ping.encode().unwrap();
    let pt_pong = msg_pong.encode().unwrap();
    let pt_error = msg_error.encode().unwrap();

    let mut c2s_cipher = CipherState::new(&Zeroizing::new(*k_c2s));
    let mut s2c_cipher = CipherState::new(&Zeroizing::new(*k_s2c));

    let mut aead_frames = Vec::new();
    for (kind, pt) in [
        ("ping", &pt_ping),
        ("text", &pt_text),
        ("file_offer", &pt_offer),
        ("file_chunk", &pt_chunk),
    ] {
        aead_frames.push(seal_frame_vector("c2s", kind, &mut c2s_cipher, pt));
    }
    for (kind, pt) in [
        ("pong", &pt_pong),
        ("file_accept", &pt_accept),
        ("file_done_ok", &pt_done_ok),
    ] {
        aead_frames.push(seal_frame_vector("s2c", kind, &mut s2c_cipher, pt));
    }

    TestVectorsV1 {
        protocol_version: 1,
        magic_hex: hex::encode(MAGIC),
        mdns_service_type: "_drop._tcp".to_owned(),
        identities: IdentityVectors {
            initiator_seed_hex: hex::encode(init_seed),
            initiator_pubkey_hex: hex::encode(init_id.public_key_bytes()),
            initiator_fingerprint: fingerprint_hex(&init_id.public_key_bytes()),
            responder_seed_hex: hex::encode(resp_seed),
            responder_pubkey_hex: hex::encode(resp_id.public_key_bytes()),
            responder_fingerprint: fingerprint_hex(&resp_id.public_key_bytes()),
        },
        pairing: PairingVector {
            uri: pairing_uri,
            pubkey_hex: hex::encode(resp_id.public_key_bytes()),
            name: pairing_name.to_owned(),
            host: pairing_host.to_owned(),
            port: pairing_port,
        },
        handshake: HandshakeVectors {
            e_i_priv_hex: hex::encode(e_i_priv),
            e_i_pub_hex: hex::encode(e_i_pub),
            e_r_priv_hex: hex::encode(e_r_priv),
            e_r_pub_hex: hex::encode(e_r_pub),
            client_sig_input_hex: hex::encode(&client_sig_input),
            sig_i_hex: hex::encode(sig_i),
            client_hello_hex: hex::encode(client_hello),
            server_sig_input_hex: hex::encode(&server_sig_input),
            sig_r_hex: hex::encode(sig_r),
            server_hello_hex: hex::encode(server_hello),
            shared_secret_hex: hex::encode(shared.as_bytes()),
            transcript_hash_hex: hex::encode(transcript_hash),
            k_c2s_hex: hex::encode(*k_c2s),
            k_s2c_hex: hex::encode(*k_s2c),
        },
        messages: MessageVectors {
            text: TextVector {
                text: "Привет, iPhone 15! 🚀".to_owned(),
                plaintext_hex: hex::encode(&pt_text),
            },
            file_offer: FileOfferVector {
                transfer_id,
                name: "Отчёт_2026.bin".to_owned(),
                file_size: 5_563_880,
                chunk_size: DEFAULT_CHUNK_SIZE,
                file_sha256_hex: hex::encode(file_sha256),
                plaintext_hex: hex::encode(&pt_offer),
            },
            file_accept: FileAcceptVector {
                transfer_id,
                accepted: true,
                resume_offset: 2_097_152,
                plaintext_hex: hex::encode(&pt_accept),
            },
            file_chunk: FileChunkVector {
                transfer_id,
                chunk_index: 2,
                data_hex: hex::encode(&chunk_data),
                chunk_sha256_hex: hex::encode(chunk_sha256),
                plaintext_hex: hex::encode(&pt_chunk),
            },
            file_done_ok: FileDoneVector {
                transfer_id,
                status: 0,
                plaintext_hex: hex::encode(&pt_done_ok),
            },
            file_done_mismatch: FileDoneVector {
                transfer_id,
                status: 1,
                plaintext_hex: hex::encode(&pt_done_err),
            },
            ping: PingPongVector {
                timestamp,
                plaintext_hex: hex::encode(&pt_ping),
            },
            pong: PingPongVector {
                timestamp,
                plaintext_hex: hex::encode(&pt_pong),
            },
            error: ErrorVector {
                code: 2,
                message: "chunk 2 SHA-256 mismatch".to_owned(),
                plaintext_hex: hex::encode(&pt_error),
            },
        },
        aead_frames,
    }
}

fn seal_frame_vector(
    direction: &str,
    message_kind: &str,
    cipher: &mut CipherState,
    plaintext: &[u8],
) -> AeadFrameVector {
    let counter = cipher.counter();
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_be_bytes());
    let wire = cipher.encrypt_frame(plaintext).unwrap();
    AeadFrameVector {
        direction: direction.to_owned(),
        counter,
        nonce_hex: hex::encode(nonce),
        aad_hex: hex::encode(&wire[..4]),
        plaintext_hex: hex::encode(plaintext),
        wire_frame_hex: hex::encode(&wire),
        message_kind: message_kind.to_owned(),
    }
}

/// Serializes and writes the v1 test vectors JSON to `path`.
pub fn write_v1_vectors_json(path: &Path) -> io::Result<TestVectorsV1> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let vectors = generate_v1_vectors();
    let json = serde_json::to_string_pretty(&vectors).map_err(io::Error::other)?;
    fs::write(path, format!("{json}\n"))?;
    Ok(vectors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_pairing_info;
    use ed25519_dalek::{Signature, VerifyingKey};

    #[test]
    fn generated_vectors_roundtrip_and_decrypt() {
        let v = generate_v1_vectors();

        let p_info = parse_pairing_info(&v.pairing.uri).unwrap();
        assert_eq!(p_info.name.as_deref(), Some(v.pairing.name.as_str()));
        assert_eq!(p_info.host.as_deref(), Some(v.pairing.host.as_str()));
        assert_eq!(p_info.port, Some(v.pairing.port));
        assert_eq!(hex::encode(p_info.pubkey), v.pairing.pubkey_hex);

        // Verify signatures independently
        let ik_i = VerifyingKey::from_bytes(
            &hex::decode(&v.identities.initiator_pubkey_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let sig_i = Signature::from_bytes(
            &hex::decode(&v.handshake.sig_i_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        ik_i.verify_strict(
            &hex::decode(&v.handshake.client_sig_input_hex).unwrap(),
            &sig_i,
        )
        .unwrap();

        let ik_r = VerifyingKey::from_bytes(
            &hex::decode(&v.identities.responder_pubkey_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let sig_r = Signature::from_bytes(
            &hex::decode(&v.handshake.sig_r_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        ik_r.verify_strict(
            &hex::decode(&v.handshake.server_sig_input_hex).unwrap(),
            &sig_r,
        )
        .unwrap();

        let k_c2s: [u8; 32] = hex::decode(&v.handshake.k_c2s_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let k_s2c: [u8; 32] = hex::decode(&v.handshake.k_s2c_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let mut rx_c2s = CipherState::new(&Zeroizing::new(k_c2s));
        let mut rx_s2c = CipherState::new(&Zeroizing::new(k_s2c));

        for frame in &v.aead_frames {
            let wire = hex::decode(&frame.wire_frame_hex).unwrap();
            let len_be: [u8; 4] = wire[..4].try_into().unwrap();
            let mut body = wire[4..].to_vec();
            let cipher = if frame.direction == "c2s" {
                &mut rx_c2s
            } else {
                &mut rx_s2c
            };
            cipher.decrypt_frame_in_place(len_be, &mut body).unwrap();
            assert_eq!(hex::encode(&body), frame.plaintext_hex);
            let msg = Message::decode(&body).unwrap();
            match frame.message_kind.as_str() {
                "ping" => assert!(matches!(msg, Message::Ping { .. })),
                "pong" => assert!(matches!(msg, Message::Pong { .. })),
                "text" => assert!(matches!(msg, Message::Text(_))),
                "file_offer" => assert!(matches!(msg, Message::FileOffer { .. })),
                "file_accept" => assert!(matches!(msg, Message::FileAccept { .. })),
                "file_chunk" => assert!(matches!(msg, Message::FileChunk { .. })),
                "file_done_ok" => assert!(matches!(
                    msg,
                    Message::FileDone {
                        status: FileDoneStatus::Ok,
                        ..
                    }
                )),
                other => panic!("unexpected frame kind {other}"),
            }
        }
    }

    #[test]
    fn checked_in_vectors_file_matches_generator() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("test-vectors")
            .join("lanbridge_v1_vectors.json");
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "missing {}: {e} (run `lan-bridge gen-vectors`)",
                path.display()
            )
        });
        let parsed: TestVectorsV1 = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed, generate_v1_vectors());
    }
}
