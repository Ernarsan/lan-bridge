use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::net::{TcpListener, TcpStream};

use pc_rust::crypto::{self, IdentityKeyPair, TrustedPeers};
use pc_rust::protocol::{ErrorCode, Message, ProtocolError, SecureStream, DEFAULT_CHUNK_SIZE};
use pc_rust::transfer::{
    self, hash_file_sha256, part_file_path, FileOfferData, SendOptions, TransferError,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("lanbridge-test-{prefix}-{pid}-{id}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn deterministic_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    while out.len() < len {
        // Simple xorshift64* PRNG for non-trivial, non-repeating test payloads.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&word[..take]);
    }
    out
}

fn make_pair() -> (
    IdentityKeyPair,
    IdentityKeyPair,
    TrustedPeers,
    TrustedPeers,
) {
    let client_id = IdentityKeyPair::from_seed([0xA1; 32]);
    let server_id = IdentityKeyPair::from_seed([0xB2; 32]);

    let mut client_trust = TrustedPeers::new();
    client_trust.insert(server_id.public_key_bytes());

    let mut server_trust = TrustedPeers::new();
    server_trust.insert(client_id.public_key_bytes());

    (client_id, server_id, client_trust, server_trust)
}

async fn bind_loopback() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

#[tokio::test]
async fn test_handshake_and_ping_pong() {
    let (client_id, server_id, client_trust, server_trust) = make_pair();
    let (listener, addr) = bind_loopback().await;

    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
            .await
            .unwrap();
        match s.recv_message().await.unwrap() {
            Some(Message::Ping { timestamp }) => {
                s.send_message(&Message::Pong { timestamp }).await.unwrap();
            }
            other => panic!("unexpected message: {other:?}"),
        }
        assert!(s.recv_message().await.unwrap().is_none());
    });

    let sock = TcpStream::connect(addr).await.unwrap();
    let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
        .await
        .unwrap();
    c.send_message(&Message::Ping { timestamp: 987654321 })
        .await
        .unwrap();
    assert_eq!(
        c.recv_message().await.unwrap(),
        Some(Message::Pong {
            timestamp: 987654321
        })
    );
    c.shutdown().await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn test_untrusted_peer_rejected() {
    let (client_id, server_id, client_trust, server_trust) = make_pair();
    let rogue_id = IdentityKeyPair::from_seed([0xEE; 32]);

    // 1) Responder rejects unknown Initiator
    let (listener, addr) = bind_loopback().await;
    let s_id = IdentityKeyPair::from_seed(*server_id.seed_bytes());
    let s_trust = server_trust.clone();
    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        SecureStream::accept_responder(sock, &s_id, &s_trust).await
    });

    let sock = TcpStream::connect(addr).await.unwrap();
    let c_res = SecureStream::connect_initiator(sock, &rogue_id, &client_trust).await;
    assert!(c_res.is_err());
    let s_res = server.await.unwrap();
    assert!(matches!(
        s_res,
        Err(ProtocolError::Crypto(crypto::CryptoError::UntrustedPeer(_)))
    ));

    // 2) Initiator rejects unknown Responder
    let (listener2, addr2) = bind_loopback().await;
    let mut trust_client_only = TrustedPeers::new();
    trust_client_only.insert(client_id.public_key_bytes());
    let server2 = tokio::spawn(async move {
        let (sock, _) = listener2.accept().await.unwrap();
        let _ = SecureStream::accept_responder(sock, &rogue_id, &trust_client_only).await;
    });

    let sock2 = TcpStream::connect(addr2).await.unwrap();
    let c_res2 = SecureStream::connect_initiator(sock2, &client_id, &client_trust).await;
    assert!(matches!(
        c_res2,
        Err(ProtocolError::Crypto(crypto::CryptoError::UntrustedPeer(_)))
    ));
    server2.await.unwrap();
}

#[tokio::test]
async fn test_text_transfer_utf8() {
    let (client_id, server_id, client_trust, server_trust) = make_pair();
    let (listener, addr) = bind_loopback().await;
    let payload = "Привет из LAN Bridge! Hello iPhone 15 🚀 — тест кириллицы и эмодзи.".to_owned();
    let expected = payload.clone();

    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
            .await
            .unwrap();
        let received = s.recv_message().await.unwrap().unwrap();
        assert_eq!(received, Message::Text(expected));
        assert!(s.recv_message().await.unwrap().is_none());
    });

    let sock = TcpStream::connect(addr).await.unwrap();
    let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
        .await
        .unwrap();
    c.send_message(&Message::Text(payload)).await.unwrap();
    c.shutdown().await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn test_large_file_transfer_multi_chunk() {
    let tmp = TempDir::new("large");
    let src_dir = tmp.path().join("src");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();

    let file_size = 5 * DEFAULT_CHUNK_SIZE as usize + 321_000;
    let data = deterministic_bytes(file_size);
    let src_path = src_dir.join("big_archive.bin");
    std::fs::write(&src_path, &data).unwrap();
    let expected_sha = crypto::sha256(&data);

    let (client_id, server_id, client_trust, server_trust) = make_pair();
    let (listener, addr) = bind_loopback().await;
    let out_dir_srv = out_dir.clone();

    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
            .await
            .unwrap();
        let offer = match s.recv_message().await.unwrap().unwrap() {
            Message::FileOffer {
                transfer_id,
                name,
                file_size,
                chunk_size,
                file_sha256,
            } => FileOfferData {
                transfer_id,
                name,
                file_size,
                chunk_size,
                file_sha256,
            },
            other => panic!("expected FILE_OFFER, got {other:?}"),
        };
        transfer::receive_file(&mut s, offer, &out_dir_srv, |_, _, _| {})
            .await
            .unwrap()
    });

    let sock = TcpStream::connect(addr).await.unwrap();
    let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
        .await
        .unwrap();
    let send_report = transfer::send_file(&mut c, &src_path, SendOptions::default(), |_, _, _| {})
        .await
        .unwrap();
    c.shutdown().await.unwrap();

    let recv_report = server.await.unwrap();
    assert_eq!(send_report.file_size, file_size as u64);
    assert_eq!(send_report.chunks_transferred, 6);
    assert_eq!(recv_report.chunks_transferred, 6);
    assert_eq!(recv_report.file_sha256, expected_sha);

    let dst_path = out_dir.join("big_archive.bin");
    let part_path = part_file_path(&out_dir, "big_archive.bin", &expected_sha);
    assert!(!part_path.exists());
    assert!(dst_path.exists());
    assert_eq!(std::fs::read(&dst_path).unwrap(), data);
}

#[tokio::test]
async fn test_empty_and_exact_multiple_files() {
    let tmp = TempDir::new("edge_sizes");
    let src_dir = tmp.path().join("src");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();

    let empty_path = src_dir.join("empty.txt");
    std::fs::write(&empty_path, b"").unwrap();

    let exact_data = deterministic_bytes(2 * DEFAULT_CHUNK_SIZE as usize);
    let exact_path = src_dir.join("exact_2mb.bin");
    std::fs::write(&exact_path, &exact_data).unwrap();

    let (client_id, server_id, client_trust, server_trust) = make_pair();
    let (listener, addr) = bind_loopback().await;
    let out_dir_srv = out_dir.clone();

    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
            .await
            .unwrap();
        while let Some(msg) = s.recv_message().await.unwrap() {
            if let Message::FileOffer {
                transfer_id,
                name,
                file_size,
                chunk_size,
                file_sha256,
            } = msg
            {
                let offer = FileOfferData {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                };
                transfer::receive_file(&mut s, offer, &out_dir_srv, |_, _, _| {})
                    .await
                    .unwrap();
            }
        }
    });

    let sock = TcpStream::connect(addr).await.unwrap();
    let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
        .await
        .unwrap();
    let r1 = transfer::send_file(&mut c, &empty_path, SendOptions::default(), |_, _, _| {})
        .await
        .unwrap();
    assert_eq!(r1.file_size, 0);
    assert_eq!(r1.chunks_transferred, 0);

    let r2 = transfer::send_file(&mut c, &exact_path, SendOptions::default(), |_, _, _| {})
        .await
        .unwrap();
    assert_eq!(r2.file_size, 2 * DEFAULT_CHUNK_SIZE as u64);
    assert_eq!(r2.chunks_transferred, 2);
    c.shutdown().await.unwrap();

    server.await.unwrap();

    assert_eq!(std::fs::read(out_dir.join("empty.txt")).unwrap(), b"");
    assert_eq!(
        std::fs::read(out_dir.join("exact_2mb.bin")).unwrap(),
        exact_data
    );
}

#[tokio::test]
async fn test_file_transfer_resume_after_disconnect() {
    let tmp = TempDir::new("resume");
    let src_dir = tmp.path().join("src");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();

    let file_size = 5 * DEFAULT_CHUNK_SIZE as usize + 321_000;
    let data = deterministic_bytes(file_size);
    let src_path = src_dir.join("video.mp4");
    std::fs::write(&src_path, &data).unwrap();
    let expected_sha = crypto::sha256(&data);

    let (client_id, server_id, client_trust, server_trust) = make_pair();
    let (listener, addr) = bind_loopback().await;
    let out_dir_srv = out_dir.clone();

    let server = tokio::spawn(async move {
        // Session 1: aborted after 3 chunks
        {
            let (sock, _) = listener.accept().await.unwrap();
            let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
                .await
                .unwrap();
            let offer = match s.recv_message().await.unwrap().unwrap() {
                Message::FileOffer {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                } => FileOfferData {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                },
                other => panic!("unexpected: {other:?}"),
            };
            let err = transfer::receive_file(&mut s, offer, &out_dir_srv, |_, _, _| {})
                .await
                .unwrap_err();
            assert!(matches!(err, TransferError::PeerDisconnected));
        }

        // Session 2: resume remaining 3 chunks
        {
            let (sock, _) = listener.accept().await.unwrap();
            let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
                .await
                .unwrap();
            let offer = match s.recv_message().await.unwrap().unwrap() {
                Message::FileOffer {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                } => FileOfferData {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                },
                other => panic!("unexpected: {other:?}"),
            };
            transfer::receive_file(&mut s, offer, &out_dir_srv, |_, _, _| {})
                .await
                .unwrap()
        }
    });

    // Attempt 1: abort after 3 chunks
    {
        let sock = TcpStream::connect(addr).await.unwrap();
        let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
            .await
            .unwrap();
        let err = transfer::send_file(
            &mut c,
            &src_path,
            SendOptions {
                chunk_size: DEFAULT_CHUNK_SIZE,
                abort_after_chunks: Some(3),
            },
            |_, _, _| {},
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            TransferError::AbortedForTest { chunks_sent: 3 }
        ));
        drop(c);
    }

    // Attempt 2: reconnect and resume
    let sock = TcpStream::connect(addr).await.unwrap();
    let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
        .await
        .unwrap();
    let send_report = transfer::send_file(&mut c, &src_path, SendOptions::default(), |_, _, _| {})
        .await
        .unwrap();
    c.shutdown().await.unwrap();

    let recv_report = server.await.unwrap();

    let expected_offset = 3 * DEFAULT_CHUNK_SIZE as u64;
    assert_eq!(send_report.resume_offset, expected_offset);
    assert_eq!(send_report.chunks_transferred, 3);
    assert_eq!(recv_report.resume_offset, expected_offset);
    assert_eq!(recv_report.chunks_transferred, 3);

    let part_path = part_file_path(&out_dir, "video.mp4", &expected_sha);
    let dst_path = out_dir.join("video.mp4");
    assert!(!part_path.exists());
    assert!(dst_path.exists());
    let (_, actual_sha) = hash_file_sha256(&dst_path).await.unwrap();
    assert_eq!(actual_sha, expected_sha);
    assert_eq!(std::fs::read(&dst_path).unwrap(), data);
}

#[tokio::test]
async fn test_resume_truncates_unaligned_partial_file() {
    let tmp = TempDir::new("unaligned");
    let src_dir = tmp.path().join("src");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();

    let chunk_size = 64 * 1024u32;
    let file_size = 4 * chunk_size as usize + 5_000;
    let data = deterministic_bytes(file_size);
    let src_path = src_dir.join("aligned_test.bin");
    std::fs::write(&src_path, &data).unwrap();
    let expected_sha = crypto::sha256(&data);

    // Pre-populate .part with 2 valid chunks + 12,345 bytes of trailing garbage.
    let part_path = part_file_path(&out_dir, "aligned_test.bin", &expected_sha);
    let mut partial = data[..2 * chunk_size as usize].to_vec();
    partial.extend(vec![0xFF; 12_345]);
    std::fs::write(&part_path, &partial).unwrap();

    let (client_id, server_id, client_trust, server_trust) = make_pair();
    let (listener, addr) = bind_loopback().await;
    let out_dir_srv = out_dir.clone();

    let server = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
            .await
            .unwrap();
        let offer = match s.recv_message().await.unwrap().unwrap() {
            Message::FileOffer {
                transfer_id,
                name,
                file_size,
                chunk_size,
                file_sha256,
            } => FileOfferData {
                transfer_id,
                name,
                file_size,
                chunk_size,
                file_sha256,
            },
            other => panic!("unexpected: {other:?}"),
        };
        transfer::receive_file(&mut s, offer, &out_dir_srv, |_, _, _| {})
            .await
            .unwrap()
    });

    let sock = TcpStream::connect(addr).await.unwrap();
    let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
        .await
        .unwrap();
    let send_report = transfer::send_file(
        &mut c,
        &src_path,
        SendOptions {
            chunk_size,
            abort_after_chunks: None,
        },
        |_, _, _| {},
    )
    .await
    .unwrap();
    c.shutdown().await.unwrap();

    let recv_report = server.await.unwrap();
    assert_eq!(send_report.resume_offset, 2 * chunk_size as u64);
    assert_eq!(recv_report.resume_offset, 2 * chunk_size as u64);
    assert_eq!(send_report.chunks_transferred, 3);

    let dst_path = out_dir.join("aligned_test.bin");
    assert_eq!(std::fs::read(&dst_path).unwrap(), data);
}

#[tokio::test]
async fn test_corrupted_chunk_rejected_and_resumed() {
    let tmp = TempDir::new("bad_chunk");
    let src_dir = tmp.path().join("src");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();

    let chunk_size = 64 * 1024u32;
    let file_size = 2 * chunk_size as usize + 1_234;
    let data = deterministic_bytes(file_size);
    let src_path = src_dir.join("corrupt.bin");
    std::fs::write(&src_path, &data).unwrap();
    let expected_sha = crypto::sha256(&data);

    let (client_id, server_id, client_trust, server_trust) = make_pair();
    let (listener, addr) = bind_loopback().await;
    let out_dir_srv = out_dir.clone();

    let server = tokio::spawn(async move {
        // Session 1: chunk 0 valid, chunk 1 has bad SHA-256
        {
            let (sock, _) = listener.accept().await.unwrap();
            let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
                .await
                .unwrap();
            let offer = match s.recv_message().await.unwrap().unwrap() {
                Message::FileOffer {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                } => FileOfferData {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                },
                other => panic!("unexpected: {other:?}"),
            };
            let err = transfer::receive_file(&mut s, offer, &out_dir_srv, |_, _, _| {})
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                TransferError::ChunkHashMismatch { chunk_index: 1 }
            ));
        }

        // Session 2: resumes from chunk 1 and succeeds
        {
            let (sock, _) = listener.accept().await.unwrap();
            let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
                .await
                .unwrap();
            let offer = match s.recv_message().await.unwrap().unwrap() {
                Message::FileOffer {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                } => FileOfferData {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                },
                other => panic!("unexpected: {other:?}"),
            };
            transfer::receive_file(&mut s, offer, &out_dir_srv, |_, _, _| {})
                .await
                .unwrap()
        }
    });

    // Session 1: craft offer + chunk 0 + corrupted chunk 1
    {
        let sock = TcpStream::connect(addr).await.unwrap();
        let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
            .await
            .unwrap();
        let tid = 777u64;
        c.send_message(&Message::FileOffer {
            transfer_id: tid,
            name: "corrupt.bin".to_owned(),
            file_size: file_size as u64,
            chunk_size,
            file_sha256: expected_sha,
        })
        .await
        .unwrap();
        assert_eq!(
            c.recv_message().await.unwrap(),
            Some(Message::FileAccept {
                transfer_id: tid,
                accepted: true,
                resume_offset: 0
            })
        );

        let chunk0 = &data[..chunk_size as usize];
        c.send_message(&Message::FileChunk {
            transfer_id: tid,
            chunk_index: 0,
            data: chunk0.to_vec(),
            chunk_sha256: crypto::sha256(chunk0),
        })
        .await
        .unwrap();

        let chunk1 = &data[chunk_size as usize..2 * chunk_size as usize];
        let mut bad_sha = crypto::sha256(chunk1);
        bad_sha[0] ^= 0xFF;
        c.send_message(&Message::FileChunk {
            transfer_id: tid,
            chunk_index: 1,
            data: chunk1.to_vec(),
            chunk_sha256: bad_sha,
        })
        .await
        .unwrap();

        match c.recv_message().await.unwrap() {
            Some(Message::Error {
                code: ErrorCode::BadHash,
                ..
            }) => {}
            other => panic!("expected Error(BadHash), got {other:?}"),
        }
    }

    // Session 2: normal resume
    let sock = TcpStream::connect(addr).await.unwrap();
    let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
        .await
        .unwrap();
    let send_report = transfer::send_file(
        &mut c,
        &src_path,
        SendOptions {
            chunk_size,
            abort_after_chunks: None,
        },
        |_, _, _| {},
    )
    .await
    .unwrap();
    c.shutdown().await.unwrap();

    let recv_report = server.await.unwrap();
    assert_eq!(send_report.resume_offset, chunk_size as u64);
    assert_eq!(send_report.chunks_transferred, 2);
    assert_eq!(recv_report.resume_offset, chunk_size as u64);
    assert_eq!(recv_report.chunks_transferred, 2);
    assert_eq!(std::fs::read(out_dir.join("corrupt.bin")).unwrap(), data);
}

#[tokio::test]
async fn test_one_step_qr_pairing_and_prefix_demux() {
    use tokio::io::AsyncReadExt;

    let pc_id = IdentityKeyPair::generate();
    let phone_id = IdentityKeyPair::generate();
    let token = [0xABu8; 16];
    let bad_token = [0xCDu8; 16];

    let uri = pc_rust::config::build_pairing_uri_with_token(
        &pc_id,
        "Win11-PC",
        Some("127.0.0.1"),
        Some(7878),
        Some(&token),
    );
    let parsed = pc_rust::config::parse_pairing_info(&uri).unwrap();
    assert_eq!(parsed.pubkey, pc_id.public_key_bytes());
    assert_eq!(parsed.token, Some(token));

    let trusted_live = std::sync::Arc::new(std::sync::RwLock::new(TrustedPeers::new()));
    let (listener, addr) = bind_loopback().await;
    let trusted_srv = std::sync::Arc::clone(&trusted_live);
    let pc_srv = IdentityKeyPair::from_seed(*pc_id.seed_bytes());

    let server = tokio::spawn(async move {
        let mut received_text = None;
        for _ in 0..3 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 4];
            sock.read_exact(&mut prefix).await.unwrap();
            if prefix == pc_rust::protocol::PAIRING_MAGIC {
                if let Ok(req) = pc_rust::protocol::handle_pairing_request(&mut sock, &token).await {
                    let mut guard = trusted_srv.write().unwrap();
                    guard.insert(req.pubkey);
                }
            } else {
                let snapshot = trusted_srv.read().unwrap().clone();
                let mut stream = SecureStream::accept_responder_with_prefix(
                    sock,
                    prefix,
                    &pc_srv,
                    &snapshot,
                )
                .await
                .unwrap();
                if let Some(Message::Text(txt)) = stream.recv_message().await.unwrap() {
                    received_text = Some(txt);
                }
            }
        }
        received_text
    });

    // 1. Wrong token is rejected
    let mut bad_sock = TcpStream::connect(addr).await.unwrap();
    assert!(
        pc_rust::protocol::send_pairing_request(&mut bad_sock, &bad_token, &phone_id, 50001, "iPhone")
            .await
            .is_err()
    );

    // 2. Valid token pairs phone key automatically
    let mut ok_sock = TcpStream::connect(addr).await.unwrap();
    pc_rust::protocol::send_pairing_request(&mut ok_sock, &token, &phone_id, 50001, "iPhone 15")
        .await
        .unwrap();

    // 3. Subsequent encrypted LBR1 session succeeds immediately without manual key copy
    let mut phone_trust = TrustedPeers::new();
    phone_trust.insert(pc_id.public_key_bytes());
    let lbr_sock = TcpStream::connect(addr).await.unwrap();
    let mut c = SecureStream::connect_initiator(lbr_sock, &phone_id, &phone_trust)
        .await
        .unwrap();
    c.send_message(&Message::Text("1-step paired!".to_owned()))
        .await
        .unwrap();
    c.shutdown().await.unwrap();

    assert_eq!(server.await.unwrap().as_deref(), Some("1-step paired!"));
}

#[tokio::test]
async fn test_bidirectional_chat_sync_over_secure_stream() {
    use pc_rust::chat::{decode_envelope, encode_envelope, ChatMessage, ChatStore};

    let (client_id, server_id, client_trust, server_trust) = make_pair();
    let (listener, addr) = bind_loopback().await;

    let mut pc_store = ChatStore::default();
    pc_store.messages.push(ChatMessage {
        id: "pc_offline".to_owned(),
        ts_ms: 2_000,
        sender_fp: server_id.fingerprint_hex(),
        sender_name: "Win11-PC".to_owned(),
        text: "Сообщение с ПК".to_owned(),
    });

    let mut phone_store = ChatStore::default();
    phone_store.messages.push(ChatMessage {
        id: "ip_offline".to_owned(),
        ts_ms: 1_000,
        sender_fp: client_id.fingerprint_hex(),
        sender_name: "iPhone 15".to_owned(),
        text: "Сообщение с iPhone".to_owned(),
    });

    let pc_store_srv = pc_store.clone();
    let server = tokio::spawn(async move {
        let mut srv_store = pc_store_srv;
        let (sock, _) = listener.accept().await.unwrap();
        let mut s = SecureStream::accept_responder(sock, &server_id, &server_trust)
            .await
            .unwrap();
        while let Some(msg) = s.recv_message().await.unwrap() {
            if let Message::Text(raw) = msg {
                let env = decode_envelope(&raw).expect("chat envelope");
                srv_store.merge(env.messages, env.cleared_before_ms);
                if env.kind == "sync_req" {
                    let reply = encode_envelope(&srv_store.make_envelope("sync_res")).unwrap();
                    s.send_message(&Message::Text(reply)).await.unwrap();
                }
            }
        }
        srv_store
    });

    let sock = TcpStream::connect(addr).await.unwrap();
    let mut c = SecureStream::connect_initiator(sock, &client_id, &client_trust)
        .await
        .unwrap();
    let req = phone_store.encode_envelope("sync_req").unwrap();
    c.send_message(&Message::Text(req)).await.unwrap();
    match c.recv_message().await.unwrap() {
        Some(Message::Text(reply_raw)) => {
            let env = decode_envelope(&reply_raw).unwrap();
            assert_eq!(env.kind, "sync_res");
            phone_store.merge(env.messages, env.cleared_before_ms);
        }
        other => panic!("expected sync_res Message::Text, got {other:?}"),
    }
    c.shutdown().await.unwrap();

    let final_pc_store = server.await.unwrap();
    assert_eq!(final_pc_store, phone_store);
    assert_eq!(final_pc_store.messages.len(), 2);
    assert_eq!(final_pc_store.messages[0].id, "ip_offline");
    assert_eq!(final_pc_store.messages[1].id, "pc_offline");
}
