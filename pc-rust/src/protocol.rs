use std::path::{Component, Path};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::crypto::{
    fingerprint_hex, responder_handshake, CipherState, CryptoError, IdentityKeyPair,
    InitiatorHandshake, SessionKeys, TrustedPeers, AEAD_TAG_LEN, HELLO_LEN, MAX_FRAME_LEN,
    MAX_PLAINTEXT_LEN,
};

/// 4-byte wire prefix identifying a 1-step QR mutual pairing request (`"LBP1"`).
pub const PAIRING_MAGIC: [u8; 4] = *b"LBP1";

pub const MSG_TEXT: u8 = 0x01;
pub const MSG_FILE_OFFER: u8 = 0x02;
pub const MSG_FILE_ACCEPT: u8 = 0x03;
pub const MSG_FILE_CHUNK: u8 = 0x04;
pub const MSG_FILE_DONE: u8 = 0x05;
pub const MSG_ERROR: u8 = 0x7F;
pub const MSG_PING: u8 = 0xFE;
pub const MSG_PONG: u8 = 0xFF;

/// Default file chunk size: 1 MiB.
pub const DEFAULT_CHUNK_SIZE: u32 = 1_048_576;
/// Fixed byte overhead of a `FILE_CHUNK` plaintext frame:
/// `msg_type (1) + transfer_id (8) + chunk_index (8) + data_len (4) + chunk_sha256 (32)`.
pub const FILE_CHUNK_OVERHEAD: usize = 1 + 8 + 8 + 4 + 32;
/// Maximum `data_len` that fits in a single `FILE_CHUNK` frame within `MAX_FRAME_LEN`.
pub const MAX_CHUNK_DATA_LEN: u32 = (MAX_PLAINTEXT_LEN - FILE_CHUNK_OVERHEAD) as u32;
/// Timeout applied to the 2-message handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("handshake timed out")]
    HandshakeTimeout,
    #[error("unexpected EOF while reading frame")]
    UnexpectedEof,
    #[error("empty plaintext frame")]
    EmptyFrame,
    #[error("unknown message type: 0x{0:02x}")]
    UnknownMessageType(u8),
    #[error("truncated message payload")]
    TruncatedPayload,
    #[error("trailing bytes ({0}) after message payload")]
    TrailingBytes(usize),
    #[error("invalid UTF-8 string")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("invalid filename: {0}")]
    InvalidFilename(String),
    #[error("invalid field value: {0}")]
    InvalidField(String),
    #[error("message exceeds maximum frame size ({0} bytes > {MAX_PLAINTEXT_LEN})")]
    MessageTooLarge(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FileDoneStatus {
    Ok = 0,
    HashMismatch = 1,
}

impl FileDoneStatus {
    pub fn from_u8(v: u8) -> Result<Self, ProtocolError> {
        match v {
            0 => Ok(Self::Ok),
            1 => Ok(Self::HashMismatch),
            _ => Err(ProtocolError::InvalidField(format!(
                "invalid FILE_DONE status {v}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    Unknown,
    BadHash,
    DiskFull,
    Rejected,
    Other(u16),
}

impl ErrorCode {
    pub fn from_u16(code: u16) -> Self {
        match code {
            1 => Self::Unknown,
            2 => Self::BadHash,
            3 => Self::DiskFull,
            4 => Self::Rejected,
            other => Self::Other(other),
        }
    }

    pub fn as_u16(self) -> u16 {
        match self {
            Self::Unknown => 1,
            Self::BadHash => 2,
            Self::DiskFull => 3,
            Self::Rejected => 4,
            Self::Other(c) => c,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Text(String),
    FileOffer {
        transfer_id: u64,
        name: String,
        file_size: u64,
        chunk_size: u32,
        file_sha256: [u8; 32],
    },
    FileAccept {
        transfer_id: u64,
        accepted: bool,
        resume_offset: u64,
    },
    FileChunk {
        transfer_id: u64,
        chunk_index: u64,
        data: Vec<u8>,
        chunk_sha256: [u8; 32],
    },
    FileDone {
        transfer_id: u64,
        status: FileDoneStatus,
    },
    Ping {
        timestamp: u64,
    },
    Pong {
        timestamp: u64,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Validates that `name` is a safe single-component basename suitable for Windows and iOS.
pub fn validate_filename(name: &str) -> Result<(), ProtocolError> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(ProtocolError::InvalidFilename(format!(
            "forbidden filename {name:?}"
        )));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(ProtocolError::InvalidFilename(format!(
            "filename must not end with dot or space: {name:?}"
        )));
    }
    for ch in name.chars() {
        if (ch as u32) < 0x20 || matches!(ch, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        {
            return Err(ProtocolError::InvalidFilename(format!(
                "forbidden character {ch:?} in filename {name:?}"
            )));
        }
    }

    let stem = name.split('.').next().unwrap_or("");
    let upper = stem.to_ascii_uppercase();
    let is_reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.as_bytes()[3], b'1'..=b'9'));
    if is_reserved {
        return Err(ProtocolError::InvalidFilename(format!(
            "reserved Windows device name: {name:?}"
        )));
    }

    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(ProtocolError::InvalidFilename(format!(
            "filename must be a single path component: {name:?}"
        ))),
    }
}

impl Message {
    /// Serializes `self` into `buf` (cleared first) using Big-Endian wire encoding.
    pub fn encode_into(&self, buf: &mut Vec<u8>) -> Result<(), ProtocolError> {
        buf.clear();
        match self {
            Message::Text(text) => {
                let bytes = text.as_bytes();
                let len = u32::try_from(bytes.len())
                    .map_err(|_| ProtocolError::MessageTooLarge(bytes.len()))?;
                let total = 1usize.saturating_add(4).saturating_add(bytes.len());
                if total > MAX_PLAINTEXT_LEN {
                    return Err(ProtocolError::MessageTooLarge(total));
                }
                buf.reserve(total);
                buf.push(MSG_TEXT);
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(bytes);
            }
            Message::FileOffer {
                transfer_id,
                name,
                file_size,
                chunk_size,
                file_sha256,
            } => {
                validate_filename(name)?;
                if *chunk_size == 0 || *chunk_size > MAX_CHUNK_DATA_LEN {
                    return Err(ProtocolError::InvalidField(format!(
                        "chunk_size {chunk_size} out of range 1..={MAX_CHUNK_DATA_LEN}"
                    )));
                }
                let name_bytes = name.as_bytes();
                let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
                    ProtocolError::InvalidFilename(format!(
                        "filename too long ({} bytes)",
                        name_bytes.len()
                    ))
                })?;
                let total = 1 + 8 + 2 + name_bytes.len() + 8 + 4 + 32;
                if total > MAX_PLAINTEXT_LEN {
                    return Err(ProtocolError::MessageTooLarge(total));
                }
                buf.reserve(total);
                buf.push(MSG_FILE_OFFER);
                buf.extend_from_slice(&transfer_id.to_be_bytes());
                buf.extend_from_slice(&name_len.to_be_bytes());
                buf.extend_from_slice(name_bytes);
                buf.extend_from_slice(&file_size.to_be_bytes());
                buf.extend_from_slice(&chunk_size.to_be_bytes());
                buf.extend_from_slice(file_sha256);
            }
            Message::FileAccept {
                transfer_id,
                accepted,
                resume_offset,
            } => {
                buf.reserve(1 + 8 + 1 + 8);
                buf.push(MSG_FILE_ACCEPT);
                buf.extend_from_slice(&transfer_id.to_be_bytes());
                buf.push(u8::from(*accepted));
                buf.extend_from_slice(&resume_offset.to_be_bytes());
            }
            Message::FileChunk {
                transfer_id,
                chunk_index,
                data,
                chunk_sha256,
            } => {
                if data.len() > MAX_CHUNK_DATA_LEN as usize {
                    return Err(ProtocolError::MessageTooLarge(
                        FILE_CHUNK_OVERHEAD + data.len(),
                    ));
                }
                let data_len = data.len() as u32;
                buf.reserve(FILE_CHUNK_OVERHEAD + data.len());
                buf.push(MSG_FILE_CHUNK);
                buf.extend_from_slice(&transfer_id.to_be_bytes());
                buf.extend_from_slice(&chunk_index.to_be_bytes());
                buf.extend_from_slice(&data_len.to_be_bytes());
                buf.extend_from_slice(data);
                buf.extend_from_slice(chunk_sha256);
            }
            Message::FileDone {
                transfer_id,
                status,
            } => {
                buf.reserve(1 + 8 + 1);
                buf.push(MSG_FILE_DONE);
                buf.extend_from_slice(&transfer_id.to_be_bytes());
                buf.push(*status as u8);
            }
            Message::Ping { timestamp } => {
                buf.reserve(9);
                buf.push(MSG_PING);
                buf.extend_from_slice(&timestamp.to_be_bytes());
            }
            Message::Pong { timestamp } => {
                buf.reserve(9);
                buf.push(MSG_PONG);
                buf.extend_from_slice(&timestamp.to_be_bytes());
            }
            Message::Error { code, message } => {
                let msg_bytes = message.as_bytes();
                let msg_len = u16::try_from(msg_bytes.len())
                    .map_err(|_| ProtocolError::MessageTooLarge(1 + 2 + 2 + msg_bytes.len()))?;
                let total = 1 + 2 + 2 + msg_bytes.len();
                buf.reserve(total);
                buf.push(MSG_ERROR);
                buf.extend_from_slice(&code.as_u16().to_be_bytes());
                buf.extend_from_slice(&msg_len.to_be_bytes());
                buf.extend_from_slice(msg_bytes);
            }
        }
        Ok(())
    }

    /// Serializes `self` into a newly allocated plaintext buffer.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut buf = Vec::new();
        self.encode_into(&mut buf)?;
        Ok(buf)
    }

    /// Deserializes a decrypted plaintext frame into a `Message`.
    pub fn decode(plaintext: &[u8]) -> Result<Self, ProtocolError> {
        let mut cur = Cursor::new(plaintext);
        let msg_type = cur.read_u8().map_err(|_| ProtocolError::EmptyFrame)?;
        let msg = match msg_type {
            MSG_TEXT => {
                let len = cur.read_u32()? as usize;
                let bytes = cur.read_bytes(len)?;
                let text = std::str::from_utf8(bytes)?.to_owned();
                Message::Text(text)
            }
            MSG_FILE_OFFER => {
                let transfer_id = cur.read_u64()?;
                let name_len = cur.read_u16()? as usize;
                let name_bytes = cur.read_bytes(name_len)?;
                let name = std::str::from_utf8(name_bytes)?.to_owned();
                validate_filename(&name)?;
                let file_size = cur.read_u64()?;
                let chunk_size = cur.read_u32()?;
                if chunk_size == 0 || chunk_size > MAX_CHUNK_DATA_LEN {
                    return Err(ProtocolError::InvalidField(format!(
                        "chunk_size {chunk_size} out of range 1..={MAX_CHUNK_DATA_LEN}"
                    )));
                }
                let file_sha256 = cur.read_fixed::<32>()?;
                Message::FileOffer {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                }
            }
            MSG_FILE_ACCEPT => {
                let transfer_id = cur.read_u64()?;
                let accepted_raw = cur.read_u8()?;
                let accepted = match accepted_raw {
                    0 => false,
                    1 => true,
                    v => {
                        return Err(ProtocolError::InvalidField(format!(
                            "invalid FILE_ACCEPT accepted byte {v}"
                        )))
                    }
                };
                let resume_offset = cur.read_u64()?;
                Message::FileAccept {
                    transfer_id,
                    accepted,
                    resume_offset,
                }
            }
            MSG_FILE_CHUNK => {
                let transfer_id = cur.read_u64()?;
                let chunk_index = cur.read_u64()?;
                let data_len = cur.read_u32()? as usize;
                if data_len > MAX_CHUNK_DATA_LEN as usize {
                    return Err(ProtocolError::MessageTooLarge(
                        FILE_CHUNK_OVERHEAD + data_len,
                    ));
                }
                let data = cur.read_bytes(data_len)?.to_vec();
                let chunk_sha256 = cur.read_fixed::<32>()?;
                Message::FileChunk {
                    transfer_id,
                    chunk_index,
                    data,
                    chunk_sha256,
                }
            }
            MSG_FILE_DONE => {
                let transfer_id = cur.read_u64()?;
                let status = FileDoneStatus::from_u8(cur.read_u8()?)?;
                Message::FileDone {
                    transfer_id,
                    status,
                }
            }
            MSG_PING => {
                let timestamp = cur.read_u64()?;
                Message::Ping { timestamp }
            }
            MSG_PONG => {
                let timestamp = cur.read_u64()?;
                Message::Pong { timestamp }
            }
            MSG_ERROR => {
                let code = ErrorCode::from_u16(cur.read_u16()?);
                let msg_len = cur.read_u16()? as usize;
                let msg_bytes = cur.read_bytes(msg_len)?;
                let message = std::str::from_utf8(msg_bytes)?.to_owned();
                Message::Error { code, message }
            }
            other => return Err(ProtocolError::UnknownMessageType(other)),
        };

        let remaining = cur.remaining();
        if remaining != 0 {
            return Err(ProtocolError::TrailingBytes(remaining));
        }
        Ok(msg)
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ProtocolError::TruncatedPayload)?;
        if end > self.buf.len() {
            return Err(ProtocolError::TruncatedPayload);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], ProtocolError> {
        let slice = self.read_bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, ProtocolError> {
        Ok(u16::from_be_bytes(self.read_fixed::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_be_bytes(self.read_fixed::<8>()?))
    }
}

/// Encrypted, mutually authenticated framed stream over any async byte stream.
pub struct SecureStream<S> {
    stream: S,
    tx: CipherState,
    rx: CipherState,
    peer_identity: [u8; 32],
    tx_plain_buf: Vec<u8>,
    tx_wire_buf: Vec<u8>,
    rx_buf: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SecureStream<S> {
    fn from_keys(stream: S, keys: SessionKeys) -> Self {
        Self {
            stream,
            tx: CipherState::new(&keys.tx_key),
            rx: CipherState::new(&keys.rx_key),
            peer_identity: keys.peer_identity,
            tx_plain_buf: Vec::with_capacity(4096),
            tx_wire_buf: Vec::with_capacity(4096),
            rx_buf: Vec::with_capacity(4096),
        }
    }

    /// Runs the Initiator (client) handshake over `stream` with a 15-second timeout.
    pub async fn connect_initiator(
        mut stream: S,
        identity: &IdentityKeyPair,
        trusted: &TrustedPeers,
    ) -> Result<Self, ProtocolError> {
        let keys = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let handshake = InitiatorHandshake::start(identity);
            stream.write_all(handshake.client_hello_bytes()).await?;
            stream.flush().await?;

            let mut server_hello = [0u8; HELLO_LEN];
            read_exact_or_eof(&mut stream, &mut server_hello).await?;

            let keys = handshake.finish(&server_hello, trusted)?;
            Ok::<_, ProtocolError>(keys)
        })
        .await
        .map_err(|_| ProtocolError::HandshakeTimeout)??;

        Ok(Self::from_keys(stream, keys))
    }

    /// Runs the Responder (server) handshake over `stream` with a 15-second timeout.
    pub async fn accept_responder(
        mut stream: S,
        identity: &IdentityKeyPair,
        trusted: &TrustedPeers,
    ) -> Result<Self, ProtocolError> {
        let prefix = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut p = [0u8; 4];
            read_exact_or_eof(&mut stream, &mut p).await?;
            Ok::<_, ProtocolError>(p)
        })
        .await
        .map_err(|_| ProtocolError::HandshakeTimeout)??;

        Self::accept_responder_with_prefix(stream, prefix, identity, trusted).await
    }

    /// Runs the Responder (server) handshake when the first 4 bytes of `CLIENT_HELLO`
    /// have already been read (used to demultiplex `"LBR1"` transfers from `"LBP1"` pairing).
    pub async fn accept_responder_with_prefix(
        mut stream: S,
        prefix: [u8; 4],
        identity: &IdentityKeyPair,
        trusted: &TrustedPeers,
    ) -> Result<Self, ProtocolError> {
        let keys = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut client_hello = [0u8; HELLO_LEN];
            client_hello[..4].copy_from_slice(&prefix);
            read_exact_or_eof(&mut stream, &mut client_hello[4..]).await?;

            let (server_hello, keys) = responder_handshake(identity, &client_hello, trusted)?;
            stream.write_all(&server_hello).await?;
            stream.flush().await?;
            Ok::<_, ProtocolError>(keys)
        })
        .await
        .map_err(|_| ProtocolError::HandshakeTimeout)??;

        Ok(Self::from_keys(stream, keys))
    }

    /// Returns the authenticated peer's 32-byte Ed25519 public key.
    pub fn peer_identity(&self) -> &[u8; 32] {
        &self.peer_identity
    }

    /// Returns the authenticated peer's 16-char hex fingerprint.
    pub fn peer_fingerprint(&self) -> String {
        fingerprint_hex(&self.peer_identity)
    }

    /// Serializes, encrypts, and sends a protocol message.
    pub async fn send_message(&mut self, msg: &Message) -> Result<(), ProtocolError> {
        msg.encode_into(&mut self.tx_plain_buf)?;
        self.tx
            .encrypt_frame_into(&self.tx_plain_buf, &mut self.tx_wire_buf)?;
        self.stream.write_all(&self.tx_wire_buf).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Receives and decrypts the next protocol message, returning `Ok(None)` on clean EOF.
    pub async fn recv_message(&mut self) -> Result<Option<Message>, ProtocolError> {
        let mut len_be = [0u8; 4];
        let mut read = 0usize;
        while read < 4 {
            let n = self.stream.read(&mut len_be[read..]).await?;
            if n == 0 {
                if read == 0 {
                    return Ok(None);
                }
                return Err(ProtocolError::UnexpectedEof);
            }
            read += n;
        }

        let frame_len = u32::from_be_bytes(len_be);
        if frame_len < AEAD_TAG_LEN as u32 {
            return Err(CryptoError::FrameTooSmall(frame_len).into());
        }
        if frame_len > MAX_FRAME_LEN {
            return Err(CryptoError::FrameTooLarge(frame_len).into());
        }

        self.rx_buf.resize(frame_len as usize, 0);
        read_exact_or_eof(&mut self.stream, &mut self.rx_buf).await?;

        self.rx.decrypt_frame_in_place(len_be, &mut self.rx_buf)?;
        let msg = Message::decode(&self.rx_buf)?;
        Ok(Some(msg))
    }

    /// Gracefully shuts down the write half of the underlying stream.
    pub async fn shutdown(&mut self) -> Result<(), ProtocolError> {
        self.stream.shutdown().await?;
        Ok(())
    }
}

async fn read_exact_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), ProtocolError> {
    match reader.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(ProtocolError::UnexpectedEof)
        }
        Err(e) => Err(ProtocolError::Io(e)),
    }
}

/// Decoded payload of a 1-step QR pairing request (`"LBP1"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingRequest {
    pub token: [u8; 16],
    pub pubkey: [u8; 32],
    pub listen_port: u16,
    pub name: String,
}

/// Handles a 1-step QR pairing request after the 4-byte `PAIRING_MAGIC` (`"LBP1"`) prefix has been read.
/// Replies with `LBP1\x01` on success or `LBP1\x00` on invalid token/key.
pub async fn handle_pairing_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    expected_token: &[u8; 16],
) -> Result<PairingRequest, ProtocolError> {
    let parsed = tokio::time::timeout(Duration::from_secs(10), async {
        let mut header = [0u8; 16 + 32 + 2 + 2];
        read_exact_or_eof(stream, &mut header).await?;

        let mut token = [0u8; 16];
        token.copy_from_slice(&header[0..16]);
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&header[16..48]);
        let listen_port = u16::from_be_bytes([header[48], header[49]]);
        let name_len = u16::from_be_bytes([header[50], header[51]]) as usize;
        if name_len > 128 {
            return Err(ProtocolError::InvalidField(format!(
                "pairing name too long ({name_len} bytes)"
            )));
        }
        let mut name_bytes = vec![0u8; name_len];
        if name_len > 0 {
            read_exact_or_eof(stream, &mut name_bytes).await?;
        }
        let name = String::from_utf8(name_bytes)
            .map_err(|e| ProtocolError::InvalidUtf8(e.utf8_error()))?;
        Ok((token, pubkey, listen_port, name))
    })
    .await
    .map_err(|_| ProtocolError::HandshakeTimeout)??;

    let (token, pubkey, listen_port, name) = parsed;
    let mut diff = 0u8;
    for (a, b) in token.iter().zip(expected_token.iter()) {
        diff |= a ^ b;
    }

    if diff != 0 || VerifyingKey::from_bytes(&pubkey).is_err() {
        let _ = stream.write_all(b"LBP1\x00").await;
        let _ = stream.flush().await;
        return Err(if diff != 0 {
            ProtocolError::InvalidField("invalid pairing token".to_owned())
        } else {
            CryptoError::InvalidPublicKey.into()
        });
    }

    stream.write_all(b"LBP1\x01").await?;
    stream.flush().await?;

    let clean_name = name.trim();
    let final_name = if clean_name.is_empty() {
        format!("iPhone-{}", &fingerprint_hex(&pubkey)[..6])
    } else {
        clean_name.to_owned()
    };

    Ok(PairingRequest {
        token,
        pubkey,
        listen_port,
        name: final_name,
    })
}

/// Sends a 1-step QR pairing request (`"LBP1"`) over `stream` and awaits the 5-byte ack.
pub async fn send_pairing_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    token: &[u8; 16],
    identity: &IdentityKeyPair,
    listen_port: u16,
    device_name: &str,
) -> Result<(), ProtocolError> {
    let mut name_bytes = device_name.as_bytes();
    if name_bytes.len() > 128 {
        let mut end = 128;
        while !device_name.is_char_boundary(end) {
            end -= 1;
        }
        name_bytes = &name_bytes[..end];
    }
    let mut buf = Vec::with_capacity(4 + 16 + 32 + 2 + 2 + name_bytes.len());
    buf.extend_from_slice(&PAIRING_MAGIC);
    buf.extend_from_slice(token);
    buf.extend_from_slice(&identity.public_key_bytes());
    buf.extend_from_slice(&listen_port.to_be_bytes());
    buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(name_bytes);

    stream.write_all(&buf).await?;
    stream.flush().await?;

    let mut ack = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(10), read_exact_or_eof(stream, &mut ack))
        .await
        .map_err(|_| ProtocolError::HandshakeTimeout)??;
    if &ack[..4] != b"LBP1" {
        return Err(ProtocolError::InvalidField("invalid pairing ack magic".to_owned()));
    }
    if ack[4] != 1 {
        return Err(ProtocolError::InvalidField("pairing token rejected by PC".to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_encoding_matches_spec_exact_bytes() {
        // TEXT (0x01)
        let msg = Message::Text("Hi".to_owned());
        assert_eq!(
            msg.encode().unwrap(),
            vec![0x01, 0x00, 0x00, 0x00, 0x02, b'H', b'i']
        );
        assert_eq!(Message::decode(&msg.encode().unwrap()).unwrap(), msg);

        // FILE_OFFER (0x02)
        let hash = [0xAA; 32];
        let offer = Message::FileOffer {
            transfer_id: 0x0102030405060708,
            name: "a.bin".to_owned(),
            file_size: 0x1122334455667788,
            chunk_size: DEFAULT_CHUNK_SIZE,
            file_sha256: hash,
        };
        let encoded = offer.encode().unwrap();
        let mut expected = vec![0x02];
        expected.extend_from_slice(&0x0102030405060708u64.to_be_bytes());
        expected.extend_from_slice(&5u16.to_be_bytes());
        expected.extend_from_slice(b"a.bin");
        expected.extend_from_slice(&0x1122334455667788u64.to_be_bytes());
        expected.extend_from_slice(&DEFAULT_CHUNK_SIZE.to_be_bytes());
        expected.extend_from_slice(&hash);
        assert_eq!(encoded, expected);
        assert_eq!(Message::decode(&encoded).unwrap(), offer);

        // FILE_ACCEPT (0x03)
        let accept = Message::FileAccept {
            transfer_id: 42,
            accepted: true,
            resume_offset: 1_048_576,
        };
        let encoded = accept.encode().unwrap();
        let mut expected = vec![0x03];
        expected.extend_from_slice(&42u64.to_be_bytes());
        expected.push(1);
        expected.extend_from_slice(&1_048_576u64.to_be_bytes());
        assert_eq!(encoded, expected);
        assert_eq!(Message::decode(&encoded).unwrap(), accept);

        // FILE_CHUNK (0x04)
        let chunk_hash = [0xBB; 32];
        let chunk = Message::FileChunk {
            transfer_id: 7,
            chunk_index: 3,
            data: vec![1, 2, 3, 4],
            chunk_sha256: chunk_hash,
        };
        let encoded = chunk.encode().unwrap();
        let mut expected = vec![0x04];
        expected.extend_from_slice(&7u64.to_be_bytes());
        expected.extend_from_slice(&3u64.to_be_bytes());
        expected.extend_from_slice(&4u32.to_be_bytes());
        expected.extend_from_slice(&[1, 2, 3, 4]);
        expected.extend_from_slice(&chunk_hash);
        assert_eq!(encoded, expected);
        assert_eq!(Message::decode(&encoded).unwrap(), chunk);

        // FILE_DONE (0x05)
        let done = Message::FileDone {
            transfer_id: 9,
            status: FileDoneStatus::HashMismatch,
        };
        assert_eq!(
            done.encode().unwrap(),
            vec![0x05, 0, 0, 0, 0, 0, 0, 0, 9, 1]
        );
        assert_eq!(Message::decode(&done.encode().unwrap()).unwrap(), done);

        // PING (0xFE) & PONG (0xFF)
        let ping = Message::Ping { timestamp: 0xDEAD };
        assert_eq!(
            ping.encode().unwrap(),
            vec![0xFE, 0, 0, 0, 0, 0, 0, 0xDE, 0xAD]
        );
        assert_eq!(Message::decode(&ping.encode().unwrap()).unwrap(), ping);

        let pong = Message::Pong { timestamp: 0xBEEF };
        assert_eq!(
            pong.encode().unwrap(),
            vec![0xFF, 0, 0, 0, 0, 0, 0, 0xBE, 0xEF]
        );
        assert_eq!(Message::decode(&pong.encode().unwrap()).unwrap(), pong);

        // ERROR (0x7F)
        let err_msg = Message::Error {
            code: ErrorCode::BadHash,
            message: "bad".to_owned(),
        };
        assert_eq!(
            err_msg.encode().unwrap(),
            vec![0x7F, 0x00, 0x02, 0x00, 0x03, b'b', b'a', b'd']
        );
        assert_eq!(
            Message::decode(&err_msg.encode().unwrap()).unwrap(),
            err_msg
        );
    }

    #[test]
    fn decode_rejects_malformed_frames() {
        assert!(matches!(Message::decode(&[]), Err(ProtocolError::EmptyFrame)));
        assert!(matches!(
            Message::decode(&[0x99]),
            Err(ProtocolError::UnknownMessageType(0x99))
        ));
        // Truncated TEXT
        assert!(matches!(
            Message::decode(&[0x01, 0, 0, 0, 5, b'a', b'b']),
            Err(ProtocolError::TruncatedPayload)
        ));
        // Trailing bytes on PING
        assert!(matches!(
            Message::decode(&[0xFE, 0, 0, 0, 0, 0, 0, 0, 1, 0x00]),
            Err(ProtocolError::TrailingBytes(1))
        ));
        // Invalid UTF-8
        assert!(matches!(
            Message::decode(&[0x01, 0, 0, 0, 2, 0xFF, 0xFE]),
            Err(ProtocolError::InvalidUtf8(_))
        ));
        // Invalid FILE_ACCEPT boolean
        assert!(matches!(
            Message::decode(&[0x03, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(ProtocolError::InvalidField(_))
        ));
        // Invalid FILE_DONE status
        assert!(matches!(
            Message::decode(&[0x05, 0, 0, 0, 0, 0, 0, 0, 1, 2]),
            Err(ProtocolError::InvalidField(_))
        ));
        // chunk_size == 0 in FILE_OFFER
        let mut bad_offer = vec![0x02];
        bad_offer.extend_from_slice(&1u64.to_be_bytes());
        bad_offer.extend_from_slice(&5u16.to_be_bytes());
        bad_offer.extend_from_slice(b"a.bin");
        bad_offer.extend_from_slice(&100u64.to_be_bytes());
        bad_offer.extend_from_slice(&0u32.to_be_bytes());
        bad_offer.extend_from_slice(&[0u8; 32]);
        assert!(matches!(
            Message::decode(&bad_offer),
            Err(ProtocolError::InvalidField(_))
        ));
    }

    #[test]
    fn filename_validation_cases() {
        assert!(validate_filename("photo.jpg").is_ok());
        assert!(validate_filename("Отчёт 2026 (финал).pdf").is_ok());
        assert!(validate_filename("..").is_err());
        assert!(validate_filename(".").is_err());
        assert!(validate_filename("").is_err());
        assert!(validate_filename("../secret").is_err());
        assert!(validate_filename("a/b").is_err());
        assert!(validate_filename("a\\b").is_err());
        assert!(validate_filename("C:file.txt").is_err());
        assert!(validate_filename("CON").is_err());
        assert!(validate_filename("nul.txt").is_err());
        assert!(validate_filename("com1.bin").is_err());
        assert!(validate_filename("file.").is_err());
        assert!(validate_filename("file ").is_err());
    }

    #[tokio::test]
    async fn secure_stream_duplex_roundtrip_and_eof() {
        let client_id = IdentityKeyPair::from_seed([0x10; 32]);
        let server_id = IdentityKeyPair::from_seed([0x20; 32]);
        let client_pub = client_id.public_key_bytes();
        let server_pub = server_id.public_key_bytes();

        let mut client_trust = TrustedPeers::new();
        client_trust.insert(server_pub);
        let mut server_trust = TrustedPeers::new();
        server_trust.insert(client_pub);

        let (c_io, s_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut s = SecureStream::accept_responder(s_io, &server_id, &server_trust)
                .await
                .unwrap();
            assert_eq!(s.peer_identity(), &client_pub);

            let msg = s.recv_message().await.unwrap().unwrap();
            assert_eq!(msg, Message::Text("Привет, iPhone!".to_owned()));

            s.send_message(&Message::Pong { timestamp: 12345 })
                .await
                .unwrap();
            assert_eq!(s.recv_message().await.unwrap(), None);
        });

        let mut c = SecureStream::connect_initiator(c_io, &client_id, &client_trust)
            .await
            .unwrap();
        assert_eq!(c.peer_identity(), &server_pub);

        c.send_message(&Message::Text("Привет, iPhone!".to_owned()))
            .await
            .unwrap();
        let reply = c.recv_message().await.unwrap().unwrap();
        assert_eq!(reply, Message::Pong { timestamp: 12345 });
        c.shutdown().await.unwrap();

        server_task.await.unwrap();
    }
}
