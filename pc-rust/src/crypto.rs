use std::collections::HashSet;
use std::fs;
use std::path::Path;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::{Zeroize, Zeroizing};

/// Protocol magic bytes (`"LBR1"`).
pub const MAGIC: [u8; 4] = *b"LBR1";
/// Domain separator for Initiator Ed25519 signature.
pub const CLIENT_SIG_DOMAIN: &[u8] = b"LBR1-C";
/// Domain separator for Responder Ed25519 signature.
pub const SERVER_SIG_DOMAIN: &[u8] = b"LBR1-S";
/// Fixed length of `CLIENT_HELLO` and `SERVER_HELLO` messages in bytes.
pub const HELLO_LEN: usize = 132;
/// HKDF-SHA256 `info` label for Initiator -> Responder session key.
pub const HKDF_INFO_C2S: &[u8] = b"lanbridge-v1-c2s";
/// HKDF-SHA256 `info` label for Responder -> Initiator session key.
pub const HKDF_INFO_S2C: &[u8] = b"lanbridge-v1-s2c";
/// ChaCha20-Poly1305 authentication tag size in bytes.
pub const AEAD_TAG_LEN: usize = 16;
/// Maximum allowed wire frame `length` field (`ciphertext + tag`), 4 MiB.
pub const MAX_FRAME_LEN: u32 = 4_194_304;
/// Maximum plaintext payload length inside a single encrypted frame.
pub const MAX_PLAINTEXT_LEN: usize = MAX_FRAME_LEN as usize - AEAD_TAG_LEN;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid protocol magic: {0:?}")]
    InvalidMagic([u8; 4]),
    #[error("untrusted peer identity (fingerprint {0})")]
    UntrustedPeer(String),
    #[error("invalid peer public key")]
    InvalidPublicKey,
    #[error("invalid peer signature")]
    InvalidSignature,
    #[error("non-contributory X25519 shared secret")]
    NonContributorySharedSecret,
    #[error("HKDF-SHA256 expand failed")]
    HkdfExpandFailed,
    #[error("frame too large: {0} bytes (max {MAX_FRAME_LEN})")]
    FrameTooLarge(u32),
    #[error("frame too small: {0} bytes (min {AEAD_TAG_LEN})")]
    FrameTooSmall(u32),
    #[error("AEAD encryption failed")]
    AeadEncryptFailed,
    #[error("AEAD decryption/authentication failed")]
    AeadDecryptFailed,
    #[error("AEAD nonce counter overflow")]
    NonceOverflow,
    #[error("invalid key format: {0}")]
    InvalidKeyFormat(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Long-term Ed25519 device identity key pair (TOFU).
pub struct IdentityKeyPair {
    signing_key: SigningKey,
}

impl IdentityKeyPair {
    /// Generates a fresh random Ed25519 identity key pair using `OsRng`.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Reconstructs an identity key pair from a 32-byte Ed25519 seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        Self { signing_key }
    }

    /// Returns the raw 32-byte Ed25519 private seed wrapped in `Zeroizing`.
    pub fn seed_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// Returns the 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the 16-character lowercase hex fingerprint (first 8 bytes of SHA-256).
    pub fn fingerprint_hex(&self) -> String {
        fingerprint_hex(&self.public_key_bytes())
    }

    /// Signs a message using Ed25519.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing_key.sign(msg).to_bytes()
    }

    /// Loads a 32-byte Ed25519 seed encoded as 64 hex characters from disk.
    pub fn load_from_file(path: &Path) -> Result<Self, CryptoError> {
        let mut contents = Zeroizing::new(fs::read_to_string(path)?);
        let trimmed = contents.trim();
        let raw = Zeroizing::new(
            hex::decode(trimmed).map_err(|e| {
                CryptoError::InvalidKeyFormat(format!("invalid hex in {}: {e}", path.display()))
            })?,
        );
        contents.zeroize();
        if raw.len() != 32 {
            return Err(CryptoError::InvalidKeyFormat(format!(
                "expected 32-byte Ed25519 seed in {}, got {} bytes",
                path.display(),
                raw.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw);
        Ok(Self::from_seed(*seed))
    }

    /// Saves the 32-byte Ed25519 seed as 64 lowercase hex characters + newline.
    pub fn save_to_file(&self, path: &Path) -> Result<(), CryptoError> {
        let seed = self.seed_bytes();
        let hex_seed = Zeroizing::new(format!("{}\n", hex::encode(*seed)));
        fs::write(path, hex_seed.as_bytes())?;
        Ok(())
    }
}

/// Computes the 8-byte SHA-256 fingerprint of an Ed25519 public key in lowercase hex.
pub fn fingerprint_hex(pubkey: &[u8; 32]) -> String {
    let digest = sha256(pubkey);
    hex::encode(&digest[..8])
}

/// Parses a 64-character hex string into a 32-byte public key.
pub fn parse_public_key_hex(s: &str) -> Result<[u8; 32], CryptoError> {
    let trimmed = s.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|e| CryptoError::InvalidKeyFormat(format!("invalid hex public key: {e}")))?;
    if bytes.len() != 32 {
        return Err(CryptoError::InvalidKeyFormat(format!(
            "expected 32-byte public key, got {} bytes",
            bytes.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    // Validate the key parses as a valid Ed25519 verifying key.
    VerifyingKey::from_bytes(&key).map_err(|_| CryptoError::InvalidPublicKey)?;
    Ok(key)
}

/// Computes SHA-256 over `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Allowlist of trusted peer Ed25519 public keys.
#[derive(Debug, Clone, Default)]
pub struct TrustedPeers {
    keys: HashSet<[u8; 32]>,
}

impl TrustedPeers {
    pub fn new() -> Self {
        Self {
            keys: HashSet::new(),
        }
    }

    pub fn insert(&mut self, pubkey: [u8; 32]) {
        self.keys.insert(pubkey);
    }

    pub fn contains(&self, pubkey: &[u8; 32]) -> bool {
        self.keys.contains(pubkey)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Loads trusted keys from CLI arguments. Each entry may be a 64-char hex public key
    /// or a path to a file containing one 64-char hex public key per line (ignoring `#` comments).
    pub fn load_from_specs(specs: &[String]) -> Result<Self, CryptoError> {
        let mut peers = Self::new();
        for spec in specs {
            let trimmed = spec.trim();
            if trimmed.is_empty() {
                continue;
            }
            let path = Path::new(trimmed);
            if path.is_file() {
                let contents = fs::read_to_string(path)?;
                for (line_idx, line) in contents.lines().enumerate() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let key = parse_public_key_hex(line).map_err(|e| {
                        CryptoError::InvalidKeyFormat(format!(
                            "{}:{}: {e}",
                            path.display(),
                            line_idx + 1
                        ))
                    })?;
                    peers.insert(key);
                }
            } else {
                let key = parse_public_key_hex(trimmed)?;
                peers.insert(key);
            }
        }
        Ok(peers)
    }
}

/// Session keys derived after a mutually authenticated X25519 + Ed25519 handshake.
pub struct SessionKeys {
    pub tx_key: Zeroizing<[u8; 32]>,
    pub rx_key: Zeroizing<[u8; 32]>,
    pub peer_identity: [u8; 32],
}

/// Initiator side of the 2-message LAN Bridge v1 handshake.
pub struct InitiatorHandshake {
    ephemeral_secret: EphemeralSecret,
    ephemeral_pub: [u8; 32],
    client_hello: [u8; HELLO_LEN],
}

impl InitiatorHandshake {
    /// Generates an ephemeral X25519 key pair and builds `CLIENT_HELLO` (132 bytes).
    pub fn start(identity: &IdentityKeyPair) -> Self {
        let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
        let ephemeral_pub = PublicKey::from(&ephemeral_secret).to_bytes();
        let identity_pub = identity.public_key_bytes();

        let mut sig_input = [0u8; 6 + 32 + 32];
        sig_input[..6].copy_from_slice(CLIENT_SIG_DOMAIN);
        sig_input[6..38].copy_from_slice(&identity_pub);
        sig_input[38..70].copy_from_slice(&ephemeral_pub);
        let sig_i = identity.sign(&sig_input);

        let mut client_hello = [0u8; HELLO_LEN];
        client_hello[0..4].copy_from_slice(&MAGIC);
        client_hello[4..36].copy_from_slice(&identity_pub);
        client_hello[36..68].copy_from_slice(&ephemeral_pub);
        client_hello[68..132].copy_from_slice(&sig_i);

        Self {
            ephemeral_secret,
            ephemeral_pub,
            client_hello,
        }
    }

    /// Returns the raw 132-byte `CLIENT_HELLO` frame.
    pub fn client_hello_bytes(&self) -> &[u8; HELLO_LEN] {
        &self.client_hello
    }

    /// Validates `SERVER_HELLO` and derives `(k_c2s, k_s2c)` session keys.
    /// Consumes `self`, ensuring the ephemeral secret is dropped/zeroized.
    pub fn finish(
        self,
        server_hello: &[u8; HELLO_LEN],
        trusted: &TrustedPeers,
    ) -> Result<SessionKeys, CryptoError> {
        let magic: [u8; 4] = server_hello[0..4].try_into().unwrap();
        if magic != MAGIC {
            return Err(CryptoError::InvalidMagic(magic));
        }

        let ik_r_pub: [u8; 32] = server_hello[4..36].try_into().unwrap();
        let e_r_pub: [u8; 32] = server_hello[36..68].try_into().unwrap();
        let sig_r_bytes: [u8; 64] = server_hello[68..132].try_into().unwrap();

        if !trusted.contains(&ik_r_pub) {
            return Err(CryptoError::UntrustedPeer(fingerprint_hex(&ik_r_pub)));
        }

        let verifying_key =
            VerifyingKey::from_bytes(&ik_r_pub).map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig_r = Signature::from_bytes(&sig_r_bytes);

        let mut sig_input = [0u8; 6 + 32 + 32 + 32];
        sig_input[..6].copy_from_slice(SERVER_SIG_DOMAIN);
        sig_input[6..38].copy_from_slice(&ik_r_pub);
        sig_input[38..70].copy_from_slice(&e_r_pub);
        sig_input[70..102].copy_from_slice(&self.ephemeral_pub);
        verifying_key
            .verify_strict(&sig_input, &sig_r)
            .map_err(|_| CryptoError::InvalidSignature)?;

        let shared = self
            .ephemeral_secret
            .diffie_hellman(&PublicKey::from(e_r_pub));
        if !shared.was_contributory() {
            return Err(CryptoError::NonContributorySharedSecret);
        }

        let (k_c2s, k_s2c) =
            derive_session_keys(shared.as_bytes(), &self.client_hello, server_hello)?;

        Ok(SessionKeys {
            tx_key: k_c2s,
            rx_key: k_s2c,
            peer_identity: ik_r_pub,
        })
    }
}

/// Executes the Responder side of the handshake given a received `CLIENT_HELLO`.
/// Returns `(server_hello, session_keys)`.
pub fn responder_handshake(
    identity: &IdentityKeyPair,
    client_hello: &[u8; HELLO_LEN],
    trusted: &TrustedPeers,
) -> Result<([u8; HELLO_LEN], SessionKeys), CryptoError> {
    let magic: [u8; 4] = client_hello[0..4].try_into().unwrap();
    if magic != MAGIC {
        return Err(CryptoError::InvalidMagic(magic));
    }

    let ik_i_pub: [u8; 32] = client_hello[4..36].try_into().unwrap();
    let e_i_pub: [u8; 32] = client_hello[36..68].try_into().unwrap();
    let sig_i_bytes: [u8; 64] = client_hello[68..132].try_into().unwrap();

    if !trusted.contains(&ik_i_pub) {
        return Err(CryptoError::UntrustedPeer(fingerprint_hex(&ik_i_pub)));
    }

    let verifying_key =
        VerifyingKey::from_bytes(&ik_i_pub).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig_i = Signature::from_bytes(&sig_i_bytes);

    let mut client_sig_input = [0u8; 6 + 32 + 32];
    client_sig_input[..6].copy_from_slice(CLIENT_SIG_DOMAIN);
    client_sig_input[6..38].copy_from_slice(&ik_i_pub);
    client_sig_input[38..70].copy_from_slice(&e_i_pub);
    verifying_key
        .verify_strict(&client_sig_input, &sig_i)
        .map_err(|_| CryptoError::InvalidSignature)?;

    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let e_r_pub = PublicKey::from(&ephemeral_secret).to_bytes();
    let ik_r_pub = identity.public_key_bytes();

    let mut server_sig_input = [0u8; 6 + 32 + 32 + 32];
    server_sig_input[..6].copy_from_slice(SERVER_SIG_DOMAIN);
    server_sig_input[6..38].copy_from_slice(&ik_r_pub);
    server_sig_input[38..70].copy_from_slice(&e_r_pub);
    server_sig_input[70..102].copy_from_slice(&e_i_pub);
    let sig_r = identity.sign(&server_sig_input);

    let mut server_hello = [0u8; HELLO_LEN];
    server_hello[0..4].copy_from_slice(&MAGIC);
    server_hello[4..36].copy_from_slice(&ik_r_pub);
    server_hello[36..68].copy_from_slice(&e_r_pub);
    server_hello[68..132].copy_from_slice(&sig_r);

    let shared = ephemeral_secret.diffie_hellman(&PublicKey::from(e_i_pub));
    if !shared.was_contributory() {
        return Err(CryptoError::NonContributorySharedSecret);
    }

    let (k_c2s, k_s2c) = derive_session_keys(shared.as_bytes(), client_hello, &server_hello)?;

    Ok((
        server_hello,
        SessionKeys {
            tx_key: k_s2c,
            rx_key: k_c2s,
            peer_identity: ik_i_pub,
        },
    ))
}

type DirectionalKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// Derives `(k_c2s, k_s2c)` via HKDF-SHA256 with `salt = SHA256(CLIENT_HELLO || SERVER_HELLO)`
/// and `IKM = shared_secret`.
pub(crate) fn derive_session_keys(
    shared_secret: &[u8; 32],
    client_hello: &[u8; HELLO_LEN],
    server_hello: &[u8; HELLO_LEN],
) -> Result<DirectionalKeys, CryptoError> {
    let mut hasher = Sha256::new();
    hasher.update(client_hello);
    hasher.update(server_hello);
    let transcript_hash: [u8; 32] = hasher.finalize().into();

    // Note: `Hkdf::new(salt, ikm)` takes `salt` FIRST and `ikm` SECOND.
    let hk = Hkdf::<Sha256>::new(Some(&transcript_hash), shared_secret);
    let mut k_c2s = Zeroizing::new([0u8; 32]);
    let mut k_s2c = Zeroizing::new([0u8; 32]);
    hk.expand(HKDF_INFO_C2S, &mut *k_c2s)
        .map_err(|_| CryptoError::HkdfExpandFailed)?;
    hk.expand(HKDF_INFO_S2C, &mut *k_s2c)
        .map_err(|_| CryptoError::HkdfExpandFailed)?;
    Ok((k_c2s, k_s2c))
}

/// Directional IETF ChaCha20-Poly1305 AEAD state with monotonic 64-bit frame counter.
pub struct CipherState {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

impl CipherState {
    pub fn new(key: &Zeroizing<[u8; 32]>) -> Self {
        let cipher = ChaCha20Poly1305::new_from_slice(&**key).expect("32-byte key");
        Self { cipher, counter: 0 }
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    fn make_nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    /// Encrypts `plaintext` into a complete wire frame: `[length_be(4) || ciphertext || tag(16)]`.
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut out = Vec::new();
        self.encrypt_frame_into(plaintext, &mut out)?;
        Ok(out)
    }

    /// Encrypts `plaintext` into `out` (reusing its allocation) as `[length_be(4) || ciphertext || tag(16)]`.
    pub fn encrypt_frame_into(
        &mut self,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(CryptoError::FrameTooLarge(
                (plaintext.len().saturating_add(AEAD_TAG_LEN)).min(u32::MAX as usize) as u32,
            ));
        }
        if self.counter == u64::MAX {
            return Err(CryptoError::NonceOverflow);
        }

        let frame_len = (plaintext.len() + AEAD_TAG_LEN) as u32;
        let aad = frame_len.to_be_bytes();
        let nonce_bytes = Self::make_nonce(self.counter);
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.counter += 1;

        out.clear();
        out.reserve(4 + frame_len as usize);
        out.extend_from_slice(&aad);
        out.extend_from_slice(plaintext);

        let tag = self
            .cipher
            .encrypt_in_place_detached(nonce, &aad, &mut out[4..])
            .map_err(|_| CryptoError::AeadEncryptFailed)?;
        out.extend_from_slice(tag.as_slice());
        Ok(())
    }

    /// Decrypts a frame body (`ciphertext || tag`) in place using `length_be` as AAD,
    /// truncating `body` to the decrypted plaintext length.
    pub fn decrypt_frame_in_place(
        &mut self,
        length_be: [u8; 4],
        body: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        let length = u32::from_be_bytes(length_be);
        if length < AEAD_TAG_LEN as u32 {
            return Err(CryptoError::FrameTooSmall(length));
        }
        if length > MAX_FRAME_LEN {
            return Err(CryptoError::FrameTooLarge(length));
        }
        if body.len() != length as usize {
            return Err(CryptoError::AeadDecryptFailed);
        }
        if self.counter == u64::MAX {
            return Err(CryptoError::NonceOverflow);
        }

        let nonce_bytes = Self::make_nonce(self.counter);
        let nonce = Nonce::from_slice(&nonce_bytes);
        self.counter += 1;

        let pt_len = body.len() - AEAD_TAG_LEN;
        let (ct, tag_slice) = body.split_at_mut(pt_len);
        let tag = Tag::from_slice(tag_slice);

        self.cipher
            .decrypt_in_place_detached(nonce, &length_be, ct, tag)
            .map_err(|_| CryptoError::AeadDecryptFailed)?;
        body.truncate(pt_len);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x25519_dalek::StaticSecret;

    fn make_trusted(id: &IdentityKeyPair) -> TrustedPeers {
        let mut t = TrustedPeers::new();
        t.insert(id.public_key_bytes());
        t
    }

    #[test]
    fn handshake_symmetry_and_key_separation() {
        let client_id = IdentityKeyPair::from_seed([0x11; 32]);
        let server_id = IdentityKeyPair::from_seed([0x22; 32]);

        let client_trust = make_trusted(&server_id);
        let server_trust = make_trusted(&client_id);

        let init = InitiatorHandshake::start(&client_id);
        let (server_hello, server_keys) =
            responder_handshake(&server_id, init.client_hello_bytes(), &server_trust).unwrap();
        let client_keys = init.finish(&server_hello, &client_trust).unwrap();

        assert_eq!(&*client_keys.tx_key, &*server_keys.rx_key);
        assert_eq!(&*client_keys.rx_key, &*server_keys.tx_key);
        assert_ne!(&*client_keys.tx_key, &*client_keys.rx_key);
        assert_eq!(client_keys.peer_identity, server_id.public_key_bytes());
        assert_eq!(server_keys.peer_identity, client_id.public_key_bytes());
    }

    #[test]
    fn handshake_rejects_untrusted_peers() {
        let client_id = IdentityKeyPair::from_seed([0x11; 32]);
        let server_id = IdentityKeyPair::from_seed([0x22; 32]);
        let empty_trust = TrustedPeers::new();

        // Responder rejects untrusted Initiator
        let init = InitiatorHandshake::start(&client_id);
        let err = responder_handshake(&server_id, init.client_hello_bytes(), &empty_trust)
            .err()
            .unwrap();
        assert!(matches!(err, CryptoError::UntrustedPeer(_)));

        // Initiator rejects untrusted Responder
        let server_trust = make_trusted(&client_id);
        let (server_hello, _) =
            responder_handshake(&server_id, init.client_hello_bytes(), &server_trust).unwrap();
        let err = init.finish(&server_hello, &empty_trust).err().unwrap();
        assert!(matches!(err, CryptoError::UntrustedPeer(_)));
    }

    #[test]
    fn handshake_rejects_tampering_and_replay() {
        let client_id = IdentityKeyPair::from_seed([0x11; 32]);
        let server_id = IdentityKeyPair::from_seed([0x22; 32]);
        let client_trust = make_trusted(&server_id);
        let server_trust = make_trusted(&client_id);

        // Tampered magic in CLIENT_HELLO
        let init = InitiatorHandshake::start(&client_id);
        let mut bad_ch = *init.client_hello_bytes();
        bad_ch[0] = b'X';
        assert!(matches!(
            responder_handshake(&server_id, &bad_ch, &server_trust),
            Err(CryptoError::InvalidMagic(_))
        ));

        // Tampered E_i_pub in CLIENT_HELLO -> InvalidSignature
        let mut bad_ch = *init.client_hello_bytes();
        bad_ch[36] ^= 0x01;
        assert!(matches!(
            responder_handshake(&server_id, &bad_ch, &server_trust),
            Err(CryptoError::InvalidSignature)
        ));

        // Valid SERVER_HELLO for a *different* E_i_pub (replay attempt) -> InvalidSignature
        let init2 = InitiatorHandshake::start(&client_id);
        let (server_hello_for_1, _) =
            responder_handshake(&server_id, init.client_hello_bytes(), &server_trust).unwrap();
        let err = init2
            .finish(&server_hello_for_1, &client_trust)
            .err()
            .unwrap();
        assert!(matches!(err, CryptoError::InvalidSignature));

        // Tampered sig_r in SERVER_HELLO
        let (mut bad_sh, _) =
            responder_handshake(&server_id, init.client_hello_bytes(), &server_trust).unwrap();
        bad_sh[100] ^= 0x80;
        let err = init.finish(&bad_sh, &client_trust).err().unwrap();
        assert!(matches!(err, CryptoError::InvalidSignature));
    }

    #[test]
    fn aead_roundtrip_counter_and_tamper_checks() {
        let k_c2s = Zeroizing::new([0x42; 32]);
        let mut tx = CipherState::new(&k_c2s);
        let mut rx = CipherState::new(&k_c2s);

        for i in 0..5u64 {
            let msg = format!("frame #{i}: hello LAN Bridge");
            let frame = tx.encrypt_frame(msg.as_bytes()).unwrap();
            assert_eq!(tx.counter(), i + 1);

            let len_be: [u8; 4] = frame[..4].try_into().unwrap();
            let mut body = frame[4..].to_vec();
            rx.decrypt_frame_in_place(len_be, &mut body).unwrap();
            assert_eq!(rx.counter(), i + 1);
            assert_eq!(body, msg.as_bytes());
        }

        // Tampered ciphertext rejected
        let frame = tx.encrypt_frame(b"secret").unwrap();
        let len_be: [u8; 4] = frame[..4].try_into().unwrap();
        let mut tampered_ct = frame[4..].to_vec();
        tampered_ct[0] ^= 0x01;
        assert!(matches!(
            rx.decrypt_frame_in_place(len_be, &mut tampered_ct),
            Err(CryptoError::AeadDecryptFailed)
        ));

        // Tampered AAD (length header) rejected even if body matches
        let frame2 = tx.encrypt_frame(b"secret2").unwrap();
        let mut bad_len_be: [u8; 4] = frame2[..4].try_into().unwrap();
        bad_len_be[3] ^= 0x01;
        let mut body2 = frame2[4..].to_vec();
        assert!(matches!(
            rx.decrypt_frame_in_place(bad_len_be, &mut body2),
            Err(CryptoError::AeadDecryptFailed)
        ));

        // Oversized and undersized checks
        let too_big = vec![0u8; MAX_PLAINTEXT_LEN + 1];
        assert!(matches!(
            tx.encrypt_frame(&too_big),
            Err(CryptoError::FrameTooLarge(_))
        ));
        let mut short_body = vec![0u8; 15];
        assert!(matches!(
            rx.decrypt_frame_in_place(15u32.to_be_bytes(), &mut short_body),
            Err(CryptoError::FrameTooSmall(15))
        ));
    }

    // Minimal RFC 2104 HMAC-SHA256 helper to independently verify HKDF salt/ikm order.
    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&sha256(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k[i];
            opad[i] ^= k[i];
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(data);
        let inner_hash: [u8; 32] = inner.finalize().into();

        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_hash);
        outer.finalize().into()
    }

    #[test]
    fn deterministic_kat_matches_rfc5869_hkdf_and_produces_reproducible_keys() {
        let client_id = IdentityKeyPair::from_seed([0x01; 32]);
        let server_id = IdentityKeyPair::from_seed([0x02; 32]);
        let e_i_sec = StaticSecret::from([0x03; 32]);
        let e_r_sec = StaticSecret::from([0x04; 32]);
        let e_i_pub = PublicKey::from(&e_i_sec).to_bytes();
        let e_r_pub = PublicKey::from(&e_r_sec).to_bytes();

        let mut ch_sig_in = [0u8; 70];
        ch_sig_in[..6].copy_from_slice(CLIENT_SIG_DOMAIN);
        ch_sig_in[6..38].copy_from_slice(&client_id.public_key_bytes());
        ch_sig_in[38..70].copy_from_slice(&e_i_pub);
        let sig_i = client_id.sign(&ch_sig_in);

        let mut client_hello = [0u8; HELLO_LEN];
        client_hello[0..4].copy_from_slice(&MAGIC);
        client_hello[4..36].copy_from_slice(&client_id.public_key_bytes());
        client_hello[36..68].copy_from_slice(&e_i_pub);
        client_hello[68..132].copy_from_slice(&sig_i);

        let mut sh_sig_in = [0u8; 102];
        sh_sig_in[..6].copy_from_slice(SERVER_SIG_DOMAIN);
        sh_sig_in[6..38].copy_from_slice(&server_id.public_key_bytes());
        sh_sig_in[38..70].copy_from_slice(&e_r_pub);
        sh_sig_in[70..102].copy_from_slice(&e_i_pub);
        let sig_r = server_id.sign(&sh_sig_in);

        let mut server_hello = [0u8; HELLO_LEN];
        server_hello[0..4].copy_from_slice(&MAGIC);
        server_hello[4..36].copy_from_slice(&server_id.public_key_bytes());
        server_hello[36..68].copy_from_slice(&e_r_pub);
        server_hello[68..132].copy_from_slice(&sig_r);

        let shared = e_i_sec.diffie_hellman(&PublicKey::from(e_r_pub));
        let (k_c2s, k_s2c) =
            derive_session_keys(shared.as_bytes(), &client_hello, &server_hello).unwrap();

        // Manual RFC 5869: PRK = HMAC-SHA256(salt = transcript_hash, IKM = shared_secret)
        let mut th_hasher = Sha256::new();
        th_hasher.update(client_hello);
        th_hasher.update(server_hello);
        let transcript_hash: [u8; 32] = th_hasher.finalize().into();

        let prk = hmac_sha256(&transcript_hash, shared.as_bytes());
        let mut t1_c2s_in = Vec::from(HKDF_INFO_C2S);
        t1_c2s_in.push(0x01);
        let expected_c2s = hmac_sha256(&prk, &t1_c2s_in);

        let mut t1_s2c_in = Vec::from(HKDF_INFO_S2C);
        t1_s2c_in.push(0x01);
        let expected_s2c = hmac_sha256(&prk, &t1_s2c_in);

        assert_eq!(&*k_c2s, &expected_c2s);
        assert_eq!(&*k_s2c, &expected_s2c);
    }
}
