use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE as BASE64_URL};
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::crypto::{parse_public_key_hex, CryptoError, IdentityKeyPair, TrustedPeers};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedPeerEntry {
    pub name: String,
    pub pubkey_hex: String,
    #[serde(default)]
    pub last_addr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingInfo {
    pub name: Option<String>,
    pub pubkey: [u8; 32],
    pub host: Option<String>,
    pub port: Option<u16>,
    pub token: Option<[u8; 16]>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppConfig {
    pub device_name: String,
    pub bind_addr: String,
    pub target_addr: String,
    pub out_dir: PathBuf,
    pub chunk_size_kb: u32,
    pub abort_after_chunks: u32,
    pub auto_resume: bool,
    pub verify_chunks: bool,
    pub tcp_nodelay: bool,
    pub open_folder_on_done: bool,
    pub clear_text_after_send: bool,
    pub accept_text: bool,
    pub accept_files: bool,
    pub trusted_peers: Vec<TrustedPeerEntry>,
    pub selected_peer_index: usize,
}

impl Default for AppConfig {
    fn default() -> Self {
        let device_name = std::env::var("COMPUTERNAME")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Windows PC".to_owned());

        let out_dir = std::env::var_os("USERPROFILE")
            .map(|home| PathBuf::from(home).join("Downloads").join("LANBridge"))
            .unwrap_or_else(|| PathBuf::from("./received"));

        Self {
            device_name,
            bind_addr: "0.0.0.0:7878".to_owned(),
            target_addr: "127.0.0.1:7878".to_owned(),
            out_dir,
            chunk_size_kb: 1024,
            abort_after_chunks: 0,
            auto_resume: true,
            verify_chunks: true,
            tcp_nodelay: true,
            open_folder_on_done: false,
            clear_text_after_send: true,
            accept_text: true,
            accept_files: true,
            trusted_peers: Vec::new(),
            selected_peer_index: 0,
        }
    }
}

/// Returns `%APPDATA%\lan-bridge` (or `./.lan-bridge` if `APPDATA` is unavailable).
pub fn app_data_dir() -> PathBuf {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        PathBuf::from(appdata).join("lan-bridge")
    } else {
        PathBuf::from("./.lan-bridge")
    }
}

/// Returns the standard Windows Startup folder `.lnk` path (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\LAN Bridge.lnk`).
pub fn autostart_shortcut_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|a| {
            PathBuf::from(a)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
                .join("LAN Bridge.lnk")
        })
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Returns whether the Windows Startup shortcut is currently present.
pub fn is_autostart_enabled() -> bool {
    autostart_shortcut_path().is_some_and(|p| p.is_file())
}

/// Creates or removes the Windows Startup folder shortcut without modifying the registry.
pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let lnk_path = autostart_shortcut_path()
            .ok_or_else(|| "Не найден каталог автозапуска (APPDATA)".to_owned())?;

        if !enabled {
            if lnk_path.exists() {
                fs::remove_file(&lnk_path)
                    .map_err(|e| format!("Не удалось удалить ярлык автозапуска: {e}"))?;
            }
            return Ok(());
        }

        let raw_exe = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к exe: {e}"))?;
        let raw_str = raw_exe.to_string_lossy();
        let exe_path = PathBuf::from(raw_str.strip_prefix(r"\\?\").unwrap_or(&raw_str));
        let work_dir = exe_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        if let Some(parent) = lnk_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Не удалось создать папку автозапуска: {e}"))?;
        }

        let status = std::process::Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut($env:LB_LNK_PATH); $s.TargetPath = $env:LB_EXE_PATH; $s.WorkingDirectory = $env:LB_WORK_DIR; $s.Description = 'LAN Bridge'; $s.Save()",
            ])
            .env("LB_LNK_PATH", &lnk_path)
            .env("LB_EXE_PATH", &exe_path)
            .env("LB_WORK_DIR", &work_dir)
            .status()
            .map_err(|e| format!("Не удалось запустить PowerShell для ярлыка: {e}"))?;

        if !status.success() || !lnk_path.is_file() {
            return Err("Не удалось создать ярлык автозапуска".to_owned());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err("Автозапуск поддерживается только на Windows".to_owned())
    }
}

/// Loads `identity.key` from `dir`, or generates and persists a new Ed25519 key pair on first run.
pub fn load_or_create_identity(dir: &Path) -> Result<IdentityKeyPair, CryptoError> {
    fs::create_dir_all(dir)?;
    let key_path = dir.join("identity.key");
    let pub_path = dir.join("identity.key.pub");
    if key_path.is_file() {
        let id = IdentityKeyPair::load_from_file(&key_path)?;
        if !pub_path.exists() {
            let _ = fs::write(&pub_path, format!("{}\n", hex::encode(id.public_key_bytes())));
        }
        return Ok(id);
    }

    let id = IdentityKeyPair::generate();
    id.save_to_file(&key_path)?;
    fs::write(&pub_path, format!("{}\n", hex::encode(id.public_key_bytes())))?;
    Ok(id)
}

/// Loads `config.json` from `dir`, returning `AppConfig::default()` if missing or unreadable.
pub fn load_config(dir: &Path) -> AppConfig {
    let path = dir.join("config.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return AppConfig::default();
    };
    let mut cfg: AppConfig = serde_json::from_str(&raw).unwrap_or_default();
    cfg.chunk_size_kb = cfg.chunk_size_kb.clamp(64, 4096);
    cfg.abort_after_chunks = cfg.abort_after_chunks.min(10);
    if !cfg.trusted_peers.is_empty() && cfg.selected_peer_index >= cfg.trusted_peers.len() {
        cfg.selected_peer_index = 0;
    }
    cfg
}

/// Persists `cfg` atomically as pretty JSON into `dir/config.json`.
pub fn save_config(dir: &Path, cfg: &AppConfig) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join("config.json");
    let json = serde_json::to_string_pretty(cfg).map_err(io::Error::other)?;
    fs::write(path, json)
}

/// Builds a TOFU pairing URI matching `wire_protocol_specification.md` §2:
/// `lanbridge://pair?pk=<base64_IK_pub>&name=<url_encoded_name>[&host=<ip>&port=<port>]`.
pub fn build_pairing_uri(identity: &IdentityKeyPair, device_name: &str) -> String {
    build_pairing_uri_with_endpoint(identity, device_name, None, None)
}

/// Builds a TOFU pairing URI including optional LAN IP and TCP port for camera QR pairing.
pub fn build_pairing_uri_with_endpoint(
    identity: &IdentityKeyPair,
    device_name: &str,
    host: Option<&str>,
    port: Option<u16>,
) -> String {
    build_pairing_uri_with_token(identity, device_name, host, port, None)
}

/// Builds a TOFU pairing URI with optional LAN IP, TCP port, and 1-step pairing token.
pub fn build_pairing_uri_with_token(
    identity: &IdentityKeyPair,
    device_name: &str,
    host: Option<&str>,
    port: Option<u16>,
    token: Option<&[u8; 16]>,
) -> String {
    let pk_b64 = BASE64.encode(identity.public_key_bytes());
    let encoded_pk = percent_encode(&pk_b64);
    let encoded_name = percent_encode(device_name);
    let mut uri = format!("lanbridge://pair?pk={encoded_pk}&name={encoded_name}");
    if let Some(h) = host.map(str::trim).filter(|s| !s.is_empty()) {
        uri.push_str("&host=");
        uri.push_str(&percent_encode(h));
    }
    if let Some(p) = port.filter(|&p| p > 0) {
        uri.push_str(&format!("&port={p}"));
    }
    if let Some(tok) = token {
        uri.push_str("&token=");
        uri.push_str(&hex::encode(tok));
    }
    uri
}

/// Parses a trusted peer input string (`lanbridge://pair?...`, 64-char hex, base64, or `.pub` file)
/// returning public key plus optional device name, host, and port.
pub fn parse_pairing_info(input: &str) -> Result<PairingInfo, String> {
    let trimmed = input.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return Err("пустое поле публичного ключа".to_owned());
    }

    if trimmed.starts_with("lanbridge://") {
        let query = trimmed
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or_else(|| "некорректный URI сопряжения (нет параметров)".to_owned())?;
        let mut pk_raw: Option<String> = None;
        let mut name_raw: Option<String> = None;
        let mut host_raw: Option<String> = None;
        let mut port_raw: Option<u16> = None;
        let mut token_raw: Option<[u8; 16]> = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "pk" => pk_raw = Some(percent_decode(v)?),
                    "name" => {
                        let decoded = percent_decode(v)?;
                        if !decoded.trim().is_empty() {
                            name_raw = Some(decoded.trim().to_owned());
                        }
                    }
                    "host" => {
                        let decoded = percent_decode(v)?;
                        if !decoded.trim().is_empty() {
                            host_raw = Some(decoded.trim().to_owned());
                        }
                    }
                    "port" => {
                        let decoded = percent_decode(v)?;
                        if let Ok(p) = decoded.trim().parse::<u16>() {
                            if p > 0 {
                                port_raw = Some(p);
                            }
                        }
                    }
                    "token" => {
                        let decoded = percent_decode(v)?;
                        let t = decoded.trim();
                        if t.len() == 32 {
                            if let Ok(bytes) = hex::decode(t) {
                                if bytes.len() == 16 {
                                    let mut arr = [0u8; 16];
                                    arr.copy_from_slice(&bytes);
                                    token_raw = Some(arr);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let pk_str = pk_raw.ok_or_else(|| "в URI отсутствует параметр pk".to_owned())?;
        let pk = decode_pubkey_any(&pk_str)?;
        return Ok(PairingInfo {
            name: name_raw,
            pubkey: pk,
            host: host_raw,
            port: port_raw,
            token: token_raw,
        });
    }

    let as_path = Path::new(trimmed);
    if as_path.is_file() {
        let contents =
            fs::read_to_string(as_path).map_err(|e| format!("не удалось прочитать файл: {e}"))?;
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            return parse_pairing_info(line);
        }
        return Err("файл ключа пуст".to_owned());
    }

    let pk = decode_pubkey_any(trimmed)?;
    Ok(PairingInfo {
        name: None,
        pubkey: pk,
        host: None,
        port: None,
        token: None,
    })
}

/// Parses a trusted peer input string returning `(optional_name, pubkey)`.
pub fn parse_pairing_input(input: &str) -> Result<(Option<String>, [u8; 32]), String> {
    let info = parse_pairing_info(input)?;
    Ok((info.name, info.pubkey))
}

fn decode_pubkey_any(s: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    if let Ok(key) = parse_public_key_hex(t) {
        return Ok(key);
    }

    let decoded = BASE64
        .decode(t)
        .or_else(|_| BASE64_URL.decode(t))
        .map_err(|_| "ожидается 64-символьный hex, base64, путь к .pub или lanbridge://pair?...".to_owned())?;
    if decoded.len() != 32 {
        return Err(format!(
            "публичный ключ должен быть 32 байта (получено {})",
            decoded.len()
        ));
    }
    parse_public_key_hex(&hex::encode(decoded)).map_err(|e| format!("невалидный Ed25519 ключ: {e}"))
}

/// Converts UI peer entries into `TrustedPeers`.
pub fn to_trusted_peers(entries: &[TrustedPeerEntry]) -> TrustedPeers {
    let mut peers = TrustedPeers::new();
    for entry in entries {
        if let Ok(key) = parse_public_key_hex(&entry.pubkey_hex) {
            peers.insert(key);
        }
    }
    peers
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("некорректное percent-кодирование в URI".to_owned());
                }
                let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| "некорректный hex в URI".to_owned())?;
                let val = u8::from_str_radix(hex_str, 16)
                    .map_err(|_| "некорректный hex в URI".to_owned())?;
                out.push(val);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "некорректный UTF-8 в URI".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_json() {
        let mut cfg = AppConfig {
            device_name: "My-Win11-PC".to_owned(),
            chunk_size_kb: 2048,
            ..Default::default()
        };
        cfg.trusted_peers.push(TrustedPeerEntry {
            name: "iPhone 15".to_owned(),
            pubkey_hex: hex::encode([0x11; 32]),
            last_addr: Some("192.168.1.50:7878".to_owned()),
        });
        let json = serde_json::to_string_pretty(&cfg).unwrap();
        let parsed: AppConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(cfg, parsed);
    }

    #[test]
    fn parse_pairing_formats() {
        let id = IdentityKeyPair::from_seed([0x33; 32]);
        let pk = id.public_key_bytes();
        let hex_pk = hex::encode(pk);
        let b64_pk = BASE64.encode(pk);
        let uri = build_pairing_uri(&id, "iPhone 15 Про");

        let (n1, k1) = parse_pairing_input(&hex_pk).unwrap();
        assert_eq!(n1, None);
        assert_eq!(k1, pk);

        let (n2, k2) = parse_pairing_input(&b64_pk).unwrap();
        assert_eq!(n2, None);
        assert_eq!(k2, pk);

        let (n3, k3) = parse_pairing_input(&uri).unwrap();
        assert_eq!(n3.as_deref(), Some("iPhone 15 Про"));
        assert_eq!(k3, pk);

        let ep_uri = build_pairing_uri_with_endpoint(&id, "Win11-PC", Some("192.168.1.42"), Some(7878));
        let info = parse_pairing_info(&ep_uri).unwrap();
        assert_eq!(info.name.as_deref(), Some("Win11-PC"));
        assert_eq!(info.pubkey, pk);
        assert_eq!(info.host.as_deref(), Some("192.168.1.42"));
        assert_eq!(info.port, Some(7878));

        assert!(parse_pairing_input("not-a-key").is_err());
        assert!(parse_pairing_input("lanbridge://pair?name=abc").is_err());
    }

    #[test]
    fn autostart_shortcut_path_ends_with_lnk() {
        #[cfg(windows)]
        {
            if std::env::var_os("APPDATA").is_some() {
                let p = autostart_shortcut_path().expect("startup path on Windows");
                assert_eq!(p.file_name().and_then(|s| s.to_str()), Some("LAN Bridge.lnk"));
                assert_eq!(
                    p.parent().and_then(|d| d.file_name()).and_then(|s| s.to_str()),
                    Some("Startup")
                );
            }
        }
    }
}
