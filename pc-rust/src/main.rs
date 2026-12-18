#![cfg_attr(windows, windows_subsystem = "windows")]

use std::ffi::OsString;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use clap::{Parser, Subcommand};
use tokio::net::{TcpListener, TcpStream};

use pc_rust::config::{
    app_data_dir, build_pairing_uri_with_endpoint, load_or_create_identity, AppConfig,
};
use pc_rust::crypto::{IdentityKeyPair, TrustedPeers};
use pc_rust::discovery::{detect_local_ipv4, MdnsAdvertiser, MdnsBrowser, MDNS_SERVICE_TYPE};
use pc_rust::protocol::{Message, SecureStream, DEFAULT_CHUNK_SIZE};
use pc_rust::transfer::{self, FileOfferData, SendOptions};
use pc_rust::vectors;

#[derive(Parser)]
#[command(name = "lan-bridge", version, about = "LAN Bridge (Windows 11 <-> iPhone)")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new Ed25519 device identity key pair
    Keygen {
        /// Output path for the private seed file (also writes <PATH>.pub)
        #[arg(long)]
        out: PathBuf,
        /// Overwrite existing key files if present
        #[arg(long)]
        force: bool,
    },
    /// Print public key (hex, base64) and fingerprint for an identity key file
    Pubkey {
        /// Path to the private identity seed file
        #[arg(long)]
        identity: PathBuf,
    },
    /// Print pairing QR code (with LAN IP, port, and Ed25519 public key) to the terminal
    PairQr {
        /// Path to local Ed25519 identity key file (defaults to %APPDATA%\lan-bridge\identity.key)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Device display name
        #[arg(long)]
        name: Option<String>,
        /// Override local IPv4 host advertised in the QR code
        #[arg(long)]
        host: Option<String>,
        /// TCP port advertised in the QR code
        #[arg(long, default_value_t = 7878)]
        port: u16,
    },
    /// Browse nearby LAN Bridge devices via mDNS (_drop._tcp.local.)
    Discover {
        /// Discovery window in seconds
        #[arg(long, default_value_t = 3)]
        timeout: u64,
    },
    /// Generate cross-platform v1 cryptographic & wire test vectors JSON
    GenVectors {
        /// Output JSON path
        #[arg(long, default_value = "test-vectors/lanbridge_v1_vectors.json")]
        out: PathBuf,
    },
    /// Listen for incoming encrypted LAN Bridge connections (Responder)
    Listen {
        /// Socket address to bind
        #[arg(long, default_value = "127.0.0.1:7878")]
        bind: String,
        /// Path to local Ed25519 identity key file
        #[arg(long)]
        identity: PathBuf,
        /// Trusted peer public key(s) (64-char hex or path to file; repeatable)
        #[arg(long, required = true)]
        trusted: Vec<String>,
        /// Directory where received files are saved
        #[arg(long, default_value = "./received")]
        out_dir: PathBuf,
        /// Device name advertised over mDNS
        #[arg(long)]
        name: Option<String>,
        /// Disable mDNS (_drop._tcp.local.) service advertisement
        #[arg(long)]
        no_mdns: bool,
        /// Exit after handling a single connection
        #[arg(long)]
        once: bool,
    },
    /// Connect to a listening peer and send a command (Initiator)
    Send {
        /// Target peer socket address (e.g. 127.0.0.1:7878)
        #[arg(long)]
        addr: String,
        /// Path to local Ed25519 identity key file
        #[arg(long)]
        identity: PathBuf,
        /// Trusted peer public key(s) (64-char hex or path to file; repeatable)
        #[arg(long, required = true)]
        trusted: Vec<String>,
        #[command(subcommand)]
        action: SendAction,
    },
}

#[derive(Subcommand)]
enum SendAction {
    /// Send PING and measure round-trip time for PONG
    Ping {
        /// Optional u64 timestamp payload (defaults to current UNIX millis)
        #[arg(long)]
        timestamp: Option<u64>,
    },
    /// Send a UTF-8 text message
    Text {
        /// Text message to transmit
        message: String,
    },
    /// Send a file in SHA-256-verified chunks with resume support
    File {
        /// Path to the file to send
        path: PathBuf,
        /// Chunk size in bytes (default: 1 MiB)
        #[arg(long, default_value_t = DEFAULT_CHUNK_SIZE)]
        chunk_size: u32,
        /// Abort abruptly after sending N chunks (for testing resume)
        #[arg(long)]
        abort_after_chunks: Option<u64>,
    },
}

#[cfg(windows)]
fn attach_parent_console_if_needed() {
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    const INVALID_HANDLE_VALUE: isize = -1;

    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn AttachConsole(dw_process_id: u32) -> i32;
    }

    // Only attach when stdout is not already redirected/valid.
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h == 0 || h == INVALID_HANDLE_VALUE {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(not(windows))]
fn attach_parent_console_if_needed() {}

fn main() -> ExitCode {
    if std::env::args_os().len() <= 1 {
        return match pc_rust::ui::run_gui() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                attach_parent_console_if_needed();
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    attach_parent_console_if_needed();
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to start runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Keygen { out, force } => cmd_keygen(&out, force),
        Commands::Pubkey { identity } => cmd_pubkey(&identity),
        Commands::PairQr {
            identity,
            name,
            host,
            port,
        } => cmd_pair_qr(identity.as_deref(), name.as_deref(), host.as_deref(), port),
        Commands::Discover { timeout } => cmd_discover(timeout),
        Commands::GenVectors { out } => cmd_gen_vectors(&out),
        Commands::Listen {
            bind,
            identity,
            trusted,
            out_dir,
            name,
            no_mdns,
            once,
        } => cmd_listen(&bind, &identity, &trusted, &out_dir, name.as_deref(), no_mdns, once).await,
        Commands::Send {
            addr,
            identity,
            trusted,
            action,
        } => cmd_send(&addr, &identity, &trusted, action).await,
    }
}

fn pubkey_sidecar_path(identity_path: &Path) -> PathBuf {
    let mut os = OsString::from(identity_path.as_os_str());
    os.push(".pub");
    PathBuf::from(os)
}

fn print_identity_info(id: &IdentityKeyPair) {
    let pub_bytes = id.public_key_bytes();
    println!("public_key_hex: {}", hex::encode(pub_bytes));
    println!("public_key_b64: {}", BASE64.encode(pub_bytes));
    println!("fingerprint:    {}", id.fingerprint_hex());
}

fn cmd_keygen(out: &Path, force: bool) -> Result<(), Box<dyn std::error::Error>> {
    let pub_path = pubkey_sidecar_path(out);
    if !force && (out.exists() || pub_path.exists()) {
        return Err(format!(
            "refusing to overwrite existing key file ({} / {}); pass --force to overwrite",
            out.display(),
            pub_path.display()
        )
        .into());
    }
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    let id = IdentityKeyPair::generate();
    id.save_to_file(out)?;
    std::fs::write(&pub_path, format!("{}\n", hex::encode(id.public_key_bytes())))?;

    println!("generated identity: {}", out.display());
    println!("public key file:    {}", pub_path.display());
    print_identity_info(&id);
    Ok(())
}

fn cmd_pubkey(identity: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let id = IdentityKeyPair::load_from_file(identity)?;
    print_identity_info(&id);
    Ok(())
}

fn cmd_pair_qr(
    identity_path: Option<&Path>,
    name: Option<&str>,
    host: Option<&str>,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let id = match identity_path {
        Some(p) => IdentityKeyPair::load_from_file(p)?,
        None => load_or_create_identity(&app_data_dir())?,
    };
    let device_name = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| AppConfig::default().device_name);
    let ip_str = host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| detect_local_ipv4().to_string());

    let uri = build_pairing_uri_with_endpoint(&id, &device_name, Some(&ip_str), Some(port));
    println!("device_name: {device_name}");
    println!("endpoint:    {ip_str}:{port}");
    println!("fingerprint: {}", id.fingerprint_hex());
    println!("pairing_uri: {uri}");
    println!();
    qr2term::print_qr(&uri)?;
    Ok(())
}

fn cmd_discover(timeout_secs: u64) -> Result<(), Box<dyn std::error::Error>> {
    println!("browsing {MDNS_SERVICE_TYPE} for {timeout_secs}s...");
    let peers = MdnsBrowser::browse_once(std::time::Duration::from_secs(timeout_secs.max(1)), None)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    if peers.is_empty() {
        println!("no peers found");
    } else {
        for peer in peers {
            let ep = peer
                .best_endpoint()
                .unwrap_or_else(|| format!("{}:{}", peer.host, peer.port));
            println!(
                "{}\tfp={}\taddr={}\tv={}",
                peer.name, peer.fingerprint, ep, peer.version
            );
        }
    }
    Ok(())
}

fn cmd_gen_vectors(out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let v = vectors::write_v1_vectors_json(out)?;
    println!(
        "generated v{} test vectors -> {} ({} AEAD frames, mdns={})",
        v.protocol_version,
        out.display(),
        v.aead_frames.len(),
        v.mdns_service_type
    );
    Ok(())
}

async fn cmd_listen(
    bind: &str,
    identity_path: &Path,
    trusted_specs: &[String],
    out_dir: &Path,
    name: Option<&str>,
    no_mdns: bool,
    once: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let identity = IdentityKeyPair::load_from_file(identity_path)?;
    let trusted = TrustedPeers::load_from_specs(trusted_specs)?;
    if trusted.is_empty() {
        return Err("no trusted peer public keys loaded".into());
    }

    let listener = TcpListener::bind(bind).await?;
    let local_addr = listener.local_addr()?;
    let device_name = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| AppConfig::default().device_name);

    let _mdns_guard = if no_mdns {
        None
    } else {
        match MdnsAdvertiser::publish(
            &device_name,
            &identity.fingerprint_hex(),
            local_addr.port(),
            None,
        ) {
            Ok(adv) => {
                println!(
                    "mDNS advertising {} ({}:{})",
                    adv.fullname(),
                    adv.advertised_ip(),
                    adv.advertised_port()
                );
                Some(adv)
            }
            Err(err) => {
                eprintln!("warning: mDNS advertisement unavailable: {err}");
                None
            }
        }
    };

    println!(
        "listening on {local_addr} (identity fp={}, trusted_peers={})",
        identity.fingerprint_hex(),
        trusted.len()
    );
    let _ = io::stdout().flush();

    loop {
        let (socket, peer_addr) = listener.accept().await?;
        let res = handle_incoming(socket, peer_addr, &identity, &trusted, out_dir).await;
        if let Err(err) = res {
            eprintln!("[{peer_addr}] session error: {err}");
            if once {
                return Err(err);
            }
        }
        if once {
            break;
        }
    }
    Ok(())
}

async fn handle_incoming(
    socket: TcpStream,
    peer_addr: SocketAddr,
    identity: &IdentityKeyPair,
    trusted: &TrustedPeers,
    out_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    socket.set_nodelay(true)?;
    let mut stream = SecureStream::accept_responder(socket, identity, trusted).await?;
    println!(
        "[{peer_addr}] handshake OK (peer fp={})",
        stream.peer_fingerprint()
    );
    let _ = io::stdout().flush();

    loop {
        match stream.recv_message().await? {
            Some(Message::Ping { timestamp }) => {
                println!("[{peer_addr}] PING({timestamp}) -> PONG");
                stream.send_message(&Message::Pong { timestamp }).await?;
                let _ = io::stdout().flush();
            }
            Some(Message::Text(text)) => {
                println!("[TEXT] {text}");
                let _ = io::stdout().flush();
            }
            Some(Message::FileOffer {
                transfer_id,
                name,
                file_size,
                chunk_size,
                file_sha256,
            }) => {
                println!(
                    "[{peer_addr}] FILE_OFFER id={transfer_id} name={name:?} size={file_size} chunk_size={chunk_size} sha256={}",
                    hex::encode(file_sha256)
                );
                let _ = io::stdout().flush();
                let started = Instant::now();
                let offer = FileOfferData {
                    transfer_id,
                    name,
                    file_size,
                    chunk_size,
                    file_sha256,
                };
                let report =
                    transfer::receive_file(&mut stream, offer, out_dir, |done, total, chunk| {
                        let pct = if total == 0 {
                            100.0
                        } else {
                            (done as f64 / total as f64) * 100.0
                        };
                        println!("  recv chunk #{chunk}: {done}/{total} bytes ({pct:.1}%)");
                        let _ = io::stdout().flush();
                    })
                    .await?;
                let secs = started.elapsed().as_secs_f64().max(1e-6);
                let mbps = (report.bytes_transferred as f64 / (1024.0 * 1024.0)) / secs;
                println!(
                    "[{peer_addr}] FILE_DONE(OK) saved={} resume_offset={} transferred={} bytes in {secs:.3}s ({mbps:.2} MiB/s) sha256={}",
                    report
                        .saved_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    report.resume_offset,
                    report.bytes_transferred,
                    hex::encode(report.file_sha256)
                );
                let _ = io::stdout().flush();
            }
            Some(Message::Error { code, message }) => {
                eprintln!("[{peer_addr}] peer error ({code:?}): {message}");
            }
            Some(other) => {
                eprintln!("[{peer_addr}] ignoring unexpected message: {other:?}");
            }
            None => {
                println!("[{peer_addr}] disconnected cleanly");
                let _ = io::stdout().flush();
                break;
            }
        }
    }
    Ok(())
}

async fn cmd_send(
    addr: &str,
    identity_path: &Path,
    trusted_specs: &[String],
    action: SendAction,
) -> Result<(), Box<dyn std::error::Error>> {
    let identity = IdentityKeyPair::load_from_file(identity_path)?;
    let trusted = TrustedPeers::load_from_specs(trusted_specs)?;
    if trusted.is_empty() {
        return Err("no trusted peer public keys loaded".into());
    }

    let socket = TcpStream::connect(addr).await?;
    socket.set_nodelay(true)?;
    let mut stream = SecureStream::connect_initiator(socket, &identity, &trusted).await?;
    println!("connected to {addr} (peer fp={})", stream.peer_fingerprint());

    match action {
        SendAction::Ping { timestamp } => {
            let ts = timestamp.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0)
            });
            let started = Instant::now();
            stream.send_message(&Message::Ping { timestamp: ts }).await?;
            match stream.recv_message().await? {
                Some(Message::Pong { timestamp: echo }) if echo == ts => {
                    let rtt_ms = started.elapsed().as_secs_f64() * 1000.0;
                    println!("PONG timestamp={echo} rtt={rtt_ms:.2} ms");
                }
                Some(other) => {
                    return Err(format!("expected PONG({ts}), got {other:?}").into());
                }
                None => return Err("peer disconnected before PONG".into()),
            }
            stream.shutdown().await?;
        }
        SendAction::Text { message } => {
            let byte_len = message.len();
            stream.send_message(&Message::Text(message)).await?;
            stream.shutdown().await?;
            println!("sent TEXT ({byte_len} bytes)");
        }
        SendAction::File {
            path,
            chunk_size,
            abort_after_chunks,
        } => {
            let started = Instant::now();
            let opts = SendOptions {
                chunk_size,
                abort_after_chunks,
            };
            let report = transfer::send_file(&mut stream, &path, opts, |done, total, chunk| {
                let pct = if total == 0 {
                    100.0
                } else {
                    (done as f64 / total as f64) * 100.0
                };
                println!("  sent chunk #{chunk}: {done}/{total} bytes ({pct:.1}%)");
                let _ = io::stdout().flush();
            })
            .await?;

            let secs = started.elapsed().as_secs_f64().max(1e-6);
            let mbps = (report.bytes_transferred as f64 / (1024.0 * 1024.0)) / secs;
            if report.resume_offset > 0 {
                println!("resumed from offset {} bytes", report.resume_offset);
            }
            println!(
                "FILE_DONE(OK) file={} size={} resume_offset={} sent={} bytes ({} chunks) in {secs:.3}s ({mbps:.2} MiB/s) sha256={}",
                report.file_name,
                report.file_size,
                report.resume_offset,
                report.bytes_transferred,
                report.chunks_transferred,
                hex::encode(report.file_sha256)
            );
            stream.shutdown().await?;
        }
    }

    Ok(())
}
