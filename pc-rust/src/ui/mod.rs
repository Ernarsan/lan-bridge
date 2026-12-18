pub mod theme;
pub mod widgets;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2,
};
use rand::RngCore;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::chat::{decode_envelope, ChatMessage, ChatStore};
use crate::config::{
    app_data_dir, build_pairing_uri_with_token, is_autostart_enabled, load_config,
    load_or_create_identity, parse_pairing_info, save_config, set_autostart_enabled,
    to_trusted_peers, AppConfig, TrustedPeerEntry,
};
use crate::crypto::{fingerprint_hex, IdentityKeyPair, TrustedPeers};
use crate::discovery::{detect_local_ipv4, MdnsAdvertiser, MdnsBrowser, MDNS_SERVICE_TYPE};
use crate::protocol::{handle_pairing_request, Message, SecureStream, PAIRING_MAGIC};
use crate::transfer::{self, FileOfferData, SendOptions};

use theme::{
    apply_theme, install_fonts, semibold_family, ACCENT_GOLD, BG_CARD, BG_INPUT, BG_RAIL,
    BG_WINDOW, BORDER_INPUT, BORDER_SUBTLE, DANGER, SUCCESS, TEXT_ON_GOLD, TEXT_PRIMARY,
    TEXT_SECONDARY, TRACK_OFF,
};
use widgets::{
    badge_pill, gold_slider, paint_brand_logo, paint_qr_code, rail_button, search_box,
    section_card, sirocco_button, sirocco_checkbox, NavIcon,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Chat,
    Devices,
    Settings,
}

impl Tab {
    fn subtitle(self) -> &'static str {
        match self {
            Tab::Home => "Отправка и приём файлов с iPhone",
            Tab::Chat => "Синхронизированный чат (ПК ⇄ iPhone)",
            Tab::Devices => "Подключение по QR-коду и устройства",
            Tab::Settings => "Папка сохранения, сеть и журнал",
        }
    }
}

#[derive(Debug, Clone)]
struct ReceivedText {
    time: String,
    peer_fp: String,
    text: String,
}

#[derive(Debug, Clone)]
struct ReceivedFile {
    time: String,
    name: String,
    size: u64,
    resume_offset: u64,
    sha256_short: String,
    path: PathBuf,
}

#[derive(Debug)]
enum UiEvent {
    Log(String),
    PingResult(Result<f64, String>),
    ChatSyncFinished {
        silent: bool,
        result: Result<usize, String>,
    },
    ChatUpdated,
    SendProgress(u64, u64),
    FileSent(Result<(String, u64, u64, f64, [u8; 32]), String>),
    ListenerStarted(String),
    ListenerFailed(String),
    ListenerStopped,
    PeerPaired {
        name: String,
        pubkey_hex: String,
        peer_ip: String,
        listen_port: u16,
    },
    RecvProgress(String, u64, u64),
    TextReceived(ReceivedText),
    FileReceived(ReceivedFile),
}

#[derive(Clone)]
struct ListenerFlags {
    accept_text: Arc<AtomicBool>,
    accept_files: Arc<AtomicBool>,
    tcp_nodelay: Arc<AtomicBool>,
    open_folder_on_done: Arc<AtomicBool>,
}

pub fn run_gui() -> Result<(), Box<dyn std::error::Error>> {
    let native_opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("LAN Bridge")
            .with_inner_size([960.0, 620.0])
            .with_min_inner_size([840.0, 560.0])
            .with_decorations(false)
            .with_transparent(true)
            .with_resizable(true),
        ..Default::default()
    };

    eframe::run_native(
        "LAN Bridge",
        native_opts,
        Box::new(|cc| Ok(Box::new(LanBridgeApp::new(cc)))),
    )
    .map_err(|e| format!("GUI startup error: {e}").into())
}

struct LanBridgeApp {
    rt: tokio::runtime::Runtime,
    data_dir: PathBuf,
    config: AppConfig,
    identity: IdentityKeyPair,

    trusted_live: Arc<RwLock<TrustedPeers>>,
    pairing_token: Arc<Mutex<[u8; 16]>>,
    chat_store: Arc<Mutex<ChatStore>>,
    chat_path: PathBuf,
    chat_messages: Vec<ChatMessage>,

    active_tab: Tab,
    search_query: String,

    tx_ev: mpsc::Sender<UiEvent>,
    rx_ev: mpsc::Receiver<UiEvent>,

    listener_started_once: bool,
    listener_running: bool,
    listener_bound_addr: Option<String>,
    listener_error: Option<String>,
    listener_shutdown: Option<oneshot::Sender<()>>,
    listener_flags: ListenerFlags,

    local_ipv4: String,
    mdns_advertiser: Option<MdnsAdvertiser>,
    mdns_browser: Option<MdnsBrowser>,
    manual_target_override: bool,

    selected_file: Option<PathBuf>,
    selected_file_size: u64,
    text_draft: String,
    chat_input: String,
    chat_syncing: bool,
    chat_status: Option<(bool, String)>,
    chat_clear_confirm: bool,
    last_copied_msg: Option<(String, Instant)>,

    sending: bool,
    send_progress: Option<(u64, u64)>,
    send_status: Option<(bool, String)>,
    last_ping_rtt: Option<(bool, String)>,

    recv_progress: Option<(String, u64, u64)>,
    received_texts: Vec<ReceivedText>,
    received_files: Vec<ReceivedFile>,

    show_manual_pair: bool,
    new_peer_name: String,
    new_peer_key: String,
    device_feedback: Option<(bool, String)>,
    security_feedback: Option<(bool, String)>,
    autostart_enabled: bool,
    settings_feedback: Option<(bool, String)>,

    logs: Vec<String>,
}

fn generate_pairing_token() -> [u8; 16] {
    let mut tok = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut tok);
    tok
}

impl LanBridgeApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(3)
            .build()
            .expect("tokio runtime");

        let data_dir = app_data_dir();
        let config = load_config(&data_dir);
        let identity = match load_or_create_identity(&data_dir) {
            Ok(id) => id,
            Err(_) => IdentityKeyPair::generate(),
        };

        let chat_path = data_dir.join("chat_history.json");
        let loaded_chat = ChatStore::load_from_file(&chat_path);
        let chat_messages = loaded_chat.messages.clone();
        let chat_store = Arc::new(Mutex::new(loaded_chat));

        let trusted_live = Arc::new(RwLock::new(to_trusted_peers(&config.trusted_peers)));
        let pairing_token = Arc::new(Mutex::new(generate_pairing_token()));

        let (tx_ev, rx_ev) = mpsc::channel();
        let fp = identity.fingerprint_hex();

        let listener_flags = ListenerFlags {
            accept_text: Arc::new(AtomicBool::new(config.accept_text)),
            accept_files: Arc::new(AtomicBool::new(config.accept_files)),
            tcp_nodelay: Arc::new(AtomicBool::new(config.tcp_nodelay)),
            open_folder_on_done: Arc::new(AtomicBool::new(config.open_folder_on_done)),
        };

        let local_ipv4 = detect_local_ipv4().to_string();
        let mut initial_logs = vec![format!(
            "[{}] Готов к работе (fp={fp}, ip={local_ipv4})",
            now_hms()
        )];
        let mdns_browser = match MdnsBrowser::start(Some(fp)) {
            Ok(b) => {
                initial_logs.push(format!(
                    "[{}] Автопоиск Wi-Fi активен ({MDNS_SERVICE_TYPE})",
                    now_hms()
                ));
                Some(b)
            }
            Err(err) => {
                initial_logs.push(format!(
                    "[{}] mDNS-обзор недоступен: {err}",
                    now_hms()
                ));
                None
            }
        };

        Self {
            rt,
            data_dir,
            config,
            identity,
            trusted_live,
            pairing_token,
            chat_store,
            chat_path,
            chat_messages,
            active_tab: Tab::Home,
            search_query: String::new(),
            tx_ev,
            rx_ev,
            listener_started_once: false,
            listener_running: false,
            listener_bound_addr: None,
            listener_error: None,
            listener_shutdown: None,
            listener_flags,
            local_ipv4,
            mdns_advertiser: None,
            mdns_browser,
            manual_target_override: false,
            selected_file: None,
            selected_file_size: 0,
            text_draft: String::new(),
            chat_input: String::new(),
            chat_syncing: false,
            chat_status: None,
            chat_clear_confirm: false,
            last_copied_msg: None,
            sending: false,
            send_progress: None,
            send_status: None,
            last_ping_rtt: None,
            recv_progress: None,
            received_texts: Vec::new(),
            received_files: Vec::new(),
            show_manual_pair: false,
            new_peer_name: String::new(),
            new_peer_key: String::new(),
            device_feedback: None,
            security_feedback: None,
            autostart_enabled: is_autostart_enabled(),
            settings_feedback: None,
            logs: initial_logs,
        }
    }

    fn push_log(&mut self, msg: String) {
        self.logs.push(format!("[{}] {msg}", now_hms()));
        if self.logs.len() > 400 {
            let drain = self.logs.len() - 400;
            self.logs.drain(..drain);
        }
    }

    fn refresh_chat_cache(&mut self) {
        if let Ok(g) = self.chat_store.lock() {
            self.chat_messages = g.messages.clone();
        }
    }

    fn persist_config(&self) {
        let _ = save_config(&self.data_dir, &self.config);
    }

    fn sync_trusted_live(&self) {
        if let Ok(mut guard) = self.trusted_live.write() {
            *guard = to_trusted_peers(&self.config.trusted_peers);
        }
    }

    fn sync_flags(&self) {
        self.listener_flags
            .accept_text
            .store(self.config.accept_text, Ordering::Relaxed);
        self.listener_flags
            .accept_files
            .store(self.config.accept_files, Ordering::Relaxed);
        self.listener_flags
            .tcp_nodelay
            .store(self.config.tcp_nodelay, Ordering::Relaxed);
        self.listener_flags
            .open_folder_on_done
            .store(self.config.open_folder_on_done, Ordering::Relaxed);
    }

    fn current_pairing_token(&self) -> [u8; 16] {
        self.pairing_token
            .lock()
            .map(|g| *g)
            .unwrap_or_else(|_| [0u8; 16])
    }

    fn rotate_pairing_token(&mut self) {
        if let Ok(mut g) = self.pairing_token.lock() {
            *g = generate_pairing_token();
        }
        self.device_feedback = Some((true, "QR-код обновлён".to_owned()));
    }

    fn current_qr_uri(&self) -> String {
        let pairing_port = self
            .listener_bound_addr
            .as_deref()
            .map(parse_port_from_addr)
            .unwrap_or_else(|| parse_port_from_addr(&self.config.bind_addr));
        let tok = self.current_pairing_token();
        build_pairing_uri_with_token(
            &self.identity,
            &self.config.device_name,
            Some(&self.local_ipv4),
            Some(pairing_port),
            Some(&tok),
        )
    }

    fn auto_sync_mdns_target(&mut self) {
        if self.manual_target_override || self.config.trusted_peers.is_empty() {
            return;
        }
        let Some(ref browser) = self.mdns_browser else {
            return;
        };
        let peers = browser.peers();
        if peers.is_empty() {
            return;
        }
        let selected_fp = self
            .config
            .trusted_peers
            .get(self.config.selected_peer_index)
            .and_then(|e| crate::crypto::parse_public_key_hex(&e.pubkey_hex).ok())
            .map(|k| fingerprint_hex(&k));

        let matched = peers.iter().find(|p| {
            if let Some(ref fp) = selected_fp {
                &p.fingerprint == fp
            } else {
                self.config.trusted_peers.iter().any(|e| {
                    crate::crypto::parse_public_key_hex(&e.pubkey_hex)
                        .map(|k| fingerprint_hex(&k) == p.fingerprint)
                        .unwrap_or(false)
                })
            }
        });

        if let Some(peer) = matched {
            if let Some(ep) = peer.best_endpoint() {
                if self.config.target_addr != ep {
                    self.config.target_addr = ep.clone();
                    self.persist_config();
                    self.push_log(format!("Адрес iPhone обновлён по Wi-Fi: {ep}"));
                }
            }
        }
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx_ev.try_recv() {
            match ev {
                UiEvent::Log(line) => self.push_log(line),
                UiEvent::PingResult(res) => match res {
                    Ok(ms) => {
                        let txt = format!("{ms:.2} мс");
                        self.push_log(format!("PONG получен ({txt})"));
                        self.last_ping_rtt = Some((true, txt));
                    }
                    Err(e) => {
                        let friendly = friendly_network_error(&e);
                        self.push_log(format!("Ошибка Ping: {e}"));
                        self.last_ping_rtt = Some((false, friendly));
                    }
                },
                UiEvent::ChatUpdated => {
                    self.refresh_chat_cache();
                }
                UiEvent::ChatSyncFinished { silent, result } => {
                    self.chat_syncing = false;
                    self.sending = false;
                    self.refresh_chat_cache();
                    match result {
                        Ok(count) => {
                            let status_txt = format!("Синхронизировано ({count} сообщ.)");
                            self.chat_status = Some((true, status_txt));
                            if !silent {
                                self.send_status = Some((true, "Отправлено в чат".to_owned()));
                            }
                        }
                        Err(e) => {
                            let friendly = friendly_network_error(&e);
                            self.push_log(format!("Синхронизация чата: {e}"));
                            if !silent {
                                self.chat_status = Some((false, friendly.clone()));
                                self.send_status = Some((false, friendly));
                            }
                        }
                    }
                }
                UiEvent::SendProgress(done, total) => {
                    self.send_progress = Some((done, total));
                }
                UiEvent::FileSent(res) => {
                    self.sending = false;
                    self.send_progress = None;
                    match res {
                        Ok((name, size, resume_offset, secs, _sha)) => {
                            let msg = if resume_offset > 0 {
                                format!(
                                    "Докачан {name} ({}, {secs:.1} с)",
                                    format_bytes(size)
                                )
                            } else {
                                format!(
                                    "Отправлен {name} ({}, {secs:.1} с)",
                                    format_bytes(size)
                                )
                            };
                            self.push_log(msg.clone());
                            self.send_status = Some((true, msg));
                        }
                        Err(e) => {
                            let friendly = friendly_network_error(&e);
                            self.push_log(format!("Ошибка отправки файла: {e}"));
                            self.send_status = Some((false, friendly));
                        }
                    }
                }
                UiEvent::ListenerStarted(addr) => {
                    self.listener_running = true;
                    self.listener_bound_addr = Some(addr.clone());
                    self.listener_error = None;
                    self.push_log(format!("Приём активен на {addr}"));
                    let port = parse_port_from_addr(&addr);
                    match MdnsAdvertiser::publish(
                        &self.config.device_name,
                        &self.identity.fingerprint_hex(),
                        port,
                        None,
                    ) {
                        Ok(adv) => {
                            self.push_log(format!(
                                "Wi-Fi Bonjour активен ({}:{})",
                                adv.advertised_ip(),
                                adv.advertised_port()
                            ));
                            self.mdns_advertiser = Some(adv);
                        }
                        Err(err) => {
                            self.push_log(format!("mDNS-анонс не запущен: {err}"));
                        }
                    }
                }
                UiEvent::ListenerFailed(err) => {
                    self.listener_running = false;
                    self.listener_bound_addr = None;
                    self.listener_shutdown = None;
                    self.mdns_advertiser = None;
                    self.listener_error = Some(err.clone());
                    self.push_log(format!("Ошибка сервера приёма: {err}"));
                }
                UiEvent::ListenerStopped => {
                    self.listener_running = false;
                    self.listener_bound_addr = None;
                    self.listener_shutdown = None;
                    self.mdns_advertiser = None;
                    self.recv_progress = None;
                    self.push_log("Приём остановлен".to_owned());
                }
                UiEvent::PeerPaired {
                    name,
                    pubkey_hex,
                    peer_ip,
                    listen_port,
                } => {
                    let addr = if listen_port > 0 {
                        Some(format!("{peer_ip}:{listen_port}"))
                    } else {
                        None
                    };
                    if let Some(idx) = self
                        .config
                        .trusted_peers
                        .iter()
                        .position(|p| p.pubkey_hex == pubkey_hex)
                    {
                        self.config.trusted_peers[idx].name = name.clone();
                        if addr.is_some() {
                            self.config.trusted_peers[idx].last_addr = addr.clone();
                        }
                        self.config.selected_peer_index = idx;
                    } else {
                        self.config.trusted_peers.push(TrustedPeerEntry {
                            name: name.clone(),
                            pubkey_hex,
                            last_addr: addr.clone(),
                        });
                        self.config.selected_peer_index = self.config.trusted_peers.len() - 1;
                    }
                    if let Some(ep) = addr {
                        self.config.target_addr = ep;
                        self.manual_target_override = false;
                    }
                    self.sync_trusted_live();
                    self.persist_config();
                    let msg = format!("Подключено устройство: {name}");
                    self.device_feedback = Some((true, msg.clone()));
                    self.push_log(msg);
                    self.active_tab = Tab::Home;
                    self.trigger_sync_chat(ctx, true);
                }
                UiEvent::RecvProgress(name, done, total) => {
                    self.recv_progress = Some((name, done, total));
                }
                UiEvent::TextReceived(item) => {
                    self.push_log(format!("Получен текст от {}", item.peer_fp));
                    self.received_texts.insert(0, item);
                    if self.received_texts.len() > 50 {
                        self.received_texts.truncate(50);
                    }
                }
                UiEvent::FileReceived(item) => {
                    self.recv_progress = None;
                    self.push_log(format!(
                        "Принят файл {} ({}) -> {}",
                        item.name,
                        format_bytes(item.size),
                        item.path.display()
                    ));
                    if self.config.open_folder_on_done {
                        open_in_explorer(&self.config.out_dir);
                    }
                    self.received_files.insert(0, item);
                    if self.received_files.len() > 50 {
                        self.received_files.truncate(50);
                    }
                }
            }
        }
    }

    fn set_selected_file(&mut self, path: PathBuf) {
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        self.selected_file = Some(path);
        self.selected_file_size = size;
        self.send_status = None;
    }

    fn cloned_identity(&self) -> IdentityKeyPair {
        IdentityKeyPair::from_seed(*self.identity.seed_bytes())
    }

    fn trusted_set(&self) -> TrustedPeers {
        to_trusted_peers(&self.config.trusted_peers)
    }

    fn start_listener(&mut self, ctx: &egui::Context) {
        if self.listener_running {
            return;
        }
        let (tx_stop, mut rx_stop) = oneshot::channel::<()>();
        self.listener_shutdown = Some(tx_stop);
        self.listener_running = true;
        self.listener_error = None;

        let bind_addr = self.config.bind_addr.clone();
        let out_dir = self.config.out_dir.clone();
        let identity = Arc::new(self.cloned_identity());
        let trusted_live = Arc::clone(&self.trusted_live);
        let pairing_token = Arc::clone(&self.pairing_token);
        let chat_store = Arc::clone(&self.chat_store);
        let chat_path = self.chat_path.clone();
        let tx = self.tx_ev.clone();
        let ctx = ctx.clone();
        let flags = self.listener_flags.clone();

        self.rt.spawn(async move {
            let listener = match TcpListener::bind(&bind_addr).await {
                Ok(l) => l,
                Err(err) => {
                    let _ = tx.send(UiEvent::ListenerFailed(err.to_string()));
                    ctx.request_repaint();
                    return;
                }
            };
            let local_str = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or(bind_addr);
            let _ = tx.send(UiEvent::ListenerStarted(local_str));
            ctx.request_repaint();

            loop {
                tokio::select! {
                    _ = &mut rx_stop => {
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut socket, peer_addr)) => {
                                let _ = socket.set_nodelay(flags.tcp_nodelay.load(Ordering::Relaxed));
                                let identity_c = Arc::clone(&identity);
                                let trusted_c = Arc::clone(&trusted_live);
                                let token_c = Arc::clone(&pairing_token);
                                let chat_c = Arc::clone(&chat_store);
                                let chat_path_c = chat_path.clone();
                                let out_dir_c = out_dir.clone();
                                let flags_c = flags.clone();
                                let tx_c = tx.clone();
                                let ctx_c = ctx.clone();

                                tokio::spawn(async move {
                                    let _ = tx_c.send(UiEvent::Log(format!("Подключение от {peer_addr}")));
                                    ctx_c.request_repaint();

                                    let mut prefix = [0u8; 4];
                                    let prefix_res = tokio::time::timeout(
                                        Duration::from_secs(5),
                                        socket.read_exact(&mut prefix),
                                    )
                                    .await;

                                    match prefix_res {
                                        Ok(Ok(_)) => {
                                            if prefix == PAIRING_MAGIC {
                                                let expected = token_c
                                                    .lock()
                                                    .map(|g| *g)
                                                    .unwrap_or_else(|_| [0u8; 16]);
                                                match handle_pairing_request(&mut socket, &expected).await {
                                                    Ok(req) => {
                                                        if let Ok(mut g) = token_c.lock() {
                                                            *g = generate_pairing_token();
                                                        }
                                                        if let Ok(mut t) = trusted_c.write() {
                                                            t.insert(req.pubkey);
                                                        }
                                                        let _ = tx_c.send(UiEvent::PeerPaired {
                                                            name: req.name,
                                                            pubkey_hex: hex::encode(req.pubkey),
                                                            peer_ip: peer_addr.ip().to_string(),
                                                            listen_port: req.listen_port,
                                                        });
                                                    }
                                                    Err(err) => {
                                                        let _ = tx_c.send(UiEvent::Log(format!(
                                                            "[{peer_addr}] QR-сопряжение отклонено: {err}"
                                                        )));
                                                    }
                                                }
                                                ctx_c.request_repaint();
                                            } else {
                                                let trusted_snapshot = trusted_c
                                                    .read()
                                                    .map(|g| g.clone())
                                                    .unwrap_or_default();
                                                let res = handle_gui_connection(
                                                    socket,
                                                    prefix,
                                                    &identity_c,
                                                    &trusted_snapshot,
                                                    &out_dir_c,
                                                    &flags_c,
                                                    &chat_c,
                                                    &chat_path_c,
                                                    &tx_c,
                                                    &ctx_c,
                                                )
                                                .await;
                                                if let Err(err) = res {
                                                    let _ = tx_c.send(UiEvent::Log(format!(
                                                        "[{peer_addr}] {err}"
                                                    )));
                                                    ctx_c.request_repaint();
                                                }
                                            }
                                        }
                                        Ok(Err(err)) => {
                                            let _ = tx_c.send(UiEvent::Log(format!(
                                                "[{peer_addr}] разрыв чтения: {err}"
                                            )));
                                            ctx_c.request_repaint();
                                        }
                                        Err(_) => {
                                            let _ = tx_c.send(UiEvent::Log(format!(
                                                "[{peer_addr}] таймаут заголовка"
                                            )));
                                            ctx_c.request_repaint();
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                let _ = tx.send(UiEvent::Log(format!("Ошибка accept: {err}")));
                                ctx.request_repaint();
                            }
                        }
                    }
                }
            }

            let _ = tx.send(UiEvent::ListenerStopped);
            ctx.request_repaint();
        });
    }

    fn stop_listener(&mut self) {
        if let Some(tx) = self.listener_shutdown.take() {
            let _ = tx.send(());
        }
        self.mdns_advertiser = None;
        self.listener_running = false;
        self.listener_bound_addr = None;
    }

    fn trigger_ping(&mut self, ctx: &egui::Context) {
        let trusted = self.trusted_set();
        if trusted.is_empty() {
            self.last_ping_rtt = Some((false, "Сначала подключите iPhone".to_owned()));
            return;
        }
        let addr = self.config.target_addr.clone();
        let nodelay = self.config.tcp_nodelay;
        let identity = self.cloned_identity();
        let tx = self.tx_ev.clone();
        let ctx = ctx.clone();

        self.rt.spawn(async move {
            let res: Result<f64, String> = async {
                let sock = connect_with_timeout(&addr, nodelay).await?;
                let mut stream = SecureStream::connect_initiator(sock, &identity, &trusted)
                    .await
                    .map_err(|e| e.to_string())?;
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                let started = Instant::now();
                stream
                    .send_message(&Message::Ping { timestamp: ts })
                    .await
                    .map_err(|e| e.to_string())?;
                match stream.recv_message().await.map_err(|e| e.to_string())? {
                    Some(Message::Pong { timestamp }) if timestamp == ts => {
                        let ms = started.elapsed().as_secs_f64() * 1000.0;
                        let _ = stream.shutdown().await;
                        Ok(ms)
                    }
                    Some(other) => Err(format!("неожиданный ответ: {other:?}")),
                    None => Err("соединение закрыто до PONG".to_owned()),
                }
            }
            .await;

            let _ = tx.send(UiEvent::PingResult(res));
            ctx.request_repaint();
        });
    }

    fn send_chat_text(&mut self, text: String, ctx: &egui::Context) {
        let trimmed = text.trim().to_owned();
        if trimmed.is_empty() {
            self.send_status = Some((false, "Введите текст для отправки".to_owned()));
            return;
        }

        let my_fp = self.identity.fingerprint_hex();
        let my_name = self.config.device_name.clone();
        if let Ok(mut g) = self.chat_store.lock() {
            g.append_local(&my_fp, &my_name, &trimmed);
            let _ = g.save_to_file(&self.chat_path);
        }
        self.refresh_chat_cache();

        if self.config.trusted_peers.is_empty() {
            self.chat_status = Some((true, "Сохранено локально (подключите iPhone для синхронизации)".to_owned()));
            return;
        }
        self.trigger_sync_chat(ctx, false);
    }

    fn trigger_sync_chat(&mut self, ctx: &egui::Context, silent: bool) {
        if self.chat_syncing {
            return;
        }
        let trusted = self.trusted_set();
        if trusted.is_empty() {
            if !silent {
                self.chat_status = Some((false, "Сначала подключите iPhone по QR".to_owned()));
            }
            return;
        }

        self.chat_syncing = true;
        let addr = self.config.target_addr.clone();
        let nodelay = self.config.tcp_nodelay;
        let identity = self.cloned_identity();
        let chat_store = Arc::clone(&self.chat_store);
        let chat_path = self.chat_path.clone();
        let tx = self.tx_ev.clone();
        let ctx = ctx.clone();

        self.rt.spawn(async move {
            let res: Result<usize, String> = async {
                let sock = connect_with_timeout(&addr, nodelay).await?;
                let mut stream = SecureStream::connect_initiator(sock, &identity, &trusted)
                    .await
                    .map_err(|e| e.to_string())?;

                let req_wire = {
                    let guard = chat_store.lock().map_err(|_| "lock poisoned".to_owned())?;
                    guard.encode_envelope("sync_req").map_err(|e| e.to_string())?
                };
                stream
                    .send_message(&Message::Text(req_wire))
                    .await
                    .map_err(|e| e.to_string())?;

                let reply = tokio::time::timeout(Duration::from_secs(6), stream.recv_message())
                    .await
                    .map_err(|_| "таймаут ответа чата от iPhone".to_owned())?
                    .map_err(|e| e.to_string())?;

                if let Some(Message::Text(reply_raw)) = reply {
                    if let Some(env) = decode_envelope(&reply_raw) {
                        let mut guard = chat_store.lock().map_err(|_| "lock poisoned".to_owned())?;
                        guard.merge(env.messages, env.cleared_before_ms);
                        let _ = guard.save_to_file(&chat_path);
                    }
                }
                let _ = stream.shutdown().await;
                let count = chat_store.lock().map(|g| g.messages.len()).unwrap_or(0);
                Ok(count)
            }
            .await;

            let _ = tx.send(UiEvent::ChatSyncFinished {
                silent,
                result: res,
            });
            ctx.request_repaint();
        });
    }

    fn clear_chat(&mut self, ctx: &egui::Context) {
        if let Ok(mut g) = self.chat_store.lock() {
            g.clear_now();
            let _ = g.save_to_file(&self.chat_path);
        }
        self.refresh_chat_cache();
        self.chat_clear_confirm = false;
        self.chat_status = Some((true, "Чат очищен".to_owned()));
        if !self.config.trusted_peers.is_empty() {
            self.trigger_sync_chat(ctx, true);
        }
    }

    fn trigger_send_file(&mut self, ctx: &egui::Context) {
        if self.sending {
            return;
        }
        let Some(path) = self.selected_file.clone() else {
            self.send_status = Some((false, "Сначала выберите или перетащите файл".to_owned()));
            return;
        };
        let trusted = self.trusted_set();
        if trusted.is_empty() {
            self.send_status = Some((false, "Сначала подключите iPhone по QR".to_owned()));
            return;
        }

        self.sending = true;
        self.send_progress = Some((0, self.selected_file_size));
        self.send_status = None;

        let addr = self.config.target_addr.clone();
        let nodelay = self.config.tcp_nodelay;
        let chunk_size = self.config.chunk_size_kb.clamp(64, 4096) * 1024;
        let identity = self.cloned_identity();
        let tx = self.tx_ev.clone();
        let ctx = ctx.clone();

        self.rt.spawn(async move {
            let started = Instant::now();
            let res: Result<(String, u64, u64, f64, [u8; 32]), String> = async {
                let sock = connect_with_timeout(&addr, nodelay).await?;
                let mut stream = SecureStream::connect_initiator(sock, &identity, &trusted)
                    .await
                    .map_err(|e| e.to_string())?;
                let opts = SendOptions {
                    chunk_size,
                    abort_after_chunks: None,
                };
                let tx_prog = tx.clone();
                let ctx_prog = ctx.clone();
                let report = transfer::send_file(&mut stream, &path, opts, |done, total, _| {
                    let _ = tx_prog.send(UiEvent::SendProgress(done, total));
                    ctx_prog.request_repaint();
                })
                .await
                .map_err(|e| e.to_string())?;
                let _ = stream.shutdown().await;
                Ok((
                    report.file_name,
                    report.file_size,
                    report.resume_offset,
                    started.elapsed().as_secs_f64(),
                    report.file_sha256,
                ))
            }
            .await;

            let _ = tx.send(UiEvent::FileSent(res));
            ctx.request_repaint();
        });
    }

    fn add_trusted_peer(&mut self, name_input: String, key_input: String) {
        match parse_pairing_info(&key_input) {
            Ok(info) => {
                let pubkey_hex = hex::encode(info.pubkey);
                let fp = fingerprint_hex(&info.pubkey);
                let name = if !name_input.trim().is_empty() {
                    name_input.trim().to_owned()
                } else if let Some(uri_name) = info.name {
                    uri_name
                } else {
                    format!("Device-{}", &fp[..6])
                };
                let endpoint = info
                    .host
                    .map(|h| format!("{h}:{}", info.port.unwrap_or(7878)));

                if let Some(idx) = self
                    .config
                    .trusted_peers
                    .iter()
                    .position(|p| p.pubkey_hex == pubkey_hex)
                {
                    self.config.trusted_peers[idx].name = name.clone();
                    if let Some(ref ep) = endpoint {
                        self.config.trusted_peers[idx].last_addr = Some(ep.clone());
                    }
                    self.config.selected_peer_index = idx;
                } else {
                    self.config.trusted_peers.push(TrustedPeerEntry {
                        name: name.clone(),
                        pubkey_hex,
                        last_addr: endpoint.clone(),
                    });
                    self.config.selected_peer_index = self.config.trusted_peers.len() - 1;
                }
                if let Some(ep) = endpoint {
                    self.config.target_addr = ep;
                    self.manual_target_override = false;
                }
                self.sync_trusted_live();
                self.persist_config();
                self.new_peer_name.clear();
                self.new_peer_key.clear();
                let msg = format!("Добавлено устройство: {name}");
                self.device_feedback = Some((true, msg.clone()));
                self.push_log(msg);
            }
            Err(err) => {
                self.device_feedback = Some((false, err));
            }
        }
    }

    fn handle_search_shortcut(&mut self, ctx: &egui::Context) -> bool {
        let mut focus = false;
        ctx.input_mut(|i| {
            if i.modifiers.ctrl && i.key_pressed(egui::Key::F) {
                focus = true;
            }
            if i.key_pressed(egui::Key::Escape) && !self.search_query.is_empty() {
                self.search_query.clear();
            }
        });
        focus
    }

    fn apply_search_jump(&mut self) {
        let q = self.search_query.trim().to_lowercase();
        if q.is_empty() {
            return;
        }
        if q.contains("чат") || q.contains("перепис") || q.contains("сообщ") {
            self.active_tab = Tab::Chat;
        } else if q.contains("qr")
            || q.contains("подключ")
            || q.contains("устрой")
            || q.contains("wifi")
        {
            self.active_tab = Tab::Devices;
        } else if q.contains("настр")
            || q.contains("папк")
            || q.contains("ключ")
            || q.contains("лог")
            || q.contains("порт")
            || q.contains("автозап")
            || q.contains("windows")
        {
            self.active_tab = Tab::Settings;
        } else if q.contains("файл") || q.contains("отправ") || q.contains("при") {
            self.active_tab = Tab::Home;
        }
    }

    fn render_header(
        &mut self,
        ui: &mut egui::Ui,
        header_rect: Rect,
        ctx: &egui::Context,
        focus_search: bool,
    ) {
        ui.painter().rect_filled(
            header_rect,
            CornerRadius {
                nw: 12,
                ne: 12,
                sw: 0,
                se: 0,
            },
            BG_RAIL,
        );
        ui.painter().line_segment(
            [
                Pos2::new(header_rect.left(), header_rect.bottom()),
                Pos2::new(header_rect.right(), header_rect.bottom()),
            ],
            Stroke::new(1.0_f32, BORDER_SUBTLE),
        );

        let mut child_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(header_rect.shrink2(Vec2::new(14.0, 8.0)))
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );

        child_ui.horizontal(|ui| {
            let (logo_rect, _) = ui.allocate_exact_size(Vec2::splat(34.0), Sense::hover());
            paint_brand_logo(ui.painter(), logo_rect.center(), 14.5, BG_RAIL);

            ui.add_space(4.0);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.label(
                        egui::RichText::new("lan")
                            .family(semibold_family())
                            .size(16.0)
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        egui::RichText::new("bridge")
                            .family(semibold_family())
                            .size(16.0)
                            .color(ACCENT_GOLD),
                    );
                });
                ui.label(
                    egui::RichText::new(self.active_tab.subtitle())
                        .size(11.5)
                        .color(TEXT_SECONDARY),
                );
            });

            let right_controls_w = 360.0;
            let drag_w = (ui.available_width() - right_controls_w).max(20.0);
            let (_, drag_resp) =
                ui.allocate_exact_size(Vec2::new(drag_w, 38.0), Sense::click_and_drag());
            if drag_resp.drag_started() {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;

                if window_icon_btn(ui, "×", true, "Закрыть").clicked() {
                    self.stop_listener();
                    self.persist_config();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if window_icon_btn(ui, "—", false, "Свернуть").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }

                let status_text = if self.listener_running {
                    let p = self
                        .listener_bound_addr
                        .as_deref()
                        .map(parse_port_from_addr)
                        .unwrap_or(7878);
                    format!("Готов • :{p}")
                } else {
                    "Приём выкл".to_owned()
                };
                badge_pill(ui, &status_text, self.listener_running);

                let prev_q = self.search_query.clone();
                search_box(ui, &mut self.search_query, focus_search);
                if self.search_query != prev_q {
                    self.apply_search_jump();
                }
            });
        });
    }

    fn render_rail(&mut self, ui: &mut egui::Ui, rail_rect: Rect, ctx: &egui::Context) {
        ui.painter().rect_filled(
            rail_rect,
            CornerRadius {
                nw: 0,
                ne: 0,
                sw: 12,
                se: 0,
            },
            BG_RAIL,
        );
        ui.painter().line_segment(
            [
                Pos2::new(rail_rect.right(), rail_rect.top()),
                Pos2::new(rail_rect.right(), rail_rect.bottom()),
            ],
            Stroke::new(1.0_f32, BORDER_SUBTLE),
        );

        let icons_rect = Rect::from_min_max(
            Pos2::new(rail_rect.left() + 8.0, rail_rect.top() + 12.0),
            Pos2::new(
                rail_rect.right() - 8.0,
                (rail_rect.bottom() - 56.0).max(rail_rect.top() + 12.0),
            ),
        );
        let mut rail_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(icons_rect)
                .layout(egui::Layout::top_down(egui::Align::Center)),
        );

        rail_ui.spacing_mut().item_spacing.y = 8.0;
        if rail_button(
            &mut rail_ui,
            NavIcon::Transfer,
            self.active_tab == Tab::Home,
            "Главная: отправка и приём",
        )
        .clicked()
        {
            self.active_tab = Tab::Home;
        }
        if rail_button(
            &mut rail_ui,
            NavIcon::Logs,
            self.active_tab == Tab::Chat,
            "Общий чат (ПК ⇄ iPhone)",
        )
        .clicked()
        {
            self.active_tab = Tab::Chat;
            if !self.config.trusted_peers.is_empty() {
                self.trigger_sync_chat(ctx, true);
            }
        }
        if rail_button(
            &mut rail_ui,
            NavIcon::Devices,
            self.active_tab == Tab::Devices,
            "Подключить iPhone (QR-код)",
        )
        .clicked()
        {
            self.active_tab = Tab::Devices;
        }
        if rail_button(
            &mut rail_ui,
            NavIcon::Security,
            self.active_tab == Tab::Settings,
            "Настройки и журнал",
        )
        .clicked()
        {
            self.active_tab = Tab::Settings;
        }
        if rail_button(&mut rail_ui, NavIcon::Folder, false, "Открыть папку приёма").clicked() {
            open_in_explorer(&self.config.out_dir);
        }

        let av_rect = Rect::from_center_size(
            Pos2::new(rail_rect.center().x, rail_rect.bottom() - 28.0),
            Vec2::splat(34.0),
        );
        let av_resp = ui.interact(av_rect, egui::Id::new("rail_status_avatar"), Sense::click());
        let ring_col = if self.listener_running {
            ACCENT_GOLD
        } else {
            BORDER_INPUT
        };
        ui.painter().circle_filled(av_rect.center(), 15.0, BG_CARD);
        ui.painter()
            .circle_stroke(av_rect.center(), 15.0, Stroke::new(2.0_f32, ring_col));
        let initial = self
            .config
            .device_name
            .chars()
            .next()
            .unwrap_or('L')
            .to_ascii_uppercase()
            .to_string();
        ui.painter().text(
            av_rect.center(),
            Align2::CENTER_CENTER,
            initial,
            FontId::new(13.0, semibold_family()),
            if self.listener_running {
                ACCENT_GOLD
            } else {
                TEXT_SECONDARY
            },
        );

        let tip = format!(
            "{}\nIP: {}:7878\n{}",
            self.config.device_name,
            self.local_ipv4,
            if self.listener_running {
                "Приём активен"
            } else {
                "Нажмите для запуска приёма"
            }
        );
        if av_resp.on_hover_text(tip).clicked() {
            if self.listener_running {
                self.active_tab = Tab::Devices;
            } else {
                self.start_listener(ctx);
            }
        }
    }

    fn render_workspace(&mut self, ui: &mut egui::Ui, workspace_rect: Rect, ctx: &egui::Context) {
        let mut ws_ui = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(workspace_rect.shrink(16.0))
                .layout(egui::Layout::top_down(egui::Align::Min)),
        );

        if self.active_tab == Tab::Chat {
            self.render_tab_chat(&mut ws_ui, ctx);
        } else {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(&mut ws_ui, |ui| match self.active_tab {
                    Tab::Home => self.render_tab_home(ui, ctx),
                    Tab::Devices => self.render_tab_devices(ui, ctx),
                    Tab::Settings => self.render_tab_settings(ui, ctx),
                    Tab::Chat => {}
                });
        }
    }

    fn render_tab_home(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if self.config.trusted_peers.is_empty() {
            let qr_uri = self.current_qr_uri();
            let port = self
                .listener_bound_addr
                .as_deref()
                .map(parse_port_from_addr)
                .unwrap_or_else(|| parse_port_from_addr(&self.config.bind_addr));
            let ep_label = format!("{}:{port}", self.local_ipv4);

            section_card(
                ui,
                "Подключите iPhone за 10 секунд",
                "После сканирования телефон и ПК свяжутся автоматически",
                None,
                |ui| {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 18.0;
                        paint_qr_code(ui, &qr_uri, 148.0);

                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            ui.label(
                                egui::RichText::new("1. Откройте приложение LAN Bridge на iPhone.")
                                    .size(13.0)
                                    .color(TEXT_PRIMARY),
                            );
                            ui.label(
                                egui::RichText::new(
                                    "2. Нажмите «Сканировать QR на ПК» и наведите камеру сюда.",
                                )
                                .size(13.0)
                                .color(TEXT_PRIMARY),
                            );
                            ui.label(
                                egui::RichText::new(
                                    "ПК уже ждёт подключения. Если Windows спросит про Брандмауэр — разрешите доступ для частной сети.",
                                )
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                badge_pill(ui, &ep_label, true);
                                if sirocco_button(ui, "Обновить QR", false).clicked() {
                                    self.rotate_pairing_token();
                                }
                            });
                        });
                    });
                },
            );
            ui.add_space(12.0);
        } else {
            egui::Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let peer_name = self
                            .config
                            .trusted_peers
                            .get(self.config.selected_peer_index)
                            .or_else(|| self.config.trusted_peers.first())
                            .map(|p| p.name.as_str())
                            .unwrap_or("iPhone");
                        badge_pill(ui, peer_name, true);

                        ui.label(
                            egui::RichText::new(format!("• {}", self.config.target_addr))
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                        );

                        if let Some(ref err) = self.listener_error {
                            ui.label(
                                egui::RichText::new(format!("Ошибка приёма: {err}"))
                                    .size(11.5)
                                    .color(DANGER),
                            );
                        }

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            if sirocco_button(ui, "QR / Устройства", false).clicked() {
                                self.active_tab = Tab::Devices;
                            }
                            if sirocco_button(ui, "Ping", false).clicked() {
                                self.trigger_ping(ctx);
                            }
                            if let Some((ok, ref rtt)) = self.last_ping_rtt {
                                badge_pill(ui, rtt, ok);
                            }
                        });
                    });
                });
            ui.add_space(12.0);
        }

        let total_w = ui.available_width();
        let gap = 14.0;
        let left_w = ((total_w - gap) * 0.50).max(260.0);
        let right_w = (total_w - gap - left_w).max(240.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.set_max_width(left_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                section_card(
                    ui,
                    "Отправить на iPhone",
                    "Перетащите файл в окно или выберите вручную",
                    None,
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 10.0;

                        egui::Frame::new()
                            .fill(BG_INPUT)
                            .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.set_max_width((ui.available_width() - 95.0).max(80.0));
                                        if let Some(ref p) = self.selected_file {
                                            let fname = p
                                                .file_name()
                                                .and_then(|n| n.to_str())
                                                .unwrap_or("file");
                                            ui.label(
                                                egui::RichText::new(fname)
                                                    .family(semibold_family())
                                                    .size(13.0)
                                                    .color(TEXT_PRIMARY),
                                            );
                                            ui.label(
                                                egui::RichText::new(format_bytes(
                                                    self.selected_file_size,
                                                ))
                                                .size(11.5)
                                                .color(TEXT_SECONDARY),
                                            );
                                        } else {
                                            ui.label(
                                                egui::RichText::new("Файл не выбран")
                                                    .size(12.5)
                                                    .color(TEXT_SECONDARY),
                                            );
                                        }
                                    });

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if sirocco_button(ui, "Выбрать", false).clicked() {
                                                if let Some(path) =
                                                    rfd::FileDialog::new().pick_file()
                                                {
                                                    self.set_selected_file(path);
                                                }
                                            }
                                        },
                                    );
                                });
                            });

                        if let Some((done, total)) = self.send_progress {
                            let frac = if total == 0 {
                                1.0
                            } else {
                                (done as f32 / total as f32).clamp(0.0, 1.0)
                            };
                            paint_gold_progress(
                                ui,
                                frac,
                                &format!(
                                    "{} / {} ({:.0}%)",
                                    format_bytes(done),
                                    format_bytes(total),
                                    frac * 100.0
                                ),
                            );
                        }

                        ui.horizontal(|ui| {
                            let btn_label = if self.sending {
                                "Отправка..."
                            } else {
                                "Отправить файл"
                            };
                            if sirocco_button(ui, btn_label, true).clicked() && !self.sending {
                                self.trigger_send_file(ctx);
                            }
                            if let Some((ok, ref status)) = self.send_status {
                                ui.label(
                                    egui::RichText::new(status)
                                        .size(11.5)
                                        .color(if ok { SUCCESS } else { DANGER }),
                                );
                            }
                        });
                    },
                );

                section_card(
                    ui,
                    "Быстрый текст (в общий чат)",
                    "Сохраняется в истории и синхронизируется с iPhone",
                    None,
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 8.0;
                        ui.add_sized(
                            [ui.available_width(), 64.0],
                            egui::TextEdit::multiline(&mut self.text_draft)
                                .hint_text("Введите текст или вставьте Ctrl+V...")
                                .font(FontId::proportional(12.5)),
                        );
                        ui.horizontal(|ui| {
                            if sirocco_button(ui, "Отправить в чат", true).clicked()
                                && !self.chat_syncing
                            {
                                let msg = self.text_draft.clone();
                                if self.config.clear_text_after_send && !msg.trim().is_empty() {
                                    self.text_draft.clear();
                                }
                                self.send_chat_text(msg, ctx);
                            }
                            if sirocco_button(ui, "Открыть чат", false).clicked() {
                                self.active_tab = Tab::Chat;
                                if !self.config.trusted_peers.is_empty() {
                                    self.trigger_sync_chat(ctx, true);
                                }
                            }
                        });
                    },
                );
            });

            ui.vertical(|ui| {
                ui.set_width(right_w);
                ui.set_max_width(right_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                section_card(
                    ui,
                    "Получено с iPhone",
                    "ПК принимает файлы автоматически, пока открыто окно",
                    None,
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 8.0;

                        ui.horizontal(|ui| {
                            let port = self
                                .listener_bound_addr
                                .as_deref()
                                .map(parse_port_from_addr)
                                .unwrap_or(7878);
                            badge_pill(
                                ui,
                                if self.listener_running {
                                    "Приём включён"
                                } else {
                                    "Приём остановлен"
                                },
                                self.listener_running,
                            );
                            ui.label(
                                egui::RichText::new(format!("{}:{port}", self.local_ipv4))
                                    .size(11.5)
                                    .color(TEXT_SECONDARY),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if sirocco_button(ui, "Открыть папку", false).clicked() {
                                        open_in_explorer(&self.config.out_dir);
                                    }
                                },
                            );
                        });

                        if let Some((ref name, done, total)) = self.recv_progress {
                            let frac = if total == 0 {
                                1.0
                            } else {
                                (done as f32 / total as f32).clamp(0.0, 1.0)
                            };
                            paint_gold_progress(
                                ui,
                                frac,
                                &format!(
                                    "{name}: {} / {} ({:.0}%)",
                                    format_bytes(done),
                                    format_bytes(total),
                                    frac * 100.0
                                ),
                            );
                        }

                        if self.received_files.is_empty() && self.received_texts.is_empty() {
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new(
                                    "Пока ничего не получено. Отправьте файл, фото или текст с iPhone — всё сразу появится здесь.",
                                )
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                            );
                        }

                        for f in self.received_files.iter().take(6) {
                            egui::Frame::new()
                                .fill(BG_INPUT)
                                .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(egui::Margin::same(9))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.vertical(|ui| {
                                            ui.set_max_width(
                                                (ui.available_width() - 90.0).max(80.0),
                                            );
                                            ui.label(
                                                egui::RichText::new(&f.name)
                                                    .family(semibold_family())
                                                    .size(12.5)
                                                    .color(TEXT_PRIMARY),
                                            );
                                            let resume_note = if f.resume_offset > 0 {
                                                " • докачан"
                                            } else {
                                                ""
                                            };
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "{} • {} • SHA {}…{resume_note}",
                                                    f.time,
                                                    format_bytes(f.size),
                                                    f.sha256_short
                                                ))
                                                .size(11.0)
                                                .color(TEXT_SECONDARY),
                                            );
                                        });
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if sirocco_button(ui, "Папка", false).clicked() {
                                                    let folder = f
                                                        .path
                                                        .parent()
                                                        .unwrap_or(&self.config.out_dir);
                                                    open_in_explorer(folder);
                                                }
                                            },
                                        );
                                    });
                                });
                        }

                        for item in self.received_texts.iter().take(3) {
                            egui::Frame::new()
                                .fill(BG_INPUT)
                                .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(egui::Margin::same(9))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{} • сообщение",
                                                item.time
                                            ))
                                            .size(11.0)
                                            .color(TEXT_SECONDARY),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if sirocco_button(ui, "Копировать", false).clicked()
                                                {
                                                    ctx.copy_text(item.text.clone());
                                                }
                                            },
                                        );
                                    });
                                    ui.label(
                                        egui::RichText::new(&item.text)
                                            .size(12.5)
                                            .color(TEXT_PRIMARY),
                                    );
                                });
                        }
                    },
                );
            });
        });
    }

    fn render_tab_chat(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let my_fp = self.identity.fingerprint_hex();

        // Top sync bar
        egui::Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("Общий чат")
                            .family(semibold_family())
                            .size(14.5)
                            .color(TEXT_PRIMARY),
                    );
                    if let Some((ok, ref st)) = self.chat_status {
                        badge_pill(ui, st, ok);
                    } else {
                        badge_pill(
                            ui,
                            &format!("Сообщений: {}", self.chat_messages.len()),
                            false,
                        );
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if self.chat_clear_confirm {
                            if sirocco_button(ui, "Отмена", false).clicked() {
                                self.chat_clear_confirm = false;
                            }
                            if sirocco_button(ui, "Подтвердить очистку", true).clicked() {
                                self.clear_chat(ctx);
                            }
                        } else if sirocco_button(ui, "Очистить", false).clicked()
                            && !self.chat_messages.is_empty()
                        {
                            self.chat_clear_confirm = true;
                        }

                        let sync_lbl = if self.chat_syncing {
                            "Синхронизация..."
                        } else {
                            "Синхронизировать"
                        };
                        if sirocco_button(ui, sync_lbl, false).clicked() && !self.chat_syncing {
                            self.trigger_sync_chat(ctx, false);
                        }
                        if !self.chat_messages.is_empty()
                            && sirocco_button(ui, "Копировать всё", false).clicked()
                        {
                            let full = self
                                .chat_messages
                                .iter()
                                .map(|m| format!("[{}] {}: {}", format_ts_hm(m.ts_ms), m.sender_name, m.text))
                                .collect::<Vec<_>>()
                                .join("\n");
                            ctx.copy_text(full);
                            self.chat_status = Some((true, "Весь чат скопирован".to_owned()));
                        }
                    });
                });
            });

        ui.add_space(10.0);

        // Chat messages feed filling middle space
        let composer_reserve = 74.0;
        let feed_h = (ui.available_height() - composer_reserve).max(160.0);
        let mut copy_clicked: Option<(String, String)> = None;
        egui::Frame::new()
            .fill(Color32::from_rgb(18, 16, 15))
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.set_min_height(feed_h);
                ui.set_max_height(feed_h);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if self.chat_messages.is_empty() {
                            ui.add_space(24.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    egui::RichText::new(
                                        "Чат пуст. Напишите текст или ссылку ниже — переписка автоматически сохраняется и синхронизируется с iPhone.",
                                    )
                                    .size(12.5)
                                    .color(TEXT_SECONDARY),
                                );
                            });
                        } else {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            let max_bubble_w = (ui.available_width() * 0.74).max(240.0);
                            for msg in &self.chat_messages {
                                let is_mine = msg.sender_fp == my_fp;
                                let time_str = format_ts_hm(msg.ts_ms);
                                let is_copied = self
                                    .last_copied_msg
                                    .as_ref()
                                    .is_some_and(|(id, t)| id == &msg.id && t.elapsed() < Duration::from_secs(2));
                                if is_copied {
                                    ctx.request_repaint_after(Duration::from_millis(250));
                                }
                                let bubble_fill = if is_mine {
                                    Color32::from_rgb(44, 37, 25)
                                } else {
                                    BG_INPUT
                                };
                                let bubble_stroke = if is_mine {
                                    Stroke::new(1.0_f32, ACCENT_GOLD.linear_multiply(0.45))
                                } else {
                                    Stroke::new(1.0_f32, BORDER_INPUT)
                                };

                                let layout = if is_mine {
                                    egui::Layout::right_to_left(egui::Align::TOP)
                                } else {
                                    egui::Layout::left_to_right(egui::Align::TOP)
                                };

                                ui.with_layout(layout, |ui| {
                                    egui::Frame::new()
                                        .fill(bubble_fill)
                                        .stroke(bubble_stroke)
                                        .corner_radius(CornerRadius::same(10))
                                        .inner_margin(egui::Margin::symmetric(12, 8))
                                        .show(ui, |ui| {
                                            ui.set_max_width(max_bubble_w);
                                            ui.with_layout(
                                                egui::Layout::top_down(egui::Align::Min),
                                                |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.label(
                                                            egui::RichText::new(&msg.sender_name)
                                                                .family(semibold_family())
                                                                .size(11.0)
                                                                .color(if is_mine {
                                                                    ACCENT_GOLD
                                                                } else {
                                                                    TEXT_SECONDARY
                                                                }),
                                                        );
                                                        ui.label(
                                                            egui::RichText::new(&time_str)
                                                                .size(10.5)
                                                                .color(TEXT_SECONDARY),
                                                        );
                                                        ui.add_space(6.0);
                                                        if compact_copy_button(ui, is_copied).clicked() {
                                                            copy_clicked = Some((msg.id.clone(), msg.text.clone()));
                                                        }
                                                    });
                                                    ui.add_space(2.0);
                                                    ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(&msg.text)
                                                                .size(13.0)
                                                                .color(TEXT_PRIMARY),
                                                        )
                                                        .wrap()
                                                        .selectable(true),
                                                    );
                                                },
                                            );
                                        });
                                });
                            }
                        }
                    });
            });

        if let Some((id, text)) = copy_clicked {
            ctx.copy_text(text);
            self.last_copied_msg = Some((id, Instant::now()));
            self.chat_status = Some((true, "Сообщение скопировано".to_owned()));
        }

        ui.add_space(10.0);

        // Bottom composer (Enter sends, Shift+Enter newline)
        let mut send_pressed = false;
        if ctx.input(|i| i.key_pressed(egui::Key::Enter) && !i.modifiers.shift)
            && !self.chat_input.trim().is_empty()
        {
            let trimmed = self.chat_input.trim_end_matches(&['\r', '\n'][..]).to_owned();
            if !trimmed.is_empty() {
                self.chat_input = trimmed;
                send_pressed = true;
            }
        }

        ui.horizontal(|ui| {
            let input_w = (ui.available_width() - 115.0).max(160.0);
            ui.add_sized(
                [input_w, 46.0],
                egui::TextEdit::multiline(&mut self.chat_input)
                    .hint_text("Напишите сообщение (Enter — отправить, Shift+Enter — новая строка)...")
                    .font(FontId::proportional(13.0)),
            );
            if sirocco_button(ui, "Отправить", true).clicked() {
                send_pressed = true;
            }
        });

        if send_pressed && !self.chat_syncing {
            let text = self.chat_input.clone();
            self.chat_input.clear();
            self.send_chat_text(text, ctx);
        }
    }

    fn render_tab_devices(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let total_w = ui.available_width();
        let gap = 14.0;
        let left_w = ((total_w - gap) * 0.48).max(250.0);
        let right_w = (total_w - gap - left_w).max(250.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.set_max_width(left_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                let qr_uri = self.current_qr_uri();
                let pairing_port = self
                    .listener_bound_addr
                    .as_deref()
                    .map(parse_port_from_addr)
                    .unwrap_or_else(|| parse_port_from_addr(&self.config.bind_addr));
                let ep_label = format!("{}:{pairing_port}", self.local_ipv4);

                section_card(
                    ui,
                    "QR-код для подключения iPhone",
                    "Отсканируйте камерой на телефоне — ключи обменяются сами",
                    None,
                    |ui| {
                        ui.vertical_centered(|ui| {
                            paint_qr_code(ui, &qr_uri, 192.0);
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                badge_pill(ui, &ep_label, true);
                                if sirocco_button(ui, "Обновить QR", false).clicked() {
                                    self.rotate_pairing_token();
                                }
                            });
                        });
                    },
                );

                let discovered = self
                    .mdns_browser
                    .as_ref()
                    .map(|b| b.peers())
                    .unwrap_or_default();
                section_card(
                    ui,
                    "Найдены в Wi-Fi (_drop._tcp)",
                    "Устройства рядом в вашей локальной сети",
                    None,
                    |ui| {
                        if discovered.is_empty() {
                            ui.label(
                                egui::RichText::new(
                                    "Устройства рядом не обнаружены. Откройте приложение на iPhone в той же сети Wi-Fi.",
                                )
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                            );
                        } else {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            let mut pick_addr: Option<(String, String)> = None;
                            for peer in &discovered {
                                let ep = peer
                                    .best_endpoint()
                                    .unwrap_or_else(|| format!("{}:{}", peer.host, peer.port));
                                egui::Frame::new()
                                    .fill(BG_INPUT)
                                    .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                                    .corner_radius(CornerRadius::same(7))
                                    .inner_margin(egui::Margin::same(10))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.vertical(|ui| {
                                                ui.label(
                                                    egui::RichText::new(&peer.name)
                                                        .family(semibold_family())
                                                        .size(13.0)
                                                        .color(TEXT_PRIMARY),
                                                );
                                                ui.label(
                                                    egui::RichText::new(&ep)
                                                        .size(11.5)
                                                        .color(TEXT_SECONDARY),
                                                );
                                            });
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if sirocco_button(ui, "Выбрать", true).clicked()
                                                    {
                                                        pick_addr =
                                                            Some((ep.clone(), peer.name.clone()));
                                                    }
                                                },
                                            );
                                        });
                                    });
                            }
                            if let Some((addr, name)) = pick_addr {
                                self.config.target_addr = addr.clone();
                                self.manual_target_override = false;
                                self.persist_config();
                                self.push_log(format!("Выбран узел Wi-Fi {name} ({addr})"));
                                self.active_tab = Tab::Home;
                                self.trigger_sync_chat(ctx, true);
                            }
                        }
                    },
                );
            });

            ui.vertical(|ui| {
                ui.set_width(right_w);
                ui.set_max_width(right_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                section_card(
                    ui,
                    "Подключённые устройства",
                    "Доверенные ключи Ed25519 для зашифрованной передачи",
                    None,
                    |ui| {
                        if self.config.trusted_peers.is_empty() {
                            ui.label(
                                egui::RichText::new(
                                    "Пока нет подключённых устройств. Отсканируйте QR-код слева на iPhone.",
                                )
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                            );
                        } else {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            let mut remove_idx: Option<usize> = None;
                            let mut select_idx: Option<usize> = None;
                            for (idx, peer) in self.config.trusted_peers.iter().enumerate() {
                                let is_active = self.config.selected_peer_index == idx;
                                let fp = crate::crypto::parse_public_key_hex(&peer.pubkey_hex)
                                    .map(|k| fingerprint_hex(&k))
                                    .unwrap_or_else(|_| "invalid".to_owned());

                                egui::Frame::new()
                                    .fill(BG_INPUT)
                                    .stroke(Stroke::new(
                                        1.0_f32,
                                        if is_active {
                                            ACCENT_GOLD
                                        } else {
                                            BORDER_INPUT
                                        },
                                    ))
                                    .corner_radius(CornerRadius::same(7))
                                    .inner_margin(egui::Margin::same(10))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.vertical(|ui| {
                                                ui.label(
                                                    egui::RichText::new(&peer.name)
                                                        .family(semibold_family())
                                                        .size(13.0)
                                                        .color(TEXT_PRIMARY),
                                                );
                                                let sub = match peer.last_addr {
                                                    Some(ref a) => format!("{a} • fp: {fp}"),
                                                    None => format!("fp: {fp}"),
                                                };
                                                ui.label(
                                                    egui::RichText::new(sub)
                                                        .size(11.0)
                                                        .color(TEXT_SECONDARY),
                                                );
                                            });
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if sirocco_button(ui, "Удалить", false).clicked()
                                                    {
                                                        remove_idx = Some(idx);
                                                    }
                                                    if !is_active
                                                        && sirocco_button(ui, "Выбрать", true)
                                                            .clicked()
                                                    {
                                                        select_idx = Some(idx);
                                                    }
                                                },
                                            );
                                        });
                                    });
                            }
                            if let Some(idx) = select_idx {
                                self.config.selected_peer_index = idx;
                                if let Some(ref addr) = self.config.trusted_peers[idx].last_addr {
                                    self.config.target_addr = addr.clone();
                                    self.manual_target_override = false;
                                }
                                self.persist_config();
                                self.active_tab = Tab::Home;
                            }
                            if let Some(idx) = remove_idx {
                                let removed = self.config.trusted_peers.remove(idx);
                                if self.config.selected_peer_index
                                    >= self.config.trusted_peers.len()
                                {
                                    self.config.selected_peer_index = 0;
                                }
                                self.sync_trusted_live();
                                self.persist_config();
                                self.push_log(format!("Удалено устройство {}", removed.name));
                            }
                        }

                        if let Some((ok, ref msg)) = self.device_feedback {
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(msg)
                                    .size(11.5)
                                    .color(if ok { SUCCESS } else { DANGER }),
                            );
                        }
                    },
                );

                section_card(
                    ui,
                    "Добавить вручную",
                    "Резервный способ по ключу или URI",
                    None,
                    |ui| {
                        let toggle_label = if self.show_manual_pair {
                            "Скрыть форму"
                        } else {
                            "Открыть форму ручного ввода"
                        };
                        if sirocco_button(ui, toggle_label, false).clicked() {
                            self.show_manual_pair = !self.show_manual_pair;
                        }
                        if self.show_manual_pair {
                            ui.add_space(6.0);
                            ui.spacing_mut().item_spacing.y = 8.0;
                            ui.add_sized(
                                [ui.available_width(), 26.0],
                                egui::TextEdit::singleline(&mut self.new_peer_name)
                                    .hint_text("Имя устройства (например, iPhone)"),
                            );
                            ui.add_sized(
                                [ui.available_width(), 48.0],
                                egui::TextEdit::multiline(&mut self.new_peer_key)
                                    .hint_text("lanbridge://pair?pk=... или 64-символьный hex"),
                            );
                            ui.horizontal(|ui| {
                                if sirocco_button(ui, "Добавить", true).clicked() {
                                    let n = self.new_peer_name.clone();
                                    let k = self.new_peer_key.clone();
                                    self.add_trusted_peer(n, k);
                                }
                                if sirocco_button(ui, "Импорт .pub", false).clicked() {
                                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                                        self.new_peer_key = path.to_string_lossy().into_owned();
                                    }
                                }
                            });
                        }
                    },
                );
            });
        });
    }

    fn render_tab_settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let total_w = ui.available_width();
        let gap = 14.0;
        let left_w = ((total_w - gap) * 0.50).max(260.0);
        let right_w = (total_w - gap - left_w).max(240.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.set_max_width(left_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                section_card(
                    ui,
                    "Папка и отправка",
                    "Основные параметры приложения на ПК",
                    None,
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 9.0;

                        ui.label(
                            egui::RichText::new("Папка сохранения принятых файлов")
                                .size(12.0)
                                .color(TEXT_SECONDARY),
                        );
                        ui.horizontal(|ui| {
                            let mut path_str = self.config.out_dir.to_string_lossy().into_owned();
                            let w = (ui.available_width() - 180.0).max(100.0);
                            ui.add_sized(
                                [w, 26.0],
                                egui::TextEdit::singleline(&mut path_str)
                                    .interactive(false)
                                    .font(FontId::proportional(11.5)),
                            );
                            if sirocco_button(ui, "Выбрать", false).clicked() {
                                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                    self.config.out_dir = dir;
                                    self.persist_config();
                                }
                            }
                            if sirocco_button(ui, "Открыть", false).clicked() {
                                open_in_explorer(&self.config.out_dir);
                            }
                        });

                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Имя этого ПК")
                                    .size(12.5)
                                    .color(TEXT_PRIMARY),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .add_sized(
                                            [195.0, 26.0],
                                            egui::TextEdit::singleline(&mut self.config.device_name),
                                        )
                                        .changed()
                                    {
                                        self.persist_config();
                                    }
                                },
                            );
                        });

                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Адрес iPhone (IP:порт)")
                                    .size(12.5)
                                    .color(TEXT_PRIMARY),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .add_sized(
                                            [195.0, 26.0],
                                            egui::TextEdit::singleline(&mut self.config.target_addr),
                                        )
                                        .changed()
                                    {
                                        self.manual_target_override = true;
                                        self.persist_config();
                                    }
                                },
                            );
                        });

                        let mut chunk_f = self.config.chunk_size_kb as f32;
                        let chunk_label = if self.config.chunk_size_kb >= 1024 {
                            format!("{:.1} МБ", self.config.chunk_size_kb as f32 / 1024.0)
                        } else {
                            format!("{} КБ", self.config.chunk_size_kb)
                        };
                        if gold_slider(
                            ui,
                            "settings_chunk_slider",
                            "Размер чанка",
                            &chunk_label,
                            &mut chunk_f,
                            64.0..=4096.0,
                        )
                        .changed()
                        {
                            self.config.chunk_size_kb =
                                ((chunk_f / 64.0).round() as u32 * 64).clamp(64, 4096);
                            self.persist_config();
                        }

                        if sirocco_checkbox(
                            ui,
                            "Запускать вместе с Windows (автозапуск)",
                            &mut self.autostart_enabled,
                        )
                        .changed()
                        {
                            match set_autostart_enabled(self.autostart_enabled) {
                                Ok(()) => {
                                    let msg = if self.autostart_enabled {
                                        "Автозапуск Windows включён"
                                    } else {
                                        "Автозапуск Windows отключён"
                                    }
                                    .to_owned();
                                    self.push_log(msg.clone());
                                    self.settings_feedback = Some((true, msg));
                                }
                                Err(err) => {
                                    self.autostart_enabled = is_autostart_enabled();
                                    self.push_log(format!("Ошибка автозапуска: {err}"));
                                    self.settings_feedback = Some((false, err));
                                }
                            }
                        }

                        let mut changed = false;
                        changed |= sirocco_checkbox(
                            ui,
                            "Открывать папку после приёма файла",
                            &mut self.config.open_folder_on_done,
                        )
                        .changed();
                        changed |= sirocco_checkbox(
                            ui,
                            "Очищать поле текста после отправки",
                            &mut self.config.clear_text_after_send,
                        )
                        .changed();
                        if changed {
                            self.sync_flags();
                            self.persist_config();
                        }
                        if let Some((ok, ref msg)) = self.settings_feedback {
                            ui.label(
                                egui::RichText::new(msg)
                                    .size(11.5)
                                    .color(if ok { SUCCESS } else { DANGER }),
                            );
                        }
                    },
                );

                section_card(
                    ui,
                    "Ключ этого ПК (Ed25519)",
                    "Отпечаток и резервная строка для сопряжения",
                    None,
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 8.0;
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("Отпечаток:")
                                    .size(12.0)
                                    .color(TEXT_SECONDARY),
                            );
                            badge_pill(ui, &self.identity.fingerprint_hex(), true);
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if sirocco_button(ui, "Сбросить ключ", false).clicked() {
                                        let new_id = IdentityKeyPair::generate();
                                        let _ = new_id
                                            .save_to_file(&self.data_dir.join("identity.key"));
                                        let _ = fs::write(
                                            self.data_dir.join("identity.key.pub"),
                                            format!("{}\n", hex::encode(new_id.public_key_bytes())),
                                        );
                                        self.identity = new_id;
                                        self.stop_listener();
                                        self.start_listener(ctx);
                                        self.security_feedback =
                                            Some((true, "Создан новый ключ".to_owned()));
                                        self.push_log("Перевыпущен ключ Ed25519 ПК (сервер перезапущен)".to_owned());
                                    }
                                },
                            );
                        });
                        let mut uri = self.current_qr_uri();
                        readonly_copy_row(
                            ui,
                            ctx,
                            "URI сопряжения",
                            &mut uri,
                            &mut self.security_feedback,
                        );
                        if let Some((ok, ref msg)) = self.security_feedback {
                            ui.label(
                                egui::RichText::new(msg)
                                    .size(11.5)
                                    .color(if ok { SUCCESS } else { DANGER }),
                            );
                        }
                    },
                );
            });

            ui.vertical(|ui| {
                ui.set_width(right_w);
                ui.set_max_width(right_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                section_card(
                    ui,
                    "Сеть и Брандмауэр Windows",
                    "Если iPhone не может подключиться к ПК по Wi-Fi",
                    None,
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        let port = self
                            .listener_bound_addr
                            .as_deref()
                            .map(parse_port_from_addr)
                            .unwrap_or(7878);
                        spec_row(ui, "Адрес ПК в сети", &format!("{}:{port}", self.local_ipv4));
                        spec_row(ui, "Шифрование", "Ed25519 + ChaCha20-Poly1305");
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(
                                "Убедитесь, что ПК и iPhone в одной сети Wi-Fi, а для lan-bridge.exe разрешён входящий TCP-порт 7878 в Брандмауэре Windows.",
                            )
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                        );
                    },
                );

                section_card(
                    ui,
                    "Журнал событий",
                    "Последние события передачи и подключений",
                    None,
                    |ui| {
                        ui.horizontal(|ui| {
                            if sirocco_button(ui, "Копировать", false).clicked() {
                                ctx.copy_text(self.logs.join("\n"));
                            }
                            if sirocco_button(ui, "Очистить", false).clicked() {
                                self.logs.clear();
                            }
                        });
                        egui::Frame::new()
                            .fill(Color32::from_rgb(16, 14, 13))
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(10))
                            .show(ui, |ui| {
                                egui::ScrollArea::vertical()
                                    .max_height(190.0)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        if self.logs.is_empty() {
                                            ui.label(
                                                egui::RichText::new("Пока пусто")
                                                    .size(11.5)
                                                    .color(TEXT_SECONDARY),
                                            );
                                        } else {
                                            for line in &self.logs {
                                                ui.label(
                                                    egui::RichText::new(line)
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(TEXT_PRIMARY),
                                                );
                                            }
                                        }
                                    });
                            });
                    },
                );
            });
        });
    }
}

impl eframe::App for LanBridgeApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.listener_started_once {
            self.listener_started_once = true;
            self.start_listener(ctx);
        }

        self.drain_events(ctx);
        self.auto_sync_mdns_target();

        if self.listener_running || self.sending || self.chat_syncing || self.recv_progress.is_some()
        {
            ctx.request_repaint_after(Duration::from_millis(200));
        }

        let focus_search = self.handle_search_shortcut(ctx);

        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if let Some(first_file) = dropped.into_iter().next() {
            if first_file.is_file() {
                self.set_selected_file(first_file);
                self.active_tab = Tab::Home;
            }
        }
        let hovering_file = ctx.input(|i| !i.raw.hovered_files.is_empty());

        let shell_frame = egui::Frame::new()
            .fill(BG_WINDOW)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::ZERO);

        egui::CentralPanel::default()
            .frame(shell_frame)
            .show(ctx, |ui| {
                let shell_rect = ui.max_rect();
                let header_rect = Rect::from_min_max(
                    shell_rect.min,
                    Pos2::new(shell_rect.right(), shell_rect.top() + 58.0),
                );
                let rail_rect = Rect::from_min_max(
                    Pos2::new(shell_rect.left(), header_rect.bottom()),
                    Pos2::new(shell_rect.left() + 60.0, shell_rect.bottom()),
                );
                let workspace_rect = Rect::from_min_max(
                    Pos2::new(rail_rect.right(), header_rect.bottom()),
                    shell_rect.max,
                );

                self.render_header(ui, header_rect, ctx, focus_search);
                self.render_rail(ui, rail_rect, ctx);
                self.render_workspace(ui, workspace_rect, ctx);

                let rect = ui.max_rect();
                let grip_rect = Rect::from_min_max(
                    Pos2::new(rect.right() - 16.0, rect.bottom() - 16.0),
                    rect.max,
                );
                let grip_resp = ui.interact(
                    grip_rect,
                    egui::Id::new("window_resize_grip"),
                    Sense::drag(),
                );
                if grip_resp.hovered() {
                    ctx.set_cursor_icon(egui::CursorIcon::ResizeNwSe);
                }
                if grip_resp.drag_started() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(
                        egui::ResizeDirection::SouthEast,
                    ));
                }

                if hovering_file {
                    let overlay = rect.shrink(6.0);
                    ui.painter().rect_filled(
                        overlay,
                        CornerRadius::same(10),
                        BG_CARD.linear_multiply(0.88),
                    );
                    ui.painter().rect_stroke(
                        overlay,
                        CornerRadius::same(10),
                        Stroke::new(2.0_f32, ACCENT_GOLD),
                        StrokeKind::Inside,
                    );
                    ui.painter().text(
                        overlay.center(),
                        Align2::CENTER_CENTER,
                        "Отпустите файл для отправки на iPhone",
                        FontId::new(16.0, semibold_family()),
                        ACCENT_GOLD,
                    );
                }
            });
    }
}

async fn connect_with_timeout(addr: &str, nodelay: bool) -> Result<TcpStream, String> {
    let sock = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| "таймаут подключения к iPhone (6 с)".to_owned())?
        .map_err(|e| e.to_string())?;
    let _ = sock.set_nodelay(nodelay);
    Ok(sock)
}

fn friendly_network_error(raw: &str) -> String {
    let lower = raw.to_lowercase();
    if lower.contains("timed out") || lower.contains("10060") || lower.contains("таймаут") {
        "iPhone не отвечает (проверьте Wi-Fi и откройте приложение на iPhone)".to_owned()
    } else if lower.contains("refused") || lower.contains("10061") {
        "iPhone не готов к приёму (откройте вкладку «Входящие» на iPhone)".to_owned()
    } else if lower.contains("untrusted") {
        "Телефон не доверяет ключу ПК — переподключите по QR".to_owned()
    } else {
        raw.to_owned()
    }
}

fn compact_copy_button(ui: &mut egui::Ui, copied: bool) -> egui::Response {
    let label = if copied {
        "Скопировано ✓"
    } else {
        "Копировать"
    };
    let fg = if copied { SUCCESS } else { ACCENT_GOLD };
    let border = if copied {
        SUCCESS.linear_multiply(0.65)
    } else {
        ACCENT_GOLD.linear_multiply(0.55)
    };
    let fill = if copied {
        Color32::from_rgb(24, 42, 31)
    } else {
        BG_CARD
    };
    let font = FontId::new(11.0, semibold_family());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font.clone(), fg);
    let desired = galley.size() + Vec2::new(16.0, 6.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    if ui.is_rect_visible(rect) {
        let actual_fill = if resp.hovered() && !copied {
            BG_INPUT
        } else {
            fill
        };
        ui.painter()
            .rect_filled(rect, CornerRadius::same(6), actual_fill);
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(6),
            Stroke::new(1.0_f32, border),
            StrokeKind::Inside,
        );
        ui.painter()
            .text(rect.center(), Align2::CENTER_CENTER, label, font, fg);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn window_icon_btn(ui: &mut egui::Ui, symbol: &str, close: bool, tip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let bg = if resp.hovered() {
            if close {
                DANGER.linear_multiply(0.25)
            } else {
                BG_INPUT
            }
        } else {
            Color32::TRANSPARENT
        };
        let fg = if resp.hovered() {
            if close {
                DANGER
            } else {
                TEXT_PRIMARY
            }
        } else {
            TEXT_SECONDARY
        };
        ui.painter().rect_filled(rect, CornerRadius::same(6), bg);
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            symbol,
            FontId::proportional(14.0),
            fg,
        );
    }
    resp.on_hover_text(tip)
}

fn paint_gold_progress(ui: &mut egui::Ui, fraction: f32, text: &str) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 20.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::same(6), TRACK_OFF);
    if fraction > 0.0 {
        let fill = Rect::from_min_max(
            rect.min,
            Pos2::new(
                rect.left() + rect.width() * fraction.clamp(0.0, 1.0),
                rect.bottom(),
            ),
        );
        ui.painter()
            .rect_filled(fill, CornerRadius::same(6), ACCENT_GOLD);
    }
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        text,
        FontId::new(11.0, semibold_family()),
        if fraction > 0.48 {
            TEXT_ON_GOLD
        } else {
            TEXT_PRIMARY
        },
    );
}

fn readonly_copy_row(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    label: &str,
    value: &mut String,
    feedback: &mut Option<(bool, String)>,
) {
    ui.label(egui::RichText::new(label).size(11.5).color(TEXT_SECONDARY));
    ui.horizontal(|ui| {
        let w = (ui.available_width() - 92.0).max(100.0);
        ui.add_sized(
            [w, 26.0],
            egui::TextEdit::singleline(value)
                .interactive(true)
                .font(FontId::proportional(11.5)),
        );
        if sirocco_button(ui, "Копировать", false).clicked() {
            ctx.copy_text(value.clone());
            *feedback = Some((true, format!("{label} скопирован")));
        }
    });
}

fn spec_row(ui: &mut egui::Ui, key: &str, val: &str) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(key).size(12.0).color(TEXT_SECONDARY));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            badge_pill(ui, val, false);
        });
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_gui_connection(
    socket: TcpStream,
    prefix: [u8; 4],
    identity: &IdentityKeyPair,
    trusted: &TrustedPeers,
    out_dir: &Path,
    flags: &ListenerFlags,
    chat_store: &Arc<Mutex<ChatStore>>,
    chat_path: &Path,
    tx: &mpsc::Sender<UiEvent>,
    ctx: &egui::Context,
) -> Result<(), String> {
    let mut stream = SecureStream::accept_responder_with_prefix(socket, prefix, identity, trusted)
        .await
        .map_err(|e| format!("хендшейк отклонён: {e}"))?;
    let peer_fp = stream.peer_fingerprint();
    let _ = tx.send(UiEvent::Log(format!("Подключён узел {peer_fp}")));
    ctx.request_repaint();

    loop {
        match stream.recv_message().await.map_err(|e| e.to_string())? {
            Some(Message::Ping { timestamp }) => {
                stream
                    .send_message(&Message::Pong { timestamp })
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Some(Message::Text(raw)) => {
                if let Some(env) = decode_envelope(&raw) {
                    let reply_wire = {
                        let mut guard = chat_store
                            .lock()
                            .map_err(|_| "chat store poisoned".to_owned())?;
                        guard.merge(env.messages, env.cleared_before_ms);
                        let _ = guard.save_to_file(chat_path);
                        if env.kind == "sync_req" {
                            guard.encode_envelope("sync_res").ok()
                        } else {
                            None
                        }
                    };
                    let _ = tx.send(UiEvent::ChatUpdated);
                    if let Some(wire) = reply_wire {
                        stream
                            .send_message(&Message::Text(wire))
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    ctx.request_repaint();
                } else if flags.accept_text.load(Ordering::Relaxed) {
                    if let Ok(mut guard) = chat_store.lock() {
                        guard.append_local(&peer_fp, "iPhone", &raw);
                        let _ = guard.save_to_file(chat_path);
                    }
                    let _ = tx.send(UiEvent::ChatUpdated);
                    let _ = tx.send(UiEvent::TextReceived(ReceivedText {
                        time: now_hms(),
                        peer_fp: peer_fp.clone(),
                        text: raw,
                    }));
                    ctx.request_repaint();
                } else {
                    let _ = tx.send(UiEvent::Log(format!(
                        "Текст от {peer_fp} отклонён настройкой"
                    )));
                    ctx.request_repaint();
                }
            }
            Some(Message::FileOffer {
                transfer_id,
                name,
                file_size,
                chunk_size,
                file_sha256,
            }) => {
                if !flags.accept_files.load(Ordering::Relaxed) {
                    stream
                        .send_message(&Message::FileAccept {
                            transfer_id,
                            accepted: false,
                            resume_offset: 0,
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                    let _ = tx.send(UiEvent::Log(format!(
                        "Файл {name} от {peer_fp} отклонён настройкой"
                    )));
                    ctx.request_repaint();
                    continue;
                }

                let offer = FileOfferData {
                    transfer_id,
                    name: name.clone(),
                    file_size,
                    chunk_size,
                    file_sha256,
                };
                let tx_prog = tx.clone();
                let ctx_prog = ctx.clone();
                let report = transfer::receive_file(&mut stream, offer, out_dir, |done, total, _| {
                    let _ = tx_prog.send(UiEvent::RecvProgress(name.clone(), done, total));
                    ctx_prog.request_repaint();
                })
                .await
                .map_err(|e| e.to_string())?;

                let saved = report
                    .saved_path
                    .unwrap_or_else(|| out_dir.join(&report.file_name));
                let _ = tx.send(UiEvent::FileReceived(ReceivedFile {
                    time: now_hms(),
                    name: report.file_name,
                    size: report.file_size,
                    resume_offset: report.resume_offset,
                    sha256_short: hex::encode(&report.file_sha256[..6]),
                    path: saved,
                }));
                ctx.request_repaint();
            }
            Some(Message::Error { code, message }) => {
                let _ = tx.send(UiEvent::Log(format!(
                    "Ошибка от {peer_fp} ({code:?}): {message}"
                )));
                ctx.request_repaint();
            }
            Some(_) => {}
            None => break,
        }
    }

    Ok(())
}

fn parse_port_from_addr(addr: &str) -> u16 {
    addr.rsplit_once(':')
        .and_then(|(_, p)| p.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(7878)
}

fn open_in_explorer(dir: &Path) {
    let _ = fs::create_dir_all(dir);
    let _ = std::process::Command::new("explorer.exe")
        .arg(dir)
        .spawn();
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} ГБ", b / GB)
    } else if b >= MB {
        format!("{:.2} МБ", b / MB)
    } else if b >= KB {
        format!("{:.1} КБ", b / KB)
    } else {
        format!("{bytes} Б")
    }
}

#[cfg(windows)]
#[repr(C)]
struct SystemTimeWin {
    w_year: u16,
    w_month: u16,
    w_day_of_week: u16,
    w_day: u16,
    w_hour: u16,
    w_minute: u16,
    w_second: u16,
    w_milliseconds: u16,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetSystemTime(lp_system_time: *mut SystemTimeWin);
    fn GetLocalTime(lp_system_time: *mut SystemTimeWin);
}

#[cfg(windows)]
fn local_utc_offset_secs() -> i64 {
    let mut sys = std::mem::MaybeUninit::<SystemTimeWin>::uninit();
    let mut loc = std::mem::MaybeUninit::<SystemTimeWin>::uninit();
    let (sys, loc) = unsafe {
        GetSystemTime(sys.as_mut_ptr());
        GetLocalTime(loc.as_mut_ptr());
        (sys.assume_init(), loc.assume_init())
    };
    let sys_min = (sys.w_hour as i64) * 60 + (sys.w_minute as i64);
    let loc_min = (loc.w_hour as i64) * 60 + (loc.w_minute as i64);
    let mut diff_min = loc_min - sys_min;
    if diff_min > 14 * 60 {
        diff_min -= 24 * 60;
    } else if diff_min < -12 * 60 {
        diff_min += 24 * 60;
    }
    diff_min * 60
}

#[cfg(not(windows))]
fn local_utc_offset_secs() -> i64 {
    0
}

fn now_hms() -> String {
    #[cfg(windows)]
    {
        let mut loc = std::mem::MaybeUninit::<SystemTimeWin>::uninit();
        let loc = unsafe {
            GetLocalTime(loc.as_mut_ptr());
            loc.assume_init()
        };
        format!("{:02}:{:02}:{:02}", loc.w_hour, loc.w_minute, loc.w_second)
    }
    #[cfg(not(windows))]
    {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() % 86_400)
            .unwrap_or(0);
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        format!("{h:02}:{m:02}:{s:02}")
    }
}

fn format_ts_hm(ts_ms: u64) -> String {
    let utc_secs = (ts_ms / 1000) as i64;
    let local_secs = (utc_secs + local_utc_offset_secs()).rem_euclid(86_400);
    let h = local_secs / 3600;
    let m = (local_secs % 3600) / 60;
    format!("{h:02}:{m:02}")
}
