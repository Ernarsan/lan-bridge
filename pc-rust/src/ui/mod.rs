pub mod theme;
pub mod widgets;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::config::{
    app_data_dir, build_pairing_uri_with_endpoint, load_config, load_or_create_identity,
    parse_pairing_info, save_config, to_trusted_peers, AppConfig, TrustedPeerEntry,
};
use crate::crypto::{fingerprint_hex, IdentityKeyPair, TrustedPeers};
use crate::discovery::{detect_local_ipv4, MdnsAdvertiser, MdnsBrowser, MDNS_SERVICE_TYPE};
use crate::protocol::{Message, SecureStream};
use crate::transfer::{self, FileOfferData, SendOptions};

use theme::{
    apply_theme, install_fonts, semibold_family, ACCENT_GOLD, BG_CARD, BG_INPUT, BG_RAIL,
    BG_WINDOW, BORDER_INPUT, BORDER_SUBTLE, DANGER, SUCCESS, TEXT_ON_GOLD, TEXT_PRIMARY,
    TEXT_SECONDARY, TEXT_VALUE, TRACK_OFF,
};
use widgets::{
    badge_pill, gold_slider, paint_brand_logo, paint_nav_icon, paint_qr_code, rail_button,
    search_box, section_card, sirocco_button, sirocco_checkbox, NavIcon,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Transfer,
    Listener,
    Devices,
    Security,
    Logs,
}

impl Tab {
    fn subtitle(self) -> &'static str {
        match self {
            Tab::Transfer => "Передача файлов и текста",
            Tab::Listener => "Приём входящих подключений",
            Tab::Devices => "Доверенные устройства (TOFU)",
            Tab::Security => "Ключи Ed25519 и параметры протокола",
            Tab::Logs => "Журнал событий и сессий",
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
    TextSent(Result<usize, String>),
    SendProgress(u64, u64),
    FileSent(Result<(String, u64, u64, f64, [u8; 32]), String>),
    ListenerStarted(String),
    ListenerFailed(String),
    ListenerStopped,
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

    active_tab: Tab,
    search_query: String,

    tx_ev: mpsc::Sender<UiEvent>,
    rx_ev: mpsc::Receiver<UiEvent>,

    listener_running: bool,
    listener_bound_addr: Option<String>,
    listener_shutdown: Option<oneshot::Sender<()>>,
    listener_flags: ListenerFlags,

    local_ipv4: String,
    mdns_advertiser: Option<MdnsAdvertiser>,
    mdns_browser: Option<MdnsBrowser>,

    selected_file: Option<PathBuf>,
    selected_file_size: u64,
    text_draft: String,
    sending: bool,
    send_progress: Option<(u64, u64)>,
    send_status: Option<(bool, String)>,
    last_ping_rtt: Option<(bool, String)>,

    recv_progress: Option<(String, u64, u64)>,
    received_texts: Vec<ReceivedText>,
    received_files: Vec<ReceivedFile>,

    new_peer_name: String,
    new_peer_key: String,
    device_feedback: Option<(bool, String)>,
    security_feedback: Option<(bool, String)>,

    logs: Vec<String>,
}

impl LanBridgeApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .expect("tokio runtime");

        let data_dir = app_data_dir();
        let config = load_config(&data_dir);
        let identity = match load_or_create_identity(&data_dir) {
            Ok(id) => id,
            Err(_) => IdentityKeyPair::generate(),
        };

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
            "[{}] Инициализирован профиль (fp={fp}, ip={local_ipv4})",
            now_hms()
        )];
        let mdns_browser = match MdnsBrowser::start(Some(fp)) {
            Ok(b) => {
                initial_logs.push(format!(
                    "[{}] Запущен автопоиск mDNS ({MDNS_SERVICE_TYPE})",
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
            active_tab: Tab::Transfer,
            search_query: String::new(),
            tx_ev,
            rx_ev,
            listener_running: false,
            listener_bound_addr: None,
            listener_shutdown: None,
            listener_flags,
            local_ipv4,
            mdns_advertiser: None,
            mdns_browser,
            selected_file: None,
            selected_file_size: 0,
            text_draft: String::new(),
            sending: false,
            send_progress: None,
            send_status: None,
            last_ping_rtt: None,
            recv_progress: None,
            received_texts: Vec::new(),
            received_files: Vec::new(),
            new_peer_name: String::new(),
            new_peer_key: String::new(),
            device_feedback: None,
            security_feedback: None,
            logs: initial_logs,
        }
    }

    fn push_log(&mut self, msg: String) {
        self.logs.push(format!("[{}] {msg}", now_hms()));
        if self.logs.len() > 500 {
            let drain = self.logs.len() - 500;
            self.logs.drain(..drain);
        }
    }

    fn persist_config(&self) {
        let _ = save_config(&self.data_dir, &self.config);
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

    fn drain_events(&mut self) {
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
                        self.push_log(format!("Ошибка PING: {e}"));
                        self.last_ping_rtt = Some((false, e));
                    }
                },
                UiEvent::TextSent(res) => {
                    self.sending = false;
                    match res {
                        Ok(bytes) => {
                            self.push_log(format!("Текст отправлен ({bytes} байт)"));
                            self.send_status =
                                Some((true, format!("Текст отправлен ({bytes} байт)")));
                            if self.config.clear_text_after_send {
                                self.text_draft.clear();
                            }
                        }
                        Err(e) => {
                            self.push_log(format!("Ошибка отправки текста: {e}"));
                            self.send_status = Some((false, e));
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
                        Ok((name, size, resume_offset, secs, sha)) => {
                            let sha_short = hex::encode(&sha[..6]);
                            let msg = if resume_offset > 0 {
                                format!(
                                    "Файл {name} докачан с {} ({}, {secs:.2}с, sha={sha_short}…)",
                                    format_bytes(resume_offset),
                                    format_bytes(size)
                                )
                            } else {
                                format!(
                                    "Файл {name} доставлен ({}, {secs:.2}с, sha={sha_short}…)",
                                    format_bytes(size)
                                )
                            };
                            self.push_log(msg.clone());
                            self.send_status = Some((true, msg));
                        }
                        Err(e) => {
                            self.push_log(format!("Ошибка отправки файла: {e}"));
                            self.send_status = Some((false, e));
                        }
                    }
                }
                UiEvent::ListenerStarted(addr) => {
                    self.listener_running = true;
                    self.listener_bound_addr = Some(addr.clone());
                    self.push_log(format!("Сервер приёма запущен на {addr}"));
                    let port = parse_port_from_addr(&addr);
                    match MdnsAdvertiser::publish(
                        &self.config.device_name,
                        &self.identity.fingerprint_hex(),
                        port,
                        None,
                    ) {
                        Ok(adv) => {
                            self.push_log(format!(
                                "mDNS-анонс активен: {} ({}:{})",
                                adv.fullname(),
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
                    self.push_log(format!("Ошибка запуска сервера: {err}"));
                }
                UiEvent::ListenerStopped => {
                    self.listener_running = false;
                    self.listener_bound_addr = None;
                    self.listener_shutdown = None;
                    self.mdns_advertiser = None;
                    self.recv_progress = None;
                    self.push_log("Сервер приёма остановлен".to_owned());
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
        let trusted = self.trusted_set();
        if trusted.is_empty() {
            self.push_log(
                "Невозможно запустить приём: список доверенных устройств пуст".to_owned(),
            );
            return;
        }

        let (tx_stop, mut rx_stop) = oneshot::channel::<()>();
        self.listener_shutdown = Some(tx_stop);
        self.listener_running = true;

        let bind_addr = self.config.bind_addr.clone();
        let out_dir = self.config.out_dir.clone();
        let identity = self.cloned_identity();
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
                            Ok((socket, peer_addr)) => {
                                let _ = socket.set_nodelay(flags.tcp_nodelay.load(Ordering::Relaxed));
                                let _ = tx.send(UiEvent::Log(format!("Подключение от {peer_addr}")));
                                ctx.request_repaint();

                                let res = handle_gui_connection(
                                    socket,
                                    &identity,
                                    &trusted,
                                    &out_dir,
                                    &flags,
                                    &tx,
                                    &ctx,
                                ).await;
                                if let Err(err) = res {
                                    let _ = tx.send(UiEvent::Log(format!("[{peer_addr}] {err}")));
                                    ctx.request_repaint();
                                }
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
            self.last_ping_rtt = Some((false, "Нет доверенных устройств".to_owned()));
            return;
        }
        let addr = self.config.target_addr.clone();
        let nodelay = self.config.tcp_nodelay;
        let identity = self.cloned_identity();
        let tx = self.tx_ev.clone();
        let ctx = ctx.clone();

        self.rt.spawn(async move {
            let res: Result<f64, String> = async {
                let sock = TcpStream::connect(&addr)
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = sock.set_nodelay(nodelay);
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

    fn trigger_send_text(&mut self, ctx: &egui::Context) {
        if self.sending {
            return;
        }
        if self.text_draft.trim().is_empty() {
            self.send_status = Some((false, "Введите текст для отправки".to_owned()));
            return;
        }
        let trusted = self.trusted_set();
        if trusted.is_empty() {
            self.send_status = Some((
                false,
                "Добавьте устройство во вкладке «Устройства»".to_owned(),
            ));
            return;
        }

        self.sending = true;
        self.send_status = None;
        let addr = self.config.target_addr.clone();
        let nodelay = self.config.tcp_nodelay;
        let message = self.text_draft.clone();
        let identity = self.cloned_identity();
        let tx = self.tx_ev.clone();
        let ctx = ctx.clone();

        self.rt.spawn(async move {
            let res: Result<usize, String> = async {
                let sock = TcpStream::connect(&addr)
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = sock.set_nodelay(nodelay);
                let mut stream = SecureStream::connect_initiator(sock, &identity, &trusted)
                    .await
                    .map_err(|e| e.to_string())?;
                let len = message.len();
                stream
                    .send_message(&Message::Text(message))
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = stream.shutdown().await;
                Ok(len)
            }
            .await;

            let _ = tx.send(UiEvent::TextSent(res));
            ctx.request_repaint();
        });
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
            self.send_status = Some((
                false,
                "Добавьте устройство во вкладке «Устройства»".to_owned(),
            ));
            return;
        }

        self.sending = true;
        self.send_progress = Some((0, self.selected_file_size));
        self.send_status = None;

        let addr = self.config.target_addr.clone();
        let nodelay = self.config.tcp_nodelay;
        let chunk_size = self.config.chunk_size_kb.clamp(64, 4096) * 1024;
        let abort_after_chunks = if self.config.abort_after_chunks == 0 {
            None
        } else {
            Some(self.config.abort_after_chunks as u64)
        };
        let identity = self.cloned_identity();
        let tx = self.tx_ev.clone();
        let ctx = ctx.clone();

        self.rt.spawn(async move {
            let started = Instant::now();
            let res: Result<(String, u64, u64, f64, [u8; 32]), String> = async {
                let sock = TcpStream::connect(&addr)
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = sock.set_nodelay(nodelay);
                let mut stream = SecureStream::connect_initiator(sock, &identity, &trusted)
                    .await
                    .map_err(|e| e.to_string())?;
                let opts = SendOptions {
                    chunk_size,
                    abort_after_chunks,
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
                let final_name = if !name_input.trim().is_empty() {
                    name_input.trim().to_owned()
                } else if let Some(n) = info.name {
                    n
                } else {
                    format!("Device-{fp}")
                };
                let parsed_addr = info
                    .host
                    .as_deref()
                    .map(|h| format!("{h}:{}", info.port.unwrap_or(7878)));
                if let Some(ref addr) = parsed_addr {
                    self.config.target_addr = addr.clone();
                }

                if let Some(existing) = self
                    .config
                    .trusted_peers
                    .iter_mut()
                    .find(|p| p.pubkey_hex == pubkey_hex)
                {
                    existing.name = final_name.clone();
                    if parsed_addr.is_some() {
                        existing.last_addr = parsed_addr;
                    }
                    self.device_feedback =
                        Some((true, format!("Обновлено устройство {final_name} ({fp})")));
                } else {
                    self.config.trusted_peers.push(TrustedPeerEntry {
                        name: final_name.clone(),
                        pubkey_hex,
                        last_addr: parsed_addr,
                    });
                    self.device_feedback =
                        Some((true, format!("Добавлено устройство {final_name} ({fp})")));
                }
                self.persist_config();
                self.push_log(format!("Доверенное устройство: {final_name} ({fp})"));
                self.new_peer_name.clear();
                self.new_peer_key.clear();
            }
            Err(err) => {
                self.device_feedback = Some((false, err));
            }
        }
    }

    fn handle_search_shortcut(&mut self, ctx: &egui::Context) -> bool {
        ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F))
    }

    fn apply_search_jump(&mut self) {
        let q = self.search_query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return;
        }
        if q.contains("при") || q.contains("сервер") || q.contains("listen") || q.contains("порт")
        {
            self.active_tab = Tab::Listener;
        } else if q.contains("устрой")
            || q.contains("iphone")
            || q.contains("сопряж")
            || q.contains("pair")
        {
            self.active_tab = Tab::Devices;
        } else if q.contains("ключ")
            || q.contains("sha")
            || q.contains("ed25519")
            || q.contains("протокол")
            || q.contains("qr")
        {
            self.active_tab = Tab::Security;
        } else if q.contains("журн") || q.contains("лог") || q.contains("log") {
            self.active_tab = Tab::Logs;
        } else if q.contains("файл") || q.contains("текст") || q.contains("чанк") || q.contains("ping") {
            self.active_tab = Tab::Transfer;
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
            // Logo emblem + wordmark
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

            // Draggable spacer in center
            let right_controls_w = 345.0;
            let drag_w = (ui.available_width() - right_controls_w).max(20.0);
            let (_, drag_resp) =
                ui.allocate_exact_size(Vec2::new(drag_w, 38.0), Sense::click_and_drag());
            if drag_resp.drag_started() {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }

            // Right side: Search + Listener shortcut + Minimize + Close
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;

                if window_icon_btn(ui, "×", true, "Закрыть").clicked() {
                    self.stop_listener();
                    self.persist_config();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if window_icon_btn(ui, "—", false, "Свернуть").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }

                // Quick listener toggle icon button
                let (l_rect, l_resp) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
                let l_bg = if self.listener_running {
                    ACCENT_GOLD.linear_multiply(0.20)
                } else if l_resp.hovered() {
                    BG_INPUT
                } else {
                    Color32::TRANSPARENT
                };
                let l_col = if self.listener_running {
                    ACCENT_GOLD
                } else {
                    TEXT_SECONDARY
                };
                ui.painter().rect_filled(l_rect, CornerRadius::same(7), l_bg);
                paint_nav_icon(ui.painter(), l_rect.center(), 15.0, NavIcon::Listener, l_col);
                if l_resp
                    .on_hover_text(if self.listener_running {
                        "Остановить сервер приёма"
                    } else {
                        "Быстро запустить сервер приёма"
                    })
                    .clicked()
                {
                    if self.listener_running {
                        self.stop_listener();
                    } else {
                        self.start_listener(ctx);
                    }
                }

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
            self.active_tab == Tab::Transfer,
            "Передача файлов и текста",
        )
        .clicked()
        {
            self.active_tab = Tab::Transfer;
        }
        if rail_button(
            &mut rail_ui,
            NavIcon::Listener,
            self.active_tab == Tab::Listener,
            "Приём подключений",
        )
        .clicked()
        {
            self.active_tab = Tab::Listener;
        }
        if rail_button(
            &mut rail_ui,
            NavIcon::Devices,
            self.active_tab == Tab::Devices,
            "Доверенные устройства",
        )
        .clicked()
        {
            self.active_tab = Tab::Devices;
        }
        if rail_button(
            &mut rail_ui,
            NavIcon::Security,
            self.active_tab == Tab::Security,
            "Ключи и безопасность",
        )
        .clicked()
        {
            self.active_tab = Tab::Security;
        }
        if rail_button(
            &mut rail_ui,
            NavIcon::Logs,
            self.active_tab == Tab::Logs,
            "Журнал событий",
        )
        .clicked()
        {
            self.active_tab = Tab::Logs;
        }
        if rail_button(&mut rail_ui, NavIcon::Folder, false, "Открыть папку приёма").clicked() {
            open_in_explorer(&self.config.out_dir);
        }

        // Bottom live status avatar ring anchored cleanly at bottom-left of rail
        let av_rect = Rect::from_center_size(
            Pos2::new(rail_rect.center().x, rail_rect.bottom() - 28.0),
            Vec2::splat(34.0),
        );
        let av_resp = ui.interact(
            av_rect,
            egui::Id::new("rail_status_avatar"),
            Sense::click(),
        );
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
            "{}\nОтпечаток: {}\nСервер: {}",
            self.config.device_name,
            self.identity.fingerprint_hex(),
            if self.listener_running {
                self.listener_bound_addr
                    .as_deref()
                    .unwrap_or("активен")
            } else {
                "остановлен"
            }
        );
        if av_resp.on_hover_text(tip).clicked() {
            if self.listener_running {
                self.active_tab = Tab::Listener;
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

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(&mut ws_ui, |ui| match self.active_tab {
                Tab::Transfer => self.render_tab_transfer(ui, ctx),
                Tab::Listener => self.render_tab_listener(ui, ctx),
                Tab::Devices => self.render_tab_devices(ui),
                Tab::Security => self.render_tab_security(ui, ctx),
                Tab::Logs => self.render_tab_logs(ui, ctx),
            });
    }

    fn render_tab_transfer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let total_w = ui.available_width();
        let gap = 14.0;
        let left_w = ((total_w - gap) * 0.55).max(280.0);
        let right_w = (total_w - gap - left_w).max(220.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            // Left column: File transfer + Quick text
            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.set_max_width(left_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                    let mut auto_resume = self.config.auto_resume;
                    section_card(
                        ui,
                        "Отправка файла",
                        "Шифрование ChaCha20-Poly1305 + SHA-256 чанки",
                        Some(&mut auto_resume),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 10.0;

                            // File picker / dropzone box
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
                                                    egui::RichText::new(
                                                        "Перетащите файл сюда или выберите",
                                                    )
                                                    .size(12.0)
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

                            let mut chunk_f = self.config.chunk_size_kb as f32;
                            let chunk_label = if self.config.chunk_size_kb >= 1024 {
                                format!("{:.1} МБ", self.config.chunk_size_kb as f32 / 1024.0)
                            } else {
                                format!("{} КБ", self.config.chunk_size_kb)
                            };
                            if gold_slider(
                                ui,
                                "chunk_size_slider",
                                "Размер чанка",
                                &chunk_label,
                                &mut chunk_f,
                                64.0..=4096.0,
                            )
                            .changed()
                            {
                                let snapped = ((chunk_f / 64.0).round() as u32 * 64).clamp(64, 4096);
                                self.config.chunk_size_kb = snapped;
                                self.persist_config();
                            }

                            let mut abort_f = self.config.abort_after_chunks as f32;
                            let abort_label = if self.config.abort_after_chunks == 0 {
                                "Выкл".to_owned()
                            } else {
                                format!("{} чанк.", self.config.abort_after_chunks)
                            };
                            if gold_slider(
                                ui,
                                "abort_chunks_slider",
                                "Тест обрыва (докачка)",
                                &abort_label,
                                &mut abort_f,
                                0.0..=10.0,
                            )
                            .changed()
                            {
                                self.config.abort_after_chunks = abort_f.round() as u32;
                                self.persist_config();
                            }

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
                    if auto_resume != self.config.auto_resume {
                        self.config.auto_resume = auto_resume;
                        self.persist_config();
                    }

                    section_card(
                        ui,
                        "Быстрый текст",
                        "Мгновенная отправка буфера обмена на iPhone",
                        None,
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            ui.add_sized(
                                [ui.available_width(), 64.0],
                                egui::TextEdit::multiline(&mut self.text_draft)
                                    .hint_text("Введите текст или заметку...")
                                    .font(FontId::proportional(12.5)),
                            );
                            ui.horizontal(|ui| {
                                if sirocco_button(ui, "Отправить текст", true).clicked()
                                    && !self.sending
                                {
                                    self.trigger_send_text(ctx);
                                }
                                if sirocco_button(ui, "Очистить", false).clicked() {
                                    self.text_draft.clear();
                                }
                            });
                        },
                    );
            });

            // Right column: Target + Checks
            ui.vertical(|ui| {
                ui.set_width(right_w);
                ui.set_max_width(right_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                    section_card(
                        ui,
                        "Подключение",
                        "Выбор адреса и доверенного устройства",
                        None,
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 10.0;

                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Адрес")
                                        .size(12.5)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let resp = ui.add_sized(
                                            [165.0, 26.0],
                                            egui::TextEdit::singleline(&mut self.config.target_addr)
                                                .font(FontId::proportional(12.0)),
                                        );
                                        if resp.changed() {
                                            self.persist_config();
                                        }
                                    },
                                );
                            });

                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Устройство")
                                        .size(12.5)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let selected_label = self
                                            .config
                                            .trusted_peers
                                            .get(self.config.selected_peer_index)
                                            .map(|p| p.name.as_str())
                                            .unwrap_or("Не выбрано");
                                        let mut peer_changed = false;
                                        egui::ComboBox::from_id_salt("peer_combo")
                                            .width(165.0)
                                            .selected_text(selected_label)
                                            .show_ui(ui, |ui| {
                                                for (idx, peer) in
                                                    self.config.trusted_peers.iter().enumerate()
                                                {
                                                    if ui
                                                        .selectable_value(
                                                            &mut self.config.selected_peer_index,
                                                            idx,
                                                            &peer.name,
                                                        )
                                                        .changed()
                                                    {
                                                        peer_changed = true;
                                                    }
                                                }
                                            });
                                        if peer_changed {
                                            self.persist_config();
                                        }
                                    },
                                );
                            });

                            ui.horizontal(|ui| {
                                if sirocco_button(ui, "Ping", false).clicked() {
                                    self.trigger_ping(ctx);
                                }
                                if let Some((ok, ref rtt)) = self.last_ping_rtt {
                                    badge_pill(ui, rtt, ok);
                                } else {
                                    badge_pill(
                                        ui,
                                        &format!("Доверено: {}", self.config.trusted_peers.len()),
                                        false,
                                    );
                                }
                            });
                        },
                    );

                    section_card(
                        ui,
                        "Проверки",
                        "Контроль целостности и поведение клиента",
                        None,
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            let mut changed = false;
                            changed |= sirocco_checkbox(
                                ui,
                                "SHA-256 каждого чанка",
                                &mut self.config.verify_chunks,
                            )
                            .changed();
                            changed |= sirocco_checkbox(
                                ui,
                                "Автодокачка (.part)",
                                &mut self.config.auto_resume,
                            )
                            .changed();
                            changed |= sirocco_checkbox(
                                ui,
                                "TCP_NODELAY (низкая задержка)",
                                &mut self.config.tcp_nodelay,
                            )
                            .changed();
                            changed |= sirocco_checkbox(
                                ui,
                                "Открывать папку после приёма",
                                &mut self.config.open_folder_on_done,
                            )
                            .changed();
                            changed |= sirocco_checkbox(
                                ui,
                                "Очищать текст после отправки",
                                &mut self.config.clear_text_after_send,
                            )
                            .changed();

                            if changed {
                                self.sync_flags();
                                self.persist_config();
                            }
                        },
                    );
            });
        });
    }

    fn render_tab_listener(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let total_w = ui.available_width();
        let gap = 14.0;
        let left_w = ((total_w - gap) * 0.52).max(260.0);
        let right_w = (total_w - gap - left_w).max(220.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.set_max_width(left_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                    let mut running_toggle = self.listener_running;
                    section_card(
                        ui,
                        "Сервер приёма",
                        "Приём файлов и текста по TCP (Responder)",
                        Some(&mut running_toggle),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Адрес (bind)")
                                        .size(12.5)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add_sized(
                                                [170.0, 26.0],
                                                egui::TextEdit::singleline(
                                                    &mut self.config.bind_addr,
                                                ),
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
                                    egui::RichText::new("Папка сохранения")
                                        .size(12.0)
                                        .color(TEXT_SECONDARY),
                                );
                            });
                            let mut out_str = self.config.out_dir.to_string_lossy().into_owned();
                            ui.horizontal(|ui| {
                                if ui
                                    .add_sized(
                                        [(ui.available_width() - 145.0).max(100.0), 26.0],
                                        egui::TextEdit::singleline(&mut out_str),
                                    )
                                    .changed()
                                {
                                    self.config.out_dir = PathBuf::from(&out_str);
                                    self.persist_config();
                                }
                                if sirocco_button(ui, "Обзор", false).clicked() {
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
                                if self.listener_running {
                                    let addr = self
                                        .listener_bound_addr
                                        .as_deref()
                                        .unwrap_or(&self.config.bind_addr);
                                    badge_pill(ui, &format!("Слушает {addr}"), true);
                                    if self.mdns_advertiser.is_some() {
                                        badge_pill(ui, "mDNS: _drop._tcp", true);
                                    }
                                } else {
                                    badge_pill(ui, "Остановлен", false);
                                }
                            });
                        },
                    );

                    if running_toggle != self.listener_running {
                        if running_toggle {
                            self.start_listener(ctx);
                        } else {
                            self.stop_listener();
                        }
                    }

                    section_card(
                        ui,
                        "Входящий текст",
                        "Последние сообщения от сопряжённых устройств",
                        None,
                        |ui| {
                            if self.received_texts.is_empty() {
                                ui.label(
                                    egui::RichText::new("Сообщений пока нет")
                                        .size(12.0)
                                        .color(TEXT_SECONDARY),
                                );
                            } else {
                                ui.spacing_mut().item_spacing.y = 8.0;
                                for item in self.received_texts.iter().take(6) {
                                    egui::Frame::new()
                                        .fill(BG_INPUT)
                                        .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                                        .corner_radius(CornerRadius::same(7))
                                        .inner_margin(egui::Margin::same(10))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "{} • {}",
                                                        item.time, item.peer_fp
                                                    ))
                                                    .size(11.0)
                                                    .color(TEXT_SECONDARY),
                                                );
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(
                                                        egui::Align::Center,
                                                    ),
                                                    |ui| {
                                                        if sirocco_button(ui, "Копировать", false)
                                                            .clicked()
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
                        "Принятые файлы",
                        "Проверка SHA-256 и атомарное сохранение",
                        None,
                        |ui| {
                            if let Some((ref name, done, total)) = self.recv_progress {
                                let frac = if total == 0 {
                                    1.0
                                } else {
                                    (done as f32 / total as f32).clamp(0.0, 1.0)
                                };
                                paint_gold_progress(
                                    ui,
                                    frac,
                                    &format!("{name}: {} / {}", format_bytes(done), format_bytes(total)),
                                );
                                ui.add_space(6.0);
                            }

                            if self.received_files.is_empty() {
                                ui.label(
                                    egui::RichText::new("Принятых файлов пока нет")
                                        .size(12.0)
                                        .color(TEXT_SECONDARY),
                                );
                            } else {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                for f in self.received_files.iter().take(6) {
                                    egui::Frame::new()
                                        .fill(BG_INPUT)
                                        .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                                        .corner_radius(CornerRadius::same(7))
                                        .inner_margin(egui::Margin::same(8))
                                        .show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    egui::RichText::new(&f.name)
                                                        .family(semibold_family())
                                                        .size(12.5)
                                                        .color(TEXT_PRIMARY),
                                                );
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(
                                                        egui::Align::Center,
                                                    ),
                                                    |ui| {
                                                        badge_pill(
                                                            ui,
                                                            &format!("SHA {}…", f.sha256_short),
                                                            true,
                                                        );
                                                    },
                                                );
                                            });
                                            let info = if f.resume_offset > 0 {
                                                format!(
                                                    "{} • {} • докачка с {}",
                                                    f.time,
                                                    format_bytes(f.size),
                                                    format_bytes(f.resume_offset)
                                                )
                                            } else {
                                                format!("{} • {}", f.time, format_bytes(f.size))
                                            };
                                            ui.label(
                                                egui::RichText::new(info)
                                                    .size(11.0)
                                                    .color(TEXT_SECONDARY),
                                            );
                                        });
                                }
                            }
                        },
                    );

                    section_card(
                        ui,
                        "Фильтры приёма",
                        "Разрешённые типы входящих данных",
                        None,
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            let mut strict_tofu = true;
                            let _ = sirocco_checkbox(
                                ui,
                                "Только доверенные ключи (TOFU)",
                                &mut strict_tofu,
                            );
                            let mut ch = false;
                            ch |= sirocco_checkbox(
                                ui,
                                "Принимать текстовые сообщения",
                                &mut self.config.accept_text,
                            )
                            .changed();
                            ch |= sirocco_checkbox(
                                ui,
                                "Принимать файлы",
                                &mut self.config.accept_files,
                            )
                            .changed();
                            if ch {
                                self.sync_flags();
                                self.persist_config();
                            }
                        },
                    );
            });
        });
    }

    fn render_tab_devices(&mut self, ui: &mut egui::Ui) {
        let total_w = ui.available_width();
        let gap = 14.0;
        let left_w = ((total_w - gap) * 0.52).max(260.0);
        let right_w = (total_w - gap - left_w).max(220.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.set_max_width(left_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                let discovered = self
                    .mdns_browser
                    .as_ref()
                    .map(|b| b.peers())
                    .unwrap_or_default();
                section_card(
                    ui,
                    "Найдены в Wi-Fi (_drop._tcp)",
                    "Автообнаружение устройств по mDNS / Bonjour",
                    None,
                    |ui| {
                        if discovered.is_empty() {
                            ui.label(
                                egui::RichText::new(
                                    "Поблизости устройств не найдено. Откройте приложение на iPhone или запустите приём.",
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
                                                    egui::RichText::new(format!(
                                                        "{ep} • fp: {}",
                                                        peer.fingerprint
                                                    ))
                                                    .size(11.5)
                                                    .color(TEXT_SECONDARY),
                                                );
                                            });
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if sirocco_button(ui, "Выбрать", true).clicked()
                                                    {
                                                        pick_addr = Some((
                                                            ep.clone(),
                                                            peer.name.clone(),
                                                        ));
                                                    }
                                                },
                                            );
                                        });
                                    });
                            }
                            if let Some((addr, name)) = pick_addr {
                                self.config.target_addr = addr.clone();
                                self.persist_config();
                                self.push_log(format!("Выбран mDNS-узел {name} ({addr})"));
                                self.active_tab = Tab::Transfer;
                            }
                        }
                    },
                );

                section_card(
                        ui,
                        "Доверенные устройства",
                        "Только эти ключи Ed25519 допускаются к хендшейку",
                        None,
                        |ui| {
                            if self.config.trusted_peers.is_empty() {
                                ui.label(
                                    egui::RichText::new(
                                        "Список пуст. Добавьте ключ iPhone или свой ключ для теста на localhost.",
                                    )
                                    .size(12.0)
                                    .color(TEXT_SECONDARY),
                                );
                            } else {
                                ui.spacing_mut().item_spacing.y = 8.0;
                                let mut remove_idx: Option<usize> = None;
                                for (idx, peer) in self.config.trusted_peers.iter().enumerate() {
                                    let fp = crate::crypto::parse_public_key_hex(&peer.pubkey_hex)
                                        .map(|k| fingerprint_hex(&k))
                                        .unwrap_or_else(|_| "invalid".to_owned());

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
                                                        egui::RichText::new(format!("fp: {fp}"))
                                                            .size(11.5)
                                                            .color(TEXT_SECONDARY),
                                                    );
                                                });
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(
                                                        egui::Align::Center,
                                                    ),
                                                    |ui| {
                                                        if sirocco_button(ui, "Удалить", false)
                                                            .clicked()
                                                        {
                                                            remove_idx = Some(idx);
                                                        }
                                                    },
                                                );
                                            });
                                        });
                                }
                                if let Some(idx) = remove_idx {
                                    let removed = self.config.trusted_peers.remove(idx);
                                    if self.config.selected_peer_index
                                        >= self.config.trusted_peers.len()
                                    {
                                        self.config.selected_peer_index = 0;
                                    }
                                    self.persist_config();
                                    self.push_log(format!("Удалено устройство {}", removed.name));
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
                        "Добавить устройство",
                        "Поддержка hex, base64, .pub или lanbridge://pair?...",
                        None,
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            ui.label(
                                egui::RichText::new("Имя устройства (необязательно)")
                                    .size(12.0)
                                    .color(TEXT_SECONDARY),
                            );
                            ui.add_sized(
                                [ui.available_width(), 26.0],
                                egui::TextEdit::singleline(&mut self.new_peer_name)
                                    .hint_text("Например: iPhone 15"),
                            );

                            ui.label(
                                egui::RichText::new("Публичный ключ или URI сопряжения")
                                    .size(12.0)
                                    .color(TEXT_SECONDARY),
                            );
                            ui.add_sized(
                                [ui.available_width(), 54.0],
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
                                if sirocco_button(ui, "Себя (localhost)", false).clicked() {
                                    let name = format!("{} (localhost)", self.config.device_name);
                                    let hex_key = hex::encode(self.identity.public_key_bytes());
                                    self.add_trusted_peer(name, hex_key);
                                }
                            });

                            if let Some((ok, ref msg)) = self.device_feedback {
                                ui.label(
                                    egui::RichText::new(msg)
                                        .size(11.5)
                                        .color(if ok { SUCCESS } else { DANGER }),
                                );
                            }
                        },
                    );
            });
        });
    }

    fn render_tab_security(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let total_w = ui.available_width();
        let gap = 14.0;
        let left_w = ((total_w - gap) * 0.56).max(280.0);
        let right_w = (total_w - gap - left_w).max(220.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            ui.vertical(|ui| {
                ui.set_width(left_w);
                ui.set_max_width(left_w);
                ui.spacing_mut().item_spacing.y = 12.0;

                section_card(
                        ui,
                        "Идентификация этого ПК",
                        "Постоянная пара ключей Ed25519 для взаимной аутентификации",
                        None,
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 8.0;

                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Имя ПК")
                                        .size(12.5)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add_sized(
                                                [210.0, 26.0],
                                                egui::TextEdit::singleline(
                                                    &mut self.config.device_name,
                                                ),
                                            )
                                            .changed()
                                        {
                                            self.persist_config();
                                        }
                                    },
                                );
                            });

                            let fp = self.identity.fingerprint_hex();
                            let pk_bytes = self.identity.public_key_bytes();
                            let mut pk_hex = hex::encode(pk_bytes);
                            let mut pk_b64 = BASE64.encode(pk_bytes);
                            let pairing_port = self
                                .listener_bound_addr
                                .as_deref()
                                .map(parse_port_from_addr)
                                .unwrap_or_else(|| parse_port_from_addr(&self.config.bind_addr));
                            let mut uri = build_pairing_uri_with_endpoint(
                                &self.identity,
                                &self.config.device_name,
                                Some(&self.local_ipv4),
                                Some(pairing_port),
                            );

                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Отпечаток")
                                        .size(12.5)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if sirocco_button(ui, "Копировать", false).clicked() {
                                            ctx.copy_text(fp.clone());
                                            self.security_feedback =
                                                Some((true, "Отпечаток скопирован".to_owned()));
                                        }
                                        badge_pill(ui, &fp, true);
                                    },
                                );
                            });

                            readonly_copy_row(
                                ui,
                                ctx,
                                "Публичный ключ (hex)",
                                &mut pk_hex,
                                &mut self.security_feedback,
                            );
                            readonly_copy_row(
                                ui,
                                ctx,
                                "Публичный ключ (base64)",
                                &mut pk_b64,
                                &mut self.security_feedback,
                            );
                            readonly_copy_row(
                                ui,
                                ctx,
                                "URI сопряжения (QR)",
                                &mut uri,
                                &mut self.security_feedback,
                            );

                            ui.horizontal(|ui| {
                                if sirocco_button(ui, "Экспорт .pub", false).clicked() {
                                    if let Some(path) = rfd::FileDialog::new()
                                        .set_file_name("pc-identity.key.pub")
                                        .save_file()
                                    {
                                        match fs::write(&path, format!("{pk_hex}\n")) {
                                            Ok(()) => {
                                                self.security_feedback = Some((
                                                    true,
                                                    format!("Сохранено в {}", path.display()),
                                                ));
                                            }
                                            Err(e) => {
                                                self.security_feedback =
                                                    Some((false, e.to_string()));
                                            }
                                        }
                                    }
                                }
                                if sirocco_button(ui, "Сгенерировать новый ключ", false).clicked()
                                {
                                    let new_id = IdentityKeyPair::generate();
                                    let key_path = self.data_dir.join("identity.key");
                                    let pub_path = self.data_dir.join("identity.key.pub");
                                    let _ = new_id.save_to_file(&key_path);
                                    let _ = fs::write(
                                        &pub_path,
                                        format!("{}\n", hex::encode(new_id.public_key_bytes())),
                                    );
                                    let new_fp = new_id.fingerprint_hex();
                                    self.identity = new_id;
                                    self.push_log(format!("Сгенерирован новый ключ (fp={new_fp})"));
                                    self.security_feedback = Some((
                                        true,
                                        format!("Ключ обновлён (fp={new_fp})"),
                                    ));
                                }
                            });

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

                let pairing_port = self
                    .listener_bound_addr
                    .as_deref()
                    .map(parse_port_from_addr)
                    .unwrap_or_else(|| parse_port_from_addr(&self.config.bind_addr));
                let qr_uri = build_pairing_uri_with_endpoint(
                    &self.identity,
                    &self.config.device_name,
                    Some(&self.local_ipv4),
                    Some(pairing_port),
                );
                let ep_label = format!("{}:{pairing_port}", self.local_ipv4);

                section_card(
                    ui,
                    "QR-код для сопряжения iPhone",
                    "Отсканируйте камерой в приложении LAN Bridge",
                    None,
                    |ui| {
                        ui.vertical_centered(|ui| {
                            paint_qr_code(ui, &qr_uri, 176.0);
                            ui.add_space(8.0);
                            badge_pill(ui, &ep_label, true);
                        });
                    },
                );

                section_card(
                        ui,
                        "Протокол LAN Bridge v1",
                        "Криптографические примитивы (1-в-1 с CryptoKit)",
                        None,
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            spec_row(ui, "Версия фрейма", "LBR1 (132 Б hello)");
                            spec_row(ui, "Хендшейк", "X25519 + Ed25519");
                            spec_row(ui, "KDF", "HKDF-SHA256");
                            spec_row(ui, "Шифрование", "ChaCha20-Poly1305");
                            spec_row(ui, "Целостность", "SHA-256 чанк + файл");
                            spec_row(ui, "Макс. фрейм", "4 МиБ (4 194 304 Б)");
                        },
                    );
            });
        });
    }

    fn render_tab_logs(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        section_card(
            ui,
            "Журнал событий",
            "История подключений, ошибок и передач файлов",
            None,
            |ui| {
                ui.horizontal(|ui| {
                    if sirocco_button(ui, "Копировать всё", false).clicked() {
                        ctx.copy_text(self.logs.join("\n"));
                    }
                    if sirocco_button(ui, "Очистить", false).clicked() {
                        self.logs.clear();
                    }
                });
                ui.add_space(6.0);

                let q = self.search_query.trim().to_ascii_lowercase();
                egui::Frame::new()
                    .fill(BG_INPUT)
                    .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_min_height(350.0);
                        egui::ScrollArea::vertical()
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                for line in &self.logs {
                                    if !q.is_empty() && !line.to_ascii_lowercase().contains(&q) {
                                        continue;
                                    }
                                    ui.label(
                                        egui::RichText::new(line)
                                            .size(11.5)
                                            .color(TEXT_VALUE),
                                    );
                                }
                            });
                    });
            },
        );
    }
}

impl eframe::App for LanBridgeApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        let focus_search = self.handle_search_shortcut(ctx);

        // Handle dropped files anywhere over the window.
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
                self.active_tab = Tab::Transfer;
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

                // Bottom-right corner resize grip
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
                        "Отпустите файл для отправки через LAN Bridge",
                        FontId::new(16.0, semibold_family()),
                        ACCENT_GOLD,
                    );
                }
            });
    }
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
            Pos2::new(rect.left() + rect.width() * fraction.clamp(0.0, 1.0), rect.bottom()),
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

async fn handle_gui_connection(
    socket: TcpStream,
    identity: &IdentityKeyPair,
    trusted: &TrustedPeers,
    out_dir: &Path,
    flags: &ListenerFlags,
    tx: &mpsc::Sender<UiEvent>,
    ctx: &egui::Context,
) -> Result<(), String> {
    let mut stream = SecureStream::accept_responder(socket, identity, trusted)
        .await
        .map_err(|e| format!("хендшейк отклонён: {e}"))?;
    let peer_fp = stream.peer_fingerprint();
    let _ = tx.send(UiEvent::Log(format!("Хендшейк OK (peer fp={peer_fp})")));
    ctx.request_repaint();

    loop {
        match stream.recv_message().await.map_err(|e| e.to_string())? {
            Some(Message::Ping { timestamp }) => {
                stream
                    .send_message(&Message::Pong { timestamp })
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Some(Message::Text(text)) => {
                if flags.accept_text.load(Ordering::Relaxed) {
                    let _ = tx.send(UiEvent::TextReceived(ReceivedText {
                        time: now_hms(),
                        peer_fp: peer_fp.clone(),
                        text,
                    }));
                } else {
                    let _ = tx.send(UiEvent::Log(format!(
                        "Текст от {peer_fp} отклонён фильтром"
                    )));
                }
                ctx.request_repaint();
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
                        "Файл {name} от {peer_fp} отклонён фильтром"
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

fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() % 86_400)
        .unwrap_or(0);
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}
