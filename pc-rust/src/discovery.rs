use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mdns_sd::{RecvTimeoutError, ServiceDaemon, ServiceEvent, ServiceInfo, MDNS_PORT};

/// mDNS / Bonjour service type advertised and browsed by LAN Bridge.
pub const MDNS_SERVICE_TYPE: &str = "_drop._tcp.local.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    pub fullname: String,
    pub name: String,
    pub fingerprint: String,
    pub version: String,
    pub host: String,
    pub port: u16,
    pub addresses: Vec<Ipv4Addr>,
}

impl DiscoveredPeer {
    /// Returns the preferred `ip:port` endpoint for TCP connection.
    pub fn best_endpoint(&self) -> Option<String> {
        let mut addrs = self.addresses.clone();
        addrs.sort_by_key(|ip| {
            if ip.is_private() {
                0
            } else if !ip.is_loopback() && !ip.is_link_local() {
                1
            } else {
                2
            }
        });
        addrs.first().map(|ip| format!("{ip}:{}", self.port))
    }
}

/// Detects the primary non-loopback local IPv4 address of this Windows machine.
pub fn detect_local_ipv4() -> Ipv4Addr {
    if let Ok(IpAddr::V4(v4)) = local_ip_address::local_ip() {
        if !v4.is_loopback() && !v4.is_link_local() {
            return v4;
        }
    }

    if let Ok(ifaces) = local_ip_address::list_afinet_netifas() {
        let mut candidates: Vec<Ipv4Addr> = ifaces
            .into_iter()
            .filter_map(|(_, ip)| match ip {
                IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() => Some(v4),
                _ => None,
            })
            .collect();
        candidates.sort_by_key(|ip| if ip.is_private() { 0 } else { 1 });
        if let Some(best) = candidates.into_iter().next() {
            return best;
        }
    }

    Ipv4Addr::LOCALHOST
}

/// Converts an arbitrary device name into a clean lowercase DNS label (`[a-z0-9-]`).
pub fn sanitize_mdns_label(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 24 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "lanbridge-pc".to_owned()
    } else {
        trimmed
    }
}

/// Active mDNS `_drop._tcp.local.` service publisher. Unregisters cleanly on drop.
pub struct MdnsAdvertiser {
    daemon: Option<ServiceDaemon>,
    fullname: String,
    ip: Ipv4Addr,
    port: u16,
}

impl MdnsAdvertiser {
    /// Registers `_drop._tcp.local.` on standard mDNS UDP port `5353`.
    pub fn publish(
        device_name: &str,
        fingerprint: &str,
        port: u16,
        ip_override: Option<Ipv4Addr>,
    ) -> Result<Self, String> {
        Self::publish_on_port(MDNS_PORT, device_name, fingerprint, port, ip_override)
    }

    /// Registers `_drop._tcp.local.` on a custom mDNS UDP port (useful in isolated unit tests).
    pub fn publish_on_port(
        mdns_port: u16,
        device_name: &str,
        fingerprint: &str,
        port: u16,
        ip_override: Option<Ipv4Addr>,
    ) -> Result<Self, String> {
        let daemon = ServiceDaemon::new_with_port(mdns_port).map_err(|e| e.to_string())?;
        let ip = ip_override.unwrap_or_else(detect_local_ipv4);
        let label = sanitize_mdns_label(device_name);
        let fp_short: String = fingerprint.chars().take(6).collect();
        let instance = if fp_short.is_empty() {
            label.clone()
        } else {
            format!("{label}-{fp_short}")
        };
        let host_local = format!("{instance}.local.");
        let display_name = if device_name.trim().is_empty() {
            "Windows PC"
        } else {
            device_name.trim()
        };
        let props = [("v", "1"), ("name", display_name), ("fp", fingerprint)];
        let ip_str = ip.to_string();

        let service_info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance,
            &host_local,
            ip_str.as_str(),
            port,
            &props[..],
        )
        .map_err(|e| e.to_string())?;

        let fullname = service_info.get_fullname().to_owned();
        daemon.register(service_info).map_err(|e| e.to_string())?;

        Ok(Self {
            daemon: Some(daemon),
            fullname,
            ip,
            port,
        })
    }

    pub fn fullname(&self) -> &str {
        &self.fullname
    }

    pub fn advertised_ip(&self) -> Ipv4Addr {
        self.ip
    }

    pub fn advertised_port(&self) -> u16 {
        self.port
    }

    pub fn stop(&mut self) {
        if let Some(daemon) = self.daemon.take() {
            if let Ok(rx) = daemon.unregister(&self.fullname) {
                let _ = rx.recv_timeout(Duration::from_millis(250));
            }
            if let Ok(rx) = daemon.shutdown() {
                let _ = rx.recv_timeout(Duration::from_millis(250));
            }
        }
    }
}

impl Drop for MdnsAdvertiser {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Continuous background mDNS browser for `_drop._tcp.local.` peers.
pub struct MdnsBrowser {
    daemon: Option<ServiceDaemon>,
    stop_flag: Arc<AtomicBool>,
    peers: Arc<Mutex<HashMap<String, DiscoveredPeer>>>,
    thread: Option<JoinHandle<()>>,
}

impl MdnsBrowser {
    /// Starts browsing `_drop._tcp.local.` in a background thread, ignoring `exclude_fp`.
    pub fn start(exclude_fp: Option<String>) -> Result<Self, String> {
        let daemon = ServiceDaemon::new().map_err(|e| e.to_string())?;
        let rx = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| e.to_string())?;
        let peers = Arc::new(Mutex::new(HashMap::new()));
        let peers_bg = Arc::clone(&peers);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);

        let thread = thread::Builder::new()
            .name("mdns-browser".to_owned())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    match rx.recv_timeout(Duration::from_millis(250)) {
                        Ok(ServiceEvent::ServiceResolved(info)) => {
                            let peer = peer_from_resolved(&info);
                            if exclude_fp
                                .as_deref()
                                .is_some_and(|fp| !fp.is_empty() && fp == peer.fingerprint)
                            {
                                continue;
                            }
                            if let Ok(mut guard) = peers_bg.lock() {
                                guard.insert(peer.fullname.clone(), peer);
                            }
                        }
                        Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                            if let Ok(mut guard) = peers_bg.lock() {
                                guard.remove(&fullname);
                            }
                        }
                        Ok(_) => {}
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .map_err(|e| e.to_string())?;

        Ok(Self {
            daemon: Some(daemon),
            stop_flag,
            peers,
            thread: Some(thread),
        })
    }

    /// Returns a snapshot of currently discovered peers sorted by name.
    pub fn peers(&self) -> Vec<DiscoveredPeer> {
        let mut list: Vec<DiscoveredPeer> = self
            .peers
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by(|a, b| a.name.cmp(&b.name).then(a.fullname.cmp(&b.fullname)));
        list
    }

    /// Performs a bounded one-shot browse for `_drop._tcp.local.` peers (for CLI `discover`).
    pub fn browse_once(
        timeout: Duration,
        exclude_fp: Option<&str>,
    ) -> Result<Vec<DiscoveredPeer>, String> {
        Self::browse_once_on_port(MDNS_PORT, timeout, exclude_fp)
    }

    /// Performs a bounded one-shot browse on a custom mDNS port (for testing).
    pub fn browse_once_on_port(
        mdns_port: u16,
        timeout: Duration,
        exclude_fp: Option<&str>,
    ) -> Result<Vec<DiscoveredPeer>, String> {
        let daemon = ServiceDaemon::new_with_port(mdns_port).map_err(|e| e.to_string())?;
        let rx = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| e.to_string())?;
        let deadline = Instant::now() + timeout;
        let mut found: HashMap<String, DiscoveredPeer> = HashMap::new();

        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            let step = rem.min(Duration::from_millis(150));
            match rx.recv_timeout(step) {
                Ok(ServiceEvent::ServiceResolved(info)) => {
                    let peer = peer_from_resolved(&info);
                    if exclude_fp.is_some_and(|fp| !fp.is_empty() && fp == peer.fingerprint) {
                        continue;
                    }
                    found.insert(peer.fullname.clone(), peer);
                }
                Ok(ServiceEvent::ServiceRemoved(_, fullname)) => {
                    found.remove(&fullname);
                }
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }

        let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
        if let Ok(rx_exit) = daemon.shutdown() {
            let _ = rx_exit.recv_timeout(Duration::from_millis(250));
        }

        let mut list: Vec<DiscoveredPeer> = found.into_values().collect();
        list.sort_by(|a, b| a.name.cmp(&b.name).then(a.fullname.cmp(&b.fullname)));
        Ok(list)
    }
}

impl Drop for MdnsBrowser {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(daemon) = self.daemon.take() {
            let _ = daemon.stop_browse(MDNS_SERVICE_TYPE);
            if let Ok(rx) = daemon.shutdown() {
                let _ = rx.recv_timeout(Duration::from_millis(250));
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn peer_from_resolved(info: &mdns_sd::ResolvedService) -> DiscoveredPeer {
    let fullname = info.get_fullname().to_owned();
    let fallback_name = fullname
        .split('.')
        .next()
        .unwrap_or(&fullname)
        .to_owned();
    let name = info
        .get_property_val_str("name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&fallback_name)
        .to_owned();
    let fingerprint = info
        .get_property_val_str("fp")
        .unwrap_or("")
        .to_owned();
    let version = info
        .get_property_val_str("v")
        .unwrap_or("1")
        .to_owned();
    let addresses: Vec<Ipv4Addr> = info.get_addresses_v4().into_iter().collect();

    DiscoveredPeer {
        fullname,
        name,
        fingerprint,
        version,
        host: info.get_hostname().to_owned(),
        port: info.get_port(),
        addresses,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_and_detect_local_ip_works() {
        assert_eq!(sanitize_mdns_label("My Win11 PC!"), "my-win11-pc");
        assert_eq!(sanitize_mdns_label("Привет 123"), "123");
        assert_eq!(sanitize_mdns_label("___"), "lanbridge-pc");
        let ip = detect_local_ipv4();
        assert!(!ip.is_unspecified());
    }

    #[test]
    fn mdns_publish_and_shutdown_lifecycle() {
        let mut adv = MdnsAdvertiser::publish_on_port(
            15353,
            "Test-PC",
            "0123456789abcdef",
            7878,
            Some(Ipv4Addr::LOCALHOST),
        )
        .expect("publish mDNS on test port");
        assert!(adv.fullname().contains("_drop._tcp.local."));
        assert_eq!(adv.advertised_ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(adv.advertised_port(), 7878);
        adv.stop();
    }
}
