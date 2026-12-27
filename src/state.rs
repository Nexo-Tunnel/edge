use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::raw;

pub fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http,
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Http => "http",
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelDesired {
    pub id: String,
    pub token_hash: String,
    pub target_host: String,
    pub target_port: u16,
    pub protocol: Protocol,
    pub hostname: Option<String>,
    pub public_port: Option<u16>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub id: String,
    pub online: bool,
    pub connected_since: Option<u64>,
    pub connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub bind_error: Option<String>,
}

#[derive(Default)]
pub struct Stats {
    connections: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
}

impl Stats {
    pub fn connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    pub fn bytes_tx(&self) -> u64 {
        self.bytes_tx.load(Ordering::Relaxed)
    }

    pub fn bytes_rx(&self) -> u64 {
        self.bytes_rx.load(Ordering::Relaxed)
    }

    pub fn add_tx(&self, n: u64) {
        self.bytes_tx.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_rx(&self, n: u64) {
        self.bytes_rx.fetch_add(n, Ordering::Relaxed);
    }
}

pub struct ConnectionGuard {
    stats: Arc<Stats>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.stats.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub token_hash: String,
    pub target_host: String,
    pub target_port: u16,
    pub protocol: Protocol,
    pub hostname: Option<String>,
    pub public_port: Option<u16>,
    pub enabled: bool,
}

pub struct StreamRequest {
    pub host: String,
    pub port: u16,
    pub kind: nexo_proto::StreamKind,
    pub resp: oneshot::Sender<Result<yamux::Stream, String>>,
}

#[derive(Clone)]
pub struct AgentHandle {
    pub conn_id: u64,
    pub tx: mpsc::Sender<StreamRequest>,
    pub connected_at: u64,
    pub cancel: CancellationToken,
}

pub struct ListenerHandle {
    pub protocol: Protocol,
    pub port: u16,
    pub cancel: CancellationToken,
}

pub struct TunnelRuntime {
    pub id: String,
    pub config: RwLock<TunnelConfig>,
    pub agent: tokio::sync::Mutex<Option<AgentHandle>>,
    pub listener: tokio::sync::Mutex<Option<ListenerHandle>>,
    pub bind_error: Mutex<Option<String>>,
    pub stats: Arc<Stats>,
    pub slots: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
}

/// One public connection counted against its source address.
pub struct IpSlot {
    ip: IpAddr,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut map = self.per_ip.lock().unwrap();
        if let Some(count) = map.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

impl TunnelRuntime {
    pub fn new(desired: &TunnelDesired, max_connections: usize, max_per_ip: usize) -> Self {
        Self {
            id: desired.id.clone(),
            config: RwLock::new(TunnelConfig {
                token_hash: desired.token_hash.clone(),
                target_host: desired.target_host.clone(),
                target_port: desired.target_port,
                protocol: desired.protocol,
                hostname: desired.hostname.as_deref().map(normalize_hostname),
                public_port: desired.public_port,
                enabled: desired.enabled,
            }),
            agent: tokio::sync::Mutex::new(None),
            listener: tokio::sync::Mutex::new(None),
            bind_error: Mutex::new(None),
            stats: Arc::new(Stats::default()),
            slots: Arc::new(Semaphore::new(max_connections)),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip: max_per_ip.max(1),
        }
    }

    /// None when this address already holds its share of the tunnel.
    pub fn try_enter_ip(&self, ip: IpAddr) -> Option<IpSlot> {
        let mut map = self.per_ip.lock().unwrap();
        let count = map.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            return None;
        }
        *count += 1;
        Some(IpSlot {
            ip,
            per_ip: self.per_ip.clone(),
        })
    }

    pub fn enter_connection(self: &Arc<Self>) -> ConnectionGuard {
        self.stats.connections.fetch_add(1, Ordering::Relaxed);
        ConnectionGuard {
            stats: self.stats.clone(),
        }
    }

    pub async fn status(&self) -> TunnelStatus {
        let agent = self.agent.lock().await.clone();
        let bind_error = self.bind_error.lock().unwrap().clone();
        TunnelStatus {
            id: self.id.clone(),
            online: agent.is_some(),
            connected_since: agent.map(|a| a.connected_at),
            connections: self.stats.connections(),
            bytes_tx: self.stats.bytes_tx(),
            bytes_rx: self.stats.bytes_rx(),
            bind_error,
        }
    }
}

struct FailureWindow {
    count: u32,
    window_start: Instant,
}

pub struct IngressGuard {
    _permit: tokio::sync::OwnedSemaphorePermit,
    ip: IpAddr,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for IngressGuard {
    fn drop(&mut self) {
        let mut map = self.per_ip.lock().unwrap();
        if let Some(count) = map.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

pub struct AppState {
    pub config: Config,
    pub tunnels: RwLock<HashMap<String, Arc<TunnelRuntime>>>,
    auth_failures: Mutex<HashMap<IpAddr, FailureWindow>>,
    ingress_slots: Arc<Semaphore>,
    ingress_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    pub cert_pin: String,
    pub started_at: Instant,
    pub cancel: CancellationToken,
    pub next_conn_id: AtomicU64,
    pub sync_lock: tokio::sync::Mutex<()>,
}

impl AppState {
    pub fn new(config: Config, cert_pin: String) -> Self {
        let ingress_slots = Arc::new(Semaphore::new(config.max_pending_conns.max(1)));
        Self {
            config,
            tunnels: RwLock::new(HashMap::new()),
            auth_failures: Mutex::new(HashMap::new()),
            ingress_slots,
            ingress_per_ip: Arc::new(Mutex::new(HashMap::new())),
            cert_pin,
            started_at: Instant::now(),
            cancel: CancellationToken::new(),
            next_conn_id: AtomicU64::new(1),
            sync_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn try_enter_ingress(&self, ip: IpAddr) -> Option<IngressGuard> {
        let permit = self.ingress_slots.clone().try_acquire_owned().ok()?;
        let mut map = self.ingress_per_ip.lock().unwrap();
        let count = map.entry(ip).or_insert(0);
        if *count >= self.config.max_pending_per_ip.max(1) {
            if *count == 0 {
                map.remove(&ip);
            }
            return None;
        }
        *count += 1;
        Some(IngressGuard {
            _permit: permit,
            ip,
            per_ip: self.ingress_per_ip.clone(),
        })
    }

    pub fn tunnel(&self, id: &str) -> Option<Arc<TunnelRuntime>> {
        self.tunnels.read().unwrap().get(id).cloned()
    }

    pub fn find_route(&self, hostname: &str) -> Option<Arc<TunnelRuntime>> {
        let wanted = normalize_hostname(hostname);
        let tunnels: Vec<Arc<TunnelRuntime>> =
            self.tunnels.read().unwrap().values().cloned().collect();
        tunnels.into_iter().find(|tunnel| {
            let cfg = tunnel.config.read().unwrap();
            cfg.protocol == Protocol::Http
                && cfg.enabled
                && cfg.hostname.as_deref() == Some(wanted.as_str())
        })
    }

    pub fn is_rate_limited(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(self.config.auth_fail_window_secs);
        let map = self.auth_failures.lock().unwrap();
        map.get(&ip).is_some_and(|f| {
            now.duration_since(f.window_start) < window && f.count >= self.config.auth_fail_limit
        })
    }

    pub fn record_auth_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let window = Duration::from_secs(self.config.auth_fail_window_secs);
        let mut map = self.auth_failures.lock().unwrap();
        let entry = map.entry(ip).or_insert(FailureWindow {
            count: 0,
            window_start: now,
        });
        if now.duration_since(entry.window_start) >= window {
            entry.count = 0;
            entry.window_start = now;
        }
        entry.count = entry.count.saturating_add(1);
        if map.len() > 4096 {
            map.retain(|_, f| now.duration_since(f.window_start) < window);
        }
    }

    pub fn clear_auth_failures(&self, ip: IpAddr) {
        self.auth_failures.lock().unwrap().remove(&ip);
    }

    pub async fn apply_sync(self: &Arc<Self>, desired: Vec<TunnelDesired>) -> Vec<TunnelStatus> {
        let _guard = self.sync_lock.lock().await;
        let desired_ids: HashSet<String> = desired.iter().map(|d| d.id.clone()).collect();
        let mut ordered_ids = Vec::with_capacity(desired.len());

        for d in desired {
            ordered_ids.push(d.id.clone());
            let tunnel = self.get_or_create_tunnel(&d);
            let cancel_agent = {
                let mut cfg = tunnel.config.write().unwrap();
                let changed_token = cfg.token_hash != d.token_hash;
                let disabled = !d.enabled;
                let switched_to_http =
                    d.protocol == Protocol::Http && cfg.protocol != Protocol::Http;
                *cfg = TunnelConfig {
                    token_hash: d.token_hash.clone(),
                    target_host: d.target_host.clone(),
                    target_port: d.target_port,
                    protocol: d.protocol,
                    hostname: d.hostname.as_deref().map(normalize_hostname),
                    public_port: d.public_port,
                    enabled: d.enabled,
                };
                changed_token || disabled || switched_to_http
            };
            if cancel_agent && let Some(handle) = tunnel.agent.lock().await.take() {
                handle.cancel.cancel();
            }

            let mut listener_guard = tunnel.listener.lock().await;
            let raw_enabled = d.enabled && d.protocol != Protocol::Http;
            let matches_current = listener_guard.as_ref().is_some_and(|handle| {
                handle.protocol == d.protocol && Some(handle.port) == d.public_port
            });
            if !raw_enabled {
                if let Some(handle) = listener_guard.take() {
                    handle.cancel.cancel();
                }
                *tunnel.bind_error.lock().unwrap() = None;
            } else if !matches_current {
                if let Some(handle) = listener_guard.take() {
                    handle.cancel.cancel();
                }
                match d.public_port {
                    Some(port) if port != 0 => {
                        let cancel = self.cancel.child_token();
                        let bind_result: Result<(), String> = match d.protocol {
                            Protocol::Tcp => match tokio::net::TcpListener::bind(("0.0.0.0", port))
                                .await
                            {
                                Ok(listener) => {
                                    let idle =
                                        Duration::from_secs(self.config.idle_timeout_secs.max(1));
                                    tokio::spawn(raw::run_tcp_listener(
                                        listener,
                                        tunnel.clone(),
                                        cancel.clone(),
                                        idle,
                                    ));
                                    Ok(())
                                }
                                Err(e) => Err(e.to_string()),
                            },
                            Protocol::Udp => {
                                match tokio::net::UdpSocket::bind(("0.0.0.0", port)).await {
                                    Ok(socket) => {
                                        tokio::spawn(raw::run_udp_listener(
                                            Arc::new(socket),
                                            tunnel.clone(),
                                            self.clone(),
                                            cancel.clone(),
                                        ));
                                        Ok(())
                                    }
                                    Err(e) => Err(e.to_string()),
                                }
                            }
                            Protocol::Http => Ok(()),
                        };
                        match bind_result {
                            Ok(()) => {
                                *listener_guard = Some(ListenerHandle {
                                    protocol: d.protocol,
                                    port,
                                    cancel,
                                });
                                *tunnel.bind_error.lock().unwrap() = None;
                            }
                            Err(e) => {
                                tracing::warn!(tunnel = %d.id, port = %port, error = %e, "failed to bind raw listener");
                                *tunnel.bind_error.lock().unwrap() = Some(e);
                            }
                        }
                    }
                    _ => {
                        *tunnel.bind_error.lock().unwrap() = Some("puerto público inválido".into());
                    }
                }
            }
            drop(listener_guard);
        }

        let removed: Vec<Arc<TunnelRuntime>> = {
            let mut map = self.tunnels.write().unwrap();
            let ids: Vec<String> = map
                .keys()
                .filter(|id| !desired_ids.contains(*id))
                .cloned()
                .collect();
            ids.iter().filter_map(|id| map.remove(id)).collect()
        };
        for tunnel in removed {
            if let Some(handle) = tunnel.listener.lock().await.take() {
                handle.cancel.cancel();
            }
            if let Some(handle) = tunnel.agent.lock().await.take() {
                handle.cancel.cancel();
            }
        }

        let mut statuses = Vec::with_capacity(ordered_ids.len());
        for id in ordered_ids {
            if let Some(tunnel) = self.tunnel(&id) {
                statuses.push(tunnel.status().await);
            }
        }
        statuses
    }

    fn get_or_create_tunnel(self: &Arc<Self>, desired: &TunnelDesired) -> Arc<TunnelRuntime> {
        let mut map = self.tunnels.write().unwrap();
        map.entry(desired.id.clone())
            .or_insert_with(|| {
                Arc::new(TunnelRuntime::new(
                    desired,
                    self.config.max_public_conns_per_tunnel,
                    self.config.max_public_conns_per_ip,
                ))
            })
            .clone()
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(max_pending_conns: usize, max_pending_per_ip: usize) -> AppState {
        let config = Config {
            max_pending_conns,
            max_pending_per_ip,
            ..Default::default()
        };
        AppState::new(config, String::new())
    }

    #[test]
    fn tunnel_limits_connections_per_ip() {
        let desired = TunnelDesired {
            id: "t".into(),
            token_hash: String::new(),
            target_host: "web".into(),
            target_port: 80,
            protocol: Protocol::Tcp,
            hostname: None,
            public_port: Some(20000),
            enabled: true,
        };
        let tunnel = TunnelRuntime::new(&desired, 8, 2);
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        let first = tunnel.try_enter_ip(ip).expect("first");
        let _second = tunnel.try_enter_ip(ip).expect("second");
        assert!(tunnel.try_enter_ip(ip).is_none(), "per-ip cap");
        assert!(
            tunnel
                .try_enter_ip("203.0.113.2".parse().unwrap())
                .is_some()
        );
        drop(first);
        assert!(tunnel.try_enter_ip(ip).is_some(), "slot released");
    }

    #[test]
    fn ingress_limits_global_and_per_ip() {
        let state = state(2, 1);
        let ip1: IpAddr = "203.0.113.1".parse().unwrap();
        let ip2: IpAddr = "203.0.113.2".parse().unwrap();
        let ip3: IpAddr = "203.0.113.3".parse().unwrap();

        let first = state.try_enter_ingress(ip1).expect("first from ip1");
        assert!(state.try_enter_ingress(ip1).is_none(), "per-ip cap");
        let second = state.try_enter_ingress(ip2).expect("global slot left");
        assert!(state.try_enter_ingress(ip3).is_none(), "global cap");
        drop(first);
        assert!(state.try_enter_ingress(ip1).is_some(), "slot released");
        drop(second);
    }
}
