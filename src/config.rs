use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub listen_https: SocketAddr,
    pub listen_http: SocketAddr,
    pub listen_control: SocketAddr,
    pub public_agent_addr: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub control_secret: String,
    pub max_public_conns_per_tunnel: usize,
    pub max_public_conns_per_ip: usize,
    pub max_pending_conns: usize,
    pub max_pending_per_ip: usize,
    pub idle_timeout_secs: u64,
    pub handshake_timeout_secs: u64,
    pub auth_fail_limit: u32,
    pub auth_fail_window_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_https: "0.0.0.0:443".parse().expect("valid addr"),
            listen_http: "0.0.0.0:80".parse().expect("valid addr"),
            listen_control: "10.200.0.1:7444".parse().expect("valid addr"),
            public_agent_addr: String::new(),
            cert_path: PathBuf::from("/etc/nexo/edge.crt"),
            key_path: PathBuf::from("/etc/nexo/edge.key"),
            control_secret: String::new(),
            max_public_conns_per_tunnel: 128,
            max_public_conns_per_ip: 32,
            max_pending_conns: 256,
            max_pending_per_ip: 32,
            idle_timeout_secs: 120,
            handshake_timeout_secs: 10,
            auth_fail_limit: 5,
            auth_fail_window_secs: 60,
        }
    }
}

impl Config {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&raw)?;
        anyhow::ensure!(
            !config.control_secret.is_empty(),
            "control_secret is required"
        );
        anyhow::ensure!(
            !config.public_agent_addr.is_empty(),
            "public_agent_addr is required"
        );
        Ok(config)
    }
}
