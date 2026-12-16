use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::state::{AppState, TunnelDesired, TunnelStatus};

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/check-port", post(check_port))
        .route("/v1/sync", post(sync))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_bearer,
        ))
        .with_state(state)
}

async fn require_bearer(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let expected = format!("Bearer {}", state.config.control_secret);
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ok = expected.len() == provided.len()
        && bool::from(expected.as_bytes().ct_eq(provided.as_bytes()));
    if !ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "unauthorized" })),
        )
            .into_response();
    }
    next.run(req).await
}

#[derive(Serialize)]
struct HealthResponse {
    version: &'static str,
    uptime_s: u64,
    agent_addr: String,
    cert_pin: String,
}

async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        version: env!("CARGO_PKG_VERSION"),
        uptime_s: state.started_at.elapsed().as_secs(),
        agent_addr: state.config.public_agent_addr.clone(),
        cert_pin: state.cert_pin.clone(),
    })
}

#[derive(Deserialize)]
struct CheckPortReq {
    protocol: String,
    port: u16,
}

async fn check_port(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CheckPortReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if req.port == 0 {
        return Ok(Json(serde_json::json!({
            "available": false,
            "reason": "puerto inválido"
        })));
    }
    let assigned = state.tunnels.read().unwrap().values().any(|tunnel| {
        let cfg = tunnel.config.read().unwrap();
        cfg.public_port == Some(req.port) && cfg.protocol.as_str() == req.protocol
    });
    if assigned {
        return Ok(Json(serde_json::json!({
            "available": false,
            "reason": "puerto ya asignado a otro túnel"
        })));
    }
    let available = match req.protocol.as_str() {
        "tcp" => match tokio::net::TcpListener::bind(("0.0.0.0", req.port)).await {
            Ok(listener) => {
                drop(listener);
                true
            }
            Err(_) => false,
        },
        "udp" => match tokio::net::UdpSocket::bind(("0.0.0.0", req.port)).await {
            Ok(socket) => {
                drop(socket);
                true
            }
            Err(_) => false,
        },
        _ => return Err(bad_request("invalid protocol")),
    };
    Ok(Json(serde_json::json!({ "available": available })))
}

#[derive(Deserialize, Serialize)]
pub struct SyncRequest {
    pub tunnels: Vec<TunnelDesired>,
}

#[derive(Serialize, Deserialize)]
pub struct SyncResponse {
    pub statuses: Vec<TunnelStatus>,
}

fn bad_request(message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": message })),
    )
}

async fn sync(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SyncRequest>,
) -> Result<Json<SyncResponse>, (StatusCode, Json<serde_json::Value>)> {
    let mut seen_ids = std::collections::HashSet::new();
    let mut seen_hosts = std::collections::HashSet::new();
    let mut seen_ports = std::collections::HashSet::new();
    for t in &req.tunnels {
        if !seen_ids.insert(t.id.as_str()) {
            return Err(bad_request("duplicate tunnel id"));
        }
        if t.target_port == 0 {
            return Err(bad_request("invalid target port"));
        }
        match t.protocol {
            crate::state::Protocol::Http => {
                let Some(hostname) = t.hostname.as_deref() else {
                    return Err(bad_request("http tunnel requires hostname"));
                };
                let host = crate::state::normalize_hostname(hostname);
                if host.is_empty() || host.len() > 253 {
                    return Err(bad_request("invalid hostname"));
                }
                if !seen_hosts.insert(host) {
                    return Err(bad_request("duplicate hostname"));
                }
                if t.public_port.is_some() {
                    return Err(bad_request("http tunnel cannot have public_port"));
                }
            }
            crate::state::Protocol::Tcp | crate::state::Protocol::Udp => {
                if t.hostname.is_some() {
                    return Err(bad_request("raw tunnel cannot have hostname"));
                }
                let Some(port) = t.public_port.filter(|p| *p != 0) else {
                    return Err(bad_request("raw tunnel requires public_port"));
                };
                if !seen_ports.insert((t.protocol.as_str(), port)) {
                    return Err(bad_request("duplicate public port"));
                }
            }
        }
    }
    let statuses = state.apply_sync(req.tunnels).await;
    Ok(Json(SyncResponse { statuses }))
}
