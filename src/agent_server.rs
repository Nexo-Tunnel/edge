use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures::future::poll_fn;
use nexo_proto::{AUTH_FRAME_LEN, AuthFrame, AuthStatus, hash_secret};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use yamux::{Connection, Mode};

use crate::state::{AgentHandle, AppState, StreamRequest, TunnelRuntime, unix_now};

async fn send_status<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &mut TlsStream<S>,
    status: AuthStatus,
) {
    let _ = tls.write_all(&[status as u8]).await;
    let _ = tls.flush().await;
}

pub async fn handle_connection<S>(
    stream: S,
    peer_ip: IpAddr,
    state: Arc<AppState>,
    acceptor: TlsAcceptor,
    _ingress: crate::state::IngressGuard,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let timeout = Duration::from_secs(state.config.handshake_timeout_secs);
    let mut tls = tokio::time::timeout(timeout, acceptor.accept(stream)).await??;

    if state.is_rate_limited(peer_ip) {
        send_status(&mut tls, AuthStatus::RateLimited).await;
        return Ok(());
    }

    let mut buf = [0u8; AUTH_FRAME_LEN];
    tokio::time::timeout(timeout, tls.read_exact(&mut buf)).await??;
    let frame = match AuthFrame::decode(&buf) {
        Ok(frame) => frame,
        Err(_) => {
            state.record_auth_failure(peer_ip);
            send_status(&mut tls, AuthStatus::AuthFailed).await;
            return Ok(());
        }
    };

    let tunnel_id = Uuid::from_bytes(frame.tunnel_id).to_string();
    let Some(tunnel) = state.tunnel(&tunnel_id) else {
        state.record_auth_failure(peer_ip);
        send_status(&mut tls, AuthStatus::AuthFailed).await;
        return Ok(());
    };

    // Hold the agent slot lock while validating the config: this closes the
    // race where a token rotation/disable could miss a session that validated
    // the old hash before the sync and inserted its handle afterwards.
    let mut slot = tunnel.agent.lock().await;
    let cfg = tunnel.config.read().unwrap().clone();
    let candidate_hash = hash_secret(&frame.secret);
    let valid = ct_eq_hex(&cfg.token_hash, &candidate_hash);
    if slot.is_some() || !valid || !cfg.enabled {
        drop(slot);
        state.record_auth_failure(peer_ip);
        send_status(&mut tls, AuthStatus::AuthFailed).await;
        return Ok(());
    }

    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel::<StreamRequest>(64);
    let agent_cancel = state.cancel.child_token();
    let handle = AgentHandle {
        conn_id,
        tx,
        connected_at: unix_now(),
        cancel: agent_cancel.clone(),
    };
    *slot = Some(handle);
    drop(slot);

    let ok = tokio::time::timeout(timeout, async {
        tls.write_all(&[AuthStatus::Ok as u8]).await?;
        tls.flush().await?;
        Ok::<(), io::Error>(())
    })
    .await;
    if !matches!(ok, Ok(Ok(()))) {
        clear_agent_slot(&tunnel, conn_id).await;
        return Ok(());
    }
    state.clear_auth_failures(peer_ip);
    tracing::info!(tunnel = %tunnel_id, hostname = ?cfg.hostname, public_port = ?cfg.public_port, protocol = cfg.protocol.as_str(), "agent authenticated");

    let result = run_agent_session(tls, rx, agent_cancel).await;
    if let Err(e) = &result {
        tracing::debug!(tunnel = %tunnel_id, error = %e, "agent session ended");
    }
    clear_agent_slot(&tunnel, conn_id).await;
    Ok(())
}

async fn clear_agent_slot(tunnel: &TunnelRuntime, conn_id: u64) {
    let mut guard = tunnel.agent.lock().await;
    if guard.as_ref().is_some_and(|a| a.conn_id == conn_id) {
        *guard = None;
    }
}

enum SessionEvent {
    Cancel,
    Request(Option<StreamRequest>),
    Inbound(Option<Result<yamux::Stream, yamux::ConnectionError>>),
}

async fn run_agent_session<S>(
    tls: TlsStream<S>,
    mut rx: mpsc::Receiver<StreamRequest>,
    cancel: CancellationToken,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = Connection::new(tls.compat(), yamux::Config::default(), Mode::Client);
    loop {
        let event = tokio::select! {
            biased;
            _ = cancel.cancelled() => SessionEvent::Cancel,
            req = rx.recv() => SessionEvent::Request(req),
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => SessionEvent::Inbound(inbound),
        };
        match event {
            SessionEvent::Cancel => {
                let _ =
                    tokio::time::timeout(Duration::from_secs(1), poll_fn(|cx| conn.poll_close(cx)))
                        .await;
                return Ok(());
            }
            SessionEvent::Request(Some(req)) => {
                let opened = tokio::time::timeout(
                    Duration::from_secs(5),
                    poll_fn(|cx| conn.poll_new_outbound(cx)),
                )
                .await;
                match opened {
                    Ok(Ok(stream)) => {
                        let _ = req.resp.send(Ok(stream));
                    }
                    Ok(Err(e)) => {
                        let _ = req.resp.send(Err(format!("open stream failed: {e}")));
                        return Ok(());
                    }
                    Err(_) => {
                        let _ = req.resp.send(Err("open stream timed out".into()));
                    }
                }
            }
            SessionEvent::Request(None) => return Ok(()),
            SessionEvent::Inbound(Some(Ok(stream))) => {
                // Edge is the yamux client; inbound streams are unexpected and get closed.
                drop(stream);
            }
            SessionEvent::Inbound(Some(Err(e))) => {
                anyhow::bail!("yamux session error: {e}");
            }
            SessionEvent::Inbound(None) => return Ok(()),
        }
    }
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    let (Ok(a), Ok(b)) = (hex::decode(a), hex::decode(b)) else {
        return false;
    };
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    bool::from(a.ct_eq(&b))
}
