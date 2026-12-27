use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use nexo_proto::{STREAM_OK, StreamKind, StreamOpen};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tokio_util::sync::CancellationToken;

use crate::router::forward_to_tunnel;
use crate::state::{AppState, Protocol, StreamRequest, TunnelRuntime};

const UDP_SESSION_QUEUE: usize = 64;
const UDP_MAX_DATAGRAM: usize = 65507;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run_tcp_listener(
    listener: TcpListener,
    tunnel: Arc<TunnelRuntime>,
    cancel: CancellationToken,
    idle: Duration,
) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = tunnel.slots.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let tunnel = tunnel.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = forward_to_tunnel(stream, tunnel, Vec::new(), idle).await {
                                tracing::debug!(error = %e, "raw tcp connection failed");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "raw tcp accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}

struct UdpSession {
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

pub async fn run_udp_listener(
    socket: Arc<UdpSocket>,
    tunnel: Arc<TunnelRuntime>,
    state: Arc<AppState>,
    cancel: CancellationToken,
) {
    let sessions: Arc<tokio::sync::Mutex<HashMap<SocketAddr, UdpSession>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut next_session_id: u64 = 1;
    let mut buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            received = socket.recv_from(&mut buf) => {
                let Ok((n, peer)) = received else { continue; };
                if n == 0 || n > UDP_MAX_DATAGRAM {
                    continue;
                }
                let payload = buf[..n].to_vec();
                let mut map = sessions.lock().await;
                if let Some(session) = map.get(&peer) {
                    // Queue full: drop datagram but keep the session alive.
                    let _ = session.tx.try_send(payload);
                    continue;
                }
                let session_id = next_session_id;
                next_session_id = next_session_id.wrapping_add(1);
                let (tx, rx) = mpsc::channel::<Vec<u8>>(UDP_SESSION_QUEUE);
                let _ = tx.try_send(payload);
                map.insert(peer, UdpSession { id: session_id, tx });
                drop(map);

                let socket = socket.clone();
                let tunnel = tunnel.clone();
                let state = state.clone();
                let session_cancel = cancel.child_token();
                let sessions = sessions.clone();
                tokio::spawn(async move {
                    if let Err(e) = udp_session(socket, tunnel, state, peer, rx, session_cancel).await {
                        tracing::debug!(error = %e, peer = %peer, "udp session ended");
                    }
                    let mut map = sessions.lock().await;
                    if map.get(&peer).is_some_and(|s| s.id == session_id) {
                        map.remove(&peer);
                    }
                });
            }
        }
    }
    sessions.lock().await.clear();
}

async fn udp_session(
    socket: Arc<UdpSocket>,
    tunnel: Arc<TunnelRuntime>,
    _state: Arc<AppState>,
    peer: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let cfg = tunnel.config.read().unwrap().clone();
    if !cfg.enabled || cfg.protocol != Protocol::Udp {
        return Ok(());
    }
    let agent = tunnel.agent.lock().await.clone();
    let Some(agent) = agent else {
        return Ok(());
    };
    let Ok(_permit) = tunnel.slots.clone().try_acquire_owned() else {
        return Ok(());
    };
    let Some(_ip_slot) = tunnel.try_enter_ip(peer.ip()) else {
        return Ok(());
    };
    let _connection = tunnel.enter_connection();

    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    if agent
        .tx
        .send(StreamRequest {
            host: cfg.target_host.clone(),
            port: cfg.target_port,
            kind: StreamKind::Udp,
            resp: resp_tx,
        })
        .await
        .is_err()
    {
        return Ok(());
    }
    let stream = tokio::time::timeout(STREAM_DIAL_TIMEOUT, resp_rx)
        .await
        .map_err(|_| anyhow::anyhow!("udp stream open timeout"))?
        .map_err(|_| anyhow::anyhow!("udp stream channel closed"))?
        .map_err(|e| anyhow::anyhow!("udp stream open failed: {e}"))?;
    let mut stream = stream.compat();

    let open = StreamOpen {
        host: cfg.target_host.clone(),
        port: cfg.target_port,
        kind: StreamKind::Udp,
    };
    let encoded = open.encode()?;
    tokio::time::timeout(STREAM_DIAL_TIMEOUT, async {
        stream.write_all(&encoded).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await??;
    let mut ok = [0u8; 1];
    tokio::time::timeout(STREAM_DIAL_TIMEOUT, stream.read_exact(&mut ok)).await??;
    if ok[0] != STREAM_OK {
        return Ok(());
    }

    let (mut reader, mut writer) = tokio::io::split(stream);
    let session_cancel = cancel.child_token();

    let reader_cancel = session_cancel.clone();
    let reader_socket = socket.clone();
    let reader_stats = tunnel.stats.clone();
    let reader_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = reader_cancel.cancelled() => break,
                frame = tokio::time::timeout(UDP_IDLE_TIMEOUT, read_udp_frame(&mut reader)) => {
                    match frame {
                        Ok(Ok(Some(payload))) => {
                            if reader_socket.send_to(&payload, peer).await.is_err() {
                                break;
                            }
                            reader_stats.add_rx(payload.len() as u64);
                        }
                        _ => break,
                    }
                }
            }
        }
        reader_cancel.cancel();
    });

    loop {
        tokio::select! {
            _ = session_cancel.cancelled() => break,
            datagram = rx.recv() => {
                let Some(payload) = datagram else { break; };
                if payload.is_empty() || payload.len() > UDP_MAX_DATAGRAM {
                    continue;
                }
                let len = (payload.len() as u16).to_be_bytes();
                let write = async {
                    writer.write_all(&len).await?;
                    writer.write_all(&payload).await?;
                    writer.flush().await?;
                    Ok::<(), std::io::Error>(())
                };
                match tokio::time::timeout(UDP_WRITE_TIMEOUT, write).await {
                    Ok(Ok(())) => tunnel.stats.add_tx(payload.len() as u64),
                    _ => break,
                }
            }
        }
    }
    session_cancel.cancel();
    let _ = reader_task.await;
    Ok(())
}

async fn read_udp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2];
    if let Err(e) = reader.read_exact(&mut len_buf).await {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Ok(None);
        }
        return Err(e);
    }
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > UDP_MAX_DATAGRAM {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid udp datagram length",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}
