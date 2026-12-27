use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use nexo_proto::{AGENT_ALPN, STREAM_OK, StreamKind, StreamOpen};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tokio_util::sync::CancellationToken;

use crate::agent_server;
use crate::state::{AppState, StreamRequest, TunnelRuntime};
use crate::tls_peek::peek_client_hello;

const PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_HEADER_LIMIT: usize = 16 * 1024;

pub struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl PrefixedStream {
    pub fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.pos < me.prefix.len() {
            let remaining = &me.prefix[me.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            me.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub async fn run_https_listener(
    listener: TcpListener,
    state: Arc<AppState>,
    acceptor: TlsAcceptor,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Some(ingress) = state.try_enter_ingress(peer.ip()) else {
                            drop(stream);
                            continue;
                        };
                        let state = state.clone();
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_https(stream, peer.ip(), state, acceptor, ingress).await {
                                tracing::debug!(error = %e, "https connection closed");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "https accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}

async fn handle_https(
    mut stream: TcpStream,
    peer_ip: IpAddr,
    state: Arc<AppState>,
    acceptor: TlsAcceptor,
    ingress: crate::state::IngressGuard,
) -> anyhow::Result<()> {
    let _ = stream.set_nodelay(true);
    let info = peek_client_hello(&mut stream, PEEK_TIMEOUT).await?;
    if info
        .alpn
        .iter()
        .any(|proto| proto == std::str::from_utf8(AGENT_ALPN).unwrap_or(""))
    {
        agent_server::detect_dead_peer(&stream)?;
        let prefixed = PrefixedStream::new(info.raw, stream);
        agent_server::handle_connection(prefixed, peer_ip, state, acceptor, ingress).await?;
        return Ok(());
    }
    let Some(sni) = info.sni else {
        anyhow::bail!("TLS client without SNI");
    };
    let Some(tunnel) = state.find_route(&sni) else {
        tracing::debug!(host = %sni, "no tunnel for SNI");
        return Ok(());
    };
    drop(ingress);
    let idle = Duration::from_secs(state.config.idle_timeout_secs.max(1));
    forward_to_tunnel(stream, tunnel, info.raw, idle).await
}

pub async fn run_http_listener(
    listener: TcpListener,
    state: Arc<AppState>,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let Some(ingress) = state.try_enter_ingress(peer.ip()) else {
                            drop(stream);
                            continue;
                        };
                        let state = state.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_http(stream, state, ingress).await {
                                tracing::debug!(error = %e, "http connection closed");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "http accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}

async fn handle_http(
    mut stream: TcpStream,
    state: Arc<AppState>,
    ingress: crate::state::IngressGuard,
) -> anyhow::Result<()> {
    let _ = stream.set_nodelay(true);
    let (prefix, host) = tokio::time::timeout(PEEK_TIMEOUT, read_http_host(&mut stream)).await??;
    let Some(host) = host else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    let Some(tunnel) = state.find_route(&host) else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };
    drop(ingress);
    let idle = Duration::from_secs(state.config.idle_timeout_secs.max(1));
    forward_to_tunnel(stream, tunnel, prefix, idle).await
}

async fn read_http_host(stream: &mut TcpStream) -> anyhow::Result<(Vec<u8>, Option<String>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            anyhow::bail!("connection closed before HTTP headers");
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > HTTP_HEADER_LIMIT {
            anyhow::bail!("HTTP headers too large");
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = &buf[..pos + 4];
            let host = parse_http_host(head);
            return Ok((buf, host));
        }
    }
}

fn parse_http_host(head: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") || method.is_empty() || target.is_empty() {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            let host = value.trim();
            let host = if let Some(stripped) = host.strip_prefix('[') {
                stripped.split(']').next().unwrap_or("")
            } else {
                host.split(':').next().unwrap_or("")
            };
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if !host.is_empty() {
                return Some(host);
            }
        }
    }
    None
}

pub(crate) async fn forward_to_tunnel(
    public: TcpStream,
    tunnel: Arc<TunnelRuntime>,
    initial: Vec<u8>,
    idle: Duration,
) -> anyhow::Result<()> {
    let cfg = tunnel.config.read().unwrap().clone();
    if !cfg.enabled {
        return Ok(());
    }
    let agent = tunnel.agent.lock().await.clone();
    let Some(agent) = agent else {
        return Ok(());
    };
    let Ok(_permit) = tunnel.slots.clone().try_acquire_owned() else {
        return Ok(());
    };

    let Some(_ip_slot) = tunnel.try_enter_ip(public.peer_addr()?.ip()) else {
        return Ok(());
    };

    let _connection = tunnel.enter_connection();
    let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
    if agent
        .tx
        .send(StreamRequest {
            host: cfg.target_host.clone(),
            port: cfg.target_port,
            kind: StreamKind::Tcp,
            resp: resp_tx,
        })
        .await
        .is_err()
    {
        return Ok(());
    }
    let stream = match tokio::time::timeout(Duration::from_secs(10), resp_rx).await {
        Ok(Ok(Ok(stream))) => stream,
        _ => return Ok(()),
    };
    let mut stream = stream.compat();

    let open = StreamOpen {
        host: cfg.target_host.clone(),
        port: cfg.target_port,
        kind: StreamKind::Tcp,
    };
    let encoded = open.encode()?;
    tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(&encoded).await?;
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await??;

    let mut ok = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut ok)).await??;
    if ok[0] != STREAM_OK {
        return Ok(());
    }
    if !initial.is_empty() {
        tokio::time::timeout(Duration::from_secs(5), async {
            stream.write_all(&initial).await?;
            stream.flush().await?;
            Ok::<(), std::io::Error>(())
        })
        .await??;
    }

    let (public_read, public_write) = public.into_split();
    let (stream_read, stream_write) = tokio::io::split(stream);
    let (up, down) = tokio::join!(
        pipe_with_idle(public_read, stream_write, idle),
        pipe_with_idle(stream_read, public_write, idle),
    );
    tunnel.stats.add_tx(up);
    tunnel.stats.add_rx(down);
    Ok(())
}

async fn pipe_with_idle<R, W>(mut reader: R, mut writer: W, idle: Duration) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = match tokio::time::timeout(idle, reader.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => n,
        };
        let written = tokio::time::timeout(idle, writer.write_all(&buf[..n])).await;
        if !matches!(written, Ok(Ok(()))) {
            break;
        }
        total += n as u64;
    }
    let _ = tokio::time::timeout(idle, writer.shutdown()).await;
    total
}
