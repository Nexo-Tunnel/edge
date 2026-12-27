use std::sync::Arc;
use std::time::Duration;

use futures::future::poll_fn;
use nexo_proto::{
    AGENT_ALPN, AuthFrame, AuthStatus, STREAM_OK, StreamKind, StreamOpen, decode_token,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;
use yamux::{Config, Connection, Mode};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct PinnedVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for PinnedVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedVerifier").finish()
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let digest = Sha256::digest(end_entity.as_ref());
        if digest.as_slice() == self.pin.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General("certificate pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub async fn run(token: &str, cancel: CancellationToken) {
    let Ok(decoded) = decode_token(token) else {
        return;
    };
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let _ = connect_once(&decoded, cancel.clone()).await;
        if cancel.is_cancelled() {
            return;
        }
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}

/// Logs in and stops there: the edge sees an agent that never answers.
pub async fn connect_silent(token: &str) -> impl Sized + use<> {
    let decoded = decode_token(token).expect("valid token");
    authenticate(&decoded)
        .await
        .expect("handshake")
        .expect("accepted")
}

async fn authenticate(
    decoded: &nexo_proto::DecodedToken,
) -> Result<
    Option<tokio_rustls::client::TlsStream<TcpStream>>,
    Box<dyn std::error::Error + Send + Sync>,
> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier_provider = provider.clone();
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
            pin: decoded.cert_pin,
            provider: verifier_provider,
        }))
        .with_no_client_auth();
    config.alpn_protocols = vec![AGENT_ALPN.to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from("nexo-edge")?.to_owned();
    let tcp =
        tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&decoded.edge_addr)).await??;
    tcp.set_nodelay(true)?;
    let mut tls =
        tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp)).await??;
    let frame = AuthFrame {
        tunnel_id: decoded.tunnel_id,
        secret: decoded.secret,
    };
    tls.write_all(&frame.encode()).await?;
    tls.flush().await?;
    let mut status = [0u8; 1];
    tls.read_exact(&mut status).await?;
    if AuthStatus::from_u8(status[0]) != Some(AuthStatus::Ok) {
        return Ok(None);
    }
    Ok(Some(tls))
}

async fn connect_once(
    decoded: &nexo_proto::DecodedToken,
    cancel: CancellationToken,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(tls) = authenticate(decoded).await? else {
        return Ok(());
    };
    let mut conn = Connection::new(tls.compat(), Config::default(), Mode::Server);
    loop {
        enum Event {
            Cancel,
            Inbound(Option<Result<yamux::Stream, yamux::ConnectionError>>),
        }
        let event = tokio::select! {
            _ = cancel.cancelled() => Event::Cancel,
            inbound = poll_fn(|cx| conn.poll_next_inbound(cx)) => Event::Inbound(inbound),
        };
        match event {
            Event::Cancel => return Ok(()),
            Event::Inbound(Some(Ok(stream))) => {
                tokio::spawn(async move {
                    let _ = serve_stream(stream).await;
                });
            }
            Event::Inbound(Some(Err(e))) => return Err(e.to_string().into()),
            Event::Inbound(None) => return Ok(()),
        }
    }
}

async fn serve_stream(
    stream: yamux::Stream,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut stream = stream.compat();
    let mut len_buf = [0u8; 1];
    tokio::time::timeout(DIAL_TIMEOUT, stream.read_exact(&mut len_buf)).await??;
    let len = len_buf[0] as usize;
    let mut rest = vec![0u8; len + 3];
    tokio::time::timeout(DIAL_TIMEOUT, stream.read_exact(&mut rest)).await??;
    let mut raw = Vec::with_capacity(1 + rest.len());
    raw.push(len_buf[0]);
    raw.extend_from_slice(&rest);
    let open = StreamOpen::decode(&raw)?;
    match open.kind {
        StreamKind::Tcp => serve_tcp(stream, open).await,
        StreamKind::Udp => serve_udp(stream, open).await,
    }
}

async fn serve_tcp(
    mut stream: tokio_util::compat::Compat<yamux::Stream>,
    open: StreamOpen,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut tcp = tokio::time::timeout(
        DIAL_TIMEOUT,
        TcpStream::connect((open.host.as_str(), open.port)),
    )
    .await??;
    tcp.set_nodelay(true)?;
    stream.write_all(&[STREAM_OK]).await?;
    stream.flush().await?;
    tokio::io::copy_bidirectional(&mut tcp, &mut stream).await?;
    Ok(())
}

async fn serve_udp(
    mut stream: tokio_util::compat::Compat<yamux::Stream>,
    open: StreamOpen,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let udp = tokio::time::timeout(DIAL_TIMEOUT, async {
        let udp = UdpSocket::bind("0.0.0.0:0").await?;
        udp.connect((open.host.as_str(), open.port)).await?;
        Ok::<UdpSocket, std::io::Error>(udp)
    })
    .await??;
    stream.write_all(&[STREAM_OK]).await?;
    stream.flush().await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let udp = Arc::new(udp);
    let udp_send = udp.clone();
    let udp_recv = udp;
    let to_target = async {
        loop {
            let mut len_buf = [0u8; 2];
            if reader.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            if len == 0 || len > 65507 {
                break;
            }
            let mut payload = vec![0u8; len];
            if reader.read_exact(&mut payload).await.is_err() {
                break;
            }
            if udp_send.send(&payload).await.is_err() {
                break;
            }
        }
    };
    let from_target = async {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok(n) = udp_recv.recv(&mut buf).await else {
                break;
            };
            if n == 0 || n > 65507 {
                continue;
            }
            let len = (n as u16).to_be_bytes();
            if writer.write_all(&len).await.is_err() {
                break;
            }
            if writer.write_all(&buf[..n]).await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        _ = to_target => {}
        _ = from_target => {}
    }
    Ok(())
}
