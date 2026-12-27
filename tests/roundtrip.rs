use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nexo_edge::{Config, Protocol, TunnelDesired, TunnelStatus};
use nexo_proto::{TokenPayload, encode_token, hash_secret};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

mod support;

struct Harness {
    _tmp: tempfile::TempDir,
    cancel: CancellationToken,
    https_addr: SocketAddr,
    http_addr: SocketAddr,
    control_addr: SocketAddr,
    cert_pin: String,
}

impl Harness {
    async fn start() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["nexo-edge".into()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.signing_key.serialize_pem();
        let cert_path = tmp.path().join("edge.crt");
        let key_path = tmp.path().join("edge.key");
        std::fs::write(&cert_path, cert_pem).unwrap();
        std::fs::write(&key_path, key_pem).unwrap();

        let https_addr = free_addr();
        let http_addr = free_addr();
        let control_addr = free_addr();
        let cert_pin = hex::encode(Sha256::digest(certified.cert.der()));

        let config = Config {
            listen_https: https_addr,
            listen_http: http_addr,
            listen_control: control_addr,
            public_agent_addr: https_addr.to_string(),
            cert_path,
            key_path,
            control_secret: "test-control-secret".into(),
            idle_timeout_secs: 1,
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        let run_cancel = cancel.clone();
        tokio::spawn(async move {
            let _ = nexo_edge::run(config, run_cancel).await;
        });
        wait_tcp(control_addr).await;
        wait_tcp(https_addr).await;
        wait_tcp(http_addr).await;
        Self {
            _tmp: tmp,
            cancel,
            https_addr,
            http_addr,
            control_addr,
            cert_pin,
        }
    }

    fn token(&self, tunnel_id: &str, secret: &[u8; 32]) -> String {
        encode_token(&TokenPayload {
            v: 1,
            e: self.https_addr.to_string(),
            id: tunnel_id.to_string(),
            s: URL_SAFE_NO_PAD.encode(secret),
            p: self.cert_pin.clone(),
        })
    }

    async fn sync(&self, tunnels: Vec<TunnelDesired>) -> Vec<TunnelStatus> {
        let body = serde_json::to_string(&serde_json::json!({ "tunnels": tunnels })).unwrap();
        let (status, body) = http(
            self.control_addr,
            "POST",
            "/v1/sync",
            Some("test-control-secret"),
            Some(&body),
        )
        .await;
        assert_eq!(status, 200, "sync body: {body}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        serde_json::from_value(json["statuses"].clone()).unwrap()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn free_addr() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

async fn wait_tcp(addr: SocketAddr) {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{addr} did not start listening");
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let body = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(token) = bearer {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_tls_echo(host: &str) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
    let certified = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
    );
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                while let Ok(n) = tls.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if tls.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, cert_der)
}

async fn wait_online(h: &Harness, desired: &TunnelDesired) -> Vec<TunnelStatus> {
    for _ in 0..150 {
        let statuses = h.sync(vec![desired.clone()]).await;
        if statuses.first().is_some_and(|s| s.online) {
            return statuses;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("tunnel did not come online");
}

fn desired(
    id: &str,
    hash: &str,
    hostname: &str,
    target: SocketAddr,
    enabled: bool,
) -> TunnelDesired {
    TunnelDesired {
        id: id.into(),
        token_hash: hash.into(),
        target_host: "127.0.0.1".into(),
        target_port: target.port(),
        protocol: Protocol::Http,
        hostname: Some(hostname.into()),
        public_port: None,
        enabled,
    }
}

fn desired_raw(
    id: &str,
    hash: &str,
    protocol: Protocol,
    public_port: u16,
    target: SocketAddr,
    enabled: bool,
) -> TunnelDesired {
    TunnelDesired {
        id: id.into(),
        token_hash: hash.into(),
        target_host: "127.0.0.1".into(),
        target_port: target.port(),
        protocol,
        hostname: None,
        public_port: Some(public_port),
        enabled,
    }
}

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn edge_agent_http_sni_roundtrip_auth_and_lifecycle() {
    let h = Harness::start().await;
    let echo = spawn_echo().await;
    let tls_echo = spawn_tls_echo("app.example.com").await;
    let id = uuid::Uuid::new_v4().to_string();
    let secret = [42u8; 32];
    let hash = hash_secret(&secret);
    let d = desired(&id, &hash, "app.example.com", echo, true);
    let statuses = h.sync(vec![d.clone()]).await;
    assert!(!statuses[0].online);

    let token = h.token(&id, &secret);
    let agent_cancel = CancellationToken::new();
    let token_for_agent = token.clone();
    let c = agent_cancel.clone();
    tokio::spawn(async move {
        let _ = support::run(&token_for_agent, c).await;
    });
    let statuses = wait_online(&h, &d).await;
    assert_eq!(statuses[0].connections, 0);

    // Plain HTTP routing by Host header, replaying the peeked request bytes.
    let mut client = TcpStream::connect(h.http_addr).await.unwrap();
    let request = b"GET /hello HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n";
    client.write_all(request).await.unwrap();
    let mut buf = vec![0u8; 128];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], request);

    // Idle public connections are closed by the edge after idle_timeout_secs.
    let mut idle = TcpStream::connect(h.http_addr).await.unwrap();
    idle.write_all(
        b"GET /idle HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n",
    )
    .await
    .unwrap();
    let mut idle_buf = [0u8; 256];
    let first = tokio::time::timeout(Duration::from_secs(2), idle.read(&mut idle_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(first > 0);
    let closed = tokio::time::timeout(Duration::from_secs(3), idle.read(&mut idle_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        closed, 0,
        "idle connection should be closed by idle timeout"
    );

    // Unknown Host on port 80 gets a 404 from the edge.
    let mut unknown = TcpStream::connect(h.http_addr).await.unwrap();
    unknown
        .write_all(b"GET / HTTP/1.1\r\nHost: nope.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    unknown.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 404"));

    // A second agent with the same valid token is rejected; legit agent stays online.
    let intruder_cancel = CancellationToken::new();
    let token2 = token.clone();
    let c2 = intruder_cancel.clone();
    tokio::spawn(async move {
        let _ = support::run(&token2, c2).await;
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let statuses = h.sync(vec![d.clone()]).await;
    assert!(statuses[0].online);
    let mut client = TcpStream::connect(h.http_addr).await.unwrap();
    client
        .write_all(b"GET /still HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 128];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /still"));

    // HTTPS SNI passthrough to the TLS origin (replaying ClientHello and piping both ways).
    let d_tls = desired(&id, &hash, "app.example.com", tls_echo.0, true);
    h.sync(vec![d_tls.clone()]).await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(tls_echo.1.clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));
    let tcp = TcpStream::connect(h.https_addr).await.unwrap();
    let server_name = ServerName::try_from("app.example.com").unwrap().to_owned();
    let mut tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
        .await
        .unwrap()
        .unwrap();
    tls.write_all(b"hola tls").await.unwrap();
    let mut buf = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"hola tls");
    drop(tls);

    // Rotating token hash disconnects the current agent and the old token can't reconnect.
    let new_secret = [43u8; 32];
    let new_hash = hash_secret(&new_secret);
    let d_rotated = desired(&id, &new_hash, "app.example.com", echo, true);
    let statuses = h.sync(vec![d_rotated.clone()]).await;
    assert!(!statuses[0].online);
    tokio::time::sleep(Duration::from_millis(700)).await;
    let statuses = h.sync(vec![d_rotated.clone()]).await;
    assert!(!statuses[0].online);

    // New token connects.
    let token_new = h.token(&id, &new_secret);
    let new_cancel = CancellationToken::new();
    let nc = new_cancel.clone();
    tokio::spawn(async move {
        let _ = support::run(&token_new, nc).await;
    });
    wait_online(&h, &d_rotated).await;

    // Disabling kicks the agent and stops routing.
    let d_disabled = desired(&id, &new_hash, "app.example.com", echo, false);
    let statuses = h.sync(vec![d_disabled]).await;
    assert!(!statuses[0].online);
    let mut disabled_client = TcpStream::connect(h.http_addr).await.unwrap();
    disabled_client
        .write_all(b"GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    disabled_client.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 404"));

    agent_cancel.cancel();
    intruder_cancel.cancel();
    new_cancel.cancel();
}

#[tokio::test]
async fn silent_agent_is_replaced_by_a_new_one() {
    let h = Harness::start().await;
    let echo = spawn_echo().await;
    let id = uuid::Uuid::new_v4().to_string();
    let secret = [7u8; 32];
    let d = desired(&id, &hash_secret(&secret), "app.example.com", echo, true);
    h.sync(vec![d.clone()]).await;
    let token = h.token(&id, &secret);

    let _silent = support::connect_silent(&token).await;
    wait_online(&h, &d).await;

    let cancel = CancellationToken::new();
    let agent_cancel = cancel.clone();
    tokio::spawn(async move {
        let _ = support::run(&token, agent_cancel).await;
    });
    // The edge gives the silent agent 5 s before handing over.
    tokio::time::sleep(Duration::from_secs(7)).await;

    let mut client = TcpStream::connect(h.http_addr).await.unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n";
    client.write_all(request).await.unwrap();
    let mut buf = vec![0u8; 128];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], request);
    cancel.cancel();
}

#[tokio::test]
async fn raw_tcp_and_udp_forwarding_and_bind_error() {
    let h = Harness::start().await;
    let tcp_echo = spawn_echo().await;
    let id = uuid::Uuid::new_v4().to_string();
    let secret = [7u8; 32];
    let hash = hash_secret(&secret);
    let public_tcp = free_tcp_port();
    let d = desired_raw(&id, &hash, Protocol::Tcp, public_tcp, tcp_echo, true);
    let statuses = h.sync(vec![d.clone()]).await;
    assert!(statuses[0].bind_error.is_none(), "status: {statuses:?}");

    let token = h.token(&id, &secret);
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    let token_for_agent = token.clone();
    tokio::spawn(async move {
        let _ = support::run(&token_for_agent, c).await;
    });
    wait_online(&h, &d).await;

    // Raw TCP: connect to the public port and echo bytes through the tunnel.
    let mut client = TcpStream::connect(("127.0.0.1", public_tcp)).await.unwrap();
    client.write_all(b"raw tcp works").await.unwrap();
    let mut buf = [0u8; 13];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"raw tcp works");
    drop(client);

    // Bind conflict on a TCP public port is reported as bind_error.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let id_bad = uuid::Uuid::new_v4().to_string();
    let d_bad = desired_raw(&id_bad, &hash, Protocol::Tcp, occupied_port, tcp_echo, true);
    let statuses = h.sync(vec![d.clone(), d_bad]).await;
    let bad_status = statuses.iter().find(|s| s.id == id_bad).unwrap();
    assert!(bad_status.bind_error.is_some());
    drop(occupied);

    // UDP echo origin and raw UDP tunnel.
    let udp_origin = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_origin_addr = udp_origin.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = udp_origin.recv_from(&mut buf).await {
            let _ = udp_origin.send_to(&buf[..n], peer).await;
        }
    });
    let id_udp = uuid::Uuid::new_v4().to_string();
    let secret_udp = [8u8; 32];
    let hash_udp = hash_secret(&secret_udp);
    let public_udp = free_udp_port();
    let d_udp = desired_raw(
        &id_udp,
        &hash_udp,
        Protocol::Udp,
        public_udp,
        udp_origin_addr,
        true,
    );
    assert!(
        h.sync(vec![d.clone(), d_udp.clone()]).await[1]
            .bind_error
            .is_none()
    );
    let token_udp = h.token(&id_udp, &secret_udp);
    let cancel_udp = CancellationToken::new();
    let cu = cancel_udp.clone();
    tokio::spawn(async move {
        let _ = support::run(&token_udp, cu).await;
    });
    wait_online(&h, &d_udp).await;

    let udp_client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_client
        .send_to(b"hola udp", ("127.0.0.1", public_udp))
        .await
        .unwrap();
    let mut ubuf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp_client.recv_from(&mut ubuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ubuf[..n], b"hola udp");
    udp_client
        .send_to(b"segundo", ("127.0.0.1", public_udp))
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp_client.recv_from(&mut ubuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ubuf[..n], b"segundo");

    // Disabling the raw UDP tunnel closes its socket.
    let mut d_udp_off = d_udp.clone();
    d_udp_off.enabled = false;
    let statuses = h.sync(vec![d.clone(), d_udp_off]).await;
    assert!(statuses[1].bind_error.is_none());

    cancel.cancel();
    cancel_udp.cancel();
}

#[tokio::test]
async fn wrong_token_is_rejected_and_bad_bearer_is_401() {
    let h = Harness::start().await;
    let echo = spawn_echo().await;
    let id = uuid::Uuid::new_v4().to_string();
    let secret = [1u8; 32];
    let hash = hash_secret(&[2u8; 32]);
    let d = desired(&id, &hash, "wrong.example.com", echo, true);
    h.sync(vec![d.clone()]).await;

    let token = h.token(&id, &secret);
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        let _ = support::run(&token, c).await;
    });
    tokio::time::sleep(Duration::from_millis(800)).await;
    let statuses = h.sync(vec![d]).await;
    assert!(!statuses[0].online);

    let (status, _) = http(h.control_addr, "GET", "/v1/health", Some("wrong"), None).await;
    assert_eq!(status, 401);
    let (status, _) = http(h.control_addr, "GET", "/v1/health", None, None).await;
    assert_eq!(status, 401);
    let (status, body) = http(
        h.control_addr,
        "GET",
        "/v1/health",
        Some("test-control-secret"),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["agent_addr"], h.https_addr.to_string());
    assert_eq!(json["cert_pin"], h.cert_pin);
    cancel.cancel();
}
