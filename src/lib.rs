pub mod agent_server;
pub mod api;
pub mod config;
pub mod raw;
pub mod router;
pub mod state;
pub mod tls_peek;

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

pub use config::Config;
pub use state::{AppState, Protocol, TunnelDesired, TunnelStatus};

pub async fn run(config: Config, cancel: CancellationToken) -> anyhow::Result<()> {
    let certs = load_certs(&config.cert_path)?;
    let key = load_key(&config.key_path)?;
    let cert_pin = hex::encode(Sha256::digest(certs[0].as_ref()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls_config.alpn_protocols = vec![nexo_proto::AGENT_ALPN.to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    let state = Arc::new(AppState::new(config, cert_pin));

    let control_listener = TcpListener::bind(state.config.listen_control).await?;
    let app = api::router(state.clone());
    let control_cancel = cancel.clone();
    let control_task = tokio::spawn(async move {
        let result = axum::serve(control_listener, app)
            .with_graceful_shutdown(async move { control_cancel.cancelled().await })
            .await;
        if let Err(e) = result {
            tracing::error!(error = %e, "control server failed");
        }
    });

    let https_listener = TcpListener::bind(state.config.listen_https).await?;
    let http_listener = TcpListener::bind(state.config.listen_http).await?;
    tracing::info!(
        https = %state.config.listen_https,
        http = %state.config.listen_http,
        control = %state.config.listen_control,
        "nexo-edge running"
    );

    let https_task = tokio::spawn(router::run_https_listener(
        https_listener,
        state.clone(),
        acceptor,
        cancel.child_token(),
    ));
    let http_task = tokio::spawn(router::run_http_listener(
        http_listener,
        state.clone(),
        cancel.child_token(),
    ));

    cancel.cancelled().await;
    state.cancel.cancel();
    let _ = tokio::join!(https_task, http_task);
    control_task.abort();
    Ok(())
}

fn load_certs(path: &std::path::Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let data = std::fs::read(path)?;
    let certs = rustls_pemfile::certs(&mut data.as_slice()).collect::<Result<Vec<_>, _>>()?;
    anyhow::ensure!(
        !certs.is_empty(),
        "no certificates found in {}",
        path.display()
    );
    Ok(certs)
}

fn load_key(path: &std::path::Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let data = std::fs::read(path)?;
    let key = rustls_pemfile::private_key(&mut data.as_slice())?;
    key.ok_or_else(|| anyhow::anyhow!("no private key found in {}", path.display()))
}
