pub(crate) mod api_keys;
pub(crate) mod audit;
pub(crate) mod auth;
pub(crate) mod auth_routes;
pub(crate) mod model;
pub(crate) mod oidc;
mod routes;
mod security;
#[cfg(test)]
mod routes_test;
#[cfg(test)]
mod config_reload_test;

use crate::service::Service;
use anyhow::{Context, Result};
use axum::middleware;
use orbien_core::config::{DashboardConfig, DashboardTlsConfig};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// #66: build the dashboard TLS acceptor from `[dashboard.tls]`.
/// Fail-closed: any cert/key problem is a startup error, never a
/// silent plain-HTTP fallback.
fn dashboard_tls_acceptor(cfg: &DashboardTlsConfig) -> Result<TlsAcceptor> {
    warn_if_key_file_exposed(&cfg.key_file);
    orbien_core::transport::install_ring_provider()?;
    let (certs, key) =
        orbien_core::transport::load_pem_cert_key(&cfg.cert_file, &cfg.key_file)
            .context("dashboard.tls: load certFile/keyFile")?;
    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("dashboard.tls: certFile/keyFile do not form a usable pair")?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// #66: the dashboard private key is a secret like the config file
/// itself; warn (not refuse — ACLs/mounts may legitimately differ)
/// when group/others can read it.
fn warn_if_key_file_exposed(key_file: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(key_file) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    key_file,
                    mode = format!("{mode:03o}"),
                    "dashboard.tls.keyFile is readable by group/others; restrict it to its owner (0600)"
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = key_file;
}

/// #66: axum listener that terminates TLS per accepted connection.
/// Handshake failures (including plain-HTTP probes) drop that
/// connection and keep accepting; there is no HTTP fallback.
struct TlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (tcp, peer) = match self.listener.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::debug!(error = %e, "dashboard accept failed");
                    continue;
                }
            };
            match self.acceptor.accept(tcp).await {
                Ok(tls) => return (tls, peer),
                Err(e) => {
                    tracing::debug!(%peer, error = %e, "dashboard TLS handshake failed");
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

pub async fn run(svc: Arc<Service>, cfg: DashboardConfig) -> Result<()> {
    // #66: build TLS before binding so a bad cert/key fails startup
    // instead of leaving a plain-HTTP dashboard behind.
    let tls_acceptor = if cfg.tls.enabled() {
        Some(dashboard_tls_acceptor(&cfg.tls)?)
    } else {
        None
    };
    let addr = format!("{}:{}", cfg.addr, cfg.port);
    let listener = TcpListener::bind(&addr).await?;
    if tls_acceptor.is_some() {
        tracing::info!(%addr, user = %cfg.user, "dashboard listening (https)");
    } else {
        tracing::info!(%addr, user = %cfg.user, "dashboard listening");
    }

    // Build AuthState when both WebAuthn fields are populated.
    // `cfg.webauthn_enabled()` returns true only when rp_id AND origin are
    // non-empty, so a partial config is treated as "disabled".
    let auth_state: Option<Arc<auth::AuthState>> = Some(Arc::new(if cfg.webauthn_enabled() {
        let store_path = cfg.passkey_store_path.clone();
        match auth::AuthState::new(&cfg.webauthn_rp_id, cfg.external_url()) {
            Ok(a) => {
                tracing::info!(
                    rp_id = %cfg.webauthn_rp_id,
                    origin = %cfg.external_url(),
                    "WebAuthn enabled"
                );
                // M3: opt-in passkey persistence via [dashboard] passkeyStorePath.
                if store_path.is_empty() {
                    a
                } else {
                    a.with_passkey_store(store_path)
                }
            }
            Err(e) => {
                tracing::warn!("WebAuthn init failed, using password sessions only: {e}");
                auth::AuthState::session_only()
            }
        }
    } else {
        tracing::info!("WebAuthn not configured, using password sessions + Basic Auth");
        auth::AuthState::session_only()
    }));

    // #8: break-glass switch from the environment. When on, the
    // password path works regardless of dashboard.auth.methods; every
    // use is audit-logged. Intended for IdP outages, not steady state.
    let break_glass = std::env::var("ORBIEN_BREAK_GLASS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if break_glass {
        tracing::warn!("ORBIEN_BREAK_GLASS is set: password login enabled regardless of dashboard.auth.methods");
    }
    let auth_state = auth_state.map(|a| {
        // AuthState is not Clone; rebuild the Arc around the unwrapped
        // value when we still own it (we do — nothing shared it yet).
        match Arc::try_unwrap(a) {
            Ok(inner) => Arc::new(inner.with_break_glass(break_glass)),
            Err(a) => a,
        }
    });

    // #8 slice 2: OIDC runtime, only when the method is enabled.
    // Config validation already refused enabled-but-incomplete OIDC;
    // a failure to build the HTTP client here is likewise a startup
    // error, never a silent password-only fallback. Discovery itself
    // is lazy (first login), so an IdP outage does not block startup.
    let auth_state = if cfg.oidc_enabled() {
        let redirect_url = cfg
            .oidc_redirect_url()
            .expect("validated: oidc enabled implies a redirect URL");
        let oidc = oidc::OidcState::new(cfg.auth.oidc.clone(), redirect_url)
            .map_err(|e| anyhow::anyhow!("OIDC init failed: {e}"))?;
        tracing::info!(
            issuer = %cfg.auth.oidc.issuer,
            "OIDC dashboard login enabled"
        );
        if cfg.auth.oidc.allow_private_issuer {
            tracing::warn!(
                "dashboard.auth.oidc.allowPrivateIssuer is on: the IdP may be plain HTTP on a private address; only use this for a self-hosted IdP on a trusted LAN"
            );
        }
        auth_state.map(|a| match Arc::try_unwrap(a) {
            Ok(inner) => Arc::new(inner.with_oidc(Arc::new(oidc))),
            Err(a) => a,
        })
    } else {
        auth_state
    };

    // #3: parse once at startup (`validate()` already rejected bad entries)
    // so the middleware never parses per request.
    let trusted_proxies = parse_trusted_proxies(&cfg.trusted_proxies);

    let state = Arc::new(DashState {
        svc,
        cfg,
        auth: auth_state,
        trusted_proxies,
    });

    let app = routes::router(state.clone())
        .layer(middleware::from_fn_with_state(state, auth::auth_middleware))
        .layer(middleware::from_fn(security::security_headers))
        .into_make_service_with_connect_info::<std::net::SocketAddr>();

    match tls_acceptor {
        // tap_io: axum's ConnectInfo<SocketAddr> is only implemented for
        // TcpListener and TapIo<L>, not for arbitrary Listener impls.
        Some(acceptor) => {
            use axum::serve::ListenerExt;
            axum::serve(TlsListener { listener, acceptor }.tap_io(|_| {}), app).await?
        }
        None => axum::serve(listener, app).await?,
    }
    Ok(())
}

#[derive(Clone)]
pub struct DashState {
    pub svc: Arc<Service>,
    pub cfg: DashboardConfig,
    /// Present when WebAuthn is configured; `None` → Basic Auth only.
    pub auth: Option<Arc<auth::AuthState>>,
    /// #3: parsed `dashboard.trustedProxies` (IPs/CIDRs). Empty means direct
    /// mode — forwarding headers are never trusted.
    pub trusted_proxies: Vec<orbien_core::net::Cidr>,
}

/// #3: parse the configured trusted proxies. Unparsable entries are skipped
/// with a warning — `validate()` already refuses them at startup, so this
/// only fires for states built without validation (tests).
fn parse_trusted_proxies(entries: &[String]) -> Vec<orbien_core::net::Cidr> {
    entries
        .iter()
        .filter_map(|e| match orbien_core::net::Cidr::parse(e) {
            Ok(c) => Some(c),
            Err(err) => {
                tracing::warn!(entry = %e, "ignoring unparsable dashboard.trustedProxies entry: {err}");
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pem(label: &str, der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    /// Write a fresh self-signed cert/key pair to a temp dir.
    fn fixture() -> (std::path::PathBuf, DashboardTlsConfig) {
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "orbien-dash-tls-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let gen = orbien_core::transport::generate_self_signed_cert("localhost").unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, pem("CERTIFICATE", gen.certs[0].as_ref())).unwrap();
        std::fs::write(
            &key_path,
            pem("PRIVATE KEY", gen.key.secret_pkcs8_der()),
        )
        .unwrap();
        let cfg = DashboardTlsConfig {
            cert_file: cert_path.to_string_lossy().into_owned(),
            key_file: key_path.to_string_lossy().into_owned(),
        };
        (dir, cfg)
    }

    #[test]
    fn acceptor_rejects_missing_key_file() {
        let (_dir, mut cfg) = fixture();
        cfg.key_file = "/nonexistent/orbien-test-key.pem".into();
        let err = dashboard_tls_acceptor(&cfg).err().expect("must fail");
        assert!(format!("{err:#}").contains("dashboard.tls"), "{err:#}");
    }

    #[test]
    fn acceptor_rejects_mismatched_pair() {
        let (_dir, mut cfg) = fixture();
        // A second, unrelated key must not pair with the first cert.
        let gen = orbien_core::transport::generate_self_signed_cert("localhost").unwrap();
        let dir = std::env::temp_dir().join(format!(
            "orbien-dash-tls-test-other-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("key.pem");
        std::fs::write(
            &key_path,
            pem("PRIVATE KEY", gen.key.secret_pkcs8_der()),
        )
        .unwrap();
        cfg.key_file = key_path.to_string_lossy().into_owned();
        assert!(dashboard_tls_acceptor(&cfg).is_err());
    }

    #[tokio::test]
    async fn https_serves_and_plain_http_fails() {
        let (_dir, cfg) = fixture();
        let acceptor = dashboard_tls_acceptor(&cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        let server = tokio::spawn(async move {
            use axum::serve::ListenerExt;
            axum::serve(TlsListener { listener, acceptor }.tap_io(|_| {}), app).await
        });

        // HTTPS request succeeds.
        let mut client_cfg =
            (*orbien_core::transport::new_client_tls_config("", "", "").unwrap()).clone();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        tls.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200"), "{resp}");
        assert!(resp.ends_with("ok"), "{resp}");

        // Plain HTTP to the TLS port gets no HTTP response.
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tcp.read(&mut buf),
        )
        .await
        .expect("plain HTTP probe must not hang");
        match read {
            Ok(0) | Err(_) => {}
            Ok(n) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                assert!(!text.contains("HTTP/"), "plain HTTP answered: {text}");
            }
        }

        server.abort();
    }
}
