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
use anyhow::Result;
use axum::middleware;
use orbien_core::config::DashboardConfig;
use std::sync::Arc;
use tokio::net::TcpListener;

pub async fn run(svc: Arc<Service>, cfg: DashboardConfig) -> Result<()> {
    let addr = format!("{}:{}", cfg.addr, cfg.port);
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!(%addr, user = %cfg.user, "dashboard listening");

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

    axum::serve(listener, app).await?;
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
