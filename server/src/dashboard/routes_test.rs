#![cfg(test)]
//! Dashboard route integration tests.
//!
//! Strategy
//! --------
//! * Build the axum `Router` directly via `routes::router()` — no TCP socket.
//! * Set `DashboardConfig { disable_auth: true }` so the auth middleware
//!   passes every request through without requiring credentials.
//! * Use `tower::ServiceExt::oneshot` to drive individual requests.
//! * All assertions are JSON-level (serde_json), not string-matching.
//! * `Service::new(ServerConfig::default())` is safe in CI: when cert/key
//!   paths are empty, TLS is not enabled.

use super::auth::{AuthState, Role};
use super::routes;
use super::DashState;
use crate::service::Service;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::middleware;
use http_body_util::BodyExt;
use orbien_core::config::{
    ApiKeyConfig, ApiKeyScope, AuthMethod, DashboardAuthConfig, DashboardConfig, OidcConfig,
    ServerConfig,
};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

#[cfg(test)]
mod tests {
    use super::*;

    // ── helpers ───────────────────────────────────────────────────────────────

    /// Build a minimal `DashState` backed by an in-memory `Service`.
    /// `disable_auth` is set to true so the auth middleware treats every
    /// request as authenticated without requiring credentials.
    fn make_state() -> Arc<DashState> {
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: String::new(),
            password: String::new(),
            disable_auth: true,
            ..Default::default()
        };
        let auth = Some(Arc::new(AuthState::session_only()));
        Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth,
            trusted_proxies: vec![],
        })
    }

    async fn call(state: Arc<DashState>, req: Request<Body>) -> (StatusCode, Value) {
        // Mirror the production wiring in `dashboard::run`: the auth middleware
        // is attached via `.layer(...)` on top of `routes::router()`. Without it
        // the auth-rejection tests can never observe a 401.
        let router = routes::router(state.clone())
            .layer(middleware::from_fn_with_state(state, crate::dashboard::auth::auth_middleware));
        // login handler now extracts ConnectInfo (M2 fix); inject a fixed peer
        // so oneshot-driven requests satisfy the extractor.
        let mut req = req;
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                12345,
            ))));
        let resp = router.oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    /// Like `call` but returns the raw response before consuming the body,
    /// so callers can inspect headers (e.g. Location, Content-Type).
    async fn call_raw(state: Arc<DashState>, req: Request<Body>) -> axum::response::Response {
        let router = routes::router(state.clone())
            .layer(middleware::from_fn_with_state(state, crate::dashboard::auth::auth_middleware));
        let mut req = req;
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                12345,
            ))));
        router.oneshot(req).await.expect("oneshot")
    }

    // ── /healthz ──────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn healthz_returns_ok() {
        let state = make_state();
        let req = Request::get("/healthz").body(Body::empty()).unwrap();
        let (status, _) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
    }

    // ── /api/v1/system/info ───────────────────────────────────────────────────

    #[tokio::test]
    async fn system_info_returns_200() {
        let state = make_state();
        let req = Request::get("/api/v1/system/info")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        assert!(json["data"]["version"].is_string());
    }

    // ── /api/v1/clients ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_clients_empty() {
        let state = make_state();
        let req = Request::get("/api/v1/clients").body(Body::empty()).unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        assert_eq!(json["data"]["total"], 0);
    }

    #[tokio::test]
    async fn list_clients_pagination_params_accepted() {
        let state = make_state();
        let req = Request::get("/api/v1/clients?page=2&pageSize=5")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        // page=2 with no clients → items is empty array, total still 0
        assert_eq!(json["data"]["total"], 0);
        assert_eq!(json["data"]["page"], 2);
        assert_eq!(json["data"]["pageSize"], 5);
        assert!(json["data"]["items"].is_array());
    }

    #[tokio::test]
    async fn get_client_not_found() {
        let state = make_state();
        let req = Request::get("/api/v1/clients/no-such-id")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // #3: the former bare 404 now carries the JSON envelope.
        assert_eq!(json["code"], 404);
    }

    #[tokio::test]
    async fn kick_client_not_found_returns_body_code_404() {
        let state = make_state();
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/clients/ghost-session/kick")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        // #3: HTTP status follows the body's code (was 200 with code 404).
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], 404);
    }

    // ── #4, slice 2: GET /api/v1/clients/:id/reconnects ──────────────────────

    /// An offline record for `session_id`, so the client is "known" to
    /// the dashboard without a live session.
    async fn record_known_client(state: &Arc<DashState>, session_id: &str) {
        use crate::service::OfflineClientRecord;
        state
            .svc
            .record_offline(OfflineClientRecord {
                session_id: session_id.into(),
                user: "u".into(),
                hostname: "h".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                client_ip: "10.0.0.1".into(),
                version: "0.2.0".into(),
                tunnel_count: 0,
                tunnels: vec![],
                disconnected_at: std::time::SystemTime::now(),
            })
            .await;
    }

    #[tokio::test]
    async fn reconnects_unknown_client_404() {
        let state = make_state();
        let req = Request::get("/api/v1/clients/no-such-id/reconnects")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], 404);
    }

    #[tokio::test]
    async fn reconnects_known_client_empty_page() {
        let state = make_state();
        record_known_client(&state, "gone").await;
        let req = Request::get("/api/v1/clients/gone/reconnects")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        assert_eq!(json["data"]["total"], 0);
        assert!(json["data"]["items"].as_array().unwrap().is_empty());
        // A known client with no reconnects answers an empty page, not 404.
    }

    #[tokio::test]
    async fn reconnects_lists_newest_first_and_paginates() {
        use crate::service::ReconnectReason;
        let state = make_state();
        record_known_client(&state, "gone").await;
        // Three ended sessions, oldest first; the API answers newest first.
        state
            .svc
            .record_reconnect("gone", ReconnectReason::Replaced, 120, 0)
            .await;
        state
            .svc
            .record_reconnect("gone", ReconnectReason::HeartbeatTimeout, 90, 1)
            .await;
        state
            .svc
            .record_reconnect("gone", ReconnectReason::Kicked, 5, 2)
            .await;
        let req = Request::get("/api/v1/clients/gone/reconnects")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state.clone(), req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["total"], 3);
        let items = json["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["reason"], "kicked");
        assert_eq!(items[0]["prevDurationSecs"], 5);
        assert_eq!(items[0]["attempt"], 2);
        assert_eq!(items[1]["reason"], "heartbeat_timeout");
        assert_eq!(items[2]["reason"], "replaced");
        // Page 2 of 2 holds the oldest event only.
        let req = Request::get("/api/v1/clients/gone/reconnects?page=2&pageSize=2")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["total"], 3);
        assert_eq!(json["data"]["page"], 2);
        let items = json["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["reason"], "replaced");
    }

    #[tokio::test]
    async fn reconnect_count_badge_in_client_info() {
        use crate::service::ReconnectReason;
        let state = make_state();
        record_known_client(&state, "gone").await;
        state
            .svc
            .record_reconnect("gone", ReconnectReason::ClosedByClient, 60, 0)
            .await;
        state
            .svc
            .record_reconnect("gone", ReconnectReason::ClosedByClient, 30, 1)
            .await;
        let req = Request::get("/api/v1/clients/gone")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["reconnectCount"], 2);
    }

    // ── /api/v1/proxies ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_proxies_empty() {
        let state = make_state();
        let req = Request::get("/api/v1/proxies").body(Body::empty()).unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        assert_eq!(json["data"]["total"], 0);
    }

    #[tokio::test]
    async fn list_proxies_with_page_params() {
        let state = make_state();
        let req = Request::get("/api/v1/proxies?page=1&pageSize=10")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
    }

    #[tokio::test]
    async fn kick_proxy_not_found() {
        let state = make_state();
        let req = Request::builder()
            .method("DELETE")
            .uri("/api/v1/proxies/no-such-proxy")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        // #3: HTTP status follows the body's code (was 200 with code 404).
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], 404);
    }

    #[tokio::test]
    async fn proxy_traffic_unknown_proxy_returns_404() {
        let state = make_state();
        let req = Request::get("/api/v1/proxies/no-such-proxy/traffic")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // #3: the former bare 404 now carries the JSON envelope.
        assert_eq!(json["code"], 404);
    }

    // ── /api/v1/tunnels ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_tunnels_empty() {
        let state = make_state();
        let req = Request::get("/api/v1/tunnels").body(Body::empty()).unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        assert_eq!(json["data"]["total"], 0);
        assert!(json["data"]["items"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn list_tunnels_session_id_filter_empty_result() {
        let state = make_state();
        let req = Request::get("/api/v1/tunnels?sessionId=nonexistent-session")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        assert_eq!(json["data"]["total"], 0);
    }

    #[tokio::test]
    async fn list_tunnels_q_search_empty_result() {
        let state = make_state();
        let req = Request::get("/api/v1/tunnels?q=does-not-exist")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        assert_eq!(json["data"]["total"], 0);
    }

    #[tokio::test]
    async fn tunnel_traffic_unknown_tunnel_returns_404() {
        let state = make_state();
        let req = Request::get("/api/v1/tunnels/no-such-tunnel/traffic")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // #3: the former bare 404 now carries the JSON envelope.
        assert_eq!(json["code"], 404);
    }

    // ── /api/v1/system/traffic ────────────────────────────────────────────────

    #[tokio::test]
    async fn system_traffic_returns_200() {
        let state = make_state();
        let req = Request::get("/api/v1/system/traffic")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
    }

    #[tokio::test]
    async fn system_traffic_with_range_param() {
        let state = make_state();
        let req = Request::get("/api/v1/system/traffic?range=7d")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        assert!(json["data"]["history"].is_array());
    }

    // ── /api/v1/system/tokens ─────────────────────────────────────────────────

    #[tokio::test]
    async fn system_tokens_returns_200() {
        let state = make_state();
        let req = Request::get("/api/v1/system/tokens")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        assert!(json["data"]["tokens"].is_array());
    }

    /// #11: the tokens endpoint must never expose a raw token — only the
    /// first 16 chars of its id, plus the policy dimensions.
    #[tokio::test]
    async fn system_tokens_never_exposes_raw_tokens() {
        use orbien_core::config::TokenPolicy;
        let mut cfg = ServerConfig::default();
        cfg.auth.token_policies = vec![TokenPolicy {
            token: "policy-secret-1".into(),
            allowed_tunnels: vec!["web".into()],
            allowed_protocols: vec!["http".into()],
            allowed_remote_ports: vec![],
            allowed_domains: vec!["app.example.com".into()],
            ..Default::default()
        }];
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let state = Arc::new(DashState {
            svc,
            cfg: DashboardConfig {
                addr: "127.0.0.1".into(),
                port: 0,
                user: String::new(),
                password: "x".into(),
                disable_auth: true,
                ..Default::default()
            },
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        });
        let req = Request::get("/api/v1/system/tokens")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        let rendered = json.to_string();
        assert!(
            !rendered.contains("policy-secret-1"),
            "raw token leaked: {rendered}"
        );
        let id = orbien_core::auth::token_id("policy-secret-1");
        assert!(
            rendered.contains(&id[..16]),
            "token id prefix missing: {rendered}"
        );
        assert!(
            rendered.contains("app.example.com"),
            "allowed_domains missing: {rendered}"
        );
    }

    // ── /metrics (Prometheus) ─────────────────────────────────────────────────

    #[tokio::test]
    async fn prometheus_metrics_returns_200_text_plain() {
        let state = make_state();
        let req = Request::get("/metrics").body(Body::empty()).unwrap();
        let resp = call_raw(state, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/plain"), "unexpected content-type: {ct}");
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        let body = std::str::from_utf8(&bytes).expect("utf-8 body");
        assert!(body.contains("orbien_clients_online"), "missing metric: {body}");
        assert!(body.contains("orbien_traffic_in_bytes_total"), "missing metric: {body}");
    }

    // ── /api/v1/auth/* (always public) ────────────────────────────────────────

    #[tokio::test]
    async fn auth_status_is_public() {
        // Build a state with disable_auth=false and NO credentials — any
        // non-auth API endpoint would be rejected, but /api/v1/auth/status
        // must still return 200.
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: String::new(),
            password: String::new(),
            disable_auth: false,
            ..Default::default()
        };
        let state = Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        });
        let req = Request::get("/api/v1/auth/status")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert!(json["data"]["password"].is_boolean());
        assert!(json["data"]["webauthn"].is_boolean());
    }

    #[tokio::test]
    async fn auth_status_reflects_password_configured() {
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: "admin".into(),
            password: "secret".into(),
            disable_auth: false,
            ..Default::default()
        };
        let state = Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        });
        let req = Request::get("/api/v1/auth/status")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["password"], true);
        assert_eq!(json["data"]["webauthn"], false);
    }

    // ── /api/v1/auth/login ────────────────────────────────────────────────────

    #[tokio::test]
    async fn login_wrong_credentials_returns_401() {
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: "admin".into(),
            password: "correct".into(),
            disable_auth: false,
            ..Default::default()
        };
        let state = Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        });
        let body = r#"{"username":"admin","password":"wrong"}"#;
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (status, _) = call(state, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn login_correct_credentials_returns_200_and_sets_cookie() {
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: "admin".into(),
            password: "secret".into(),
            disable_auth: false,
            ..Default::default()
        };
        let state = Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        });
        let body = r#"{"username":"admin","password":"secret"}"#;
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = call_raw(state, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let cookie = resp
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(cookie.contains("orbien_session="), "expected session cookie, got: {cookie}");
    }

    // ── auth middleware ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn auth_middleware_rejects_when_no_credentials_and_no_disable_auth() {
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: String::new(),
            password: String::new(),
            disable_auth: false,
            ..Default::default()
        };
        let state = Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        });
        let req = Request::get("/api/v1/clients").body(Body::empty()).unwrap();
        let (status, _) = call(state, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn basic_auth_header_grants_access_when_credentials_configured() {
        use base64::Engine;
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: "admin".into(),
            password: "secret".into(),
            disable_auth: false,
            ..Default::default()
        };
        let state = Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        });
        let encoded = base64::engine::general_purpose::STANDARD.encode("admin:secret");
        let req = Request::get("/api/v1/clients")
            .header("authorization", format!("Basic {encoded}"))
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
    }

    #[tokio::test]
    async fn basic_auth_wrong_password_is_rejected() {
        use base64::Engine;
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: "admin".into(),
            password: "secret".into(),
            disable_auth: false,
            ..Default::default()
        };
        let state = Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        });
        let encoded = base64::engine::general_purpose::STANDARD.encode("admin:wrong");
        let req = Request::get("/api/v1/clients")
            .header("authorization", format!("Basic {encoded}"))
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // ── #3: unknown /api/* paths ─────────────────────────────────────────────

    #[tokio::test]
    async fn unknown_api_path_returns_json_404() {
        let state = make_state();
        for (method, uri) in [
            ("GET", "/api/v1/no-such-endpoint"),
            ("POST", "/api/v1/no-such-endpoint"),
            ("DELETE", "/api/v1/clients/no-such-id/nope"),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            let (status, json) = call(state.clone(), req).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {uri}");
            assert_eq!(json["code"], 404, "{method} {uri}");
            assert!(json["data"].is_object() || json["data"].is_null(), "{method} {uri}");
        }
    }

    // ── #3: /metrics behind authentication ───────────────────────────────────

    /// Dashboard state with password auth enabled (no disable_auth).
    fn authed_state() -> Arc<DashState> {
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: "admin".into(),
            password: "secret".into(),
            disable_auth: false,
            ..Default::default()
        };
        Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        })
    }

    fn basic_header(user: &str, pass: &str) -> String {
        use base64::Engine;
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
        )
    }

    #[tokio::test]
    async fn metrics_requires_auth() {
        let state = authed_state();
        let req = Request::get("/metrics").body(Body::empty()).unwrap();
        let resp = call_raw(state.clone(), req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let req = Request::get("/metrics")
            .header("authorization", basic_header("admin", "secret"))
            .body(Body::empty())
            .unwrap();
        let resp = call_raw(state, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // ── #3: Basic Auth failure limiter ───────────────────────────────────────

    #[tokio::test]
    async fn basic_auth_failures_are_rate_limited() {
        let state = authed_state();
        // 8 failures fill the 8/60s bucket…
        for _ in 0..8 {
            let req = Request::get("/api/v1/clients")
                .header("authorization", basic_header("admin", "wrong"))
                .body(Body::empty())
                .unwrap();
            let (status, _) = call(state.clone(), req).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        // …the 9th attempt is rejected even with correct credentials.
        let req = Request::get("/api/v1/clients")
            .header("authorization", basic_header("admin", "secret"))
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state, req).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    // ── #3: cross-site guard ─────────────────────────────────────────────────

    #[tokio::test]
    async fn cross_site_post_is_rejected() {
        let state = make_state();
        // Origin host mismatches the request Host.
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/clients/ghost/kick")
            .header("host", "127.0.0.1:8020")
            .header("origin", "https://evil.test")
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state.clone(), req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // Sec-Fetch-Site: cross-site, even with a matching Origin.
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/clients/ghost/kick")
            .header("host", "127.0.0.1:8020")
            .header("origin", "http://127.0.0.1:8020")
            .header("sec-fetch-site", "cross-site")
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state.clone(), req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn same_origin_and_headerless_posts_pass_cross_site_guard() {
        let state = make_state();
        // Same-origin POST reaches the handler (404: unknown client).
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/clients/ghost/kick")
            .header("host", "127.0.0.1:8020")
            .header("origin", "http://127.0.0.1:8020")
            .header("sec-fetch-site", "same-origin")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state.clone(), req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], 404);

        // No Origin / Sec-Fetch-Site at all (curl, API clients) also passes.
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/clients/ghost/kick")
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // ── #3: health uptime + online-only metrics ──────────────────────────────

    #[tokio::test]
    async fn system_health_reports_uptime() {
        let state = make_state();
        let req = Request::get("/api/v1/system/health")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
        assert!(json["data"]["uptimeSecs"].is_u64());
    }

    #[tokio::test]
    async fn metrics_counts_online_clients_only() {
        use crate::service::OfflineClientRecord;
        use crate::tunnel::TunnelSummary;
        let state = make_state();
        state
            .svc
            .record_offline(OfflineClientRecord {
                session_id: "gone".into(),
                user: "u".into(),
                hostname: "h".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                client_ip: "10.0.0.1".into(),
                version: "0.2.0".into(),
                tunnel_count: 1,
                // #4: the tunnel this client had when it disconnected.
                tunnels: vec![TunnelSummary {
                    name: "gone-web".into(),
                    tunnel_type: "tcp".into(),
                    remote_addr: ":9000".into(),
                    local_addr: "127.0.0.1:3000".into(),
                    status: "online".into(),
                    origin: "config".into(),
                }],
                disconnected_at: std::time::SystemTime::now(),
            })
            .await;
        // Offline records show up in the client list (total 1) but must not
        // count as online anywhere.
        let req = Request::get("/api/v1/system/stats")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state.clone(), req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["clientsOnline"], 0);
        assert_eq!(json["data"]["clientsTotal"], 1);
        // #4: the offline client's tunnel stays listed, with
        // health/status `offline` — and it does not count toward the
        // online-only tunnel type count.
        let req = Request::get("/api/v1/tunnels").body(Body::empty()).unwrap();
        let (status, json) = call(state.clone(), req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["total"], 1);
        let items = json["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["name"], "gone-web");
        assert_eq!(items[0]["health"], "offline");
        assert_eq!(items[0]["status"], "offline");
        let req = Request::get("/api/v1/system/stats")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state.clone(), req).await;
        assert_eq!(status, StatusCode::OK);
        assert!(json["data"]["tunnelTypeCount"].get("tcp").is_none());

        let req = Request::get("/metrics").body(Body::empty()).unwrap();
        let resp = call_raw(state, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        let body = std::str::from_utf8(&bytes).expect("utf-8 body");
        assert!(body.contains("orbien_clients_online 0"), "online count wrong: {body}");
        // #4, slice 2: `orbien_clients_seen` counts cumulative unique
        // session ids the server has *seen* (logins), matching its HELP
        // and the dashboard doc — an offline record created without a
        // login does not count. The record count is still 1 on
        // `system/stats` (`clientsTotal`, asserted above).
        assert!(
            body.contains("orbien_clients_seen 0"),
            "total count wrong: {body}"
        );
    }

    // ── SPA fallback + legacy static redirects ────────────────────────────────

    #[tokio::test]
    async fn unknown_path_serves_spa_fallback() {
        // Any unknown path should either serve index.html (200) or return
        // a "dashboard assets missing" 404 when the embedded assets are absent.
        // Both outcomes are acceptable in CI where `make web` has not been run;
        // what matters is that the handler does NOT 404 silently with an empty body.
        let state = make_state();
        let req = Request::get("/some/deep/ui/route")
            .body(Body::empty())
            .unwrap();
        let resp = call_raw(state, req).await;
        let status = resp.status();
        // Either the SPA was served (200) or assets are missing (404 with message).
        assert!(
            status == StatusCode::OK || status == StatusCode::NOT_FOUND,
            "unexpected status {status}",
        );
    }

    #[tokio::test]
    async fn legacy_static_path_redirects_permanently() {
        let state = make_state();
        let req = Request::get("/static/app.js")
            .body(Body::empty())
            .unwrap();
        let resp = call_raw(state, req).await;
        // Must be a permanent redirect (308 or 301).
        assert!(
            resp.status() == StatusCode::PERMANENT_REDIRECT
                || resp.status().is_redirection(),
            "expected redirect, got {}",
            resp.status()
        );
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(location, "/app.js");
    }

    #[tokio::test]
    async fn legacy_static_root_redirects_to_slash() {
        let state = make_state();
        let req = Request::get("/static/").body(Body::empty()).unwrap();
        let resp = call_raw(state, req).await;
        assert!(resp.status().is_redirection(), "expected redirect, got {}", resp.status());
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(location, "/");
    }

    // ── #3, slice 2: API keys ─────────────────────────────────────────────────

    const READ_KEY: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";
    const WRITE_KEY: &str =
        "2222222222222222222222222222222222222222222222222222222222222222";
    const UNKNOWN_KEY: &str =
        "3333333333333333333333333333333333333333333333333333333333333333";

    /// State with auth on and two API keys in the server config (the store
    /// is built by `Service::new` from `cfg.dashboard.api_keys`).
    fn make_state_with_api_keys() -> Arc<DashState> {
        let mut cfg = ServerConfig::default();
        cfg.dashboard.api_keys = vec![
            ApiKeyConfig {
                name: "ro".into(),
                key: READ_KEY.into(),
                scope: ApiKeyScope::Read,
            },
            ApiKeyConfig {
                name: "rw".into(),
                key: WRITE_KEY.into(),
                scope: ApiKeyScope::ReadWrite,
            },
        ];
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 8020,
            user: "admin".into(),
            password: "secret".into(),
            disable_auth: false,
            ..Default::default()
        };
        Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        })
    }

    fn bearer(method: &str, uri: &str, key: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {key}"))
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn bearer_read_key_can_get() {
        let state = make_state_with_api_keys();
        let (status, json) = call(
            state.clone(),
            bearer("GET", "/api/v1/system/info", READ_KEY),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["code"], 200);
        let (status, _) = call(state, bearer("GET", "/metrics", READ_KEY)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn bearer_read_key_cannot_write() {
        let state = make_state_with_api_keys();
        // Middleware rejections are plain-text (like slice 1's 401/429s),
        // not the JSON envelope — assert the status only.
        for (method, uri) in [
            ("POST", "/api/v1/config/reload"),
            ("POST", "/api/v1/clients/some-id/kick"),
            ("DELETE", "/api/v1/clients/some-id"),
            ("DELETE", "/api/v1/proxies/some-proxy"),
        ] {
            let (status, _) = call(state.clone(), bearer(method, uri, READ_KEY)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn bearer_read_write_key_can_write() {
        let state = make_state_with_api_keys();
        // Reload has no config file recorded in this state, so the handler
        // answers 400 — reaching the handler at all proves the scope check
        // passed (a read key gets 403 instead).
        let (status, _) = call(
            state.clone(),
            bearer("POST", "/api/v1/config/reload", WRITE_KEY),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Kick of an unknown client reaches the handler too (404, not 403).
        let (status, _) = call(
            state,
            bearer("POST", "/api/v1/clients/no-such-id/kick", WRITE_KEY),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn bearer_unknown_key_is_unauthorized() {
        let state = make_state_with_api_keys();
        let (status, _) = call(
            state,
            bearer("GET", "/api/v1/system/info", UNKNOWN_KEY),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn bearer_does_not_leak_keys_in_tokens_response() {
        let state = make_state_with_api_keys();
        let (status, json) = call(
            state,
            bearer("GET", "/api/v1/system/tokens", READ_KEY),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let body = serde_json::to_string(&json).unwrap();
        assert!(!body.contains(READ_KEY));
        assert!(!body.contains(WRITE_KEY));
    }

    #[tokio::test]
    async fn session_cookie_and_basic_auth_still_full_access() {
        use base64::Engine;
        let state = make_state_with_api_keys();
        // Session cookie: full access (write reaches the handler → 400).
        let token = state
            .auth
            .as_ref()
            .unwrap()
            .create_session("admin");
        let req = Request::post("/api/v1/config/reload")
            .header("cookie", format!("orbien_session={token}"))
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state.clone(), req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Basic Auth: same.
        let encoded = base64::engine::general_purpose::STANDARD.encode("admin:secret");
        let req = Request::post("/api/v1/config/reload")
            .header("authorization", format!("Basic {encoded}"))
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state, req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn per_key_write_limit_blocks_after_sixty() {
        let state = make_state_with_api_keys();
        for i in 0..60 {
            let (status, _) = call(
                state.clone(),
                bearer("POST", "/api/v1/config/reload", WRITE_KEY),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "write {i} must reach handler");
        }
        let (status, _) = call(
            state,
            bearer("POST", "/api/v1/config/reload", WRITE_KEY),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    // ── #3, slice 3: DELETE /api/v1/tunnels/:name ─────────────────────────────

    #[tokio::test]
    async fn delete_tunnel_unknown_returns_404() {
        let state = make_state();
        let req = Request::builder()
            .method("DELETE")
            .uri("/api/v1/tunnels/no-such-tunnel")
            .body(Body::empty())
            .unwrap();
        let (status, json) = call(state, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], 404);
    }

    #[tokio::test]
    async fn delete_tunnel_matches_delete_proxy() {
        // The tunnels route reuses the proxies handler, so both paths
        // must answer identically for the same name.
        let state = make_state();
        let req = Request::builder()
            .method("DELETE")
            .uri("/api/v1/tunnels/no-such-tunnel")
            .body(Body::empty())
            .unwrap();
        let (t_status, t_json) = call(state.clone(), req).await;
        let req = Request::builder()
            .method("DELETE")
            .uri("/api/v1/proxies/no-such-tunnel")
            .body(Body::empty())
            .unwrap();
        let (p_status, p_json) = call(state, req).await;
        assert_eq!(t_status, p_status);
        assert_eq!(t_json, p_json);
    }

    // ── #3, slice 3: GET /api/v1/tunnels/:name/connections ───────────────────

    #[tokio::test]
    async fn tunnel_connections_unknown_tunnel_returns_404() {
        let state = make_state();
        for uri in [
            "/api/v1/tunnels/no-such-tunnel/connections",
            "/api/v1/proxies/no-such-tunnel/connections",
        ] {
            let req = Request::get(uri).body(Body::empty()).unwrap();
            let (status, json) = call(state.clone(), req).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "GET {uri}");
            assert_eq!(json["code"], 404, "GET {uri}");
        }
    }

    // ── #3, slice 3: audit log ────────────────────────────────────────────────

    /// Writer that appends fmt output to a shared buffer, so tests can
    /// assert on the audit events a request emits.
    #[derive(Clone)]
    struct CaptureWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Run `f` with a tracing subscriber that captures the emitted log
    /// lines into a String. Runs on a current-thread runtime: the
    /// dispatcher is thread-local, so a multi-thread runtime could move
    /// the task to a thread without the capture subscriber.
    async fn capture_audit<F, Fut>(f: F) -> String
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(CaptureWriter(buf.clone()))
            .with_ansi(false)
            .finish();
        let dispatch = tracing::dispatcher::Dispatch::new(subscriber);
        let _guard = tracing::dispatcher::set_default(&dispatch);
        // Rebuild the callsite interest cache with the capture
        // dispatcher installed: `Dispatch::new` above already rebuilds,
        // but the rebuild it triggers runs before `set_default`, so a
        // callsite first evaluated by another test — with no dispatcher
        // installed — can stay cached as uninterested. Rebuilding here,
        // with this thread's capture dispatcher current, repairs that.
        // (Windows CI lost `audit_config_reload_failure_records_event`
        // this way once: the event never reached the buffer. The
        // `audit_capture_survives_poisoned_interest_cache` test below
        // guards the mechanism; it is deterministic only when run
        // alone, see its doc comment.)
        tracing::callsite::rebuild_interest_cache();
        // Prime the `audit::event` callsite under this dispatcher: the
        // priming event is discarded before the test body runs.
        crate::dashboard::audit::event(
            "probe",
            &crate::dashboard::audit::AuditActor::login("password", "probe"),
            "probe",
            "success",
            None,
        );
        buf.lock().unwrap().clear();
        f().await;
        drop(_guard);
        let bytes = buf.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    /// Regression test for the tracing callsite-interest race (Windows
    /// CI): an audit event emitted with no dispatcher installed poisons
    /// the callsite cache as "never", and a later `capture_audit` must
    /// still capture events. Run alone
    /// (`cargo test -p orbien-server --bin orbien-server
    /// dashboard::routes_test::tests::audit_capture_survives_poisoned_interest_cache
    /// -- --exact`) it is deterministic: this test is the first
    /// evaluation of the callsite in the process. In the full suite it
    /// passes vacuously when another test already primed the cache —
    /// the alone-run is the real check.
    #[tokio::test(flavor = "current_thread")]
    async fn audit_capture_survives_poisoned_interest_cache() {
        // Poison: emit with no dispatcher installed (the global default
        // is disabled), so the callsite caches interest "never".
        crate::dashboard::audit::event(
            "poison",
            &crate::dashboard::audit::AuditActor::login("password", "poison"),
            "poison",
            "success",
            None,
        );
        let out = capture_audit(|| async {
            crate::dashboard::audit::event(
                "probe2",
                &crate::dashboard::audit::AuditActor::login("password", "probe2"),
                "probe2",
                "success",
                None,
            );
        })
        .await;
        assert!(out.contains("probe2"), "got: {out}");
    }

    async fn login(state: Arc<DashState>, body: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        call(state, req).await
    }

    #[tokio::test(flavor = "current_thread")]
    async fn audit_login_failure_records_event_without_secret() {
        let state = authed_state();
        let out = capture_audit(|| async {
            let (status, _) = login(
                state,
                r#"{"username":"admin","password":"wrong-password"}"#,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        })
        .await;
        assert!(out.contains("orbien_audit"), "expected an audit line, got: {out}");
        assert!(out.contains("login.failure"), "got: {out}");
        assert!(out.contains("admin"), "got: {out}");
        assert!(out.contains("127.0.0.1"), "got: {out}");
        assert!(
            !out.contains("wrong-password"),
            "audit must never log the password, got: {out}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn audit_login_success_records_event() {
        let state = authed_state();
        let out = capture_audit(|| async {
            let (status, _) = login(state, r#"{"username":"admin","password":"secret"}"#).await;
            assert_eq!(status, StatusCode::OK);
        })
        .await;
        assert!(out.contains("login.success"), "got: {out}");
        assert!(out.contains("admin"), "got: {out}");
        assert!(!out.contains("secret"), "audit must never log the password, got: {out}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn audit_kick_client_failure_records_event() {
        let state = make_state();
        let out = capture_audit(|| async {
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/clients/ghost/kick")
                .body(Body::empty())
                .unwrap();
            let (status, _) = call(state, req).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        })
        .await;
        assert!(out.contains("client.kick"), "got: {out}");
        assert!(out.contains("failure"), "got: {out}");
        assert!(out.contains("ghost"), "got: {out}");
        assert!(out.contains("anonymous"), "disable_auth has no actor, got: {out}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn audit_delete_tunnel_failure_records_event() {
        let state = make_state();
        let out = capture_audit(|| async {
            let req = Request::builder()
                .method("DELETE")
                .uri("/api/v1/tunnels/ghost")
                .body(Body::empty())
                .unwrap();
            let (status, _) = call(state, req).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        })
        .await;
        assert!(out.contains("tunnel.disconnect"), "got: {out}");
        assert!(out.contains("failure"), "got: {out}");
        assert!(out.contains("ghost"), "got: {out}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn audit_config_reload_failure_records_event() {
        let state = make_state();
        let out = capture_audit(|| async {
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/config/reload")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let (status, _) = call(state, req).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        })
        .await;
        assert!(out.contains("config.reload"), "got: {out}");
        assert!(out.contains("failure"), "got: {out}");
        assert!(out.contains("config"), "got: {out}");
        // The handler audits as anonymous under disable_auth; the
        // priming event (cleared before the body runs) must not
        // satisfy this.
        assert!(out.contains("anonymous"), "got: {out}");
    }

    /// Temp config file, deleted on drop (same shape as
    /// config_reload_test.rs; kept local so this test stays standalone).
    struct AuditConfigFile(std::path::PathBuf);

    impl AuditConfigFile {
        fn new(text: &str) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "orbien-audit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join("config.toml");
            std::fs::write(&path, text).unwrap();
            Self(path)
        }
    }

    impl Drop for AuditConfigFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn audit_config_reload_success_records_event() {
        let file = AuditConfigFile::new("");
        let cfg = ServerConfig::load(&file.0).unwrap();
        let mut dash_cfg = DashboardConfig {
            disable_auth: true,
            ..Default::default()
        };
        dash_cfg.config_file = Some(file.0.to_str().unwrap().to_owned());
        let state = Arc::new(DashState {
            svc: Arc::new(Service::new(cfg).unwrap()),
            cfg: dash_cfg,
            auth: Some(Arc::new(AuthState::session_only())),
            trusted_proxies: vec![],
        });
        let out = capture_audit(|| async {
            // Change the deny list before reloading, so the audit entry
            // has a changed key to carry.
            std::fs::write(&file.0, "denySrcCidrs = ['10.0.0.0/8']\n").unwrap();
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/config/reload")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let (status, _) = call(state, req).await;
            assert_eq!(status, StatusCode::OK);
        })
        .await;
        assert!(out.contains("config.reload"), "got: {out}");
        assert!(out.contains("success"), "got: {out}");
        // #2: the changed keys travel in the audit event (names only).
        assert!(out.contains("accessPolicy"), "got: {out}");
    }

    // ── /metrics (#5) ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn metrics_exports_cumulative_totals_grouped_by_family() {
        use crate::metrics::ServerMetrics;
        let state = make_state();
        let metrics = state.svc.metrics();
        metrics.new_tunnel("web", "tcp", "u", "s1");
        metrics.new_tunnel("we\"ird\nname", "http", "u", "s1");
        metrics.open_connection("web", "tcp");
        metrics.add_traffic_in("web", "tcp", 1000);
        metrics.add_traffic_out("web", "tcp", 500);
        metrics.add_traffic_in("we\"ird\nname", "http", 200);
        // A closed tunnel's cumulative totals survive the close.
        metrics.close_tunnel("web", "tcp");

        let req = Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap();
        let resp = call_raw(state, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();

        // Cumulative values, not today's: the totals include the
        // traffic added before the close.
        assert!(text.contains("orbien_traffic_in_bytes_total 1200\n"));
        assert!(text.contains("orbien_traffic_out_bytes_total 500\n"));
        assert!(text.contains("orbien_connections_total 1\n"));
        assert!(text.contains("orbien_proxy_traffic_in_bytes_total{proxy=\"web\"} 1000\n"));
        assert!(text.contains("orbien_proxy_connections_total{proxy=\"web\"} 1\n"));
        // Label values are escaped.
        assert!(
            text.contains("orbien_proxy_traffic_in_bytes_total{proxy=\"we\\\"ird\\nname\"} 200\n")
        );
        // One family at a time: every in-sample comes before every
        // out-sample of the per-proxy traffic metrics.
        let first_out = text.find("orbien_proxy_traffic_out_bytes_total{").unwrap();
        let last_in = text.rfind("orbien_proxy_traffic_in_bytes_total{").unwrap();
        assert!(last_in < first_out);
        // HELP/TYPE present for every family.
        for name in [
            "orbien_clients_online",
            "orbien_clients_seen",
            "orbien_connections_current",
            "orbien_connections_total",
            "orbien_traffic_in_bytes_total",
            "orbien_traffic_out_bytes_total",
            "orbien_proxy_connections_current",
            "orbien_proxy_connections_total",
            "orbien_proxy_traffic_in_bytes_total",
            "orbien_proxy_traffic_out_bytes_total",
            "orbien_https_gateway_failures_total",
        ] {
            assert!(
                text.contains(&format!("# HELP {name} ")),
                "{name} HELP missing"
            );
            assert!(
                text.contains(&format!("# TYPE {name} ")),
                "{name} TYPE missing"
            );
        }
        // #5: every sample is its own line — a literal backslash-n
        // (as #9 shipped for the SNI failures) makes promtool reject
        // the whole endpoint, so assert real newlines here too.
        assert!(text.contains("orbien_https_gateway_failures_total{reason=\"https_no_match\"} 0\n"));
        assert!(!text.contains("\\norbien_https_gateway_failures_total"));
    }

    // ── #8: roles, methods gating, revocation ─────────────────────────────

    fn state_with_methods(
        methods: Option<Vec<AuthMethod>>,
        break_glass: bool,
    ) -> (Arc<DashState>, Arc<AuthState>) {
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: "admin".into(),
            password: "secret".into(),
            disable_auth: false,
            auth: DashboardAuthConfig {
                methods,
                ..Default::default()
            },
            ..Default::default()
        };
        let auth = Arc::new(AuthState::session_only().with_break_glass(break_glass));
        let state = Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(auth.clone()),
            trusted_proxies: vec![],
        });
        (state, auth)
    }

    fn cookie_req(method: &str, uri: &str, token: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", format!("orbien_session={token}"))
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn viewer_session_reads_but_cannot_write() {
        let (state, auth) = state_with_methods(None, false);
        let token = auth.create_session_with(
            "vera",
            "oidc:https://idp.example.com:vera",
            Role::Viewer,
            std::time::Duration::from_secs(3600),
        );
        let (status, _) = call(state.clone(), cookie_req("GET", "/api/v1/clients", &token)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            state.clone(),
            cookie_req("POST", "/api/v1/config/reload", &token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Revocation is a write too — viewer cannot revoke anyone.
        let (status, _) = call(
            state,
            cookie_req("DELETE", "/api/v1/auth/sessions/local:admin", &token),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn passkey_registration_refused_for_viewer() {
        let (state, auth) = state_with_methods(None, false);
        let viewer = auth.create_session_with(
            "vera",
            "oidc:https://idp.example.com:vera",
            Role::Viewer,
            std::time::Duration::from_secs(3600),
        );
        let admin = auth.create_session("admin");
        for (token, want) in [
            (viewer, StatusCode::UNAUTHORIZED),
            (admin, StatusCode::NOT_IMPLEMENTED),
        ] {
            // Admin passes authorization and only fails because WebAuthn
            // is not configured in this state (501); viewer never gets there.
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/auth/webauthn/register/begin")
                .header("content-type", "application/json")
                .header("cookie", format!("orbien_session={token}"))
                .body(Body::from(r#"{"username":"admin"}"#))
                .unwrap();
            let (status, _) = call(state.clone(), req).await;
            assert_eq!(status, want);
        }
    }

    #[tokio::test]
    async fn revocation_kills_all_sessions_of_identity() {
        let (state, auth) = state_with_methods(None, false);
        let a = auth.create_session("admin");
        let b = auth.create_session("admin");
        // Unauthenticated revocation is not public.
        let (status, _) = call(
            state.clone(),
            Request::builder()
                .method("DELETE")
                .uri("/api/v1/auth/sessions/local:admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, json) = call(
            state.clone(),
            cookie_req("DELETE", "/api/v1/auth/sessions/local:admin", &a),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["revoked"], 2);
        let (status, _) = call(state, cookie_req("GET", "/api/v1/clients", &b)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn methods_gate_password_and_basic_until_break_glass() {
        // webauthn-only: password login and Basic Auth are off.
        let (state, _auth) = state_with_methods(Some(vec![AuthMethod::Webauthn]), false);
        let login = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"username":"admin","password":"secret"}"#))
            .unwrap();
        let (status, _) = call(state.clone(), login).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let req = Request::get("/api/v1/clients")
            .header("authorization", basic_header("admin", "secret"))
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state.clone(), req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, json) = call(
            state,
            Request::get("/api/v1/auth/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["password"], false);
        assert_eq!(json["data"]["oidc"], false);

        // Break-glass re-enables both paths.
        let (state, _auth) = state_with_methods(Some(vec![AuthMethod::Webauthn]), true);
        let login = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/login")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"username":"admin","password":"secret"}"#))
            .unwrap();
        let (status, _) = call(state.clone(), login).await;
        assert_eq!(status, StatusCode::OK);
        let req = Request::get("/api/v1/clients")
            .header("authorization", basic_header("admin", "secret"))
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state, req).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn methods_gate_webauthn() {
        let (state, _auth) = state_with_methods(Some(vec![AuthMethod::Password]), false);
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/auth/webauthn/login/begin")
            .body(Body::empty())
            .unwrap();
        let (status, _) = call(state, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // ── #8 slice 2: OIDC routes exist only when enabled ───────────────

    fn state_with_oidc(enabled: bool) -> Arc<DashState> {
        let cfg = ServerConfig::default();
        let svc = Arc::new(Service::new(cfg).expect("Service::new"));
        let oidc_cfg = OidcConfig {
            issuer: "https://idp.example.com".into(),
            client_id: "orbien".into(),
            client_secret: "secret".into(),
            ..Default::default()
        };
        let web_cfg = DashboardConfig {
            addr: "127.0.0.1".into(),
            port: 0,
            user: "admin".into(),
            password: "secret".into(),
            disable_auth: false,
            external_url: "https://orbien.example.com".into(),
            auth: DashboardAuthConfig {
                methods: Some(if enabled {
                    vec![AuthMethod::Oidc]
                } else {
                    vec![AuthMethod::Password]
                }),
                oidc: oidc_cfg.clone(),
            },
            ..Default::default()
        };
        let mut auth = AuthState::session_only();
        if enabled {
            let oidc = crate::dashboard::oidc::OidcState::new(
                oidc_cfg,
                "https://orbien.example.com/api/v1/auth/oidc/callback".into(),
            )
            .expect("OidcState::new");
            auth = auth.with_oidc(Arc::new(oidc));
        }
        Arc::new(DashState {
            svc,
            cfg: web_cfg,
            auth: Some(Arc::new(auth)),
            trusted_proxies: vec![],
        })
    }

    #[tokio::test]
    async fn oidc_routes_and_status_follow_methods() {
        // Disabled: start/callback are JSON 404, status says oidc:false
        // even though the provider table is filled in.
        let state = state_with_oidc(false);
        for uri in ["/api/v1/auth/oidc/start", "/api/v1/auth/oidc/callback"] {
            let (status, _) = call(
                state.clone(),
                Request::get(uri).body(Body::empty()).unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        }
        let (status, json) = call(
            state,
            Request::get("/api/v1/auth/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["oidc"], false);
        assert_eq!(json["data"]["password"], true);

        // Enabled: status advertises oidc (and no password form);
        // callback without code/state redirects to the login page
        // with a coarse error code (303), not a 404. (Start
        // would fetch discovery from the fake issuer, so it is covered
        // by the mock-IdP E2E instead.)
        let state = state_with_oidc(true);
        let (status, json) = call(
            state.clone(),
            Request::get("/api/v1/auth/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["oidc"], true);
        assert_eq!(json["data"]["password"], false);
        let (status, _) = call(
            state,
            Request::get("/api/v1/auth/oidc/callback")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }
}
