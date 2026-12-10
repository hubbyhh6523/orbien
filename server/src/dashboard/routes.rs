use super::audit::{self, AuditActor};
use super::auth::{AuthInfo, Role};
use super::model::{
    ApiResponse, AuthSummary, ClientInfo, ConfigReloadResp, ConnectionInfo, Page, PushTunnelResp,
    SystemConfig, SystemInfo, SystemStats, SystemStatus, TunnelInfo, TunnelTrafficPoint,
    TunnelTrafficResp,
};
use super::DashState;
use super::{auth_routes, oidc};
use crate::metrics::{
    ConnRecord, ServerSnapshot, TrafficWindow, TunnelSnapshot, TunnelTrafficHistory,
};
use crate::service::ReconnectEvent;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use orbien_core::VERSION;
use rust_embed::Embed;
use serde::Deserialize;
use std::path::{Component, Path as FsPath, PathBuf};
use std::sync::Arc;

#[derive(Embed)]
#[folder = "assets/"]
struct Assets;

pub fn router(state: Arc<DashState>) -> Router {
    // #8 slice 2: OIDC start/callback exist only when the method is
    // enabled; otherwise they fall through to the JSON 404 below.
    let oidc_enabled = state.cfg.oidc_enabled();
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/", get(index_html))
        .route("/favicon.ico", get(favicon))
        .route("/static", get(|| async { Redirect::permanent("/") }))
        .route("/static/", get(|| async { Redirect::permanent("/") }))
        .route("/static/{*path}", get(redirect_legacy_static))
        // ── auth endpoints ──────────────────────────────────────────────────────────────────────
        .route("/api/v1/auth/status", get(auth_routes::auth_status))
        .route("/api/v1/auth/login", post(auth_routes::login))
        .route("/api/v1/auth/logout", post(auth_routes::logout))
        // #8: admin session revocation (not public — see auth middleware).
        .route(
            "/api/v1/auth/sessions/{user}",
            delete(auth_routes::revoke_sessions),
        )
        .route(
            "/api/v1/auth/webauthn/register/begin",
            post(auth_routes::webauthn_register_begin),
        )
        .route(
            "/api/v1/auth/webauthn/register/finish",
            post(auth_routes::webauthn_register_finish),
        )
        .route(
            "/api/v1/auth/webauthn/login/begin",
            post(auth_routes::webauthn_login_begin),
        )
        .route(
            "/api/v1/auth/webauthn/login/finish",
            post(auth_routes::webauthn_login_finish),
        )
        ;
    let app = if oidc_enabled {
        app.route("/api/v1/auth/oidc/start", get(oidc::oidc_start))
            .route("/api/v1/auth/oidc/callback", get(oidc::oidc_callback))
    } else {
        app
    };
    app
        // ── dashboard API ───────────────────────────────────────────────────────────────────────
        .route("/api/v1/system/info", get(system_info))
        .route("/api/v1/system/health", get(system_health))
        .route("/api/v1/system/stats", get(system_stats))
        .route("/api/v1/system/traffic", get(system_traffic))
        .route("/api/v1/system/tokens", get(system_token_metrics))
        .route("/api/v1/config/reload", post(config_reload))
        .route("/metrics", get(prometheus_metrics))
        .route("/api/v1/clients", get(list_clients))
        .route("/api/v1/clients/{session_id}", get(get_client).delete(delete_client))
        .route("/api/v1/clients/{session_id}/kick", post(kick_client))
        .route("/api/v1/clients/{session_id}/reconnects", get(list_reconnects))
        // #10: server-initiated tunnel push. POST creates (409 when
        // the name is taken), PUT replaces a pushed tunnel (or
        // creates it); removal stays on DELETE /tunnels/{name}.
        .route(
            "/api/v1/clients/{session_id}/tunnels",
            post(push_tunnel_create),
        )
        .route(
            "/api/v1/clients/{session_id}/tunnels/{name}",
            put(push_tunnel_replace),
        )
        .route("/api/v1/tunnels", get(list_tunnels))
        .route("/api/v1/tunnels/{name}", get(get_tunnel).delete(kick_proxy))
        .route("/api/v1/tunnels/{name}/traffic", get(tunnel_traffic))
        .route(
            "/api/v1/tunnels/{name}/connections",
            get(tunnel_connections),
        )
        .route("/api/v1/proxies", get(list_tunnels))
        .route("/api/v1/proxies/{name}", delete(kick_proxy))
        .route("/api/v1/proxies/{name}/traffic", get(tunnel_traffic))
        .route(
            "/api/v1/proxies/{name}/connections",
            get(tunnel_connections),
        )
        // #3: unknown API paths answer JSON 404, never the SPA fallback.
        // Registered before `/{*path}`; axum prefers the more specific
        // `/api/` prefix, so real API routes still win.
        .route("/api/{*path}", axum::routing::any(api_not_found))
        .route("/{*path}", get(static_file))
        .with_state(state)
}

/// #3: any unknown `/api/*` path — JSON envelope with HTTP 404, for every
/// method. (Unauthenticated callers still get 401 first, from the middleware.)
async fn api_not_found() -> (StatusCode, Json<ApiResponse<()>>) {
    err_resp(404, "unknown api path", ())
}

/// #3: JSON error whose HTTP status follows its `code`. Handlers that used
/// to answer HTTP 200 with an error `code` in the body now return this.
fn err_resp<T: serde::Serialize>(
    code: u16,
    msg: impl Into<String>,
    data: T,
) -> (StatusCode, Json<ApiResponse<T>>) {
    (
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(ApiResponse {
            code: i32::from(code),
            msg: msg.into(),
            data,
        }),
    )
}

async fn redirect_legacy_static(Path(path): Path<String>) -> Redirect {
    let rel = path.trim_start_matches('/');
    if rel.is_empty() {
        Redirect::permanent("/")
    } else {
        Redirect::permanent(&format!("/{rel}"))
    }
}

#[allow(dead_code)]
#[allow(clippy::result_large_err)]
pub async fn basic_auth(
    state: axum::extract::State<Arc<DashState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    super::auth::auth_middleware(state, req, next).await
}

async fn index_html(State(state): State<Arc<DashState>>) -> Response {
    if let Some(bytes) = load_override(&state.cfg.static_dir, "index.html") {
        return bytes_response("text/html; charset=utf-8", bytes);
    }
    serve_asset("index.html")
}

async fn favicon(State(state): State<Arc<DashState>>) -> Response {
    if let Some(bytes) = load_override(&state.cfg.static_dir, "favicon.ico") {
        return bytes_response("image/x-icon", bytes);
    }
    if let Some(res) = try_embedded("favicon.ico") {
        return res;
    }
    StatusCode::NOT_FOUND.into_response()
}

async fn static_file(State(state): State<Arc<DashState>>, Path(path): Path<String>) -> Response {
    let rel = path.trim_start_matches('/');
    if let Some(bytes) = load_override(&state.cfg.static_dir, rel) {
        return bytes_response(content_type(rel), bytes);
    }
    if let Some(res) = try_embedded(rel) {
        return res;
    }
    serve_asset("index.html")
}

fn serve_asset(path: &str) -> Response {
    if let Some(res) = try_embedded(path) {
        return res;
    }
    (
        StatusCode::NOT_FOUND,
        "dashboard assets missing — run `make web` then rebuild orbien-server",
    )
        .into_response()
}

fn try_embedded(path: &str) -> Option<Response> {
    let file = Assets::get(path)?;
    Some(bytes_response(content_type(path), file.data.into_owned()))
}

#[derive(Deserialize)]
struct PageQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_page_size", rename = "pageSize")]
    page_size: usize,
}

fn default_page() -> usize { 1 }
fn default_page_size() -> usize { 50 }

#[derive(Deserialize)]
struct TrafficQuery {
    #[serde(default)]
    range: String,
}

#[derive(serde::Serialize)]
struct TokenMetricsItem {
    /// First 16 chars of the token id (#11). The raw token is never
    /// returned by this endpoint.
    token: String,
    #[serde(rename = "activeConns")]
    active_conns: usize,
    #[serde(rename = "allowedTunnels")]
    allowed_tunnels: Vec<String>,
    #[serde(rename = "allowedProtocols")]
    allowed_protocols: Vec<String>,
    #[serde(rename = "allowedRemotePorts")]
    allowed_remote_ports: Vec<u16>,
    #[serde(rename = "allowedDomains")]
    allowed_domains: Vec<String>,
}

#[derive(serde::Serialize)]
struct TokenMetricsResp {
    tokens: Vec<TokenMetricsItem>,
}

fn traffic_window(q: &TrafficQuery) -> TrafficWindow {
    TrafficWindow::parse(&q.range)
}

fn traffic_resp(hist: TunnelTrafficHistory) -> TunnelTrafficResp {
    TunnelTrafficResp {
        name: hist.name,
        unit: hist.unit,
        granularity: hist.granularity,
        history: hist.history.into_iter().map(|p| TunnelTrafficPoint {
            date: p.date,
            traffic_in: p.traffic_in,
            traffic_out: p.traffic_out,
        }).collect(),
    }
}

// ── /healthz ──────────────────────────────────────────────────────────────────

async fn healthz() -> &'static str {
    "ok"
}

// ── /api/v1/system/health ─────────────────────────────────────────────────────

#[derive(serde::Serialize)]
struct HealthResp {
    status: &'static str,
    #[serde(rename = "uptimeSecs")]
    uptime_secs: u64,
    version: &'static str,
    #[serde(rename = "onlineClients")]
    online_clients: usize,
    #[serde(rename = "activeConnections")]
    active_connections: usize,
}

async fn system_health(State(state): State<Arc<DashState>>) -> Json<ApiResponse<HealthResp>> {
    let snap = state.svc.dashboard_snapshot().await;
    let online = snap
        .clients
        .iter()
        .filter(|c| c.status.is_empty() || c.status == "online")
        .count();
    Json(ApiResponse::ok(HealthResp {
        status: "ok",
        uptime_secs: state.svc.uptime_secs(),
        version: VERSION,
        online_clients: online,
        active_connections: snap.active_connections,
    }))
}

// ── /api/v1/config/reload ─────────────────────────────────────────────────────

/// #3: reload ignores any request body — it re-reads only the config file
/// recorded at startup. A caller-chosen path was a file-existence probe
/// (and the old error messages echoed the path and TOML lines), so the
/// body is not parsed at all and failures are answered generically, with
/// the detail only in the server log.
async fn config_reload(
    State(state): State<Arc<DashState>>,
    req: Request<Body>,
) -> (StatusCode, Json<ApiResponse<ConfigReloadResp>>) {
    let Some(path) = state.cfg.config_file.clone() else {
        // #3, slice 3: the no-config-file rejection is a reload outcome
        // too — audit it like the reload failure below.
        audit::event(
            "config.reload",
            &AuditActor::from_request(&req),
            "config",
            "failure",
            audit::peer_of(&req),
        );
        return err_resp(
            400,
            "no config file path recorded at startup; reload is unavailable",
            ConfigReloadResp {
                changed: vec![],
                applied: vec![],
                requires_restart: vec![],
            },
        );
    };

    match state.svc.reload_config_file(&path).await {
        Ok(report) => {
            tracing::info!(path = %path, ?report.changed, "config reloaded via dashboard");
            // #2: the audit entry carries the changed keys (names only,
            // never values) alongside the outcome.
            audit::event_detail(
                "config.reload",
                &AuditActor::from_request(&req),
                "config",
                "success",
                audit::peer_of(&req),
                &report.changed.join(","),
            );
            (
                StatusCode::OK,
                Json(ApiResponse::ok(ConfigReloadResp {
                    changed: report.changed,
                    applied: report.applied,
                    requires_restart: report.requires_restart,
                })),
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "config reload failed");
            audit::event(
                "config.reload",
                &AuditActor::from_request(&req),
                "config",
                "failure",
                audit::peer_of(&req),
            );
            err_resp(
                422,
                reload_error_msg(&e),
                ConfigReloadResp {
                    changed: vec![],
                    applied: vec![],
                    requires_restart: vec![],
                },
            )
        }
    }
}

/// #3: reload failures must not echo the config path or a line of the file.
/// See `orbien_core::config::sanitize_config_load_error` (shared with the
/// client `--watch` reload).
fn reload_error_msg(e: &anyhow::Error) -> String {
    orbien_core::config::sanitize_config_load_error(e)
}

async fn system_info(
    State(state): State<Arc<DashState>>,
    req: Request<Body>,
) -> Json<ApiResponse<SystemInfo>> {
    let snap = state.svc.dashboard_snapshot().await;
    // #8 slice 3: auth summary + caller role for Settings/viewer UX.
    let oidc = &state.cfg.auth.oidc;
    let oidc_on = state.cfg.oidc_enabled();
    let auth = AuthSummary {
        methods: state
            .cfg
            .auth_methods()
            .iter()
            .map(|m| {
                serde_json::to_value(m)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default()
            })
            .collect(),
        role: req.extensions().get::<AuthInfo>().map(|info| {
            match info.role {
                Role::Admin => "admin",
                Role::Viewer => "viewer",
            }
            .to_string()
        }),
        oidc_issuer: oidc_on.then(|| oidc.issuer.clone()),
        oidc_allowed_domains: if oidc_on {
            oidc.allowed_domains.clone()
        } else {
            Vec::new()
        },
        oidc_role_map: if oidc_on {
            oidc.role_map
                .iter()
                .map(|(g, r)| {
                    (
                        g.clone(),
                        serde_json::to_value(r)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_string))
                            .unwrap_or_default(),
                    )
                })
                .collect()
        } else {
            Default::default()
        },
        oidc_default_role: oidc_on
            .then(|| {
                oidc.default_role.and_then(|r| {
                    serde_json::to_value(r)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                })
            })
            .flatten(),
        oidc_allowed_subject_count: if oidc_on {
            oidc.allowed_subjects.len()
        } else {
            0
        },
        oidc_session_ttl_secs: oidc_on.then_some(oidc.session_ttl_secs),
    };
    Json(ApiResponse::ok(SystemInfo {
        version: VERSION.to_string(),
        config: SystemConfig {
            listen: state.svc.cfg().listen.clone(),
            quic_port: state.svc.cfg().quic_port,
            kcp_port: state.svc.cfg().kcp_port,
            http_gw_port: state.svc.cfg().http_gw_port,
            https_gw_port: state.svc.cfg().https_gw_port,
            root_domain: state.svc.cfg().root_domain.clone(),
            tcp_mux: state.svc.cfg().transport.tcp_mux,
            tls_force: state.svc.cfg().transport.tls.force,
            max_conn_pool: state.svc.cfg().transport.max_conn_pool,
            heartbeat_timeout: state.svc.cfg().transport.heartbeat_timeout,
        },
        status: SystemStatus {
            client_counts: snap.clients.iter().filter(|c| c.status.is_empty() || c.status == "online").count(),
            total_client_counts: snap.total_client_counts,
            tunnel_type_count: snap.tunnel_type_count,
            active_connections: snap.active_connections,
            connections_total: snap.connections_total,
            total_traffic_in: snap.total_traffic_in,
            total_traffic_out: snap.total_traffic_out,
        },
        auth,
    }))
}

async fn system_stats(State(state): State<Arc<DashState>>) -> Json<ApiResponse<SystemStats>> {
    let snap = state.svc.dashboard_snapshot().await;
    Json(ApiResponse::ok(SystemStats {
        clients_online: snap.clients.iter().filter(|c| c.status.is_empty() || c.status == "online").count(),
        clients_total: snap.total_client_counts,
        tunnels_total: snap.tunnels.len(),
        active_connections: snap.active_connections,
        connections_total: snap.connections_total,
        total_traffic_in: snap.total_traffic_in,
        total_traffic_out: snap.total_traffic_out,
    }))
}

async fn system_traffic(
    State(state): State<Arc<DashState>>,
    Query(q): Query<TrafficQuery>,
) -> Json<ApiResponse<TunnelTrafficResp>> {
    let hist = state.svc.metrics().server_traffic(traffic_window(&q));
    Json(ApiResponse::ok(traffic_resp(hist)))
}

async fn system_token_metrics(
    State(state): State<Arc<DashState>>,
) -> Json<ApiResponse<TokenMetricsResp>> {
    // #11: keyed by token id; displayed by the first 16 chars of the id
    // (short_token_id of the raw token). The raw token never leaves the
    // server on this endpoint.
    let policy_map = state
        .svc
        .cfg()
        .auth
        .token_policies
        .iter()
        .filter(|p| !p.token.trim().is_empty())
        .map(|p| {
            let raw = p.token.trim();
            (
                orbien_core::auth::token_id(raw),
                (
                    orbien_core::auth::short_token_id(raw),
                    p.allowed_tunnels.clone(),
                    p.allowed_protocols.clone(),
                    p.allowed_remote_ports.clone(),
                    p.allowed_domains.clone(),
                ),
            )
        })
        .collect::<std::collections::HashMap<_, _>>();

    let mut tokens = state
        .svc
        .metrics()
        .token_conn_snapshot()
        .into_iter()
        .map(|item| {
            // #5 slice 2: the snapshot is keyed by token id (SHA-256
            // hex), never the raw token — join it against the policies
            // by id directly, without re-hashing (re-hashing an id
            // would never match a policy and would show a wrong display).
            let id = item.token.clone();
            let (
                display,
                allowed_tunnels,
                allowed_protocols,
                allowed_remote_ports,
                allowed_domains,
            ) = policy_map.get(&id).cloned().unwrap_or_else(|| {
                (
                    id.chars().take(16).collect(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )
            });
            TokenMetricsItem {
                token: display,
                active_conns: item.active_conns,
                allowed_tunnels,
                allowed_protocols,
                allowed_remote_ports,
                allowed_domains,
            }
        })
        .collect::<Vec<_>>();

    for (_id, (display, allowed_tunnels, allowed_protocols, allowed_remote_ports, allowed_domains)) in
        policy_map
    {
        if tokens.iter().any(|item| item.token == display) {
            continue;
        }
        tokens.push(TokenMetricsItem {
            token: display,
            active_conns: 0,
            allowed_tunnels,
            allowed_protocols,
            allowed_remote_ports,
            allowed_domains,
        });
    }

    tokens.sort_by(|a, b| a.token.cmp(&b.token));
    Json(ApiResponse::ok(TokenMetricsResp { tokens }))
}

async fn list_clients(
    State(state): State<Arc<DashState>>,
    Query(q): Query<PageQuery>,
) -> Json<ApiResponse<Page<ClientInfo>>> {
    let page = q.page.max(1);
    let page_size = q.page_size.clamp(1, 200);
    let snap = state.svc.dashboard_snapshot().await;
    let total = snap.clients.len();
    let start = (page - 1).saturating_mul(page_size);
    Json(ApiResponse::ok(Page {
        total,
        page,
        page_size,
        items: snap.clients.into_iter().skip(start).take(page_size).collect(),
    }))
}

async fn get_client(
    State(state): State<Arc<DashState>>,
    Path(session_id): Path<String>,
) -> Result<Json<ApiResponse<ClientInfo>>, (StatusCode, Json<ApiResponse<()>>)> {
    // #3: axum's `Path` extractor already percent-decodes once; the old
    // hand-written second decode turned `+` into a space and `%41` into `A`.
    let snap = state.svc.dashboard_snapshot().await;
    match snap.clients.into_iter().find(|c| c.session_id == session_id) {
        Some(c) => Ok(Json(ApiResponse::ok(c))),
        None => Err(err_resp(404, format!("client not found: {session_id}"), ())),
    }
}

async fn kick_client(
    State(state): State<Arc<DashState>>,
    Path(session_id): Path<String>,
    req: Request<Body>,
) -> (StatusCode, Json<ApiResponse<()>>) {
    let actor = AuditActor::from_request(&req);
    let peer = audit::peer_of(&req);
    match state.svc.kick_client(&session_id).await {
        Ok(()) => {
            audit::event("client.kick", &actor, &session_id, "success", peer);
            (StatusCode::OK, Json(ApiResponse::ok(())))
        }
        Err(e) => {
            audit::event("client.kick", &actor, &session_id, "failure", peer);
            err_resp(404, e.to_string(), ())
        }
    }
}

async fn delete_client(
    State(state): State<Arc<DashState>>,
    Path(session_id): Path<String>,
    req: Request<Body>,
) -> (StatusCode, Json<ApiResponse<()>>) {
    let actor = AuditActor::from_request(&req);
    let peer = audit::peer_of(&req);
    match state.svc.kick_client(&session_id).await {
        Ok(()) => {
            audit::event("client.kick", &actor, &session_id, "success", peer);
            (StatusCode::OK, Json(ApiResponse::ok(())))
        }
        Err(e) => {
            audit::event("client.kick", &actor, &session_id, "failure", peer);
            err_resp(404, e.to_string(), ())
        }
    }
}

/// #4, slice 2: reconnect history of one client, newest first.
/// Unknown session ids 404 like `get_client`; a known client with no
/// reconnects yet answers an empty page.
async fn list_reconnects(
    State(state): State<Arc<DashState>>,
    Path(session_id): Path<String>,
    Query(q): Query<PageQuery>,
) -> Result<Json<ApiResponse<Page<ReconnectEvent>>>, (StatusCode, Json<ApiResponse<()>>)> {
    if !state.svc.client_known(&session_id).await {
        return Err(err_resp(404, format!("client not found: {session_id}"), ()));
    }
    let page = q.page.max(1);
    let page_size = q.page_size.clamp(1, 200);
    let (_, events) = state
        .svc
        .reconnect_events(&session_id)
        .await
        .unwrap_or((0, Vec::new()));
    let total = events.len();
    let start = (page - 1).saturating_mul(page_size);
    Ok(Json(ApiResponse::ok(Page {
        total,
        page,
        page_size,
        items: events.into_iter().skip(start).take(page_size).collect(),
    })))
}

/// #10: request body of the push endpoints, mirroring the
/// `NewTunnel` fields an API caller may set. There are deliberately
/// no plugin fields — a pushed tunnel can never select or configure
/// a plugin — and unknown fields are rejected, so a `plugin` key in
/// the body is a 400, not silently ignored. `basicAuthPassword` is
/// write-only: it travels to the client inside the push and is
/// never returned by any GET, logged, or put in an audit event.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PushTunnelReq {
    /// Tunnel name. Required on POST; on PUT the path name wins and
    /// a body name, when present, must match it.
    #[serde(default)]
    name: String,
    protocol: String,
    #[serde(default)]
    remote_port: i32,
    /// Local target host on the client (IP or hostname). Empty
    /// means the client's loopback.
    #[serde(default)]
    local_ip: String,
    #[serde(default)]
    local_port: i32,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    locations: Vec<String>,
    #[serde(default)]
    basic_auth_user: String,
    #[serde(default)]
    basic_auth_password: String,
    #[serde(default)]
    host_header_rewrite: String,
    #[serde(default)]
    headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    response_headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    route_by_http_user: String,
    #[serde(default)]
    bandwidth: f64,
    #[serde(default)]
    bandwidth_limit_side: String,
    #[serde(default)]
    max_connections: usize,
    #[serde(default)]
    health_check: Option<orbien_core::config::HealthCheckConfig>,
}

impl PushTunnelReq {
    fn into_new_tunnel(self, name: String) -> orbien_core::msg::NewTunnel {
        orbien_core::msg::NewTunnel {
            tunnel_name: name,
            protocol: self.protocol,
            remote_port: self.remote_port,
            local_ip: self.local_ip,
            local_port: self.local_port,
            domains: self.domains,
            locations: self.locations,
            basic_auth_user: self.basic_auth_user,
            basic_auth_password: self.basic_auth_password,
            host_header_rewrite: self.host_header_rewrite,
            headers: self.headers,
            response_headers: self.response_headers,
            route_by_http_user: self.route_by_http_user,
            bandwidth: self.bandwidth,
            bandwidth_limit_side: self.bandwidth_limit_side,
            max_connections: self.max_connections,
            health_check: self.health_check,
            request_id: String::new(),
            // #72: a pushed tunnel has no plugin, so never a UDP sidecar.
            socks5_udp: false,
        }
    }
}

/// #10: `POST /api/v1/clients/:sessionId/tunnels` — ask a connected
/// client to register a new tunnel. 409 when the name is taken on
/// that session (config or pushed, or another push in flight);
/// the client must have opted in (`allowServerTunnels`), enforced
/// by the client itself.
async fn push_tunnel_create(
    State(state): State<Arc<DashState>>,
    Path(session_id): Path<String>,
    req: Request<Body>,
) -> (StatusCode, Json<ApiResponse<PushTunnelResp>>) {
    push_tunnel(state, session_id, None, req).await
}

/// #10: `PUT /api/v1/clients/:sessionId/tunnels/:name` — replace a
/// pushed tunnel (created when absent). A failed replace leaves
/// the existing tunnel working; a name owned by the client's
/// config file is refused by the client.
async fn push_tunnel_replace(
    State(state): State<Arc<DashState>>,
    Path((session_id, name)): Path<(String, String)>,
    req: Request<Body>,
) -> (StatusCode, Json<ApiResponse<PushTunnelResp>>) {
    push_tunnel(state, session_id, Some(name), req).await
}

async fn push_tunnel(
    state: Arc<DashState>,
    session_id: String,
    path_name: Option<String>,
    req: Request<Body>,
) -> (StatusCode, Json<ApiResponse<PushTunnelResp>>) {
    let actor = AuditActor::from_request(&req);
    let peer = audit::peer_of(&req);
    let action = if path_name.is_some() {
        orbien_core::msg::PushAction::Replace
    } else {
        orbien_core::msg::PushAction::Create
    };
    let event = if path_name.is_some() {
        "tunnel.push.replace"
    } else {
        "tunnel.push.create"
    };
    let empty = PushTunnelResp {
        name: path_name.clone().unwrap_or_default(),
        session_id: session_id.clone(),
        remote_addr: String::new(),
        origin: "pushed",
    };
    // The body is read by hand (not the Json extractor) so a
    // malformed body answers in the API envelope, and so the audit
    // event can name the tunnel even on failure. The body itself —
    // which may carry a basic-auth password — is never logged.
    let body = match axum::body::to_bytes(req.into_body(), 64 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            audit::event_detail(event, &actor, &empty.name, "failure", peer, &session_id);
            return err_resp(400, "request body too large or unreadable", empty);
        }
    };
    let parsed: PushTunnelReq = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            audit::event_detail(event, &actor, &empty.name, "failure", peer, &session_id);
            return err_resp(400, format!("invalid request body: {e}"), empty);
        }
    };
    let name = match &path_name {
        Some(n) => {
            if !parsed.name.is_empty() && parsed.name != *n {
                audit::event_detail(event, &actor, n, "failure", peer, &session_id);
                return err_resp(
                    400,
                    "body name does not match the path tunnel name",
                    empty,
                );
            }
            n.clone()
        }
        None => {
            if parsed.name.trim().is_empty() {
                audit::event_detail(event, &actor, "", "failure", peer, &session_id);
                return err_resp(400, "name is required", empty);
            }
            parsed.name.clone()
        }
    };
    let tunnel = parsed.into_new_tunnel(name.clone());
    match state.svc.push_tunnel(&session_id, action, tunnel).await {
        Ok(remote_addr) => {
            audit::event_detail(event, &actor, &name, "success", peer, &session_id);
            (
                StatusCode::OK,
                Json(ApiResponse::ok(PushTunnelResp {
                    name,
                    session_id,
                    remote_addr,
                    origin: "pushed",
                })),
            )
        }
        Err(e) => {
            audit::event_detail(event, &actor, &name, "failure", peer, &session_id);
            // An unknown/offline session reads as "client not
            // found", like the other client endpoints.
            let msg = if e.http_status() == 404 {
                format!("client not found: {session_id}")
            } else {
                e.to_string()
            };
            err_resp(e.http_status(), msg, empty)
        }
    }
}

#[derive(Deserialize)]
struct TunnelListQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_page_size", rename = "pageSize")]
    page_size: usize,
    #[serde(default, rename = "sessionId")]
    session_id: String,
    #[serde(default)]
    q: String,
}

async fn list_tunnels(
    State(state): State<Arc<DashState>>,
    Query(q): Query<TunnelListQuery>,
) -> Json<ApiResponse<Page<TunnelInfo>>> {
    let page = q.page.max(1);
    let page_size = q.page_size.clamp(1, 200);
    let snap = state.svc.dashboard_snapshot().await;
    let session_id = q.session_id.trim();
    let needle = q.q.trim().to_ascii_lowercase();
    let filtered: Vec<TunnelInfo> = snap.tunnels.into_iter()
        .filter(|p| session_id.is_empty() || p.session_id == session_id)
        .filter(|p| needle.is_empty() || p.name.to_ascii_lowercase().contains(&needle))
        .collect();
    let total = filtered.len();
    let start = (page - 1).saturating_mul(page_size);
    Json(ApiResponse::ok(Page {
        total,
        page,
        page_size,
        items: filtered.into_iter().skip(start).take(page_size).collect(),
    }))
}

async fn get_tunnel(
    State(state): State<Arc<DashState>>,
    Path(name): Path<String>,
) -> Result<Json<ApiResponse<TunnelInfo>>, (StatusCode, Json<ApiResponse<()>>)> {
    let snap = state.svc.dashboard_snapshot().await;
    match snap.tunnels.into_iter().find(|p| p.name == name) {
        Some(t) => Ok(Json(ApiResponse::ok(t))),
        None => Err(err_resp(404, format!("tunnel not found: {name}"), ())),
    }
}

/// #3, slice 3: live connections of one tunnel, from the registry fed by
/// `track_connection` (TCP/HTTP/HTTPS) and the UDP visitor hooks (#14).
/// Unknown tunnels 404 like `get_tunnel`; `q` filters on the visitor
/// address (what the TunnelDetail search box sends). Live byte counts
/// are not reported — they are only known when a connection closes —
/// so the UI's optional `trafficIn`/`trafficOut` are omitted.
async fn tunnel_connections(
    State(state): State<Arc<DashState>>,
    Path(name): Path<String>,
    Query(q): Query<TunnelListQuery>,
) -> Result<Json<ApiResponse<Page<ConnectionInfo>>>, (StatusCode, Json<ApiResponse<()>>)> {
    let page = q.page.max(1);
    let page_size = q.page_size.clamp(1, 200);
    let snap = state.svc.dashboard_snapshot().await;
    let Some(tunnel) = snap.tunnels.into_iter().find(|p| p.name == name) else {
        return Err(err_resp(404, format!("tunnel not found: {name}"), ()));
    };
    let needle = q.q.trim().to_ascii_lowercase();
    let local_addr = (!tunnel.local_addr.is_empty()).then(|| tunnel.local_addr.clone());
    let filtered: Vec<ConnectionInfo> = state
        .svc
        .metrics()
        .connections_snapshot(&name)
        .into_iter()
        .filter(|c| {
            needle.is_empty()
                || c.remote_addr.to_string().to_ascii_lowercase().contains(&needle)
        })
        .map(|c: ConnRecord| ConnectionInfo {
            id: c.id.to_string(),
            remote_addr: c.remote_addr.to_string(),
            local_addr: local_addr.clone(),
            connected_at: chrono::DateTime::from_timestamp(c.connected_at_unix, 0)
                .map(|dt| dt.with_timezone(&chrono::Utc).to_rfc3339()),
        })
        .collect();
    let total = filtered.len();
    let start = (page - 1).saturating_mul(page_size);
    Ok(Json(ApiResponse::ok(Page {
        total,
        page,
        page_size,
        items: filtered.into_iter().skip(start).take(page_size).collect(),
    })))
}

async fn kick_proxy(
    State(state): State<Arc<DashState>>,
    Path(name): Path<String>,
    req: Request<Body>,
) -> (StatusCode, Json<ApiResponse<()>>) {
    let actor = AuditActor::from_request(&req);
    let peer = audit::peer_of(&req);
    match state.svc.kick_proxy(&name).await {
        Ok((session_id, origin)) => {
            // #10: the detail names the owning session and whether
            // the tunnel was pushed (its client entry was dropped
            // too) or config-owned (kick semantics).
            audit::event_detail(
                "tunnel.disconnect",
                &actor,
                &name,
                "success",
                peer,
                &format!("session={session_id} origin={}", origin.as_str()),
            );
            (StatusCode::OK, Json(ApiResponse::ok(())))
        }
        Err(e) => {
            audit::event("tunnel.disconnect", &actor, &name, "failure", peer);
            err_resp(404, e.to_string(), ())
        }
    }
}

async fn tunnel_traffic(
    State(state): State<Arc<DashState>>,
    Path(name): Path<String>,
    Query(q): Query<TrafficQuery>,
) -> Result<Json<ApiResponse<TunnelTrafficResp>>, (StatusCode, Json<ApiResponse<()>>)> {
    match state.svc.metrics().tunnel_traffic(&name, traffic_window(&q)) {
        Some(hist) => Ok(Json(ApiResponse::ok(traffic_resp(hist)))),
        None => Err(err_resp(404, format!("tunnel not found: {name}"), ())),
    }
}

fn load_override(static_dir: &str, rel: &str) -> Option<Vec<u8>> {
    if static_dir.trim().is_empty() { return None; }
    let path = safe_join(FsPath::new(static_dir), rel)?;
    std::fs::read(path).ok()
}

fn safe_join(base: &FsPath, rel: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    for c in FsPath::new(rel).components() {
        match c {
            Component::Normal(x) => out.push(x),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

fn content_type(path: &str) -> &'static str {
    if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".woff2") {
        "font/woff2"
    } else if path.ends_with(".map") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

fn bytes_response(content_type: &'static str, body: Vec<u8>) -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body).into_response()
}

async fn prometheus_metrics(State(state): State<Arc<DashState>>) -> Response {
    // #4, slice 2: this used to call `dashboard_snapshot()`, which
    // locks both client tables and builds an entry per record — so
    // every scrape cost O(offline records). It now reads only the
    // metrics registry (bounded: 1000 seen clients, 4096 tunnel
    // names), so scrape time no longer grows with offline records.
    // `orbien_clients_seen` is the cumulative unique session ids the
    // registry has seen (its HELP already said "Total clients seen");
    // the dashboard's online+offline record count stays on
    // `system/stats` as `clientsTotal`. #5: the name used to be
    // `orbien_clients_total`, but the value is a gauge — it can fall
    // when the 1000-entry cap evicts old ids — and a gauge must not
    // carry a `_total` suffix (promtool rejects the whole endpoint).
    let snap = state.svc.metrics().server_snapshot();
    let tunnels = state.svc.metrics().tunnel_snapshots();
    let out = render_prometheus_metrics(&snap, &tunnels);
    bytes_response("text/plain; version=0.0.4; charset=utf-8", out.into_bytes())
}

/// Render the `/metrics` body from a metrics snapshot (#5). Kept
/// pure so unit tests can assert the exposition format: one metric
/// family at a time (all samples of a family are contiguous, after
/// its HELP and TYPE lines), cumulative `*_total` values, and
/// escaped label values.
fn render_prometheus_metrics(snap: &ServerSnapshot, tunnels: &[TunnelSnapshot]) -> String {
    let mut out = String::new();
    out.push_str("# HELP orbien_clients_online Current number of online clients.\n");
    out.push_str("# TYPE orbien_clients_online gauge\n");
    out.push_str(&format!("orbien_clients_online {}\n", snap.client_counts));
    out.push_str("# HELP orbien_clients_seen Total clients seen.\n");
    out.push_str("# TYPE orbien_clients_seen gauge\n");
    out.push_str(&format!(
        "orbien_clients_seen {}\n",
        snap.total_client_counts
    ));
    out.push_str("# HELP orbien_connections_current Current active connections.\n");
    out.push_str("# TYPE orbien_connections_current gauge\n");
    out.push_str(&format!(
        "orbien_connections_current {}\n",
        snap.active_connections
    ));
    // #5: cumulative accepted connections since process start.
    out.push_str("# HELP orbien_connections_total Total accepted connections.\n");
    out.push_str("# TYPE orbien_connections_total counter\n");
    out.push_str(&format!(
        "orbien_connections_total {}\n",
        snap.connections_total
    ));
    // #5: cumulative bytes since process start — the old code
    // exported today's values here, which dropped to zero at local
    // midnight even though the metric is declared a counter.
    out.push_str("# HELP orbien_traffic_in_bytes_total Total bytes received.\n");
    out.push_str("# TYPE orbien_traffic_in_bytes_total counter\n");
    out.push_str(&format!(
        "orbien_traffic_in_bytes_total {}\n",
        snap.total_traffic_in
    ));
    out.push_str("# HELP orbien_traffic_out_bytes_total Total bytes sent.\n");
    out.push_str("# TYPE orbien_traffic_out_bytes_total counter\n");
    out.push_str(&format!(
        "orbien_traffic_out_bytes_total {}\n",
        snap.total_traffic_out
    ));
    out.push_str("# HELP orbien_proxy_connections_current Current connections per proxy.\n");
    out.push_str("# TYPE orbien_proxy_connections_current gauge\n");
    for p in tunnels {
        let name = prom_escape(&p.name);
        out.push_str(&format!("orbien_proxy_connections_current{{proxy=\"{name}\",type=\"{}\"}} {}\n", prom_escape(&p.tunnel_type), p.active_connections));
    }
    // #5: cumulative accepted connections per proxy.
    out.push_str("# HELP orbien_proxy_connections_total Total accepted connections per proxy.\n");
    out.push_str("# TYPE orbien_proxy_connections_total counter\n");
    for p in tunnels {
        let name = prom_escape(&p.name);
        out.push_str(&format!(
            "orbien_proxy_connections_total{{proxy=\"{name}\"}} {}\n",
            p.connections_total
        ));
    }
    // #5: one family at a time — the old code interleaved the in/out
    // samples of both per-proxy traffic metrics in a single loop,
    // which strict parsers may reject.
    out.push_str("# HELP orbien_proxy_traffic_in_bytes_total Total bytes received per proxy.\n");
    out.push_str("# TYPE orbien_proxy_traffic_in_bytes_total counter\n");
    for p in tunnels {
        let name = prom_escape(&p.name);
        out.push_str(&format!(
            "orbien_proxy_traffic_in_bytes_total{{proxy=\"{name}\"}} {}\n",
            p.total_traffic_in
        ));
    }
    out.push_str("# HELP orbien_proxy_traffic_out_bytes_total Total bytes sent per proxy.\n");
    out.push_str("# TYPE orbien_proxy_traffic_out_bytes_total counter\n");
    for p in tunnels {
        let name = prom_escape(&p.name);
        out.push_str(&format!(
            "orbien_proxy_traffic_out_bytes_total{{proxy=\"{name}\"}} {}\n",
            p.total_traffic_out
        ));
    }
    out.push_str("# HELP orbien_https_gateway_failures_total HTTPS gateway connections closed without reaching a backend, by fixed reason.\n");
    out.push_str("# TYPE orbien_https_gateway_failures_total counter\n");
    for reason in [
        "https_no_match",
        "https_no_sni",
        "https_invalid_hello",
        "https_tunnel_unavailable",
        "https_conn_cap",
    ] {
        out.push_str(&format!(
            "orbien_https_gateway_failures_total{{reason=\"{reason}\"}} {}\n",
            snap.limit_rejections.get(reason).copied().unwrap_or(0)
        ));
    }
    out
}

fn prom_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}
