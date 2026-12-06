use super::audit::{self, AuditActor};
use super::auth_routes;
use super::model::{
    ApiResponse, ClientInfo, ConfigReloadResp, ConnectionInfo, Page, SystemConfig, SystemInfo,
    SystemStats, SystemStatus, TunnelInfo, TunnelTrafficPoint, TunnelTrafficResp,
};
use super::DashState;
use crate::metrics::{
    ConnRecord, ServerSnapshot, TrafficWindow, TunnelSnapshot, TunnelTrafficHistory,
};
use crate::service::ReconnectEvent;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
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
    Router::new()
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

async fn system_info(State(state): State<Arc<DashState>>) -> Json<ApiResponse<SystemInfo>> {
    let snap = state.svc.dashboard_snapshot().await;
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
        Ok(()) => {
            audit::event("tunnel.disconnect", &actor, &name, "success", peer);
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
