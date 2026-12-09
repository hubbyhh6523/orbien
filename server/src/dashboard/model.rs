use serde::Serialize;

#[derive(Serialize)]
pub struct ApiResponse<T: Serialize> {
    pub code: i32,
    pub msg: String,
    pub data: T,
}

impl<T: Serialize> ApiResponse<T> {
    pub fn ok(data: T) -> Self {
        Self {
            code: 200,
            msg: "success".into(),
            data,
        }
    }
}

#[derive(Serialize)]
pub struct Page<T: Serialize> {
    pub total: usize,
    pub page: usize,
    #[serde(rename = "pageSize")]
    pub page_size: usize,
    pub items: Vec<T>,
}

#[derive(Serialize)]
pub struct SystemInfo {
    pub version: String,
    pub config: SystemConfig,
    pub status: SystemStatus,
    /// #8 slice 3: read-only auth summary for the Settings page plus
    /// the caller's effective role (viewer UX gating). Never carries
    /// secrets: no clientSecret, no allowedSubjects values (count
    /// only). Viewer-safe — issuer/domains/group names are not
    /// credentials, and the endpoint already requires authentication.
    pub auth: AuthSummary,
}

#[derive(Serialize)]
pub struct AuthSummary {
    /// Enabled login methods (`dashboard.auth.methods`, resolved).
    pub methods: Vec<String>,
    /// Caller's role: `admin` / `viewer`; `null` under disableAuth
    /// (loopback dev, no identity — UI treats it as admin).
    pub role: Option<String>,
    #[serde(rename = "oidcIssuer")]
    pub oidc_issuer: Option<String>,
    #[serde(rename = "oidcAllowedDomains")]
    pub oidc_allowed_domains: Vec<String>,
    #[serde(rename = "oidcRoleMap")]
    pub oidc_role_map: std::collections::BTreeMap<String, String>,
    #[serde(rename = "oidcDefaultRole")]
    pub oidc_default_role: Option<String>,
    #[serde(rename = "oidcAllowedSubjectCount")]
    pub oidc_allowed_subject_count: usize,
    #[serde(rename = "oidcSessionTtlSecs")]
    pub oidc_session_ttl_secs: Option<u64>,
}

#[derive(Serialize)]
pub struct SystemConfig {
    pub listen: String,
    #[serde(rename = "quicPort")]
    pub quic_port: u16,
    #[serde(rename = "kcpPort")]
    pub kcp_port: u16,
    #[serde(rename = "httpGwPort")]
    pub http_gw_port: u16,
    #[serde(rename = "httpsGwPort")]
    pub https_gw_port: u16,
    #[serde(rename = "rootDomain")]
    pub root_domain: String,
    #[serde(rename = "tcpMux")]
    pub tcp_mux: bool,
    #[serde(rename = "tlsForce")]
    pub tls_force: bool,
    #[serde(rename = "maxConnPool")]
    pub max_conn_pool: i64,
    #[serde(rename = "heartbeatTimeout")]
    pub heartbeat_timeout: i64,
}

#[derive(Serialize)]
pub struct SystemStatus {
    #[serde(rename = "clientCounts")]
    pub client_counts: usize,
    #[serde(rename = "totalClientCounts")]
    pub total_client_counts: usize,
    #[serde(rename = "tunnelTypeCount")]
    pub tunnel_type_count: std::collections::BTreeMap<String, usize>,
    #[serde(rename = "activeConnections")]
    pub active_connections: usize,
    /// #5: cumulative connections accepted since process start.
    #[serde(rename = "connectionsTotal")]
    pub connections_total: u64,
    /// #5: cumulative bytes since process start (monotonic — the old
    /// value was today's traffic and dropped to zero at midnight).
    #[serde(rename = "totalTrafficIn")]
    pub total_traffic_in: u64,
    #[serde(rename = "totalTrafficOut")]
    pub total_traffic_out: u64,
}

#[derive(Serialize)]
pub struct SystemStats {
    #[serde(rename = "clientsOnline")]
    pub clients_online: usize,
    #[serde(rename = "clientsTotal")]
    pub clients_total: usize,
    #[serde(rename = "tunnelsTotal")]
    pub tunnels_total: usize,
    #[serde(rename = "activeConnections")]
    pub active_connections: usize,
    /// #5: cumulative connections accepted since process start.
    #[serde(rename = "connectionsTotal")]
    pub connections_total: u64,
    /// #5: cumulative bytes since process start (see `SystemStatus`).
    #[serde(rename = "totalTrafficIn")]
    pub total_traffic_in: u64,
    #[serde(rename = "totalTrafficOut")]
    pub total_traffic_out: u64,
}

#[derive(Serialize)]
pub struct ClientInfo {
    #[serde(rename = "sessionId")]
    pub session_id: String,
    pub user: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    #[serde(rename = "clientIP")]
    pub client_ip: String,
    pub version: String,
    #[serde(rename = "tunnelCount")]
    pub tunnel_count: usize,
    #[serde(rename = "activeConnections")]
    pub active_connections: usize,
    #[serde(rename = "connectedSecs")]
    pub connected_secs: u64,
    pub status: String,
    /// #4, slice 2: total reconnects ever recorded for this client
    /// (uncapped; the history list itself keeps the last 100).
    #[serde(rename = "reconnectCount")]
    pub reconnect_count: u64,
    /// #7 slice 4: P2P visitors this client last reported
    /// (empty for offline clients and clients without visitors).
    #[serde(rename = "p2pVisitors")]
    pub p2p_visitors: Vec<P2pVisitorInfo>,
}

/// One P2P visitor's last reported state (#7 slice 4), as
/// exposed on `ClientInfo`. Informational only.
#[derive(Serialize)]
pub struct P2pVisitorInfo {
    pub name: String,
    #[serde(rename = "tunnelName")]
    pub tunnel_name: String,
    #[serde(rename = "peerSessionId")]
    pub peer_session_id: String,
    /// `negotiating` / `direct` / `relay` / `failed`.
    pub state: String,
    /// Direct-channel RTT in milliseconds; absent unless the
    /// visitor is `direct` and a pong has been measured.
    #[serde(rename = "rttMs", skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// Seconds since the server received this report, so a
    /// stale `direct` is visible as stale.
    #[serde(rename = "reportedSecsAgo")]
    pub reported_secs_ago: u64,
}

#[derive(Serialize)]
pub struct TunnelInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub tunnel_type: String,
    #[serde(rename = "remoteAddr")]
    pub remote_addr: String,
    #[serde(rename = "localAddr")]
    pub local_addr: String,
    #[serde(rename = "sessionId")]
    pub session_id: String,
    pub status: String,
    /// #10: `config` (registered by the client from its config
    /// file) or `pushed` (registered through the push API).
    pub origin: String,
    /// #4: backend health as last reported by the owning client:
    /// `healthy` / `unhealthy` / `unknown` (no probe result yet, or no
    /// `healthCheck` configured). `offline` when the owning client is
    /// disconnected.
    pub health: String,
    #[serde(rename = "todayTrafficIn")]
    pub today_traffic_in: u64,
    #[serde(rename = "todayTrafficOut")]
    pub today_traffic_out: u64,
    /// #5: cumulative bytes for this tunnel since process start.
    #[serde(rename = "totalTrafficIn")]
    pub total_traffic_in: u64,
    #[serde(rename = "totalTrafficOut")]
    pub total_traffic_out: u64,
    /// #5: cumulative accepted connections for this tunnel.
    #[serde(rename = "connectionsTotal")]
    pub connections_total: u64,
    #[serde(rename = "activeConnections")]
    pub active_connections: usize,
    #[serde(rename = "lastStartTime", skip_serializing_if = "Option::is_none")]
    pub last_start_time: Option<String>,
}

#[derive(Serialize)]
pub struct TunnelTrafficPoint {
    pub date: String,
    #[serde(rename = "trafficIn")]
    pub traffic_in: u64,
    #[serde(rename = "trafficOut")]
    pub traffic_out: u64,
}

#[derive(Serialize)]
pub struct TunnelTrafficResp {
    pub name: String,
    pub unit: &'static str,
    pub granularity: &'static str,
    pub history: Vec<TunnelTrafficPoint>,
}

/// Response for `POST /api/v1/config/reload`.
///
/// `changed` lists the top-level config keys whose values differ between
/// the last applied config and the freshly-read file. An empty list means
/// the file was re-read successfully but contained no observable changes.
/// `changed` is the union of `applied` and `requires_restart`, kept for
/// compatibility (deprecated — prefer the other two).
///
/// `applied` took effect without a restart (token policies, deny/PROXY
/// settings, API keys). `requires_restart` lists differences that need a
/// process restart (`listen`, ports, `root_domain`, gateway settings, the
/// shared login token, …) — they are reported, not applied.
#[derive(Serialize)]
pub struct ConfigReloadResp {
    /// Human-readable list of changed top-level keys, e.g. `["auth", "listen"]`.
    pub changed: Vec<String>,
    /// Changed keys that took effect without a restart.
    pub applied: Vec<String>,
    /// Changed keys that need a process restart to take effect.
    #[serde(rename = "requiresRestart")]
    pub requires_restart: Vec<String>,
}

/// Result of a server-pushed tunnel registration (#10), returned by
/// `POST /api/v1/clients/:sessionId/tunnels` and the `PUT` replace.
/// Write-only secret fields from the request (basic-auth password)
/// are never echoed here or anywhere else in the API.
#[derive(Serialize)]
pub struct PushTunnelResp {
    pub name: String,
    #[serde(rename = "sessionId")]
    pub session_id: String,
    /// Where the tunnel is reachable, as reported by registration
    /// (e.g. `:18080` for TCP, `app.example.com:8080` for HTTP).
    #[serde(rename = "remoteAddr")]
    pub remote_addr: String,
    /// Always `pushed` for a tunnel registered through this API.
    pub origin: &'static str,
}

/// One live connection, as listed by
/// `GET /api/v1/tunnels/:name/connections` (#3, slice 3). Field names
/// match `ConnectionInfo` in `server-ui/src/types/api.ts`.
#[derive(Serialize)]
pub struct ConnectionInfo {
    /// Registry id, unique per server process.
    pub id: String,
    /// Visitor address, e.g. `"1.2.3.4:54321"`.
    #[serde(rename = "remoteAddr")]
    pub remote_addr: String,
    /// The tunnel's local target address, e.g. `"127.0.0.1:3000"`.
    #[serde(rename = "localAddr", skip_serializing_if = "Option::is_none")]
    pub local_addr: Option<String>,
    /// ISO-8601 timestamp when the connection was established.
    #[serde(rename = "connectedAt", skip_serializing_if = "Option::is_none")]
    pub connected_at: Option<String>,
}
