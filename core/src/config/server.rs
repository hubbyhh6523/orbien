use anyhow::{anyhow, Context};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,

    #[serde(default, rename = "quicPort", alias = "quic_port")]
    pub quic_port: u16,

    #[serde(default, rename = "kcpPort", alias = "kcp_port")]
    pub kcp_port: u16,

    #[serde(default, rename = "httpGwPort", alias = "http_gw_port")]
    pub http_gw_port: u16,

    #[serde(default, rename = "httpsGwPort", alias = "https_gw_port")]
    pub https_gw_port: u16,

    #[serde(default, rename = "rootDomain", alias = "root_domain")]
    pub root_domain: String,

    #[serde(default)]
    pub auth: AuthConfig,

    #[serde(
        default = "default_proxy_addr",
        rename = "proxyAddr",
        alias = "proxy_addr"
    )]
    pub proxy_addr: String,

    #[serde(default)]
    pub transport: ServerTransportConfig,

    #[serde(default)]
    pub dashboard: DashboardConfig,

    #[serde(
        default = "default_udp_packet_size",
        rename = "udpPacketSize",
        alias = "udp_packet_size"
    )]
    pub udp_packet_size: usize,

    #[serde(default, rename = "proxyProtocol", alias = "proxy_protocol")]
    pub proxy_protocol: bool,

    #[serde(
        default,
        rename = "proxyProtocolTrustedCidrs",
        alias = "proxy_protocol_trusted_cidrs"
    )]
    pub proxy_protocol_trusted_cidrs: Vec<String>,

    #[serde(default, rename = "denySrcCidrs", alias = "deny_src_cidrs")]
    pub deny_src_cidrs: Vec<String>,

    #[serde(
        default = "default_proxy_protocol_timeout",
        rename = "proxyProtocolTimeoutSecs",
        alias = "proxy_protocol_timeout_secs"
    )]
    pub proxy_protocol_timeout_secs: u64,

    #[serde(default, rename = "udpWorkReadSecs", alias = "udp_work_read_secs")]
    pub udp_work_read_secs: u64,

    #[serde(
        default,
        rename = "workConnTimeoutSecs",
        alias = "work_conn_timeout_secs"
    )]
    pub work_conn_timeout_secs: u64,

    #[serde(
        default,
        rename = "singleClientPerUser",
        alias = "single_client_per_user"
    )]
    pub single_client_per_user: bool,

    #[serde(
        default,
        rename = "ctrlHeartbeatIntervalSecs",
        alias = "ctrl_heartbeat_interval_secs"
    )]
    pub ctrl_heartbeat_interval_secs: u64,

    #[serde(
        default,
        rename = "ctrlHeartbeatTimeoutSecs",
        alias = "ctrl_heartbeat_timeout_secs"
    )]
    pub ctrl_heartbeat_timeout_secs: u64,

    /// Pre-login and visitor resource limits (#13). All defaults are the
    /// approved values; every field is optional in the file.
    #[serde(default)]
    pub limits: LimitsConfig,

    /// #7: master switch for the P2P broker. Default true: the
    /// broker only pairs clients that both advertised `p2p-v2`,
    /// and a client only acts as responder for tunnels it marked
    /// `p2p = { service = true }`, so an idle broker is harmless.
    /// Set false to refuse every P2P pairing request outright.
    /// Read at startup; a config reload does not re-apply it.
    #[serde(default = "default_allow_p2p", rename = "allowP2p", alias = "allow_p2p")]
    pub allow_p2p: bool,
}

fn default_allow_p2p() -> bool {
    true
}

/// Pre-login and visitor resource limits (#13).
///
/// `max_outstanding_data_conns` is the burst *above* the session pool size:
/// the outstanding-`ReqDataConn` cap is `pool_count + burst`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(
        default = "default_pre_login_timeout",
        rename = "preLoginTimeoutSecs",
        alias = "pre_login_timeout_secs"
    )]
    pub pre_login_timeout_secs: u64,

    #[serde(
        default = "default_idle_timeout",
        rename = "idleTimeoutSecs",
        alias = "idle_timeout_secs"
    )]
    pub idle_timeout_secs: u64,

    #[serde(
        default = "default_first_message_max_bytes",
        rename = "firstMessageMaxBytes",
        alias = "first_message_max_bytes"
    )]
    pub first_message_max_bytes: u32,

    #[serde(
        default = "default_pre_login_max_conns",
        rename = "preLoginMaxConns",
        alias = "pre_login_max_conns"
    )]
    pub pre_login_max_conns: usize,

    #[serde(
        default = "default_pre_login_max_conns_per_ip",
        rename = "preLoginMaxConnsPerIp",
        alias = "pre_login_max_conns_per_ip"
    )]
    pub pre_login_max_conns_per_ip: usize,

    #[serde(
        default = "default_max_waiting_visitors",
        rename = "maxWaitingVisitorsPerTunnel",
        alias = "max_waiting_visitors_per_tunnel"
    )]
    pub max_waiting_visitors_per_tunnel: usize,

    #[serde(
        default = "default_max_outstanding_data_conns",
        rename = "maxOutstandingDataConns",
        alias = "max_outstanding_data_conns"
    )]
    pub max_outstanding_data_conns: usize,

    #[serde(
        default = "default_pool_idle_ttl",
        rename = "poolIdleTtlSecs",
        alias = "pool_idle_ttl_secs"
    )]
    pub pool_idle_ttl_secs: u64,

    /// Max tracked visitors per UDP tunnel (#14). The operator's cap;
    /// a client's `maxConnections` can only lower it, never raise it.
    #[serde(
        default = "default_max_udp_visitors",
        rename = "maxUdpVisitorsPerTunnel",
        alias = "max_udp_visitors_per_tunnel"
    )]
    pub max_udp_visitors_per_tunnel: usize,

    /// Max UDP packets/sec from one source IP per tunnel (#14).
    /// 0 = no per-source rate limit.
    #[serde(
        default = "default_udp_pps_per_source",
        rename = "udpPacketsPerSecPerSource",
        alias = "udp_packets_per_sec_per_source"
    )]
    pub udp_packets_per_sec_per_source: u64,

    /// Max UDP packets/sec for one tunnel in total (#14).
    /// 0 = no per-tunnel rate limit.
    #[serde(
        default = "default_udp_pps_per_tunnel",
        rename = "udpPacketsPerSecPerTunnel",
        alias = "udp_packets_per_sec_per_tunnel"
    )]
    pub udp_packets_per_sec_per_tunnel: u64,

    /// Max seconds to read one HTTP gateway request head (#6).
    /// A slow client is cut off at this deadline; 0 = no timeout.
    #[serde(
        default = "default_http_head_timeout",
        rename = "httpHeadTimeoutSecs",
        alias = "http_head_timeout_secs"
    )]
    pub http_head_timeout_secs: u64,

    /// Max concurrent HTTP gateway connections from one source IP (#6).
    /// One visitor cannot exhaust the listener; 0 = no cap.
    #[serde(
        default = "default_http_gw_max_conns_per_ip",
        rename = "httpGwMaxConnsPerIp",
        alias = "http_gw_max_conns_per_ip"
    )]
    pub http_gw_max_conns_per_ip: usize,

    /// Max concurrent HTTP gateway connections per tunnel (#6).
    /// 0 = no cap.
    #[serde(
        default = "default_http_gw_max_conns_per_route",
        rename = "httpGwMaxConnsPerRoute",
        alias = "http_gw_max_conns_per_route"
    )]
    pub http_gw_max_conns_per_route: usize,

    /// Max seconds to read one TCPMUX prefix line (#6 slice 2).
    /// A client that connects and sends nothing is cut off at this
    /// deadline; 0 = no timeout.
    #[serde(
        default = "default_tcpmux_prefix_timeout",
        rename = "tcpMuxPrefixTimeoutSecs",
        alias = "tcp_mux_prefix_timeout_secs"
    )]
    pub tcp_mux_prefix_timeout_secs: u64,

    /// Max concurrent TCPMUX connections from one source IP (#6 slice 2).
    /// One visitor cannot exhaust a shared port; 0 = no cap.
    #[serde(
        default = "default_tcpmux_max_conns_per_ip",
        rename = "tcpMuxMaxConnsPerIp",
        alias = "tcp_mux_max_conns_per_ip"
    )]
    pub tcp_mux_max_conns_per_ip: usize,

    /// Max concurrent TCPMUX connections per tunnel (#6 slice 2).
    /// 0 = no cap.
    #[serde(
        default = "default_tcpmux_max_conns_per_route",
        rename = "tcpMuxMaxConnsPerRoute",
        alias = "tcp_mux_max_conns_per_route"
    )]
    pub tcp_mux_max_conns_per_route: usize,

    /// Max seconds to read one HTTPS gateway ClientHello (#9).
    /// A slow client is cut off at this deadline; 0 = no timeout.
    #[serde(
        default = "default_https_client_hello_timeout",
        rename = "httpsClientHelloTimeoutSecs",
        alias = "https_client_hello_timeout_secs"
    )]
    pub https_client_hello_timeout_secs: u64,

    /// Max concurrent HTTPS gateway connections from one source IP (#9).
    /// One visitor cannot exhaust the listener; 0 = no cap.
    #[serde(
        default = "default_https_gw_max_conns_per_ip",
        rename = "httpsGwMaxConnsPerIp",
        alias = "https_gw_max_conns_per_ip"
    )]
    pub https_gw_max_conns_per_ip: usize,

    /// Max concurrent HTTPS gateway connections per tunnel (#9).
    /// 0 = no cap.
    #[serde(
        default = "default_https_gw_max_conns_per_route",
        rename = "httpsGwMaxConnsPerRoute",
        alias = "https_gw_max_conns_per_route"
    )]
    pub https_gw_max_conns_per_route: usize,

    /// Operator bandwidth cap for every tunnel (#5 slice 2), in Mbps.
    /// The effective rate is the minimum of this, the per-token cap,
    /// and the client's `server`-side value; a client can never raise
    /// it. 0 = no operator cap.
    #[serde(
        default = "default_max_bandwidth",
        rename = "maxBandwidthMbps",
        alias = "max_bandwidth_mbps"
    )]
    pub max_bandwidth_mbps: f64,

    /// Operator cap on concurrent connections per TCP tunnel (#5 slice 2).
    /// The effective cap is the minimum of this, the per-token cap,
    /// and the client's `maxConnections`. 0 = no operator cap.
    #[serde(
        default = "default_max_tcp_conns_per_tunnel",
        rename = "maxTcpConnsPerTcpTunnel",
        alias = "max_tcp_conns_per_tunnel"
    )]
    pub max_tcp_conns_per_tcp_tunnel: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            pre_login_timeout_secs: default_pre_login_timeout(),
            idle_timeout_secs: default_idle_timeout(),
            first_message_max_bytes: default_first_message_max_bytes(),
            pre_login_max_conns: default_pre_login_max_conns(),
            pre_login_max_conns_per_ip: default_pre_login_max_conns_per_ip(),
            max_waiting_visitors_per_tunnel: default_max_waiting_visitors(),
            max_outstanding_data_conns: default_max_outstanding_data_conns(),
            pool_idle_ttl_secs: default_pool_idle_ttl(),
            max_udp_visitors_per_tunnel: default_max_udp_visitors(),
            udp_packets_per_sec_per_source: default_udp_pps_per_source(),
            udp_packets_per_sec_per_tunnel: default_udp_pps_per_tunnel(),
            http_head_timeout_secs: default_http_head_timeout(),
            http_gw_max_conns_per_ip: default_http_gw_max_conns_per_ip(),
            http_gw_max_conns_per_route: default_http_gw_max_conns_per_route(),
            tcp_mux_prefix_timeout_secs: default_tcpmux_prefix_timeout(),
            tcp_mux_max_conns_per_ip: default_tcpmux_max_conns_per_ip(),
            tcp_mux_max_conns_per_route: default_tcpmux_max_conns_per_route(),
            https_client_hello_timeout_secs: default_https_client_hello_timeout(),
            https_gw_max_conns_per_ip: default_https_gw_max_conns_per_ip(),
            https_gw_max_conns_per_route: default_https_gw_max_conns_per_route(),
            max_bandwidth_mbps: default_max_bandwidth(),
            max_tcp_conns_per_tcp_tunnel: default_max_tcp_conns_per_tunnel(),
        }
    }
}

impl LimitsConfig {
    pub fn pre_login_timeout(&self) -> Duration {
        Duration::from_secs(self.pre_login_timeout_secs.max(1))
    }

    pub fn idle_timeout(&self) -> Option<Duration> {
        if self.idle_timeout_secs == 0 {
            None
        } else {
            Some(Duration::from_secs(self.idle_timeout_secs))
        }
    }

    /// Deadline for reading one HTTP gateway request head (#6).
    /// `None` (0 configured) keeps the old behavior of waiting
    /// indefinitely; the default is 10 s, matching the pre-login
    /// timeout.
    pub fn http_head_timeout(&self) -> Option<Duration> {
        if self.http_head_timeout_secs == 0 {
            None
        } else {
            Some(Duration::from_secs(self.http_head_timeout_secs))
        }
    }

    /// Deadline for reading one HTTPS gateway ClientHello (#9).
    /// `None` (0 configured) keeps the old behavior of waiting
    /// indefinitely; the default is 10 s, matching the HTTP head
    /// timeout.
    pub fn https_client_hello_timeout(&self) -> Option<Duration> {
        if self.https_client_hello_timeout_secs == 0 {
            None
        } else {
            Some(Duration::from_secs(self.https_client_hello_timeout_secs))
        }
    }

    /// Deadline for reading one TCPMUX prefix line (#6 slice 2).
    /// `None` (0 configured) waits indefinitely; the default is
    /// 10 s, matching the HTTP gateway head timeout.
    pub fn tcp_mux_prefix_timeout(&self) -> Option<Duration> {
        if self.tcp_mux_prefix_timeout_secs == 0 {
            None
        } else {
            Some(Duration::from_secs(self.tcp_mux_prefix_timeout_secs))
        }
    }

    pub fn pool_idle_ttl(&self) -> Duration {
        Duration::from_secs(self.pool_idle_ttl_secs.max(1))
    }
}

/// Per-token access policy entry.
///
/// `PartialEq` is derived so that `reload_access_policy` can compare
/// the old and new `token_policies` vecs with `!=` (E0369 fix).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TokenPolicy {
    pub token: String,
    #[serde(default, alias = "allowedTunnels")]
    pub allowed_tunnels: Vec<String>,
    #[serde(default, alias = "allowedProtocols")]
    pub allowed_protocols: Vec<String>,
    #[serde(default, alias = "allowedRemotePorts")]
    pub allowed_remote_ports: Vec<u16>,
    /// Domains this token may register http/https tunnels for: exact
    /// names (`app.example.com`) and suffix patterns (`*.example.com`).
    /// Empty means only names under the server `rootDomain` (#11).
    #[serde(default, alias = "allowedDomains")]
    pub allowed_domains: Vec<String>,
    /// Per-token bandwidth cap in Mbps (#5 slice 2). 0 = no per-token
    /// cap; the effective rate is the minimum of this, the global
    /// `limits.maxBandwidthMbps`, and the client's `server`-side value.
    #[serde(default, alias = "maxBandwidthMbps")]
    pub max_bandwidth_mbps: f64,
    /// Per-token cap on concurrent connections per tunnel (#5 slice 2).
    /// 0 = no per-token cap; the effective cap is the minimum of this,
    /// the operator's per-protocol cap, and the client's
    /// `maxConnections`.
    #[serde(default, alias = "maxConnectionsPerTunnel")]
    pub max_connections_per_tunnel: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default = "default_auth_type", rename = "type", alias = "auth_type")]
    pub auth_type: String,
    #[serde(default)]
    pub token: String,
    #[serde(default, alias = "tokenPolicies")]
    pub token_policies: Vec<TokenPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerTransportConfig {
    #[serde(default = "default_tcp_mux", rename = "tcpMux", alias = "tcp_mux")]
    pub tcp_mux: bool,

    #[serde(
        default = "default_tcp_mux_keepalive",
        rename = "muxKeepaliveSecs",
        alias = "mux_keepalive_secs"
    )]
    pub mux_keepalive_secs: i64,

    #[serde(default, rename = "maxConnPool", alias = "max_conn_pool")]
    pub max_conn_pool: i64,

    #[serde(default, rename = "heartbeatTimeout", alias = "heartbeat_timeout")]
    pub heartbeat_timeout: i64,
    #[serde(default)]
    pub quic: QuicOptions,

    #[serde(default)]
    pub tls: ServerTlsConfig,
}

impl Default for ServerTransportConfig {
    fn default() -> Self {
        Self {
            tcp_mux: default_tcp_mux(),
            mux_keepalive_secs: default_tcp_mux_keepalive(),
            max_conn_pool: 0,
            heartbeat_timeout: 0,
            quic: QuicOptions::default(),
            tls: ServerTlsConfig::default(),
        }
    }
}

/// Scope of a dashboard API key (#3, slice 2). `read` keys may only call
/// `GET` (and `HEAD`) endpoints; `read-write` keys may also call `POST` /
/// `PUT` / `DELETE` (reload, kick, delete). Default is `read` — least
/// privilege when the operator omits the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub enum ApiKeyScope {
    #[serde(rename = "read")]
    #[default]
    Read,
    #[serde(rename = "read-write")]
    ReadWrite,
}

impl ApiKeyScope {
    pub fn allows_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// One dashboard API key, as written in the config file (#3, slice 2).
/// The plaintext `key` lives only here (at rest, like `dashboard.password`):
/// the runtime store keeps only its SHA-256 hash — see
/// `server::dashboard::api_keys`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApiKeyConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub scope: ApiKeyScope,
}

/// Minimum key length: 32 characters is the 128-bit bar for a hex key
/// (`openssl rand -hex 16`); operators should use `openssl rand -hex 32`.
pub const API_KEY_MIN_LEN: usize = 32;

/// One dashboard login method (#8). `oidc` is accepted by the parser so
/// configs can be prepared, but rejected by validation until the OIDC
/// backend lands (slice 2) — silently ignoring it would leave an operator
/// believing SSO is on when it is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    Password,
    Webauthn,
    Oidc,
}

/// Dashboard authentication settings (#8): `[dashboard.auth]` in TOML.
/// OIDC provider settings (`dashboard.auth.oidc.*`) join this table in
/// slice 2.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DashboardAuthConfig {
    /// Enabled login methods, e.g. `methods = ["password", "webauthn"]`.
    /// `None` (unset) means the historical default: password + webauthn,
    /// so existing deployments are unchanged. An explicit list gates the
    /// password/Basic and WebAuthn paths; `ORBIEN_BREAK_GLASS=1` in the
    /// server environment re-enables the password path regardless.
    #[serde(default)]
    pub methods: Option<Vec<AuthMethod>>,
}

/// Dashboard web server configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DashboardConfig {
    #[serde(default)]
    pub addr: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub password: String,
    #[serde(default, rename = "webauthnRpId", alias = "webauthn_rp_id")]
    pub webauthn_rp_id: String,
    #[serde(default, rename = "webauthnOrigin", alias = "webauthn_origin")]
    pub webauthn_origin: String,
    #[serde(default, rename = "staticDir", alias = "static_dir")]
    pub static_dir: String,
    /// Path to the TOML config file that was used to start the server.
    /// Stored here so that `POST /api/v1/config/reload` can re-read it
    /// without the caller having to supply the path every time.
    ///
    /// This field is **not** deserialized from the config file itself
    /// (it would be a circular reference); it is injected at startup by
    /// `main.rs` after the config is loaded.
    #[serde(skip)]
    pub config_file: Option<String>,
    /// Explicitly disable authentication — for local dev / CI only.
    /// WARNING: Never set this in production.
    #[serde(default, rename = "disableAuth", alias = "disable_auth")]
    pub disable_auth: bool,
    /// Trusted reverse proxies in front of the dashboard (#3), as IPs or
    /// CIDRs (e.g. `["10.0.0.5", "fd00::/64"]`). When non-empty,
    /// `X-Forwarded-For` / `X-Forwarded-Proto` are trusted — but only from
    /// a direct peer that matches this list — for rate-limit keys and the
    /// `Secure` cookie flag. Empty (default) means direct mode: forwarding
    /// headers are never trusted.
    #[serde(default, rename = "trustedProxies", alias = "trusted_proxies")]
    pub trusted_proxies: Vec<String>,
    /// Optional path for persisting WebAuthn passkeys (M3). When set, passkey
    /// registrations survive dashboard restarts; the file is JSON, written
    /// with 0600 permissions. Sessions themselves remain in-memory by design
    /// (short-lived, restart invalidation is acceptable and safer).
    #[serde(default, rename = "passkeyStorePath", alias = "passkey_store_path")]
    pub passkey_store_path: String,
    /// API keys for programmatic dashboard access (#3, slice 2). Each entry
    /// is `{ name, key, scope }` with scope `read` (default, GET only) or
    /// `read-write`. Keys are sent as `Authorization: Bearer <key>`; the
    /// runtime stores only their SHA-256 hashes. Empty by default.
    #[serde(default, rename = "apiKeys", alias = "api_keys")]
    pub api_keys: Vec<ApiKeyConfig>,
    /// Login-method gating (#8): `[dashboard.auth] methods = [...]`.
    /// Auth changes need a restart (the reload report already classifies
    /// the whole `dashboard` bucket as requiresRestart).
    #[serde(default)]
    pub auth: DashboardAuthConfig,
    /// Public base URL of the dashboard as browsers reach it (#8), e.g.
    /// `https://orbien.example.com`. Single source for the session-cookie
    /// `Secure` flag, the WebAuthn origin (when `webauthnOrigin` is unset)
    /// and, from slice 2, the OIDC redirect URL. Empty = fall back to
    /// `webauthnOrigin` (historical behavior).
    #[serde(default, rename = "externalUrl", alias = "external_url")]
    pub external_url: String,
}

impl DashboardConfig {
    pub fn complete(&mut self) {
        if self.addr.trim().is_empty() {
            self.addr = "127.0.0.1".into();
        }
    }
    pub fn enabled(&self) -> bool {
        self.port > 0
    }
    /// Effective external URL (#8): `externalUrl` when set, else the
    /// historical `webauthnOrigin`.
    pub fn external_url(&self) -> &str {
        let ext = self.external_url.trim();
        if ext.is_empty() {
            self.webauthn_origin.trim()
        } else {
            ext
        }
    }

    pub fn webauthn_enabled(&self) -> bool {
        !self.webauthn_rp_id.trim().is_empty() && !self.external_url().is_empty()
    }

    /// Resolved login methods (#8): the configured list, or the historical
    /// password + webauthn default when unset.
    pub fn auth_methods(&self) -> Vec<AuthMethod> {
        self.auth
            .methods
            .clone()
            .unwrap_or_else(|| vec![AuthMethod::Password, AuthMethod::Webauthn])
    }

    pub fn method_enabled(&self, method: AuthMethod) -> bool {
        self.auth_methods().contains(&method)
    }

    /// Password login / Basic Auth gate (#8): the `password` method, or
    /// the break-glass environment switch the server passes in.
    pub fn password_login_enabled(&self, break_glass: bool) -> bool {
        break_glass || self.method_enabled(AuthMethod::Password)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.enabled() {
            return Ok(());
        }
        // #3: authentication may only be switched off on loopback. Refusing
        // here (instead of only warning) because an unauthenticated dashboard
        // on a reachable address exposes full tunnel/client control.
        if self.disable_auth {
            if !dashboard_addr_is_loopback(&self.addr) {
                anyhow::bail!(
                    "dashboard.disableAuth is true but dashboard.addr is not loopback; refusing to start with authentication disabled on a non-loopback address"
                );
            }
            return Ok(());
        }
        let user = self.user.trim();
        let pass = self.password.trim();
        if user.is_empty() || pass.is_empty() {
            anyhow::bail!(
                "dashboard.user and dashboard.password are required when dashboard.port > 0 \
                 (set dashboard.disableAuth = true to opt out for local dev/testing)"
            );
        }
        // #8: login-method gating must not lock the operator out. Reject
        // empty/duplicate lists, the not-yet-implemented oidc method, and
        // lists with no usable credential behind them (e.g. webauthn-only
        // without WebAuthn configured). Password credentials stay required
        // above: they are the break-glass path even when the password
        // method is off.
        if let Some(methods) = &self.auth.methods {
            if methods.is_empty() {
                anyhow::bail!(
                    "dashboard.auth.methods is empty; nobody could log in (unset it for the password+webauthn default)"
                );
            }
            let mut seen = std::collections::HashSet::new();
            for m in methods {
                if !seen.insert(format!("{m:?}")) {
                    anyhow::bail!("dashboard.auth.methods contains a duplicate entry");
                }
                if *m == AuthMethod::Oidc {
                    anyhow::bail!(
                        "dashboard.auth.methods includes \"oidc\", which is not implemented yet; remove it until OIDC support lands"
                    );
                }
            }
            let usable = methods.contains(&AuthMethod::Password)
                || (methods.contains(&AuthMethod::Webauthn) && self.webauthn_enabled());
            if !usable {
                anyhow::bail!(
                    "dashboard.auth.methods enables no usable login method (webauthn needs webauthnRpId and externalUrl/webauthnOrigin); refusing to start locked out"
                );
            }
        }
        // #8: externalUrl feeds cookie Secure, the WebAuthn origin and the
        // future OIDC redirect; a malformed value must fail fast.
        let ext = self.external_url.trim();
        if !ext.is_empty()
            && (!(ext.starts_with("https://") || ext.starts_with("http://"))
                || ext.chars().any(char::is_whitespace))
        {
            anyhow::bail!(
                "dashboard.externalUrl must be an http:// or https:// URL without whitespace"
            );
        }
        // #3: trusted-proxy entries must parse as IPs or CIDRs, so a typo
        // fails fast at startup instead of silently disabling the feature.
        for entry in &self.trusted_proxies {
            crate::net::Cidr::parse(entry).map_err(|e| {
                anyhow::anyhow!("dashboard.trustedProxies entry {entry:?} is not an IP or CIDR: {e}")
            })?;
        }
        // #3, slice 2: API keys are validated here so a bad key fails
        // startup — and, via `prepare_config`, the whole reload atomically.
        // (When the dashboard is disabled the keys are inert, so there is
        // nothing to validate.)
        let mut names = std::collections::HashSet::new();
        for k in &self.api_keys {
            let name = k.name.trim();
            if name.is_empty() {
                anyhow::bail!("dashboard.apiKeys entry has an empty name");
            }
            if !names.insert(name.to_string()) {
                anyhow::bail!("dashboard.apiKeys has a duplicate name {name:?}");
            }
            if k.key.len() < API_KEY_MIN_LEN {
                anyhow::bail!(
                    "dashboard.apiKeys entry {name:?} key is too short (at least {API_KEY_MIN_LEN} characters; generate one with `openssl rand -hex 32`)"
                );
            }
        }
        Ok(())
    }
}

/// #3: `true` for loopback addresses (and `localhost`). Anything else —
/// including an unparsable hostname — is treated as non-loopback, so the
/// `disableAuth` refusal above fails closed. Brackets are stripped first:
/// the dashboard binds `format!("{addr}:{port}")`, so an IPv6 loopback is
/// spelled `[::1]` in config.
pub fn dashboard_addr_is_loopback(addr: &str) -> bool {
    let addr = addr.trim();
    if addr.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = addr
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(addr);
    bare.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerTlsConfig {
    #[serde(default)]
    pub force: bool,
    #[serde(default, rename = "certFile", alias = "cert_file")]
    pub cert_file: String,
    #[serde(default, rename = "keyFile", alias = "key_file")]
    pub key_file: String,
    #[serde(default, rename = "trustedCaFile", alias = "trusted_ca_file")]
    pub trusted_ca_file: String,
}

fn default_tcp_mux() -> bool {
    true
}
fn default_tcp_mux_keepalive() -> i64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct QuicOptions {
    #[serde(
        default = "default_quic_keepalive",
        rename = "keepalivePeriod",
        alias = "keepalive_period"
    )]
    pub keepalive_period: u64,
    #[serde(
        default = "default_quic_idle",
        rename = "maxIdleTimeout",
        alias = "max_idle_timeout"
    )]
    pub max_idle_timeout: u64,
    #[serde(
        default = "default_quic_streams",
        rename = "maxIncomingStreams",
        alias = "max_incoming_streams"
    )]
    pub max_incoming_streams: u32,
    #[serde(
        default = "default_quic_stream_recv_window",
        rename = "streamRecvWindow",
        alias = "stream_recv_window"
    )]
    pub stream_recv_window: u32,
    #[serde(
        default = "default_quic_conn_recv_window",
        rename = "connRecvWindow",
        alias = "conn_recv_window"
    )]
    pub conn_recv_window: u32,
    #[serde(
        default = "default_quic_send_window",
        rename = "sendWindow",
        alias = "send_window"
    )]
    pub send_window: u64,
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            keepalive_period: default_quic_keepalive(),
            max_idle_timeout: default_quic_idle(),
            max_incoming_streams: default_quic_streams(),
            stream_recv_window: default_quic_stream_recv_window(),
            conn_recv_window: default_quic_conn_recv_window(),
            send_window: default_quic_send_window(),
        }
    }
}

impl QuicOptions {
    pub fn keepalive(&self) -> Duration {
        Duration::from_secs(self.keepalive_period.max(1))
    }
    pub fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.max_idle_timeout.max(1))
    }
}

fn default_listen() -> String {
    format!("{}:{}", default_listen_host(), default_listen_port())
}

fn default_listen_host() -> String {
    "0.0.0.0".into()
}
fn default_listen_port() -> u16 {
    9527
}

fn default_proxy_addr() -> String {
    default_listen_host()
}

fn default_auth_type() -> String {
    "token".into()
}
fn default_quic_keepalive() -> u64 {
    10
}
fn default_quic_idle() -> u64 {
    30
}
fn default_quic_streams() -> u32 {
    1_000
}
fn default_quic_stream_recv_window() -> u32 {
    1024 * 1024
}
fn default_quic_conn_recv_window() -> u32 {
    8 * 1024 * 1024
}
fn default_quic_send_window() -> u64 {
    8 * 1024 * 1024
}
fn default_pre_login_timeout() -> u64 {
    10
}
fn default_idle_timeout() -> u64 {
    3600
}
fn default_first_message_max_bytes() -> u32 {
    4096
}
fn default_pre_login_max_conns() -> usize {
    512
}
fn default_pre_login_max_conns_per_ip() -> usize {
    32
}
fn default_max_waiting_visitors() -> usize {
    32
}
fn default_max_outstanding_data_conns() -> usize {
    8
}
fn default_pool_idle_ttl() -> u64 {
    300
}
fn default_max_udp_visitors() -> usize {
    1024
}
fn default_udp_pps_per_source() -> u64 {
    1000
}
fn default_udp_pps_per_tunnel() -> u64 {
    10_000
}

fn default_http_head_timeout() -> u64 {
    10
}

fn default_http_gw_max_conns_per_ip() -> usize {
    64
}

fn default_http_gw_max_conns_per_route() -> usize {
    256
}

fn default_tcpmux_prefix_timeout() -> u64 {
    10
}

fn default_tcpmux_max_conns_per_ip() -> usize {
    64
}

fn default_tcpmux_max_conns_per_route() -> usize {
    256
}

fn default_https_client_hello_timeout() -> u64 {
    10
}

fn default_https_gw_max_conns_per_ip() -> usize {
    64
}

fn default_https_gw_max_conns_per_route() -> usize {
    256
}

fn default_max_bandwidth() -> f64 {
    0.0
}

fn default_max_tcp_conns_per_tunnel() -> usize {
    0
}

fn default_udp_packet_size() -> usize {
    1500
}
fn default_proxy_protocol_timeout() -> u64 {
    5
}

pub fn parse_host_port(raw: &str, default_port: u16) -> anyhow::Result<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok((default_listen_host(), default_port));
    }

    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid listen address '{raw}': missing ']'"))?;
        if host.is_empty() {
            return Err(anyhow!("invalid listen address '{raw}': empty IPv6 host"));
        }
        let host = format!("[{host}]");
        if after.is_empty() {
            return Ok((host, default_port));
        }
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("invalid listen address '{raw}': expected ':' after ']'"))?;
        if port_str.is_empty() {
            return Ok((host, default_port));
        }
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid listen port in '{raw}'"))?;
        if port == 0 {
            return Ok((host, default_port));
        }
        return Ok((host, port));
    }

    if let Some((host, port_str)) = s.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            if port_str.is_empty() {
                return Ok((host.to_string(), default_port));
            }
            let port: u16 = port_str
                .parse()
                .with_context(|| format!("invalid listen port in '{raw}'"))?;
            if port == 0 {
                return Ok((host.to_string(), default_port));
            }
            return Ok((host.to_string(), port));
        }
    }

    Ok((s.to_string(), default_port))
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            quic_port: 0,
            kcp_port: 0,
            http_gw_port: 0,
            https_gw_port: 0,
            root_domain: String::new(),
            auth: AuthConfig::default(),
            proxy_addr: default_proxy_addr(),
            transport: ServerTransportConfig::default(),
            dashboard: DashboardConfig::default(),
            udp_packet_size: default_udp_packet_size(),
            proxy_protocol: false,
            proxy_protocol_trusted_cidrs: Vec::new(),
            deny_src_cidrs: Vec::new(),
            proxy_protocol_timeout_secs: default_proxy_protocol_timeout(),
            udp_work_read_secs: 0,
            work_conn_timeout_secs: 0,
            single_client_per_user: false,
            ctrl_heartbeat_interval_secs: 0,
            ctrl_heartbeat_timeout_secs: 0,
            limits: LimitsConfig::default(),
            allow_p2p: true,
        }
    }
}

impl ServerConfig {
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let file = super::read_toml_file(path)?;
        let expanded = super::expand_env_placeholders(&file)?;
        let mut cfg: Self = toml::from_str(&expanded)
            .with_context(|| format!("failed to parse config file '{}'", path.display()))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        cfg.resolve_paths(base);
        cfg.complete();
        cfg.validate()?;
        Ok(cfg)
    }

    fn resolve_paths(&mut self, base: &Path) {
        let tls = &mut self.transport.tls;
        tls.cert_file = super::resolve_maybe_relative(base, &tls.cert_file);
        tls.key_file = super::resolve_maybe_relative(base, &tls.key_file);
        tls.trusted_ca_file = super::resolve_maybe_relative(base, &tls.trusted_ca_file);
        if !self.dashboard.static_dir.trim().is_empty() {
            self.dashboard.static_dir =
                super::resolve_maybe_relative(base, &self.dashboard.static_dir);
        }
    }

    pub fn from_defaults() -> Self {
        let mut cfg = Self::default();
        cfg.complete();
        cfg
    }

    pub fn listen_host(&self) -> anyhow::Result<String> {
        Ok(parse_host_port(&self.listen, default_listen_port())?.0)
    }

    pub fn listen_port(&self) -> anyhow::Result<u16> {
        Ok(parse_host_port(&self.listen, default_listen_port())?.1)
    }

    pub fn complete(&mut self) {
        match parse_host_port(&self.listen, default_listen_port()) {
            Ok((host, port)) => {
                self.listen = format!("{host}:{port}");
            }
            Err(_) => {
                self.listen = default_listen();
            }
        }
        if self.proxy_addr.trim().is_empty() {
            self.proxy_addr = self.listen_host().unwrap_or_else(|_| default_listen_host());
        }
        if self.auth.auth_type.trim().is_empty() {
            self.auth.auth_type = default_auth_type();
        }
        if self.udp_packet_size == 0 {
            self.udp_packet_size = default_udp_packet_size();
        }
        self.dashboard.complete();
        if self.transport.max_conn_pool == 0 {
            self.transport.max_conn_pool = 5;
        }
        if self.transport.heartbeat_timeout == 0 {
            self.transport.heartbeat_timeout = if self.transport.tcp_mux { -1 } else { 90 };
        }
        if !self.transport.tls.trusted_ca_file.trim().is_empty() {
            self.transport.tls.force = true;
        }
        if self.udp_work_read_secs == 0 {
            self.udp_work_read_secs = 60;
        }
        if self.work_conn_timeout_secs == 0 {
            self.work_conn_timeout_secs = 10;
        }
        if self.ctrl_heartbeat_interval_secs == 0 {
            self.ctrl_heartbeat_interval_secs = 30;
        }
        if self.ctrl_heartbeat_timeout_secs == 0 {
            self.ctrl_heartbeat_timeout_secs = 90;
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let (listen_host, listen_port) = parse_host_port(&self.listen, default_listen_port())
            .with_context(|| format!("invalid listen '{}'", self.listen))?;

        if self.quic_enabled() && self.kcp_enabled() && self.quic_port == self.kcp_port {
            anyhow::bail!(
                "quicPort and kcpPort both use UDP and must differ (got {})",
                self.quic_port
            );
        }

        if self.http_gw_enabled()
            && tcp_listen_conflicts(
                &listen_host,
                listen_port,
                &self.proxy_addr,
                self.http_gw_port,
            )
        {
            anyhow::bail!(
                "httpGwPort ({}) must not share a TCP listen with listen ({}) \
                 on overlapping addresses (listen host={}, proxyAddr={}). \
                 HTTP gateway and the control/WebSocket listener are separate sockets; \
                 put HTTP on 80 (or another free port), keep control on listen.",
                self.http_gw_port,
                self.listen,
                listen_host,
                self.proxy_addr
            );
        }

        if self.https_gw_enabled()
            && tcp_listen_conflicts(
                &listen_host,
                listen_port,
                &self.proxy_addr,
                self.https_gw_port,
            )
        {
            anyhow::bail!(
                "httpsGwPort ({}) must not share a TCP listen with listen ({}) \
                 on overlapping addresses (listen host={}, proxyAddr={}). \
                 HTTPS visitors and control TLS both start with 0x16; Orbien does not \
                 mux them on one port. Use 443 (or another free port) for HTTPS gateway.",
                self.https_gw_port,
                self.listen,
                listen_host,
                self.proxy_addr
            );
        }

        if self.http_gw_enabled()
            && self.https_gw_enabled()
            && self.http_gw_port == self.https_gw_port
        {
            anyhow::bail!(
                "httpGwPort and httpsGwPort must differ (both set to {})",
                self.http_gw_port
            );
        }

        self.dashboard.validate()?;

        // #13: a zero cap or window would refuse everything (or break
        // QUIC outright); idleTimeoutSecs == 0 is the one deliberate
        // opt-out and means "no idle timeout". The burst above the pool
        // size may be 0 (cap is then exactly pool_count).
        let limits = &self.limits;
        if limits.pre_login_timeout_secs == 0 {
            anyhow::bail!("limits.preLoginTimeoutSecs must be > 0");
        }
        if limits.first_message_max_bytes == 0 {
            anyhow::bail!("limits.firstMessageMaxBytes must be > 0");
        }
        if limits.pre_login_max_conns == 0 {
            anyhow::bail!("limits.preLoginMaxConns must be > 0");
        }
        if limits.pre_login_max_conns_per_ip == 0 {
            anyhow::bail!("limits.preLoginMaxConnsPerIp must be > 0");
        }
        if limits.max_waiting_visitors_per_tunnel == 0 {
            anyhow::bail!("limits.maxWaitingVisitorsPerTunnel must be > 0");
        }
        if limits.pool_idle_ttl_secs == 0 {
            anyhow::bail!("limits.poolIdleTtlSecs must be > 0");
        }
        if limits.max_udp_visitors_per_tunnel == 0 {
            anyhow::bail!("limits.maxUdpVisitorsPerTunnel must be > 0");
        }
        // #5 slice 2: the operator bandwidth cap must be a usable
        // rate; a negative or non-finite value is a config error, not
        // a silent "unlimited" (0 is the explicit unlimited).
        if !limits.max_bandwidth_mbps.is_finite() || limits.max_bandwidth_mbps < 0.0 {
            anyhow::bail!(
                "limits.maxBandwidthMbps must be >= 0 (got {})",
                limits.max_bandwidth_mbps
            );
        }
        let quic = &self.transport.quic;
        if quic.stream_recv_window == 0 {
            anyhow::bail!("transport.quic.streamRecvWindow must be > 0");
        }
        if quic.conn_recv_window == 0 {
            anyhow::bail!("transport.quic.connRecvWindow must be > 0");
        }
        if quic.send_window == 0 {
            anyhow::bail!("transport.quic.sendWindow must be > 0");
        }

        Ok(())
    }

    pub fn quic_enabled(&self) -> bool {
        self.quic_port != 0
    }
    pub fn kcp_enabled(&self) -> bool {
        self.kcp_port != 0
    }
    pub fn http_gw_enabled(&self) -> bool {
        self.http_gw_port != 0
    }
    pub fn https_gw_enabled(&self) -> bool {
        self.https_gw_port != 0
    }

    pub fn udp_work_read_deadline(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.udp_work_read_secs.max(1))
    }

    pub fn work_conn_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.work_conn_timeout_secs.max(1))
    }

    pub fn ctrl_heartbeat_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.ctrl_heartbeat_interval_secs.max(1))
    }

    pub fn ctrl_heartbeat_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.ctrl_heartbeat_timeout_secs.max(1))
    }
}

fn tcp_listen_conflicts(addr_a: &str, port_a: u16, addr_b: &str, port_b: u16) -> bool {
    if port_a == 0 || port_b == 0 || port_a != port_b {
        return false;
    }
    listen_addrs_overlap(addr_a, addr_b)
}

fn listen_addrs_overlap(a: &str, b: &str) -> bool {
    let a = a.trim();
    let b = b.trim();
    if a.is_empty() || b.is_empty() {
        return true;
    }
    if is_unspecified_bind(a) || is_unspecified_bind(b) {
        return true;
    }
    a.eq_ignore_ascii_case(b)
}

fn is_unspecified_bind(addr: &str) -> bool {
    matches!(addr, "0.0.0.0" | "::" | "[::]")
}

#[cfg(test)]
mod tests {
    use super::dashboard_addr_is_loopback;
    use super::{ApiKeyConfig, ApiKeyScope, AuthMethod, DashboardConfig};

    fn enabled_dash(api_keys: Vec<ApiKeyConfig>) -> DashboardConfig {
        DashboardConfig {
            port: 8020,
            user: "admin".into(),
            password: "secret".into(),
            api_keys,
            ..Default::default()
        }
    }

    fn key(name: &str, key: &str, scope: ApiKeyScope) -> ApiKeyConfig {
        ApiKeyConfig {
            name: name.into(),
            key: key.into(),
            scope,
        }
    }

    const LONG_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn loopback_detection() {
        assert!(dashboard_addr_is_loopback("127.0.0.1"));
        assert!(dashboard_addr_is_loopback("::1"));
        assert!(dashboard_addr_is_loopback("[::1]"));
        assert!(dashboard_addr_is_loopback("localhost"));
        assert!(dashboard_addr_is_loopback("  127.0.0.1  "));
        assert!(!dashboard_addr_is_loopback("0.0.0.0"));
        assert!(!dashboard_addr_is_loopback("192.168.1.1"));
        assert!(!dashboard_addr_is_loopback("example.com"));
        assert!(!dashboard_addr_is_loopback("[::]"));
        assert!(!dashboard_addr_is_loopback(""));
    }

    // #3, slice 2: API key validation
    #[test]
    fn api_keys_valid_and_scope_default_is_read() {
        let dash = enabled_dash(vec![key("ops", LONG_KEY, ApiKeyScope::ReadWrite)]);
        assert!(dash.validate().is_ok());
        // Omitted scope deserializes to `read`.
        let parsed: DashboardConfig =
            toml::from_str("port = 8020\nuser = 'a'\npassword = 'b'\n[[apiKeys]]\nname = 'ro'\nkey = '0123456789abcdef0123456789abcdef'\n").unwrap();
        assert_eq!(parsed.api_keys.len(), 1);
        assert_eq!(parsed.api_keys[0].scope, ApiKeyScope::Read);
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn api_keys_reject_short_empty_and_duplicate() {
        assert!(enabled_dash(vec![key("a", "short", ApiKeyScope::Read)])
            .validate()
            .is_err());
        assert!(enabled_dash(vec![key("", LONG_KEY, ApiKeyScope::Read)])
            .validate()
            .is_err());
        assert!(enabled_dash(vec![
            key("dup", LONG_KEY, ApiKeyScope::Read),
            key("dup", LONG_KEY, ApiKeyScope::ReadWrite),
        ])
        .validate()
        .is_err());
    }

    #[test]
    fn api_keys_unknown_scope_rejected_at_parse() {
        let parsed: Result<DashboardConfig, _> = toml::from_str(
            "port = 8020\nuser = 'a'\npassword = 'b'\n[[apiKeys]]\nname = 'x'\nkey = '0123456789abcdef0123456789abcdef'\nscope = 'admin'\n",
        );
        assert!(parsed.is_err());
    }

    #[test]
    fn api_keys_not_validated_when_dashboard_disabled() {
        // Inert keys on a disabled dashboard are not rejected — same
        // treatment as user/password, which are only required when enabled.
        let dash = DashboardConfig {
            api_keys: vec![key("a", "short", ApiKeyScope::Read)],
            ..Default::default()
        };
        assert!(dash.validate().is_ok());
    }

    // #8: login-method gating validation
    #[test]
    fn auth_methods_default_is_password_plus_webauthn() {
        let dash = enabled_dash(vec![]);
        assert_eq!(
            dash.auth_methods(),
            vec![AuthMethod::Password, AuthMethod::Webauthn]
        );
        assert!(dash.validate().is_ok());
        // TOML shape: [dashboard.auth] methods = [...]
        let parsed: DashboardConfig = toml::from_str(
            "port = 8020\nuser = 'a'\npassword = 'b'\nwebauthnRpId = 'example.com'\nexternalUrl = 'https://example.com'\n[auth]\nmethods = ['webauthn']\n",
        )
        .unwrap();
        assert_eq!(parsed.auth_methods(), vec![AuthMethod::Webauthn]);
        assert!(parsed.webauthn_enabled());
        assert!(parsed.validate().is_ok());
        assert!(!parsed.password_login_enabled(false));
        assert!(parsed.password_login_enabled(true)); // break-glass
    }

    #[test]
    fn auth_methods_reject_self_locking() {
        let mut dash = enabled_dash(vec![]);
        dash.auth.methods = Some(vec![]);
        assert!(dash.validate().is_err(), "empty methods");
        dash.auth.methods = Some(vec![AuthMethod::Password, AuthMethod::Password]);
        assert!(dash.validate().is_err(), "duplicate methods");
        dash.auth.methods = Some(vec![AuthMethod::Oidc]);
        assert!(dash.validate().is_err(), "oidc not implemented yet");
        // webauthn-only without WebAuthn configured: nobody could log in.
        dash.auth.methods = Some(vec![AuthMethod::Webauthn]);
        assert!(dash.validate().is_err(), "webauthn-only unconfigured");
        dash.webauthn_rp_id = "example.com".into();
        dash.external_url = "https://example.com".into();
        assert!(dash.validate().is_ok(), "webauthn-only configured");
    }

    #[test]
    fn external_url_validation_and_fallback() {
        let mut dash = enabled_dash(vec![]);
        dash.webauthn_origin = "https://old.example.com".into();
        assert_eq!(dash.external_url(), "https://old.example.com");
        dash.external_url = "https://new.example.com".into();
        assert_eq!(dash.external_url(), "https://new.example.com");
        assert!(dash.validate().is_ok());
        dash.external_url = "example.com".into();
        assert!(dash.validate().is_err());
        dash.external_url = "https://exa mple.com".into();
        assert!(dash.validate().is_err());
    }
}
