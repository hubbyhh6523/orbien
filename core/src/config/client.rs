use super::server::{
    default_tcp_keepalive_idle, default_tcp_keepalive_interval, default_ws_path, parse_host_port,
    tcp_keepalive_settings, validate_tcp_keepalive_ws_path, QuicOptions,
};
use anyhow::{anyhow, Context};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    #[serde(default = "default_server")]
    pub server: String,

    #[serde(default)]
    pub user: String,

    #[serde(default)]
    pub auth: AuthConfig,

    #[serde(default)]
    pub transport: TransportConfig,

    #[serde(default)]
    pub tunnels: Vec<TunnelConfig>,

    #[serde(
        default = "default_udp_packet_size",
        rename = "udpPacketSize",
        alias = "udp_packet_size"
    )]
    pub udp_packet_size: usize,

    /// Max visitor sockets/tasks per UDP tunnel forwarder (#14).
    /// 0 in the config file means the default (see `complete()`).
    #[serde(
        default = "default_udp_max_sessions",
        rename = "udpMaxSessions",
        alias = "udp_max_sessions"
    )]
    pub udp_max_sessions: usize,

    /// #10: accept tunnels pushed by the server (dashboard API
    /// `POST/PUT /api/v1/clients/:sessionId/tunnels`). Default false:
    /// a push makes this client connect to an address chosen by an
    /// API caller, which can turn the client into a pivot into its
    /// local network, so it is opt-in only. Pushed tunnels are
    /// ephemeral — they end with the session, are never written to
    /// this file, and can never select a plugin or replace a tunnel
    /// defined here. Changing this needs a client restart (or
    /// reconnect); `--watch` only hot-reloads `[[tunnels]]`.
    #[serde(default, rename = "allowServerTunnels", alias = "allow_server_tunnels")]
    pub allow_server_tunnels: bool,

    /// #10: local targets a pushed tunnel may point at. Each entry
    /// is an IP or CIDR, optionally with a port or port range:
    /// `"127.0.0.1"`, `"192.168.1.0/24:8080"`, `"::1:3000-3999"`.
    /// Checked against the resolved address when a visitor
    /// connection is dialled (not only when the push arrives), so a
    /// hostname that later resolves elsewhere is still refused.
    /// Empty (the default) means loopback only (`127.0.0.1`, `::1`,
    /// any port) once `allowServerTunnels` is on; `complete()`
    /// fills that in so the effective list is visible. Restrict the
    /// ports too when only some local services may be exposed.
    #[serde(
        default,
        rename = "serverTunnelAllowList",
        alias = "server_tunnel_allow_list"
    )]
    pub server_tunnel_allow_list: Vec<String>,

    /// Direct P2P tunnels (#7): STUN servers, punch budget, relay
    /// fallback and visitor entries. Absent (the default) means no
    /// visitor listeners and no STUN traffic — a tunnel marked
    /// `p2p = { service = true }` can still be paired with, using
    /// the defaults in [`P2pConfig`]. Nothing here sends packets
    /// until a visitor is configured or a peer asks to pair with a
    /// marked tunnel.
    #[serde(default, skip_serializing_if = "P2pConfig::is_default")]
    pub p2p: P2pConfig,

    /// Opt-in log file sink (#70): `[log]`. Absent (the default)
    /// means stdout only, as before; when `log.file` is set the
    /// file is a second sink next to stdout, rotated by size.
    /// Changing it needs a restart — `--watch` only hot-reloads
    /// `[[tunnels]]`. The desktop app ignores the section but
    /// preserves it on save.
    #[serde(default, skip_serializing_if = "super::LogConfig::is_default")]
    pub log: super::LogConfig,
}

/// Default STUN servers for P2P public-address discovery (#7).
/// Only queried when a visitor negotiates or a marked tunnel is
/// paired with; set `p2p.stunServers = []` to disable STUN
/// entirely (same-LAN candidates only).
pub const DEFAULT_STUN_SERVERS: &[&str] = &["stun.cloudflare.com:3478", "stun.l.google.com:19302"];

/// The `[p2p]` section (#7).
///
/// The direct channel is encrypted and authenticated with a
/// per-tunnel shared secret (`secretKey`, Noise NNpsk0): a
/// marked tunnel only pairs with a visitor presenting the same
/// key, and the server cannot read or modify direct traffic.
/// The server still sees pairing metadata (session ids, tunnel
/// name, candidates), both peers learn each other's public IP,
/// and direct traffic bypasses server traffic accounting and
/// operator limits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct P2pConfig {
    /// STUN servers (`host:port`) for public-address discovery.
    /// Absent = [`DEFAULT_STUN_SERVERS`]; an explicit empty list
    /// disables STUN (local interface candidates only, which is
    /// enough on one LAN).
    #[serde(
        default,
        rename = "stunServers",
        alias = "stun_servers",
        skip_serializing_if = "Option::is_none"
    )]
    pub stun_servers: Option<Vec<String>>,

    /// Total budget in seconds for one negotiation attempt:
    /// STUN, broker exchange and hole-punching share this
    /// deadline (not each phase separately). Default 10.
    #[serde(
        default = "default_p2p_timeout_secs",
        rename = "timeoutSecs",
        alias = "timeout_secs"
    )]
    pub timeout_secs: u32,

    /// Whether the UDP hole-punch path is enabled. Default true.
    /// The direct channel is UDP+KCP only (there is no TCP
    /// connect path), so `false` disables direct tunnels:
    /// visitors fall back to relay (or fail), and a marked tunnel
    /// refuses pairing.
    #[serde(default = "default_true", rename = "enableUdp", alias = "enable_udp")]
    pub enable_udp: bool,

    /// Fall back to the server relay when punching fails.
    /// Default true. Relay means the visitor proxies to its
    /// `relayAddr` (the service tunnel's server-side
    /// `remotePort`); without a `relayAddr` there is nothing to
    /// fall back to and the connection fails either way. With
    /// `false` a failed punch always fails the connection.
    #[serde(default = "default_true", rename = "allowRelay", alias = "allow_relay")]
    pub allow_relay: bool,

    /// Visitor entries: local listeners whose connections are
    /// carried to a peer client's marked tunnel over the direct
    /// channel.
    /// Egress pacing for the direct channel: `"off"` (default),
    /// `"auto"`, or a rate (`"32mbps"`, `"4m"` = 4 MiB/s).
    /// Smooths send bursts with a token bucket and corrects the
    /// rate ceiling by queueing delay (RTT minus baseline RTT),
    /// trading a little peak burst for far lower loaded latency.
    #[serde(
        default = "default_pacing",
        rename = "pacing",
        skip_serializing_if = "is_default_pacing"
    )]
    pub pacing: String,

    /// Queueing-delay target for pacing, milliseconds.
    /// Default 30.
    #[serde(
        default = "default_pacing_queue_target_ms",
        rename = "pacingQueueTargetMs",
        alias = "pacing_queue_target_ms",
        skip_serializing_if = "is_default_pacing_queue_target_ms"
    )]
    pub pacing_queue_target_ms: u32,

    /// Pacing compete mode (default true): do not yield the
    /// rate ceiling to cross traffic filling the queue. With
    /// `false` the auto ceiling caps at measured throughput
    /// x 1.1.
    #[serde(
        default = "default_true",
        rename = "pacingCompete",
        alias = "pacing_compete",
        skip_serializing_if = "is_true"
    )]
    pub pacing_compete: bool,

    /// Multipath candidate flows (tsubasa-borrow P3): bind
    /// this many punch sockets per family and keep up to this
    /// many verified flows; data rides the measured-best
    /// flow, a rotating trial flow is probed for loss/RTT,
    /// and switching needs a sustained clear win. Default 1
    /// = historical single-path behaviour, byte-for-byte.
    /// Both peers should set it; a single-path peer simply
    /// never acks path probes and traffic stays primary.
    /// Range 1..=4 (candidate list cap).
    #[serde(
        default = "default_p2p_paths",
        rename = "paths",
        skip_serializing_if = "is_default_p2p_paths"
    )]
    pub paths: u32,

    /// Multipath probe interval, milliseconds. Default 1000.
    /// Each round probes the active flow plus one trial flow
    /// (16-byte datagrams); only used when `paths > 1`.
    #[serde(
        default = "default_path_probe_interval_ms",
        rename = "pathProbeIntervalMs",
        alias = "path_probe_interval_ms",
        skip_serializing_if = "is_default_path_probe_interval_ms"
    )]
    pub path_probe_interval_ms: u32,

    /// FEC under KCP (tsubasa-borrow P4) + reorder window
    /// (P5). Default disabled: plain KCP, byte-for-byte.
    /// Both peers must enable it; the broker negotiates via
    /// the `p2p-fec-v1` capability and an old/disabled peer
    /// downgrades the pair to plain KCP.
    #[serde(default, skip_serializing_if = "P2pFecConfig::is_default")]
    pub fec: P2pFecConfig,

    /// Datagram length padding + send jitter
    /// (tsubasa-borrow P6). Default disabled: plain
    /// datagrams, byte-for-byte. Both peers must enable it;
    /// the broker negotiates via the `p2p-obfs-v1`
    /// capability and an old/disabled peer downgrades the
    /// pair to plain datagrams. Blurs packet lengths (and
    /// optionally timing) only — payload bytes, endpoints
    /// and volume stay visible; not a DPI guarantee.
    #[serde(default, skip_serializing_if = "P2pObfsConfig::is_default")]
    pub obfs: P2pObfsConfig,

    /// Bind punch sockets inside this UDP port range
    /// (`"21000-21063"`, or a single port) instead of
    /// ephemeral ports. For the public-side peer behind a
    /// firewall / cloud security group: allow exactly this
    /// range inbound UDP or probes to the ephemeral punch
    /// port never arrive and Direct always falls back to
    /// relay. Unset (default) = ephemeral, historical
    /// behaviour. A full range falls back to ephemeral with
    /// a warning rather than failing negotiation. Size the
    /// range for concurrent negotiations × `paths` × 2
    /// families; 64 is a sane start.
    #[serde(
        default,
        rename = "punchPortRange",
        alias = "punch_port_range",
        skip_serializing_if = "Option::is_none"
    )]
    pub punch_port_range: Option<String>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub visitors: Vec<P2pVisitorConfig>,
}

/// `[p2p.fec]` section (tsubasa-borrow P4/P5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct P2pFecConfig {
    /// Enable FEC. Default false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// Source packets per generation. Default 16, range
    /// 4..=64.
    #[serde(
        default = "default_fec_gen",
        skip_serializing_if = "is_default_fec_gen"
    )]
    pub gen: u32,
    /// Target residual loss fraction after FEC. Default
    /// 0.001 (0.1%).
    #[serde(
        default = "default_fec_target",
        skip_serializing_if = "is_default_fec_target"
    )]
    pub target: f64,
    /// Repair overhead cap as a fraction of the generation.
    /// Default 0.5.
    #[serde(
        default = "default_fec_max_overhead",
        rename = "maxOverhead",
        alias = "max_overhead",
        skip_serializing_if = "is_default_fec_max_overhead"
    )]
    pub max_overhead: f64,
    /// P5 reorder window, milliseconds. Default 40; 0
    /// disables holding out-of-order packets.
    #[serde(
        default = "default_fec_reorder_ms",
        rename = "reorderMs",
        alias = "reorder_ms",
        skip_serializing_if = "is_default_fec_reorder_ms"
    )]
    pub reorder_ms: u32,
}

impl Default for P2pFecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            gen: default_fec_gen(),
            target: default_fec_target(),
            max_overhead: default_fec_max_overhead(),
            reorder_ms: default_fec_reorder_ms(),
        }
    }
}

impl P2pFecConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// `[p2p.obfs]` section (tsubasa-borrow P6).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct P2pObfsConfig {
    /// Enable padding/jitter. Default false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    /// Bucket upper bounds (bytes on the wire): a datagram
    /// is padded to a uniform random length between its own
    /// size and the smallest bucket that fits. Default
    /// [256, 512, 900, 1250]; strictly increasing, each
    /// 64..=1400 (above ~1400 risks IP fragmentation).
    #[serde(
        default = "default_obfs_pad_buckets",
        rename = "padBuckets",
        alias = "pad_buckets",
        skip_serializing_if = "is_default_obfs_pad_buckets"
    )]
    pub pad_buckets: Vec<u32>,
    /// Uniform random send delay, 0..=jitterMs per datagram.
    /// Default 0 (off). Jittered sends can reorder
    /// datagrams; KCP tolerates it, FEC's reorder window
    /// absorbs most of it.
    #[serde(
        default,
        rename = "jitterMs",
        alias = "jitter_ms",
        skip_serializing_if = "is_zero_u32"
    )]
    pub jitter_ms: u32,
}

impl Default for P2pObfsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pad_buckets: default_obfs_pad_buckets(),
            jitter_ms: 0,
        }
    }
}

impl P2pObfsConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

fn default_obfs_pad_buckets() -> Vec<u32> {
    crate::transport::obfs::DEFAULT_PAD_BUCKETS.to_vec()
}
fn is_default_obfs_pad_buckets(v: &[u32]) -> bool {
    v == crate::transport::obfs::DEFAULT_PAD_BUCKETS
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn default_fec_gen() -> u32 {
    16
}
fn is_default_fec_gen(v: &u32) -> bool {
    *v == 16
}
fn default_fec_target() -> f64 {
    0.001
}
fn is_default_fec_target(v: &f64) -> bool {
    *v == 0.001
}
fn default_fec_max_overhead() -> f64 {
    0.5
}
fn is_default_fec_max_overhead(v: &f64) -> bool {
    *v == 0.5
}
fn default_fec_reorder_ms() -> u32 {
    40
}
fn is_default_fec_reorder_ms(v: &u32) -> bool {
    *v == 40
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            stun_servers: None,
            timeout_secs: default_p2p_timeout_secs(),
            enable_udp: true,
            allow_relay: true,
            pacing: default_pacing(),
            pacing_queue_target_ms: default_pacing_queue_target_ms(),
            pacing_compete: true,
            paths: default_p2p_paths(),
            path_probe_interval_ms: default_path_probe_interval_ms(),
            fec: P2pFecConfig::default(),
            obfs: P2pObfsConfig::default(),
            punch_port_range: None,
            visitors: Vec::new(),
        }
    }
}

impl P2pConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Parsed `punchPortRange`, `None` when unset. Invalid
    /// values are rejected by validation at load; the parse
    /// here is infallible for a validated config.
    pub fn punch_port_range(&self) -> Option<(u16, u16)> {
        self.punch_port_range
            .as_deref()
            .and_then(|s| parse_port_range(s.trim()).ok())
    }

    /// Effective STUN server list (defaults when unset).
    pub fn effective_stun_servers(&self) -> Vec<String> {
        match &self.stun_servers {
            Some(list) => list.clone(),
            None => DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

fn default_pacing() -> String {
    "off".to_string()
}

fn is_default_pacing(v: &str) -> bool {
    v == "off"
}

fn default_pacing_queue_target_ms() -> u32 {
    30
}

fn is_default_pacing_queue_target_ms(v: &u32) -> bool {
    *v == 30
}

fn default_p2p_paths() -> u32 {
    1
}

fn is_default_p2p_paths(v: &u32) -> bool {
    *v == 1
}

fn default_path_probe_interval_ms() -> u32 {
    1000
}

fn is_default_path_probe_interval_ms(v: &u32) -> bool {
    *v == 1000
}

fn default_p2p_timeout_secs() -> u32 {
    10
}

/// One `[[p2p.visitors]]` entry (#7): listen locally, carry
/// connections to `tunnelName` on the client whose session id is
/// `peerSessionId` (visible in the dashboard; the id is stable
/// across reconnects of that client as long as it keeps its
/// config directory).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct P2pVisitorConfig {
    pub name: String,

    /// Listener protocol: `"tcp"` (default) or `"udp"`. Must
    /// match the service tunnel's kind: a `udp` visitor reaches a
    /// `udp` tunnel (datagram boundaries preserved); a `tcp`
    /// visitor reaches a `tcp`/`http`/`https`/`tcpmux` tunnel's
    /// local backend as a raw stream.
    #[serde(default = "default_visitor_protocol")]
    pub protocol: String,

    /// Local listen address. Default loopback — binding wider
    /// exposes the peer's service to your network.
    #[serde(
        default = "default_bind_addr",
        rename = "bindAddr",
        alias = "bind_addr"
    )]
    pub bind_addr: String,

    #[serde(rename = "bindPort", alias = "bind_port")]
    pub bind_port: u16,

    #[serde(rename = "peerSessionId", alias = "peer_session_id")]
    pub peer_session_id: String,

    #[serde(rename = "tunnelName", alias = "tunnel_name")]
    pub tunnel_name: String,

    /// Relay fallback target `host:port` — normally the server
    /// address with the service tunnel's `remotePort`. Used only
    /// when direct negotiation fails and relay is allowed.
    #[serde(default, rename = "relayAddr", alias = "relay_addr")]
    pub relay_addr: String,

    /// Per-visitor override of `p2p.allowRelay`.
    #[serde(
        default,
        rename = "allowRelay",
        alias = "allow_relay",
        skip_serializing_if = "Option::is_none"
    )]
    pub allow_relay: Option<bool>,

    /// Pairing secret for the direct channel (#7): base64 of 32
    /// random bytes (`openssl rand -base64 32`), identical to
    /// the service tunnel's `p2p.secretKey`. Required whenever
    /// the direct path is enabled; the handshake proves
    /// possession of the key and encrypts the channel, so a
    /// visitor without it cannot reach the backend at all.
    #[serde(
        default,
        rename = "secretKey",
        alias = "secret_key",
        skip_serializing_if = "String::is_empty"
    )]
    pub secret_key: String,
}

impl P2pVisitorConfig {
    pub fn relay_allowed(&self, global: bool) -> bool {
        self.allow_relay.unwrap_or(global)
    }

    /// Parsed pairing secret, if configured and valid.
    pub fn secret_key_bytes(&self) -> Option<[u8; 32]> {
        crate::p2p::crypto::parse_secret_key(&self.secret_key).ok()
    }
}

fn default_visitor_protocol() -> String {
    "tcp".into()
}

fn default_bind_addr() -> String {
    "127.0.0.1".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(
        default = "default_auth_type",
        rename = "type",
        alias = "auth_type",
        alias = "authType"
    )]
    pub auth_type: String,
    #[serde(default)]
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    #[serde(default = "default_protocol")]
    pub protocol: String,

    #[serde(
        default = "default_pool_count",
        rename = "poolCount",
        alias = "pool_count"
    )]
    pub pool_count: i32,

    #[serde(default = "default_tcp_mux", rename = "tcpMux", alias = "tcp_mux")]
    pub tcp_mux: bool,

    #[serde(
        default = "default_mux_keepalive_secs",
        rename = "muxKeepaliveSecs",
        alias = "mux_keepalive_secs"
    )]
    pub mux_keepalive_secs: i64,

    #[serde(
        default = "default_heartbeat_interval",
        rename = "heartbeatInterval",
        alias = "heartbeat_interval"
    )]
    pub heartbeat_interval: i64,
    #[serde(
        default = "default_heartbeat_timeout",
        rename = "heartbeatTimeout",
        alias = "heartbeat_timeout"
    )]
    pub heartbeat_timeout: i64,

    /// #68: TCP keepalive idle time (seconds) for the physical
    /// connection to the server. Default 30; 0 disables
    /// keepalive. Changing it needs a restart/reconnect
    /// (`--watch` only hot-reloads `[[tunnels]]`).
    #[serde(
        default = "default_tcp_keepalive_idle",
        rename = "tcpKeepaliveIdle",
        alias = "tcp_keepalive_idle"
    )]
    pub tcp_keepalive_idle: i64,

    /// #68: TCP keepalive probe interval (seconds). Default 10;
    /// 0 keeps the OS default spacing. Ignored when
    /// `tcpKeepaliveIdle` is 0.
    #[serde(
        default = "default_tcp_keepalive_interval",
        rename = "tcpKeepaliveInterval",
        alias = "tcp_keepalive_interval"
    )]
    pub tcp_keepalive_interval: i64,

    /// #68: WebSocket upgrade path when `protocol = "websocket"`.
    /// Default `/~!orbien` (the historical hard-coded value);
    /// must match the server's `transport.wsPath` exactly. An
    /// obscure path only cuts scanner noise — it is not a
    /// security boundary.
    #[serde(default = "default_ws_path", rename = "wsPath", alias = "ws_path")]
    pub ws_path: String,

    /// wss order: TLS first, then the WebSocket upgrade inside
    /// it — the shape HTTPS/PaaS ingresses (and Cloudflare
    /// orange-cloud) speak. Default false keeps the historical
    /// order (plain WS upgrade, TLS inside). Requires
    /// `transport.tls.enable = true`.
    #[serde(default, rename = "wsTls", alias = "ws_tls")]
    pub ws_tls: bool,

    #[serde(default)]
    pub quic: QuicOptions,

    #[serde(default)]
    pub tls: ClientTlsConfig,

    /// Override the per-connection yamux stream concurrency limit.
    /// Defaults to [`orbien_core::transport::MAX_NUM_STREAMS`] (256) when absent.
    /// Set via config key `transport.maxYamuxStreams` / `transport.max_yamux_streams`.
    #[serde(
        default,
        rename = "maxYamuxStreams",
        alias = "max_yamux_streams",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_yamux_streams: Option<usize>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            protocol: default_protocol(),
            pool_count: default_pool_count(),
            tcp_mux: default_tcp_mux(),
            mux_keepalive_secs: default_mux_keepalive_secs(),
            heartbeat_interval: default_heartbeat_interval(),
            heartbeat_timeout: default_heartbeat_timeout(),
            tcp_keepalive_idle: default_tcp_keepalive_idle(),
            tcp_keepalive_interval: default_tcp_keepalive_interval(),
            ws_path: default_ws_path(),
            ws_tls: false,
            quic: QuicOptions::default(),
            tls: ClientTlsConfig::default(),
            max_yamux_streams: None,
        }
    }
}

impl TransportConfig {
    /// #68: resolved keepalive for the physical connection to
    /// the server (`None` = disabled).
    pub fn tcp_keepalive(&self) -> Option<crate::net::TcpKeepaliveSettings> {
        tcp_keepalive_settings(self.tcp_keepalive_idle, self.tcp_keepalive_interval)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientTlsConfig {
    #[serde(default = "default_tls_enable")]
    pub enable: bool,
    #[serde(default, rename = "certFile", alias = "cert_file")]
    pub cert_file: String,
    #[serde(default, rename = "keyFile", alias = "key_file")]
    pub key_file: String,
    #[serde(default, rename = "trustedCaFile", alias = "trusted_ca_file")]
    pub trusted_ca_file: String,
    #[serde(default, rename = "serverName", alias = "server_name")]
    pub server_name: String,
    /// H1 (TOFU): path to the server certificate fingerprint store. When set
    /// (and no trustedCaFile), the client pins the whole server certificate
    /// (SHA-256 of the DER) on first connect and refuses connections if it
    /// ever changes. Empty = legacy insecure skip-verify behaviour (kept
    /// for backward compatibility).
    #[serde(default, rename = "tofuStoreFile", alias = "tofu_store_file")]
    pub tofu_store_file: String,
    /// #12: explicit opt-in to skip server-certificate verification
    /// (the old default). Default false: with TLS on and neither a
    /// trusted CA nor a TOFU store configured, the client refuses to
    /// connect instead of silently trusting any server. Set it only on
    /// networks you control; skipped verification is a MITM hole.
    #[serde(default, rename = "insecureSkipVerify", alias = "insecure_skip_verify")]
    pub insecure_skip_verify: bool,
}

impl Default for ClientTlsConfig {
    fn default() -> Self {
        Self {
            enable: default_tls_enable(),
            cert_file: String::new(),
            key_file: String::new(),
            trusted_ca_file: String::new(),
            server_name: String::new(),
            tofu_store_file: String::new(),
            insecure_skip_verify: false,
        }
    }
}

fn default_tls_enable() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    pub name: String,

    pub protocol: String,

    #[serde(default)]
    pub service: String,

    #[serde(default, rename = "remotePort", alias = "remote_port")]
    pub remote_port: u16,

    #[serde(default)]
    pub domains: Vec<String>,

    #[serde(default)]
    pub locations: Vec<String>,

    #[serde(default, rename = "basicAuthUser", alias = "basic_auth_user")]
    pub basic_auth_user: String,
    #[serde(default, rename = "basicAuthPassword", alias = "basic_auth_password")]
    pub basic_auth_password: String,

    #[serde(default, rename = "hostHeaderRewrite", alias = "host_header_rewrite")]
    pub host_header_rewrite: String,
    #[serde(default, rename = "routeByHTTPUser", alias = "route_by_http_user")]
    pub route_by_http_user: String,

    #[serde(default)]
    pub transport: TunnelTransportConfig,

    #[serde(default)]
    pub plugin: Option<PluginConfig>,

    /// Maximum simultaneous connections allowed for this proxy.
    /// 0 (default) means unlimited.
    /// TCP/HTTP/HTTPS count live streams; UDP counts recent visitor sessions.
    /// For UDP the server's `maxUdpVisitorsPerTunnel` is the hard cap;
    /// this value can only lower it (#14).
    #[serde(default, rename = "maxConnections", alias = "max_connections")]
    pub max_connections: usize,

    /// Per-tunnel backend health check (#4). The client probes the local
    /// `service` with a TCP connect and reports the state (healthy /
    /// unhealthy) to the server; the server gates new visitor connections
    /// on it. Absent = no probing, the tunnel's health stays `unknown`.
    #[serde(default, rename = "healthCheck", alias = "health_check")]
    pub health_check: Option<HealthCheckConfig>,

    /// Per-tunnel P2P settings (#7). Absent (the default) means this
    /// tunnel can never be reached over a direct P2P tunnel: the
    /// client refuses to act as P2P responder for it before any
    /// candidate is reported or any punch is attempted. Marking a
    /// tunnel as a P2P service is the opt-in that lets another
    /// authenticated client ask the broker to pair with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p2p: Option<TunnelP2pConfig>,
}

/// Per-tunnel P2P settings (#7), written as
/// `p2p = { service = true, secretKey = "..." }` inside a
/// `[[tunnels]]` entry. Unknown fields are rejected so a typo
/// cannot silently leave a tunnel unmarked — or marked.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TunnelP2pConfig {
    /// Offer this tunnel's local `service` over direct P2P
    /// tunnels (#7). Default false. Requires `secretKey`:
    /// marking a tunnel without one is a config error, so there
    /// is no window where a marked tunnel accepts
    /// unauthenticated direct connections.
    #[serde(default)]
    pub service: bool,

    /// Pairing secret for the direct channel (#7): base64 of 32
    /// random bytes (`openssl rand -base64 32`). The visitor
    /// must present the identical key; the Noise NNpsk0
    /// handshake authenticates both sides and encrypts the
    /// channel. Anyone holding this key can reach the tunnel's
    /// local backend directly — treat it like a password and
    /// use a distinct key per tunnel.
    #[serde(
        default,
        rename = "secretKey",
        alias = "secret_key",
        skip_serializing_if = "String::is_empty"
    )]
    pub secret_key: String,
}

/// Backend health-check probe settings (#4). Only TCP connects are
/// probed in v1 (`type = "tcp"`); the `type` field stays extensible
/// for later probe kinds. All fields have defaults, so
/// `healthCheck = {}` enables probing with the example values below.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// Probe kind. Only `"tcp"` is accepted in v1.
    #[serde(default = "default_health_check_type", rename = "type")]
    pub probe_type: String,

    /// Seconds between probes. Minimum 1, maximum 3600.
    #[serde(
        default = "default_health_check_interval_secs",
        rename = "intervalSecs",
        alias = "interval_secs"
    )]
    pub interval_secs: u64,

    /// Seconds a single probe may take. Must be smaller than
    /// `interval_secs`; a timeout counts as a failed probe.
    #[serde(
        default = "default_health_check_timeout_secs",
        rename = "timeoutSecs",
        alias = "timeout_secs"
    )]
    pub timeout_secs: u64,

    /// Consecutive failed probes before the tunnel is `unhealthy`.
    #[serde(
        default = "default_health_check_unhealthy_threshold",
        rename = "unhealthyThreshold",
        alias = "unhealthy_threshold"
    )]
    pub unhealthy_threshold: u32,

    /// Consecutive successful probes before an `unhealthy` tunnel is
    /// `healthy` again.
    #[serde(
        default = "default_health_check_healthy_threshold",
        rename = "healthyThreshold",
        alias = "healthy_threshold"
    )]
    pub healthy_threshold: u32,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            probe_type: default_health_check_type(),
            interval_secs: default_health_check_interval_secs(),
            timeout_secs: default_health_check_timeout_secs(),
            unhealthy_threshold: default_health_check_unhealthy_threshold(),
            healthy_threshold: default_health_check_healthy_threshold(),
        }
    }
}

fn default_health_check_type() -> String {
    "tcp".into()
}

fn default_health_check_interval_secs() -> u64 {
    10
}

fn default_health_check_timeout_secs() -> u64 {
    3
}

fn default_health_check_unhealthy_threshold() -> u32 {
    3
}

fn default_health_check_healthy_threshold() -> u32 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginConfig {
    #[serde(rename = "type", alias = "plugin_type", alias = "pluginType")]
    pub plugin_type: String,

    #[serde(default)]
    pub service: String,

    #[serde(default, rename = "certFile", alias = "cert_file")]
    pub cert_file: String,
    #[serde(default, rename = "keyFile", alias = "key_file")]
    pub key_file: String,
    #[serde(default, rename = "hostHeaderRewrite", alias = "host_header_rewrite")]
    pub host_header_rewrite: String,

    #[serde(default, rename = "requestHeaders", alias = "request_headers")]
    pub request_headers: PluginRequestHeaders,

    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,

    /// Allow SOCKS5 targets in loopback/link-local/private ranges (#17).
    /// Default false: those targets are refused. This never allows the
    /// client's own server address; use `allowedTargets` for that.
    #[serde(
        default,
        rename = "allowPrivateTargets",
        alias = "allow_private_targets"
    )]
    pub allow_private_targets: bool,

    /// Destination allow list (#17): CIDR ranges or single IPs that bypass
    /// the default destination refusal. Checked against the resolved IP,
    /// after DNS resolution, and wins over every refusal below.
    #[serde(default, rename = "allowedTargets", alias = "allowed_targets")]
    pub allowed_targets: Vec<String>,

    /// Failed SOCKS5 logins from one source before it is locked out (#17).
    /// 0 disables the lockout.
    #[serde(
        default = "default_socks5_auth_max_failures",
        rename = "authMaxFailures",
        alias = "auth_max_failures"
    )]
    pub auth_max_failures: u32,

    /// How long a locked-out source stays refused, in seconds (#17).
    #[serde(
        default = "default_socks5_auth_lockout_secs",
        rename = "authLockoutSecs",
        alias = "auth_lockout_secs"
    )]
    pub auth_lockout_secs: u64,

    /// Idle timeout for a relayed SOCKS5 connection, in seconds (#17).
    /// 0 disables the idle timeout.
    #[serde(
        default = "default_socks5_idle_timeout_secs",
        rename = "idleTimeoutSecs",
        alias = "idle_timeout_secs"
    )]
    pub idle_timeout_secs: u64,

    /// SOCKS5 UDP ASSOCIATE (#72). Default false (opt-in): enabling it
    /// asks the server to also listen on UDP on the tunnel's
    /// `remotePort` and relay datagrams to this plugin, which only
    /// forwards datagrams from authenticated associations to targets
    /// passing the #17 destination policy. Off by default because it
    /// opens a new public UDP surface on the server.
    #[serde(default, rename = "udpAssociate", alias = "udp_associate")]
    pub udp_associate: bool,
}

impl Default for PluginConfig {
    fn default() -> Self {
        Self {
            plugin_type: String::new(),
            service: String::new(),
            cert_file: String::new(),
            key_file: String::new(),
            host_header_rewrite: String::new(),
            request_headers: PluginRequestHeaders::default(),
            username: String::new(),
            password: String::new(),
            allow_private_targets: false,
            allowed_targets: Vec::new(),
            // Match the serde defaults (#17): a derived Default would
            // give 0s, silently disabling the SOCKS5 login lockout and
            // idle timeout for programmatically built configs (#16).
            auth_max_failures: default_socks5_auth_max_failures(),
            auth_lockout_secs: default_socks5_auth_lockout_secs(),
            idle_timeout_secs: default_socks5_idle_timeout_secs(),
            udp_associate: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginRequestHeaders {
    #[serde(default)]
    pub set: std::collections::HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TunnelTransportConfig {
    #[serde(default)]
    pub bandwidth: f64,

    #[serde(
        default = "default_bandwidth_limit_side",
        rename = "bandwidthLimitSide",
        alias = "bandwidth_limit_side"
    )]
    pub bandwidth_limit_side: String,

    #[serde(
        default,
        rename = "proxyProtocolVersion",
        alias = "proxy_protocol_version"
    )]
    pub proxy_protocol_version: String,
}

fn default_bandwidth_limit_side() -> String {
    "client".into()
}

fn default_auth_type() -> String {
    "token".into()
}

fn default_protocol() -> String {
    "tcp".into()
}

fn default_pool_count() -> i32 {
    1
}

fn default_tcp_mux() -> bool {
    true
}

fn default_mux_keepalive_secs() -> i64 {
    30
}

fn default_heartbeat_interval() -> i64 {
    -1
}

fn default_heartbeat_timeout() -> i64 {
    -1
}

fn default_udp_packet_size() -> usize {
    1500
}

fn default_udp_max_sessions() -> usize {
    1024
}

fn default_socks5_auth_max_failures() -> u32 {
    5
}

fn default_socks5_auth_lockout_secs() -> u64 {
    600
}

fn default_socks5_idle_timeout_secs() -> u64 {
    300
}

fn default_server() -> String {
    "127.0.0.1:9527".into()
}

impl TunnelConfig {
    pub fn service_host_port(&self) -> anyhow::Result<(String, u16)> {
        let raw = self.service.trim();
        if raw.is_empty() {
            return Ok(("127.0.0.1".into(), 0));
        }
        let (host, port) = parse_host_port(raw, 0)
            .map_err(|e| anyhow!("tunnel `{}` invalid service: {e}", self.name))?;
        if port == 0 {
            return Err(anyhow!(
                "tunnel `{}` service must include a port (got {raw:?})",
                self.name
            ));
        }
        if host.is_empty() {
            return Err(anyhow!("tunnel `{}` service has empty host", self.name));
        }
        Ok((host, port))
    }

    pub fn has_plugin(&self) -> bool {
        matches!(
            self.plugin
                .as_ref()
                .map(|p| p.plugin_type.trim().is_empty()),
            Some(false)
        )
    }

    pub fn requires_local_service(&self) -> bool {
        !self.has_plugin()
    }

    /// Whether this tunnel is explicitly offered as a P2P service
    /// (#7). Default-deny: absent table or `service = false` both
    /// refuse.
    pub fn p2p_service(&self) -> bool {
        self.p2p.as_ref().map(|p| p.service).unwrap_or(false)
    }

    /// Parsed pairing secret for a marked tunnel (#7). `None`
    /// when unmarked or the key is missing/invalid — validation
    /// rejects the latter at load, so a marked tunnel reaching
    /// the pairing path always has a key.
    pub fn p2p_secret_key(&self) -> Option<[u8; 32]> {
        self.p2p
            .as_ref()
            .filter(|p| p.service)
            .and_then(|p| crate::p2p::crypto::parse_secret_key(&p.secret_key).ok())
    }
}

/// One `serverTunnelAllowList` entry (#10): an IP or CIDR network,
/// optionally restricted to a port or inclusive port range.
/// Syntax: `127.0.0.1`, `192.168.1.0/24:8080`, `[::1]:3000-3999`,
/// `[fd00::/8]:9000`. A bare IPv6 address needs no brackets, but an
/// IPv6 entry with a port must be bracketed: bare `::1:8080` is
/// the address `::1:8080` (8080 is a valid hex group), not `::1`
/// port 8080.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowTarget {
    network: std::net::IpAddr,
    prefix_len: u8,
    /// Inclusive `(first, last)`; `None` = any port.
    ports: Option<(u16, u16)>,
}

impl AllowTarget {
    pub fn parse(entry: &str) -> anyhow::Result<Self> {
        let raw = entry.trim();
        if raw.is_empty() {
            return Err(anyhow!("empty entry"));
        }
        // Split off an optional `:port` / `:first-last` suffix. The
        // bracketed form is unambiguous; the bare form tries the
        // whole string as an address/network first, so a bare IPv6
        // address is never misread as address+port.
        let (addr_part, ports) = if let Some(rest) = raw.strip_prefix('[') {
            let (inside, after) = rest
                .split_once(']')
                .ok_or_else(|| anyhow!("missing closing bracket"))?;
            let ports = match after.strip_prefix(':') {
                Some(p) => Some(parse_port_range(p)?),
                None if after.is_empty() => None,
                None => return Err(anyhow!("unexpected trailing {after:?}")),
            };
            (inside.to_string(), ports)
        } else if parse_network(raw).is_ok() {
            (raw.to_string(), None)
        } else if let Some((head, tail)) = raw.rsplit_once(':') {
            (head.to_string(), Some(parse_port_range(tail)?))
        } else {
            (raw.to_string(), None)
        };
        let (network, prefix_len) = parse_network(&addr_part)?;
        Ok(Self {
            network,
            prefix_len,
            ports,
        })
    }

    /// Whether a resolved target address may be dialled for a
    /// pushed tunnel. IPv4-mapped IPv6 addresses are compared as
    /// IPv4, so `127.0.0.1` also covers `::ffff:127.0.0.1` (what a
    /// resolver may hand back for `localhost` on a dual-stack
    /// socket) — and a mapped address cannot smuggle a disallowed
    /// IPv4 target past an IPv6 entry either.
    pub fn allows(&self, addr: std::net::SocketAddr) -> bool {
        if let Some((first, last)) = self.ports {
            if !(first..=last).contains(&addr.port()) {
                return false;
            }
        }
        let ip = unmap_ipv4(addr.ip());
        let network = unmap_ipv4(self.network);
        match (network, ip) {
            (std::net::IpAddr::V4(net), std::net::IpAddr::V4(ip)) => {
                prefix_matches(&net.octets(), &ip.octets(), self.prefix_len)
            }
            (std::net::IpAddr::V6(net), std::net::IpAddr::V6(ip)) => {
                prefix_matches(&net.octets(), &ip.octets(), self.prefix_len)
            }
            _ => false,
        }
    }
}

/// Whether any entry allows `addr` (#10). An empty list allows
/// nothing.
pub fn allow_list_allows(list: &[AllowTarget], addr: std::net::SocketAddr) -> bool {
    list.iter().any(|t| t.allows(addr))
}

fn unmap_ipv4(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

fn prefix_matches(network: &[u8], addr: &[u8], prefix_len: u8) -> bool {
    let full_bytes = (prefix_len / 8) as usize;
    if network[..full_bytes] != addr[..full_bytes] {
        return false;
    }
    let rem = prefix_len % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rem);
    network[full_bytes] & mask == addr[full_bytes] & mask
}

fn parse_network(raw: &str) -> anyhow::Result<(std::net::IpAddr, u8)> {
    let (addr_raw, prefix_raw) = match raw.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (raw, None),
    };
    let addr: std::net::IpAddr = addr_raw
        .parse()
        .map_err(|_| anyhow!("not an IP address or CIDR network"))?;
    let max = match addr {
        std::net::IpAddr::V4(_) => 32,
        std::net::IpAddr::V6(_) => 128,
    };
    let prefix_len = match prefix_raw {
        Some(p) => p
            .parse::<u8>()
            .ok()
            .filter(|n| *n <= max)
            .ok_or_else(|| anyhow!("prefix length must be 0..={max}"))?,
        None => max,
    };
    Ok((addr, prefix_len))
}

fn parse_port_range(raw: &str) -> anyhow::Result<(u16, u16)> {
    let parse = |s: &str| -> anyhow::Result<u16> {
        s.parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| anyhow!("invalid port {s:?}"))
    };
    match raw.split_once('-') {
        Some((a, b)) => {
            let (first, last) = (parse(a)?, parse(b)?);
            if first > last {
                return Err(anyhow!("port range {raw:?} is empty"));
            }
            Ok((first, last))
        }
        None => {
            let p = parse(raw)?;
            Ok((p, p))
        }
    }
}

enum LoadMode {
    Runtime,
    Edit,
}

impl ClientConfig {
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        Self::load_with(path, LoadMode::Runtime)
    }

    pub fn load_for_edit(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        Self::load_with(path, LoadMode::Edit)
    }

    fn load_with(path: impl AsRef<Path>, mode: LoadMode) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let file = super::read_toml_file(path)?;
        let expanded = match mode {
            LoadMode::Runtime => Some(super::expand_env_placeholders(&file)?),
            LoadMode::Edit => {
                super::env::reject_env_placeholders(&file)?;
                None
            }
        };
        let text = expanded.as_deref().unwrap_or(file.as_str());
        let mut cfg: Self = toml::from_str(text)
            .with_context(|| format!("failed to parse config file '{}'", path.display()))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        if matches!(mode, LoadMode::Runtime) {
            cfg.resolve_paths(base);
        }
        cfg.complete();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn prepare_runtime(&mut self, config_path: &Path) {
        let base = config_path.parent().unwrap_or_else(|| Path::new("."));
        self.resolve_paths(base);
        self.complete();
    }

    fn resolve_paths(&mut self, base: &Path) {
        let tls = &mut self.transport.tls;
        tls.cert_file = super::resolve_maybe_relative(base, &tls.cert_file);
        tls.key_file = super::resolve_maybe_relative(base, &tls.key_file);
        tls.trusted_ca_file = super::resolve_maybe_relative(base, &tls.trusted_ca_file);
        // #16: the pin store was missing here, so a relative
        // tofuStoreFile resolved against the process working directory
        // — launching from a different directory pinned to a different
        // file, silently defeating the pin.
        tls.tofu_store_file = super::resolve_maybe_relative(base, &tls.tofu_store_file);
        for t in &mut self.tunnels {
            if let Some(ref mut plugin) = t.plugin {
                plugin.cert_file = super::resolve_maybe_relative(base, &plugin.cert_file);
                plugin.key_file = super::resolve_maybe_relative(base, &plugin.key_file);
            }
        }
        self.log.resolve_relative(base);
    }

    pub fn complete(&mut self) {
        if matches!(self.protocol().ok(), Some(crate::transport::Protocol::Quic)) {
            self.transport.tcp_mux = false;
            self.transport.tls.enable = true;
        }

        if !self.transport.tcp_mux {
            if self.transport.heartbeat_interval < 0 {
                self.transport.heartbeat_interval = 30;
            }
            if self.transport.heartbeat_timeout < 0 {
                self.transport.heartbeat_timeout = 90;
            }
        }

        if self.auth.auth_type.trim().is_empty() {
            self.auth.auth_type = default_auth_type();
        }

        if self.udp_packet_size == 0 {
            self.udp_packet_size = default_udp_packet_size();
        }

        if self.udp_max_sessions == 0 {
            self.udp_max_sessions = default_udp_max_sessions();
        }

        if self.transport.tls.server_name.trim().is_empty() {
            if let Ok(host) = self.server_host() {
                self.transport.tls.server_name = host;
            }
        }

        // #10: an opted-in client with no explicit allow-list may
        // only be pointed at loopback. Filled in here so the
        // effective list is what every later reader sees.
        if self.allow_server_tunnels && self.server_tunnel_allow_list.is_empty() {
            self.server_tunnel_allow_list = vec!["127.0.0.1".into(), "::1".into()];
        }
    }

    /// #10: the parsed `serverTunnelAllowList`. Entries are
    /// validated at load; a parse failure here (programmatically
    /// built config that skipped `validate`) yields an empty list,
    /// which allows nothing — fail closed.
    pub fn server_tunnel_targets(&self) -> Vec<AllowTarget> {
        self.server_tunnel_allow_list
            .iter()
            .filter_map(|e| AllowTarget::parse(e).ok())
            .collect()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.server.trim().is_empty() {
            return Err(anyhow!("server is required (host:port)"));
        }
        let (host, port) = parse_host_port(&self.server, 9527)
            .map_err(|e| anyhow!("invalid server {:?}: {e}", self.server))?;
        if host.is_empty() {
            return Err(anyhow!("server host is empty"));
        }
        if port == 0 {
            return Err(anyhow!("server port must be > 0"));
        }
        let _ = self.protocol()?;
        if self.transport.pool_count < 1 {
            return Err(anyhow!(
                "transport.poolCount must be >= 1, got {}",
                self.transport.pool_count
            ));
        }
        validate_tcp_keepalive_ws_path(
            self.transport.tcp_keepalive_idle,
            self.transport.tcp_keepalive_interval,
            &self.transport.ws_path,
        )?;
        if self.transport.ws_tls && !self.transport.tls.enable {
            return Err(anyhow!(
                "transport.wsTls=true requires transport.tls.enable=true"
            ));
        }
        if self.udp_packet_size == 0 || self.udp_packet_size > 65535 {
            return Err(anyhow!(
                "udpPacketSize out of range: {}",
                self.udp_packet_size
            ));
        }
        // #10: allow-list entries must parse at load, not at push
        // time — a typo must fail the config, not silently allow
        // nothing (or, worse, be ignored while the operator believes
        // a restriction is in place).
        for entry in &self.server_tunnel_allow_list {
            AllowTarget::parse(entry)
                .map_err(|e| anyhow!("invalid serverTunnelAllowList entry {entry:?}: {e}"))?;
        }
        self.validate_p2p()?;
        self.log.validate()?;
        if self.transport.heartbeat_timeout > 0
            && self.transport.heartbeat_interval > 0
            && self.transport.heartbeat_timeout < self.transport.heartbeat_interval
        {
            return Err(anyhow!(
                "heartbeatTimeout ({}) must be >= heartbeatInterval ({})",
                self.transport.heartbeat_timeout,
                self.transport.heartbeat_interval
            ));
        }
        // #2 slice 2: the client `--watch` diff is keyed by tunnel name,
        // so a duplicated name is ambiguous — reject it instead of
        // silently keeping one of them.
        let mut seen_names = std::collections::HashSet::new();
        for t in &self.tunnels {
            if t.name.trim().is_empty() {
                return Err(anyhow!("tunnel name is required"));
            }
            if !seen_names.insert(t.name.clone()) {
                return Err(anyhow!("duplicate tunnel name `{}`", t.name));
            }
            let proto = t.protocol.trim().to_ascii_lowercase();
            if !matches!(proto.as_str(), "tcp" | "udp" | "http" | "https" | "tcpmux") {
                return Err(anyhow!(
                    "tunnel `{}` unsupported protocol {:?}",
                    t.name,
                    t.protocol
                ));
            }
            if !t.transport.bandwidth.is_finite() || t.transport.bandwidth < 0.0 {
                return Err(anyhow!(
                    "tunnel `{}` invalid bandwidth {}",
                    t.name,
                    t.transport.bandwidth
                ));
            }
            let side = t.transport.bandwidth_limit_side.trim().to_ascii_lowercase();
            if !side.is_empty() && side != "client" && side != "server" {
                return Err(anyhow!(
                    "tunnel `{}` invalid bandwidthLimitSide {:?}",
                    t.name,
                    t.transport.bandwidth_limit_side
                ));
            }
            // #4: a health check probes the local TCP service, so it
            // only makes sense on tcp/tcpmux/http/https tunnels with a
            // local backend. UDP has no TCP service to connect to, and
            // a plugin tunnel's backend is the plugin itself — reject
            // both at load instead of silently never probing.
            if let Some(hc) = &t.health_check {
                if proto == "udp" {
                    return Err(anyhow!(
                        "tunnel `{}` healthCheck is not supported for udp tunnels",
                        t.name
                    ));
                }
                if t.has_plugin() {
                    return Err(anyhow!(
                        "tunnel `{}` healthCheck is not supported for plugin tunnels",
                        t.name
                    ));
                }
                Self::validate_health_check(t.name.as_str(), hc)?;
            }
            // #7: a P2P direct tunnel attaches straight to the local
            // `service`, bypassing any plugin — marking a plugin
            // tunnel as a P2P service would silently expose the
            // backend the plugin was supposed to front. Reject at
            // load, like healthCheck on plugin tunnels.
            if t.p2p_service() && t.has_plugin() {
                return Err(anyhow!(
                    "tunnel `{}` p2p.service is not supported for plugin tunnels",
                    t.name
                ));
            }
            // #7 slice 3: a marked tunnel must carry the pairing
            // secret — there is no unauthenticated direct mode.
            // (Configs marked during the slice-2 window need a
            // secretKey added; the error says so.)
            if let Some(p2p) = &t.p2p {
                if p2p.service {
                    crate::p2p::crypto::parse_secret_key(&p2p.secret_key).map_err(|e| {
                        anyhow!(
                            "tunnel `{}` p2p.secretKey is required when p2p.service is true: {e}",
                            t.name
                        )
                    })?;
                } else if !p2p.secret_key.trim().is_empty() {
                    return Err(anyhow!(
                        "tunnel `{}` p2p.secretKey is set but p2p.service is not true",
                        t.name
                    ));
                }
            }
            match proto.as_str() {
                // #6 slice 2: a tcpmux tunnel is a TCP tunnel whose
                // remote port is shared via the prefix protocol, so it
                // validates exactly like tcp (remotePort required,
                // local service, plugin rules).
                "tcp" | "udp" | "tcpmux" => {
                    if t.remote_port == 0 {
                        return Err(anyhow!(
                            "tunnel `{}` remotePort is required for {}",
                            t.name,
                            proto
                        ));
                    }
                    if t.requires_local_service() {
                        let _ = t.service_host_port()?;
                    }
                    if let Some(plugin) = &t.plugin {
                        Self::validate_tcp_tunnel_plugin(t.name.as_str(), plugin)?;
                    }
                }
                "http" | "https" => {
                    if t.domains.is_empty() {
                        return Err(anyhow!(
                            "tunnel `{}` domains is required for {}",
                            t.name,
                            proto
                        ));
                    }
                    if t.requires_local_service() {
                        let _ = t.service_host_port()?;
                    }
                    if let Some(plugin) = &t.plugin {
                        Self::validate_https_tunnel_plugin(t.name.as_str(), plugin)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn validate_health_check(name: &str, hc: &HealthCheckConfig) -> anyhow::Result<()> {
        if !hc.probe_type.trim().eq_ignore_ascii_case("tcp") {
            return Err(anyhow!(
                "tunnel `{name}` healthCheck.type {:?} is unsupported (only \"tcp\")",
                hc.probe_type
            ));
        }
        if hc.interval_secs < 1 || hc.interval_secs > 3600 {
            return Err(anyhow!(
                "tunnel `{name}` healthCheck.intervalSecs must be 1..=3600, got {}",
                hc.interval_secs
            ));
        }
        if hc.timeout_secs == 0 || hc.timeout_secs >= hc.interval_secs {
            return Err(anyhow!(
                "tunnel `{name}` healthCheck.timeoutSecs ({}) must be > 0 and < intervalSecs ({})",
                hc.timeout_secs,
                hc.interval_secs
            ));
        }
        if hc.unhealthy_threshold < 1 {
            return Err(anyhow!(
                "tunnel `{name}` healthCheck.unhealthyThreshold must be >= 1, got {}",
                hc.unhealthy_threshold
            ));
        }
        if hc.healthy_threshold < 1 {
            return Err(anyhow!(
                "tunnel `{name}` healthCheck.healthyThreshold must be >= 1, got {}",
                hc.healthy_threshold
            ));
        }
        Ok(())
    }

    fn validate_tcp_tunnel_plugin(name: &str, plugin: &PluginConfig) -> anyhow::Result<()> {
        let pt = plugin.plugin_type.trim().to_ascii_lowercase();
        if pt.is_empty() {
            return Ok(());
        }
        match pt.as_str() {
            "socks5" => Self::validate_socks5_plugin_fields(name, plugin),
            other => Err(anyhow!(
                "tunnel `{}` unsupported plugin.type {:?}",
                name,
                other
            )),
        }
    }

    fn validate_https_tunnel_plugin(name: &str, plugin: &PluginConfig) -> anyhow::Result<()> {
        let pt = plugin.plugin_type.trim().to_ascii_lowercase();
        if pt.is_empty() {
            return Ok(());
        }
        match pt.as_str() {
            "tls-term" => {
                if plugin.service.trim().is_empty() {
                    return Err(anyhow!(
                        "tunnel `{}` plugin.service is required for tls-term",
                        name
                    ));
                }
                let (h, p) = parse_host_port(&plugin.service, 0)
                    .map_err(|e| anyhow!("tunnel `{}` invalid plugin.service: {e}", name))?;
                if h.is_empty() || p == 0 {
                    return Err(anyhow!(
                        "tunnel `{}` plugin.service must be host:port",
                        name
                    ));
                }
                Ok(())
            }
            other => Err(anyhow!(
                "tunnel `{}` unsupported plugin.type {:?}",
                name,
                other
            )),
        }
    }

    fn validate_socks5_plugin_fields(name: &str, plugin: &PluginConfig) -> anyhow::Result<()> {
        let user = plugin.username.trim();
        let pass = plugin.password.trim();
        if user.is_empty() || pass.is_empty() {
            return Err(anyhow!(
                "tunnel `{}` socks5 requires username and password",
                name
            ));
        }
        // #17: short passwords warn at startup (see
        // `ClientConfig::risk_warnings`); a later release will refuse them.
        for entry in &plugin.allowed_targets {
            crate::net::Cidr::parse(entry).map_err(|e| {
                anyhow!(
                    "tunnel `{}` socks5 allowedTargets entry {entry:?} is not a CIDR or IP: {e}",
                    name
                )
            })?;
        }
        Ok(())
    }

    pub fn server_host(&self) -> anyhow::Result<String> {
        Ok(parse_host_port(&self.server, 9527)?.0)
    }

    pub fn server_port(&self) -> anyhow::Result<u16> {
        Ok(parse_host_port(&self.server, 9527)?.1)
    }

    pub fn tls_server_name(&self) -> String {
        let sn = self.transport.tls.server_name.trim();
        if sn.is_empty() {
            self.server_host().unwrap_or_else(|_| "localhost".into())
        } else {
            sn.to_string()
        }
    }

    pub fn server_endpoint(&self) -> String {
        self.server.trim().to_string()
    }

    pub fn protocol(&self) -> anyhow::Result<crate::transport::Protocol> {
        crate::transport::Protocol::parse(&self.transport.protocol).ok_or_else(|| {
            anyhow::anyhow!(
                "unsupported transport.protocol {:?}, use tcp|quic|websocket|kcp",
                self.transport.protocol
            )
        })
    }

    pub fn uses_yamux(&self) -> bool {
        self.transport.tcp_mux
            && matches!(
                self.protocol().ok(),
                Some(
                    crate::transport::Protocol::Tcp
                        | crate::transport::Protocol::Websocket
                        | crate::transport::Protocol::Kcp
                )
            )
    }

    // ── P2P (#7) ────────────────────────────────────────────────────────────

    /// Whether the UDP hole-punch path is enabled for P2P tunnels.
    pub fn p2p_enable_udp(&self) -> bool {
        self.p2p.enable_udp
    }

    /// Effective STUN servers (defaults unless explicitly set;
    /// an explicit empty list means local-only candidates).
    pub fn p2p_stun_servers(&self) -> Vec<String> {
        self.p2p.effective_stun_servers()
    }

    /// Total negotiation budget in seconds (validated 1..=60).
    pub fn p2p_timeout_secs(&self) -> u32 {
        self.p2p.timeout_secs
    }

    fn validate_p2p(&self) -> anyhow::Result<()> {
        let p2p = &self.p2p;
        crate::transport::pacing::PacingMode::parse(&p2p.pacing)
            .map_err(|e| anyhow!("p2p.pacing: {e}"))?;
        if !(1..=1000).contains(&p2p.pacing_queue_target_ms) {
            return Err(anyhow!(
                "p2p.pacingQueueTargetMs must be 1..=1000, got {}",
                p2p.pacing_queue_target_ms
            ));
        }
        if !(1..=4).contains(&p2p.paths) {
            return Err(anyhow!("p2p.paths must be 1..=4, got {}", p2p.paths));
        }
        if !(100..=60_000).contains(&p2p.path_probe_interval_ms) {
            return Err(anyhow!(
                "p2p.pathProbeIntervalMs must be 100..=60000, got {}",
                p2p.path_probe_interval_ms
            ));
        }
        if !(4..=64).contains(&p2p.fec.gen) {
            return Err(anyhow!("p2p.fec.gen must be 4..=64, got {}", p2p.fec.gen));
        }
        if !(0.0..0.1).contains(&p2p.fec.target) || p2p.fec.target == 0.0 {
            return Err(anyhow!(
                "p2p.fec.target must be in (0, 0.1), got {}",
                p2p.fec.target
            ));
        }
        if !(0.0..=2.0).contains(&p2p.fec.max_overhead) {
            return Err(anyhow!(
                "p2p.fec.maxOverhead must be 0..=2, got {}",
                p2p.fec.max_overhead
            ));
        }
        if p2p.fec.reorder_ms > 1000 {
            return Err(anyhow!(
                "p2p.fec.reorderMs must be 0..=1000, got {}",
                p2p.fec.reorder_ms
            ));
        }
        if p2p.obfs.pad_buckets.is_empty()
            || p2p
                .obfs
                .pad_buckets
                .iter()
                .any(|b| !(64..=1400).contains(b))
            || p2p.obfs.pad_buckets.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(anyhow!(
                "p2p.obfs.padBuckets must be strictly increasing, each 64..=1400, got {:?}",
                p2p.obfs.pad_buckets
            ));
        }
        if p2p.obfs.jitter_ms > 1000 {
            return Err(anyhow!(
                "p2p.obfs.jitterMs must be 0..=1000, got {}",
                p2p.obfs.jitter_ms
            ));
        }
        if let Some(range) = &p2p.punch_port_range {
            let (lo, hi) = parse_port_range(range.trim())
                .map_err(|e| anyhow!("p2p.punchPortRange {range:?}: {e}"))?;
            if u32::from(hi) - u32::from(lo) + 1 > 4096 {
                return Err(anyhow!(
                    "p2p.punchPortRange {range:?} spans more than 4096 ports"
                ));
            }
        }
        if !(1..=60).contains(&p2p.timeout_secs) {
            return Err(anyhow!(
                "p2p.timeoutSecs must be 1..=60, got {}",
                p2p.timeout_secs
            ));
        }
        if let Some(servers) = &p2p.stun_servers {
            for s in servers {
                let (host, port) = parse_host_port(s.trim(), 0)
                    .map_err(|e| anyhow!("invalid p2p.stunServers entry {s:?}: {e}"))?;
                if host.is_empty() || port == 0 {
                    return Err(anyhow!(
                        "invalid p2p.stunServers entry {s:?}: host:port required"
                    ));
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        let mut seen_binds = std::collections::HashSet::new();
        for v in &p2p.visitors {
            if v.name.trim().is_empty() {
                return Err(anyhow!("p2p visitor name is required"));
            }
            if !seen.insert(v.name.clone()) {
                return Err(anyhow!("duplicate p2p visitor name `{}`", v.name));
            }
            let proto = v.protocol.trim().to_ascii_lowercase();
            if proto != "tcp" && proto != "udp" {
                return Err(anyhow!(
                    "p2p visitor `{}` unsupported protocol {:?} (tcp|udp)",
                    v.name,
                    v.protocol
                ));
            }
            if v.bind_port == 0 {
                return Err(anyhow!("p2p visitor `{}` bindPort is required", v.name));
            }
            let bind_ip: std::net::IpAddr = v.bind_addr.trim().parse().map_err(|_| {
                anyhow!(
                    "p2p visitor `{}` bindAddr {:?} is not an IP address",
                    v.name,
                    v.bind_addr
                )
            })?;
            if !seen_binds.insert((proto.clone(), bind_ip, v.bind_port)) {
                return Err(anyhow!(
                    "p2p visitor `{}` bind {}:{} ({}) duplicates another visitor",
                    v.name,
                    bind_ip,
                    v.bind_port,
                    proto
                ));
            }
            if v.peer_session_id.trim().is_empty() {
                return Err(anyhow!(
                    "p2p visitor `{}` peerSessionId is required",
                    v.name
                ));
            }
            if v.tunnel_name.trim().is_empty()
                || v.tunnel_name
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(anyhow!(
                    "p2p visitor `{}` tunnelName is required and must not contain whitespace",
                    v.name
                ));
            }
            if !v.relay_addr.trim().is_empty() {
                let (host, port) = parse_host_port(v.relay_addr.trim(), 0)
                    .map_err(|e| anyhow!("p2p visitor `{}` invalid relayAddr: {e}", v.name))?;
                if host.is_empty() || port == 0 {
                    return Err(anyhow!(
                        "p2p visitor `{}` relayAddr must be host:port",
                        v.name
                    ));
                }
            }
            // #7 slice 3: the direct handshake needs the pairing
            // secret. A relay-only visitor (enableUdp = false)
            // never handshakes, so the key is optional there —
            // but a malformed one is still a config error.
            if p2p.enable_udp || !v.secret_key.trim().is_empty() {
                crate::p2p::crypto::parse_secret_key(&v.secret_key)
                    .map_err(|e| anyhow!("p2p visitor `{}` secretKey is required: {e}", v.name))?;
            }
            // A visitor that can neither punch nor relay can never
            // carry a connection; fail at load instead of listening
            // and refusing everything.
            let has_relay = v.relay_allowed(p2p.allow_relay) && !v.relay_addr.trim().is_empty();
            if !p2p.enable_udp && !has_relay {
                return Err(anyhow!(
                    "p2p visitor `{}`: p2p.enableUdp is false and no relay fallback is configured",
                    v.name
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ClientConfig {
        ClientConfig {
            server: "example.com:9527".into(),
            user: "alice".into(),
            auth: AuthConfig {
                auth_type: "token".into(),
                token: "secret".into(),
            },
            transport: TransportConfig::default(),
            tunnels: vec![],
            udp_packet_size: 1500,
            udp_max_sessions: default_udp_max_sessions(),
            allow_server_tunnels: false,
            server_tunnel_allow_list: Vec::new(),
            p2p: Default::default(),
            log: Default::default(),
        }
    }

    #[test]
    fn server_endpoint_formats() {
        let cfg = sample();
        assert_eq!(cfg.server_endpoint(), "example.com:9527");
    }

    #[test]
    fn plugin_default_matches_serde_defaults() {
        // Programmatic construction must not disable the SOCKS5 login
        // lockout / idle timeout that serde defaults enable (#16, #17).
        let pl = PluginConfig::default();
        assert_eq!(pl.auth_max_failures, 5);
        assert_eq!(pl.auth_lockout_secs, 600);
        assert_eq!(pl.idle_timeout_secs, 300);
        let parsed: PluginConfig = toml::from_str("type = \"socks5\"\n").unwrap();
        // #72: UDP ASSOCIATE is opt-in; absent means off.
        assert!(!pl.udp_associate);
        assert!(!parsed.udp_associate);
        let parsed: PluginConfig =
            toml::from_str("type = \"socks5\"\nudpAssociate = true\n").unwrap();
        assert!(parsed.udp_associate);
        assert_eq!(parsed.auth_max_failures, pl.auth_max_failures);
        assert_eq!(parsed.auth_lockout_secs, pl.auth_lockout_secs);
        assert_eq!(parsed.idle_timeout_secs, pl.idle_timeout_secs);
    }

    #[test]
    fn prepare_runtime_resolves_relative_tofu_store() {
        // #16: a relative tofuStoreFile must resolve against the config
        // file's directory like cert/key/CA, not the process CWD.
        let mut cfg = sample();
        cfg.transport.tls.tofu_store_file = "tofu-store.txt".into();
        cfg.transport.tls.trusted_ca_file = "ca.pem".into();
        cfg.prepare_runtime(Path::new("cfgdir/orbien.toml"));
        assert_eq!(
            Path::new(&cfg.transport.tls.tofu_store_file),
            Path::new("cfgdir").join("tofu-store.txt")
        );
        assert_eq!(
            Path::new(&cfg.transport.tls.trusted_ca_file),
            Path::new("cfgdir").join("ca.pem")
        );
        // Absolute and empty values pass through untouched.
        let abs = std::env::temp_dir().join("orbien-pins.txt");
        let mut cfg = sample();
        cfg.transport.tls.tofu_store_file = abs.to_string_lossy().into_owned();
        cfg.prepare_runtime(Path::new("cfgdir/orbien.toml"));
        assert_eq!(Path::new(&cfg.transport.tls.tofu_store_file), abs);
        let mut cfg = sample();
        cfg.prepare_runtime(Path::new("cfgdir/orbien.toml"));
        assert_eq!(cfg.transport.tls.tofu_store_file, "");
    }

    #[test]
    fn tls_server_name_falls_back_to_server_addr() {
        let mut cfg = sample();
        cfg.transport.tls.server_name = String::new();
        assert_eq!(cfg.tls_server_name(), "example.com");
    }

    #[test]
    fn tls_server_name_uses_explicit() {
        let mut cfg = sample();
        cfg.transport.tls.server_name = "sni.example.com".into();
        assert_eq!(cfg.tls_server_name(), "sni.example.com");
    }

    #[test]
    fn complete_sets_server_name() {
        let mut cfg = sample();
        cfg.transport.tls.server_name = String::new();
        cfg.complete();
        assert_eq!(cfg.transport.tls.server_name, "example.com");
    }

    #[test]
    fn complete_repairs_negative_heartbeat_when_no_mux() {
        let mut cfg = sample();
        cfg.transport.tcp_mux = false;
        cfg.transport.heartbeat_interval = -1;
        cfg.transport.heartbeat_timeout = -1;
        cfg.complete();
        assert_eq!(cfg.transport.heartbeat_interval, 30);
        assert_eq!(cfg.transport.heartbeat_timeout, 90);
    }

    #[test]
    fn complete_keeps_heartbeat_when_mux() {
        let mut cfg = sample();
        cfg.transport.tcp_mux = true;
        cfg.transport.heartbeat_interval = -1;
        cfg.complete();
        assert_eq!(cfg.transport.heartbeat_interval, -1);
    }

    #[test]
    fn protocol_parses() {
        let mut cfg = sample();
        cfg.transport.protocol = "tcp".into();
        assert!(cfg.protocol().is_ok());
        cfg.transport.protocol = "quic".into();
        assert!(cfg.protocol().is_ok());
        cfg.transport.protocol = "websocket".into();
        assert!(cfg.protocol().is_ok());
        cfg.transport.protocol = "kcp".into();
        assert!(cfg.protocol().is_ok());
    }

    #[test]
    fn protocol_rejects_unknown() {
        let mut cfg = sample();
        cfg.transport.protocol = "sctp".into();
        assert!(cfg.protocol().is_err());
    }

    #[test]
    fn uses_yamux_only_for_muxable_protocols() {
        let mut cfg = sample();
        cfg.transport.tcp_mux = true;
        cfg.transport.protocol = "tcp".into();
        assert!(cfg.uses_yamux());
        cfg.transport.protocol = "quic".into();
        assert!(!cfg.uses_yamux());
        cfg.transport.tcp_mux = false;
        cfg.transport.protocol = "tcp".into();
        assert!(!cfg.uses_yamux());
    }

    #[test]
    fn load_parses_toml_with_defaults() {
        let dir = std::env::temp_dir();
        let path = dir.join("orbien_test_client.toml");
        std::fs::write(
            &path,
            r#"
server = "127.0.0.1:9527"
[[tunnels]]
name = "web"
protocol = "http"
domains = ["web.example.com"]
remotePort = 80
"#,
        )
        .unwrap();
        let cfg = ClientConfig::load(&path).unwrap();
        assert_eq!(cfg.server, "127.0.0.1:9527");
        assert_eq!(cfg.server_host().unwrap(), "127.0.0.1");
        assert_eq!(cfg.server_port().unwrap(), 9527);
        assert_eq!(cfg.tunnels.len(), 1);
        assert_eq!(cfg.tunnels[0].name, "web");
        assert_eq!(cfg.transport.protocol, "tcp"); // default
                                                   // No [auth] block present -> AuthConfig::default() -> auth_type is "token".
        assert_eq!(cfg.auth.auth_type, "token");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_errors_on_missing_file() {
        let dir = std::env::temp_dir();
        let path = dir.join("orbien_nonexistent_xyz.toml");
        assert!(ClientConfig::load(&path).is_err());
    }

    #[test]
    fn validate_rejects_duplicate_tunnel_names() {
        let mut cfg = sample();
        cfg.tunnels.push(TunnelConfig {
            name: "web".into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8080".into(),
            remote_port: 9001,
            ..Default::default()
        });
        cfg.tunnels.push(TunnelConfig {
            name: "web".into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8081".into(),
            remote_port: 9002,
            ..Default::default()
        });
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("duplicate tunnel name"), "{err}");
    }

    // ── #7: per-tunnel P2P service marking ──────────────────────────────

    #[test]
    fn p2p_service_defaults_to_refused() {
        let mut cfg = sample();
        cfg.tunnels.push(TunnelConfig {
            name: "web".into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8080".into(),
            remote_port: 9001,
            ..Default::default()
        });
        assert!(!cfg.tunnels[0].p2p_service(), "absent table refuses");
        cfg.tunnels[0].p2p = Some(TunnelP2pConfig {
            service: false,
            ..Default::default()
        });
        assert!(!cfg.tunnels[0].p2p_service(), "service=false refuses");
        cfg.tunnels[0].p2p = Some(TunnelP2pConfig {
            service: true,
            secret_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        });
        assert!(cfg.tunnels[0].p2p_service());
        cfg.validate().unwrap();
    }

    #[test]
    fn p2p_service_load_parses_and_roundtrips() {
        let dir = std::env::temp_dir();
        let path = dir.join("orbien_test_p2p_service.toml");
        std::fs::write(
            &path,
            r#"
server = "127.0.0.1:9527"
[[tunnels]]
name = "web"
protocol = "tcp"
service = "127.0.0.1:8080"
remotePort = 9001
p2p = { service = true, secretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }
[[tunnels]]
name = "plain"
protocol = "tcp"
service = "127.0.0.1:8081"
remotePort = 9002
"#,
        )
        .unwrap();
        let cfg = ClientConfig::load(&path).unwrap();
        assert!(cfg.tunnels[0].p2p_service());
        assert!(!cfg.tunnels[1].p2p_service());
        // Serializing back keeps the marking and omits the table
        // for unmarked tunnels.
        let text = toml::to_string(&cfg).unwrap();
        assert!(text.contains("service = true"), "{text}");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn p2p_service_rejected_on_plugin_tunnel() {
        let mut cfg = sample();
        cfg.tunnels.push(TunnelConfig {
            name: "proxy".into(),
            protocol: "tcp".into(),
            remote_port: 9001,
            plugin: Some(PluginConfig {
                plugin_type: "socks5".into(),
                ..Default::default()
            }),
            p2p: Some(TunnelP2pConfig {
                service: true,
                secret_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            }),
            ..Default::default()
        });
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("p2p.service"), "{err}");
    }

    #[test]
    fn p2p_service_requires_valid_secret_key() {
        let mut cfg = sample();
        cfg.tunnels.push(TunnelConfig {
            name: "web".into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8080".into(),
            remote_port: 9001,
            // Slice-2 marking without a key: now a load error.
            p2p: Some(TunnelP2pConfig {
                service: true,
                ..Default::default()
            }),
            ..Default::default()
        });
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("secretKey"), "{err}");

        cfg.tunnels[0].p2p.as_mut().unwrap().secret_key = "hunter2".into();
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("secretKey"), "{err}");

        // Key without the marking is also rejected (typo guard).
        cfg.tunnels[0].p2p = Some(TunnelP2pConfig {
            service: false,
            secret_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        });
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("secretKey"), "{err}");
    }

    #[test]
    fn p2p_visitor_requires_secret_key_unless_relay_only() {
        let mut cfg = sample();
        cfg.p2p.visitors.push(P2pVisitorConfig {
            name: "v".into(),
            protocol: "tcp".into(),
            bind_addr: "127.0.0.1".into(),
            bind_port: 2222,
            peer_session_id: "abc".into(),
            tunnel_name: "ssh".into(),
            relay_addr: String::new(),
            allow_relay: None,
            secret_key: String::new(),
        });
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("secretKey"), "{err}");

        // Relay-only visitor never handshakes: key optional.
        cfg.p2p.enable_udp = false;
        cfg.p2p.visitors[0].relay_addr = "127.0.0.1:9000".into();
        cfg.validate().unwrap();
    }

    // ── #7 slice 2: [p2p] section + visitors ────────────────────────────

    #[test]
    fn p2p_section_defaults_and_visitor_parse() {
        // Absent section: defaults, default STUN list, no visitors,
        // and serialization omits the section entirely.
        let cfg = sample();
        cfg.validate().unwrap();
        assert_eq!(cfg.p2p_stun_servers().len(), DEFAULT_STUN_SERVERS.len());
        assert_eq!(cfg.p2p_timeout_secs(), 10);
        assert!(cfg.p2p_enable_udp());
        assert!(cfg.p2p.allow_relay);
        let text = toml::to_string(&cfg).unwrap();
        assert!(!text.contains("[p2p]"), "default section omitted: {text}");

        let dir = std::env::temp_dir();
        let path = dir.join("orbien_test_p2p_section.toml");
        std::fs::write(
            &path,
            r#"
server = "127.0.0.1:9527"
[p2p]
stunServers = []
timeoutSecs = 5
allowRelay = false
punchPortRange = "21000-21063"
[p2p.obfs]
enabled = true
padBuckets = [256, 512, 900, 1250]
jitterMs = 5
[[p2p.visitors]]
name = "ssh-remote"
bindPort = 2222
peerSessionId = "abc123"
tunnelName = "ssh"
relayAddr = "127.0.0.1:9000"
allowRelay = true
secretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
"#,
        )
        .unwrap();
        let cfg = ClientConfig::load(&path).unwrap();
        // Explicit empty list disables STUN (LAN-only), unlike absent.
        assert!(cfg.p2p_stun_servers().is_empty());
        assert_eq!(cfg.p2p_timeout_secs(), 5);
        assert!(!cfg.p2p.allow_relay);
        assert_eq!(cfg.p2p.punch_port_range(), Some((21000, 21063)));
        assert!(cfg.p2p.obfs.enabled);
        assert_eq!(cfg.p2p.obfs.pad_buckets, vec![256, 512, 900, 1250]);
        assert_eq!(cfg.p2p.obfs.jitter_ms, 5);
        let v = &cfg.p2p.visitors[0];
        assert_eq!(v.protocol, "tcp");
        assert_eq!(v.bind_addr, "127.0.0.1");
        assert!(v.relay_allowed(cfg.p2p.allow_relay), "per-visitor override");
        let text = toml::to_string(&cfg).unwrap();
        let back: ClientConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.p2p, cfg.p2p, "roundtrip: {text}");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn p2p_section_validation_rejects_bad_values() {
        fn visitor(name: &str) -> P2pVisitorConfig {
            P2pVisitorConfig {
                name: name.into(),
                protocol: "tcp".into(),
                bind_addr: "127.0.0.1".into(),
                bind_port: 2222,
                peer_session_id: "abc".into(),
                tunnel_name: "ssh".into(),
                relay_addr: String::new(),
                allow_relay: None,
                secret_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            }
        }
        for mutate in [
            (|c: &mut ClientConfig| c.p2p.timeout_secs = 0) as fn(&mut ClientConfig),
            |c| c.p2p.timeout_secs = 61,
            |c| c.p2p.stun_servers = Some(vec!["no port here".into()]),
            |c| c.p2p.visitors = vec![visitor("a"), visitor("a")],
            |c| {
                let mut v = visitor("a");
                v.protocol = "sctp".into();
                c.p2p.visitors = vec![v];
            },
            |c| {
                let mut v = visitor("a");
                v.bind_port = 0;
                c.p2p.visitors = vec![v];
            },
            |c| {
                let mut v = visitor("a");
                v.peer_session_id = String::new();
                c.p2p.visitors = vec![v];
            },
            |c| c.p2p.obfs.pad_buckets = vec![],
            |c| c.p2p.obfs.pad_buckets = vec![512, 256],
            |c| c.p2p.obfs.pad_buckets = vec![63],
            |c| c.p2p.obfs.pad_buckets = vec![1401],
            |c| c.p2p.obfs.jitter_ms = 1001,
            |c| c.p2p.punch_port_range = Some("21063-21000".into()),
            |c| c.p2p.punch_port_range = Some("0-63".into()),
            |c| c.p2p.punch_port_range = Some("not-a-range".into()),
            |c| c.p2p.punch_port_range = Some("10000-20000".into()),
            |c| {
                // UDP off + no relay = can never carry traffic.
                c.p2p.enable_udp = false;
                c.p2p.visitors = vec![visitor("a")];
            },
        ] {
            let mut cfg = sample();
            mutate(&mut cfg);
            assert!(cfg.validate().is_err(), "bad p2p config accepted");
        }
        // UDP off with a relay fallback is a valid relay-only visitor.
        let mut cfg = sample();
        cfg.p2p.enable_udp = false;
        let mut v = visitor("a");
        v.relay_addr = "127.0.0.1:9000".into();
        cfg.p2p.visitors = vec![v];
        cfg.validate().unwrap();
    }

    // ── #4: healthCheck validation ──────────────────────────────────────

    fn tcp_tunnel_with_health(hc: HealthCheckConfig) -> ClientConfig {
        let mut cfg = sample();
        cfg.tunnels.push(TunnelConfig {
            name: "web".into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8080".into(),
            remote_port: 9001,
            health_check: Some(hc),
            ..Default::default()
        });
        cfg
    }

    #[test]
    fn health_check_defaults_apply() {
        let cfg = tcp_tunnel_with_health(HealthCheckConfig::default());
        cfg.validate().unwrap();
        let hc = cfg.tunnels[0].health_check.as_ref().unwrap();
        assert_eq!(hc.probe_type, "tcp");
        assert_eq!(hc.interval_secs, 10);
        assert_eq!(hc.timeout_secs, 3);
        assert_eq!(hc.unhealthy_threshold, 3);
        assert_eq!(hc.healthy_threshold, 2);
    }

    #[test]
    fn health_check_load_parses_partial_table() {
        let dir = std::env::temp_dir();
        let path = dir.join("orbien_test_health_check.toml");
        std::fs::write(
            &path,
            r#"
server = "127.0.0.1:9527"
[[tunnels]]
name = "web"
protocol = "tcp"
service = "127.0.0.1:8080"
remotePort = 9001
healthCheck = { intervalSecs = 5 }
"#,
        )
        .unwrap();
        let cfg = ClientConfig::load(&path).unwrap();
        let hc = cfg.tunnels[0].health_check.as_ref().unwrap();
        assert_eq!(hc.interval_secs, 5);
        assert_eq!(hc.timeout_secs, 3); // default
        assert_eq!(hc.unhealthy_threshold, 3); // default
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn health_check_rejects_timeout_not_below_interval() {
        for (interval, timeout) in [(10, 10), (10, 30), (5, 0)] {
            let mut hc = HealthCheckConfig::default();
            hc.interval_secs = interval;
            hc.timeout_secs = timeout;
            let err = tcp_tunnel_with_health(hc).validate().unwrap_err();
            assert!(err.to_string().contains("timeoutSecs"), "{err}");
        }
    }

    #[test]
    fn health_check_rejects_interval_below_minimum() {
        let mut hc = HealthCheckConfig::default();
        hc.interval_secs = 0;
        hc.timeout_secs = 0;
        let err = tcp_tunnel_with_health(hc).validate().unwrap_err();
        assert!(err.to_string().contains("intervalSecs"), "{err}");
    }

    #[test]
    fn health_check_rejects_unknown_type() {
        let mut hc = HealthCheckConfig::default();
        hc.probe_type = "http".into();
        let err = tcp_tunnel_with_health(hc).validate().unwrap_err();
        assert!(err.to_string().contains("healthCheck.type"), "{err}");
    }

    #[test]
    fn health_check_rejects_zero_thresholds() {
        let mut hc = HealthCheckConfig::default();
        hc.unhealthy_threshold = 0;
        let err = tcp_tunnel_with_health(hc).validate().unwrap_err();
        assert!(err.to_string().contains("unhealthyThreshold"), "{err}");
        let mut hc = HealthCheckConfig::default();
        hc.healthy_threshold = 0;
        let err = tcp_tunnel_with_health(hc).validate().unwrap_err();
        assert!(err.to_string().contains("healthyThreshold"), "{err}");
    }

    #[test]
    fn health_check_rejected_for_udp_and_plugin_tunnels() {
        let mut cfg = sample();
        cfg.tunnels.push(TunnelConfig {
            name: "dns".into(),
            protocol: "udp".into(),
            service: "127.0.0.1:53".into(),
            remote_port: 9002,
            health_check: Some(HealthCheckConfig::default()),
            ..Default::default()
        });
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("not supported for udp"), "{err}");

        let mut cfg = sample();
        cfg.tunnels.push(TunnelConfig {
            name: "socks".into(),
            protocol: "tcp".into(),
            service: String::new(),
            remote_port: 9003,
            plugin: Some(PluginConfig {
                plugin_type: "socks5".into(),
                username: "u".into(),
                password: "verylongpassword".into(),
                ..Default::default()
            }),
            health_check: Some(HealthCheckConfig::default()),
            ..Default::default()
        });
        let err = cfg.validate().unwrap_err();
        assert!(
            err.to_string().contains("not supported for plugin"),
            "{err}"
        );
    }

    /// #10: allow-list entries — bare IP, CIDR with port, bracketed
    /// IPv6 with a port range, IPv4-mapped loopback, and the bare
    /// IPv6 footgun (`::1:8080` is an address, not address+port).
    #[test]
    fn server_tunnel_allow_list_matching() {
        use std::net::SocketAddr;
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        let list: Vec<AllowTarget> = [
            "127.0.0.1",
            "192.168.1.0/24:8080",
            "[::1]:3000-3999",
            "10.0.0.0/8",
        ]
        .iter()
        .map(|e| AllowTarget::parse(e).unwrap())
        .collect();
        assert!(allow_list_allows(&list, addr("127.0.0.1:22")));
        assert!(allow_list_allows(&list, addr("[::ffff:127.0.0.1]:22")));
        assert!(allow_list_allows(&list, addr("192.168.1.50:8080")));
        assert!(!allow_list_allows(&list, addr("192.168.1.50:22")));
        assert!(!allow_list_allows(&list, addr("192.168.2.50:8080")));
        assert!(allow_list_allows(&list, addr("[::1]:3000")));
        assert!(allow_list_allows(&list, addr("[::1]:3999")));
        assert!(!allow_list_allows(&list, addr("[::1]:22")));
        assert!(allow_list_allows(&list, addr("10.20.30.40:5432")));
        assert!(!allow_list_allows(&list, addr("172.16.0.1:80")));
        assert!(!allow_list_allows(&[], addr("127.0.0.1:80")));

        // Bare ::1:8080 parses as the IPv6 address ::1:8080.
        let bare = AllowTarget::parse("::1:8080").unwrap();
        assert!(bare.allows(addr("[::1:8080]:22")));
        assert!(!bare.allows(addr("[::1]:8080")));

        for bad in [
            "",
            "localhost",
            "127.0.0.1:0",
            "127.0.0.1:9000-8000",
            "10.0.0.0/33",
            "[::1",
            "127.0.0.1:http",
        ] {
            assert!(AllowTarget::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    /// #10: opt-in defaults off; opting in with no list fills the
    /// loopback default; a bad entry fails validation at load.
    #[test]
    fn server_tunnel_opt_in_defaults() {
        let mut cfg = sample();
        cfg.complete();
        assert!(!cfg.allow_server_tunnels);
        assert!(cfg.server_tunnel_allow_list.is_empty());

        cfg.allow_server_tunnels = true;
        cfg.complete();
        assert_eq!(cfg.server_tunnel_allow_list, vec!["127.0.0.1", "::1"]);
        cfg.validate().unwrap();

        cfg.server_tunnel_allow_list = vec!["not-an-ip".into()];
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("serverTunnelAllowList"), "{err}");
    }
}
