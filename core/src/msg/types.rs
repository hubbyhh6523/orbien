use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

pub const TYPE_LOGIN: u8 = b'A';
pub const TYPE_LOGIN_RESP: u8 = b'a';
pub const TYPE_NEW_TUNNEL: u8 = b'T';
pub const TYPE_NEW_TUNNEL_RESP: u8 = b't';
pub const TYPE_CLOSE_TUNNEL: u8 = b'X';
pub const TYPE_NEW_DATA_CONN: u8 = b'W';
pub const TYPE_REQ_DATA_CONN: u8 = b'Q';
/// Client → Server: explicit refusal of one `ReqDataConn` (#64).
/// Sent only when the server advertised `data-conn-reject-v1` in
/// `LoginResp`, so a new client never sends an unknown type byte
/// to an old server (whose codec would fail the read and drop the
/// control stream). Without it the client silently dropped the
/// request and the server's outstanding claim leaked forever.
pub const TYPE_REQ_DATA_CONN_REJECT: u8 = b'q';
pub const TYPE_START_DATA_CONN: u8 = b'S';
pub const TYPE_PING: u8 = b'G';
pub const TYPE_PONG: u8 = b'g';
pub const TYPE_UDP_PACKET: u8 = b'D';
pub const TYPE_KICK_OUT: u8 = b'E';
/// Server → Client: fresh single-use login challenge (#12).
pub const TYPE_CHALLENGE: u8 = b'C';
/// Client → Server: announce a newly opened stream and ask for a
/// Challenge (#12). Empty on purpose — the stream itself is the
/// announcement (see [`Hello`]).
pub const TYPE_HELLO: u8 = b'H';

// ── P2P direct-tunnel negotiation ────────────────────────────────────────────
/// Client → Server: "I want a direct tunnel to `peer_session_id`"
pub const TYPE_P2P_REQ: u8 = b'P';
/// Server → Client: "here is your peer's observed address and a shared token"
pub const TYPE_P2P_INFO: u8 = b'p';
/// Client → Server: "here are my candidate addresses"
pub const TYPE_P2P_ADDR: u8 = b'N';
/// Server → both Clients: "start hole-punching now"
pub const TYPE_P2P_READY: u8 = b'R';
/// Client → Server: tunnel health report (#4). Sent only when the
/// server advertised the `health-report-v1` capability in `LoginResp`,
/// so a new client never sends an unknown message to an old server.
pub const TYPE_HEALTH_REPORT: u8 = b'Y';
/// Server → Client: register/replace/remove a tunnel on this session
/// (#10). Sent only when the client advertised the `push-tunnel-v1`
/// capability in `Login` — an old client's codec rejects the unknown
/// type byte as a read error and it reconnects in a loop, so the
/// capability gate is a hard requirement, not a courtesy.
pub const TYPE_PUSH_TUNNEL: u8 = b'U';
/// Client → Server: P2P visitor status report (#7 slice 4). Sent
/// only when the server advertised `p2p-status-v1` in `LoginResp`,
/// so a new client never sends an unknown message to an old server.
pub const TYPE_P2P_STATUS_REPORT: u8 = b'Z';

/// Capability a client advertises in `Login` when it understands
/// [`PushTunnel`] (#10). Advertisement means protocol support only;
/// whether pushes are accepted is the client's own opt-in
/// (`allowServerTunnels`, default off), which the client enforces by
/// rejecting the push, so the API can tell an old client (no
/// capability) from a new client with the opt-in off.
pub const CAPABILITY_PUSH_TUNNEL_V1: &str = "push-tunnel-v1";

/// Capability a client advertises in `Login` when it speaks the
/// encrypted P2P protocol (#7): it understands the
/// `tunnel_name`/`responder` fields on `P2pInfo`/`P2pReady`,
/// refuses to act as a P2P responder for any tunnel not
/// explicitly marked as a P2P service in its config, and runs a
/// Noise NNpsk0 handshake (per-tunnel `secretKey`) before any
/// direct-channel frame, and speaks per-stream credit flow
/// control on that channel (P3: a slow consumer stalls only its
/// own stream). The broker only pairs sessions that
/// both advertised it, so neither a pre-#7 client (which would
/// punch-connect into any of its tunnels' backends on request),
/// a slice-2 client (plaintext direct channel), nor a p2p-v2
/// client (no credit flow control) is ever
/// paired — there is no plaintext downgrade. The server
/// advertises the same string in `LoginResp`; a client ignores
/// P2P messages from a server that did not advertise it (an old
/// server brokers without any of these checks).
pub const CAPABILITY_P2P_V3: &str = "p2p-v3";

/// Capability for P2P visitor status reporting (#7 slice 4): the
/// client advertises it in `Login` (it can send
/// [`P2pStatusReport`]) and the server advertises it in
/// `LoginResp` (it accepts them). Each side gates on the other's
/// advertisement, exactly like `health-report-v1`.
pub const CAPABILITY_P2P_STATUS_V1: &str = "p2p-status-v1";

/// Capability for FEC under KCP on the direct channel
/// (tsubasa-borrow P4). Advertised only when the client
/// config has `[p2p.fec] enabled = true` — unlike the other
/// p2p capabilities this is an opt-in signal, not just
/// protocol support. The broker sets `fec` in `P2pReady`
/// only when both sides advertised it; otherwise both sides
/// run plain KCP (old peer / old server downgrade).
pub const CAPABILITY_P2P_FEC_V1: &str = "p2p-fec-v1";

/// Capability for datagram length padding + send jitter on
/// the direct channel (tsubasa-borrow P6). Same opt-in
/// pattern as FEC: advertised only when the client config
/// has `[p2p.obfs] enabled = true`; the broker sets `obfs`
/// in `P2pReady` only when both sides advertised it,
/// otherwise both sides send plain datagrams.
pub const CAPABILITY_P2P_OBFS_V1: &str = "p2p-obfs-v1";

/// Capability for explicit `ReqDataConn` refusal (#64): the client
/// advertises it in `Login` (it can send [`ReqDataConnReject`])
/// and the server advertises it in `LoginResp` (it accepts them
/// and releases the outstanding claim at once). Each side gates
/// on the other's advertisement, exactly like `health-report-v1`.
/// An old client never sends one — the server's claim timeout is
/// the backstop that keeps its silent drops from wedging the pool.
pub const CAPABILITY_DATA_CONN_REJECT_V1: &str = "data-conn-reject-v1";

/// Capability for SOCKS5 UDP ASSOCIATE (#72): the client advertises
/// it in `Login` (it can serve the UDP data connection marked by
/// [`StartDataConn::udp`] and only forwards datagrams from
/// authenticated associations) and the server advertises it in
/// `LoginResp` (it will bind the UDP sidecar a
/// [`NewTunnel::socks5_udp`] registration asks for). Each side gates
/// on the other's advertisement, exactly like `health-report-v1`:
/// a client that does not see it refuses ASSOCIATE outright instead
/// of replying success while datagrams black-hole at an old server
/// with no UDP listener, and a server ignores `socks5Udp` from a
/// client that did not advertise it.
pub const CAPABILITY_SOCKS5_UDP_V1: &str = "socks5-udp-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Login {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub pool_count: i32,
    /// HMAC proof of the resume secret for `session_id` (#11). Empty on a
    /// fresh login or when the client has no stored secret.
    #[serde(default)]
    pub resume_proof: String,
    /// Answer to the server's Challenge for this connection (#12):
    /// HMAC-SHA256(key=token) over "login", the challenge nonce and the
    /// Login fields. Empty on an old client — the server rejects the
    /// Login (hard cut); the timestamp-only `auth_digest` is gone.
    #[serde(default)]
    pub challenge_response: String,
    /// Client-generated nonce (32 random bytes, hex) for the server's
    /// mutual proof in LoginResp (#12).
    #[serde(default)]
    pub client_nonce: String,
    /// Protocol capabilities this client speaks, e.g. "challenge-auth-v1"
    /// (#12). The server records them; the challenge response binds them.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// #4, slice 2: how many reconnect attempts this client process has
    /// made (0 on the first login). Informational only — the server
    /// records it verbatim in the reconnect history and it is NOT part
    /// of the #12 challenge-response binding, so a client that lies
    /// about it only corrupts its own history line.
    #[serde(default)]
    pub reconnect_attempt: u32,
}

/// Server → Client: fresh single-use challenge for the login on this
/// connection (#12). Sent immediately when a control or data stream
/// opens; the client's Login answers it with `challenge_response`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    /// Hex-encoded 32 random bytes, issued fresh per connection.
    pub nonce: String,
    #[serde(default)]
    pub version: String,
}

/// Client → Server: announce a newly opened stream and ask for a
/// Challenge (#12). Empty on purpose — the stream itself is the
/// announcement. yamux 0.14 and quinn 0.11 open outbound streams
/// lazily: the peer only learns of a stream when the opener writes
/// to it. A client that only reads would deadlock — the server never
/// sees the stream, so it never sends the Challenge — so the client
/// always writes Hello first, on control and data streams alike.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Hello {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResp {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub error: String,
    /// Hex-encoded 32-byte session secret, issued by the server at login
    /// (#11). The client stores it and uses it for resume and data-conn
    /// proofs; empty when login failed.
    #[serde(default)]
    pub resume_token: String,
    /// The server's mutual proof (#12): HMAC-SHA256(key=token) over
    /// "login-resp", the client's nonce and the assigned session id. The
    /// client verifies it before acting on any ReqDataConn/StartDataConn;
    /// empty from an old server.
    #[serde(default)]
    pub server_proof: String,
    /// Protocol capabilities this server speaks (#4: `health-report-v1`
    /// when it accepts `HealthReport`). The client sends capability-gated
    /// messages only when the server advertised them, so a new client
    /// never sends an unknown message to an old server. Empty from an
    /// old server.
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewTunnel {
    pub tunnel_name: String,
    pub protocol: String,

    #[serde(default)]
    pub remote_port: i32,

    #[serde(default)]
    pub local_ip: String,
    #[serde(default)]
    pub local_port: i32,

    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub locations: Vec<String>,
    #[serde(default)]
    pub basic_auth_user: String,
    #[serde(default)]
    pub basic_auth_password: String,
    #[serde(default)]
    pub host_header_rewrite: String,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub response_headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub route_by_http_user: String,

    #[serde(default)]
    pub bandwidth: f64,

    #[serde(default)]
    pub bandwidth_limit_side: String,

    /// Maximum simultaneous connections for this tunnel.
    /// 0 means unlimited (default).
    #[serde(default, rename = "maxConnections")]
    pub max_connections: usize,

    /// Health-check probe settings for this tunnel (#4). The client
    /// reports the resulting state with `HealthReport`; the server uses
    /// it (plus the service address) to tell a re-registration with an
    /// unchanged definition from one with a changed definition.
    /// `None` (old clients, or no `healthCheck` configured) means the
    /// tunnel is never probed and its health stays `unknown`.
    #[serde(
        default,
        rename = "healthCheck",
        skip_serializing_if = "Option::is_none"
    )]
    pub health_check: Option<crate::config::HealthCheckConfig>,

    /// #10: correlates this registration with the server push that
    /// asked for it. Empty (the default, and what old clients send)
    /// means the client registered the tunnel on its own — such a
    /// registration never completes a pending push, even for the
    /// same tunnel name. Skipped on the wire when empty so old
    /// servers see the exact payload they always did.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_id: String,

    /// #72: this TCP tunnel is a SOCKS5 plugin with UDP ASSOCIATE
    /// opted in (`plugin.udpAssociate`): the server also binds UDP
    /// on `remote_port` and relays datagrams to the client over a
    /// dedicated data connection ([`StartDataConn::udp`]). Only
    /// honoured when the client advertised `socks5-udp-v1`; skipped
    /// on the wire when false so old servers see the exact payload
    /// they always did (and simply never open the UDP listener).
    #[serde(
        default,
        rename = "socks5Udp",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub socks5_udp: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewTunnelResp {
    pub tunnel_name: String,
    #[serde(default)]
    pub remote_addr: String,
    #[serde(default)]
    pub error: String,
    /// #10: the push request id this result belongs to, echoed from
    /// the `NewTunnel` that carried it. Empty for client-initiated
    /// registrations. The client also sends this message
    /// client → server to reject a push it will not even attempt
    /// (opt-in off, name owned by the config file, target outside
    /// its allow-list): then `error` carries a machine-readable
    /// prefix (`not_allowed: …` / `already_exists: …`) the API maps
    /// to an HTTP status.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_id: String,
}

/// What a [`PushTunnel`] asks the client to do (#10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PushAction {
    /// Register a new tunnel; fails if the name is taken on the
    /// session (config or pushed).
    #[default]
    Create,
    /// Replace the pushed tunnel of this name (or create it when
    /// absent). A name owned by the client's config file is refused.
    Replace,
    /// Drop the pushed tunnel of this name. Only `tunnel.tunnel_name`
    /// is meaningful; a config tunnel of that name is left alone.
    Remove,
}

/// Server → Client: register, replace, or remove a tunnel on this
/// session (#10). The client answers a create/replace by sending its
/// normal `NewTunnel` with the same `request_id`, so registration
/// and every policy check stay in the server's existing path; a push
/// it refuses outright is answered with a `NewTunnelResp` carrying
/// the `request_id` and the rejection. `Remove` is fire-and-forget:
/// the server has already dropped its side. The tunnel definition
/// has no plugin fields — a pushed tunnel can never select or
/// configure a plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushTunnel {
    pub request_id: String,
    #[serde(default)]
    pub action: PushAction,
    pub tunnel: NewTunnel,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloseTunnel {
    pub tunnel_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReqDataConn {}

/// Client → Server: one `ReqDataConn` will not be answered (#64) —
/// the client is at its data-connection establishment cap or its
/// total data-connection cap. The server releases one outstanding
/// claim immediately instead of waiting for the claim timeout.
/// `reason` is a short machine-readable tag for logs, never
/// user data.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReqDataConnReject {
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewDataConn {
    pub session_id: String,
    /// HMAC proof of the session secret, purpose `"data-conn"` (#11),
    /// bound to the fresh Challenge nonce of this stream (#12) instead
    /// of a client-chosen timestamp — no replay window. The legacy
    /// `auth_digest`/`timestamp` transition fields are gone.
    #[serde(default)]
    pub proof: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartDataConn {
    pub tunnel_name: String,
    #[serde(default)]
    pub src_addr: String,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_addr: String,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub error: String,
    /// #72: this data connection carries SOCKS5 UDP datagrams as
    /// `UdpPacket` frames for the named tunnel's plugin, not a raw
    /// visitor byte stream. Set only on the sidecar data connection
    /// of a `socks5Udp` registration; absent (false) on every other
    /// data connection, including UDP tunnels, whose client dispatch
    /// is by tunnel protocol.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub udp: bool,
}

/// Heartbeat, no payload (#12): the old `auth_digest`/`timestamp`
/// fields are gone — the digest was the same timestamp-only HMAC as
/// Login's, the server already ignored it, and a heartbeat proves
/// nothing (the control stream itself is authenticated at login).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Ping {}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Pong {
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KickOut {
    #[serde(default)]
    pub reason: String,
}

/// Health state of one tunnel (#4), as reported by the client and as
/// exposed by `GET /api/v1/tunnels/:name`. `offline` is server-side
/// only (the owning client is disconnected) and is never reported by a
/// client; `unknown` means no probe result yet or no `healthCheck`
/// configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HealthState {
    #[default]
    Unknown,
    Healthy,
    Unhealthy,
    Offline,
}

impl HealthState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Healthy => "healthy",
            Self::Unhealthy => "unhealthy",
            Self::Offline => "offline",
        }
    }

    /// Whether this state blocks new visitor connections (#4). Only a
    /// *reported* unhealthy blocks; `unknown` passes through.
    pub fn is_unhealthy(&self) -> bool {
        matches!(self, Self::Unhealthy)
    }
}

/// Client → Server: the probe result for one tunnel, as a state (#4).
/// The client runs the probe loop and the hysteresis state machine and
/// sends this only when the state *changes* (plus once after login,
/// when the first probe resolves). The server stores the state, applies
/// it at the gateways, and exposes it in the dashboard API. Only
/// `healthy` / `unhealthy` are ever sent; `unknown` is the server-side
/// initial state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthReport {
    pub tunnel_name: String,
    pub state: HealthState,
}

/// P2P visitor negotiation state (#7), as reported by the client
/// and exposed by the dashboard API. Mirrors the client's visitor
/// state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum P2pVisitorState {
    #[default]
    Negotiating,
    Direct,
    Relay,
    Failed,
}

impl P2pVisitorState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Negotiating => "negotiating",
            Self::Direct => "direct",
            Self::Relay => "relay",
            Self::Failed => "failed",
        }
    }
}

/// Client → Server: one P2P visitor's current state (#7 slice 4).
/// Sent on every state change, and periodically while `direct`
/// so `rtt_ms` stays fresh and the server can age the entry out.
/// Informational only — the server stores and displays it, it
/// never gates traffic on it. Names are the client's own config
/// names; the server validates their shape and caps how many
/// visitors one session may report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pStatusReport {
    /// `[[p2p.visitors]]` entry name on the reporting client.
    pub visitor_name: String,
    /// Tunnel the visitor reaches on the peer.
    #[serde(default)]
    pub tunnel_name: String,
    /// Session id of the peer client the visitor targets.
    #[serde(default)]
    pub peer_session_id: String,
    pub state: P2pVisitorState,
    /// Direct-channel round-trip time in milliseconds, measured
    /// from the channel ping/pong. `None` unless `direct` and at
    /// least one pong has come back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct UdpSocketAddr {
    pub ip: String,
    pub port: u16,
}

impl UdpSocketAddr {
    pub fn from_std(addr: SocketAddr) -> Self {
        Self {
            ip: addr.ip().to_string(),
            port: addr.port(),
        }
    }

    pub fn to_std(&self) -> Option<SocketAddr> {
        let ip: IpAddr = self.ip.parse().ok()?;
        Some(SocketAddr::new(ip, self.port))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdpPacket {
    #[serde(default, with = "b64_bytes", skip_serializing_if = "Vec::is_empty")]
    pub content: Vec<u8>,
    #[serde(rename = "local", default, skip_serializing_if = "Option::is_none")]
    pub local_addr: Option<UdpSocketAddr>,
    #[serde(rename = "remote", default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<UdpSocketAddr>,
}

impl UdpPacket {
    pub fn new(content: Vec<u8>, remote: Option<SocketAddr>) -> Self {
        Self {
            content,
            local_addr: None,
            remote_addr: remote.map(UdpSocketAddr::from_std),
        }
    }
}

// ── P2P message structs ───────────────────────────────────────────────────────

/// Client → Server: request a direct P2P tunnel to `peer_session_id`.
/// The server looks up the peer's control connection and begins the
/// broker handshake.  `token` is a client-generated nonce (UUID) used
/// to correlate the two halves of the exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pReq {
    /// Session ID of the remote peer to connect to directly.
    pub peer_session_id: String,
    /// Client-generated correlation token (UUID recommended).
    pub token: String,
    /// Optional hint: preferred local UDP port for hole-punching.
    /// 0 means "let the OS choose".
    #[serde(default)]
    pub preferred_local_port: u16,
    /// Name of the tunnel on the initiator side that this P2P session
    /// should bypass.  The broker echoes this into `P2pReady` so both
    /// sides know which local backend to dial.
    ///
    /// `#[serde(default)]` ensures old nodes that don't send this field
    /// deserialise to an empty string rather than returning an error.
    #[serde(default)]
    pub tunnel_name: String,
}

/// Server → Client: peer information needed to begin hole-punching.
/// Sent to *both* the initiator and the responder.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct P2pInfo {
    /// Shared broker token — same value echoed to both sides.
    pub token: String,
    /// Server-observed public address of the *other* peer (IP:port).
    /// May be empty if the peer has not yet reported its address.
    #[serde(default)]
    pub peer_addr: String,
    /// Non-empty when the broker cannot fulfil the request.
    #[serde(default)]
    pub error: String,
    /// Name of the tunnel the initiator wants to reach (#7). Set
    /// only on the copy sent to the responder, which must check it
    /// against its own config (per-tunnel P2P service opt-in)
    /// before reporting candidates; empty on the initiator's copy
    /// and from an old server.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tunnel_name: String,
    /// True only on the copy sent to the responder (#7) — the side
    /// whose local backend the direct tunnel would attach to, and
    /// therefore the side that must authorize it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub responder: bool,
}

/// Client → Server: "here are my candidate addresses for hole-punching".
/// A client sends this after receiving `P2pInfo` from the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pAddr {
    /// Same token from `P2pReq` / `P2pInfo`.
    pub token: String,
    /// Comma-separated list of `IP:port` candidates (LAN + WAN).
    pub candidates: String,
}

/// Server → both Clients: all addresses are exchanged, begin hole-punching.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct P2pReady {
    pub token: String,
    /// Candidates reported by the *initiator* side.
    pub initiator_candidates: String,
    /// Candidates reported by the *responder* side.
    pub responder_candidates: String,
    /// Server-observed address of the initiator (may differ from its LAN addr).
    #[serde(default)]
    pub initiator_observed_addr: String,
    /// Server-observed address of the responder.
    #[serde(default)]
    pub responder_observed_addr: String,
    /// Tunnel name from the initiator's `P2pReq`, echoed to both sides so
    /// each client knows which local backend to connect to after punching.
    ///
    /// `#[serde(default)]` keeps compatibility with old servers that don't
    /// populate this field — clients fall back to relay mode when empty.
    #[serde(default)]
    pub tunnel_name: String,
    /// True only on the copy sent to the responder (#7). The
    /// responder re-checks its per-tunnel P2P service opt-in for
    /// `tunnel_name` before punching; the initiator's copy has it
    /// false. False from an old server — but a client only acts
    /// on P2P messages from a server that advertised `p2p-v3`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub responder: bool,
    /// Both peers advertised `p2p-fec-v1`: run FEC under KCP
    /// on the direct channel. False from an old server or
    /// when either side has FEC disabled — plain KCP.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fec: bool,
    /// Both peers advertised `p2p-obfs-v1`: pad direct
    /// datagrams to a random length within a bucket (plus
    /// optional send jitter). False from an old server or
    /// when either side has obfs disabled — plain datagrams.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub obfs: bool,
}

mod b64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(data: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(data))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.is_empty() {
            return Ok(Vec::new());
        }
        STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Message {
    Login(Login),
    LoginResp(LoginResp),
    Challenge(Challenge),
    Hello(Hello),
    NewTunnel(NewTunnel),
    NewTunnelResp(NewTunnelResp),
    CloseTunnel(CloseTunnel),
    ReqDataConn(ReqDataConn),
    ReqDataConnReject(ReqDataConnReject),
    NewDataConn(NewDataConn),
    StartDataConn(StartDataConn),
    Ping(Ping),
    Pong(Pong),
    UdpPacket(UdpPacket),
    KickOut(KickOut),
    HealthReport(HealthReport),
    PushTunnel(PushTunnel),
    P2pStatusReport(P2pStatusReport),
    // P2P
    P2pReq(P2pReq),
    P2pInfo(P2pInfo),
    P2pAddr(P2pAddr),
    P2pReady(P2pReady),
}

impl Message {
    pub fn type_byte(&self) -> u8 {
        match self {
            Self::Login(_) => TYPE_LOGIN,
            Self::LoginResp(_) => TYPE_LOGIN_RESP,
            Self::Challenge(_) => TYPE_CHALLENGE,
            Self::Hello(_) => TYPE_HELLO,
            Self::NewTunnel(_) => TYPE_NEW_TUNNEL,
            Self::NewTunnelResp(_) => TYPE_NEW_TUNNEL_RESP,
            Self::CloseTunnel(_) => TYPE_CLOSE_TUNNEL,
            Self::ReqDataConn(_) => TYPE_REQ_DATA_CONN,
            Self::ReqDataConnReject(_) => TYPE_REQ_DATA_CONN_REJECT,
            Self::NewDataConn(_) => TYPE_NEW_DATA_CONN,
            Self::StartDataConn(_) => TYPE_START_DATA_CONN,
            Self::Ping(_) => TYPE_PING,
            Self::Pong(_) => TYPE_PONG,
            Self::UdpPacket(_) => TYPE_UDP_PACKET,
            Self::KickOut(_) => TYPE_KICK_OUT,
            Self::HealthReport(_) => TYPE_HEALTH_REPORT,
            Self::PushTunnel(_) => TYPE_PUSH_TUNNEL,
            Self::P2pStatusReport(_) => TYPE_P2P_STATUS_REPORT,
            Self::P2pReq(_) => TYPE_P2P_REQ,
            Self::P2pInfo(_) => TYPE_P2P_INFO,
            Self::P2pAddr(_) => TYPE_P2P_ADDR,
            Self::P2pReady(_) => TYPE_P2P_READY,
        }
    }
}

#[cfg(test)]
mod compat_tests {
    use super::*;

    /// Old servers omit `tunnel_name`; deserialization must succeed and
    /// produce an empty string, not an error.
    #[test]
    fn p2p_ready_missing_tunnel_name_deserialises_to_empty() {
        let json = r#"{"token":"tok","initiator_candidates":"1.2.3.4:1234",
                       "responder_candidates":"5.6.7.8:5678"}"#;
        let r: P2pReady = serde_json::from_str(json).expect("deserialise P2pReady");
        assert!(
            r.tunnel_name.is_empty(),
            "expected empty tunnel_name, got {:?}",
            r.tunnel_name
        );
    }

    /// Old clients omit `tunnel_name` in P2pReq; new server must accept it.
    #[test]
    fn p2p_req_missing_tunnel_name_deserialises_to_empty() {
        let json = r#"{"peer_session_id":"sess","token":"tok"}"#;
        let r: P2pReq = serde_json::from_str(json).expect("deserialise P2pReq");
        assert!(
            r.tunnel_name.is_empty(),
            "expected empty tunnel_name, got {:?}",
            r.tunnel_name
        );
    }

    /// New payload roundtrips correctly.
    #[test]
    fn p2p_ready_tunnel_name_roundtrips() {
        let ready = P2pReady {
            token: "t".into(),
            initiator_candidates: "a".into(),
            responder_candidates: "b".into(),
            initiator_observed_addr: String::new(),
            responder_observed_addr: String::new(),
            tunnel_name: "my-tunnel".into(),
            responder: true,
            fec: false,
            obfs: false,
        };
        let json = serde_json::to_string(&ready).unwrap();
        let back: P2pReady = serde_json::from_str(&json).unwrap();
        assert_eq!(back.tunnel_name, "my-tunnel");
        assert!(back.responder);
    }
}
