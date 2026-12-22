mod data_pool;
mod register;
pub(crate) mod validate;

use crate::access::AccessPolicy;
use crate::dashboard::audit::{self, AuditActor};
use crate::metrics::{MemMetrics, ServerMetrics};
use crate::service::ReconnectReason;
use crate::tunnel::{
    definition_hash, HealthStore, HttpGw, HttpsGw, TcpMux, TunnelManager, TunnelOrigin,
    TunnelSummary,
};
use anyhow::{anyhow, Result};
use orbien_core::config::ServerConfig;
use orbien_core::msg::{
    self, CloseTunnel, HealthReport, HealthState, KickOut, Message, NewTunnel, NewTunnelResp,
    P2pStatusReport, Ping, Pong, PushAction, PushTunnel, CAPABILITY_DATA_CONN_REJECT_V1,
    CAPABILITY_P2P_STATUS_V1, CAPABILITY_PUSH_TUNNEL_V1,
};
use orbien_core::ratelimit::LogThrottle;
use orbien_core::transport::DynStream;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot, Mutex, Notify, RwLock};
use tokio::task::JoinSet;
use tokio::time::sleep;

type CtrlRead = ReadHalf<DynStream>;
type CtrlWrite = WriteHalf<DynStream>;

/// Tunnel register/close operations, applied by one worker task per
/// session in arrival order (#10 slice 1). Registration used to run
/// inside the read loop, so a slow registration blocked Ping handling
/// (and the heartbeat watchdog then killed a healthy session). The
/// serial queue keeps the ordering clients rely on — `NewTunnelResp`s
/// go out in request order, and a `CloseTunnel` sent after a
/// `NewTunnel` of the same name applies after it — while Ping and
/// P2P messages are handled as they arrive. A Pong may
/// overtake a pending `NewTunnelResp`; clients match responses by
/// tunnel name and treat Ping independently, so that is harmless.
/// Health reports go through the queue too: a client reports its
/// first probe result right after sending `NewTunnel`, and a report
/// applied before that registration lands is dropped as an unknown
/// tunnel — with no resend until the state changes again, the
/// tunnel would stay `unknown` (and ungated) indefinitely.
enum TunnelOp {
    New(Box<NewTunnel>),
    Close(CloseTunnel),
    Health(HealthReport),
}

/// Pending tunnel operations per session. Twice the per-session tunnel
/// cap, so a login bulk registration never fills it; a client flooding
/// past it gets read-loop backpressure instead of unbounded queueing.
const TUNNEL_OP_QUEUE: usize = 64;

/// How long a push waits for the client's registration result
/// (#10). Matches the client's `--watch` op timeout.
const PUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a server push did not register (#10). The dashboard API maps
/// each variant to its HTTP status; the message is safe to return
/// to the API caller (it never carries a secret — client rejection
/// reasons are built from name/protocol/target only, and
/// registration errors are the same strings a client-initiated
/// registration would get in `NewTunnelResp.error`).
#[derive(Debug)]
pub enum PushError {
    /// The client never advertised `push-tunnel-v1` (old client).
    /// No `PushTunnel` was sent to it.
    NotSupported,
    /// A push for the same tunnel name is already in flight, or a
    /// create found the name taken.
    Conflict(String),
    /// The client refused the push, or registration failed
    /// (policy, validation, bind). `status` is the HTTP status the
    /// API answers with (403 client refusal, 422 registration).
    Rejected { status: u16, message: String },
    /// No result within [`PUSH_TIMEOUT`]. The tunnel may still
    /// register late; the pending entry is gone, so the late
    /// result completes nothing.
    Timeout,
    /// The session ended (or its control stream broke) first.
    SessionClosed,
}

impl std::fmt::Display for PushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSupported => write!(
                f,
                "client does not support server-pushed tunnels (no {CAPABILITY_PUSH_TUNNEL_V1} capability)"
            ),
            Self::Conflict(m) | Self::Rejected { message: m, .. } => write!(f, "{m}"),
            Self::Timeout => write!(f, "timed out waiting for the client to register the tunnel"),
            Self::SessionClosed => write!(f, "client session closed"),
        }
    }
}

impl PushError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::NotSupported => 501,
            Self::Conflict(_) => 409,
            Self::Rejected { status, .. } => *status,
            Self::Timeout => 504,
            Self::SessionClosed => 404,
        }
    }
}

/// One in-flight push (#10), keyed by request id in
/// `Control::pending_pushes`. Completed by the registration result
/// (`handle_new_tunnel`), by the client's rejection
/// (`NewTunnelResp` client → server), by the timeout, or by
/// session shutdown — whichever comes first; the entry is removed
/// by whoever completes it, so a late result finds nothing.
pub(crate) struct PendingPush {
    name: String,
    action: PushAction,
    tx: oneshot::Sender<Result<String, PushError>>,
}

/// Minimal interface the control session needs from the Service layer in order
/// to dispatch P2P broker messages without creating a circular dependency.
pub type P2pHandler = Arc<
    dyn Fn(
            Message,
            String, // session_id of the sender
            SocketAddr,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
        + Send
        + Sync,
>;

pub struct Control {
    pub session_id: String,
    pub user: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub client_ip: String,
    pub connected_at: Instant,
    cfg: ServerConfig,
    reader: Mutex<CtrlRead>,
    /// WriteHalf held as `Option` so `run()` can take it for the writer task,
    /// and so `shutdown()` can call `AsyncWriteExt::shutdown` cleanly.
    /// All writes (Pong, KickOut, P2P) serialize through this single Mutex.
    writer: Mutex<Option<CtrlWrite>>,
    data_tx: mpsc::Sender<(DynStream, Instant)>,
    data_rx: Mutex<mpsc::Receiver<(DynStream, Instant)>>,
    /// Visitors waiting for a data connection, per tunnel name (#13).
    /// std Mutex: the ops are two-line counter bumps, no await inside.
    waiting_visitors: std::sync::Mutex<HashMap<String, usize>>,
    /// `ReqDataConn` sent but not yet answered, as claim
    /// timestamps, oldest first (#13, #64). Capped at
    /// `pool_count + burst`; a claim is released when its data
    /// connection arrives (`push_data_conn`), when the client
    /// explicitly refuses (`ReqDataConnReject`), or when it
    /// outlives the claim TTL — before #64 a silently dropped
    /// request leaked its claim forever and wedged the pool.
    /// std Mutex: two-line queue ops, no await inside.
    data_conn_claims: std::sync::Mutex<VecDeque<Instant>>,
    /// Visitors waiting for a data connection, FIFO (#64). An
    /// arriving stream is handed straight to the oldest waiter
    /// instead of queueing in the pool channel (capacity
    /// `pool_count`), where a burst of arrivals past the pool
    /// size was closed even though visitors were waiting.
    data_waiters: std::sync::Mutex<VecDeque<(u64, oneshot::Sender<DynStream>)>>,
    next_waiter_id: AtomicU64,
    /// How long an unanswered `ReqDataConn` claim lives before it
    /// is released as dropped (#64). Establishment is a dial +
    /// TLS + challenge round trip, so the floor is generous;
    /// the point is that a dropped request can never wedge the
    /// pool for longer than this. Milliseconds so tests can
    /// shorten it.
    data_conn_claim_ttl_ms: AtomicU64,
    /// Unknown control messages seen on this session (#13): more than
    /// 10 disconnects it. Logs for them go through `log_throttle`.
    unexpected_messages: AtomicUsize,
    /// One 10 s throttle shared by the "ignored control message" and
    /// "no P2P handler" warnings (#13).
    log_throttle: LogThrottle,
    shutdown_notify: Notify,
    tunnels: Mutex<TunnelManager>,
    /// #10 slice 1: register/close queue drained by the worker task
    /// spawned in `run()` (see `TunnelOp`). The receiver is taken by
    /// `run()`; the sender stays for the read loop.
    tunnel_ops_tx: mpsc::Sender<TunnelOp>,
    tunnel_ops_rx: Mutex<Option<mpsc::Receiver<TunnelOp>>>,
    /// #10 slice 1: serializes whole registrations, so the
    /// create-only existence check and the insert are atomic even
    /// when a future API caller (slice 2) registers concurrently
    /// with the client's own queue worker.
    register_lock: Mutex<()>,
    /// #10: in-flight server pushes by request id. std Mutex: the
    /// operations are map inserts/removes, no await inside.
    pending_pushes: std::sync::Mutex<HashMap<String, PendingPush>>,
    bg_tasks: Mutex<JoinSet<()>>,
    closed: AtomicBool,
    pool_count: usize,
    http_gw: Option<Arc<HttpGw>>,
    https_gw: Option<Arc<HttpsGw>>,
    /// #6 slice 2: the shared TCPMUX registry (one per server, unlike
    /// the http/https gateways which are port-gated and optional).
    tcp_mux: Arc<TcpMux>,
    /// Live policy reference (#11): registrations read the current policy
    /// on every call, so a reload applies to existing sessions immediately
    /// instead of only to sessions logged in after the reload.
    access: Arc<RwLock<Arc<AccessPolicy>>>,
    /// Id of the token this session logged in with (SHA-256 hex, #11).
    /// Never the raw token.
    token_id: String,
    /// Hex-encoded 32-byte secret issued at login (#11). Resume and
    /// data-connection proofs are HMACs keyed by it.
    session_secret: String,
    pub metrics: Arc<MemMetrics>,
    last_ping_unix: AtomicI64,
    peer_socket_addr: SocketAddr,
    p2p_handler: Option<P2pHandler>,
    /// #4: per-tunnel health reported by this client. The gateways
    /// consult it before accepting a visitor connection; the
    /// dashboard snapshot reads it for the `health` field.
    health: Mutex<HealthStore>,
    /// #4: capabilities the client advertised in `Login`. Reports are
    /// accepted only when it listed `health-report-v1`.
    capabilities: Vec<String>,
    /// #7 slice 4: latest P2P visitor status by visitor name,
    /// with receive time for the dashboard age. Dies with the
    /// session (the whole Control is dropped), so no stale
    /// Direct outlives a disconnect.
    p2p_visitors: std::sync::Mutex<HashMap<String, (P2pStatusReport, Instant)>>,
    /// #7 slice 4: status-report rate-limit window.
    p2p_report_window: std::sync::Mutex<(Instant, u32)>,
    /// #4, slice 2: why this session ended, as observed by the server.
    /// Noted by the heartbeat watchdog, `kick()`, or a replacing login;
    /// unset means the client closed the connection. First note wins.
    disconnect_reason: std::sync::Mutex<Option<ReconnectReason>>,
    /// #4, slice 2: the client's own reconnect attempt count from its
    /// `Login` (0 on the first login of that client process).
    reconnect_attempt: AtomicU32,
    /// #4, slice 2: tunnel list captured on the first `shutdown()`,
    /// before the manager is drained. Slice 1 captured the list in the
    /// disconnect path, but a kick or a heartbeat timeout drains the
    /// manager *inside* `shutdown()` — before the caller reads it — so
    /// those offline records still had `tunnel_count` 0. The stash is
    /// taken here, once, so every end path reports the real tunnels.
    pre_shutdown_summaries: std::sync::Mutex<Option<Vec<TunnelSummary>>>,
}

impl Control {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: String,
        stream: DynStream,
        cfg: ServerConfig,
        pool_count: usize,
        http_gw: Option<Arc<HttpGw>>,
        https_gw: Option<Arc<HttpsGw>>,
        tcp_mux: Arc<TcpMux>,
        access: Arc<RwLock<Arc<AccessPolicy>>>,
        user: String,
        hostname: String,
        os: String,
        arch: String,
        version: String,
        client_ip: String,
        metrics: Arc<MemMetrics>,
        token_id: String,
        session_secret: String,
    ) -> Self {
        let peer_socket_addr = client_ip
            .parse::<SocketAddr>()
            .or_else(|_| client_ip.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 0)))
            .unwrap_or_else(|_| SocketAddr::from_str("0.0.0.0:0").unwrap());

        let (reader, writer) = tokio::io::split(stream);
        let (tunnel_ops_tx, tunnel_ops_rx) = mpsc::channel(TUNNEL_OP_QUEUE);
        // #11: the data-conn pool holds at most what the server asked the
        // client for (pool_count), not a hardcoded 64.
        let (data_tx, data_rx) = mpsc::channel(pool_count.max(1));
        let claim_ttl_ms = cfg
            .work_conn_timeout()
            .max(Duration::from_secs(10))
            .as_millis() as u64;

        Self {
            session_id,
            user,
            hostname,
            os,
            arch,
            version,
            client_ip,
            connected_at: Instant::now(),
            cfg,
            reader: Mutex::new(reader),
            writer: Mutex::new(Some(writer)),
            data_tx,
            data_rx: Mutex::new(data_rx),
            waiting_visitors: std::sync::Mutex::new(HashMap::new()),
            data_conn_claims: std::sync::Mutex::new(VecDeque::new()),
            data_waiters: std::sync::Mutex::new(VecDeque::new()),
            next_waiter_id: AtomicU64::new(0),
            data_conn_claim_ttl_ms: AtomicU64::new(claim_ttl_ms),
            unexpected_messages: AtomicUsize::new(0),
            log_throttle: LogThrottle::new(Duration::from_secs(10)),
            shutdown_notify: Notify::new(),
            tunnels: Mutex::new(TunnelManager::new()),
            tunnel_ops_tx,
            tunnel_ops_rx: Mutex::new(Some(tunnel_ops_rx)),
            register_lock: Mutex::new(()),
            pending_pushes: std::sync::Mutex::new(HashMap::new()),
            bg_tasks: Mutex::new(JoinSet::new()),
            closed: AtomicBool::new(false),
            pool_count: pool_count.max(1),
            http_gw,
            https_gw,
            tcp_mux,
            access,
            token_id,
            session_secret,
            metrics,
            last_ping_unix: AtomicI64::new(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
            ),
            peer_socket_addr,
            p2p_handler: None,
            health: Mutex::new(HealthStore::new()),
            capabilities: Vec::new(),
            p2p_visitors: std::sync::Mutex::new(HashMap::new()),
            p2p_report_window: std::sync::Mutex::new((Instant::now(), 0)),
            disconnect_reason: std::sync::Mutex::new(None),
            reconnect_attempt: AtomicU32::new(0),
            pre_shutdown_summaries: std::sync::Mutex::new(None),
        }
    }

    // ── P2P helpers ────────────────────────────────────────────────────────────

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Id of the token this session logged in with (#11).
    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    /// Hex-encoded session secret issued at login (#11).
    pub fn session_secret(&self) -> &str {
        &self.session_secret
    }

    /// Joined-connection idle timeout from `[limits]` (#13): `None`
    /// when `idleTimeoutSecs` is 0 (disabled).
    pub fn idle_timeout(&self) -> Option<Duration> {
        self.cfg.limits.idle_timeout()
    }

    /// UDP data-connection read deadline (`udpWorkReadSecs`, #24).
    pub fn udp_work_read_deadline(&self) -> Duration {
        self.cfg.udp_work_read_deadline()
    }

    /// Current access policy (live: reloads apply immediately, #11).
    pub async fn access_policy(&self) -> Arc<AccessPolicy> {
        Arc::clone(&*self.access.read().await)
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_socket_addr
    }

    pub fn set_p2p_handler(&mut self, handler: P2pHandler) {
        self.p2p_handler = Some(handler);
    }

    /// #4: record the capabilities the client advertised in `Login`.
    /// Called right after `Control::new`, before `run()`.
    pub fn set_capabilities(&mut self, caps: Vec<String>) {
        self.capabilities = caps;
    }

    /// #4: whether this client negotiated health reporting.
    pub fn supports_health_reports(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == crate::tunnel::health::CAPABILITY_HEALTH_REPORT_V1)
    }

    /// #10: whether this client advertised `push-tunnel-v1` at
    /// login. A push is never sent without it: an old client's
    /// codec treats the unknown type byte as a read error and
    /// reconnects in a loop.
    pub fn supports_push(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == CAPABILITY_PUSH_TUNNEL_V1)
    }

    /// #7: whether this client advertised `p2p-v3` at login. The
    /// broker only pairs sessions that both did: an old client
    /// would punch-connect into any of its tunnels' backends on
    /// request, with no per-tunnel opt-in check.
    pub fn supports_p2p(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == orbien_core::msg::CAPABILITY_P2P_V3)
    }

    /// #72: whether this client advertised `socks5-udp-v1` at login.
    /// A `socks5Udp` registration from a client that did not is
    /// ignored (no UDP sidecar): such a client cannot serve the
    /// framed datagram data connection.
    /// P4: whether this client advertised `p2p-fec-v1`
    /// (only sent when `[p2p.fec] enabled`). The broker
    /// negotiates FEC only when both peers did.
    pub fn supports_p2p_fec(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == orbien_core::msg::CAPABILITY_P2P_FEC_V1)
    }

    /// P6: whether this client advertised `p2p-obfs-v1`
    /// (only sent when `[p2p.obfs] enabled`). The broker
    /// negotiates padding only when both peers did.
    pub fn supports_p2p_obfs(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == orbien_core::msg::CAPABILITY_P2P_OBFS_V1)
    }

    pub fn supports_socks5_udp(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == orbien_core::msg::CAPABILITY_SOCKS5_UDP_V1)
    }

    /// #10: ask this client to register (`Create`) or replace
    /// (`Replace`) a tunnel, and wait for the registration result.
    /// The client answers with its normal `NewTunnel` carrying the
    /// request id, so token policy, domain ownership and operator
    /// limits all apply in the usual registration path; a client
    /// that refuses outright (opt-in off, config-owned name,
    /// allow-list) answers with a rejection instead. Only one push
    /// per tunnel name may be in flight on a session.
    pub async fn push_tunnel(
        &self,
        action: PushAction,
        tunnel: NewTunnel,
    ) -> Result<String, PushError> {
        self.push_tunnel_timeout(action, tunnel, PUSH_TIMEOUT).await
    }

    async fn push_tunnel_timeout(
        &self,
        action: PushAction,
        tunnel: NewTunnel,
        timeout: Duration,
    ) -> Result<String, PushError> {
        if !self.supports_push() {
            return Err(PushError::NotSupported);
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(PushError::SessionClosed);
        }
        let request_id = orbien_core::auth::new_nonce()[..16].to_string();
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self
                .pending_pushes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if pending.values().any(|p| p.name == tunnel.tunnel_name) {
                return Err(PushError::Conflict(format!(
                    "a push for tunnel {} is already in flight on this session",
                    tunnel.tunnel_name
                )));
            }
            pending.insert(
                request_id.clone(),
                PendingPush {
                    name: tunnel.tunnel_name.clone(),
                    action,
                    tx,
                },
            );
        }
        let msg = Message::PushTunnel(PushTunnel {
            request_id: request_id.clone(),
            action,
            tunnel,
        });
        let sent = match *self.writer.lock().await {
            Some(ref mut w) => msg::write_msg(w, &msg).await.is_ok(),
            None => false,
        };
        if !sent {
            self.pending_pushes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&request_id);
            return Err(PushError::SessionClosed);
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(PushError::SessionClosed),
            Err(_) => {
                self.pending_pushes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&request_id);
                Err(PushError::Timeout)
            }
        }
    }

    /// #10: claim the pending push a `NewTunnel` answers, if any.
    /// A registration with an empty request id (client-initiated)
    /// never claims one, even for the same tunnel name; a request
    /// id whose tunnel name does not match the pending push claims
    /// nothing either (the pending entry stays for its real
    /// answer or the timeout).
    pub(crate) fn take_pending(&self, np: &NewTunnel) -> Option<PendingPush> {
        if np.request_id.is_empty() {
            return None;
        }
        let mut pending = self
            .pending_pushes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match pending.get(&np.request_id) {
            Some(p) if p.name == np.tunnel_name => pending.remove(&np.request_id),
            _ => None,
        }
    }

    /// #10: complete a pending push from the client's rejection
    /// (`NewTunnelResp` sent client → server). A response with an
    /// unknown request id — late, after the timeout — completes
    /// nothing and is harmless.
    pub(crate) fn complete_pending_rejection(&self, resp: &NewTunnelResp) {
        let pending = {
            let mut map = self
                .pending_pushes
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match map.get(&resp.request_id) {
                Some(p) if p.name == resp.tunnel_name => map.remove(&resp.request_id),
                _ => None,
            }
        };
        if let Some(p) = pending {
            let _ = p.tx.send(Err(push_rejection_error(&resp.error)));
        }
    }

    /// #10: fail every in-flight push; the session is ending and
    /// no result will arrive.
    fn fail_all_pending(&self) {
        let drained: Vec<PendingPush> = self
            .pending_pushes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, p)| p)
            .collect();
        for p in drained {
            let _ = p.tx.send(Err(PushError::SessionClosed));
        }
    }

    /// #4: current health of one tunnel, `unknown` when never
    /// registered or never reported. Used by the ingress gateways.
    pub async fn health_state(&self, name: &str) -> HealthState {
        self.health.lock().await.state(name)
    }

    /// Use one tunnel list for both the count and the displayed rows. Drop
    /// the tunnel lock before looking up health; never nest these locks.
    pub(crate) async fn dashboard_tunnels(&self) -> Vec<(TunnelSummary, HealthState)> {
        let summaries = self.tunnel_summaries().await;
        if summaries.is_empty() {
            return Vec::new();
        }
        let health = self.health.lock().await;
        summaries
            .into_iter()
            .map(|summary| {
                let state = health.state(&summary.name);
                (summary, state)
            })
            .collect()
    }

    /// #4: record a tunnel's registration in the health store. An
    /// unchanged re-registration keeps the stored state; a changed
    /// definition resets it to `unknown`. The hash covers the service
    /// address plus the health-check settings, as sent in `NewTunnel`.
    pub(crate) async fn note_health_registered(
        &self,
        name: &str,
        service: &str,
        health_check: &Option<orbien_core::config::HealthCheckConfig>,
    ) {
        let hash = definition_hash(service, health_check);
        self.health.lock().await.note_registered(name, hash);
    }

    /// #4: drop a tunnel's health entry when it is closed or kicked.
    pub(crate) async fn note_health_closed(&self, name: &str) {
        self.health.lock().await.note_closed(name);
    }

    /// #4: apply a client health report. Ignored unless the client
    /// negotiated `health-report-v1` at login — a report from a
    /// session that never advertised the capability is a protocol
    /// violation, not a state update. Never errors: a bad report is
    /// logged and dropped, the session is not kicked. A genuine state
    /// change is audit-logged.
    pub async fn handle_health_report(&self, report: HealthReport) {
        if !self.supports_health_reports() {
            tracing::warn!(
                session_id = %self.session_id,
                tunnel = %report.tunnel_name,
                "health report from a client that did not negotiate health-report-v1; ignoring"
            );
            return;
        }
        let mut store = self.health.lock().await;
        if let Some(state) = store.apply_report(&report.tunnel_name, report.state) {
            let tunnel = report.tunnel_name.clone();
            drop(store);
            tracing::info!(
                session_id = %self.session_id,
                tunnel = %tunnel,
                state = state.as_str(),
                "tunnel health changed"
            );
            audit::event_detail(
                "health_change",
                &AuditActor {
                    kind: "client",
                    id: self.session_id.clone(),
                },
                &tunnel,
                "success",
                None,
                state.as_str(),
            );
        }
    }

    /// #7 slice 4: whether this client negotiated visitor
    /// status reporting.
    /// #64: whether this client negotiated explicit `ReqDataConn`
    /// refusal. A reject from a session that never advertised it
    /// is a protocol violation, not a claim release.
    pub fn supports_data_conn_reject(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == CAPABILITY_DATA_CONN_REJECT_V1)
    }

    pub fn supports_p2p_status(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == CAPABILITY_P2P_STATUS_V1)
    }

    /// #7 slice 4: apply a visitor status report. Informational
    /// only — never gates traffic. Ignored unless the client
    /// negotiated `p2p-status-v1`; names are shape-checked, the
    /// visitor count and report rate are capped, and a bad
    /// report is logged and dropped, never a disconnect.
    pub fn handle_p2p_status_report(&self, report: P2pStatusReport) {
        if !self.supports_p2p_status() {
            if self.log_throttle.should_log() {
                tracing::warn!(
                    session_id = %self.session_id,
                    "P2P status report from a client that did not negotiate p2p-status-v1; ignoring"
                );
            }
            return;
        }
        let name_ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        };
        if !name_ok(&report.visitor_name)
            || (!report.tunnel_name.is_empty() && !name_ok(&report.tunnel_name))
            || (!report.peer_session_id.is_empty() && !name_ok(&report.peer_session_id))
            || report
                .rtt_ms
                .is_some_and(|r| !r.is_finite() || !(0.0..=600_000.0).contains(&r))
        {
            if self.log_throttle.should_log() {
                tracing::warn!(session_id = %self.session_id, "ignoring malformed P2P status report");
            }
            return;
        }
        {
            // A Direct visitor re-reports every ~10s; 240/min
            // leaves room for many visitors plus state flaps.
            let mut window = self
                .p2p_report_window
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if window.0.elapsed() >= Duration::from_secs(60) {
                *window = (Instant::now(), 0);
            }
            if window.1 >= 240 {
                return;
            }
            window.1 += 1;
        }
        let mut visitors = self.p2p_visitors.lock().unwrap_or_else(|e| e.into_inner());
        if !visitors.contains_key(&report.visitor_name) && visitors.len() >= 32 {
            if self.log_throttle.should_log() {
                tracing::warn!(session_id = %self.session_id, "P2P visitor status cap reached; ignoring new visitor");
            }
            return;
        }
        visitors.insert(report.visitor_name.clone(), (report, Instant::now()));
    }

    /// #7 slice 4: visitor status snapshot for the dashboard,
    /// sorted by visitor name, with report age.
    pub fn p2p_visitor_snapshot(&self) -> Vec<crate::dashboard::model::P2pVisitorInfo> {
        let visitors = self.p2p_visitors.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<_> = visitors
            .values()
            .map(|(r, at)| crate::dashboard::model::P2pVisitorInfo {
                name: r.visitor_name.clone(),
                tunnel_name: r.tunnel_name.clone(),
                peer_session_id: r.peer_session_id.clone(),
                state: r.state.as_str().to_string(),
                rtt_ms: r.rtt_ms,
                reported_secs_ago: at.elapsed().as_secs(),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Write a P2P broker message directly onto this client's control stream.
    /// All writes go through `self.writer` so ordering with Pong/KickOut is
    /// guaranteed without a separate channel.
    pub async fn send_p2p_msg(&self, msg: Message) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(anyhow!("control closed, cannot send P2P message"));
        }
        match *self.writer.lock().await {
            Some(ref mut w) => msg::write_msg(w, &msg)
                .await
                .map_err(|e| anyhow!("send_p2p_msg: {e}")),
            None => Err(anyhow!("writer not initialised")),
        }
    }

    // ── Standard session API ──────────────────────────────────────────────────

    /// #4, slice 2: record the client's own reconnect attempt count
    /// from its `Login`. Set once, right after login, before `run()`.
    pub fn set_reconnect_attempt(&self, attempt: u32) {
        self.reconnect_attempt.store(attempt, Ordering::SeqCst);
    }

    pub fn reconnect_attempt(&self) -> u32 {
        self.reconnect_attempt.load(Ordering::SeqCst)
    }

    /// #4, slice 2: note why this session is ending. First note wins —
    /// a session ends once, and a later `shutdown()` must not overwrite
    /// the reason the watchdog or the kick already recorded.
    pub fn note_disconnect_reason(&self, reason: ReconnectReason) {
        let mut slot = self
            .disconnect_reason
            .lock()
            .expect("disconnect reason lock");
        if slot.is_none() {
            *slot = Some(reason);
        }
    }

    /// #4, slice 2: the recorded reason, or `ClosedByClient` when
    /// nothing was noted (the read loop ended on EOF/error).
    pub fn disconnect_reason(&self) -> ReconnectReason {
        self.disconnect_reason
            .lock()
            .expect("disconnect reason lock")
            .unwrap_or(ReconnectReason::ClosedByClient)
    }

    /// #4, slice 2: tunnel list at shutdown time (stashed by the first
    /// `shutdown()`, before the drain) or live when the session is
    /// still running. The disconnect path uses this instead of
    /// `tunnel_summaries()`, so kicked and heartbeat-timed-out sessions
    /// keep their tunnels in the offline record.
    pub async fn final_tunnel_summaries(&self) -> Vec<TunnelSummary> {
        if let Some(stashed) = self
            .pre_shutdown_summaries
            .lock()
            .expect("shutdown summaries lock")
            .clone()
        {
            return stashed;
        }
        self.tunnel_summaries().await
    }

    pub async fn tunnel_summaries(&self) -> Vec<crate::tunnel::TunnelSummary> {
        self.tunnels.lock().await.summaries()
    }

    pub async fn tunnel_count(&self) -> usize {
        self.tunnels.lock().await.len()
    }

    pub async fn has_tunnel(&self, name: &str) -> bool {
        self.tunnels.lock().await.contains(name)
    }

    /// #10: origin of the live tunnel `name` on this session.
    pub async fn tunnel_origin(&self, name: &str) -> Option<TunnelOrigin> {
        self.tunnels.lock().await.origin(name)
    }

    pub async fn kick_tunnel(&self, name: &str) -> bool {
        let origin = self.tunnel_origin(name).await;
        let mut tm = self.tunnels.lock().await;
        if let Some(ty) = tm.remove(name).await {
            drop(tm);
            self.metrics.close_tunnel(name, ty);
            // #4: a kicked tunnel stops being probed or gated.
            self.note_health_closed(name).await;
            // #10: a pushed tunnel also lives in the client's
            // table; tell the client to drop its entry, or the name
            // stays occupied there and the health probe idles. A
            // config tunnel keeps the historical kick semantics
            // (server side only — the client re-registers it on
            // reconnect, and `--watch` still owns it meanwhile).
            if origin == Some(TunnelOrigin::Pushed) && self.supports_push() {
                let msg = Message::PushTunnel(PushTunnel {
                    request_id: orbien_core::auth::new_nonce()[..16].to_string(),
                    action: PushAction::Remove,
                    tunnel: NewTunnel {
                        tunnel_name: name.to_string(),
                        ..Default::default()
                    },
                });
                if let Some(ref mut w) = *self.writer.lock().await {
                    let _ = msg::write_msg(w, &msg).await;
                }
            }
            tracing::info!(
                session_id = %self.session_id,
                tunnel = %name,
                "tunnel kicked from dashboard"
            );
            true
        } else {
            false
        }
    }

    pub async fn run(self: Arc<Self>) -> Result<()> {
        for _ in 0..self.pool_count {
            if self.closed.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.request_data_conn().await?;
        }

        // Heartbeat watchdog
        {
            let timeout = self.effective_ping_timeout();
            if timeout > 0 {
                let this = Arc::clone(&self);
                self.bg_tasks.lock().await.spawn(async move {
                    loop {
                        if this.closed.load(Ordering::SeqCst) {
                            break;
                        }
                        sleep(Duration::from_secs(1)).await;
                        let last = this.last_ping_unix.load(Ordering::Relaxed);
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        if last > 0 && now.saturating_sub(last) > timeout {
                            tracing::warn!(
                                session_id = %this.session_id,
                                timeout_secs = timeout,
                                "heartbeat timeout"
                            );
                            // #4, slice 2: note the reason before the
                            // shutdown drains the session.
                            this.note_disconnect_reason(ReconnectReason::HeartbeatTimeout);
                            this.shutdown().await;
                            break;
                        }
                    }
                });
            }
        }

        // Tunnel register/close worker (#10 slice 1, see TunnelOp):
        // one task per session applying operations serially, so the
        // read loop below stays free for Ping/P2P while a
        // registration is slow. A failed response write means the
        // control stream is broken; that ended the session when
        // registration ran in the read loop, and still does.
        if let Some(mut rx) = self.tunnel_ops_rx.lock().await.take() {
            let this = Arc::clone(&self);
            self.bg_tasks.lock().await.spawn(async move {
                while let Some(op) = rx.recv().await {
                    let result = match op {
                        TunnelOp::New(np) => this.handle_new_tunnel(*np).await,
                        TunnelOp::Close(cp) => this.handle_close_tunnel(cp).await,
                        TunnelOp::Health(report) => {
                            this.handle_health_report(report).await;
                            Ok(())
                        }
                    };
                    if let Err(e) = result {
                        tracing::warn!(
                            session_id = %this.session_id,
                            error = %e,
                            "tunnel operation failed; ending session"
                        );
                        this.shutdown().await;
                        break;
                    }
                }
            });
        }

        // Message read loop
        loop {
            if self.closed.load(Ordering::SeqCst) {
                break;
            }
            let msg = tokio::select! {
                _ = self.shutdown_notify.notified() => {
                    break;
                }
                msg = async {
                    let mut reader = self.reader.lock().await;
                    msg::read_msg(&mut *reader).await
                } => {
                    match msg {
                        Ok(m) => m,
                        Err(e) => {
                            if !self.closed.load(Ordering::SeqCst) {
                                tracing::debug!(error = %e, "control read ended");
                            }
                            break;
                        }
                    }
                }
            };

            match msg {
                // #10 slice 1: queued for the serial worker, not
                // applied here, so Ping is never stuck behind a slow
                // registration. A full queue backpressures the read
                // loop (the client is flooding); a closed queue means
                // the worker ended the session.
                Message::NewTunnel(np) => self
                    .tunnel_ops_tx
                    .send(TunnelOp::New(Box::new(np)))
                    .await
                    .map_err(|_| anyhow!("tunnel operation queue closed"))?,
                Message::CloseTunnel(cp) => self
                    .tunnel_ops_tx
                    .send(TunnelOp::Close(cp))
                    .await
                    .map_err(|_| anyhow!("tunnel operation queue closed"))?,
                Message::Ping(p) => self.handle_ping(p).await?,
                // #10: the client's rejection of a server push. A
                // response without a request id is not something a
                // client ever legitimately sends — that stays an
                // unexpected message.
                Message::NewTunnelResp(resp) if !resp.request_id.is_empty() => {
                    self.complete_pending_rejection(&resp);
                }
                // #4: a health report is a state update, not an error:
                // a bad one is logged and dropped inside the handler,
                // the session is not kicked and the counter below is
                // not touched. Queued with register/close so a report
                // sent right after `NewTunnel` cannot overtake the
                // registration it refers to (see TunnelOp).
                Message::HealthReport(r) => self
                    .tunnel_ops_tx
                    .send(TunnelOp::Health(r))
                    .await
                    .map_err(|_| anyhow!("tunnel operation queue closed"))?,

                // #64: the client explicitly refused one
                // ReqDataConn — release its claim at once instead
                // of waiting for the claim TTL. Handled inline
                // (queue pop); a session that never negotiated
                // the capability gets the unexpected-message path.
                Message::ReqDataConnReject(r) if self.supports_data_conn_reject() => {
                    self.handle_req_data_conn_reject(&r);
                }

                // #7 slice 4: visitor status is a state update,
                // not an error; handled inline (map insert).
                Message::P2pStatusReport(r) => self.handle_p2p_status_report(r),

                p2p_msg @ Message::P2pReq(_) | p2p_msg @ Message::P2pAddr(_) => {
                    if let Some(ref handler) = self.p2p_handler {
                        let peer = self.peer_socket_addr;
                        let sid = self.session_id.clone();
                        if let Err(e) = handler(p2p_msg, sid, peer).await {
                            tracing::warn!(error = %e, "P2P broker dispatch error");
                        }
                    } else if self.log_throttle.should_log() {
                        tracing::warn!("P2P message received but no handler registered");
                    }
                }

                other => {
                    let n = self.unexpected_messages.fetch_add(1, Ordering::SeqCst) + 1;
                    if self.log_throttle.should_log() {
                        tracing::warn!(ty = other.type_byte(), "ignored control message");
                    }
                    if n > 10 {
                        tracing::warn!(
                            session_id = %self.session_id,
                            "too many unexpected control messages; disconnecting"
                        );
                        self.metrics.inc_limit_reject("unexpected_message");
                        // #4, slice 2: a server-initiated disconnect —
                        // same bucket as a dashboard kick.
                        self.note_disconnect_reason(ReconnectReason::Kicked);
                        self.shutdown().await;
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        // swap returns the *old* value; true means already shutting down.
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // #10: no push result will arrive on a closing session.
        self.fail_all_pending();
        self.shutdown_notify.notify_waiters();
        {
            let mut tm = self.tunnels.lock().await;
            // #4, slice 2: stash the tunnel list before the drain (see
            // the field comment) — the disconnect path reads it back
            // through `final_tunnel_summaries()`.
            let summaries = tm.summaries();
            *self
                .pre_shutdown_summaries
                .lock()
                .expect("shutdown summaries lock") = Some(summaries);
            for (name, ty) in tm.close_all().await {
                self.metrics.close_tunnel(&name, ty);
            }
        }
        {
            if let Some(ref mut w) = *self.writer.lock().await {
                let _ = w.shutdown().await;
            }
        }
        let mut bg = self.bg_tasks.lock().await;
        bg.abort_all();
        while bg.join_next().await.is_some() {}
    }

    pub async fn kick(&self, reason: impl Into<String>) {
        let reason = reason.into();
        // #4, slice 2: note the reason before the shutdown below.
        self.note_disconnect_reason(ReconnectReason::Kicked);
        {
            if let Some(ref mut w) = *self.writer.lock().await {
                let _ = msg::write_msg(
                    w,
                    &Message::KickOut(KickOut {
                        reason: reason.clone(),
                    }),
                )
                .await;
            }
        }
        tracing::info!(session_id = %self.session_id, %reason, "kicking client");
        self.shutdown().await;
    }

    fn effective_ping_timeout(&self) -> i64 {
        let hb_to = self.cfg.transport.heartbeat_timeout;
        if hb_to > 0 {
            return hb_to;
        }
        if self.cfg.transport.tcp_mux {
            let mux_ka = self.cfg.transport.mux_keepalive_secs;
            if mux_ka > 0 {
                return mux_ka.saturating_mul(3);
            }
        }
        -1
    }

    async fn handle_ping(&self, _p: Ping) -> Result<()> {
        self.last_ping_unix.store(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
            Ordering::Relaxed,
        );
        if let Some(ref mut w) = *self.writer.lock().await {
            msg::write_msg(w, &Message::Pong(Pong::default())).await?;
        }
        Ok(())
    }
}

/// Map a client push rejection to the API error (#10). The client
/// prefixes its reasons: `already_exists:` → 409, `not_allowed:` →
/// 403; anything else is a 422. The prefix is stripped from the
/// message the API caller sees.
fn push_rejection_error(error: &str) -> PushError {
    if let Some(msg) = error.strip_prefix("already_exists: ") {
        PushError::Conflict(msg.to_string())
    } else if let Some(msg) = error.strip_prefix("not_allowed: ") {
        PushError::Rejected {
            status: 403,
            message: msg.to_string(),
        }
    } else {
        PushError::Rejected {
            status: 422,
            message: error.to_string(),
        }
    }
}

/// A Control far enough to register tunnels and run the read loop:
/// built by hand instead of through register_control, which needs a
/// live login. Returns the duplex peer too: dropping it breaks the
/// control's writer, so the caller must hold it for the whole test.
/// Shared by the session tests here and in `register`.
#[cfg(test)]
pub(crate) fn test_control(session_id: &str) -> (Arc<Control>, tokio::io::DuplexStream) {
    let (peer, stream) = tokio::io::duplex(64 * 1024);
    let mut cfg = ServerConfig::default();
    cfg.proxy_addr = "127.0.0.1".into();
    let access = Arc::new(RwLock::new(Arc::new(
        AccessPolicy::from_server_config(&cfg).expect("default config builds an access policy"),
    )));
    let tcp_mux = Arc::new(TcpMux::new(
        "127.0.0.1".to_string(),
        Arc::clone(&access),
        &cfg.limits,
    ));
    let control = Arc::new(Control::new(
        session_id.into(),
        orbien_core::transport::boxed_stream(stream),
        cfg,
        1,
        None,
        None,
        tcp_mux,
        access,
        "user".into(),
        "host".into(),
        "linux".into(),
        "x86_64".into(),
        "0.2.0".into(),
        "127.0.0.1:1".into(),
        MemMetrics::new(),
        format!("token-id-{session_id}"),
        "00".repeat(32),
    ));
    (control, peer)
}

#[cfg(test)]
mod tests {
    use super::{test_control, Control};
    use orbien_core::msg::{self, CloseTunnel, Message, NewTunnel, Ping};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::DuplexStream;

    async fn free_port() -> u16 {
        tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn tcp_tunnel(name: &str, port: u16) -> NewTunnel {
        NewTunnel {
            tunnel_name: name.into(),
            protocol: "tcp".into(),
            remote_port: port as i32,
            local_ip: "127.0.0.1".into(),
            local_port: 8080,
            ..Default::default()
        }
    }

    /// Read until a message that is not a pool refill request.
    async fn read_non_pool(peer: &mut DuplexStream) -> Message {
        loop {
            let m = tokio::time::timeout(Duration::from_secs(5), msg::read_msg(peer))
                .await
                .expect("message within 5s")
                .expect("readable message");
            if !matches!(m, Message::ReqDataConn(_)) {
                return m;
            }
        }
    }

    /// #10 slice 1: a registration stuck behind the access-policy
    /// lock must not block Ping handling — before the queue, the
    /// read loop awaited registration inline and the Pong waited
    /// for it (long enough for the heartbeat watchdog to kill a
    /// healthy session). Responses still arrive in request order.
    #[tokio::test]
    async fn ping_not_blocked_by_slow_registration() {
        let (control, mut peer) = test_control("sess-ping");
        let run = tokio::spawn(Arc::clone(&control).run());
        let port = free_port().await;

        // Hold the policy write lock: registration blocks in
        // authorize_proxy until it is released.
        let policy_guard = control.access.write().await;
        msg::write_msg(&mut peer, &Message::NewTunnel(tcp_tunnel("web", port)))
            .await
            .unwrap();
        msg::write_msg(&mut peer, &Message::Ping(Ping::default()))
            .await
            .unwrap();

        // The Pong overtakes the pending registration response.
        match read_non_pool(&mut peer).await {
            Message::Pong(_) => {}
            other => panic!("expected Pong before NewTunnelResp, got {other:?}"),
        }
        assert!(!control.has_tunnel("web").await);

        drop(policy_guard);
        match read_non_pool(&mut peer).await {
            Message::NewTunnelResp(resp) => {
                assert_eq!(resp.tunnel_name, "web");
                assert!(resp.error.is_empty(), "registration failed: {}", resp.error);
            }
            other => panic!("expected NewTunnelResp, got {other:?}"),
        }
        assert!(control.has_tunnel("web").await);

        control.shutdown().await;
        let _ = run.await;
    }

    /// #10 slice 1: register/close operations apply in arrival
    /// order (login bulk registration and --watch modify rely on
    /// it): New, Close, New of the same name ends with the second
    /// definition live, and responses come back in request order.
    #[tokio::test]
    async fn tunnel_ops_apply_in_arrival_order() {
        let (control, mut peer) = test_control("sess-order");
        let run = tokio::spawn(Arc::clone(&control).run());
        let (p1, p2) = (free_port().await, free_port().await);

        msg::write_msg(&mut peer, &Message::NewTunnel(tcp_tunnel("web", p1)))
            .await
            .unwrap();
        msg::write_msg(
            &mut peer,
            &Message::CloseTunnel(CloseTunnel {
                tunnel_name: "web".into(),
            }),
        )
        .await
        .unwrap();
        msg::write_msg(&mut peer, &Message::NewTunnel(tcp_tunnel("web", p2)))
            .await
            .unwrap();

        for expected in [p1, p2] {
            match read_non_pool(&mut peer).await {
                Message::NewTunnelResp(resp) => {
                    assert!(resp.error.is_empty(), "registration failed: {}", resp.error);
                    assert_eq!(resp.remote_addr, format!(":{expected}"));
                }
                other => panic!("expected NewTunnelResp, got {other:?}"),
            }
        }
        let summaries = control.tunnel_summaries().await;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].remote_addr, format!(":{p2}"));

        control.shutdown().await;
        let _ = run.await;
    }

    /// A health report sent right after `NewTunnel` must apply
    /// after that registration, not overtake it in the read loop:
    /// applied first it is dropped as an unknown tunnel and, since
    /// the client only reports on state changes, the tunnel stays
    /// `unknown` indefinitely. Registration is held behind the
    /// access-policy lock so the overtake is deterministic.
    #[tokio::test]
    async fn health_report_applies_after_its_registration() {
        use orbien_core::msg::{HealthReport, HealthState};

        let (mut control, mut peer) = test_control("sess-health-order");
        Arc::get_mut(&mut control)
            .expect("fresh control is uniquely owned")
            .set_capabilities(vec![
                crate::tunnel::health::CAPABILITY_HEALTH_REPORT_V1.to_string()
            ]);
        let run = tokio::spawn(Arc::clone(&control).run());
        let port = free_port().await;

        let policy_guard = control.access.write().await;
        msg::write_msg(&mut peer, &Message::NewTunnel(tcp_tunnel("web", port)))
            .await
            .unwrap();
        msg::write_msg(
            &mut peer,
            &Message::HealthReport(HealthReport {
                tunnel_name: "web".into(),
                state: HealthState::Healthy,
            }),
        )
        .await
        .unwrap();
        drop(policy_guard);

        match read_non_pool(&mut peer).await {
            Message::NewTunnelResp(resp) => {
                assert!(resp.error.is_empty(), "registration failed: {}", resp.error);
            }
            other => panic!("expected NewTunnelResp, got {other:?}"),
        }
        // The queued report applies right after the registration;
        // poll briefly for the worker to reach it.
        let mut state = control.health_state("web").await;
        for _ in 0..50 {
            if state == HealthState::Healthy {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            state = control.health_state("web").await;
        }
        assert_eq!(state, HealthState::Healthy);

        control.shutdown().await;
        let _ = run.await;
    }

    /// #7 slice 4: status reports need the negotiated
    /// capability, malformed names/RTT are dropped, and the
    /// snapshot carries state + RTT + age.
    #[tokio::test]
    async fn p2p_status_report_gated_and_validated() {
        use orbien_core::msg::{P2pStatusReport, P2pVisitorState, CAPABILITY_P2P_STATUS_V1};
        let report = |name: &str, rtt: Option<f64>| P2pStatusReport {
            visitor_name: name.into(),
            tunnel_name: "web".into(),
            peer_session_id: "peer".into(),
            state: P2pVisitorState::Direct,
            rtt_ms: rtt,
        };
        let (mut control, _peer) = test_control("sess-p2p-status");
        // No capability negotiated: ignored.
        control.handle_p2p_status_report(report("nas", Some(1.0)));
        assert!(control.p2p_visitor_snapshot().is_empty());

        Arc::get_mut(&mut control)
            .expect("fresh control is uniquely owned")
            .set_capabilities(vec![CAPABILITY_P2P_STATUS_V1.to_string()]);
        control.handle_p2p_status_report(report("nas", Some(12.5)));
        control.handle_p2p_status_report(report("bad name", Some(1.0)));
        control.handle_p2p_status_report(report("nan", Some(f64::NAN)));
        let snap = control.p2p_visitor_snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].name, "nas");
        assert_eq!(snap[0].state, "direct");
        assert_eq!(snap[0].rtt_ms, Some(12.5));
        assert_eq!(snap[0].reported_secs_ago, 0);
    }

    // ── #10: server push ────────────────────────────────────────────────
    //
    // The duplex peer plays the client: it reads the `PushTunnel`
    // and answers the way a real client does — `NewTunnel` with
    // the request id to accept, `NewTunnelResp` with the request
    // id to refuse.

    use super::{PushError, TunnelOrigin};
    use orbien_core::msg::{NewTunnelResp, PushAction, PushTunnel, CAPABILITY_PUSH_TUNNEL_V1};

    fn test_control_push(session_id: &str) -> (Arc<Control>, DuplexStream) {
        let (mut control, peer) = test_control(session_id);
        Arc::get_mut(&mut control)
            .expect("fresh control is uniquely owned")
            .set_capabilities(vec![CAPABILITY_PUSH_TUNNEL_V1.to_string()]);
        (control, peer)
    }

    async fn read_push(peer: &mut DuplexStream) -> PushTunnel {
        match read_non_pool(peer).await {
            Message::PushTunnel(p) => p,
            other => panic!("expected PushTunnel, got {other:?}"),
        }
    }

    /// Answer a push the way an accepting client does.
    async fn accept_push(peer: &mut DuplexStream, push: &PushTunnel) {
        let mut nt = push.tunnel.clone();
        nt.request_id = push.request_id.clone();
        msg::write_msg(peer, &Message::NewTunnel(nt)).await.unwrap();
    }

    #[tokio::test]
    async fn push_create_registers_and_completes() {
        let (control, mut peer) = test_control_push("sess-push-create");
        let run = tokio::spawn(Arc::clone(&control).run());
        let port = free_port().await;

        let pusher = {
            let control = Arc::clone(&control);
            tokio::spawn(async move {
                control
                    .push_tunnel(PushAction::Create, tcp_tunnel("web", port))
                    .await
            })
        };
        let push = read_push(&mut peer).await;
        assert_eq!(push.action, PushAction::Create);
        assert_eq!(push.tunnel.tunnel_name, "web");
        accept_push(&mut peer, &push).await;

        let remote = pusher.await.unwrap().expect("push succeeds");
        assert_eq!(remote, format!(":{port}"));
        assert!(control.has_tunnel("web").await);
        assert_eq!(
            control.tunnel_origin("web").await,
            Some(TunnelOrigin::Pushed)
        );
        // The client also gets its NewTunnelResp, request id echoed.
        match read_non_pool(&mut peer).await {
            Message::NewTunnelResp(resp) => {
                assert!(resp.error.is_empty(), "{}", resp.error);
                assert_eq!(resp.request_id, push.request_id);
            }
            other => panic!("expected NewTunnelResp, got {other:?}"),
        }

        control.shutdown().await;
        let _ = run.await;
    }

    #[tokio::test]
    async fn push_client_rejection_maps_to_status() {
        let (control, mut peer) = test_control_push("sess-push-reject");
        let run = tokio::spawn(Arc::clone(&control).run());
        let port = free_port().await;

        for (wire, status) in [
            (
                "not_allowed: this client has not enabled allowServerTunnels",
                403,
            ),
            ("already_exists: tunnel web", 409),
        ] {
            let pusher = {
                let control = Arc::clone(&control);
                tokio::spawn(async move {
                    control
                        .push_tunnel(PushAction::Create, tcp_tunnel("web", port))
                        .await
                })
            };
            let push = read_push(&mut peer).await;
            msg::write_msg(
                &mut peer,
                &Message::NewTunnelResp(NewTunnelResp {
                    tunnel_name: "web".into(),
                    remote_addr: String::new(),
                    error: wire.into(),
                    request_id: push.request_id.clone(),
                }),
            )
            .await
            .unwrap();
            let err = pusher.await.unwrap().expect_err("push refused");
            assert_eq!(err.http_status(), status, "{err}");
            assert!(!err.to_string().contains("not_allowed:"), "{err}");
            assert!(!control.has_tunnel("web").await);
        }

        control.shutdown().await;
        let _ = run.await;
    }

    /// Capability gate: a client that never advertised
    /// `push-tunnel-v1` gets no `PushTunnel` at all (its codec
    /// would treat the unknown type as a read error and reconnect
    /// in a loop) — the API error is the whole result.
    #[tokio::test]
    async fn push_without_capability_sends_nothing() {
        let (control, mut peer) = test_control("sess-push-old");
        let run = tokio::spawn(Arc::clone(&control).run());
        let port = free_port().await;

        let err = control
            .push_tunnel(PushAction::Create, tcp_tunnel("web", port))
            .await
            .expect_err("old client cannot be pushed to");
        assert!(matches!(err, PushError::NotSupported), "{err:?}");
        assert_eq!(err.http_status(), 501);
        // Nothing but pool requests reaches the client.
        let got = tokio::time::timeout(Duration::from_millis(300), read_non_pool(&mut peer)).await;
        assert!(got.is_err(), "a message was sent to an old client");

        control.shutdown().await;
        let _ = run.await;
    }

    /// One pending push per name; a client's own registration of
    /// the same name (empty request id) never completes the push —
    /// and then the create-only backstop refuses the push's
    /// registration because the name is now taken.
    #[tokio::test]
    async fn push_concurrent_same_name_and_own_registration_isolation() {
        let (control, mut peer) = test_control_push("sess-push-race");
        let run = tokio::spawn(Arc::clone(&control).run());
        let (p1, p2) = (free_port().await, free_port().await);

        let pusher = {
            let control = Arc::clone(&control);
            tokio::spawn(async move {
                control
                    .push_tunnel(PushAction::Create, tcp_tunnel("web", p1))
                    .await
            })
        };
        let push = read_push(&mut peer).await;

        // Second push for the same name: refused at once.
        let err = control
            .push_tunnel(PushAction::Replace, tcp_tunnel("web", p2))
            .await
            .expect_err("second in-flight push must conflict");
        assert!(matches!(err, PushError::Conflict(_)), "{err:?}");

        // The client's own registration of the same name registers
        // as a config tunnel and does not complete the push.
        msg::write_msg(&mut peer, &Message::NewTunnel(tcp_tunnel("web", p2)))
            .await
            .unwrap();
        match read_non_pool(&mut peer).await {
            Message::NewTunnelResp(resp) => assert!(resp.error.is_empty(), "{}", resp.error),
            other => panic!("expected NewTunnelResp, got {other:?}"),
        }
        assert_eq!(
            control.tunnel_origin("web").await,
            Some(TunnelOrigin::Config)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!pusher.is_finished(), "own registration completed the push");

        // Now the client answers the push: create-only refuses
        // because the name is taken, and the config tunnel stays.
        accept_push(&mut peer, &push).await;
        let err = pusher.await.unwrap().expect_err("create over taken name");
        assert!(matches!(err, PushError::Conflict(_)), "{err:?}");
        assert_eq!(err.http_status(), 409);
        let summaries = control.tunnel_summaries().await;
        assert_eq!(summaries[0].remote_addr, format!(":{p2}"));
        assert_eq!(summaries[0].origin, "config");

        control.shutdown().await;
        let _ = run.await;
    }

    #[tokio::test]
    async fn push_timeout_then_late_reply_is_harmless() {
        let (control, mut peer) = test_control_push("sess-push-timeout");
        let run = tokio::spawn(Arc::clone(&control).run());
        let port = free_port().await;

        let pusher = {
            let control = Arc::clone(&control);
            tokio::spawn(async move {
                control
                    .push_tunnel_timeout(
                        PushAction::Create,
                        tcp_tunnel("web", port),
                        Duration::from_millis(200),
                    )
                    .await
            })
        };
        let push = read_push(&mut peer).await;
        let err = pusher.await.unwrap().expect_err("push times out");
        assert!(matches!(err, PushError::Timeout), "{err:?}");
        assert_eq!(err.http_status(), 504);

        // The late answer still registers (the client did its
        // part) but completes nothing; origin falls back to config
        // because the pending entry is gone (documented race).
        accept_push(&mut peer, &push).await;
        match read_non_pool(&mut peer).await {
            Message::NewTunnelResp(resp) => assert!(resp.error.is_empty(), "{}", resp.error),
            other => panic!("expected NewTunnelResp, got {other:?}"),
        }
        assert!(control.has_tunnel("web").await);

        control.shutdown().await;
        let _ = run.await;
    }

    /// Deleting a pushed tunnel notifies the client to drop its
    /// entry; deleting a config tunnel sends nothing (kick
    /// semantics). Pushed tunnels also die with the session.
    #[tokio::test]
    async fn delete_pushed_notifies_client_and_session_end_drops_it() {
        let (control, mut peer) = test_control_push("sess-push-delete");
        let run = tokio::spawn(Arc::clone(&control).run());
        let (p1, p2) = (free_port().await, free_port().await);

        // A config tunnel and a pushed tunnel side by side.
        msg::write_msg(&mut peer, &Message::NewTunnel(tcp_tunnel("cfg", p1)))
            .await
            .unwrap();
        match read_non_pool(&mut peer).await {
            Message::NewTunnelResp(resp) => assert!(resp.error.is_empty(), "{}", resp.error),
            other => panic!("expected NewTunnelResp, got {other:?}"),
        }
        let pusher = {
            let control = Arc::clone(&control);
            tokio::spawn(async move {
                control
                    .push_tunnel(PushAction::Create, tcp_tunnel("web", p2))
                    .await
            })
        };
        let push = read_push(&mut peer).await;
        accept_push(&mut peer, &push).await;
        pusher.await.unwrap().expect("push succeeds");
        let _ = read_non_pool(&mut peer).await; // NewTunnelResp

        // Kick the config tunnel: no message to the client.
        assert!(control.kick_tunnel("cfg").await);
        let got = tokio::time::timeout(Duration::from_millis(300), read_non_pool(&mut peer)).await;
        assert!(got.is_err(), "config kick must not notify the client");

        // Kick the pushed tunnel: a remove push follows.
        assert!(control.kick_tunnel("web").await);
        let remove = read_push(&mut peer).await;
        assert_eq!(remove.action, PushAction::Remove);
        assert_eq!(remove.tunnel.tunnel_name, "web");
        assert!(!control.has_tunnel("web").await);

        // A pushed tunnel still live at session end is dropped
        // with the session (nothing persists server-side).
        let pusher = {
            let control = Arc::clone(&control);
            tokio::spawn(async move {
                control
                    .push_tunnel(PushAction::Create, tcp_tunnel("gone", p2))
                    .await
            })
        };
        let push = read_push(&mut peer).await;
        accept_push(&mut peer, &push).await;
        pusher.await.unwrap().expect("push succeeds");
        control.shutdown().await;
        let _ = run.await;
        assert!(!control.has_tunnel("gone").await);
    }

    /// A failed replace (new port cannot bind) reports the
    /// registration error and keeps the old pushed tunnel.
    #[tokio::test]
    async fn push_replace_failure_keeps_old_tunnel() {
        let (control, mut peer) = test_control_push("sess-push-replace");
        let run = tokio::spawn(Arc::clone(&control).run());
        let port = free_port().await;
        let blocker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blocked = blocker.local_addr().unwrap().port();

        let pusher = {
            let control = Arc::clone(&control);
            tokio::spawn(async move {
                control
                    .push_tunnel(PushAction::Create, tcp_tunnel("web", port))
                    .await
            })
        };
        let push = read_push(&mut peer).await;
        accept_push(&mut peer, &push).await;
        pusher.await.unwrap().expect("create succeeds");
        let _ = read_non_pool(&mut peer).await;

        let pusher = {
            let control = Arc::clone(&control);
            tokio::spawn(async move {
                control
                    .push_tunnel(PushAction::Replace, tcp_tunnel("web", blocked))
                    .await
            })
        };
        let push = read_push(&mut peer).await;
        accept_push(&mut peer, &push).await;
        let err = pusher.await.unwrap().expect_err("replace cannot bind");
        assert_eq!(err.http_status(), 422, "{err}");
        assert!(control.has_tunnel("web").await);
        assert_eq!(
            control.tunnel_origin("web").await,
            Some(TunnelOrigin::Pushed)
        );
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("old pushed tunnel still accepts");

        drop(blocker);
        control.shutdown().await;
        let _ = run.await;
    }

    #[tokio::test]
    async fn shutdown_fails_pending_push() {
        let (control, mut peer) = test_control_push("sess-push-shutdown");
        let run = tokio::spawn(Arc::clone(&control).run());
        let port = free_port().await;
        let pusher = {
            let control = Arc::clone(&control);
            tokio::spawn(async move {
                control
                    .push_tunnel(PushAction::Create, tcp_tunnel("web", port))
                    .await
            })
        };
        let _push = read_push(&mut peer).await;
        control.shutdown().await;
        let err = pusher.await.unwrap().expect_err("session ended");
        assert!(matches!(err, PushError::SessionClosed), "{err:?}");
        let _ = run.await;
    }
}
