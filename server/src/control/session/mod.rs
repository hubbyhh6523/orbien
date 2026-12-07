mod data_pool;
mod register;
pub(crate) mod validate;

use crate::access::AccessPolicy;
use crate::dashboard::audit::{self, AuditActor};
use crate::metrics::{MemMetrics, ServerMetrics};
use crate::service::ReconnectReason;
use orbien_core::ratelimit::LogThrottle;
use crate::tunnel::{
    definition_hash, HealthStore, HttpGw, HttpsGw, TcpMux, TunnelManager, TunnelSummary,
};
use anyhow::{anyhow, Result};
use orbien_core::config::ServerConfig;
use orbien_core::msg::{
    self, CloseTunnel, HealthReport, HealthState, KickOut, Message, NewTunnel, Ping, Pong,
};
use orbien_core::transport::DynStream;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{mpsc, Mutex, Notify, RwLock};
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
/// `NewTunnel` of the same name applies after it — while Ping, health
/// reports and P2P messages are handled as they arrive. A Pong may
/// overtake a pending `NewTunnelResp`; clients match responses by
/// tunnel name and treat Ping independently, so that is harmless.
enum TunnelOp {
    New(Box<NewTunnel>),
    Close(CloseTunnel),
}

/// Pending tunnel operations per session. Twice the per-session tunnel
/// cap, so a login bulk registration never fills it; a client flooding
/// past it gets read-loop backpressure instead of unbounded queueing.
const TUNNEL_OP_QUEUE: usize = 64;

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
    data_notify: Notify,
    /// Visitors waiting for a data connection, per tunnel name (#13).
    /// std Mutex: the ops are two-line counter bumps, no await inside.
    waiting_visitors: std::sync::Mutex<HashMap<String, usize>>,
    /// `ReqDataConn` sent but not yet answered by a data connection
    /// (#13). Capped at `pool_count + burst`; released in push_data_conn.
    outstanding_data_conns: AtomicUsize,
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
            .or_else(|_| {
                client_ip
                    .parse::<IpAddr>()
                    .map(|ip| SocketAddr::new(ip, 0))
            })
            .unwrap_or_else(|_| SocketAddr::from_str("0.0.0.0:0").unwrap());

        let (reader, writer) = tokio::io::split(stream);
        let (tunnel_ops_tx, tunnel_ops_rx) = mpsc::channel(TUNNEL_OP_QUEUE);
        // #11: the data-conn pool holds at most what the server asked the
        // client for (pool_count), not a hardcoded 64.
        let (data_tx, data_rx) = mpsc::channel(pool_count.max(1));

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
            data_notify: Notify::new(),
            waiting_visitors: std::sync::Mutex::new(HashMap::new()),
            outstanding_data_conns: AtomicUsize::new(0),
            unexpected_messages: AtomicUsize::new(0),
            log_throttle: LogThrottle::new(Duration::from_secs(10)),
            shutdown_notify: Notify::new(),
            tunnels: Mutex::new(TunnelManager::new()),
            tunnel_ops_tx,
            tunnel_ops_rx: Mutex::new(Some(tunnel_ops_rx)),
            register_lock: Mutex::new(()),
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

    /// #4: current health of one tunnel, `unknown` when never
    /// registered or never reported. Used by the ingress gateways.
    pub async fn health_state(&self, name: &str) -> HealthState {
        self.health.lock().await.state(name)
    }

    /// #4: (name, state) for every tunnel this session registered.
    /// Used by the dashboard snapshot.
    pub async fn health_snapshot(&self) -> Vec<(String, HealthState)> {
        self.health.lock().await.snapshot()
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

    pub async fn kick_tunnel(&self, name: &str) -> bool {
        let mut tm = self.tunnels.lock().await;
        if let Some(ty) = tm.remove(name).await {
            self.metrics.close_tunnel(name, ty);
            // #4: a kicked tunnel stops being probed or gated.
            self.note_health_closed(name).await;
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
        // read loop below stays free for Ping/health/P2P while a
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
                // #4: a health report is a state update, not an error:
                // a bad one is logged and dropped inside the handler,
                // the session is not kicked and the counter below is
                // not touched.
                Message::HealthReport(r) => self.handle_health_report(r).await,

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
                    let n = self
                        .unexpected_messages
                        .fetch_add(1, Ordering::SeqCst)
                        + 1;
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
        self.shutdown_notify.notify_waiters();
        self.data_notify.notify_waiters();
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
    use super::test_control;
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
}
