use crate::connector::{build_connector, Connector};
use crate::control::p2p::{
    connect_initiator, run_visitor, serve_responder, NegotiateFn, OnP2pStatus, P2pChannel,
};
use crate::handle::OnP2pStatus as HandleP2pStatus;
use crate::health::{self, CAPABILITY_HEALTH_REPORT_V1};
use crate::sanitize::sanitize_for_logging;
use crate::session_id;
use crate::tunnel::{TunnelManager, TunnelOrigin};
use crate::watch::{OpOutcome, WatchCtx, WatchOp};
use anyhow::{anyhow, bail, Result};
use orbien_core::auth;
use orbien_core::config::P2pVisitorConfig;
use orbien_core::config::{
    allow_list_allows, AllowTarget, ClientConfig, TunnelConfig, TunnelTransportConfig,
};
use orbien_core::msg::{
    self, CloseTunnel, HealthReport, Login, Message, MessageReadError, NewDataConn, NewTunnel,
    NewTunnelResp, P2pAddr, P2pInfo, P2pReady, P2pReq, P2pStatusReport, Ping, PushAction,
    PushTunnel, ReqDataConnReject, CAPABILITY_DATA_CONN_REJECT_V1, CAPABILITY_P2P_STATUS_V1,
    CAPABILITY_P2P_V2, CAPABILITY_PUSH_TUNNEL_V1, CAPABILITY_SOCKS5_UDP_V1,
};
use orbien_core::p2p::{
    bind_punch_sockets, filter_remote_candidates, gather_candidates, parse_candidates, punch,
};
use orbien_core::transport::DynStream;
use orbien_core::VERSION;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio::time::{interval, sleep};
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
pub enum SessionEnd {
    Disconnected { session_id: String },
    Kicked { session_id: String, reason: String },
}

type CtrlRead = ReadHalf<DynStream>;
type CtrlWrite = WriteHalf<DynStream>;
use crate::handle::OnTunnelRemote;

/// Burst above `pool_count` the client tolerates for simultaneous
/// `ReqDataConn` handling (#13). Mirrors the server's default
/// `limits.maxOutstandingDataConns`; the server enforces its own
/// configured cap too, this is the client-side backstop.
///
/// #64: this caps data connections *being established*, not data
/// connections in existence. Before, the counter covered the
/// whole join lifetime, so the default pool_count=1 locked the
/// session to 9 concurrent visitors no matter how idle they
/// were (yamux capacity 256, 3.5% utilised).
const DATA_CONN_BURST: usize = 32;

/// Hard cap on data connections in existence per session (#64):
/// pooled idle + visitor-held. The establishment cap alone
/// would let a buggy or hostile server accumulate unbounded
/// join tasks by completing establishments one after another;
/// in yamux mode the stream cap (256 by default) binds first,
/// this is the backstop for non-mux transports and raised
/// stream caps. At ~41 KiB idle per connection this is ~42 MiB
/// worst case, reached only under a genuine visitor flood.
const MAX_DATA_CONNS: usize = 1024;
/// Per-session cap for server-triggered asynchronous control work.
const MAX_CONTROL_MESSAGE_TASKS: usize = 32;

fn try_acquire_control_task(semaphore: &Arc<Semaphore>) -> Option<OwnedSemaphorePermit> {
    semaphore.clone().try_acquire_owned().ok()
}

fn drain_control_message_tasks(tasks: &mut JoinSet<()>) {
    while let Some(result) = tasks.try_join_next() {
        if let Err(error) = result {
            if !error.is_cancelled() {
                tracing::warn!(%error, "control message task failed");
            }
        }
    }
}

/// Outcome of admitting one `ReqDataConn` (#64).
enum DataConnAdmission {
    Admit,
    /// Refuse with this machine-readable reason tag, sent to the
    /// server in `ReqDataConnReject` when it negotiated
    /// `data-conn-reject-v1`.
    Reject(&'static str),
}

/// Admit one data connection against the establishment cap and
/// the total cap (#64), claiming both slots atomically enough
/// for counters (fetch_add, roll back on refusal). The
/// establishment slot is released by [`EstablishmentGuard`]
/// when `StartDataConn` arrives; the total slot is released
/// when the data task ends.
fn admit_data_conn(
    establishing: &AtomicUsize,
    total: &AtomicUsize,
    establishment_cap: usize,
    total_cap: usize,
) -> DataConnAdmission {
    if total.fetch_add(1, Ordering::SeqCst) >= total_cap {
        total.fetch_sub(1, Ordering::SeqCst);
        return DataConnAdmission::Reject("total_cap");
    }
    if establishing.fetch_add(1, Ordering::SeqCst) >= establishment_cap {
        establishing.fetch_sub(1, Ordering::SeqCst);
        total.fetch_sub(1, Ordering::SeqCst);
        return DataConnAdmission::Reject("establishment_cap");
    }
    DataConnAdmission::Admit
}

/// RAII release of one establishment slot (#64). Dropped when
/// `StartDataConn` arrives (establishment done, join begins) or
/// on any establishment failure/cancellation.
struct EstablishmentGuard(Arc<AtomicUsize>);

impl Drop for EstablishmentGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Seconds the client waits for the server's Challenge after sending
/// Hello on a control stream (#12). Longer than the server's
/// pre-login deadline would be pointless: the server closes the
/// connection at 10s.
const CHALLENGE_WAIT_SECS: u64 = 10;

/// Capability this client advertises in Login (#12). The server
/// records it; the challenge response binds it.
const CAPABILITY_CHALLENGE_AUTH_V1: &str = "challenge-auth-v1";

/// #12: read the server's Challenge, its answer to the client's Hello
/// on every control or data stream. An old server never sends one —
/// that is a hard cut, not a fallback.
async fn read_challenge(stream: &mut DynStream) -> Result<msg::Challenge> {
    let msg = tokio::time::timeout(
        Duration::from_secs(CHALLENGE_WAIT_SECS),
        msg::read_msg(stream),
    )
    .await
    .map_err(|_| {
        anyhow!("server does not support challenge authentication (no Challenge received)")
    })??;
    match msg {
        Message::Challenge(c) => Ok(c),
        other => Err(anyhow!(
            "expected Challenge, got message type {}; server does not support challenge authentication",
            other.type_byte()
        )),
    }
}

/// How long a `--watch` op waits for the server's `NewTunnelResp` before
/// the tunnel is treated as failed (and a modify restores the old
/// definition).
const WATCH_OP_RESP_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Control {
    cfg: ClientConfig,
    session_id: String,
    /// Hex-encoded session secret issued by the server at login (#11);
    /// data-connection proofs are HMACs keyed by it.
    session_secret: String,
    reader: Mutex<CtrlRead>,
    writer: Mutex<CtrlWrite>,
    tunnels: TunnelManager,
    connector: Arc<dyn Connector>,
    cancel: CancellationToken,
    data_tasks: Mutex<JoinSet<()>>,
    control_message_tasks: Arc<Semaphore>,
    control_tasks: Mutex<JoinSet<()>>,
    task_limit_closed: std::sync::atomic::AtomicBool,
    /// Data connections currently being established (#13, #64):
    /// claimed at `ReqDataConn`, released when `StartDataConn`
    /// arrives — NOT held for the join lifetime (that was the
    /// bug that capped default concurrency at pool_count + 8).
    /// A plain `data_tasks.len()` cannot be used: `JoinSet::len`
    /// also counts finished-but-unjoined tasks.
    data_conns_establishing: Arc<AtomicUsize>,
    /// Data connections in existence, pooled + visitor-held
    /// (#64), capped at [`MAX_DATA_CONNS`].
    data_conns_total: Arc<AtomicUsize>,
    /// #64: whether the server advertised `data-conn-reject-v1`
    /// in `LoginResp`. Refusals are only sent when true, so a
    /// new client never sends an unknown type byte to an old
    /// server; the old server's pool then relies on its own
    /// behaviour (silent drop, as before).
    data_conn_reject_supported: bool,
    on_tunnel_remote: OnTunnelRemote,
    last_pong_unix: AtomicI64,
    /// `--watch` ops awaiting the server's `NewTunnelResp`, keyed by
    /// `name:<tunnel>`; server pushes (#10) wait under
    /// `req:<request_id>` so a push result and a watch result for
    /// the same tunnel name can never complete each other. A
    /// login-time registration has no waiter and takes the old path.
    resp_waiters: Mutex<HashMap<String, oneshot::Sender<OpOutcome>>>,
    /// Serializes `--watch` applies and server-push applies (#10),
    /// so the two can never interleave on the same tunnel name
    /// (config-wins is decided by whichever runs second, whole).
    apply_lock: Mutex<()>,
    /// #10: parsed `serverTunnelAllowList`, attached to every
    /// pushed entry for the connect-time target check.
    push_allow_list: Arc<Vec<AllowTarget>>,
    /// `--watch` op channel, if `--watch` is on. `None` while no op can
    /// arrive (watch off); the receiver is consumed by `reader_loop`.
    watch_rx: Mutex<Option<mpsc::Receiver<WatchOp>>>,
    on_remote_removed: Arc<dyn Fn(String) + Send + Sync>,
    /// #4: whether the server advertised `health-report-v1` in
    /// `LoginResp`. Probes only run (and reports are only sent) when
    /// this is true, so a new client never sends an unknown message to
    /// an old server.
    health_supported: bool,
    /// #7: whether the server advertised `p2p-v2` in `LoginResp`.
    /// P2P messages from a server that did not are ignored: an old
    /// server brokers without the capability gate or the responder
    /// marking, so acting on its `P2pInfo`/`P2pReady` would reopen
    /// the unauthenticated-attach hole this capability closes.
    p2p_supported: bool,
    /// #7 slice 4: visitor status sink for the desktop listing,
    /// plus the channel to the server-report forwarder. Reports
    /// go to the server only when it advertised
    /// `p2p-status-v1`; the desktop sink always gets them.
    on_p2p_status: HandleP2pStatus,
    p2p_status_tx: mpsc::Sender<P2pStatusReport>,
    p2p_status_supported: bool,
    /// #4: probe tasks send state changes here; one forwarder task
    /// drains the channel onto the control stream.
    health_tx: mpsc::Sender<HealthReport>,
    /// #4: probe tasks by tunnel name, so `--watch` can restart or
    /// stop one when its tunnel changes. std Mutex: aborting a handle
    /// never awaits.
    health_tasks: std::sync::Mutex<HashMap<String, tokio::task::AbortHandle>>,
    /// #7: visitor negotiations in flight, by broker token. The
    /// `P2pReady` handler completes the entry with the established
    /// channel (or the failure).
    p2p_pending: Mutex<HashMap<String, P2pPending>>,
    /// #7: punch sockets created at `P2pInfo` time (candidates are
    /// gathered on them), retrieved at `P2pReady` so STUN and
    /// punching share one NAT mapping. Entries expire with the
    /// negotiation budget if `P2pReady` never arrives.
    p2p_sockets: Mutex<HashMap<String, Vec<UdpSocket>>>,
    /// #7: live responder channels, capped so repeated pairing
    /// cannot accumulate unbounded backend attach tasks.
    p2p_responder_channels: AtomicUsize,
}

/// One in-flight visitor negotiation (#7).
struct P2pPending {
    tx: oneshot::Sender<Result<P2pChannel>>,
    visitor: P2pVisitorConfig,
    deadline: Instant,
}

/// Max concurrent responder direct channels per client (#7).
const MAX_P2P_RESPONDER_CHANNELS: usize = 8;

impl Control {
    // #4, slice 2: the `reconnect_attempt` parameter took this to 8
    // arguments; same allow as the other long signatures in this repo.
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        cfg: &ClientConfig,
        previous_session_id: String,
        reconnect_attempt: u32,
        config_path: &Path,
        parent_cancel: CancellationToken,
        on_connected: impl FnOnce(),
        on_tunnel_remote: OnTunnelRemote,
        on_p2p_status: HandleP2pStatus,
        watch: Option<WatchCtx>,
    ) -> Result<SessionEnd> {
        let session_cancel = parent_cancel.child_token();
        let connector = build_connector(cfg).await?;
        let mut stream = connector.open().await?;
        tracing::info!(
            endpoint = %cfg.server_endpoint(),
            protocol = %cfg.transport.protocol,
            tcp_mux = cfg.uses_yamux(),
            "control stream opened"
        );

        // #12: announce the stream with an empty Hello, then wait for
        // the server's Challenge and answer it. The response is an HMAC
        // over the challenge nonce and the Login fields, so a captured
        // Login cannot be replayed on another connection. The Hello must
        // come first: yamux 0.14 and quinn 0.11 open outbound streams
        // lazily — the peer only learns of a stream when the opener
        // writes to it — so reading first would deadlock (the server
        // never sees the stream). A server that never sends a Challenge
        // is an old server — hard cut, no fallback to the
        // timestamp-only digest.
        msg::write_msg(&mut stream, &Message::Hello(msg::Hello::default())).await?;
        let challenge = read_challenge(&mut stream).await?;
        let client_nonce = auth::new_nonce();
        let hostname = hostname();
        let timestamp = now_secs();
        // #10: push-tunnel-v1 is advertised whether or not the
        // opt-in is on — advertisement means protocol support, and
        // a push to an opted-out client is rejected with a clear
        // error instead of looking like an old client.
        // #7: same for p2p-v2 — it means "I check the per-tunnel
        // service opt-in before acting as responder", not "pair
        // with me"; unmarked tunnels are refused locally.
        let capabilities = vec![
            CAPABILITY_CHALLENGE_AUTH_V1.to_string(),
            CAPABILITY_HEALTH_REPORT_V1.to_string(),
            CAPABILITY_PUSH_TUNNEL_V1.to_string(),
            CAPABILITY_P2P_V2.to_string(),
            // #7 slice 4: can send P2pStatusReport; only sent
            // when the server advertises the same capability.
            CAPABILITY_P2P_STATUS_V1.to_string(),
            // #64: can send ReqDataConnReject; only sent when
            // the server advertises the same capability.
            CAPABILITY_DATA_CONN_REJECT_V1.to_string(),
            // #72: can serve a SOCKS5 UDP sidecar data connection.
            // Advertised regardless of the per-tunnel opt-in, like
            // push-tunnel-v1: it means protocol support, and the
            // server only binds the UDP sidecar for a registration
            // that asks (`socks5Udp`, set only when the tunnel opted
            // in with `plugin.udpAssociate`).
            CAPABILITY_SOCKS5_UDP_V1.to_string(),
        ];
        // #11: prove possession of the previous session's secret when
        // resuming its id. Without a stored secret (or with a wrong one)
        // the server issues a new id instead of taking over the old one.
        let resume_secret = session_id::load_resume_secret(config_path);
        let resume_proof = if previous_session_id.is_empty() || resume_secret.is_empty() {
            String::new()
        } else {
            auth::compute_session_proof(&resume_secret, "resume", &previous_session_id, timestamp)
        };
        let challenge_response = auth::compute_login_response(
            &cfg.auth.token,
            &challenge.nonce,
            &previous_session_id,
            &cfg.user,
            &hostname,
            cfg.transport.pool_count,
            VERSION,
            &capabilities,
        );
        let login = Login {
            version: VERSION.into(),
            hostname,
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            user: cfg.user.clone(),
            timestamp,
            session_id: previous_session_id,
            pool_count: cfg.transport.pool_count,
            resume_proof,
            challenge_response,
            client_nonce: client_nonce.clone(),
            capabilities,
            // #4, slice 2: attempt count for the server's reconnect
            // history (0 on the first login of this process).
            reconnect_attempt,
        };
        tracing::info!(
            hostname = %login.hostname,
            os = %login.os,
            arch = %login.arch,
            user = %login.user,
            "login identity"
        );

        msg::write_msg(&mut stream, &Message::Login(login)).await?;

        let resp = match msg::read_msg(&mut stream).await {
            Ok(Message::LoginResp(r)) => r,
            Ok(other) => {
                return Err(anyhow!(
                    "expected LoginResp, got message type {}; check server version",
                    other.type_byte()
                ));
            }
            Err(e) => {
                return Err(anyhow!(
                    "server closed connection before sending LoginResp: {e}; \
                     verify transport.tls, tcpMux, protocol, token, and bind_port match on both sides"
                ));
            }
        };

        if !resp.error.is_empty() {
            return Err(anyhow!("login rejected by server: {}", resp.error));
        }

        // #12: the server proves it knows the token before the client
        // acts on any ReqDataConn/StartDataConn. A server that cannot
        // prove it must not be allowed to make the client open a local
        // connection.
        if !auth::verify_server_proof(
            &cfg.auth.token,
            &resp.server_proof,
            &client_nonce,
            &resp.session_id,
        ) {
            return Err(anyhow!(
                "server proof verification failed: the server did not prove it knows the token; refusing to proceed"
            ));
        }

        tracing::info!(session_id = %resp.session_id, "login ok");
        if let Err(e) = session_id::save(config_path, &resp.session_id) {
            tracing::warn!(error = %e, "failed to persist session_id");
        }
        // #11: store the new session secret for resume and data-conn
        // proofs. An old server leaves it empty; data conns then carry
        // no proof and are refused by a new server (hard cut).
        if !resp.resume_token.is_empty() {
            if let Err(e) = session_id::save_resume_secret(config_path, &resp.resume_token) {
                tracing::warn!(error = %e, "failed to persist resume secret");
            }
        }

        let (reader, writer) = tokio::io::split(stream);
        let (watch_rx, on_remote_removed) = match watch {
            Some(ctx) => (Some(ctx.rx), ctx.on_remote_removed),
            None => (None, Arc::new(|_| {}) as Arc<dyn Fn(String) + Send + Sync>),
        };
        // #4: the server advertises the capabilities it speaks in
        // `LoginResp`; probes (and reports) only run when it listed
        // `health-report-v1`. An old server sends no capabilities.
        let health_supported = resp
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_HEALTH_REPORT_V1);
        let p2p_supported = resp.capabilities.iter().any(|c| c == CAPABILITY_P2P_V2);
        let p2p_status_supported = resp
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_P2P_STATUS_V1);
        let data_conn_reject_supported = resp
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_DATA_CONN_REJECT_V1);
        // #72: without the server's advertisement there is no UDP
        // listener on the tunnel port, so the SOCKS5 plugin refuses
        // ASSOCIATE instead of black-holing datagrams.
        let socks5_udp_supported = resp
            .capabilities
            .iter()
            .any(|c| c == CAPABILITY_SOCKS5_UDP_V1);
        let (health_tx, health_rx) = mpsc::channel::<HealthReport>(32);
        let (p2p_status_tx, p2p_status_rx) = mpsc::channel::<P2pStatusReport>(32);
        let ctl = Arc::new(Control {
            cfg: cfg.clone(),
            session_id: resp.session_id.clone(),
            session_secret: resp.resume_token.clone(),
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            tunnels: {
                let tunnels = TunnelManager::from_config(cfg)?;
                tunnels.set_socks5_udp_supported(socks5_udp_supported);
                tunnels
            },
            connector,
            cancel: session_cancel.clone(),
            data_tasks: Mutex::new(JoinSet::new()),
            control_message_tasks: Arc::new(Semaphore::new(MAX_CONTROL_MESSAGE_TASKS)),
            control_tasks: Mutex::new(JoinSet::new()),
            task_limit_closed: std::sync::atomic::AtomicBool::new(false),
            data_conns_establishing: Arc::new(AtomicUsize::new(0)),
            data_conns_total: Arc::new(AtomicUsize::new(0)),
            data_conn_reject_supported,
            on_tunnel_remote,
            last_pong_unix: AtomicI64::new(now_secs()),
            resp_waiters: Mutex::new(HashMap::new()),
            apply_lock: Mutex::new(()),
            push_allow_list: Arc::new(cfg.server_tunnel_targets()),
            watch_rx: Mutex::new(watch_rx),
            on_remote_removed,
            health_supported,
            p2p_supported,
            on_p2p_status,
            p2p_status_tx,
            p2p_status_supported,
            health_tx,
            health_tasks: std::sync::Mutex::new(HashMap::new()),
            p2p_pending: Mutex::new(HashMap::new()),
            p2p_sockets: Mutex::new(HashMap::new()),
            p2p_responder_channels: AtomicUsize::new(0),
        });

        ctl.register_all_tunnels().await?;
        on_connected();
        // #4: start probing every tunnel with a `healthCheck`, now
        // that the server knows about them.
        ctl.start_all_health_probes();
        // #7: visitor listeners + negotiation loops, one per
        // [[p2p.visitors]] entry. They live and die with the
        // session; a reconnect rebinds and re-negotiates.
        ctl.start_p2p_visitors(&session_cancel);

        let hb = Arc::clone(&ctl);
        let hb_cancel = session_cancel.clone();
        let heartbeat = tokio::spawn(async move {
            tokio::select! {
                _ = hb_cancel.cancelled() => {}
                _ = hb.heartbeat_loop() => {}
            }
        });

        let to = Arc::clone(&ctl);
        let to_cancel = session_cancel.clone();
        let timeout_watch = tokio::spawn(async move {
            tokio::select! {
                _ = to_cancel.cancelled() => {}
                _ = to.heartbeat_timeout_loop() => {}
            }
        });

        // #4: one forwarder drains probe reports onto the control
        // stream; probe tasks never touch the writer themselves.
        let fwd = Arc::clone(&ctl);
        let fwd_cancel = session_cancel.clone();
        let health_fwd = tokio::spawn(async move {
            let mut rx = health_rx;
            loop {
                tokio::select! {
                    _ = fwd_cancel.cancelled() => break,
                    msg = rx.recv() => {
                        match msg {
                            Some(report) => {
                                let mut writer = fwd.writer.lock().await;
                                if msg::write_msg(&mut *writer, &health::report_message(report))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        // #7 slice 4: same forwarder shape for visitor status.
        let fwd = Arc::clone(&ctl);
        let fwd_cancel = session_cancel.clone();
        let p2p_status_fwd = tokio::spawn(async move {
            let mut rx = p2p_status_rx;
            loop {
                tokio::select! {
                    _ = fwd_cancel.cancelled() => break,
                    msg = rx.recv() => {
                        match msg {
                            Some(report) => {
                                let mut writer = fwd.writer.lock().await;
                                if msg::write_msg(
                                    &mut *writer,
                                    &Message::P2pStatusReport(report),
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        let result = ctl.clone().reader_loop().await;
        ctl.shutdown().await;
        heartbeat.abort();
        timeout_watch.abort();
        health_fwd.abort();
        p2p_status_fwd.abort();
        let _ = heartbeat.await;
        let _ = timeout_watch.await;
        let _ = health_fwd.await;
        let _ = p2p_status_fwd.await;

        match result {
            Ok(ReaderEnd::Kicked(reason)) => Ok(SessionEnd::Kicked {
                session_id: resp.session_id,
                reason,
            }),
            Ok(ReaderEnd::Closed) => Ok(SessionEnd::Disconnected {
                session_id: resp.session_id,
            }),
            Err(e) => Err(e),
        }
    }

    async fn shutdown(&self) {
        self.cancel.cancel();
        // #4: stop every probe task; the forwarder in `start` ends on
        // the same cancel token.
        for (_, handle) in self
            .health_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
        {
            handle.abort();
        }
        {
            let mut writer = self.writer.lock().await;
            let _ = writer.shutdown().await;
        }
        let mut tasks = self.data_tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        drop(tasks);
        self.task_limit_closed.store(true, Ordering::Release);
        let mut tasks = self.control_tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    // ── #4: health probing ──────────────────────────────────────────────
    //
    // One probe task per tunnel with a `healthCheck`. The task owns its
    // config snapshot (name, service address, thresholds), so a
    // `--watch` modify that changes the definition restarts it, while
    // an unchanged definition leaves it running.

    /// Start probing every configured tunnel with a `healthCheck`.
    /// No-op when the server did not advertise `health-report-v1`.
    fn start_all_health_probes(&self) {
        if !self.health_supported {
            return;
        }
        for tunnel in &self.cfg.tunnels {
            self.start_health_probe(tunnel);
        }
    }

    /// Start (or restart) the probe task for one tunnel. A restart
    /// drops the old task's state machine, so the tunnel reports from
    /// `unknown` again — matching the server, which resets the stored
    /// state when the re-registered definition changes.
    fn start_health_probe(&self, tunnel: &TunnelConfig) {
        if !self.health_supported {
            return;
        }
        let Some(hc) = tunnel.health_check.clone() else {
            return;
        };
        let addr = tunnel.service.trim().to_string();
        if addr.is_empty() {
            return;
        }
        self.stop_health_probe(&tunnel.name);
        let name = tunnel.name.clone();
        let tx = self.health_tx.clone();
        let cancel = self.cancel.clone();
        let handle = tokio::spawn(health::run_probe_loop(name.clone(), addr, hc, cancel, tx));
        self.health_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name, handle.abort_handle());
    }

    /// Stop the probe task for one tunnel, if any.
    fn stop_health_probe(&self, name: &str) {
        if let Some(handle) = self
            .health_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name)
        {
            handle.abort();
        }
    }

    /// Reconcile the probe task after a `--watch` modify that the
    /// server accepted. An unchanged definition (same service and
    /// same `healthCheck`) leaves the running probe — and its state —
    /// alone; anything else restarts it from `unknown`, and a removed
    /// `healthCheck` stops it.
    fn reconcile_health_probe(&self, old: &TunnelConfig, new: &TunnelConfig) {
        if new.health_check.is_none() {
            self.stop_health_probe(&new.name);
            return;
        }
        if old.service.trim() != new.service.trim() || old.health_check != new.health_check {
            self.start_health_probe(new);
        }
    }

    async fn register_all_tunnels(&self) -> Result<()> {
        for p in &self.cfg.tunnels {
            let msg = new_tunnel_msg(p)?;
            let mut writer = self.writer.lock().await;
            msg::write_msg(&mut *writer, &msg).await?;
            match p.protocol.as_str() {
                "tcp" => tracing::info!(
                    name = %p.name, service = %p.service,
                    remote_port = p.remote_port, "sent NewTunnel"
                ),
                "udp" => tracing::info!(
                    name = %p.name, service = %p.service,
                    remote_port = p.remote_port, "sent NewTunnel udp"
                ),
                "tcpmux" => tracing::info!(
                    name = %p.name, service = %p.service,
                    remote_port = p.remote_port, "sent NewTunnel tcpmux"
                ),
                "http" => tracing::info!(
                    name = %p.name, service = %p.service,
                    domains = ?p.domains, "sent NewTunnel http"
                ),
                "https" => tracing::info!(
                    name = %p.name, service = %p.service,
                    domains = ?p.domains, "sent NewTunnel https"
                ),
                _ => {}
            }
        }
        Ok(())
    }

    // ── `--watch` ops ────────────────────────────────────────────────────
    //
    // The watch task sends one op at a time and awaits its outcome before
    // sending the next, so applies are serialized end to end and can never
    // interleave their `NewTunnel` / `CloseTunnel` messages. Each op runs
    // on its own task (spawned from `reader_loop`) so waiting for the
    // server's reply never stalls the control stream.

    async fn apply_watch_op(self: Arc<Self>, op: WatchOp) {
        // #10: one apply at a time across watch ops and server
        // pushes, so a config-wins overwrite and a push of the same
        // name cannot interleave halfway.
        let _guard = self.apply_lock.lock().await;
        match op {
            WatchOp::Add { tunnel, done } => {
                let outcome = self.apply_add(&tunnel).await;
                self.finish_watch_op(&tunnel.name, outcome, done);
            }
            WatchOp::Remove { name, done } => {
                let outcome = self.apply_remove(&name).await;
                self.finish_watch_op(&name, outcome, done);
            }
            WatchOp::Modify { new, old, done } => {
                let outcome = self.apply_modify(&new, &old).await;
                self.finish_watch_op(&new.name, outcome, done);
            }
        }
    }

    /// Report one op's outcome to the watch task, with a failure line in
    /// the log. `tracing` reaches both the CLI log and the desktop log
    /// view (`ClientUiLogLayer`), so no separate status channel is needed.
    fn finish_watch_op(&self, name: &str, outcome: OpOutcome, done: oneshot::Sender<OpOutcome>) {
        if let OpOutcome::Failed(reason) = &outcome {
            tracing::error!(
                tunnel = %name,
                reason = %sanitize_for_logging(reason),
                "watch: tunnel change failed"
            );
        }
        let _ = done.send(outcome);
    }

    async fn apply_add(&self, tunnel: &orbien_core::config::TunnelConfig) -> OpOutcome {
        // Validate and build everything before touching the running state.
        let entry = match self.tunnels.build_entry(tunnel) {
            Ok(e) => e,
            Err(e) => return OpOutcome::Failed(format!("invalid tunnel definition: {e}")),
        };
        let msg = match new_tunnel_msg(tunnel) {
            Ok(m) => m,
            Err(e) => return OpOutcome::Failed(e.to_string()),
        };
        // #10: config wins over a pushed tunnel of the same name —
        // the insert below overwrites it. Snapshot it first so a
        // rejected registration restores the pushed tunnel instead
        // of leaving the name empty locally while the server still
        // has the pushed registration.
        let replaced = self.tunnels.get(&tunnel.name);
        self.tunnels.insert(entry);
        match self
            .send_new_tunnel_and_wait(&msg, &format!("name:{}", tunnel.name))
            .await
        {
            Ok(()) => {
                tracing::info!(name = %tunnel.name, "watch: tunnel added");
                // #4: a newly added tunnel starts probing like one
                // registered at login.
                self.start_health_probe(tunnel);
                OpOutcome::Applied
            }
            Err(reason) => {
                // The server never registered it; restore whatever
                // the insert replaced (a pushed tunnel, #10) or drop
                // the local entry so the manager matches the server.
                match replaced {
                    Some(old) => {
                        self.tunnels.insert_keep_udp(old).await;
                    }
                    None => {
                        self.tunnels.remove(&tunnel.name);
                    }
                }
                OpOutcome::Failed(reason)
            }
        }
    }

    async fn apply_remove(&self, name: &str) -> OpOutcome {
        let msg = Message::CloseTunnel(CloseTunnel {
            tunnel_name: name.to_owned(),
        });
        {
            let mut writer = self.writer.lock().await;
            if let Err(e) = msg::write_msg(&mut *writer, &msg).await {
                return OpOutcome::Failed(format!("failed to send CloseTunnel: {e}"));
            }
        }
        // Dropping the entry cancels its in-flight UDP forwarder; the
        // server drops the listener. Established TCP/HTTP/HTTPS
        // connections are independent streams and finish on their own.
        self.tunnels.remove(name);
        // #4: no tunnel, no probe.
        self.stop_health_probe(name);
        (self.on_remote_removed)(name.to_owned());
        tracing::info!(name = %name, "watch: tunnel removed");
        OpOutcome::Applied
    }

    async fn apply_modify(
        &self,
        new: &orbien_core::config::TunnelConfig,
        old: &orbien_core::config::TunnelConfig,
    ) -> OpOutcome {
        // Validate and build everything before touching the running tunnel.
        let entry = match self.tunnels.build_entry(new) {
            Ok(e) => e,
            Err(e) => return OpOutcome::Failed(format!("invalid tunnel definition: {e}")),
        };
        let msg = match new_tunnel_msg(new) {
            Ok(m) => m,
            Err(e) => return OpOutcome::Failed(e.to_string()),
        };
        // Swap the entry in, keeping an in-flight UDP relay running to the
        // old backend (new data connections use the new one).
        self.tunnels.insert_keep_udp(entry).await;
        match self
            .send_new_tunnel_and_wait(&msg, &format!("name:{}", new.name))
            .await
        {
            Ok(()) => {
                tracing::info!(name = %new.name, "watch: tunnel modified");
                // #4: restart the probe only when the probed definition
                // changed; an unchanged definition keeps its state. On
                // failure below the old probe keeps running, matching
                // the restored old tunnel.
                self.reconcile_health_probe(old, new);
                OpOutcome::Applied
            }
            Err(reason) => {
                tracing::error!(
                    name = %new.name,
                    reason = %sanitize_for_logging(&reason),
                    "watch: modify rejected; restoring old tunnel"
                );
                // Restore the old definition: for TCP/UDP the server
                // already removed the old listener before the new bind
                // failed, so the old tunnel is gone until it is registered
                // again. HTTP/HTTPS registration is atomic server-side, so
                // this re-register is a no-op there — one uniform path.
                if let Ok(old_entry) = self.tunnels.build_entry(old) {
                    // Move the UDP slot back so an established relay keeps
                    // running; then re-register the old definition.
                    self.tunnels.insert_keep_udp(old_entry).await;
                } else {
                    self.tunnels.remove(&new.name);
                    tracing::error!(
                        name = %old.name,
                        "watch: cannot rebuild old tunnel after rejected modify"
                    );
                }
                match new_tunnel_msg(old) {
                    Ok(old_msg) => {
                        if let Err(restore_err) = self
                            .send_new_tunnel_and_wait(&old_msg, &format!("name:{}", old.name))
                            .await
                        {
                            tracing::error!(
                                name = %old.name,
                                reason = %sanitize_for_logging(&restore_err),
                                "watch: failed to restore old tunnel after rejected modify"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            name = %old.name,
                            error = %e,
                            "watch: cannot rebuild old tunnel message after rejected modify"
                        );
                    }
                }
                OpOutcome::Failed(reason)
            }
        }
    }

    /// Send a `NewTunnel` and wait for the server's `NewTunnelResp` (or a
    /// timeout). The waiter is registered before sending so a fast reply
    /// cannot be missed. A reply that arrives after the timeout finds no
    /// waiter and takes the login-time path in `reader_loop` — harmless.
    /// `waiter_key` is `name:<tunnel>` for `--watch` ops and
    /// `req:<request_id>` for server pushes (#10); `reader_loop`
    /// completes a waiter by request id when the response carries
    /// one, by name otherwise, so the two never cross-complete.
    async fn send_new_tunnel_and_wait(
        &self,
        msg: &Message,
        waiter_key: &str,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.resp_waiters
            .lock()
            .await
            .insert(waiter_key.to_owned(), tx);
        let send_result = {
            let mut writer = self.writer.lock().await;
            msg::write_msg(&mut *writer, msg).await
        };
        if let Err(e) = send_result {
            self.resp_waiters.lock().await.remove(waiter_key);
            return Err(format!("failed to send NewTunnel: {e}"));
        }
        match tokio::time::timeout(WATCH_OP_RESP_TIMEOUT, rx).await {
            Ok(Ok(OpOutcome::Applied)) => Ok(()),
            Ok(Ok(OpOutcome::Failed(reason))) => Err(reason),
            Ok(Err(_)) => Err("server reply channel closed".into()),
            Err(_) => {
                self.resp_waiters.lock().await.remove(waiter_key);
                Err(format!(
                    "timed out after {WATCH_OP_RESP_TIMEOUT:?} waiting for the server's reply"
                ))
            }
        }
    }

    // ── Server-pushed tunnels (#10) ─────────────────────────────────────
    //
    // The server asks this client to register/replace/remove a
    // tunnel. The client is the last line of defence: the opt-in,
    // the config-name ownership and the target allow-list are all
    // enforced here, whatever the API caller asked for. An accepted
    // create/replace answers with the normal `NewTunnel` carrying
    // the push's request id, so server-side policy checks run in
    // the usual registration path; a refused push answers with a
    // `NewTunnelResp` carrying the request id and a prefixed error
    // (`not_allowed: …` / `already_exists: …`) the API maps to an
    // HTTP status. Pushed tunnels live only in the tunnel table:
    // they end with the session and are never written to the config
    // file, so a reconnect (or a desktop save-restart) drops them
    // and the automation must push again.

    async fn apply_push(self: Arc<Self>, push: PushTunnel) {
        let _guard = self.apply_lock.lock().await;
        let name = push.tunnel.tunnel_name.clone();
        if push.action == PushAction::Remove {
            // Fire-and-forget: the server already dropped its side.
            // Only a pushed entry is removed — a config tunnel of
            // the same name is the operator's, not the API's.
            if self.tunnels.origin_of(&name) == Some(TunnelOrigin::Pushed) {
                self.tunnels.remove(&name);
                self.stop_health_probe(&name);
                (self.on_remote_removed)(name.clone());
                tracing::info!(name = %sanitize_for_logging(&name), "push: tunnel removed");
            } else {
                tracing::debug!(
                    name = %sanitize_for_logging(&name),
                    "push: remove for a tunnel that is not pushed here; ignoring"
                );
            }
            return;
        }

        let existing = self.tunnels.origin_of(&name);
        let tunnel_cfg = match validate_push(
            self.cfg.allow_server_tunnels,
            push.action,
            &push.tunnel,
            existing,
        ) {
            Ok(cfg) => cfg,
            Err(reason) => {
                self.reject_push(&push, reason).await;
                return;
            }
        };
        // Early allow-list check on the resolved target, so a push
        // pointing outside the list fails at the API instead of at
        // the first visitor. The connect-time check in the tunnel
        // manager is the one that cannot be bypassed by DNS changes.
        match tokio::net::lookup_host(tunnel_cfg.service.trim()).await {
            Ok(addrs) => {
                if !addrs
                    .into_iter()
                    .any(|a| allow_list_allows(&self.push_allow_list, a))
                {
                    self.reject_push(
                        &push,
                        format!(
                            "not_allowed: target {} is outside the serverTunnelAllowList",
                            tunnel_cfg.service.trim()
                        ),
                    )
                    .await;
                    return;
                }
            }
            Err(e) => {
                self.reject_push(
                    &push,
                    format!(
                        "not_allowed: cannot resolve target {}: {e}",
                        tunnel_cfg.service.trim()
                    ),
                )
                .await;
                return;
            }
        }
        let entry = match self
            .tunnels
            .build_pushed_entry(&tunnel_cfg, Arc::clone(&self.push_allow_list))
        {
            Ok(e) => e,
            Err(e) => {
                self.reject_push(&push, format!("not_allowed: invalid tunnel: {e}"))
                    .await;
                return;
            }
        };
        // Snapshot a replaced pushed entry so a rejected
        // registration restores it (the server kept the old tunnel
        // on a failed replace, #10 slice 1).
        let replaced = self.tunnels.get(&name);
        self.tunnels.insert_keep_udp(entry).await;
        let mut nt = push.tunnel.clone();
        nt.request_id = push.request_id.clone();
        let msg = Message::NewTunnel(nt);
        match self
            .send_new_tunnel_and_wait(&msg, &format!("req:{}", push.request_id))
            .await
        {
            Ok(()) => {
                tracing::info!(
                    name = %sanitize_for_logging(&name),
                    action = ?push.action,
                    "push: tunnel registered"
                );
                if tunnel_cfg.health_check.is_some() {
                    self.start_health_probe(&tunnel_cfg);
                } else {
                    self.stop_health_probe(&name);
                }
            }
            Err(reason) => {
                tracing::error!(
                    name = %sanitize_for_logging(&name),
                    reason = %sanitize_for_logging(&reason),
                    "push: registration failed; rolling back local entry"
                );
                match replaced {
                    Some(old) => {
                        self.tunnels.insert_keep_udp(old).await;
                    }
                    None => {
                        self.tunnels.remove(&name);
                    }
                }
            }
        }
    }

    /// Answer a refused push with a `NewTunnelResp` carrying the
    /// request id, so the API caller gets the reason instead of a
    /// timeout. The reason never contains a secret: it is built
    /// from the tunnel name, protocol and target address only.
    async fn reject_push(&self, push: &PushTunnel, reason: String) {
        tracing::warn!(
            name = %sanitize_for_logging(&push.tunnel.tunnel_name),
            reason = %sanitize_for_logging(&reason),
            "push: rejected"
        );
        let resp = Message::NewTunnelResp(NewTunnelResp {
            tunnel_name: push.tunnel.tunnel_name.clone(),
            remote_addr: String::new(),
            error: reason,
            request_id: push.request_id.clone(),
        });
        let mut writer = self.writer.lock().await;
        if let Err(e) = msg::write_msg(&mut *writer, &resp).await {
            tracing::warn!(error = %e, "push: failed to send rejection");
        }
    }

    async fn reader_loop(self: Arc<Self>) -> Result<ReaderEnd> {
        loop {
            if self.cancel.is_cancelled() {
                return Ok(ReaderEnd::Closed);
            }

            let msg = tokio::select! {
                _ = self.cancel.cancelled() => {
                    return Ok(ReaderEnd::Closed);
                }
                _ = async {
                    let mut guard = self.watch_rx.lock().await;
                    match guard.as_mut() {
                        Some(rx) => {
                            let op = rx.recv().await;
                            drop(guard);
                            match op {
                                Some(op) => {
                                    // Run the op on its own task: it waits
                                    // for the server's reply, and the reader
                                    // loop must keep pumping control
                                    // messages meanwhile.
                                    let ctl = Arc::clone(&self);
                                    tokio::spawn(async move {
                                        ctl.apply_watch_op(op).await;
                                    });
                                }
                                None => {
                                    // The watch task is gone; stop polling
                                    // the channel.
                                    *self.watch_rx.lock().await = None;
                                }
                            }
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    continue;
                }
                msg = async {
                    let mut reader = self.reader.lock().await;
                    msg::read_msg(&mut *reader).await
                } => {
                    match msg {
                        Ok(m) => m,
                        Err(e) if is_unexpected_eof(&e) => {
                            tracing::debug!(
                                "control stream closed (unexpected EOF treated as clean disconnect)"
                            );
                            return Ok(ReaderEnd::Closed);
                        }
                        Err(_) => return Ok(ReaderEnd::Closed),
                    }
                }
            };

            match msg {
                Message::KickOut(k) => {
                    let safe_reason = sanitize_for_logging(&k.reason);
                    tracing::warn!(reason = %safe_reason, "kicked by server — will exit");
                    return Ok(ReaderEnd::Kicked(k.reason));
                }
                Message::ReqDataConn(_) => {
                    // #13/#64: bound simultaneous establishments
                    // (pool_count + burst) and total data
                    // connections (MAX_DATA_CONNS). A visitor
                    // flood must not turn into an unbounded flood
                    // of connection attempts or join tasks — but
                    // held connections no longer count against
                    // the establishment cap, so concurrency is
                    // bounded by the total cap / yamux streams,
                    // not by pool_count + 8.
                    let establishment_cap =
                        (self.cfg.transport.pool_count.max(1) as usize) + DATA_CONN_BURST;
                    match admit_data_conn(
                        &self.data_conns_establishing,
                        &self.data_conns_total,
                        establishment_cap,
                        MAX_DATA_CONNS,
                    ) {
                        DataConnAdmission::Reject(reason) => {
                            tracing::debug!(reason, establishment_cap, "refusing ReqDataConn");
                            // #64: tell the server instead of
                            // silently dropping, so it releases
                            // the claim at once. Capability-gated:
                            // an old server never sees the unknown
                            // type byte. Own task: the reader loop
                            // must not wait on the writer lock.
                            if self.data_conn_reject_supported {
                                let ctl = Arc::clone(&self);
                                tokio::spawn(async move {
                                    let reject = Message::ReqDataConnReject(ReqDataConnReject {
                                        reason: reason.to_string(),
                                    });
                                    let mut writer = ctl.writer.lock().await;
                                    if let Err(e) = msg::write_msg(&mut *writer, &reject).await {
                                        tracing::debug!(
                                            error = %e,
                                            "failed to send ReqDataConnReject"
                                        );
                                    }
                                });
                            }
                            continue;
                        }
                        DataConnAdmission::Admit => {}
                    }
                    let ctl = Arc::clone(&self);
                    let cancel = self.cancel.clone();
                    self.data_tasks.lock().await.spawn(async move {
                        tokio::select! {
                            _ = cancel.cancelled() => {}
                            res = ctl.clone().handle_req_data_conn() => {
                                if let Err(e) = res {
                                    tracing::error!(error = %e, "data conn failed");
                                }
                            }
                        }
                        ctl.data_conns_total.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                Message::NewTunnelResp(resp) => {
                    // Complete a `--watch` op or a server push waiting
                    // on this reply, if any (#10): by request id when
                    // the response carries one, by tunnel name
                    // otherwise, so a push result never completes a
                    // watch op of the same name or vice versa.
                    // Login-time registrations have no waiter and take
                    // the old path below.
                    let waiter_key = if resp.request_id.is_empty() {
                        format!("name:{}", resp.tunnel_name)
                    } else {
                        format!("req:{}", resp.request_id)
                    };
                    if let Some(tx) = self.resp_waiters.lock().await.remove(&waiter_key) {
                        let outcome = if resp.error.is_empty() {
                            OpOutcome::Applied
                        } else {
                            OpOutcome::Failed(resp.error.clone())
                        };
                        let _ = tx.send(outcome);
                    }
                    if resp.error.is_empty() {
                        let remote = normalize_remote_addr(&self.cfg.server, &resp.remote_addr);
                        tracing::info!(
                            name = %resp.tunnel_name,
                            remote = %remote,
                            "tunnel started"
                        );
                        let pushed = self.tunnels.pushed_target_of(&resp.tunnel_name);
                        (self.on_tunnel_remote)(resp.tunnel_name.clone(), remote, pushed);
                    } else {
                        tracing::error!(
                            name = %resp.tunnel_name,
                            error = %resp.error,
                            "tunnel start failed"
                        );
                    }
                }
                Message::PushTunnel(push) => {
                    let permit = match try_acquire_control_task(&self.control_message_tasks) {
                        Some(permit) => permit,
                        None => {
                            tracing::debug!("dropping PushTunnel: control task limit reached");
                            continue;
                        }
                    };
                    // Registration waits for a response received by this reader loop.
                    let ctl = Arc::clone(&self);
                    let cancel = self.cancel.clone();
                    let mut tasks = self.control_tasks.lock().await;
                    drain_control_message_tasks(&mut tasks);
                    if self.task_limit_closed.load(Ordering::Acquire) {
                        continue;
                    }
                    tasks.spawn(async move {
                        let _permit = permit;
                        tokio::select! {
                            _ = cancel.cancelled() => {}
                            _ = ctl.apply_push(push) => {}
                        }
                    });
                }
                Message::P2pInfo(info) => {
                    let permit = match try_acquire_control_task(&self.control_message_tasks) {
                        Some(permit) => permit,
                        None => {
                            tracing::debug!("dropping P2pInfo: control task limit reached");
                            continue;
                        }
                    };
                    // Candidate gathering may query STUN for seconds; keep the reader pumping.
                    let ctl = Arc::clone(&self);
                    let cancel = self.cancel.clone();
                    let mut tasks = self.control_tasks.lock().await;
                    drain_control_message_tasks(&mut tasks);
                    if self.task_limit_closed.load(Ordering::Acquire) {
                        continue;
                    }
                    tasks.spawn(async move {
                        let _permit = permit;
                        tokio::select! {
                            _ = cancel.cancelled() => {}
                            r = ctl.handle_p2p_info(info) => {
                                if let Err(e) = r {
                                    tracing::warn!(error = %e, "failed to handle P2pInfo; keep relay mode");
                                }
                            }
                        }
                    });
                }
                Message::P2pReady(ready) => {
                    let permit = match try_acquire_control_task(&self.control_message_tasks) {
                        Some(permit) => permit,
                        None => {
                            tracing::debug!("dropping P2pReady: control task limit reached");
                            continue;
                        }
                    };
                    let ctl = Arc::clone(&self);
                    let cancel = self.cancel.clone();
                    let mut tasks = self.control_tasks.lock().await;
                    drain_control_message_tasks(&mut tasks);
                    if self.task_limit_closed.load(Ordering::Acquire) {
                        continue;
                    }
                    tasks.spawn(async move {
                        let _permit = permit;
                        run_p2p_task_with_cancel(cancel, ctl.handle_p2p_ready(ready)).await;
                    });
                }
                Message::Pong(_) => {
                    self.last_pong_unix.store(now_secs(), Ordering::Relaxed);
                    tracing::trace!("pong");
                }
                other => {
                    tracing::warn!(ty = other.type_byte(), "ignored message");
                }
            }
        }
    }

    async fn heartbeat_loop(self: Arc<Self>) {
        let secs = self.effective_ping_interval();
        if secs <= 0 {
            tracing::debug!("app heartbeat disabled");
            std::future::pending::<()>().await;
            return;
        }
        let mut tick = interval(Duration::from_secs(secs as u64));
        tick.tick().await;
        loop {
            if self.cancel.is_cancelled() {
                break;
            }
            tick.tick().await;
            // #12: the heartbeat carries no digest — Ping is an empty
            // struct now. The control stream itself was authenticated
            // at login; a heartbeat proves nothing.
            let ping = Ping::default();
            let mut writer = self.writer.lock().await;
            if msg::write_msg(&mut *writer, &Message::Ping(ping))
                .await
                .is_err()
            {
                break;
            }
        }
    }

    async fn heartbeat_timeout_loop(self: Arc<Self>) {
        let timeout = self.effective_pong_timeout();
        if timeout <= 0 {
            std::future::pending::<()>().await;
            return;
        }
        loop {
            if self.cancel.is_cancelled() {
                break;
            }
            sleep(Duration::from_secs(1)).await;
            let last = self.last_pong_unix.load(Ordering::Relaxed);
            let now = now_secs();
            if last > 0 && now.saturating_sub(last) > timeout {
                tracing::warn!(timeout_secs = timeout, "heartbeat timeout");
                self.cancel.cancel();
                break;
            }
        }
    }

    fn effective_ping_interval(&self) -> i64 {
        let hb = self.cfg.transport.heartbeat_interval;
        if hb > 0 {
            return hb;
        }
        if self.cfg.transport.tcp_mux {
            let mux_ka = self.cfg.transport.mux_keepalive_secs;
            if mux_ka > 0 {
                return mux_ka;
            }
        }
        -1
    }

    fn effective_pong_timeout(&self) -> i64 {
        let hb_to = self.cfg.transport.heartbeat_timeout;
        if hb_to > 0 {
            return hb_to;
        }
        if self.cfg.transport.heartbeat_interval <= 0 && self.cfg.transport.tcp_mux {
            let mux_ka = self.cfg.transport.mux_keepalive_secs;
            if mux_ka > 0 {
                return mux_ka.saturating_mul(3);
            }
        }
        -1
    }

    async fn handle_req_data_conn(self: Arc<Self>) -> Result<()> {
        // #64: the establishment slot claimed at ReqDataConn is
        // released when StartDataConn arrives (explicit drop
        // below) or on any failure/cancellation (guard drop).
        // The join that follows counts only against the total.
        let establishing = EstablishmentGuard(Arc::clone(&self.data_conns_establishing));
        let mut data = self.connector.open().await?;

        // #12: announce the stream with an empty Hello, then read the
        // server's Challenge. The NewDataConn proof is bound to this
        // stream's fresh nonce, not a client-chosen timestamp, so a
        // captured proof cannot be replayed on another connection. The
        // Hello must come first (see start(): lazily-opened streams
        // are only announced by a write).
        msg::write_msg(&mut data, &Message::Hello(msg::Hello::default())).await?;
        let challenge = read_challenge(&mut data).await?;

        // #11: prove this data connection belongs to this session.
        let proof = if self.session_secret.is_empty() {
            String::new()
        } else {
            auth::compute_session_proof_nonce(
                &self.session_secret,
                "data-conn",
                &self.session_id,
                &challenge.nonce,
            )
        };
        msg::write_msg(
            &mut data,
            &Message::NewDataConn(NewDataConn {
                session_id: self.session_id.clone(),
                proof,
            }),
        )
        .await?;

        let start = tokio::select! {
            _ = self.cancel.cancelled() => {
                return Ok(());
            }
            msg = msg::read_msg(&mut data) => {
                match msg? {
                    Message::StartDataConn(s) => s,
                    other => {
                        return Err(anyhow!("expected StartDataConn, got {}", other.type_byte()))
                    }
                }
            }
        };

        // Establishment is done either way once StartDataConn
        // arrived; the join below must not hold the slot (#64).
        drop(establishing);
        if !start.error.is_empty() {
            return Err(anyhow!("StartDataConn error: {}", start.error));
        }

        self.tunnels.handle_data_conn(&start, data).await
    }

    // ── P2P (#7) ────────────────────────────────────────────────────────

    /// Spawn visitor tasks for every `[[p2p.visitors]]` entry.
    fn start_p2p_visitors(self: &Arc<Self>, session_cancel: &CancellationToken) {
        for visitor in &self.cfg.p2p.visitors {
            let weak = Arc::downgrade(self);
            let negotiate: NegotiateFn = Arc::new(move |visitor: P2pVisitorConfig| {
                let weak = weak.clone();
                Box::pin(async move {
                    let ctl = weak.upgrade().ok_or_else(|| anyhow!("session ended"))?;
                    ctl.negotiate_p2p(visitor).await
                })
            });
            let on_status: OnP2pStatus = {
                let handle_sink = Arc::clone(&self.on_p2p_status);
                let tx = self.p2p_status_tx.clone();
                let to_server = self.p2p_status_supported;
                Arc::new(move |report: P2pStatusReport| {
                    handle_sink(report.clone());
                    if to_server {
                        // Droppable: a full queue means the
                        // forwarder is stuck; the next periodic
                        // report carries the same state.
                        let _ = tx.try_send(report);
                    }
                })
            };
            tokio::spawn(run_visitor(
                visitor.clone(),
                self.cfg.p2p.clone(),
                negotiate,
                on_status,
                session_cancel.child_token(),
            ));
        }
    }

    fn p2p_budget(&self) -> Duration {
        Duration::from_secs(self.cfg.p2p_timeout_secs().max(1) as u64)
    }

    /// Visitor side: ask the broker to pair with the peer, then
    /// wait for `handle_p2p_ready` to complete the channel. The
    /// whole exchange shares one deadline (`p2p.timeoutSecs`).
    async fn negotiate_p2p(self: Arc<Self>, visitor: P2pVisitorConfig) -> Result<P2pChannel> {
        if !self.p2p_supported {
            bail!("server did not advertise p2p-v2");
        }
        let deadline = Instant::now() + self.p2p_budget();
        let token = uuid::Uuid::new_v4().simple().to_string();
        let (tx, rx) = oneshot::channel();
        self.p2p_pending.lock().await.insert(
            token.clone(),
            P2pPending {
                tx,
                visitor: visitor.clone(),
                deadline,
            },
        );
        let req = Message::P2pReq(P2pReq {
            peer_session_id: visitor.peer_session_id.clone(),
            token: token.clone(),
            preferred_local_port: 0,
            tunnel_name: visitor.tunnel_name.clone(),
        });
        let sent = {
            let mut writer = self.writer.lock().await;
            msg::write_msg(&mut *writer, &req).await
        };
        if let Err(e) = sent {
            self.p2p_pending.lock().await.remove(&token);
            return Err(e.into());
        }
        tracing::info!(
            visitor = %visitor.name,
            tunnel = %visitor.tunnel_name,
            "P2P negotiation started"
        );
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(anyhow!("P2P negotiation dropped")),
            Err(_) => {
                self.p2p_pending.lock().await.remove(&token);
                self.p2p_sockets.lock().await.remove(&token);
                Err(anyhow!(
                    "P2P negotiation timed out after {:?}",
                    self.p2p_budget()
                ))
            }
        }
    }

    async fn complete_p2p_pending(&self, token: &str, result: Result<P2pChannel>) {
        if let Some(pending) = self.p2p_pending.lock().await.remove(token) {
            let _ = pending.tx.send(result);
        }
    }

    /// Store punch sockets for `token`, expiring them if
    /// `P2pReady` never arrives (peer refused / broker TTL).
    async fn store_p2p_sockets(self: &Arc<Self>, token: String, sockets: Vec<UdpSocket>) {
        self.p2p_sockets.lock().await.insert(token.clone(), sockets);
        let ctl = Arc::clone(self);
        let ttl = self.p2p_budget() + Duration::from_secs(5);
        tokio::spawn(async move {
            sleep(ttl).await;
            ctl.p2p_sockets.lock().await.remove(&token);
        });
    }

    /// Gather candidates on fresh punch sockets and report them
    /// to the broker. STUN gets at most 40% of the remaining
    /// budget so punching keeps the majority.
    async fn report_p2p_candidates(self: &Arc<Self>, token: &str, deadline: Instant) -> Result<()> {
        let sockets = bind_punch_sockets().await?;
        let gather_deadline = Instant::now()
            + deadline
                .saturating_duration_since(Instant::now())
                .mul_f64(0.4);
        let candidates = gather_candidates(
            &sockets,
            &self.cfg.p2p_stun_servers(),
            gather_deadline.min(deadline),
        )
        .await;
        tracing::info!(
            candidates = %join_candidates(&candidates),
            "reporting P2P candidates"
        );
        self.store_p2p_sockets(token.to_string(), sockets).await;
        let msg = Message::P2pAddr(P2pAddr {
            token: token.to_string(),
            candidates: join_candidates(&candidates),
        });
        let mut writer = self.writer.lock().await;
        msg::write_msg(&mut *writer, &msg).await?;
        Ok(())
    }

    async fn handle_p2p_info(self: Arc<Self>, info: P2pInfo) -> Result<()> {
        // Broker rejection (unknown peer, rate limit, duplicate
        // token, kill switch): fail the waiting negotiation now
        // instead of letting it run to the budget.
        if !info.error.is_empty() {
            tracing::warn!(
                error = %sanitize_for_logging(&info.error),
                "broker rejected P2P request"
            );
            self.p2p_sockets.lock().await.remove(&info.token);
            self.complete_p2p_pending(
                &info.token,
                Err(anyhow!(
                    "broker rejected P2P request: {}",
                    sanitize_for_logging(&info.error)
                )),
            )
            .await;
            return Ok(());
        }
        // #7: an old server brokers without any authorization
        // checks; never act on its P2P messages.
        if !self.p2p_supported {
            tracing::warn!("ignoring P2pInfo: server did not advertise p2p-v2");
            return Ok(());
        }
        if !self.cfg.p2p_enable_udp() {
            tracing::warn!("refusing P2P pairing: p2p.enableUdp is false");
            return Ok(());
        }
        let deadline = if info.responder {
            // #7 responder default-deny: the direct tunnel would
            // attach to this tunnel's local backend, so it
            // proceeds only if the operator marked that tunnel
            // as a P2P service. Refuse before reporting
            // candidates — the initiator learns nothing, and the
            // broker entry expires.
            if !self.tunnels.p2p_service_of(&info.tunnel_name) {
                tracing::warn!(
                    tunnel = %sanitize_for_logging(&info.tunnel_name),
                    "refusing P2P pairing: tunnel is not marked p2p.service"
                );
                return Ok(());
            }
            Instant::now() + self.p2p_budget()
        } else {
            // Initiator copy: only for a negotiation we started.
            let pending = self.p2p_pending.lock().await;
            match pending.get(&info.token) {
                Some(p) => p.deadline,
                None => {
                    tracing::warn!("ignoring unsolicited P2pInfo");
                    return Ok(());
                }
            }
        };
        self.report_p2p_candidates(&info.token, deadline).await
    }

    /// Handle a `P2pReady`: filter the peer's candidates, punch,
    /// then either complete the visitor negotiation (initiator)
    /// or serve the marked tunnel's backend (responder).
    async fn handle_p2p_ready(self: Arc<Self>, ready: P2pReady) -> Result<()> {
        if !self.p2p_supported {
            tracing::warn!("ignoring P2pReady: server did not advertise p2p-v2");
            return Ok(());
        }
        if !self.cfg.p2p_enable_udp() {
            tracing::warn!("refusing P2P punch: p2p.enableUdp is false");
            return Ok(());
        }
        // Responder default-deny, re-checked here (the marking
        // may have been removed by a --watch reload since
        // P2pInfo): no punch, no backend dial, for a tunnel the
        // operator did not mark as a P2P service.
        if ready.responder && !self.tunnels.p2p_service_of(&ready.tunnel_name) {
            tracing::warn!(
                tunnel = %sanitize_for_logging(&ready.tunnel_name),
                "refusing P2P punch: tunnel is not marked p2p.service"
            );
            return Ok(());
        }

        let Some(sockets) = self.p2p_sockets.lock().await.remove(&ready.token) else {
            tracing::warn!("P2P ready for unknown or expired pairing; ignoring");
            if !ready.responder {
                self.complete_p2p_pending(
                    &ready.token,
                    Err(anyhow!("P2P pairing expired before punch")),
                )
                .await;
            }
            return Ok(());
        };

        let remote = filter_remote_candidates(&select_remote_candidates(&ready), same_lan(&ready));
        let deadline = if ready.responder {
            Instant::now() + self.p2p_budget()
        } else {
            let pending = self.p2p_pending.lock().await;
            match pending.get(&ready.token) {
                Some(p) => p.deadline,
                None => return Ok(()), // negotiation already timed out
            }
        };
        if remote.is_empty() {
            let msg = "peer reported no usable candidates";
            tracing::warn!(tunnel = %sanitize_for_logging(&ready.tunnel_name), "{msg}");
            if !ready.responder {
                self.complete_p2p_pending(&ready.token, Err(anyhow!(msg)))
                    .await;
            }
            return Ok(());
        }

        tracing::info!(
            tunnel = %sanitize_for_logging(&ready.tunnel_name),
            responder = ready.responder,
            remote_candidates = ?remote,
            "P2P punching"
        );
        let punched = punch(sockets, &remote, &ready.token, deadline).await;

        if ready.responder {
            let Some((sock, peer)) = punched else {
                tracing::info!(
                    tunnel = %sanitize_for_logging(&ready.tunnel_name),
                    "P2P punch failed; visitor will fall back or retry"
                );
                return Ok(());
            };
            if self.p2p_responder_channels.load(Ordering::SeqCst) >= MAX_P2P_RESPONDER_CHANNELS {
                tracing::warn!("refusing P2P channel: responder channel cap reached");
                return Ok(());
            }
            // #7 slice 3: no key, no channel — config validation
            // requires secretKey with service=true, but a
            // --watch reload may have dropped it since pairing.
            let Some(secret_key) = self.tunnels.p2p_secret_key_of(&ready.tunnel_name) else {
                tracing::warn!(
                    tunnel = %sanitize_for_logging(&ready.tunnel_name),
                    "refusing P2P channel: tunnel has no p2p.secretKey"
                );
                return Ok(());
            };
            let protocol = self
                .tunnels
                .protocol_of(&ready.tunnel_name)
                .unwrap_or_default();
            let service = self
                .tunnels
                .service_of(&ready.tunnel_name)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow!(
                        "P2P tunnel '{}' has no local service address",
                        ready.tunnel_name
                    )
                })?;
            tracing::info!(
                tunnel = %sanitize_for_logging(&ready.tunnel_name),
                %peer,
                "P2P punch succeeded; serving direct channel"
            );
            self.p2p_responder_channels.fetch_add(1, Ordering::SeqCst);
            let result = serve_responder(
                sock,
                &ready.tunnel_name,
                &protocol,
                &service,
                &secret_key,
                Instant::now() + self.p2p_budget(),
                self.cancel.clone(),
            )
            .await;
            self.p2p_responder_channels.fetch_sub(1, Ordering::SeqCst);
            result
        } else {
            let result = match punched {
                Some((sock, peer)) => {
                    let visitor = {
                        let pending = self.p2p_pending.lock().await;
                        pending.get(&ready.token).map(|p| p.visitor.clone())
                    };
                    match visitor {
                        Some(visitor) => {
                            tracing::info!(
                                visitor = %visitor.name,
                                %peer,
                                "P2P punch succeeded; opening direct channel"
                            );
                            match visitor.secret_key_bytes() {
                                Some(secret_key) => {
                                    connect_initiator(
                                        sock,
                                        peer,
                                        &visitor.tunnel_name,
                                        visitor.protocol.trim(),
                                        &secret_key,
                                        deadline,
                                        self.cancel.clone(),
                                    )
                                    .await
                                }
                                // Config validation requires the
                                // key; this is belt-and-braces.
                                None => Err(anyhow!(
                                    "p2p visitor `{}` has no valid secretKey",
                                    visitor.name
                                )),
                            }
                        }
                        None => Err(anyhow!("P2P negotiation already ended")),
                    }
                }
                None => Err(anyhow!(
                    "P2P hole punch failed within {:?} (NAT may be symmetric)",
                    self.p2p_budget()
                )),
            };
            self.complete_p2p_pending(&ready.token, result).await;
            Ok(())
        }
    }
}

/// The peer's candidate list for our role. Role comes from the
/// broker's `responder` flag on our copy of `P2pReady` — never
/// derived from session ids or addresses (the old comparison
/// could make both sides punch toward their own candidates).
fn select_remote_candidates(ready: &P2pReady) -> Vec<SocketAddr> {
    let raw = if ready.responder {
        &ready.initiator_candidates
    } else {
        &ready.responder_candidates
    };
    parse_candidates(raw)
}

/// Both peers behind the same NAT/LAN iff the server observed
/// them from the same public IP. Only then may private
/// candidates be punched toward.
fn same_lan(ready: &P2pReady) -> bool {
    let ip = |s: &str| s.parse::<SocketAddr>().ok().map(|a| a.ip());
    match (
        ip(&ready.initiator_observed_addr),
        ip(&ready.responder_observed_addr),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

// ── Free helpers ────────────────────────────────────────────────────────────────

enum ReaderEnd {
    Closed,
    Kicked(String),
}

/// Await a `handle_p2p_ready` future and, on failure, emit a warning that
/// names the fallback / relay semantics.  This is a **pure extraction** of the
/// inline `if let Err(e) = res { tracing::warn!(...) }` block that used to
/// live inside `reader_loop`; control-flow semantics are identical.
async fn consume_p2p_ready_result_with_fallback_log<F>(fut: F)
where
    F: std::future::Future<Output = Result<()>>,
{
    if let Err(e) = fut.await {
        tracing::warn!(
            error = %e,
            "P2P punch failed or backend unavailable; keeping relay mode"
        );
    }
}

/// Exact behaviour-equivalent extraction of the `select!` block that wraps
/// each P2pReady task in `reader_loop`.
///
/// Two branches race:
/// - `cancel.cancelled()` → logs a debug message and returns immediately
///   (no fallback warning — cancellation is a clean shutdown, not a failure).
/// - `consume_p2p_ready_result_with_fallback_log(p2p_fut)` → runs the
///   P2P future to completion and emits a warning only if it returns `Err`.
///
/// Extracting this into a named function achieves two goals:
/// 1. Tests can call it directly with controlled inputs (a pending future
///    and a hot cancel token) without going through the full `Control` state
///    machine.
/// 2. The production call site (`reader_loop`) remains a single,
///    readable line that makes the intent explicit.
///
/// # Cancel-wrapper contract
///
/// This function is the **single canonical cancel-wrapper** for all P2P
/// branches.  Any new branch added to `handle_p2p_ready` MUST route through
/// this function.
///
/// Tests:
/// - `p2p_task_cancel_preempts_long_running_future` (UDP branch)
/// - `p2p_tcp_task_cancel_preempts_in_flight_session` (TCP branch)
async fn run_p2p_task_with_cancel<F>(cancel: CancellationToken, p2p_fut: F)
where
    F: std::future::Future<Output = Result<()>>,
{
    tokio::select! {
        _ = cancel.cancelled() => {
            tracing::debug!("P2P task cancelled by session shutdown");
        }
        _ = consume_p2p_ready_result_with_fallback_log(p2p_fut) => {}
    }
}

fn is_unexpected_eof(e: &MessageReadError) -> bool {
    match e {
        MessageReadError::Io(io_err) => io_err.kind() == std::io::ErrorKind::UnexpectedEof,
        _ => false,
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .unwrap_or_else(|| "unknown".into())
}

fn normalize_remote_addr(server: &str, remote_addr: &str) -> String {
    if remote_addr.starts_with(':') {
        format!(
            "{}{}",
            server.split(':').next().unwrap_or(server),
            remote_addr
        )
    } else {
        remote_addr.to_owned()
    }
}

/// Validate one pushed tunnel definition and build the local
/// `TunnelConfig` for it (#10). Pure over its inputs so the
/// rejection matrix is unit-testable without a session. Errors
/// carry the `not_allowed:` / `already_exists:` prefix the API
/// maps to 403 / 409. The plugin is always `None`: `NewTunnel`
/// has no plugin fields, so there is nothing a push could set —
/// this is a fixed rule, not a default.
fn validate_push(
    allow_server_tunnels: bool,
    action: PushAction,
    np: &NewTunnel,
    existing: Option<TunnelOrigin>,
) -> Result<TunnelConfig, String> {
    if !allow_server_tunnels {
        return Err("not_allowed: this client has not enabled allowServerTunnels".into());
    }
    match existing {
        Some(TunnelOrigin::Config) => {
            return Err(format!(
                "not_allowed: tunnel {} is defined in the client config file",
                np.tunnel_name
            ));
        }
        Some(TunnelOrigin::Pushed) if action == PushAction::Create => {
            return Err(format!("already_exists: tunnel {}", np.tunnel_name));
        }
        _ => {}
    }
    let protocol = np.protocol.trim().to_ascii_lowercase();
    if !matches!(
        protocol.as_str(),
        "tcp" | "udp" | "http" | "https" | "tcpmux"
    ) {
        return Err(format!(
            "not_allowed: unsupported tunnel protocol {:?}",
            np.protocol
        ));
    }
    if matches!(protocol.as_str(), "tcp" | "udp" | "tcpmux")
        && !(1..=65535).contains(&np.remote_port)
    {
        return Err(format!(
            "not_allowed: remotePort is required for {protocol}"
        ));
    }
    if matches!(protocol.as_str(), "http" | "https") && np.domains.is_empty() {
        return Err(format!("not_allowed: domains is required for {protocol}"));
    }
    if !(1..=65535).contains(&np.local_port) {
        return Err("not_allowed: localPort is required".into());
    }
    if !np.bandwidth.is_finite() || np.bandwidth < 0.0 {
        return Err("not_allowed: invalid bandwidth".into());
    }
    if protocol == "udp" {
        if np.health_check.is_some() {
            return Err("not_allowed: healthCheck is not supported for udp tunnels".into());
        }
        // The UDP forwarder dials a literal socket address; a
        // hostname target could never be dialled (same rule as a
        // config UDP tunnel's service).
        if np.local_ip.trim().parse::<std::net::IpAddr>().is_err() {
            return Err("not_allowed: udp target must be an IP address, not a hostname".into());
        }
    }
    let host = if np.local_ip.trim().is_empty() {
        "127.0.0.1".to_string()
    } else {
        np.local_ip.trim().to_string()
    };
    let service = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{}", np.local_port)
    } else {
        format!("{host}:{}", np.local_port)
    };
    Ok(TunnelConfig {
        name: np.tunnel_name.clone(),
        protocol,
        service,
        remote_port: if (1..=65535).contains(&np.remote_port) {
            np.remote_port as u16
        } else {
            0
        },
        domains: np.domains.clone(),
        locations: np.locations.clone(),
        basic_auth_user: np.basic_auth_user.clone(),
        basic_auth_password: np.basic_auth_password.clone(),
        host_header_rewrite: np.host_header_rewrite.clone(),
        route_by_http_user: np.route_by_http_user.clone(),
        transport: TunnelTransportConfig {
            bandwidth: np.bandwidth,
            bandwidth_limit_side: if np.bandwidth_limit_side.trim().is_empty() {
                "client".into()
            } else {
                np.bandwidth_limit_side.clone()
            },
            proxy_protocol_version: String::new(),
        },
        plugin: None,
        max_connections: np.max_connections,
        health_check: np.health_check.clone(),
        // #7: a pushed tunnel is never a P2P service — the push
        // carries no marking, and the direct attach would bypass
        // the push allow-list.
        p2p: None,
    })
}

/// Build the `NewTunnel` message for one tunnel config, with the same
/// validation `register_all_tunnels` applies at login. `--watch` adds and
/// modifies share it so a bad definition is caught before the running
/// tunnel is touched.
fn new_tunnel_msg(p: &orbien_core::config::TunnelConfig) -> Result<Message> {
    let (local_ip, local_port) = p.service_host_port()?;
    if p.requires_local_service() && local_port == 0 {
        return Err(anyhow!(
            "tunnel `{}` requires service = \"host:port\" (local backend)",
            p.name
        ));
    }
    if p.remote_port == 0 && matches!(p.protocol.as_str(), "tcp" | "udp" | "tcpmux") {
        return Err(anyhow!(
            "tunnel `{}` type {} requires remotePort > 0",
            p.name,
            p.protocol
        ));
    }
    let mut msg = match p.protocol.as_str() {
        "tcp" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "tcp",
            p.remote_port as i32,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |_| {},
        )),
        "udp" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "udp",
            p.remote_port as i32,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |_| {},
        )),
        // #6 slice 2: a tcpmux tunnel registers like a TCP tunnel on
        // the shared port; the server routes visitors by the prefix
        // line instead of binding a dedicated listener.
        "tcpmux" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "tcpmux",
            p.remote_port as i32,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |_| {},
        )),
        "http" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "http",
            0,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |np| {
                np.domains = p.domains.clone();
                np.locations = p.locations.clone();
                np.basic_auth_user = p.basic_auth_user.clone();
                np.basic_auth_password = p.basic_auth_password.clone();
                np.host_header_rewrite = p.host_header_rewrite.clone();
                np.route_by_http_user = p.route_by_http_user.clone();
            },
        )),
        "https" => Message::NewTunnel(new_tunnel_base(
            &p.name,
            "https",
            0,
            &local_ip,
            local_port,
            &p.transport,
            p.max_connections,
            |np| {
                np.domains = p.domains.clone();
            },
        )),
        other => {
            return Err(anyhow!(
                "tunnel `{}` has unsupported protocol {other}",
                p.name
            ));
        }
    };
    // #4: the server hashes the probed definition (service + health
    // check) to tell an unchanged re-registration from a changed one.
    if let Message::NewTunnel(nt) = &mut msg {
        nt.health_check = p.health_check.clone();
        // #72: ask for the UDP sidecar only when this tunnel opted
        // in. Sent regardless of the server's capability: an old
        // server ignores the unknown field and never binds UDP, and
        // the plugin refuses ASSOCIATE until the capability was
        // advertised, so nothing black-holes.
        nt.socks5_udp = p.protocol == "tcp"
            && p.plugin.as_ref().is_some_and(|pl| {
                pl.plugin_type.trim().eq_ignore_ascii_case("socks5") && pl.udp_associate
            });
    }
    Ok(msg)
}

#[allow(clippy::too_many_arguments)]
fn new_tunnel_base(
    name: &str,
    protocol: &str,
    remote_port: i32,
    local_ip: &str,
    local_port: u16,
    transport: &orbien_core::config::TunnelTransportConfig,
    max_connections: usize,
    extra: impl FnOnce(&mut NewTunnel),
) -> NewTunnel {
    let mut nt = NewTunnel {
        tunnel_name: name.to_owned(),
        protocol: protocol.to_owned(),
        remote_port,
        local_ip: local_ip.to_owned(),
        local_port: local_port as i32,
        bandwidth: transport.bandwidth,
        bandwidth_limit_side: transport.bandwidth_limit_side.clone(),
        max_connections,
        ..Default::default()
    };
    extra(&mut nt);
    nt
}

fn join_candidates(addrs: &[SocketAddr]) -> String {
    addrs
        .iter()
        .map(|a| a.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use std::io;
    use std::sync::{Arc, Mutex};
    use tokio::sync::oneshot;
    use tokio::time::{timeout, Duration};
    use tracing_subscriber::fmt::MakeWriter;

    // ── Minimal in-memory log collector ──────────────────────────────────────

    #[derive(Clone, Default)]
    struct SharedLogBuf(Arc<Mutex<Vec<u8>>>);

    impl SharedLogBuf {
        fn as_string(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap_or_default()
        }
    }

    struct SharedLogWriter(SharedLogBuf);

    impl io::Write for SharedLogWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 .0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedLogBuf {
        type Writer = SharedLogWriter;
        fn make_writer(&'a self) -> Self::Writer {
            SharedLogWriter(self.clone())
        }
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    /// #64: held connections must not count against the
    /// establishment cap. Before, the counter covered the whole
    /// join lifetime, so with pool_count=1 the 10th concurrent
    /// visitor was refused no matter how idle the other 9 were.
    /// #72: `socks5Udp` is requested exactly when the tunnel opted
    /// in with `plugin.udpAssociate` on a socks5 plugin.
    #[test]
    fn new_tunnel_msg_socks5_udp_only_when_opted_in() {
        use orbien_core::config::PluginConfig;
        let base = TunnelConfig {
            name: "proxy".into(),
            protocol: "tcp".into(),
            remote_port: 9000,
            plugin: Some(PluginConfig {
                plugin_type: "socks5".into(),
                username: "u".into(),
                password: "p".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let socks5_udp_of = |cfg: &TunnelConfig| match new_tunnel_msg(cfg).unwrap() {
            Message::NewTunnel(nt) => nt.socks5_udp,
            other => panic!("expected NewTunnel, got {other:?}"),
        };
        assert!(!socks5_udp_of(&base), "default off");
        let mut opted = base.clone();
        opted.plugin.as_mut().unwrap().udp_associate = true;
        assert!(socks5_udp_of(&opted), "opt-in asks for the sidecar");
        let mut wrong_plugin = opted.clone();
        wrong_plugin.plugin.as_mut().unwrap().plugin_type = "tls-term".into();
        assert!(!socks5_udp_of(&wrong_plugin), "only the socks5 plugin");
    }

    #[test]
    fn held_connections_do_not_block_new_establishments() {
        let establishing = AtomicUsize::new(0);
        let total = AtomicUsize::new(0);
        // 100 visitors establish one after another and stay held:
        // each establishment slot is released at StartDataConn,
        // only the total grows.
        for _ in 0..100 {
            assert!(matches!(
                admit_data_conn(&establishing, &total, 9, MAX_DATA_CONNS),
                DataConnAdmission::Admit
            ));
            establishing.fetch_sub(1, Ordering::SeqCst);
        }
        assert_eq!(total.load(Ordering::SeqCst), 100);
        assert_eq!(establishing.load(Ordering::SeqCst), 0);
    }

    /// #64: the establishment cap still bounds simultaneous
    /// connection attempts, and a refusal claims no slots.
    #[test]
    fn establishment_cap_refuses_and_rolls_back() {
        let establishing = AtomicUsize::new(9);
        let total = AtomicUsize::new(9);
        assert!(matches!(
            admit_data_conn(&establishing, &total, 9, MAX_DATA_CONNS),
            DataConnAdmission::Reject("establishment_cap")
        ));
        assert_eq!(establishing.load(Ordering::SeqCst), 9);
        assert_eq!(
            total.load(Ordering::SeqCst),
            9,
            "refusal must not leak the total slot"
        );
    }

    /// #64: the total cap is the backstop against unbounded join
    /// tasks, and its refusal also claims nothing.
    #[test]
    fn total_cap_refuses_and_rolls_back() {
        let establishing = AtomicUsize::new(0);
        let total = AtomicUsize::new(MAX_DATA_CONNS);
        assert!(matches!(
            admit_data_conn(&establishing, &total, 9, MAX_DATA_CONNS),
            DataConnAdmission::Reject("total_cap")
        ));
        assert_eq!(establishing.load(Ordering::SeqCst), 0);
        assert_eq!(total.load(Ordering::SeqCst), MAX_DATA_CONNS);
    }

    /// #64: the establishment guard releases exactly one slot on
    /// drop (StartDataConn arrival, failure, or cancellation).
    #[test]
    fn establishment_guard_releases_on_drop() {
        let counter = Arc::new(AtomicUsize::new(1));
        drop(EstablishmentGuard(Arc::clone(&counter)));
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    /// Verifies that `run_p2p_task_with_cancel` (and therefore the P2pReady
    /// branch in `reader_loop`) correctly consumes an `Err` result and emits
    /// a fallback-relay warning log, while allowing control flow to continue.
    ///
    /// **Primary assertion (state):** the oneshot signal is sent after the
    /// helper returns, proving the task neither panicked nor hung.
    ///
    /// **Secondary assertion (log):** the warning containing relay-fallback
    /// semantics is present.
    #[tokio::test(flavor = "current_thread")]
    async fn udp_p2p_failure_fallback_consumes_err_and_keeps_control_flow_alive() {
        let logs = SharedLogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_level(true)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let (continued_tx, continued_rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            // cancel token that is never triggered — the P2P future runs to
            // completion (immediately returning Err) and the fallback branch fires.
            let cancel = CancellationToken::new();
            run_p2p_task_with_cancel(cancel, async {
                Err(anyhow!(
                    "P2P UDP: KCP connect failed for tunnel 'demo': connect timeout"
                ))
            })
            .await;
            let _ = continued_tx.send(());
        });

        timeout(Duration::from_secs(1), task)
            .await
            .expect("fallback task hung")
            .expect("fallback task panicked");

        // ── Primary: control flow continued ────────────────────────────────
        timeout(Duration::from_secs(1), continued_rx)
            .await
            .expect("control flow did not continue after fallback")
            .expect("signal missing");

        // ── Secondary: fallback warning was logged ────────────────────────
        let rendered = logs.as_string();
        assert!(
            rendered.contains("keeping relay mode")
                || rendered.contains("backend unavailable")
                || rendered.contains("P2P punch failed"),
            "fallback warning log missing; got: {rendered}"
        );
    }

    /// Verifies the **cancel-preempts-P2P** invariant of `run_p2p_task_with_cancel`:
    ///
    /// Core invariants under test:
    /// 1. When `cancel` is triggered while the P2P future is still in-flight
    ///    (simulated with `std::future::pending()`), `select!` picks the cancel
    ///    branch and the task exits promptly — the pending future is never resolved.
    /// 2. The cancel path emits NO fallback-relay warning.  Cancellation is a
    ///    clean, intentional shutdown — the relay was never needed because the
    ///    session itself is going away.  Emitting a warning would be misleading.
    /// 3. The task completes within a tight wall-clock budget (1 s), which is
    ///    trivially satisfied once the cancel branch fires.
    ///
    /// Why `pending()` is the right mock here:
    ///    `std::future::pending::<Result<()>>()` is unconditionally unresolvable
    ///    and carries no dependency on the timer subsystem.  It is semantically
    ///    equivalent to "hole-punch still in progress, with no scheduled
    ///    completion time" — which is exactly the scenario under test.
    ///    Unlike `sleep(N)`, there is no finite N that could race with CI
    ///    scheduling jitter.
    ///
    /// Why this is not a false positive:
    ///    If the cancel branch were NOT taken, `pending()` would block forever
    ///    and the outer `timeout(1s, ...)` would expire, failing the test with
    ///    an unambiguous timeout panic.
    #[tokio::test(flavor = "current_thread")]
    async fn p2p_task_cancel_preempts_long_running_future() {
        let logs = SharedLogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_level(true)
            .finish();
        // set_default: thread-local, no closure needed, .await valid here.
        let _guard = tracing::subscriber::set_default(subscriber);

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        // ── Step 1: spawn the task with a permanently pending P2P future ─────
        //
        // `std::future::pending::<Result<()>>()` never resolves, accurately
        // modelling a hole-punch that is still in flight with no timeout of
        // its own.  The cancel branch is the only exit path.
        let task = tokio::spawn(async move {
            run_p2p_task_with_cancel(
                cancel_clone,
                // Simulate: hole-punch in progress, no completion scheduled.
                // Output type Result<()> matches the generic bound directly.
                std::future::pending::<Result<()>>(),
            )
            .await;
        });

        // ── Step 2: trigger cancellation from the test body ──────────────────
        //
        // Yield once so the spawned task gets a chance to start polling and
        // reach the select! await point before cancel() is called.
        tokio::task::yield_now().await;
        cancel.cancel();

        // ── Step 3: primary assertion — task exits within 1 s ────────────────
        //
        // If the cancel branch were NOT taken, `pending()` would block forever
        // and this timeout would fire, failing the test unambiguously.
        timeout(Duration::from_secs(1), task)
            .await
            .expect(
                "P2P task did not exit after cancel — \
                 cancel branch in select! may be missing or unreachable",
            )
            .expect("P2P task panicked unexpectedly");

        // ── Step 4: secondary assertion — no fallback warning logged ─────────
        //
        // The cancel path must NOT emit a relay-fallback warning.  That warning
        // means "P2P failed, staying on relay"; a clean cancellation is neither
        // a failure nor a reason to stay on relay — the whole session is
        // shutting down.  A spurious warning here would confuse operators.
        let rendered = logs.as_string();
        assert!(
            !rendered.contains("keeping relay mode")
                && !rendered.contains("backend unavailable")
                && !rendered.contains("P2P punch failed"),
            "cancel path must not emit fallback-relay warning; got: {rendered}"
        );
    }

    /// Verifies the **TCP cancel-preempts-session** invariant of
    /// `run_p2p_task_with_cancel` for the TCP branch of `handle_p2p_ready`.
    ///
    /// # Core invariant
    ///
    /// When a TCP P2P session is in flight (simulated here as a permanently
    /// pending future that models an active `the P2P channel task` call) and
    /// `CancellationToken::cancel()` is triggered, `run_p2p_task_with_cancel`
    /// MUST:
    ///   1. Exit promptly — the cancel branch in `select!` fires before the
    ///      TCP session future resolves.
    ///   2. Emit NO fallback-relay warning.  Cancellation is a clean,
    ///      intentional shutdown; it does not mean "P2P failed, stay on relay".
    ///
    /// # Symmetry with UDP cancel test
    ///
    /// The existing `p2p_task_cancel_preempts_long_running_future` test passes
    /// a `pending::<Result<()>>()` future representing a still-in-flight UDP
    /// hole-punch.  This test passes the same mock future to represent a
    /// still-in-flight TCP session.  Both exercise the same
    /// `run_p2p_task_with_cancel` wrapper, documenting that TCP and UDP share
    /// identical control-plane cancellation semantics.
    ///
    /// # Why `pending()` is correct here
    ///
    /// A live `the P2P channel task` call requires a real TCP stream and a real
    /// backend — introducing those would make this a data-plane integration
    /// test, not a control-flow test.  `pending::<Result<()>>()` faithfully
    /// models "the TCP session is running and has not yet returned" without
    /// any networking dependency, timer jitter, or test infrastructure.  If
    /// the cancel branch were absent or broken, `pending()` would block forever
    /// and the outer timeout would fire, failing the test unambiguously.
    ///
    /// # Why this is not a false positive
    ///
    /// The `timeout(1s, task)` wrapper is the falsifiability gate: if the
    /// cancel branch is never taken the test panics with a clear timeout
    /// message.  The no-fallback-warning assertion catches the orthogonal
    /// defect of a cancel path that incorrectly emits failure telemetry.
    #[tokio::test(flavor = "current_thread")]
    async fn p2p_tcp_task_cancel_preempts_in_flight_session() {
        let logs = SharedLogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_level(true)
            .finish();
        // set_default is thread-local and does not require a closure, so
        // .await remains valid inside the test body.
        let _guard = tracing::subscriber::set_default(subscriber);

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        // ── Step 1: spawn the task with a permanently pending TCP session ─────
        //
        // `std::future::pending::<Result<()>>()` models an active TCP P2P
        // session that has not yet returned — equivalent to what
        // `the P2P channel task(stream, backend_addr, tunnel_name)` looks like
        // from `run_p2p_task_with_cancel`'s perspective while the session is
        // relaying data.  The cancel branch is the only exit path.
        let task = tokio::spawn(async move {
            run_p2p_task_with_cancel(
                cancel_clone,
                // Simulates: TCP P2P session actively relaying data, no
                // completion scheduled.  The output type matches the generic
                // bound `Future<Output = Result<()>>` exactly.
                std::future::pending::<Result<()>>(),
            )
            .await;
        });

        // ── Step 2: yield, then trigger cancellation ──────────────────────────
        //
        // One yield gives the spawned task a chance to reach the `select!`
        // await point before cancel() is called.  This is necessary on
        // `current_thread` where cooperative scheduling is explicit.
        tokio::task::yield_now().await;
        cancel.cancel();

        // ── Step 3: primary assertion — task exits within 1 s ────────────────
        //
        // If cancel preemption is broken, `pending()` blocks forever and this
        // timeout expires, failing with an unambiguous message.
        timeout(Duration::from_secs(1), task)
            .await
            .expect(
                "TCP P2P task did not exit after cancel — \
                 cancel branch in select! may be missing or unreachable for TCP path",
            )
            .expect("TCP P2P task panicked unexpectedly");

        // ── Step 4: secondary assertion — no fallback-relay warning ───────────
        //
        // A clean cancellation must not be reported as a P2P failure.
        // Presence of these strings would mean the cancel path incorrectly
        // routes through the error-fallback log path.
        let rendered = logs.as_string();
        assert!(
            !rendered.contains("keeping relay mode")
                && !rendered.contains("backend unavailable")
                && !rendered.contains("P2P punch failed"),
            "TCP cancel path must not emit fallback-relay warning; got: {rendered}"
        );
    }

    /// #10: the push rejection matrix — opt-in off, config-owned
    /// name, create over a pushed name, bad protocol/ports, UDP
    /// hostname/health-check — and the accepted shape (plugin
    /// always `None`, service built from local ip/port).
    #[test]
    fn validate_push_rejection_matrix() {
        let np = |name: &str| NewTunnel {
            tunnel_name: name.into(),
            protocol: "tcp".into(),
            remote_port: 18080,
            local_ip: "127.0.0.1".into(),
            local_port: 8080,
            ..Default::default()
        };
        // Opt-in off (the default) refuses everything.
        let err = validate_push(false, PushAction::Create, &np("web"), None).unwrap_err();
        assert!(err.starts_with("not_allowed:"), "{err}");
        assert!(err.contains("allowServerTunnels"), "{err}");
        // A config-owned name can neither be created nor replaced.
        for action in [PushAction::Create, PushAction::Replace] {
            let err =
                validate_push(true, action, &np("web"), Some(TunnelOrigin::Config)).unwrap_err();
            assert!(err.starts_with("not_allowed:"), "{err}");
        }
        // Create over a pushed name conflicts; replace is fine.
        let err = validate_push(
            true,
            PushAction::Create,
            &np("web"),
            Some(TunnelOrigin::Pushed),
        )
        .unwrap_err();
        assert!(err.starts_with("already_exists:"), "{err}");
        let cfg = validate_push(
            true,
            PushAction::Replace,
            &np("web"),
            Some(TunnelOrigin::Pushed),
        )
        .unwrap();
        assert_eq!(cfg.service, "127.0.0.1:8080");
        assert!(cfg.plugin.is_none(), "a push must never carry a plugin");
        // Fresh create accepted; empty local ip means loopback.
        let mut fresh = np("api");
        fresh.local_ip = String::new();
        let cfg = validate_push(true, PushAction::Create, &fresh, None).unwrap();
        assert_eq!(cfg.service, "127.0.0.1:8080");
        // Bad shapes.
        let mut bad = np("x");
        bad.protocol = "socks5".into();
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.remote_port = 0;
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.local_port = 0;
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.protocol = "http".into();
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.protocol = "udp".into();
        bad.local_ip = "localhost".into();
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
        let mut bad = np("x");
        bad.protocol = "udp".into();
        bad.health_check = Some(Default::default());
        assert!(validate_push(true, PushAction::Create, &bad, None).is_err());
    }

    /// #7: role comes from the broker's responder flag, so the
    /// two copies of one P2pReady select opposite candidate
    /// lists regardless of session ids / addresses.
    #[test]
    fn control_message_task_admission_is_bounded_and_releases_permits() {
        let semaphore = Arc::new(Semaphore::new(2));
        let first = try_acquire_control_task(&semaphore).expect("first slot");
        let second = try_acquire_control_task(&semaphore).expect("second slot");
        assert!(try_acquire_control_task(&semaphore).is_none());
        drop(first);
        let third = try_acquire_control_task(&semaphore).expect("released slot");
        drop(second);
        drop(third);
        assert_eq!(semaphore.available_permits(), 2);
    }

    #[tokio::test]
    async fn control_message_task_set_reaps_completed_handles() {
        let mut tasks = JoinSet::new();
        tasks.spawn(async {});
        tokio::task::yield_now().await;
        drain_control_message_tasks(&mut tasks);
        assert!(tasks.is_empty(), "completed tasks must not accumulate");
    }

    #[test]
    fn p2p_roles_select_opposite_candidates() {
        let base = P2pReady {
            token: "tok".into(),
            initiator_candidates: "8.8.8.8:1000".into(),
            responder_candidates: "8.8.4.4:2000".into(),
            initiator_observed_addr: "203.0.113.1:5000".into(),
            responder_observed_addr: "203.0.113.2:6000".into(),
            tunnel_name: "ssh".into(),
            responder: false,
        };
        let mut responder_copy = base.clone();
        responder_copy.responder = true;
        assert_eq!(
            select_remote_candidates(&base),
            vec!["8.8.4.4:2000".parse::<SocketAddr>().unwrap()],
            "initiator punches toward responder candidates"
        );
        assert_eq!(
            select_remote_candidates(&responder_copy),
            vec!["8.8.8.8:1000".parse::<SocketAddr>().unwrap()],
            "responder punches toward initiator candidates"
        );
        assert!(!same_lan(&base));
        let mut lan = base.clone();
        lan.responder_observed_addr = "203.0.113.1:6000".into();
        assert!(same_lan(&lan), "same observed IP = same NAT/LAN");
        let mut unknown = base;
        unknown.initiator_observed_addr = String::new();
        assert!(!same_lan(&unknown), "unknown observed addr is not same-LAN");
    }
}
