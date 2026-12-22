mod config_sync;
mod data_conn;
mod dispatcher;
mod heartbeat;
mod p2p_session;
mod probes;
mod push;
mod registration;

use registration::new_tunnel_msg;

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
    NewTunnelResp, P2pAddr, P2pInfo, P2pReady, P2pReq, P2pStatusReport, PushAction, PushTunnel,
    ReqDataConnReject, CAPABILITY_DATA_CONN_REJECT_V1, CAPABILITY_P2P_FEC_V1,
    CAPABILITY_P2P_OBFS_V1, CAPABILITY_P2P_STATUS_V1, CAPABILITY_P2P_V3, CAPABILITY_PUSH_TUNNEL_V1,
    CAPABILITY_SOCKS5_UDP_V1,
};
use orbien_core::p2p::{
    bind_punch_sockets_range, filter_remote_candidates, gather_candidates, parse_candidates,
    punch_multi,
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
use tokio::time::sleep;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
pub enum SessionEnd {
    Disconnected { session_id: String },
    Kicked { session_id: String, reason: String },
}

type CtrlRead = ReadHalf<DynStream>;
type CtrlWrite = WriteHalf<DynStream>;
use crate::handle::OnTunnelRemote;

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
    /// (#64), capped at [`data_conn::MAX_DATA_CONNS`].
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
    /// #7: whether the server advertised `p2p-v3` in `LoginResp`.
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
        // #7: same for p2p-v3 — it means "I check the per-tunnel
        // service opt-in before acting as responder", not "pair
        // with me"; unmarked tunnels are refused locally.
        let mut capabilities = vec![
            CAPABILITY_CHALLENGE_AUTH_V1.to_string(),
            CAPABILITY_HEALTH_REPORT_V1.to_string(),
            CAPABILITY_PUSH_TUNNEL_V1.to_string(),
            CAPABILITY_P2P_V3.to_string(),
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
        // P4 FEC: advertised only when enabled in config —
        // this one is an opt-in signal, and the broker only
        // negotiates FEC when both peers advertised it.
        if cfg.p2p.fec.enabled {
            capabilities.push(CAPABILITY_P2P_FEC_V1.to_string());
        }
        // P6 obfs padding: same opt-in pattern as FEC.
        if cfg.p2p.obfs.enabled {
            capabilities.push(CAPABILITY_P2P_OBFS_V1.to_string());
        }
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
        let p2p_supported = resp.capabilities.iter().any(|c| c == CAPABILITY_P2P_V3);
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
}

// ── Free helpers ────────────────────────────────────────────────────────────────

enum ReaderEnd {
    Closed,
    Kicked(String),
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
