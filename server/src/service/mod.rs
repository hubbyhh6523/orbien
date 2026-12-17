mod dashboard_view;
mod generated_cert;
mod ingress;
mod p2p_broker;
mod pre_login;
mod reconnects;
mod runtime_config;
mod session_registry;
use runtime_config::RuntimeConfig;
use session_registry::SessionRegistry;

pub(crate) use reconnects::{ReconnectEvent, ReconnectReason};

use crate::access::AccessPolicy;
use crate::control::{Control, PushError};
use crate::dashboard::api_keys::ApiKeyStore;
use crate::metrics::MemMetrics;
use crate::tunnel::{run_http_gw_listener, run_https_gw_listener, HttpGw, HttpsGw, TcpMux};
use anyhow::{anyhow, Result};
use orbien_core::config::ServerConfig;
use orbien_core::transport;
use p2p_broker::P2pBroker;
use pre_login::PreLoginGate;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinSet;

#[allow(unused_imports)]
pub use dashboard_view::DashboardSnapshot;

pub(crate) struct OfflineClientRecord {
    pub(crate) session_id: String,
    pub(crate) user: String,
    pub(crate) hostname: String,
    pub(crate) os: String,
    pub(crate) arch: String,
    pub(crate) client_ip: String,
    pub(crate) version: String,
    pub(crate) tunnel_count: usize,
    /// #4: the tunnels this client had when it disconnected, so the
    /// dashboard can keep showing them with `health: "offline"`.
    /// Captured before the session's `TunnelManager` is drained.
    pub(crate) tunnels: Vec<crate::tunnel::TunnelSummary>,
    /// Wall-clock time, not `Instant`: a 24h TTL needs a timestamp that can
    /// be 25h old, and `Instant::now() - 25h` panics on a monotonic clock
    /// that started less than 25h ago (Windows CI).
    pub(crate) disconnected_at: SystemTime,
}

/// Tracked-client cap (#4, slice 2): one number for the offline-client
/// table, the reconnect history and the metrics `seen_clients` set, so
/// the three limits stay in step. Each record is kept for `OFFLINE_TTL`.
pub(crate) const MAX_TRACKED_CLIENTS: usize = 1000;
const OFFLINE_TTL: Duration = Duration::from_secs(24 * 3600);

/// #2: the outcome of a config reload. `changed` is the union of the
/// other two lists, kept for compatibility (deprecated — prefer
/// `applied` / `requires_restart`). `applied` took effect without a
/// restart; `requires_restart` did not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReloadReport {
    pub changed: Vec<String>,
    pub applied: Vec<String>,
    pub requires_restart: Vec<String>,
}

pub struct Service {
    cfg: ServerConfig,
    runtime: RuntimeConfig,
    sessions: SessionRegistry,
    /// #4, slice 2: per-client reconnect history (last 100 events each).
    reconnects: Arc<Mutex<reconnects::ReconnectHistory>>,
    http_gw: Option<Arc<HttpGw>>,
    https_gw: Option<Arc<HttpsGw>>,
    /// #6 slice 2: the shared TCPMUX registry. Always present (unlike
    /// the http/https gateways, which are port-gated): listeners start
    /// lazily on the first registration for a port.
    tcp_mux: Arc<TcpMux>,
    tls_config: Arc<rustls::ServerConfig>,
    metrics: Arc<MemMetrics>,
    /// Broker for P2P direct-tunnel handshakes.
    p2p: Arc<P2pBroker>,
    /// Pre-login connection gate (#13): caps unauthenticated connections.
    pre_login: Arc<PreLoginGate>,
    /// #77: aggregated WARN throttles for pre-login cap rejections
    /// (was DEBUG-only, invisible at the default level) and pre-login
    /// timeouts (was one WARN per connection, floodable by a scan).
    pre_login_cap_log: orbien_core::ratelimit::AggregatedLogThrottle,
    pre_login_timeout_log: orbien_core::ratelimit::AggregatedLogThrottle,
    /// Small-issues batch: denySrcCidrs rejections were DEBUG-only
    /// (plus a metrics counter), so a denied client looked like "no
    /// connection arrived" at the default level. Aggregated WARN,
    /// same 10 s pattern as the pre-login throttles above.
    deny_src_log: orbien_core::ratelimit::AggregatedLogThrottle,
    /// Data-conn rejections (pool full, proof rejected) warned per
    /// stream; a visitor burst makes the client open data conns in
    /// bulk, so these aggregate like the throttles above.
    data_pool_full_log: orbien_core::ratelimit::AggregatedLogThrottle,
    data_proof_log: orbien_core::ratelimit::AggregatedLogThrottle,
    /// Persisted traffic counters file (next to the config file),
    /// `None` when started without `-c`. See `metrics::persist`.
    counters_path: Option<std::path::PathBuf>,
    /// #3: process start, for `system/health` uptimeSecs.
    started_at: std::time::Instant,
}

/// Bind the control listener with a 1024-deep accept backlog (#77).
/// `TcpListener::bind` hard-codes 128: a burst faster than the accept
/// loop (port scan, or every client reconnecting at once after a
/// restart) is dropped by the kernel before accept, leaving no trace
/// in the log. The kernel caps this at `net.core.somaxconn`.
async fn bind_control_listener(addr: &str) -> Result<TcpListener> {
    let addr = tokio::net::lookup_host(addr)
        .await?
        .next()
        .ok_or_else(|| anyhow!("listen address {addr} did not resolve"))?;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    // mio sets SO_REUSEADDR on Unix only; on Windows it would let
    // another process hijack the port.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        // Match tokio/mio: accept IPv4-mapped peers on a v6 listener.
        let _ = socket.set_only_v6(false);
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(TcpListener::from_std(socket.into())?)
}

impl Service {
    pub fn new(cfg: ServerConfig) -> Result<Self> {
        let mut cfg = cfg;
        // #12: persist the auto-generated server certificate next to the
        // config file, so TOFU pins survive restarts. Runtime only —
        // check-config never reaches here.
        generated_cert::resolve_generated_cert(&mut cfg)?;
        let (policy, tls_config) = Self::prepare_config(&cfg)?;
        // #15: one structured line so a configured-but-unapplied rule is
        // visible at startup; the only warning case (PP on with an empty
        // trusted list) already lives in `AccessPolicy::from_server_config`.
        tracing::info!(
            deny_src_cidrs = policy.deny_src_cidrs.len(),
            proxy_protocol = policy.proxy_protocol,
            proxy_protocol_trusted_cidrs = policy.trusted_proxy_cidrs.len(),
            "access policy: denySrcCidrs applies to tcp/udp/tcpmux tunnels, the control port and the http/https gateways; PROXY protocol applies to the tcp/tcpmux/http/https gateways only (not the control port, not udp); the dashboard keeps its own auth"
        );
        let runtime = RuntimeConfig::new(&cfg, policy);
        if !cfg.dashboard.api_keys.is_empty() {
            tracing::info!(
                api_keys = cfg.dashboard.api_keys.len(),
                "dashboard API keys configured (Bearer auth, hash-only store)"
            );
        }
        let http_gw = if cfg.http_gw_enabled() {
            // #6: the gateway applies the operator's head timeout and
            // connection caps from [limits] at startup; a config
            // reload does not re-apply them.
            let mut gw = HttpGw::new(cfg.http_gw_port);
            gw.configure(&cfg.limits);
            Some(Arc::new(gw))
        } else {
            None
        };
        let https_gw = if cfg.https_gw_enabled() {
            // #9: the gateway applies the operator's ClientHello
            // timeout and connection caps from [limits] at startup; a
            // config reload does not re-apply them.
            let mut gw = HttpsGw::new(cfg.https_gw_port);
            gw.configure(&cfg.limits);
            Some(Arc::new(gw))
        } else {
            None
        };
        // #6 slice 2: the mux registry is created eagerly but binds
        // nothing; its per-port listeners start on first registration.
        // Limits come from [limits] at startup; a config reload does
        // not re-apply them (same as the HTTP gateway).
        let tcp_mux = Arc::new(TcpMux::new(
            cfg.proxy_addr.clone(),
            runtime.shared_access(),
            &cfg.limits,
        ));
        let tls = &cfg.transport.tls;
        if tls.force {
            tracing::info!("transport.tls.force=true — non-TLS control connections rejected");
        }
        let limits = cfg.limits.clone();
        tracing::info!(
            pre_login_timeout_secs = limits.pre_login_timeout_secs,
            first_message_max_bytes = limits.first_message_max_bytes,
            pre_login_max_conns = limits.pre_login_max_conns,
            pre_login_max_conns_per_ip = limits.pre_login_max_conns_per_ip,
            idle_timeout_secs = limits.idle_timeout_secs,
            "pre-login limits"
        );
        let metrics = MemMetrics::new();
        let counters_path =
            crate::metrics::persist::counters_path(cfg.dashboard.config_file.as_deref());
        if let Some(path) = &counters_path {
            crate::metrics::persist::load_into(&metrics, path);
        }
        Ok(Self {
            cfg,
            runtime,
            sessions: SessionRegistry::default(),
            reconnects: Arc::new(Mutex::new(reconnects::ReconnectHistory::new())),
            http_gw,
            https_gw,
            tcp_mux,
            tls_config,
            metrics,
            p2p: P2pBroker::new(),
            pre_login: PreLoginGate::new(
                limits.pre_login_max_conns,
                limits.pre_login_max_conns_per_ip,
            ),
            pre_login_cap_log: orbien_core::ratelimit::AggregatedLogThrottle::new(
                Duration::from_secs(10),
            ),
            pre_login_timeout_log: orbien_core::ratelimit::AggregatedLogThrottle::new(
                Duration::from_secs(10),
            ),
            deny_src_log: orbien_core::ratelimit::AggregatedLogThrottle::new(Duration::from_secs(
                10,
            )),
            data_pool_full_log: orbien_core::ratelimit::AggregatedLogThrottle::new(
                Duration::from_secs(10),
            ),
            data_proof_log: orbien_core::ratelimit::AggregatedLogThrottle::new(
                Duration::from_secs(10),
            ),
            counters_path,
            started_at: std::time::Instant::now(),
        })
    }

    /// Save cumulative counters if a path is configured and they
    /// changed since `last`. Failures warn once per attempt — the
    /// server keeps running; counters are observability.
    fn save_counters(&self, last: &mut Option<crate::metrics::persist::PersistedCounters>) {
        let Some(path) = &self.counters_path else {
            return;
        };
        let counters = self.metrics.export_counters();
        if last.as_ref() == Some(&counters) {
            return;
        }
        match crate::metrics::persist::save(&counters, path) {
            Ok(()) => *last = Some(counters),
            Err(e) => tracing::warn!(
                path = %path.display(), error = %e,
                "traffic counters: cannot persist totals"
            ),
        }
    }

    /// #3: seconds since this `Service` was created.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub async fn run(self) -> Result<()> {
        let this = Arc::new(self);

        let tcp_addr = this.cfg.listen.clone();
        let tcp_listener = bind_control_listener(&tcp_addr).await?;
        tracing::info!(
            %tcp_addr,
            ws_path = %this.cfg.transport.ws_path,
            tcp_mux = this.cfg.transport.tcp_mux,
            "tcp/websocket control/data listener ready"
        );

        let gw_shutdown = Arc::new(Notify::new());
        let mut set = JoinSet::new();

        if let Some(ref gw) = this.http_gw {
            let bind = this.cfg.proxy_addr.clone();
            let port = this.cfg.http_gw_port;
            let gw = Arc::clone(gw);
            let access = this.runtime.shared_access();
            let shutdown = Arc::clone(&gw_shutdown);
            set.spawn(async move { run_http_gw_listener(bind, port, gw, access, shutdown).await });
        }

        if let Some(ref gw) = this.https_gw {
            let bind = this.cfg.proxy_addr.clone();
            let port = this.cfg.https_gw_port;
            let gw = Arc::clone(gw);
            let access = this.runtime.shared_access();
            let shutdown = Arc::clone(&gw_shutdown);
            let metrics = Arc::clone(&this.metrics);
            set.spawn(async move {
                run_https_gw_listener(bind, port, gw, access, shutdown, metrics).await
            });
        }

        if this.cfg.quic_enabled() {
            let quic_addr = Self::transport_bind_addr(&this.cfg, this.cfg.quic_port)?;
            let endpoint = transport::build_server_endpoint(
                quic_addr,
                &this.cfg.transport.quic,
                &this.cfg.transport.tls.cert_file,
                &this.cfg.transport.tls.key_file,
                &this.cfg.transport.tls.trusted_ca_file,
            )?;
            tracing::info!(%quic_addr, "quic control/data listener ready");
            let svc = Arc::clone(&this);
            set.spawn(async move { svc.run_quic(endpoint).await });
        }

        if this.cfg.kcp_enabled() {
            let kcp_addr = Self::transport_bind_addr(&this.cfg, this.cfg.kcp_port)?;
            let listener = transport::bind_kcp_listener(kcp_addr).await?;
            tracing::info!(
                %kcp_addr,
                tcp_mux = this.cfg.transport.tcp_mux,
                "kcp control/data listener ready"
            );
            let svc = Arc::clone(&this);
            set.spawn(async move { svc.run_kcp(listener).await });
        }

        if this.cfg.dashboard.enabled() {
            let web_cfg = this.cfg.dashboard.clone();
            let svc = Arc::clone(&this);
            set.spawn(async move { crate::dashboard::run(svc, web_cfg).await });
        }

        let svc = Arc::clone(&this);
        set.spawn(async move { svc.run_tcp(tcp_listener).await });

        // Persist cumulative counters every 60 s when changed, so a
        // crash loses at most a minute of totals; the final save
        // below covers clean shutdown.
        if this.counters_path.is_some() {
            let svc = Arc::clone(&this);
            set.spawn(async move {
                let mut last = None;
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    svc.save_counters(&mut last);
                }
            });
        }

        let first = set
            .join_next()
            .await
            .ok_or_else(|| anyhow!("no listener tasks"))?;
        gw_shutdown.notify_waiters();
        set.abort_all();
        this.save_counters(&mut None);
        while set.join_next().await.is_some() {}

        match first {
            // #13: a listener that ends on its own is abnormal — the
            // server used to exit 0 when one gateway's accept loop broke,
            // silently killing every tunnel. Now the process fails loudly
            // so the supervisor restarts it.
            Ok(Ok(())) => {
                tracing::error!("listener exited unexpectedly; shutting down");
                Err(anyhow!("listener exited unexpectedly"))
            }
            Ok(Err(e)) => Err(e),
            Err(e) if e.is_cancelled() => Ok(()),
            Err(e) => Err(anyhow!("listener task join: {e}")),
        }
    }

    pub fn cfg(&self) -> &ServerConfig {
        &self.cfg
    }

    pub fn metrics(&self) -> &Arc<MemMetrics> {
        &self.metrics
    }

    pub async fn access_policy(&self) -> Arc<AccessPolicy> {
        self.runtime.access_policy().await
    }

    /// #3, slice 2: current dashboard API-key store (hash-only).
    pub async fn api_key_store(&self) -> Arc<ApiKeyStore> {
        self.runtime.api_key_store().await
    }

    fn transport_bind_addr(cfg: &ServerConfig, port: u16) -> Result<SocketAddr> {
        // Parsing only: do not resolve DNS or create an endpoint here.
        format!("{}:{port}", cfg.listen_host()?)
            .parse()
            .map_err(|e| anyhow!("invalid transport bind address: {e}"))
    }

    fn prepare_config(cfg: &ServerConfig) -> Result<(AccessPolicy, Arc<rustls::ServerConfig>)> {
        cfg.validate()?;
        let policy = AccessPolicy::from_server_config(cfg)
            .map_err(|e| e.context("access policy preflight"))?;
        let tls = &cfg.transport.tls;
        let tls_config =
            transport::new_server_tls_config(&tls.cert_file, &tls.key_file, &tls.trusted_ca_file)
                .map_err(|e| e.context("transport.tls preflight"))?;
        if cfg.quic_enabled() {
            Self::transport_bind_addr(cfg, cfg.quic_port)?;
            let mut crypto = (*tls_config).clone();
            crypto.alpn_protocols = vec![transport::ALPN_ORBIEN.to_vec()];
            let _ = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
                .map_err(|e| anyhow!("QuicServerConfig: {e}"))?;
        }
        if cfg.kcp_enabled() {
            Self::transport_bind_addr(cfg, cfg.kcp_port)?;
        }
        Ok((policy, tls_config))
    }

    pub fn check_config(cfg: &ServerConfig) -> Result<()> {
        Self::prepare_config(cfg).map(|_| ())
    }

    pub async fn reload_config_file(
        &self,
        path: impl AsRef<std::path::Path>,
    ) -> Result<ReloadReport> {
        // Load/expand/resolve/complete/validate the entire candidate first.
        let cfg = ServerConfig::load(path.as_ref())?;
        // #2: the file holds secrets — warn on every reload, not just at
        // startup, when it is readable by anyone but its owner.
        if let Some(w) = orbien_core::config::config_file_permission_warning(path.as_ref()) {
            orbien_core::config::print_config_warnings(&[w]);
        }
        self.reload_access_policy(&cfg).await
    }

    pub async fn reload_access_policy(&self, new_cfg: &ServerConfig) -> Result<ReloadReport> {
        self.runtime.reload(new_cfg).await
    }

    pub(crate) async fn record_offline(&self, record: OfflineClientRecord) {
        self.sessions.record_offline(record).await;
    }

    /// #4, slice 2: record one ended session in the reconnect history.
    /// Called once per session end, from `register_control` — never from
    /// `kick_client` or at login — so every end path lands exactly once.
    pub(crate) async fn record_reconnect(
        &self,
        session_id: &str,
        reason: ReconnectReason,
        prev_duration_secs: u64,
        attempt: u32,
    ) {
        self.reconnects.lock().await.record(
            session_id,
            SystemTime::now(),
            reason,
            prev_duration_secs,
            attempt,
        );
    }

    /// #4, slice 2: (total reconnects, events newest first) for one
    /// client; `None` when it has no recorded reconnects.
    pub(crate) async fn reconnect_events(
        &self,
        session_id: &str,
    ) -> Option<(u64, Vec<ReconnectEvent>)> {
        self.reconnects.lock().await.events(session_id)
    }

    /// #4, slice 2: total reconnects per client, for the dashboard badge.
    pub(crate) async fn reconnect_totals(&self) -> HashMap<String, u64> {
        self.reconnects.lock().await.totals()
    }

    /// #4, slice 2: is this session id a client the dashboard knows —
    /// online now, or retained as an offline record? The reconnects
    /// endpoint 404s for anything else, like `get_client`.
    pub(crate) async fn client_known(&self, session_id: &str) -> bool {
        self.sessions.known(session_id).await
    }

    pub async fn kick_client(&self, session_id: &str) -> Result<()> {
        match self.sessions.take(session_id).await {
            Some(c) => {
                // #4: capture the tunnel list before the kick ends the
                // session and drains its manager.
                // #10: pushed tunnels die with the session; not
                // retained as offline summaries.
                let tunnel_summaries: Vec<_> = c
                    .tunnel_summaries()
                    .await
                    .into_iter()
                    .filter(|t| t.origin != "pushed")
                    .collect();
                let tunnel_count = tunnel_summaries.len();
                self.record_offline(OfflineClientRecord {
                    session_id: session_id.to_string(),
                    user: c.user.clone(),
                    hostname: c.hostname.clone(),
                    os: c.os.clone(),
                    arch: c.arch.clone(),
                    client_ip: c.client_ip.clone(),
                    version: c.version.clone(),
                    tunnel_count,
                    tunnels: tunnel_summaries,
                    disconnected_at: SystemTime::now(),
                })
                .await;
                c.kick("kicked from dashboard").await;
                Ok(())
            }
            None => Err(anyhow!("client not online: {session_id}")),
        }
    }

    /// Disconnect one tunnel by name. Returns the owning session
    /// id and whether the tunnel was server-pushed (#10: deleting
    /// a pushed tunnel also notifies the client to drop its entry;
    /// see `Control::kick_tunnel`), for the audit event.
    pub async fn kick_proxy(
        &self,
        proxy_name: &str,
    ) -> Result<(String, crate::tunnel::TunnelOrigin)> {
        for ctrl in self.sessions.online_snapshot().await {
            if let Some(origin) = ctrl.tunnel_origin(proxy_name).await {
                if ctrl.kick_tunnel(proxy_name).await {
                    return Ok((ctrl.session_id.clone(), origin));
                }
            }
        }
        Err(anyhow!("proxy not found: {proxy_name}"))
    }

    /// #10: push a tunnel to a connected client session and wait
    /// for the registration result. An unknown or offline session
    /// is an error the API answers 404 — pushes are never queued
    /// for a client that might reconnect later.
    pub async fn push_tunnel(
        &self,
        session_id: &str,
        action: orbien_core::msg::PushAction,
        tunnel: orbien_core::msg::NewTunnel,
    ) -> Result<String, PushError> {
        let control = self
            .control_by_session(session_id)
            .await
            .ok_or(PushError::SessionClosed)?;
        control.push_tunnel(action, tunnel).await
    }

    // ── P2P helpers ───────────────────────────────────────────────────────────

    /// Look up a live `Control` by session ID.  Returns `None` if the session
    /// is not currently connected.
    pub(crate) async fn control_by_session(&self, session_id: &str) -> Option<Arc<Control>> {
        self.sessions.get(session_id).await
    }

    /// Handle an incoming `P2pReq` from `initiator_ctrl`.
    pub(crate) async fn handle_p2p_req(
        self: &Arc<Self>,
        req: orbien_core::msg::P2pReq,
        initiator_ctrl: Arc<Control>,
        initiator_peer: std::net::SocketAddr,
    ) -> anyhow::Result<()> {
        // #7 slice 2: a real visitor waits on this request, so a
        // rejection is reported back as `P2pInfo.error` (the
        // initiator fails fast instead of running to its
        // negotiation budget). Error strings are already generic
        // (no session id / token echo beyond the sender's own
        // token, which correlates the reply).
        let token = req.token.clone();
        let result = self
            .handle_p2p_req_inner(req, Arc::clone(&initiator_ctrl), initiator_peer)
            .await;
        if let Err(e) = &result {
            if token.len() <= 64 {
                let info = orbien_core::msg::Message::P2pInfo(orbien_core::msg::P2pInfo {
                    token,
                    error: e.to_string(),
                    ..Default::default()
                });
                let _ = initiator_ctrl.send_p2p_msg(info).await;
            }
        }
        result
    }

    async fn handle_p2p_req_inner(
        self: &Arc<Self>,
        req: orbien_core::msg::P2pReq,
        initiator_ctrl: Arc<Control>,
        initiator_peer: std::net::SocketAddr,
    ) -> anyhow::Result<()> {
        // #7: operator kill switch (startup config; reload does
        // not re-apply it, like the gateway limits).
        if !self.cfg.allow_p2p {
            return Err(anyhow!("P2pReq: p2p is disabled on this server"));
        }
        // Generic error: the requested session id is
        // attacker-chosen and must not be echoed into logs, and
        // "malformed" vs "not connected" must not be
        // distinguishable (#7).
        if !crate::control::validate::valid_session_id(&req.peer_session_id) {
            return Err(anyhow!("P2pReq: peer session not found"));
        }
        let responder = self
            .control_by_session(&req.peer_session_id)
            .await
            .ok_or_else(|| anyhow!("P2pReq: peer session not found"))?;
        self.p2p
            .handle_req(req, initiator_ctrl, initiator_peer, responder)
            .await
    }

    /// Handle an incoming `P2pAddr` from the client identified by `session_id`.
    pub(crate) async fn handle_p2p_addr(
        &self,
        addr_msg: orbien_core::msg::P2pAddr,
        session_id: &str,
    ) -> anyhow::Result<()> {
        self.p2p.handle_addr(addr_msg, session_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reload_baseline_advances_only_on_success_without_changing_startup() {
        let svc = Service::new(ServerConfig::default()).unwrap();
        let startup = svc.cfg().listen.clone();
        let mut candidate = svc.cfg().clone();
        candidate.listen = "127.0.0.1:39123".into();
        let report = svc.reload_access_policy(&candidate).await.unwrap();
        assert_eq!(report.requires_restart, ["listen"]);
        assert!(report.applied.is_empty());
        let mut invalid = candidate.clone();
        invalid.listen = startup.clone();
        invalid.deny_src_cidrs = vec!["not-a-cidr".into()];
        assert!(svc.reload_access_policy(&invalid).await.is_err());
        assert_eq!(
            svc.reload_access_policy(&candidate).await.unwrap(),
            ReloadReport::default()
        );
        assert_eq!(svc.cfg().listen, startup);
    }

    fn record(id: &str) -> OfflineClientRecord {
        OfflineClientRecord {
            session_id: id.into(),
            user: "u".into(),
            hostname: "h".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            client_ip: "127.0.0.1:1".into(),
            version: "0.2.0".into(),
            tunnel_count: 0,
            tunnels: Vec::new(),
            disconnected_at: SystemTime::now(),
        }
    }

    #[tokio::test]
    async fn dashboard_releases_client_tables_before_reading_reconnects() {
        let svc = Service::new(ServerConfig::default()).unwrap();
        svc.record_offline(record("before")).await;
        let history = svc.reconnects.lock().await;
        let snapshot = svc.dashboard_snapshot();
        tokio::pin!(snapshot);
        // Poll up to the blocked history read without sleeping or spawning.
        tokio::select! {
            biased;
            _ = &mut snapshot => panic!("history is still locked"),
            _ = std::future::ready(()) => {}
        }
        // A single poll must suffice: neither table may still be locked.
        let (after, _peer) = crate::control::test_control("before");
        tokio::select! {
            biased;
            old = svc.sessions.install(after) => assert!(old.is_none()),
            _ = std::future::ready(()) => panic!("client table held"),
        }
        drop(history);
        let view = snapshot.await;
        assert_eq!(view.total_client_counts, 1);
        assert_eq!(view.clients[0].session_id, "before");
        assert_eq!(view.clients[0].status, "offline");
        assert_eq!(svc.dashboard_snapshot().await.clients[0].status, "online");
    }

    #[tokio::test]
    async fn replaced_session_cannot_retire_its_successor() {
        let sessions = SessionRegistry::default();
        let (old, _first) = crate::control::test_control("same");
        let (new, _second) = crate::control::test_control("same");
        assert!(sessions.install(old.clone()).await.is_none());
        let replaced = sessions.install(new.clone()).await.unwrap();
        assert!(Arc::ptr_eq(&replaced, &old));
        assert!(!sessions.retire(&old).await);
        assert!(Arc::ptr_eq(&sessions.get("same").await.unwrap(), &new));
        assert!(sessions.retire(&new).await);
        assert!(!sessions.known("same").await);
    }

    #[tokio::test]
    async fn dashboard_prefers_online_session_over_late_offline_record() {
        let svc = Service::new(ServerConfig::default()).unwrap();
        let (current, _peer) = crate::control::test_control("same");
        svc.sessions.install(current).await;
        svc.record_offline(record("same")).await;
        svc.record_offline(record("other")).await;
        let view = svc.dashboard_snapshot().await;
        assert_eq!(view.clients.len(), 2);
        assert_eq!(view.clients[0].session_id, "same");
        assert_eq!(view.clients[0].status, "online");
        assert_eq!(view.clients[1].session_id, "other");
        assert_eq!(view.clients[1].status, "offline");
    }

    /// Step 5: offline records are capped at 1000 (oldest dropped) and
    /// records older than 24h expire on insert.
    #[tokio::test]
    async fn offline_records_capped_and_expire() {
        let svc = Service::new(ServerConfig::default()).expect("default config");
        let mut stale = record("stale");
        stale.disconnected_at = SystemTime::now() - Duration::from_secs(25 * 3600);
        svc.record_offline(stale).await;
        for i in 0..(MAX_TRACKED_CLIENTS + 1) {
            svc.record_offline(record(&format!("s{i:04}"))).await;
        }
        let (_, offline) = svc.sessions.snapshot().await;
        let offline: std::collections::HashSet<_> =
            offline.iter().map(|r| r.session_id.as_str()).collect();
        assert_eq!(offline.len(), MAX_TRACKED_CLIENTS);
        assert!(!offline.contains("stale"), "expired record must be gone");
        assert!(
            !offline.contains("s0000"),
            "oldest record must be dropped at the cap"
        );
        assert!(offline.contains(format!("s{MAX_TRACKED_CLIENTS:04}").as_str()));
    }
}
