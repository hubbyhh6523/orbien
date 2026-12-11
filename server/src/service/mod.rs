mod dashboard_view;
mod generated_cert;
mod ingress;
mod p2p_broker;
mod pre_login;
mod reconnects;
mod session_registry;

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
use tokio::sync::{Mutex, Notify, RwLock};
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
    /// #2: the config the last successful reload was diffed against.
    /// `cfg` is the startup snapshot and is never updated — it is read
    /// live at runtime for limits, `root_domain`, `proxy_addr` and the
    /// login token, so swapping it would silently apply more than the
    /// access policy. Only this baseline moves, on each successful reload.
    last_applied: RwLock<ServerConfig>,
    access: Arc<RwLock<Arc<AccessPolicy>>>,
    /// #3, slice 2: live dashboard API-key store (hash-only), swapped by
    /// config reload like the access policy — `cfg.dashboard.api_keys` is
    /// the startup snapshot, this is the live truth.
    api_keys: Arc<RwLock<Arc<ApiKeyStore>>>,
    controls: Arc<Mutex<HashMap<String, Arc<Control>>>>,
    offline_clients: Arc<Mutex<HashMap<String, OfflineClientRecord>>>,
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
        let access = Arc::new(RwLock::new(Arc::new(policy)));
        // #3, slice 2: hash-only API-key store, live-swapped by reload.
        let api_keys = Arc::new(RwLock::new(Arc::new(ApiKeyStore::from_config(
            &cfg.dashboard.api_keys,
        ))));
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
            Arc::clone(&access),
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
            cfg: cfg.clone(),
            last_applied: RwLock::new(cfg),
            access,
            api_keys,
            controls: Arc::new(Mutex::new(HashMap::new())),
            offline_clients: Arc::new(Mutex::new(HashMap::new())),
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
            let access = Arc::clone(&this.access);
            let shutdown = Arc::clone(&gw_shutdown);
            set.spawn(async move { run_http_gw_listener(bind, port, gw, access, shutdown).await });
        }

        if let Some(ref gw) = this.https_gw {
            let bind = this.cfg.proxy_addr.clone();
            let port = this.cfg.https_gw_port;
            let gw = Arc::clone(gw);
            let access = Arc::clone(&this.access);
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

    #[allow(dead_code)]
    pub async fn access_policy(&self) -> Arc<AccessPolicy> {
        Arc::clone(&*self.access.read().await)
    }

    /// #3, slice 2: current dashboard API-key store (hash-only).
    pub async fn api_key_store(&self) -> Arc<ApiKeyStore> {
        Arc::clone(&*self.api_keys.read().await)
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
        let (new_policy, _) = Self::prepare_config(new_cfg)?;
        orbien_core::config::print_config_warnings(&new_cfg.risk_warnings());

        let old = self.last_applied.read().await;
        let mut changed: Vec<String> = Vec::new();
        let mut applied: Vec<String> = Vec::new();
        let mut requires_restart: Vec<String> = Vec::new();
        // #2: one bucket per top-level key, in a fixed order so the
        // response is stable. `applied` is only what the live swap
        // actually changes; everything else needs a restart to take
        // effect and must not be claimed as applied.
        if old.listen != new_cfg.listen {
            changed.push("listen".into());
            requires_restart.push("listen".into());
        }
        // #2: `auth` splits in two. Token policies live in the swapped
        // `AccessPolicy` and take effect for new registrations; the
        // shared login token is read from the frozen startup config at
        // each login (`session_registry`), so changing it (or the auth
        // type) needs a restart. A mixed change reports `auth` under
        // `requiresRestart` only — the policy half still took effect,
        // but the headline is that auth is not fully applied.
        let policies_changed = old.auth.token_policies != new_cfg.auth.token_policies;
        let secret_changed =
            old.auth.auth_type != new_cfg.auth.auth_type || old.auth.token != new_cfg.auth.token;
        if policies_changed || secret_changed {
            changed.push("auth".into());
            if secret_changed {
                requires_restart.push("auth".into());
            } else {
                applied.push("auth".into());
            }
        }
        // #2: the deny/PROXY settings live in the swapped `AccessPolicy`
        // too, but were never reported at all — a reload changing only
        // `denySrcCidrs` used to answer `changed: []`.
        if old.deny_src_cidrs != new_cfg.deny_src_cidrs
            || old.proxy_protocol != new_cfg.proxy_protocol
            || old.proxy_protocol_trusted_cidrs != new_cfg.proxy_protocol_trusted_cidrs
            || old.proxy_protocol_timeout_secs != new_cfg.proxy_protocol_timeout_secs
        {
            changed.push("accessPolicy".into());
            applied.push("accessPolicy".into());
        }
        if old.http_gw_port != new_cfg.http_gw_port
            || old.https_gw_port != new_cfg.https_gw_port
            || old.http_gw_enabled() != new_cfg.http_gw_enabled()
        {
            changed.push("gateway".into());
            requires_restart.push("gateway".into());
        }
        if old.root_domain != new_cfg.root_domain {
            changed.push("root_domain".into());
            requires_restart.push("root_domain".into());
        }
        if old.quic_port != new_cfg.quic_port || old.kcp_port != new_cfg.kcp_port {
            changed.push("transport_ports".into());
            requires_restart.push("transport_ports".into());
        }
        // #2: dashboard settings other than the API keys are not
        // live-swapped (compare with the keys blanked out so a
        // keys-only change does not also report `dashboard`).
        let mut old_dash = old.dashboard.clone();
        old_dash.api_keys.clear();
        let mut new_dash = new_cfg.dashboard.clone();
        new_dash.api_keys.clear();
        if old_dash != new_dash {
            changed.push("dashboard".into());
            requires_restart.push("dashboard".into());
        }
        if old.transport != new_cfg.transport {
            changed.push("transport".into());
            requires_restart.push("transport".into());
        }
        if old.limits != new_cfg.limits {
            changed.push("limits".into());
            requires_restart.push("limits".into());
        }
        // #70: the log file sink is installed once at startup from
        // the frozen config; a reload cannot move or resize it.
        if old.log != new_cfg.log {
            changed.push("log".into());
            requires_restart.push("log".into());
        }
        if old.proxy_addr != new_cfg.proxy_addr {
            changed.push("proxyAddr".into());
            requires_restart.push("proxyAddr".into());
        }
        if old.udp_packet_size != new_cfg.udp_packet_size {
            changed.push("udpPacketSize".into());
            requires_restart.push("udpPacketSize".into());
        }
        if old.single_client_per_user != new_cfg.single_client_per_user {
            changed.push("singleClientPerUser".into());
            requires_restart.push("singleClientPerUser".into());
        }
        if old.ctrl_heartbeat_interval_secs != new_cfg.ctrl_heartbeat_interval_secs {
            changed.push("ctrlHeartbeatIntervalSecs".into());
            requires_restart.push("ctrlHeartbeatIntervalSecs".into());
        }
        if old.ctrl_heartbeat_timeout_secs != new_cfg.ctrl_heartbeat_timeout_secs {
            changed.push("ctrlHeartbeatTimeoutSecs".into());
            requires_restart.push("ctrlHeartbeatTimeoutSecs".into());
        }
        if old.udp_work_read_secs != new_cfg.udp_work_read_secs {
            changed.push("udpWorkReadSecs".into());
            requires_restart.push("udpWorkReadSecs".into());
        }
        if old.work_conn_timeout_secs != new_cfg.work_conn_timeout_secs {
            changed.push("workConnTimeoutSecs".into());
            requires_restart.push("workConnTimeoutSecs".into());
        }
        drop(old);

        *self.access.write().await = Arc::new(new_policy);
        // #3, slice 2: swap the API-key store with the same reload, so a
        // key added to or removed from the file takes effect immediately.
        // Validation already ran in `prepare_config`, so a bad key fails
        // the whole reload before either store is touched.
        let new_keys = Arc::new(ApiKeyStore::from_config(&new_cfg.dashboard.api_keys));
        if self.api_key_store().await.fingerprint() != new_keys.fingerprint() {
            changed.push("apiKeys".into());
            applied.push("apiKeys".into());
        }
        *self.api_keys.write().await = new_keys;
        // #2: the baseline moves only on success, so two reloads in a
        // row compare against the last applied config, not the startup
        // one — and a failed reload leaves it (and the live policy)
        // untouched.
        *self.last_applied.write().await = new_cfg.clone();
        tracing::info!(changed = ?changed, "access policy reloaded");
        Ok(ReloadReport {
            changed,
            applied,
            requires_restart,
        })
    }

    /// Offline client records are capped and expire (#11): at most
    /// `MAX_TRACKED_CLIENTS` records, each kept for `OFFLINE_TTL`.
    /// Expired and oldest records are dropped on insert; there is no
    /// background cleanup task.
    pub(crate) async fn record_offline(&self, record: OfflineClientRecord) {
        let mut offline = self.offline_clients.lock().await;
        let now = SystemTime::now();
        offline.retain(|_, r| {
            now.duration_since(r.disconnected_at)
                .unwrap_or(Duration::ZERO)
                < OFFLINE_TTL
        });
        if offline.len() >= MAX_TRACKED_CLIENTS {
            if let Some(oldest) = offline
                .iter()
                .min_by_key(|(_, r)| r.disconnected_at)
                .map(|(k, _)| k.clone())
            {
                offline.remove(&oldest);
            }
        }
        offline.insert(record.session_id.clone(), record);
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
        if self.controls.lock().await.contains_key(session_id) {
            return true;
        }
        self.offline_clients.lock().await.contains_key(session_id)
    }

    pub async fn kick_client(&self, session_id: &str) -> Result<()> {
        let control = {
            let mut map = self.controls.lock().await;
            map.remove(session_id)
        };
        match control {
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
        let controls: Vec<Arc<Control>> = {
            let map = self.controls.lock().await;
            map.values().cloned().collect()
        };
        for ctrl in controls {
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
        self.controls.lock().await.get(session_id).cloned()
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
        let offline = svc.offline_clients.lock().await;
        assert_eq!(offline.len(), MAX_TRACKED_CLIENTS);
        assert!(
            !offline.contains_key("stale"),
            "expired record must be gone"
        );
        assert!(
            !offline.contains_key("s0000"),
            "oldest record must be dropped at the cap"
        );
        assert!(offline.contains_key(&format!("s{MAX_TRACKED_CLIENTS:04}")));
    }
}
