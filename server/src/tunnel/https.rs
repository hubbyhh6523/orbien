use super::gw::{build_domains, normalize_host, GatewayConnLimits};
use crate::access::{prepare_ingress, AccessPolicy};
use crate::control::Control;
use crate::metrics::{self, MemMetrics};
use anyhow::{anyhow, Result};
use orbien_core::config::LimitsConfig;
use orbien_core::limit::{maybe_limit, BandwidthLimiter};
use orbien_core::msg::NewTunnel;
use orbien_core::tls::{normalize_sni_name, peek_client_hello_sni, PrefixedStream, SniError};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, RwLock};

#[derive(Clone)]
pub struct HttpsRoute {
    pub tunnel_name: String,
    /// Session that owns this route; see `HttpRoute::owner_session_id` (#11).
    pub owner_session_id: String,
    pub control: Weak<Control>,
    /// Registration generation, stamped by `HttpsGw::register_all` (#11).
    pub generation: u64,
    pub limiter: Option<Arc<BandwidthLimiter>>,
    /// Effective per-route concurrent-connection cap (#5 slice 2):
    /// min(client `maxConnections`, per-token cap, gateway operator
    /// cap). 0 = fall back to the gateway default at acquire time.
    pub max_connections: usize,
}

pub struct HttpsGw {
    routes: Mutex<HashMap<String, HttpsRoute>>,
    next_generation: AtomicU64,
    pub listen_port: u16,
    hello_timeout: Option<Duration>,
    conn_limits: Arc<GatewayConnLimits>,
}

impl HttpsGw {
    pub fn new(listen_port: u16) -> Self {
        Self {
            routes: Mutex::new(HashMap::new()),
            next_generation: AtomicU64::new(1),
            listen_port,
            hello_timeout: None,
            conn_limits: Arc::new(GatewayConnLimits::new(0, 0)),
        }
    }

    /// Apply the operator's gateway limits (#9). Called once at
    /// startup from `Service`; a config reload does not re-apply them.
    pub fn configure(&mut self, limits: &LimitsConfig) {
        self.hello_timeout = limits.https_client_hello_timeout();
        self.conn_limits = Arc::new(GatewayConnLimits::new(
            limits.https_gw_max_conns_per_ip,
            limits.https_gw_max_conns_per_route,
        ));
    }

    pub fn hello_timeout(&self) -> Option<Duration> {
        self.hello_timeout
    }

    pub fn try_acquire_source(&self, ip: std::net::IpAddr) -> Option<super::gw::ConnSlot> {
        self.conn_limits.try_acquire_source(ip)
    }

    pub fn try_acquire_route(
        &self,
        session_id: &str,
        tunnel_name: &str,
        route_max_conns: usize,
    ) -> Option<super::gw::ConnSlot> {
        self.conn_limits
            .try_acquire_route(session_id, tunnel_name, route_max_conns)
    }

    /// Test hook: read one ClientHello with a short deadline instead
    /// of the configured one.
    #[cfg(test)]
    pub fn set_hello_timeout(&mut self, timeout: Option<Duration>) {
        self.hello_timeout = timeout;
    }

    /// Test hook: small caps so a test can trip them with few sockets.
    #[cfg(test)]
    pub fn set_conn_limits(&mut self, max_per_source: usize, max_per_route: usize) {
        self.conn_limits = Arc::new(GatewayConnLimits::new(max_per_source, max_per_route));
    }

    /// Validate every (domain, route) pair first, then add all of them
    /// under one lock; any conflict adds nothing. Returns the generation
    /// stamped on the new routes (#11). A domain is owned by the first
    /// live session that registers it; a route whose owner is gone is
    /// evicted and does not block.
    pub async fn register_all(
        &self,
        session_id: &str,
        routes: Vec<(String, HttpsRoute)>,
    ) -> Result<u64> {
        let mut pending: Vec<(String, HttpsRoute)> = Vec::with_capacity(routes.len());
        for (domain, route) in routes {
            let key = normalize_host(&domain);
            if key.is_empty() {
                return Err(anyhow!("empty https domain"));
            }
            // #9: a registered domain must be a name a ClientHello SNI
            // can ever match — over-long or invalid names can never be
            // routed to, so refuse them here instead of registering a
            // dead route.
            if normalize_sni_name(&key).is_none() {
                return Err(anyhow!("invalid https domain: {key}"));
            }
            pending.push((key, route));
        }
        if pending.is_empty() {
            return Err(anyhow!("no https routes to register"));
        }
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst);
        let mut map = self.routes.lock().await;
        for (key, route) in &pending {
            if let Some(existing) = map.get(key) {
                if existing.control.upgrade().is_none() {
                    continue;
                }
                if existing.owner_session_id != session_id {
                    return Err(anyhow!("https domain {key} is owned by another session"));
                }
                if existing.tunnel_name != route.tunnel_name {
                    return Err(anyhow!("router config conflict: domain={key} (https)"));
                }
            }
        }
        for (key, mut route) in pending {
            route.generation = generation;
            map.insert(key.clone(), route);
            tracing::info!(domain = %key, "https route registered");
        }
        Ok(generation)
    }

    /// Remove only the routes of one registration generation of one
    /// session's tunnel (#11).
    pub async fn unregister_tunnel(&self, session_id: &str, tunnel_name: &str, generation: u64) {
        let mut map = self.routes.lock().await;
        map.retain(|_, r| {
            !(r.owner_session_id == session_id
                && r.tunnel_name == tunnel_name
                && r.generation == generation)
        });
    }

    pub async fn lookup(&self, sni: &str) -> Option<HttpsRoute> {
        let key = normalize_host(sni);
        let map = self.routes.lock().await;
        map.get(&key).cloned()
    }
}

pub struct HttpsTunnel {
    pub name: String,
    pub domains: Vec<String>,
    session_id: String,
    generation: u64,
    gw: Arc<HttpsGw>,
    closed: AtomicBool,
}

impl HttpsTunnel {
    pub async fn register(
        np: &NewTunnel,
        control: Arc<Control>,
        gw: Arc<HttpsGw>,
        sub_domain_host: &str,
        limiter: Option<Arc<BandwidthLimiter>>,
        // #5 slice 2: effective per-route concurrent-connection cap
        // (min of client `maxConnections`, per-token cap, gateway
        // operator cap); 0 = fall back to the gateway default.
        max_connections: usize,
    ) -> Result<Self> {
        let domains = build_domains(&np.domains, sub_domain_host)?;
        let name = np.tunnel_name.clone();
        // #11: enforce the session token's allowed_domains on the final
        // expanded names, before any route is created.
        control
            .access_policy()
            .await
            .authorize_domains(control.token_id(), &domains, sub_domain_host)?;

        // #11: register all routes atomically; a conflict adds nothing
        // and the previous tunnel of the same name stays in place.
        let generation = gw
            .register_all(
                &control.session_id,
                domains
                    .iter()
                    .map(|domain| {
                        (
                            domain.clone(),
                            HttpsRoute {
                                tunnel_name: name.clone(),
                                owner_session_id: control.session_id.clone(),
                                control: Arc::downgrade(&control),
                                generation: 0,
                                limiter: limiter.clone(),
                                max_connections,
                            },
                        )
                    })
                    .collect(),
            )
            .await?;

        tracing::info!(
            tunnel = %name,
            domains = ?domains,
            "https tunnel registered (SNI passthrough)"
        );

        Ok(Self {
            name,
            domains,
            session_id: control.session_id.clone(),
            generation,
            gw,
            closed: AtomicBool::new(false),
        })
    }

    pub async fn close(&self) {
        if self
            .closed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.gw
                .unregister_tunnel(&self.session_id, &self.name, self.generation)
                .await;
        }
    }
}

pub async fn run_https_gw_listener(
    bind_addr: String,
    port: u16,
    gw: Arc<HttpsGw>,
    access: Arc<RwLock<Arc<AccessPolicy>>>,
    shutdown: Arc<Notify>,
    metrics: Arc<MemMetrics>,
) -> Result<()> {
    let addr = format!("{bind_addr}:{port}");
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!(%addr, "https gateway listener ready (SNI mux, no TLS terminate)");

    // #13: an accept error backs off and retries; it no longer ends
    // the listener (and, via Service::run, the whole server).
    let mut backoff = crate::accept::AcceptBackoff::new();
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        backoff.reset();
                        orbien_core::net::enable_nodelay(&stream);
                        let gw = Arc::clone(&gw);
                        let metrics = Arc::clone(&metrics);
                        // Snapshot current policy; hot-reload swaps this on the next connection.
                        let access = Arc::clone(&*access.read().await);
                        tokio::spawn(async move {
                            if let Err(e) =
                                handle_https_ingress(gw, stream, peer, access, metrics).await
                            {
                                tracing::debug!(%peer, error = %e, "https ingress ended");
                            }
                        });
                    }
                    Err(e) => {
                        backoff.on_error(&e.into()).await;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Why one HTTPS gateway connection was closed without reaching a
/// backend (#9). Every failure maps to exactly one of these fixed
/// reasons: the client always sees the same closed connection, and
/// only the server log and the counter tell them apart. Host names
/// never appear in a log line or a metric label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpsFailReason {
    /// No route registered for the (normalized) SNI.
    NoMatch,
    /// The ClientHello carries no SNI extension.
    NoSni,
    /// The ClientHello is missing, malformed, or unreadable — or the
    /// read timed out.
    InvalidHello,
    /// The tunnel is gone, unhealthy, or its backend is unreachable.
    TunnelUnavailable,
    /// A gateway concurrency cap was reached.
    ConnCap,
}

impl HttpsFailReason {
    fn as_str(&self) -> &'static str {
        match self {
            HttpsFailReason::NoMatch => "https_no_match",
            HttpsFailReason::NoSni => "https_no_sni",
            HttpsFailReason::InvalidHello => "https_invalid_hello",
            HttpsFailReason::TunnelUnavailable => "https_tunnel_unavailable",
            HttpsFailReason::ConnCap => "https_conn_cap",
        }
    }
}

/// Count one uniform gateway failure and log it with its reason.
/// The log line carries the peer address and the fixed reason only —
/// never the SNI, which is attacker-controlled input.
fn reject(metrics: &MemMetrics, peer: std::net::SocketAddr, reason: HttpsFailReason) {
    metrics.inc_limit_reject(reason.as_str());
    tracing::debug!(%peer, reason = reason.as_str(), "https ingress rejected");
}

async fn handle_https_ingress(
    gw: Arc<HttpsGw>,
    stream: TcpStream,
    peer: std::net::SocketAddr,
    access: Arc<AccessPolicy>,
    metrics: Arc<MemMetrics>,
) -> Result<()> {
    let mut ingress = prepare_ingress(stream, peer, &access).await?;
    // #9: one visitor cannot exhaust the listener. The slot is held
    // for the whole exchange and released when this function returns.
    let Some(_src_slot) = gw.try_acquire_source(ingress.source.ip()) else {
        reject(&metrics, ingress.peer, HttpsFailReason::ConnCap);
        return Ok(());
    };
    // #9: the ClientHello read has a total deadline (default 10 s);
    // a slow or silent peer is cut off instead of holding a task
    // indefinitely. A peer that went away mid-hello just closes.
    let (sni, prefix) = match peek_client_hello_sni(&mut ingress.stream, gw.hello_timeout()).await {
        Ok(v) => v,
        Err(SniError::Closed) => return Ok(()),
        Err(SniError::MissingSni) => {
            reject(&metrics, ingress.peer, HttpsFailReason::NoSni);
            return Ok(());
        }
        Err(SniError::InvalidHello) => {
            reject(&metrics, ingress.peer, HttpsFailReason::InvalidHello);
            return Ok(());
        }
    };
    let Some(route) = gw.lookup(&sni).await else {
        reject(&metrics, ingress.peer, HttpsFailReason::NoMatch);
        return Ok(());
    };

    let Some(control) = route.control.upgrade() else {
        reject(&metrics, ingress.peer, HttpsFailReason::TunnelUnavailable);
        return Ok(());
    };

    // #4: an unhealthy backend is refused before a data connection is
    // opened. The SNI gateway cannot return an HTTP status, so the
    // connection is simply closed (FIN on drop, not RST). Only a
    // *reported* unhealthy blocks; `unknown` passes through unchanged.
    if control
        .health_state(&route.tunnel_name)
        .await
        .is_unhealthy()
    {
        reject(&metrics, ingress.peer, HttpsFailReason::TunnelUnavailable);
        return Ok(());
    }

    // #9: the per-route slot is taken after the health gate, so an
    // unhealthy tunnel does not consume one.
    let Some(_route_slot) = gw.try_acquire_route(
        &route.owner_session_id,
        &route.tunnel_name,
        route.max_connections,
    ) else {
        reject(&metrics, ingress.peer, HttpsFailReason::ConnCap);
        return Ok(());
    };

    let data = match control.get_data_conn(&route.tunnel_name).await {
        Ok(data) => data,
        Err(e) => {
            tracing::debug!(
                tunnel = %route.tunnel_name,
                peer = %ingress.peer,
                error = %e,
                "https backend unreachable"
            );
            reject(&metrics, ingress.peer, HttpsFailReason::TunnelUnavailable);
            return Ok(());
        }
    };
    let data = match control
        .start_data_conn(
            data,
            &route.tunnel_name,
            ingress.source.ip().to_string(),
            ingress.source.port(),
            ingress
                .local
                .map(|a| a.ip().to_string())
                .unwrap_or_default(),
            ingress.local.map(|a| a.port()).unwrap_or(0),
            false,
        )
        .await
    {
        Ok(data) => data,
        Err(e) => {
            tracing::debug!(
                tunnel = %route.tunnel_name,
                peer = %ingress.peer,
                error = %e,
                "https backend unreachable"
            );
            reject(&metrics, ingress.peer, HttpsFailReason::TunnelUnavailable);
            return Ok(());
        }
    };

    let data = maybe_limit(data, route.limiter.clone());
    let user = PrefixedStream::new(prefix, ingress.stream);

    tracing::debug!(
        tunnel = %route.tunnel_name,
        %sni,
        peer = %ingress.peer,
        source = %ingress.source,
        "https joining ingress <-> data (passthrough)"
    );
    let idle_timeout = control.idle_timeout();
    // #5 slice 2: count this connection against the session token;
    // the guard decrements when the join ends.
    let _token_guard = control.metrics.track_token_connection(control.token_id());
    let _ = metrics::join_and_record_idle(
        &control.metrics,
        &route.tunnel_name,
        "https",
        Some(ingress.source),
        user,
        data,
        idle_timeout,
    )
    .await;
    Ok(())
}
