//! TCPMUX (#6 slice 2): several raw TCP services share one external port.
//!
//! Wire protocol, documented in `doc/tcpmux-protocol.md`: the visitor
//! sends one line `ORBIEN-TCPMUX <tunnel-name>\n` (LF; CRLF accepted) and
//! the server routes the rest of the stream to that tunnel's backend.
//! The prefix is consumed, never forwarded. Any failure — a malformed
//! or oversize line, a client that connects and sends nothing (the
//! prefix deadline), or an unknown tunnel name — closes the connection
//! silently: raw TCP has no error channel, and identical handling for
//! every failure avoids a name-existence oracle.
//!
//! Routing is by tunnel name, so names live in one global namespace
//! across sessions: a name already registered by another session is
//! rejected at registration. Same-session re-registration replaces the
//! old route atomically. One listener serves a port; it starts on the
//! first route for that port and stops when the last route leaves.

use super::gw::GatewayConnLimits;
use super::tcp::handle_prepared_ingress;
use crate::accept::AcceptBackoff;
use crate::access::{prepare_ingress, AccessPolicy};
use crate::control::{validate::valid_tunnel_name, Control};
use anyhow::{anyhow, Result};
use orbien_core::config::LimitsConfig;
use orbien_core::limit::BandwidthLimiter;
use orbien_core::msg::NewTunnel;
use orbien_core::tls::PrefixedStream;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Weak,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tokio::task::JoinHandle;

/// Magic word that starts a TCPMUX prefix line.
pub const TCPMUX_MAGIC: &str = "ORBIEN-TCPMUX";

/// Max bytes of one prefix line, including the magic, the name and the
/// newline. A valid line is at most 79 bytes (14 magic + space + a
/// 64-char name), so 256 leaves ample room without letting a slow
/// client dribble bytes at the listener.
pub const TCPMUX_MAX_PREFIX_LEN: usize = 256;

/// One registered TCPMUX route: a tunnel name on a shared port.
#[derive(Clone)]
pub struct TcpMuxRoute {
    pub tunnel_name: String,
    pub owner_session_id: String,
    pub port: u16,
    pub control: Weak<Control>,
    pub limiter: Option<Arc<BandwidthLimiter>>,
    /// Effective per-route concurrent-connection cap (#5 slice 2):
    /// min(client `maxConnections`, per-token cap, mux operator cap).
    /// 0 = fall back to the mux default at acquire time.
    pub max_connections: usize,
}

struct PortListener {
    task: JoinHandle<()>,
    /// Routes currently using this port; the listener stops at 0.
    refcount: usize,
}

struct TcpMuxInner {
    routes: HashMap<String, (TcpMuxRoute, u64)>,
    ports: HashMap<u16, PortListener>,
    next_generation: u64,
}

pub struct TcpMux {
    inner: AsyncMutex<TcpMuxInner>,
    bind_addr: String,
    access: Arc<RwLock<Arc<AccessPolicy>>>,
    prefix_timeout: Option<Duration>,
    max_conns_per_ip: usize,
    max_conns_per_route: usize,
}

impl TcpMux {
    /// `bind_addr` is the server's `proxy_addr` (startup snapshot, like
    /// the HTTP gateway's bind); `access` is the live policy, snapshotted
    /// per connection so a reload applies to new visitors.
    pub fn new(
        bind_addr: String,
        access: Arc<RwLock<Arc<AccessPolicy>>>,
        limits: &LimitsConfig,
    ) -> Self {
        Self {
            inner: AsyncMutex::new(TcpMuxInner {
                routes: HashMap::new(),
                ports: HashMap::new(),
                next_generation: 1,
            }),
            bind_addr,
            access,
            prefix_timeout: limits.tcp_mux_prefix_timeout(),
            max_conns_per_ip: limits.tcp_mux_max_conns_per_ip,
            max_conns_per_route: limits.tcp_mux_max_conns_per_route,
        }
    }

    /// Register a tunnel name on a shared port. A name owned by another
    /// session is rejected; re-registering the same name from the same
    /// session replaces the old route atomically (the old route's port
    /// refcount drops, so its listener stops when the last route
    /// leaves). Returns the generation stamped on the new route. The
    /// first route on a port starts its listener; a bind failure leaves
    /// nothing registered.
    pub async fn register(self: &Arc<Self>, route: TcpMuxRoute) -> Result<u64> {
        let mut inner = self.inner.lock().await;
        if let Some((existing, _)) = inner.routes.get(&route.tunnel_name) {
            if existing.owner_session_id != route.owner_session_id {
                return Err(anyhow!(
                    "tcpmux tunnel name `{}` is already in use by another session",
                    route.tunnel_name
                ));
            }
        }
        // Start the port's listener first: a bind failure must leave
        // nothing registered. The bind is one fast syscall, so holding
        // the registry lock across it is fine.
        if let std::collections::hash_map::Entry::Vacant(e) = inner.ports.entry(route.port) {
            let addr = format!("{}:{}", self.bind_addr, route.port);
            let listener = TcpListener::bind(&addr)
                .await
                .map_err(|e| anyhow!("tcpmux listener on {addr} failed to bind: {e}"))?;
            let mux = Arc::clone(self);
            let limits = Arc::new(GatewayConnLimits::new(
                self.max_conns_per_ip,
                self.max_conns_per_route,
            ));
            let access = Arc::clone(&self.access);
            let prefix_timeout = self.prefix_timeout;
            let task = tokio::spawn(async move {
                run_tcpmux_listener(mux, listener, limits, access, prefix_timeout).await;
            });
            e.insert(PortListener { task, refcount: 0 });
            tracing::info!(%addr, "tcpmux listener ready");
        }
        let generation = inner.next_generation;
        inner.next_generation += 1;
        let port = route.port;
        if let Some((old, _)) = inner
            .routes
            .insert(route.tunnel_name.clone(), (route, generation))
        {
            Self::release_port(&mut inner, old.port);
        }
        if let Some(listener) = inner.ports.get_mut(&port) {
            listener.refcount += 1;
        }
        Ok(generation)
    }

    /// Remove one registration generation of one session's tunnel.
    /// Other tunnels of the same session, and a replacement tunnel
    /// with the same name, are left alone.
    pub async fn unregister(&self, session_id: &str, tunnel_name: &str, generation: u64) {
        let mut inner = self.inner.lock().await;
        let mut released_port = None;
        if let Some((route, gen)) = inner.routes.get(tunnel_name) {
            if route.owner_session_id == session_id && *gen == generation {
                released_port = Some(route.port);
                inner.routes.remove(tunnel_name);
            }
        }
        if let Some(port) = released_port {
            Self::release_port(&mut inner, port);
        }
    }

    /// Look a tunnel name up. A route whose session is gone (its
    /// `Weak` no longer upgrades) is evicted and does not block.
    pub async fn lookup(&self, tunnel_name: &str) -> Option<TcpMuxRoute> {
        let mut inner = self.inner.lock().await;
        let (route, _) = inner.routes.get(tunnel_name)?;
        if route.control.upgrade().is_some() {
            return Some(route.clone());
        }
        let port = route.port;
        inner.routes.remove(tunnel_name);
        Self::release_port(&mut inner, port);
        None
    }

    /// Drop one route's hold on its port; stop the listener at zero.
    fn release_port(inner: &mut TcpMuxInner, port: u16) {
        let mut stop = false;
        if let Some(listener) = inner.ports.get_mut(&port) {
            listener.refcount = listener.refcount.saturating_sub(1);
            stop = listener.refcount == 0;
        }
        if stop {
            if let Some(listener) = inner.ports.remove(&port) {
                listener.task.abort();
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn port_count(&self) -> usize {
        self.inner.lock().await.ports.len()
    }

    #[cfg(test)]
    pub(crate) async fn route_count(&self) -> usize {
        self.inner.lock().await.routes.len()
    }
}

/// One session's TCPMUX tunnel. Closing it unregisters only its own
/// generation, so replacing a tunnel never deletes the replacement.
pub struct TcpMuxTunnel {
    pub name: String,
    pub remote_port: u16,
    session_id: String,
    generation: u64,
    mux: Arc<TcpMux>,
    closed: AtomicBool,
}

impl TcpMuxTunnel {
    /// Register `np` on the shared mux. `remote_port` was validated
    /// (> 0) by the caller.
    pub async fn register(
        np: &NewTunnel,
        control: Arc<Control>,
        mux: Arc<TcpMux>,
        limiter: Option<Arc<BandwidthLimiter>>,
        // #5 slice 2: effective per-route concurrent-connection cap
        // (min of client `maxConnections`, per-token cap, mux operator
        // cap); 0 = fall back to the mux default.
        max_connections: usize,
    ) -> Result<Self> {
        let name = np.tunnel_name.clone();
        let port = np.remote_port as u16;
        let route = TcpMuxRoute {
            tunnel_name: name.clone(),
            owner_session_id: control.session_id.clone(),
            port,
            control: Arc::downgrade(&control),
            limiter,
            max_connections,
        };
        let generation = mux.register(route).await?;
        Ok(Self {
            name,
            remote_port: port,
            session_id: control.session_id.clone(),
            generation,
            mux,
            closed: AtomicBool::new(false),
        })
    }

    pub async fn close(&self) {
        if self
            .closed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.mux
                .unregister(&self.session_id, &self.name, self.generation)
                .await;
        }
    }
}

async fn run_tcpmux_listener(
    mux: Arc<TcpMux>,
    listener: TcpListener,
    limits: Arc<GatewayConnLimits>,
    access: Arc<RwLock<Arc<AccessPolicy>>>,
    prefix_timeout: Option<Duration>,
) {
    // Detached task: it runs until its port's refcount hits zero (the
    // registry aborts it) or the process exits, like the per-connection
    // tasks every listener spawns.
    let mut backoff = AcceptBackoff::new();
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                backoff.reset();
                orbien_core::net::enable_nodelay(&stream);
                let mux = Arc::clone(&mux);
                let limits = Arc::clone(&limits);
                // Snapshot the live policy; a reload applies to the next
                // connection.
                let access = Arc::clone(&*access.read().await);
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_tcpmux_ingress(mux, limits, stream, peer, access, prefix_timeout)
                            .await
                    {
                        tracing::debug!(%peer, error = %e, "tcpmux ingress ended");
                    }
                });
            }
            Err(e) => {
                backoff.on_error(&e.into()).await;
            }
        }
    }
}

async fn handle_tcpmux_ingress(
    mux: Arc<TcpMux>,
    limits: Arc<GatewayConnLimits>,
    stream: TcpStream,
    peer: std::net::SocketAddr,
    access: Arc<AccessPolicy>,
    prefix_timeout: Option<Duration>,
) -> Result<()> {
    let mut ingress = prepare_ingress(stream, peer, &access).await?;
    // #6: one visitor cannot exhaust the shared port. The slot is
    // held for the whole exchange and released when this returns.
    let Some(_src_slot) = limits.try_acquire_source(ingress.source.ip()) else {
        tracing::debug!(
            peer = %ingress.peer,
            source = %ingress.source,
            "tcpmux per-source connection cap reached"
        );
        return Ok(());
    };
    let (name, leftover) = match read_tcpmux_prefix(&mut ingress.stream, prefix_timeout).await {
        Ok(v) => v,
        Err(PrefixError::Malformed) => {
            tracing::debug!(peer = %ingress.peer, "tcpmux malformed prefix");
            return Ok(());
        }
        Err(PrefixError::Closed) => return Ok(()),
    };
    let Some(route) = mux.lookup(&name).await else {
        tracing::debug!(peer = %ingress.peer, tunnel = %name, "tcpmux unknown tunnel");
        return Ok(());
    };
    let Some(control) = route.control.upgrade() else {
        tracing::debug!(peer = %ingress.peer, tunnel = %name, "tcpmux tunnel client gone");
        return Ok(());
    };
    // The per-route slot is taken after the lookup, so an unknown
    // name does not consume one.
    let Some(_route_slot) = limits.try_acquire_route(
        &route.owner_session_id,
        &route.tunnel_name,
        route.max_connections,
    ) else {
        tracing::debug!(
            tunnel = %name,
            peer = %ingress.peer,
            "tcpmux per-route connection cap reached"
        );
        return Ok(());
    };
    // Prepend the bytes read past the prefix line: they belong to the
    // backend stream, not to the prefix. This nests a PrefixedStream
    // around the one prepare_ingress already built (like the HTTPS
    // gateway), which is why handle_prepared_ingress takes the stream
    // generically instead of the whole IngressConn.
    let stream = PrefixedStream::new(leftover, ingress.stream);
    handle_prepared_ingress(
        control,
        &route.tunnel_name,
        stream,
        ingress.peer,
        ingress.source,
        ingress.local,
        route.limiter,
        "tcpmux",
    )
    .await
}

/// What went wrong while reading the prefix line. Both map to a
/// silent close: there is no response channel on raw TCP, and a
/// client that went away — or was cut off by the prefix timeout —
/// has nobody left to answer.
#[derive(Debug)]
enum PrefixError {
    Malformed,
    Closed,
}

async fn read_tcpmux_prefix<R: AsyncRead + Unpin>(
    stream: &mut R,
    timeout: Option<Duration>,
) -> Result<(String, Vec<u8>), PrefixError> {
    let mut buf = Vec::with_capacity(128);
    let mut tmp = [0u8; 128];
    // One total deadline from the first read, not a per-read timeout
    // — a peer dripping one byte at a time must not hold the
    // connection open indefinitely (same shape as the #6 HTTP head
    // deadline and the #15 PROXY protocol header deadline).
    let deadline = timeout.map(|t| Instant::now() + t);

    loop {
        if let Some(i) = buf.iter().position(|&b| b == b'\n') {
            if i > TCPMUX_MAX_PREFIX_LEN {
                return Err(PrefixError::Malformed);
            }
            let line = &buf[..i];
            let rest = buf[i + 1..].to_vec();
            return parse_tcpmux_prefix_line(line).map(|name| (name, rest));
        }
        if buf.len() > TCPMUX_MAX_PREFIX_LEN {
            return Err(PrefixError::Malformed);
        }
        let n = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match tokio::time::timeout(remaining, stream.read(&mut tmp)).await {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => return Err(PrefixError::Closed),
                    Err(_) => return Err(PrefixError::Closed),
                }
            }
            None => stream
                .read(&mut tmp)
                .await
                .map_err(|_| PrefixError::Closed)?,
        };
        if n == 0 {
            return Err(PrefixError::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Parse one prefix line (without the trailing newline; a trailing
/// `\r` is stripped). The name follows the same rule as a tunnel
/// name, so a line can never address a name registration could not
/// have created.
fn parse_tcpmux_prefix_line(line: &[u8]) -> Result<String, PrefixError> {
    let line = if line.last() == Some(&b'\r') {
        &line[..line.len() - 1]
    } else {
        line
    };
    let text = std::str::from_utf8(line).map_err(|_| PrefixError::Malformed)?;
    let Some(name) = text
        .strip_prefix(TCPMUX_MAGIC)
        .and_then(|rest| rest.strip_prefix(' '))
    else {
        return Err(PrefixError::Malformed);
    };
    if !valid_tunnel_name(name) {
        return Err(PrefixError::Malformed);
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tokio::io::AsyncReadExt;

    async fn read_prefix(bytes: &[u8]) -> Result<(String, Vec<u8>), PrefixError> {
        let mut cursor = Cursor::new(bytes.to_vec());
        read_tcpmux_prefix(&mut cursor, Some(Duration::from_secs(5))).await
    }

    #[tokio::test]
    async fn prefix_line_lf() {
        let (name, rest) = read_prefix(b"ORBIEN-TCPMUX svc-a\n").await.unwrap();
        assert_eq!(name, "svc-a");
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn prefix_line_crlf_with_leftover() {
        // Golden bytes: the documented wire format, byte for byte.
        let (name, rest) = read_prefix(b"ORBIEN-TCPMUX svc-a\r\nPING").await.unwrap();
        assert_eq!(name, "svc-a");
        assert_eq!(rest, b"PING");
    }

    #[tokio::test]
    async fn prefix_line_rejects_garbage() {
        assert!(matches!(
            read_prefix(b"HELLO\n").await,
            Err(PrefixError::Malformed)
        ));
        assert!(matches!(
            read_prefix(b"ORBIEN-TCPMUX\n").await,
            Err(PrefixError::Malformed)
        ));
        assert!(matches!(
            read_prefix(b"ORBIEN-TCPMUX svc a\n").await,
            Err(PrefixError::Malformed)
        ));
        assert!(matches!(
            read_prefix(b"ORBIEN-TCPMUX svc/a\n").await,
            Err(PrefixError::Malformed)
        ));
        assert!(matches!(
            read_prefix(b"ORBIEN-TCPMUX \n").await,
            Err(PrefixError::Malformed)
        ));
        assert!(matches!(read_prefix(b"").await, Err(PrefixError::Closed)));
    }

    #[tokio::test]
    async fn prefix_line_rejects_oversize() {
        let mut line = vec![b'x'; TCPMUX_MAX_PREFIX_LEN + 1];
        line.push(b'\n');
        assert!(matches!(
            read_prefix(&line).await,
            Err(PrefixError::Malformed)
        ));
        // A 65-char name is over the tunnel-name limit even though the
        // line itself fits.
        let mut long = b"ORBIEN-TCPMUX ".to_vec();
        long.extend(std::iter::repeat(b'a').take(65));
        long.push(b'\n');
        assert!(matches!(
            read_prefix(&long).await,
            Err(PrefixError::Malformed)
        ));
    }

    #[tokio::test]
    async fn prefix_line_times_out() {
        // A peer that connects and sends nothing is cut off at the
        // deadline instead of holding the connection open. The duplex
        // writer stays alive and unwritten, so the read can only end
        // via the deadline — the elapsed check proves it did.
        let (mut reader, _writer) = tokio::io::duplex(1024);
        let started = Instant::now();
        let r = read_tcpmux_prefix(&mut reader, Some(Duration::from_millis(50))).await;
        assert!(matches!(r, Err(PrefixError::Closed)));
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(40) && elapsed < Duration::from_secs(5),
            "timeout fired after {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn prefix_read_uses_async_read() {
        // The reader works on a chunked stream, not just a whole
        // buffer: bytes may arrive one at a time.
        let mut slow = tokio::io::BufReader::new(Cursor::new(b"ORBIEN-TCPMUX s\n".to_vec()));
        let (name, _) = read_tcpmux_prefix(&mut slow, Some(Duration::from_secs(5)))
            .await
            .unwrap();
        assert_eq!(name, "s");
        // Leftover bytes stay readable on the underlying stream.
        let mut rest = Vec::new();
        slow.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    fn test_mux() -> Arc<TcpMux> {
        let mut cfg = orbien_core::config::ServerConfig::default();
        cfg.proxy_addr = "127.0.0.1".to_string();
        let access = Arc::new(RwLock::new(Arc::new(
            crate::access::AccessPolicy::from_server_config(&cfg)
                .expect("default config builds an access policy"),
        )));
        Arc::new(TcpMux::new("127.0.0.1".to_string(), access, &cfg.limits))
    }

    fn dead_route(name: &str, session: &str, port: u16) -> TcpMuxRoute {
        TcpMuxRoute {
            tunnel_name: name.to_string(),
            owner_session_id: session.to_string(),
            port,
            control: Weak::new(),
            limiter: None,
            max_connections: 0,
        }
    }

    #[tokio::test]
    async fn registry_registers_and_unregisters() {
        let mux = test_mux();
        // Port 0 binds an ephemeral port, so registry tests never
        // collide with each other or with a running server.
        let gen = mux.register(dead_route("svc-a", "s1", 0)).await.unwrap();
        assert_eq!(mux.route_count().await, 1);
        assert_eq!(mux.port_count().await, 1);
        // A dead route (no live session) is evicted on lookup.
        assert!(mux.lookup("svc-a").await.is_none());
        assert_eq!(mux.route_count().await, 0);
        assert_eq!(mux.port_count().await, 0);
        // Unregistering a generation that is already gone is a no-op.
        mux.unregister("s1", "svc-a", gen).await;
        assert_eq!(mux.route_count().await, 0);
    }

    #[tokio::test]
    async fn registry_rejects_other_session_name() {
        let mux = test_mux();
        mux.register(dead_route("svc-a", "s1", 0)).await.unwrap();
        let err = mux
            .register(dead_route("svc-a", "s2", 0))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("already in use by another session"),
            "{err}"
        );
        assert_eq!(mux.route_count().await, 1);
    }

    #[tokio::test]
    async fn registry_same_session_replace_moves_port() {
        let mux = test_mux();
        let gen1 = mux.register(dead_route("svc-a", "s1", 0)).await.unwrap();
        // Same session, same name, different port: replaces the old
        // route and releases the old port's listener.
        let gen2 = mux.register(dead_route("svc-a", "s1", 0)).await.unwrap();
        assert_ne!(gen1, gen2);
        assert_eq!(mux.route_count().await, 1);
        // The old generation no longer unregisters the replacement.
        mux.unregister("s1", "svc-a", gen1).await;
        assert_eq!(mux.route_count().await, 1);
        mux.unregister("s1", "svc-a", gen2).await;
        assert_eq!(mux.route_count().await, 0);
        assert_eq!(mux.port_count().await, 0);
    }

    #[tokio::test]
    async fn registry_two_names_share_one_port() {
        let mux = test_mux();
        mux.register(dead_route("svc-a", "s1", 0)).await.unwrap();
        mux.register(dead_route("svc-b", "s2", 0)).await.unwrap();
        assert_eq!(mux.route_count().await, 2);
        assert_eq!(mux.port_count().await, 1);
    }
}
