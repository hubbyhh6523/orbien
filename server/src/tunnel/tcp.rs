use super::UdpTunnel;
use crate::access::{prepare_ingress, AccessPolicy};
use crate::control::Control;
use crate::metrics;
use anyhow::Result;
use orbien_core::limit::{maybe_limit, BandwidthLimiter};
use orbien_core::udp::UdpForwardLimits;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, RwLock, Semaphore};
use tokio::task::JoinHandle;

/// SOCKS5 UDP sidecar parameters (#72): bind UDP on the TCP tunnel's
/// port and relay datagrams to the client plugin, under the same
/// operator UDP limits as a UDP tunnel.
pub struct UdpSidecar {
    pub packet_size: usize,
    pub limits: UdpForwardLimits,
}

pub struct TcpTunnel {
    pub name: String,
    pub remote_port: u16,
    /// #72: the UDP sidecar, when this tunnel registered with
    /// `socks5Udp`. Closed with the TCP tunnel; dropping it aborts
    /// its tasks and releases the UDP port.
    udp_sidecar: Option<UdpTunnel>,
    closed: Arc<AtomicBool>,
    /// Set while the accept loop is failing (#13); cleared on the next
    /// successful accept. Drives `status()` for the dashboard.
    accept_failed: Arc<AtomicBool>,
    notify: Arc<Notify>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
}

impl TcpTunnel {
    #[allow(clippy::too_many_arguments)]
    pub async fn start(
        name: String,
        bind_addr: String,
        remote_port: u16,
        control: Arc<Control>,
        limiter: Option<Arc<BandwidthLimiter>>,
        access: Arc<RwLock<Arc<AccessPolicy>>>,
        // #5 slice 2: effective per-tunnel concurrent-connection cap
        // (min of client `maxConnections`, per-token cap, operator
        // cap); 0 = unlimited.
        max_connections: usize,
        // #72: SOCKS5 UDP sidecar on the same port, when requested
        // and authorized. Bound after the TCP listener; a bind
        // failure fails the whole registration (the listener drops
        // with this error) instead of silently serving TCP-only
        // while the client believes UDP is live.
        udp_sidecar: Option<UdpSidecar>,
    ) -> Result<Self> {
        let addr = format!("{bind_addr}:{remote_port}");
        let listener = TcpListener::bind(&addr).await?;
        tracing::info!(%addr, tunnel = %name, "tcp tunnel listening");

        let udp_sidecar = match udp_sidecar {
            Some(sidecar) => Some(
                UdpTunnel::start(
                    name.clone(),
                    bind_addr.clone(),
                    remote_port,
                    Arc::clone(&control),
                    limiter.clone(),
                    sidecar.packet_size,
                    sidecar.limits,
                    Arc::clone(&access),
                    true,
                )
                .await?,
            ),
            None => None,
        };

        let closed = Arc::new(AtomicBool::new(false));
        let accept_failed = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let closed_flag = Arc::clone(&closed);
        let accept_failed_flag = Arc::clone(&accept_failed);
        let notify_wait = Arc::clone(&notify);
        let tunnel_name = name.clone();
        let limiter_spawn = limiter.clone();
        // #5 slice 2: one permit per live connection, held by the
        // connection task and released when it ends. `None` when the
        // tunnel is uncapped.
        let conn_sem = if max_connections == 0 {
            None
        } else {
            Some(Arc::new(Semaphore::new(max_connections)))
        };

        let control_weak = Arc::downgrade(&control);

        let accept_task = tokio::spawn(async move {
            // #13: accept errors back off and retry instead of closing
            // the tunnel's port while the tunnel stays registered.
            let mut backoff = crate::accept::AcceptBackoff::new();
            loop {
                tokio::select! {
                    _ = notify_wait.notified() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                backoff.reset();
                                accept_failed_flag.store(false, Ordering::SeqCst);
                                orbien_core::net::enable_nodelay(&stream);
                                if closed_flag.load(Ordering::SeqCst) {
                                    break;
                                }
                                // #5 slice 2: at the cap, accept then
                                // close immediately — raw TCP has no
                                // response channel, so the close is
                                // silent, like TCPMUX.
                                let permit = match &conn_sem {
                                    Some(sem) => match sem.clone().try_acquire_owned() {
                                        Ok(p) => Some(p),
                                        Err(_) => {
                                            if let Some(ctl) = control_weak.upgrade() {
                                                ctl.metrics.inc_limit_reject("tcp_conn_cap");
                                            }
                                            tracing::debug!(
                                                tunnel = %tunnel_name,
                                                peer = %peer,
                                                "tcp per-tunnel connection cap reached"
                                            );
                                            // Drop the accepted socket:
                                            // the close is the refusal.
                                            drop(stream);
                                            continue;
                                        }
                                    },
                                    None => None,
                                };
                                let Some(ctl) = control_weak.upgrade() else {
                                    break;
                                };
                                let pname = tunnel_name.clone();
                                let lim = limiter_spawn.clone();
                                // #15: snapshot the live policy per
                                // connection, so a reload applies to new
                                // connections of existing tunnels.
                                let access = Arc::clone(&*access.read().await);
                                tokio::spawn(async move {
                                    // The permit is held for the whole
                                    // connection and released on drop.
                                    let _permit = permit;
                                    if let Err(e) = handle_ingress(
                                        ctl,
                                        &pname,
                                        stream,
                                        peer,
                                        lim,
                                        access,
                                    )
                                    .await
                                    {
                                        tracing::debug!(tunnel = %pname, error = %e, "ingress ended");
                                    }
                                });
                            }
                            Err(e) => {
                                accept_failed_flag.store(true, Ordering::SeqCst);
                                backoff.on_error(&e.into()).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            name,
            remote_port,
            udp_sidecar,
            closed,
            accept_failed,
            notify,
            accept_task: Mutex::new(Some(accept_task)),
        })
    }

    /// Dashboard status (#13): "closed" once close() ran, "failed"
    /// while the accept loop is in a failing streak, "listening"
    /// otherwise. Replaces the old hardcoded "online" for TCP tunnels.
    pub fn status(&self) -> &'static str {
        if self.closed.load(Ordering::SeqCst) {
            "closed"
        } else if self.accept_failed.load(Ordering::SeqCst) {
            "failed"
        } else {
            "listening"
        }
    }

    pub async fn close(&self) {
        tracing::info!(tunnel = %self.name, remote_port = self.remote_port, "tcp tunnel closing");
        if let Some(sidecar) = &self.udp_sidecar {
            sidecar.close().await;
        }
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
        if let Some(h) = self.accept_task.lock().await.take() {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for TcpTunnel {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
        if let Some(h) = self.accept_task.get_mut().take() {
            h.abort();
        }
    }
}

async fn handle_ingress(
    control: Arc<Control>,
    tunnel_name: &str,
    stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    limiter: Option<Arc<BandwidthLimiter>>,
    access: Arc<AccessPolicy>,
) -> Result<()> {
    let ingress = prepare_ingress(stream, peer, &access).await?;
    handle_prepared_ingress(
        control,
        tunnel_name,
        ingress.stream,
        ingress.peer,
        ingress.source,
        ingress.local,
        limiter,
        "tcp",
    )
    .await
}

/// Shared tail of TCP ingress (#6 slice 2): the visitor connection is
/// already prepared (PROXY protocol / deny rules applied) and any bytes
/// buffered past a routing prefix are already prepended to the stream
/// via `PrefixedStream`, so this only gates, opens the data connection
/// and joins the two streams. The stream is generic so callers may
/// pass a nested `PrefixedStream` (like the HTTPS gateway does);
/// `tunnel_type` labels the metrics.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_prepared_ingress<S>(
    control: Arc<Control>,
    tunnel_name: &str,
    mut stream: S,
    peer: std::net::SocketAddr,
    source: std::net::SocketAddr,
    local: Option<std::net::SocketAddr>,
    limiter: Option<Arc<BandwidthLimiter>>,
    tunnel_type: &str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // #4: an unhealthy backend is refused before a data connection is
    // opened. Closing the accepted stream is the only signal TCP can
    // give: the visitor should see a clean FIN, not a reset. A bare
    // drop does not guarantee that — if the visitor already sent
    // bytes (the common case: it connected to make a request), the
    // kernel answers the close of a socket with unread data with
    // RST. So shut down the write side and briefly drain whatever
    // arrived before dropping. Only a *reported* unhealthy blocks;
    // `unknown` passes through unchanged.
    if control.health_state(tunnel_name).await.is_unhealthy() {
        tracing::debug!(
            tunnel = %tunnel_name,
            peer = %peer,
            "tcp tunnel unhealthy, closing ingress"
        );
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = stream.shutdown().await;
        let mut buf = [0u8; 4096];
        let drain = async {
            // Bounded: a visitor flooding the gate gets cut off
            // after 64 KiB regardless of the timeout below.
            let mut drained = 0usize;
            while drained < 64 * 1024 {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => drained += n,
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_millis(200), drain).await;
        return Ok(());
    }
    let data = control.get_data_conn(tunnel_name).await?;
    let data = control
        .start_data_conn(
            data,
            tunnel_name,
            source.ip().to_string(),
            source.port(),
            local.map(|a| a.ip().to_string()).unwrap_or_default(),
            local.map(|a| a.port()).unwrap_or(0),
            false,
        )
        .await?;

    let data = maybe_limit(data, limiter);

    tracing::debug!(
        tunnel = %tunnel_name,
        peer = %peer,
        source = %source,
        "joining ingress <-> data"
    );
    let idle_timeout = control.idle_timeout();
    // #5 slice 2: count this connection against the session token;
    // the guard decrements when the join ends. TCPMUX joins here too,
    // so it is covered by the same guard; UDP has no connections and
    // never calls this.
    let _token_guard = control.metrics.track_token_connection(control.token_id());
    let _ = metrics::join_and_record_idle(
        &control.metrics,
        tunnel_name,
        tunnel_type,
        Some(source),
        stream,
        data,
        idle_timeout,
    )
    .await;
    Ok(())
}
