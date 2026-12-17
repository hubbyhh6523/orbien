use super::pre_login::{new_slot, PreLoginPermit, PreLoginSlot};
use super::session_registry::AlreadyLoggedRejection;
use super::Service;
use crate::accept::AcceptBackoff;
use anyhow::{anyhow, Result};
use orbien_core::auth;
use orbien_core::msg::{self, Message};
use orbien_core::transport::{self, boxed_stream, DynStream};
use orbien_core::VERSION;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

/// Socket options for an accepted control-port TCP stream (#64).
/// Split out so the regression test can assert the option is set
/// on a real accepted stream.
fn prepare_control_stream(
    stream: &TcpStream,
    keepalive: Option<orbien_core::net::TcpKeepaliveSettings>,
) {
    orbien_core::net::enable_nodelay(stream);
    orbien_core::net::apply_tcp_keepalive(stream, keepalive);
}

/// #77: the pre-login deadline fired. Typed so the log site can
/// aggregate these (one WARN per 10 s with a suppressed count)
/// instead of warning per connection — a scan holding all 512
/// pre-login slots would otherwise emit ~51 WARN/s.
#[derive(Debug)]
struct PreLoginTimeout;

impl std::fmt::Display for PreLoginTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("pre-login deadline exceeded")
    }
}

impl std::error::Error for PreLoginTimeout {}

fn pre_login_timeout_err() -> anyhow::Error {
    anyhow::Error::new(PreLoginTimeout)
}

/// #75: log a failed pre-login connection. A peer that closed
/// before sending any byte (Docker HEALTHCHECK / LB probe / empty
/// scan connection — every 30 s for the server image) is DEBUG;
/// anything that got as far as sending data — TLS handshake
/// failure, malformed message, auth failure — stays WARN.
/// #77: pre-login timeouts are aggregated through `timeout_log`.
fn log_connection_error(
    peer: SocketAddr,
    err: &anyhow::Error,
    transport_name: &str,
    timeout_log: &orbien_core::ratelimit::AggregatedLogThrottle,
) {
    if transport::is_empty_connection(err) {
        tracing::debug!(
            %peer,
            transport = transport_name,
            "empty connection closed before any data (probe?)"
        );
    } else if err
        .chain()
        .any(|cause| cause.is::<AlreadyLoggedRejection>())
    {
        // Aggregated WARN already emitted at the rejection site.
        tracing::debug!(%peer, transport = transport_name, error = %err, "connection rejected (already logged)");
    } else if err.chain().any(|cause| cause.is::<PreLoginTimeout>()) {
        if let Some(suppressed) = timeout_log.record() {
            tracing::warn!(
                %peer,
                transport = transport_name,
                suppressed,
                "pre-login deadline exceeded; closing connection (aggregated, at most one line per 10s)"
            );
        } else {
            tracing::debug!(%peer, transport = transport_name, "pre-login deadline exceeded");
        }
    } else {
        tracing::warn!(
            %peer,
            error = %err,
            "{transport_name} connection closed with error"
        );
    }
}

impl Service {
    /// #15: deny-list check for control listeners. A denied peer is
    /// closed at once and must not consume a pre-login slot, so call
    /// this before `pre_login.try_acquire` (TCP/KCP) or before the
    /// permit re-key (QUIC, where the peer is known only after the
    /// handshake).
    async fn denied_by_policy(&self, peer: SocketAddr) -> bool {
        if self.access_policy().await.is_denied(peer.ip()) {
            self.metrics.inc_limit_reject("deny_src_cidrs");
            tracing::debug!(%peer, "denied by denySrcCidrs; closing connection");
            if let Some(suppressed) = self.deny_src_log.record() {
                tracing::warn!(
                    %peer,
                    suppressed,
                    "denied by denySrcCidrs; closing connection (aggregated, at most one line per 10s)"
                );
            }
            true
        } else {
            false
        }
    }

    /// #77: record a pre-login cap rejection. Per-connection detail
    /// stays DEBUG, but an aggregated WARN (at most one per 10 s,
    /// with the suppressed count) makes rate-limit drops visible at
    /// the default level — before, they existed only as a dashboard
    /// metrics counter and looked like "no connection arrived".
    fn log_pre_login_cap(&self, peer: Option<SocketAddr>) {
        self.metrics.inc_limit_reject("pre_login_cap");
        match peer {
            Some(peer) => tracing::debug!(%peer, "pre-login cap reached; closing connection"),
            None => tracing::debug!("pre-login cap reached; refusing connection"),
        }
        if let Some(suppressed) = self.pre_login_cap_log.record() {
            tracing::warn!(
                suppressed,
                pre_login_max_conns = self.cfg.limits.pre_login_max_conns,
                pre_login_max_conns_per_ip = self.cfg.limits.pre_login_max_conns_per_ip,
                "pre-login cap reached; closing unauthenticated connections (aggregated, at most one line per 10s)"
            );
        }
    }

    pub(super) async fn run_tcp(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        // #13: an accept error (e.g. EMFILE) backs off and retries
        // instead of ending the server.
        let mut backoff = AcceptBackoff::new();
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => {
                    backoff.reset();
                    accepted
                }
                Err(e) => {
                    backoff.on_error(&e.into()).await;
                    continue;
                }
            };
            // #64: small control writes (Challenge, StartDataConn,
            // Pong) and yamux frames carrying interactive traffic
            // must not wait on Nagle + delayed ACK — this accept
            // site was the only one missing TCP_NODELAY, which put
            // a 40 ms floor under small-packet RTT and serial
            // connection setup.
            prepare_control_stream(&stream, self.cfg.transport.tcp_keepalive());
            if self.denied_by_policy(peer).await {
                drop(stream);
                continue;
            }
            let Some(permit) = self.pre_login.try_acquire(peer.ip()) else {
                // #13: over the pre-login cap — close at once, no task.
                self.log_pre_login_cap(Some(peer));
                drop(stream);
                continue;
            };
            let svc = Arc::clone(&self);
            tokio::spawn(async move {
                let svc_log = Arc::clone(&svc);
                if let Err(e) = svc.handle_tcp_or_websocket(stream, peer, permit).await {
                    log_connection_error(peer, &e, "tcp/ws", &svc_log.pre_login_timeout_log);
                }
            });
        }
    }

    async fn handle_tcp_or_websocket(
        self: Arc<Self>,
        stream: TcpStream,
        peer: SocketAddr,
        permit: PreLoginPermit,
    ) -> Result<()> {
        // #13: one deadline from accept to login covers the peek, the
        // WebSocket upgrade and the TLS handshake. A peer that connects
        // and sends nothing, or a byte at a time, is cut off here.
        let deadline = self.cfg.limits.pre_login_timeout();
        let physical = timeout(deadline, async {
            // #68: sized for the longest valid wsPath
            // (`GET ` + 128 + ` `); peek does not consume.
            let mut peek_buf = [0u8; 160];
            let n = stream.peek(&mut peek_buf).await.unwrap_or(0);
            let physical = if transport::is_websocket_http_request(
                &peek_buf[..n],
                &self.cfg.transport.ws_path,
            ) {
                tracing::debug!(%peer, transport = "websocket", "upgrade");
                transport::accept_websocket(stream, &self.cfg.transport.ws_path).await?
            } else {
                tracing::debug!(%peer, transport = "tcp", "incoming connection");
                boxed_stream(stream)
            };
            let physical = transport::check_and_enable_tls(
                physical,
                Arc::clone(&self.tls_config),
                self.cfg.transport.tls.force,
            )
            .await?;
            // wss order (TLS first, upgrade inside) for HTTPS
            // ingresses; wire-shape negotiation, old orders pass
            // through with peeked bytes restored.
            transport::maybe_upgrade_websocket(physical, &self.cfg.transport.ws_path).await
        })
        .await
        .map_err(|_| {
            self.metrics.inc_limit_reject("pre_login_timeout");
            pre_login_timeout_err()
        })??;
        self.handle_physical(physical, peer, permit).await
    }

    async fn handle_physical(
        self: Arc<Self>,
        physical: DynStream,
        peer: SocketAddr,
        permit: PreLoginPermit,
    ) -> Result<()> {
        if self.cfg.transport.tcp_mux {
            tracing::debug!(%peer, "yamux server session started");
            let slot = new_slot(permit);
            let svc = Arc::clone(&self);
            let slot_cb = Arc::clone(&slot);
            let session = transport::serve_yamux_session(
                physical,
                transport::MAX_NUM_STREAMS,
                move |stream| {
                    let svc = Arc::clone(&svc);
                    let slot = Arc::clone(&slot_cb);
                    tokio::spawn(async move {
                        if let Err(e) = svc.handle_connection(stream, peer, slot).await {
                            tracing::debug!(error = %e, "yamux stream closed with error");
                        }
                    });
                },
            );
            tokio::pin!(session);
            // #13: a yamux session that never logs in is cut off at the
            // deadline; once any stream has logged in (slot taken) the
            // session lives as long as the client does.
            let deadline = self.cfg.limits.pre_login_timeout();
            let slot_w = Arc::clone(&slot);
            tokio::select! {
                _ = sleep(deadline) => {
                    if slot_w.lock().await.is_some() {
                        self.metrics.inc_limit_reject("pre_login_timeout");
                        return Err(pre_login_timeout_err());
                    }
                    session.await.map_err(|e| yamux_err(e, peer))
                }
                r = &mut session => r.map_err(|e| yamux_err(e, peer)),
            }
        } else {
            self.handle_connection(physical, peer, new_slot(permit))
                .await
        }
    }

    pub(super) async fn run_kcp(
        self: Arc<Self>,
        mut listener: kcp_tokio::KcpListener,
    ) -> Result<()> {
        // #13: accept errors back off and retry instead of ending the server.
        let mut backoff = AcceptBackoff::new();
        loop {
            let (stream, peer) = match transport::accept_kcp(&mut listener).await {
                Ok(accepted) => {
                    backoff.reset();
                    accepted
                }
                Err(e) => {
                    backoff.on_error(&e).await;
                    continue;
                }
            };
            tracing::debug!(%peer, transport = "kcp", "incoming connection");
            if self.denied_by_policy(peer).await {
                drop(stream);
                continue;
            }
            let Some(permit) = self.pre_login.try_acquire(peer.ip()) else {
                self.log_pre_login_cap(Some(peer));
                drop(stream);
                continue;
            };
            let svc = Arc::clone(&self);
            tokio::spawn(async move {
                let svc_log = Arc::clone(&svc);
                let deadline = svc.cfg.limits.pre_login_timeout();
                let result = async {
                    let stream = timeout(
                        deadline,
                        transport::check_and_enable_tls(
                            stream,
                            Arc::clone(&svc.tls_config),
                            svc.cfg.transport.tls.force,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        svc.metrics.inc_limit_reject("pre_login_timeout");
                        pre_login_timeout_err()
                    })??;
                    svc.handle_physical(stream, peer, permit).await
                }
                .await;
                if let Err(e) = result {
                    log_connection_error(peer, &e, "kcp", &svc_log.pre_login_timeout_log);
                }
            });
        }
    }

    pub(super) async fn run_quic(self: Arc<Self>, endpoint: quinn::Endpoint) -> Result<()> {
        loop {
            let incoming = endpoint
                .accept()
                .await
                .ok_or_else(|| anyhow!("quic endpoint closed"))?;
            // The peer address is only known after the handshake, so the
            // accept-time permit is keyed by the unspecified address and
            // re-keyed to the real peer in handle_quic_connection.
            let Some(permit) = self
                .pre_login
                .try_acquire(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
            else {
                self.log_pre_login_cap(None);
                continue;
            };
            let svc = Arc::clone(&self);
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        let peer = conn.remote_address();
                        tracing::info!(%peer, "quic session accepted");
                        if let Err(e) = svc.handle_quic_connection(conn, permit).await {
                            tracing::debug!(%peer, error = %e, "quic session ended");
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "quic accept failed"),
                }
            });
        }
    }

    async fn handle_quic_connection(
        self: Arc<Self>,
        conn: quinn::Connection,
        permit: PreLoginPermit,
    ) -> Result<()> {
        // #13: re-key the handshake permit to the real peer address, so
        // the per-IP cap counts real clients instead of one shared
        // unspecified bucket. The global count is unchanged by the swap
        // (one slot freed, one taken).
        let peer = conn.remote_address();
        // #15: deny before the re-key, so a denied peer never takes a
        // per-IP slot; the unspecified permit drops with the early return.
        if self.denied_by_policy(peer).await {
            conn.close(0u32.into(), b"denied by denySrcCidrs");
            return Err(anyhow!("peer {peer} denied by denySrcCidrs"));
        }
        let Some(real) = self.pre_login.try_acquire(peer.ip()) else {
            self.log_pre_login_cap(Some(peer));
            conn.close(0u32.into(), b"pre-login cap reached");
            return Err(anyhow!("pre-login cap reached for {peer}"));
        };
        drop(permit);
        let slot = new_slot(real);
        // #13: a QUIC connection that never logs in is closed at the
        // deadline. The watchdog only fires while the slot is still
        // held; the first successful Login takes it and disarms it.
        let deadline = self.cfg.limits.pre_login_timeout();
        let watch_conn = conn.clone();
        let watch_slot = Arc::clone(&slot);
        let watch_metrics = Arc::clone(&self.metrics);
        tokio::spawn(async move {
            sleep(deadline).await;
            if watch_slot.lock().await.is_some() {
                watch_metrics.inc_limit_reject("pre_login_timeout");
                watch_conn.close(0u32.into(), b"pre-login deadline exceeded");
            }
        });
        loop {
            let (send, recv) = conn.accept_bi().await?;
            let stream = transport::quic_bi(send, recv);
            let svc = Arc::clone(&self);
            let peer = conn.remote_address();
            let slot = Arc::clone(&slot);
            tokio::spawn(async move {
                if let Err(e) = svc.handle_connection(stream, peer, slot).await {
                    tracing::debug!(%peer, error = %e, "quic stream closed with error");
                }
            });
        }
    }

    async fn handle_connection(
        self: Arc<Self>,
        mut stream: DynStream,
        peer: SocketAddr,
        pre_login: PreLoginSlot,
    ) -> Result<()> {
        // #12: the client announces the stream with an empty Hello and
        // the server answers with a fresh single-use Challenge; the
        // client answers that with its bound Login/NewDataConn. The
        // client must speak first: yamux 0.14 and quinn 0.11 open
        // outbound streams lazily — the peer only learns of a stream
        // when the opener writes to it — so a server-speaks-first
        // Challenge deadlocks (the client waits for a Challenge the
        // server never sends, because the server never sees the
        // stream). The whole dance shares one #13 pre-login deadline
        // from connection open, so a challenger cannot hold a slot
        // past it. The Challenge goes out on data streams too (their
        // #11 session-secret proof is bound to this nonce); the client
        // sends Hello there before NewDataConn. An old client sends
        // Login first instead of Hello and is rejected here (hard cut).
        let deadline = tokio::time::Instant::now() + self.cfg.limits.pre_login_timeout();
        let first = self.read_pre_login_msg(&mut stream, deadline).await?;
        if !matches!(first, Message::Hello(_)) {
            return Err(anyhow!(
                "unexpected first message: {:?} (expected Hello)",
                first.type_byte()
            ));
        }
        let challenge_nonce = auth::new_nonce();
        msg::write_msg(
            &mut stream,
            &Message::Challenge(msg::Challenge {
                nonce: challenge_nonce.clone(),
                version: VERSION.into(),
            }),
        )
        .await?;
        // #13: the second message has the same small size limit as the
        // first — a peer that declares a body and stalls is rejected
        // from the header alone (codec checks before allocating).
        let second = self.read_pre_login_msg(&mut stream, deadline).await?;
        match second {
            Message::Login(login) => {
                self.register_control(stream, login, peer, pre_login, &challenge_nonce)
                    .await
            }
            Message::NewDataConn(nw) => {
                self.register_data_conn(stream, nw, pre_login, &challenge_nonce)
                    .await
            }
            other => Err(anyhow!(
                "unexpected second message: {:?} (expected Login or NewDataConn)",
                other.type_byte()
            )),
        }
    }

    /// Read one pre-login message (Hello, then Login/NewDataConn)
    /// against the single #13 pre-login deadline shared by the whole
    /// challenge dance. Both reads draw down the same deadline, so a
    /// challenger cannot hold a slot past it.
    async fn read_pre_login_msg(
        &self,
        stream: &mut DynStream,
        deadline: tokio::time::Instant,
    ) -> Result<Message> {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match msg::read_msg_limited_timeout(
            stream,
            self.cfg.limits.first_message_max_bytes,
            remaining,
        )
        .await
        {
            Ok(m) => Ok(m),
            Err(msg::MessageReadError::Timeout(_)) => {
                self.metrics.inc_limit_reject("pre_login_timeout");
                Err(pre_login_timeout_err())
            }
            Err(msg::MessageReadError::TooLarge(_)) => {
                self.metrics.inc_limit_reject("first_message_too_large");
                Err(anyhow!("first message too large"))
            }
            Err(e) => Err(e.into()),
        }
    }
}

fn yamux_err(e: anyhow::Error, peer: SocketAddr) -> anyhow::Error {
    let msg = e.to_string();
    if msg.contains("unknown version: 65")
        || msg.contains("unknown version: 87")
        || msg.contains("unknown version: 72")
    {
        anyhow!(
            "yamux session {peer}: {e} — transport.tcpMux mismatch: server expects yamux \
             (tcpMux=true) but peer sent a raw control frame (Hello 'H'=72 / Login 'A'=65 / NewDataConn 'W'=87). \
             Set the same tcpMux on orbien and orbien-server, then restart both."
        )
    } else {
        anyhow!("yamux session {peer}: {e}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbien_core::config::ServerConfig;

    /// #15: the control-port deny check reads the live policy.
    #[tokio::test]
    async fn denied_by_policy_uses_live_policy() {
        let mut cfg = ServerConfig::default();
        cfg.deny_src_cidrs = vec!["127.0.0.1/32".into()];
        let svc = Arc::new(Service::new(cfg).expect("default config"));
        assert!(
            svc.denied_by_policy("127.0.0.1:12345".parse().unwrap())
                .await
        );
        assert!(
            !svc.denied_by_policy("127.0.0.2:12345".parse().unwrap())
                .await
        );
    }

    /// #64: accepted control streams get TCP_NODELAY. Without it
    /// Nagle + delayed ACK put a 40 ms floor under small-packet
    /// RTT (loopback echo measured 41 ms) and serial data-conn
    /// setup (~23/s).
    #[tokio::test]
    async fn accepted_control_stream_has_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (stream, _peer) = listener.accept().await.unwrap();
        let _client = client.await.unwrap();
        // #68: default transport config = keepalive 30/10 on.
        prepare_control_stream(
            &stream,
            orbien_core::config::ServerTransportConfig::default().tcp_keepalive(),
        );
        assert!(
            stream.nodelay().unwrap(),
            "control stream must set TCP_NODELAY"
        );
        assert!(
            socket2::SockRef::from(&stream).keepalive().unwrap(),
            "control stream must set SO_KEEPALIVE by default (#68)"
        );
    }
}
