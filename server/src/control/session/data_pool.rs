use super::Control;
use anyhow::{anyhow, Result};
use orbien_core::msg::{self, Message, ReqDataConn, ReqDataConnReject, StartDataConn};
use orbien_core::transport::DynStream;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tokio::time::sleep;

/// RAII guard for one visitor waiting on a data connection. Dropping it
/// (visitor served, refused, timed out, or the session ended) frees the
/// per-tunnel waiting slot.
struct WaitingGuard {
    ctl: Arc<Control>,
    tunnel: String,
}

impl Drop for WaitingGuard {
    fn drop(&mut self) {
        let mut waiting = self.ctl.waiting_visitors.lock().expect("waiting lock");
        if let Some(n) = waiting.get_mut(&self.tunnel) {
            *n -= 1;
            if *n == 0 {
                waiting.remove(&self.tunnel);
            }
        }
    }
}

/// How often a waiting visitor re-asks for a data connection
/// (#64). The first request can be refused (client at its
/// establishment cap) or dropped (old client); re-asking while
/// the visitor still waits is what lets the pool recover
/// without killing the session. The outstanding-claim cap
/// bounds how many of these actually reach the client.
const RE_REQUEST_INTERVAL: Duration = Duration::from_secs(1);

impl Control {
    fn claim_ttl(&self) -> Duration {
        Duration::from_millis(self.data_conn_claim_ttl_ms.load(Ordering::SeqCst))
    }

    /// Drop claims older than the TTL (#64): their `ReqDataConn`
    /// was dropped or its answer is never coming. Caller holds
    /// the claims lock.
    fn prune_expired_claims(&self, claims: &mut std::collections::VecDeque<Instant>) {
        let ttl = self.claim_ttl();
        while let Some(oldest) = claims.front() {
            if oldest.elapsed() > ttl {
                claims.pop_front();
            } else {
                break;
            }
        }
    }

    /// Release the oldest outstanding claim, if any. Saturating
    /// by construction: a stream or refusal can arrive without a
    /// matching claim (stale client, claim already expired).
    fn release_claim(&self) {
        let mut claims = self.data_conn_claims.lock().expect("claims lock");
        claims.pop_front();
    }

    /// Outstanding (unanswered, unexpired) claim count. Test
    /// observability for the wedge regressions.
    #[cfg(test)]
    pub(super) fn outstanding_claims(&self) -> usize {
        let mut claims = self.data_conn_claims.lock().expect("claims lock");
        self.prune_expired_claims(&mut claims);
        claims.len()
    }

    /// Queue a data connection. Returns false when the pool is
    /// full and nobody is waiting (or the session is gone); the
    /// caller then closes the stream instead of letting it wait —
    /// a full pool must never block the real client's data
    /// connections (#11). The pool holds at most `pool_count`
    /// streams, the number the server asked the client for.
    ///
    /// #64: a waiting visitor gets the stream by direct handoff
    /// first. Before, arrivals queued in the pool channel
    /// (capacity `pool_count`), so a burst of establishments
    /// past the pool size was closed even with visitors waiting,
    /// serialising connection setup through the pool slot.
    /// A queued or handed-off stream resolves one outstanding
    /// `ReqDataConn` claim (#13).
    pub async fn push_data_conn(&self, stream: DynStream) -> bool {
        self.release_claim();
        let mut stream = stream;
        loop {
            let waiter = {
                let mut waiters = self.data_waiters.lock().expect("waiters lock");
                waiters.pop_front()
            };
            let Some((_, tx)) = waiter else { break };
            match tx.send(stream) {
                Ok(()) => return true,
                // Waiter timed out or went away between queueing
                // and now; try the next one with the same stream.
                Err(returned) => stream = returned,
            }
        }
        self.data_tx.try_send((stream, Instant::now())).is_ok()
    }

    async fn try_pop_data(&self) -> Option<DynStream> {
        let mut rx = self.data_rx.lock().await;
        // #13: drop pooled streams that sat idle longer than the TTL —
        // a middlebox may have closed them already, and handing a dead
        // stream to a visitor fails their connection.
        let ttl = self.cfg.limits.pool_idle_ttl();
        loop {
            let (stream, pushed_at) = rx.try_recv().ok()?;
            if pushed_at.elapsed() <= ttl {
                return Some(stream);
            }
        }
    }

    async fn spawn_refill(self: &Arc<Self>) {
        let ctl = Arc::clone(self);
        self.bg_tasks.lock().await.spawn(async move {
            if ctl.closed.load(Ordering::SeqCst) {
                return;
            }
            let _ = ctl.request_data_conn().await;
        });
    }

    fn remove_waiter(&self, waiter_id: u64) {
        let mut waiters = self.data_waiters.lock().expect("waiters lock");
        waiters.retain(|(id, _)| *id != waiter_id);
    }

    pub async fn get_data_conn(self: &Arc<Self>, tunnel_name: &str) -> Result<DynStream> {
        orbien_core::timing::measure("pool_acquire", self.acquire_data_conn(tunnel_name)).await
    }

    async fn acquire_data_conn(self: &Arc<Self>, tunnel_name: &str) -> Result<DynStream> {
        if let Some(conn) = self.try_pop_data().await {
            self.spawn_refill().await;
            return Ok(conn);
        }

        // #13: at most `maxWaitingVisitorsPerTunnel` visitors may wait
        // for a data connection per tunnel; the rest are refused at
        // once instead of queueing up to `workConnTimeoutSecs` each.
        // The guard's only job is its Drop impl (decrement on exit),
        // so it is deliberately never read.
        let _guard = {
            let mut waiting = self.waiting_visitors.lock().expect("waiting lock");
            let n = waiting.get(tunnel_name).copied().unwrap_or(0);
            if n >= self.cfg.limits.max_waiting_visitors_per_tunnel {
                self.metrics.inc_limit_reject("waiting_visitors");
                tracing::debug!(
                    tunnel = %tunnel_name,
                    waiting = n,
                    "waiting visitors at cap; refusing visitor"
                );
                return Err(anyhow!(
                    "too many visitors waiting for tunnel {tunnel_name}"
                ));
            }
            waiting.insert(tunnel_name.to_string(), n + 1);
            WaitingGuard {
                ctl: Arc::clone(self),
                tunnel: tunnel_name.to_string(),
            }
        };

        // #64: register for direct handoff before asking, then
        // re-check the pool — an arrival between the first pop
        // and registration landed in the pool (no waiter to hand
        // to), and one after registration hands off here. Either
        // way the stream cannot slip past.
        let (tx, mut rx) = oneshot::channel::<DynStream>();
        let waiter_id = self.next_waiter_id.fetch_add(1, Ordering::SeqCst);
        {
            let mut waiters = self.data_waiters.lock().expect("waiters lock");
            waiters.push_back((waiter_id, tx));
        }
        if let Some(conn) = self.try_pop_data().await {
            self.remove_waiter(waiter_id);
            self.spawn_refill().await;
            return Ok(conn);
        }

        if let Err(e) = self.request_data_conn().await {
            self.remove_waiter(waiter_id);
            return Err(e);
        }

        let deadline = Instant::now() + self.cfg.work_conn_timeout();
        let mut last_request = Instant::now();
        loop {
            if self.closed.load(Ordering::SeqCst) {
                self.remove_waiter(waiter_id);
                return Err(anyhow!("control closed while waiting for data conn"));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                // A handoff may have raced the deadline; take it
                // over reporting a timeout.
                if let Ok(conn) = rx.try_recv() {
                    self.spawn_refill().await;
                    return Ok(conn);
                }
                self.remove_waiter(waiter_id);
                return Err(anyhow!("timeout waiting for data conn"));
            }
            tokio::select! {
                handed = &mut rx => {
                    match handed {
                        Ok(conn) => {
                            self.spawn_refill().await;
                            return Ok(conn);
                        }
                        Err(_) => {
                            return Err(anyhow!(
                                "control closed while waiting for data conn"
                            ));
                        }
                    }
                }
                _ = sleep(remaining.min(Duration::from_millis(100))) => {}
            }
            // #64: the request may have been refused or dropped;
            // ask again while this visitor still waits. The
            // claim cap dedups, so this cannot flood the client.
            if last_request.elapsed() >= RE_REQUEST_INTERVAL {
                last_request = Instant::now();
                let _ = self.request_data_conn().await;
            }
        }
    }

    /// Ask the client for one more data connection, unless that
    /// many are already outstanding (#13): at most
    /// `pool_count + burst` `ReqDataConn` may be unanswered per
    /// session. A request that is already in flight will fill
    /// the pool; sending another one only makes the client open
    /// a connection nobody waits for.
    ///
    /// #64: the claim carries a timestamp and expires after the
    /// claim TTL. Before, a request the client silently dropped
    /// (over its cap) leaked its claim forever; once claims
    /// filled the cap every refill was a no-op and the pool
    /// wedged until the session was killed.
    pub(super) async fn request_data_conn(&self) -> Result<()> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(anyhow!("control closed"));
        }
        let cap = self.pool_count + self.cfg.limits.max_outstanding_data_conns;
        {
            let mut claims = self.data_conn_claims.lock().expect("claims lock");
            self.prune_expired_claims(&mut claims);
            if claims.len() >= cap {
                return Ok(());
            }
            claims.push_back(Instant::now());
        }
        let sent = async {
            let mut writer_lock = self.writer.lock().await;
            if let Some(w) = writer_lock.as_mut() {
                msg::write_msg(w, &Message::ReqDataConn(ReqDataConn {}))
                    .await
                    .map_err(|e| anyhow!("request_data_conn: {e}"))
            } else {
                Err(anyhow!("request_data_conn: writer not initialised"))
            }
        }
        .await;
        if sent.is_err() {
            // The request never reached the client; give the
            // claim back. Counts matter, not identity: a
            // concurrent release may have taken the oldest, so
            // drop the newest.
            let mut claims = self.data_conn_claims.lock().expect("claims lock");
            claims.pop_back();
        }
        sent
    }

    /// #64: the client explicitly refused one `ReqDataConn`
    /// (capability-gated in the read loop). Release its claim at
    /// once; waiting visitors re-ask on their own interval, by
    /// which time the client's establishment slots may have
    /// freed. The reason tag is client-supplied: only known
    /// tags are logged verbatim.
    pub(super) fn handle_req_data_conn_reject(&self, reject: &ReqDataConnReject) {
        self.release_claim();
        let reason = match reject.reason.as_str() {
            "establishment_cap" | "total_cap" => reject.reason.as_str(),
            _ => "other",
        };
        tracing::debug!(
            session_id = %self.session_id,
            reason,
            "client refused ReqDataConn; claim released"
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_data_conn(
        &self,
        mut data: DynStream,
        tunnel_name: &str,
        src_addr: String,
        src_port: u16,
        dst_addr: String,
        dst_port: u16,
        // #72: framed SOCKS5 UDP datagrams, not a visitor stream.
        udp: bool,
    ) -> Result<DynStream> {
        orbien_core::timing::measure(
            "start_data_write",
            msg::write_msg(
                &mut data,
                &Message::StartDataConn(StartDataConn {
                    tunnel_name: tunnel_name.to_string(),
                    src_addr,
                    src_port,
                    dst_addr,
                    dst_port,
                    error: String::new(),
                    udp,
                }),
            ),
        )
        .await?;
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbien_core::config::ServerConfig;
    use tokio::io::duplex;

    /// A Control far enough to test the pool: built by hand instead of
    /// through register_control, which needs a live login. Returns the
    /// duplex peer too: dropping it breaks the control's writer, so the
    /// caller must hold it for the whole test.
    fn test_control(pool_count: usize) -> (Arc<Control>, tokio::io::DuplexStream) {
        test_control_with_ttl(pool_count, 300)
    }

    fn test_control_with_ttl(
        pool_count: usize,
        pool_idle_ttl_secs: u64,
    ) -> (Arc<Control>, tokio::io::DuplexStream) {
        test_control_with(pool_count, pool_idle_ttl_secs, 10)
    }

    fn test_control_with(
        pool_count: usize,
        pool_idle_ttl_secs: u64,
        work_conn_timeout_secs: u64,
    ) -> (Arc<Control>, tokio::io::DuplexStream) {
        // 4 KiB duplex: the ReqDataConn frames (7 bytes each) must not
        // block on a full buffer while nobody reads.
        let (a, b) = duplex(4096);
        let stream = orbien_core::transport::boxed_stream(a);
        let mut cfg = ServerConfig::default();
        cfg.limits.pool_idle_ttl_secs = pool_idle_ttl_secs;
        // ServerConfig::default() is not complete()d; set the value
        // production would have so waits use the intended timeout.
        cfg.work_conn_timeout_secs = work_conn_timeout_secs;
        let access = Arc::new(tokio::sync::RwLock::new(Arc::new(
            crate::access::AccessPolicy::from_server_config(&cfg)
                .expect("default config builds an access policy"),
        )));
        let tcp_mux = Arc::new(crate::tunnel::TcpMux::new(
            "127.0.0.1".to_string(),
            Arc::clone(&access),
            &cfg.limits,
        ));
        (
            Arc::new(Control::new(
                "test-session".into(),
                stream,
                cfg,
                pool_count,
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
                crate::metrics::MemMetrics::new(),
                String::new(),
                String::new(),
            )),
            b,
        )
    }

    #[tokio::test]
    async fn pool_idle_expiry_drops_stale_stream() {
        let (ctl, _peer) = test_control_with_ttl(2, 1);
        // A fresh entry pops fine.
        let _ = ctl
            .push_data_conn(orbien_core::transport::boxed_stream(duplex(64).0))
            .await;
        assert!(ctl.try_pop_data().await.is_some());
        // An entry older than the 1 s TTL is dropped, not handed out.
        let _ = ctl
            .push_data_conn(orbien_core::transport::boxed_stream(duplex(64).0))
            .await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(
            ctl.try_pop_data().await.is_none(),
            "stale pooled stream must be dropped, not handed to a visitor"
        );
    }

    #[tokio::test]
    async fn waiting_visitors_cap_refuses_immediately() {
        let (ctl, _peer) = test_control(1);
        // Fill the single pool slot so every get_data_conn has to wait.
        let _ = ctl
            .push_data_conn(orbien_core::transport::boxed_stream(duplex(64).0))
            .await;
        let _ = ctl.try_pop_data().await;
        // The default cap is 256; spawn 257 waiters and assert the count
        // stops at 256 and the 257th fails at once instead of waiting 10 s.
        let mut handles = Vec::new();
        for _ in 0..257 {
            let c = Arc::clone(&ctl);
            handles.push(tokio::spawn(
                async move { c.get_data_conn("tun").await.is_ok() },
            ));
        }
        // Poll until all 256 guards registered (spawn scheduling jitter).
        let mut waiting_n = 0;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            waiting_n = ctl
                .waiting_visitors
                .lock()
                .unwrap()
                .get("tun")
                .copied()
                .unwrap_or(0);
            if waiting_n == 256 {
                break;
            }
        }
        assert_eq!(waiting_n, 256, "waiting count must stop at the cap");
        ctl.shutdown().await;
        let mut oks = 0;
        for h in handles {
            if h.await.unwrap() {
                oks += 1;
            }
        }
        assert_eq!(oks, 0, "no waiter should have been served");
        assert_eq!(
            ctl.waiting_visitors.lock().unwrap().len(),
            0,
            "guards must release on exit"
        );
    }

    #[tokio::test]
    async fn request_data_conn_dedup_sends_once() {
        let (ctl, _peer) = test_control(2);
        // Cap is pool(2) + burst(32) = 34: 36 requests claim at most 34.
        for _ in 0..36 {
            let _ = ctl.request_data_conn().await;
        }
        assert_eq!(
            ctl.outstanding_claims(),
            34,
            "outstanding requests stop at pool_count + burst"
        );
        // One arrival releases one claim.
        let _ = ctl
            .push_data_conn(orbien_core::transport::boxed_stream(duplex(64).0))
            .await;
        assert_eq!(ctl.outstanding_claims(), 33);
    }

    // #24: the visitor wait honors workConnTimeoutSecs instead of
    // the old hardcoded 10 s.
    #[tokio::test]
    async fn get_data_conn_wait_uses_configured_timeout() {
        let (ctl, _peer) = test_control_with(1, 300, 1);
        let started = Instant::now();
        let err = match ctl.get_data_conn("tun").await {
            Ok(_) => panic!("empty pool must time out"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("timeout waiting for data conn"),
            "unexpected error: {err}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(5),
            "wait should end at the configured 1 s, took {elapsed:?}"
        );
    }
    /// #64: a silently dropped ReqDataConn (old client over its
    /// cap) must not leak its claim forever — after the claim
    /// TTL the pool can ask again. Before, claims filled the cap
    /// and every refill was a no-op until the session was killed.
    #[tokio::test]
    async fn dropped_request_claim_expires_and_pool_recovers() {
        let (ctl, mut peer) = test_control(1);
        ctl.data_conn_claim_ttl_ms.store(200, Ordering::SeqCst);
        // Fill the cap: pool(1) + burst(32) = 33 unanswered claims.
        for _ in 0..36 {
            let _ = ctl.request_data_conn().await;
        }
        assert_eq!(ctl.outstanding_claims(), 33);
        // Drain the 33 frames the client would have received.
        for _ in 0..33 {
            let m = msg::read_msg(&mut peer).await.unwrap();
            assert!(matches!(m, Message::ReqDataConn(_)));
        }
        // Client drops them all. Past the TTL, a new request must
        // actually go out again (one more frame on the wire).
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(ctl.outstanding_claims(), 0, "expired claims are pruned");
        ctl.request_data_conn().await.unwrap();
        let m = tokio::time::timeout(Duration::from_secs(2), msg::read_msg(&mut peer))
            .await
            .expect("request after expiry must be sent")
            .unwrap();
        assert!(matches!(m, Message::ReqDataConn(_)));
        assert_eq!(ctl.outstanding_claims(), 1);
    }

    /// #64: an explicit refusal releases its claim immediately,
    /// without waiting for the TTL.
    #[tokio::test]
    async fn reject_releases_claim_immediately() {
        let (ctl, _peer) = test_control(1);
        for _ in 0..9 {
            let _ = ctl.request_data_conn().await;
        }
        assert_eq!(ctl.outstanding_claims(), 9);
        ctl.handle_req_data_conn_reject(&ReqDataConnReject {
            reason: "establishment_cap".into(),
        });
        assert_eq!(ctl.outstanding_claims(), 8);
        // A refusal with no claim outstanding is saturating.
        for _ in 0..16 {
            ctl.handle_req_data_conn_reject(&ReqDataConnReject::default());
        }
        assert_eq!(ctl.outstanding_claims(), 0);
    }

    /// #64: arriving streams hand off to waiting visitors
    /// directly. With pool_count=1 the pool channel holds one
    /// stream; before, a burst of arrivals past that was closed
    /// even with visitors waiting. All 20 waiters must be served
    /// by 20 arrivals, none closed.
    #[tokio::test]
    async fn burst_arrivals_hand_off_to_waiters() {
        let (ctl, _peer) = test_control(1);
        let mut handles = Vec::new();
        for _ in 0..20 {
            let c = Arc::clone(&ctl);
            handles.push(tokio::spawn(
                async move { c.get_data_conn("tun").await.is_ok() },
            ));
        }
        // Let every visitor register as a waiter.
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if ctl.data_waiters.lock().unwrap().len() == 20 {
                break;
            }
        }
        assert_eq!(ctl.data_waiters.lock().unwrap().len(), 20);
        for _ in 0..20 {
            let accepted = ctl
                .push_data_conn(orbien_core::transport::boxed_stream(duplex(64).0))
                .await;
            assert!(accepted, "arrival with waiters must not be closed");
        }
        let mut served = 0;
        for h in handles {
            if h.await.unwrap() {
                served += 1;
            }
        }
        assert_eq!(served, 20, "every waiter gets a stream");
    }

    /// #64 wedge scenario end to end at pool level: claims fill
    /// the cap with dropped requests, a visitor waits, claims
    /// expire, the visitor's periodic re-request goes out, and
    /// the arriving stream reaches the visitor — no session
    /// restart. Uses a short claim TTL; the re-request interval
    /// (1 s) bounds recovery.
    #[tokio::test]
    async fn wedged_pool_recovers_for_waiting_visitor() {
        let (ctl, mut peer) = test_control(1);
        ctl.data_conn_claim_ttl_ms.store(200, Ordering::SeqCst);
        for _ in 0..33 {
            let _ = ctl.request_data_conn().await;
        }
        for _ in 0..33 {
            let _ = msg::read_msg(&mut peer).await.unwrap();
        }
        assert_eq!(ctl.outstanding_claims(), 33, "pool wedged at cap");
        let c = Arc::clone(&ctl);
        let visitor = tokio::spawn(async move { c.get_data_conn("tun").await.is_ok() });
        // The visitor's re-request arrives after claim expiry +
        // one re-request interval; answer it with a stream.
        let m = tokio::time::timeout(Duration::from_secs(5), msg::read_msg(&mut peer))
            .await
            .expect("visitor re-request must reach the client")
            .unwrap();
        assert!(matches!(m, Message::ReqDataConn(_)));
        assert!(
            ctl.push_data_conn(orbien_core::transport::boxed_stream(duplex(64).0))
                .await
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(5), visitor)
                .await
                .expect("visitor must be served")
                .unwrap(),
            "visitor served after wedge recovery"
        );
    }
}
