use super::*;

impl Control {
    // ── P2P (#7) ────────────────────────────────────────────────────────

    /// Spawn visitor tasks for every `[[p2p.visitors]]` entry.
    pub(super) fn start_p2p_visitors(self: &Arc<Self>, session_cancel: &CancellationToken) {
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
            bail!("server did not advertise p2p-v3");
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
        let sockets =
            bind_punch_sockets_range(self.cfg.p2p.paths as usize, self.cfg.p2p.punch_port_range())
                .await?;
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

    pub(super) async fn handle_p2p_info(self: Arc<Self>, info: P2pInfo) -> Result<()> {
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
            tracing::warn!("ignoring P2pInfo: server did not advertise p2p-v3");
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
    pub(super) async fn handle_p2p_ready(self: Arc<Self>, ready: P2pReady) -> Result<()> {
        if !self.p2p_supported {
            tracing::warn!("ignoring P2pReady: server did not advertise p2p-v3");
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
        let flows = punch_multi(
            sockets,
            &remote,
            &ready.token,
            deadline,
            self.cfg.p2p.paths as usize,
        )
        .await;
        let punched = flows.first().map(|(_, peer)| *peer);

        if ready.responder {
            let Some(peer) = punched else {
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
                flows,
                &ready.tunnel_name,
                &protocol,
                &service,
                &secret_key,
                Instant::now() + self.p2p_budget(),
                self.cancel.clone(),
                crate::control::p2p::PacingSettings::from_config(&self.cfg.p2p),
                Duration::from_millis(self.cfg.p2p.path_probe_interval_ms as u64),
                crate::control::p2p::fec_settings(&self.cfg.p2p, ready.fec),
                crate::control::p2p::obfs_settings(&self.cfg.p2p, ready.obfs),
            )
            .await;
            self.p2p_responder_channels.fetch_sub(1, Ordering::SeqCst);
            result
        } else {
            let result = match punched {
                Some(peer) => {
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
                                        flows,
                                        &visitor.tunnel_name,
                                        visitor.protocol.trim(),
                                        &secret_key,
                                        deadline,
                                        self.cancel.clone(),
                                        crate::control::p2p::PacingSettings::from_config(
                                            &self.cfg.p2p,
                                        ),
                                        Duration::from_millis(
                                            self.cfg.p2p.path_probe_interval_ms as u64,
                                        ),
                                        crate::control::p2p::fec_settings(&self.cfg.p2p, ready.fec),
                                        crate::control::p2p::obfs_settings(
                                            &self.cfg.p2p,
                                            ready.obfs,
                                        ),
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
pub(super) async fn run_p2p_task_with_cancel<F>(cancel: CancellationToken, p2p_fut: F)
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

    /// #7: role comes from the broker's responder flag, so the
    /// two copies of one P2pReady select opposite candidate
    /// lists regardless of session ids / addresses.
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
            fec: false,
            obfs: false,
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
