use super::data_conn::{admit_data_conn, DataConnAdmission, DATA_CONN_BURST, MAX_DATA_CONNS};
use super::p2p_session::run_p2p_task_with_cancel;
use super::*;

impl Control {
    pub(super) async fn reader_loop(self: Arc<Self>) -> Result<ReaderEnd> {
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
}
