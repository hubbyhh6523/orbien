use super::*;

impl Control {
    /// Reconcile the probe task after a `--watch` modify that the
    /// server accepted. An unchanged definition (same service and
    /// same `healthCheck`) leaves the running probe — and its state —
    /// alone; anything else restarts it from `unknown`, and a removed
    /// `healthCheck` stops it.
    fn reconcile_health_probe(&self, old: &TunnelConfig, new: &TunnelConfig) {
        if new.health_check.is_none() {
            self.stop_health_probe(&new.name);
            return;
        }
        if old.service.trim() != new.service.trim() || old.health_check != new.health_check {
            self.start_health_probe(new);
        }
    }

    // ── `--watch` ops ────────────────────────────────────────────────────
    //
    // The watch task sends one op at a time and awaits its outcome before
    // sending the next, so applies are serialized end to end and can never
    // interleave their `NewTunnel` / `CloseTunnel` messages. Each op runs
    // on its own task (spawned from `reader_loop`) so waiting for the
    // server's reply never stalls the control stream.

    pub(super) async fn apply_watch_op(self: Arc<Self>, op: WatchOp) {
        // #10: one apply at a time across watch ops and server
        // pushes, so a config-wins overwrite and a push of the same
        // name cannot interleave halfway.
        let _guard = self.apply_lock.lock().await;
        match op {
            WatchOp::Add { tunnel, done } => {
                let outcome = self.apply_add(&tunnel).await;
                self.finish_watch_op(&tunnel.name, outcome, done);
            }
            WatchOp::Remove { name, done } => {
                let outcome = self.apply_remove(&name).await;
                self.finish_watch_op(&name, outcome, done);
            }
            WatchOp::Modify { new, old, done } => {
                let outcome = self.apply_modify(&new, &old).await;
                self.finish_watch_op(&new.name, outcome, done);
            }
        }
    }

    /// Report one op's outcome to the watch task, with a failure line in
    /// the log. `tracing` reaches both the CLI log and the desktop log
    /// view (`ClientUiLogLayer`), so no separate status channel is needed.
    fn finish_watch_op(&self, name: &str, outcome: OpOutcome, done: oneshot::Sender<OpOutcome>) {
        if let OpOutcome::Failed(reason) = &outcome {
            tracing::error!(
                tunnel = %name,
                reason = %sanitize_for_logging(reason),
                "watch: tunnel change failed"
            );
        }
        let _ = done.send(outcome);
    }

    async fn apply_add(&self, tunnel: &orbien_core::config::TunnelConfig) -> OpOutcome {
        // Validate and build everything before touching the running state.
        let entry = match self.tunnels.build_entry(tunnel) {
            Ok(e) => e,
            Err(e) => return OpOutcome::Failed(format!("invalid tunnel definition: {e}")),
        };
        let msg = match new_tunnel_msg(tunnel) {
            Ok(m) => m,
            Err(e) => return OpOutcome::Failed(e.to_string()),
        };
        // #10: config wins over a pushed tunnel of the same name —
        // the insert below overwrites it. Snapshot it first so a
        // rejected registration restores the pushed tunnel instead
        // of leaving the name empty locally while the server still
        // has the pushed registration.
        let replaced = self.tunnels.get(&tunnel.name);
        self.tunnels.insert(entry);
        match self
            .send_new_tunnel_and_wait(&msg, &format!("name:{}", tunnel.name))
            .await
        {
            Ok(()) => {
                tracing::info!(name = %tunnel.name, "watch: tunnel added");
                // #4: a newly added tunnel starts probing like one
                // registered at login.
                self.start_health_probe(tunnel);
                OpOutcome::Applied
            }
            Err(reason) => {
                // The server never registered it; restore whatever
                // the insert replaced (a pushed tunnel, #10) or drop
                // the local entry so the manager matches the server.
                match replaced {
                    Some(old) => {
                        self.tunnels.insert_keep_udp(old).await;
                    }
                    None => {
                        self.tunnels.remove(&tunnel.name);
                    }
                }
                OpOutcome::Failed(reason)
            }
        }
    }

    async fn apply_remove(&self, name: &str) -> OpOutcome {
        let msg = Message::CloseTunnel(CloseTunnel {
            tunnel_name: name.to_owned(),
        });
        {
            let mut writer = self.writer.lock().await;
            if let Err(e) = msg::write_msg(&mut *writer, &msg).await {
                return OpOutcome::Failed(format!("failed to send CloseTunnel: {e}"));
            }
        }
        // Dropping the entry cancels its in-flight UDP forwarder; the
        // server drops the listener. Established TCP/HTTP/HTTPS
        // connections are independent streams and finish on their own.
        self.tunnels.remove(name);
        // #4: no tunnel, no probe.
        self.stop_health_probe(name);
        (self.on_remote_removed)(name.to_owned());
        tracing::info!(name = %name, "watch: tunnel removed");
        OpOutcome::Applied
    }

    async fn apply_modify(
        &self,
        new: &orbien_core::config::TunnelConfig,
        old: &orbien_core::config::TunnelConfig,
    ) -> OpOutcome {
        // Validate and build everything before touching the running tunnel.
        let entry = match self.tunnels.build_entry(new) {
            Ok(e) => e,
            Err(e) => return OpOutcome::Failed(format!("invalid tunnel definition: {e}")),
        };
        let msg = match new_tunnel_msg(new) {
            Ok(m) => m,
            Err(e) => return OpOutcome::Failed(e.to_string()),
        };
        // Swap the entry in, keeping an in-flight UDP relay running to the
        // old backend (new data connections use the new one).
        self.tunnels.insert_keep_udp(entry).await;
        match self
            .send_new_tunnel_and_wait(&msg, &format!("name:{}", new.name))
            .await
        {
            Ok(()) => {
                tracing::info!(name = %new.name, "watch: tunnel modified");
                // #4: restart the probe only when the probed definition
                // changed; an unchanged definition keeps its state. On
                // failure below the old probe keeps running, matching
                // the restored old tunnel.
                self.reconcile_health_probe(old, new);
                OpOutcome::Applied
            }
            Err(reason) => {
                tracing::error!(
                    name = %new.name,
                    reason = %sanitize_for_logging(&reason),
                    "watch: modify rejected; restoring old tunnel"
                );
                // Restore the old definition: for TCP/UDP the server
                // already removed the old listener before the new bind
                // failed, so the old tunnel is gone until it is registered
                // again. HTTP/HTTPS registration is atomic server-side, so
                // this re-register is a no-op there — one uniform path.
                if let Ok(old_entry) = self.tunnels.build_entry(old) {
                    // Move the UDP slot back so an established relay keeps
                    // running; then re-register the old definition.
                    self.tunnels.insert_keep_udp(old_entry).await;
                } else {
                    self.tunnels.remove(&new.name);
                    tracing::error!(
                        name = %old.name,
                        "watch: cannot rebuild old tunnel after rejected modify"
                    );
                }
                match new_tunnel_msg(old) {
                    Ok(old_msg) => {
                        if let Err(restore_err) = self
                            .send_new_tunnel_and_wait(&old_msg, &format!("name:{}", old.name))
                            .await
                        {
                            tracing::error!(
                                name = %old.name,
                                reason = %sanitize_for_logging(&restore_err),
                                "watch: failed to restore old tunnel after rejected modify"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            name = %old.name,
                            error = %e,
                            "watch: cannot rebuild old tunnel message after rejected modify"
                        );
                    }
                }
                OpOutcome::Failed(reason)
            }
        }
    }
}
