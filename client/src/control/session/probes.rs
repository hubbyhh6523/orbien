use super::*;

impl Control {
    // ── #4: health probing ──────────────────────────────────────────────
    //
    // One probe task per tunnel with a `healthCheck`. The task owns its
    // config snapshot (name, service address, thresholds), so a
    // `--watch` modify that changes the definition restarts it, while
    // an unchanged definition leaves it running.

    /// Start probing every configured tunnel with a `healthCheck`.
    /// No-op when the server did not advertise `health-report-v1`.
    pub(super) fn start_all_health_probes(&self) {
        if !self.health_supported {
            return;
        }
        for tunnel in &self.cfg.tunnels {
            self.start_health_probe(tunnel);
        }
    }

    /// Start (or restart) the probe task for one tunnel. A restart
    /// drops the old task's state machine, so the tunnel reports from
    /// `unknown` again — matching the server, which resets the stored
    /// state when the re-registered definition changes.
    pub(super) fn start_health_probe(&self, tunnel: &TunnelConfig) {
        if !self.health_supported {
            return;
        }
        let Some(hc) = tunnel.health_check.clone() else {
            return;
        };
        let addr = tunnel.service.trim().to_string();
        if addr.is_empty() {
            return;
        }
        self.stop_health_probe(&tunnel.name);
        let name = tunnel.name.clone();
        let tx = self.health_tx.clone();
        let cancel = self.cancel.clone();
        let handle = tokio::spawn(health::run_probe_loop(name.clone(), addr, hc, cancel, tx));
        self.health_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name, handle.abort_handle());
    }

    /// Stop the probe task for one tunnel, if any.
    pub(super) fn stop_health_probe(&self, name: &str) {
        if let Some(handle) = self
            .health_tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name)
        {
            handle.abort();
        }
    }
}
