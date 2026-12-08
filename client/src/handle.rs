use crate::service::Service;
use crate::tunnel::PushedTunnelInfo;
use anyhow::{bail, Result};
use orbien_core::config::ClientConfig;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Registration result for the UI: tunnel name, remote address, and
/// `(protocol, local target)` when the tunnel is server-pushed (#10).
pub(crate) type OnTunnelRemote =
    Arc<dyn Fn(String, String, Option<(String, String)>) + Send + Sync>;

/// Visitor status sink (#7 slice 4): the session layer reports
/// every P2P visitor state change (and periodic Direct RTT)
/// here; the handle keeps the latest per visitor for the
/// desktop's read-only listing.
pub(crate) type OnP2pStatus =
    Arc<dyn Fn(orbien_core::msg::P2pStatusReport) + Send + Sync>;

/// Snapshot returned by [`ClientHandle::tunnel_remotes_if_changed`]:
/// generation, remote addresses by tunnel name, live pushed
/// tunnels, and latest P2P visitor status (#7 slice 4).
pub type TunnelRemotesSnapshot = (
    u64,
    HashMap<String, String>,
    Vec<PushedTunnelInfo>,
    Vec<orbien_core::msg::P2pStatusReport>,
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientStatus {
    Stopped,
    Starting,
    Running,
    Reconnecting,
    Stopping,
}

impl ClientStatus {
    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::Starting | Self::Running | Self::Reconnecting | Self::Stopping
        )
    }
}

#[derive(Debug, Default)]
struct TunnelRemoteState {
    gen: u64,
    by_name: HashMap<String, String>,
    /// Live server-pushed tunnels by name (#10), for the desktop's
    /// read-only listing. Cleared with the remotes on disconnect.
    pushed: HashMap<String, PushedTunnelInfo>,
    /// Latest P2P visitor status by visitor name (#7 slice 4),
    /// for the desktop's read-only listing. Cleared with the
    /// remotes on disconnect.
    p2p_visitors: HashMap<String, orbien_core::msg::P2pStatusReport>,
}

struct Inner {
    status: Mutex<ClientStatus>,
    last_error: Mutex<Option<String>>,
    pending_logs: Mutex<Vec<String>>,
    tunnel_remotes: Mutex<TunnelRemoteState>,
    cancel: Mutex<Option<CancellationToken>>,
    join: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Clone)]
pub struct ClientHandle {
    inner: Arc<Inner>,
}

impl Default for ClientHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientHandle {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                status: Mutex::new(ClientStatus::Stopped),
                last_error: Mutex::new(None),
                pending_logs: Mutex::new(Vec::new()),
                tunnel_remotes: Mutex::new(TunnelRemoteState::default()),
                cancel: Mutex::new(None),
                join: Mutex::new(None),
            }),
        }
    }

    pub fn status(&self) -> ClientStatus {
        *self.inner.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn last_error(&self) -> Option<String> {
        self.inner
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn push_log(&self, line: impl Into<String>) {
        self.enqueue_log(line.into());
    }

    pub fn drain_logs(&self) -> Vec<String> {
        std::mem::take(
            &mut *self
                .inner
                .pending_logs
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        )
    }

    /// Remote addresses by tunnel name plus the live server-pushed
    /// tunnels (sorted by name), when either changed since `since_gen`.
    pub fn tunnel_remotes_if_changed(
        &self,
        since_gen: u64,
    ) -> Option<TunnelRemotesSnapshot> {
        let g = self
            .inner
            .tunnel_remotes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if g.gen == since_gen {
            return None;
        }
        let mut pushed: Vec<PushedTunnelInfo> = g.pushed.values().cloned().collect();
        pushed.sort_by(|a, b| a.name.cmp(&b.name));
        let mut visitors: Vec<orbien_core::msg::P2pStatusReport> =
            g.p2p_visitors.values().cloned().collect();
        visitors.sort_by(|a, b| a.visitor_name.cmp(&b.visitor_name));
        Some((g.gen, g.by_name.clone(), pushed, visitors))
    }

    pub fn clear_tunnel_remotes(&self) {
        let mut g = self
            .inner
            .tunnel_remotes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.by_name.clear();
        g.pushed.clear();
        g.p2p_visitors.clear();
        g.gen = g.gen.wrapping_add(1);
    }

    /// Drop one tunnel's remote address (used by `--watch` removes so the
    /// desktop stops showing a tunnel that is gone).
    pub fn remove_tunnel_remote(&self, name: &str) {
        let mut g = self
            .inner
            .tunnel_remotes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let removed_remote = g.by_name.remove(name).is_some();
        let removed_pushed = g.pushed.remove(name).is_some();
        if removed_remote || removed_pushed {
            g.gen = g.gen.wrapping_add(1);
        }
    }

    fn set_p2p_status(&self, report: orbien_core::msg::P2pStatusReport) {
        if report.visitor_name.is_empty() {
            return;
        }
        let mut g = self
            .inner
            .tunnel_remotes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let changed = match g.p2p_visitors.get(&report.visitor_name) {
            Some(old) => {
                old.state != report.state
                    || old.tunnel_name != report.tunnel_name
                    || old.peer_session_id != report.peer_session_id
                    || old.rtt_ms.map(|r| (r * 10.0) as i64)
                        != report.rtt_ms.map(|r| (r * 10.0) as i64)
            }
            None => true,
        };
        g.p2p_visitors.insert(report.visitor_name.clone(), report);
        if changed {
            g.gen = g.gen.wrapping_add(1);
        }
    }

    fn set_tunnel_remote(
        &self,
        name: String,
        remote_addr: String,
        pushed: Option<(String, String)>,
    ) {
        if name.is_empty() {
            return;
        }
        let mut g = self
            .inner
            .tunnel_remotes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut changed = g.by_name.get(&name) != Some(&remote_addr);
        g.by_name.insert(name.clone(), remote_addr.clone());
        match pushed {
            Some((protocol, local_addr)) => {
                let info = PushedTunnelInfo {
                    name: name.clone(),
                    protocol,
                    local_addr,
                    remote_addr,
                };
                if g.pushed.get(&name) != Some(&info) {
                    g.pushed.insert(name, info);
                    changed = true;
                }
            }
            // A config registration of this name (config wins, #10)
            // ends its life as a pushed tunnel.
            None => {
                if g.pushed.remove(&name).is_some() {
                    changed = true;
                }
            }
        }
        if changed {
            g.gen = g.gen.wrapping_add(1);
        }
    }

    fn enqueue_log(&self, line: String) {
        if let Ok(mut g) = self.inner.pending_logs.lock() {
            const MAX_PENDING: usize = 500;
            if g.len() >= MAX_PENDING {
                let drop_n = g.len() - MAX_PENDING + 1;
                g.drain(0..drop_n);
            }
            g.push(line);
        }
    }

    fn set_status(&self, s: ClientStatus) {
        if let Ok(mut g) = self.inner.status.lock() {
            *g = s;
        }
    }

    fn set_error(&self, e: Option<String>) {
        if let Ok(mut g) = self.inner.last_error.lock() {
            *g = e;
        }
    }

    pub async fn run_foreground(
        self,
        mut cfg: ClientConfig,
        config_path: PathBuf,
        watch: bool,
    ) -> Result<()> {
        cfg.prepare_runtime(&config_path);
        crate::check_config(&cfg)?;
        // #12: verify-by-default is a config error, not a retryable dial
        // failure — refuse to start instead of looping in reconnect
        // backoff with the reason hidden in the (desktop-only) log queue.
        crate::connector::require_server_trust(&cfg)?;
        let cancel = CancellationToken::new();
        self.set_status(ClientStatus::Starting);
        self.set_error(None);
        self.clear_tunnel_remotes();
        let on_remote_removed = {
            let h = self.clone();
            Arc::new(move |name: String| h.remove_tunnel_remote(&name))
        };
        let result = Service::new(cfg, config_path, watch, on_remote_removed)
            .run(
                cancel.clone(),
                {
                    let h = self.clone();
                    move |st| h.set_status(st)
                },
                {
                    let h = self.clone();
                    move |line| {
                        h.enqueue_log(line);
                    }
                },
                {
                    let h = self.clone();
                    Arc::new(move |name, remote, pushed| h.set_tunnel_remote(name, remote, pushed))
                },
                {
                    let h = self.clone();
                    Arc::new(move || h.clear_tunnel_remotes())
                },
                {
                    let h = self.clone();
                    Arc::new(move |report| h.set_p2p_status(report))
                },
            )
            .await;
        self.clear_tunnel_remotes();
        self.set_status(ClientStatus::Stopped);
        if let Err(ref e) = result {
            self.set_error(Some(e.to_string()));
        }
        result
    }

    pub fn start(&self, mut cfg: ClientConfig, config_path: PathBuf) -> Result<()> {
        if self.status().is_active() {
            bail!("client already running");
        }
        cfg.prepare_runtime(&config_path);
        crate::check_config(&cfg)?;
        let cancel = CancellationToken::new();
        *self.inner.cancel.lock().unwrap_or_else(|e| e.into_inner()) = Some(cancel.clone());
        self.set_status(ClientStatus::Starting);
        self.set_error(None);
        self.clear_tunnel_remotes();

        let handle = self.clone();
        let join = tokio::spawn(async move {
            let on_status = {
                let h = handle.clone();
                move |st| h.set_status(st)
            };
            let on_log = {
                let h = handle.clone();
                move |line: String| {
                    h.enqueue_log(line);
                }
            };
            let on_tunnel_remote: OnTunnelRemote = {
                let h = handle.clone();
                Arc::new(move |name, remote, pushed| h.set_tunnel_remote(name, remote, pushed))
            };
            let on_remotes_clear: Arc<dyn Fn() + Send + Sync> = {
                let h = handle.clone();
                Arc::new(move || h.clear_tunnel_remotes())
            };
            let on_remote_removed: Arc<dyn Fn(String) + Send + Sync> = {
                let h = handle.clone();
                Arc::new(move |name: String| h.remove_tunnel_remote(&name))
            };
            // The desktop restarts the client when its config is saved, so
            // it does not use `--watch`.
            let result = Service::new(cfg, config_path, false, on_remote_removed)
                .run(
                    cancel,
                    on_status,
                    on_log,
                    on_tunnel_remote,
                    on_remotes_clear,
                    {
                        let h = handle.clone();
                        Arc::new(move |report| h.set_p2p_status(report))
                    },
                )
                .await;
            if let Err(e) = result {
                tracing::error!(error = %e, "client service ended with error");
                handle.set_error(Some(e.to_string()));
            }
            handle.clear_tunnel_remotes();
            handle.set_status(ClientStatus::Stopped);
            *handle
                .inner
                .cancel
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = None;
        });
        *self.inner.join.lock().unwrap_or_else(|e| e.into_inner()) = Some(join);
        Ok(())
    }

    pub async fn stop(&self) {
        if matches!(self.status(), ClientStatus::Stopped) {
            return;
        }
        self.set_status(ClientStatus::Stopping);
        if let Some(token) = self
            .inner
            .cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            token.cancel();
        }
        let join = self
            .inner
            .join
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(join) = join {
            let abort = join.abort_handle();
            match tokio::time::timeout(std::time::Duration::from_secs(5), join).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "client task join error"),
                Err(_) => {
                    tracing::warn!("client stop timed out after 5s — aborting task");
                    abort.abort();
                    self.set_status(ClientStatus::Stopped);
                }
            }
        } else {
            self.set_status(ClientStatus::Stopped);
        }
        self.clear_tunnel_remotes();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pushed_tunnels_track_registration_and_removal() {
        let h = ClientHandle::new();
        h.set_tunnel_remote(
            "web".into(),
            "h:18080".into(),
            Some(("tcp".into(), "127.0.0.1:8080".into())),
        );
        h.set_tunnel_remote("cfg".into(), "h:9000".into(), None);
        let (gen, remotes, pushed, _) = h.tunnel_remotes_if_changed(0).unwrap();
        assert_eq!(remotes.len(), 2);
        assert_eq!(pushed.len(), 1);
        assert_eq!(pushed[0].name, "web");
        assert_eq!(pushed[0].local_addr, "127.0.0.1:8080");
        assert!(h.tunnel_remotes_if_changed(gen).is_none());

        // Config wins over the pushed name: no longer listed as pushed.
        h.set_tunnel_remote("web".into(), "h:18080".into(), None);
        let (_, _, pushed, _) = h.tunnel_remotes_if_changed(gen).unwrap();
        assert!(pushed.is_empty());

        // Push again, then remove (DELETE / session end clears both).
        h.set_tunnel_remote(
            "web".into(),
            "h:18081".into(),
            Some(("tcp".into(), "127.0.0.1:8081".into())),
        );
        h.remove_tunnel_remote("web");
        let (_, remotes, pushed, _) = h.tunnel_remotes_if_changed(0).unwrap();
        assert!(!remotes.contains_key("web"));
        assert!(pushed.is_empty());
    }
    #[test]
    fn p2p_visitor_status_tracked_and_cleared() {
        use orbien_core::msg::{P2pStatusReport, P2pVisitorState};
        let h = ClientHandle::new();
        h.set_p2p_status(P2pStatusReport {
            visitor_name: "nas".into(),
            tunnel_name: "web".into(),
            peer_session_id: "peer".into(),
            state: P2pVisitorState::Direct,
            rtt_ms: Some(3.2),
        });
        let (gen, _, _, visitors) = h.tunnel_remotes_if_changed(0).unwrap();
        assert_eq!(visitors.len(), 1);
        assert_eq!(visitors[0].state, P2pVisitorState::Direct);
        // Identical re-report does not bump the generation.
        h.set_p2p_status(visitors[0].clone());
        assert!(h.tunnel_remotes_if_changed(gen).is_none());
        h.clear_tunnel_remotes();
        let (_, _, _, visitors) = h.tunnel_remotes_if_changed(gen).unwrap();
        assert!(visitors.is_empty());
    }
}
