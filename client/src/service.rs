use crate::control::{Control, SessionEnd};
use crate::handle::{ClientStatus, OnP2pStatus, OnTunnelRemote};
use crate::sanitize::sanitize_for_logging;
use crate::session_id;
use crate::watch::{run_watch_loop, WatchCtx, WatchShared};
use anyhow::Result;
use orbien_core::config::ClientConfig;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

const RECONNECT_BASE_SECS: u64 = 1;
const RECONNECT_MAX_SECS: u64 = 60;

/// Aborts the `--watch` task when the service ends, whatever the exit
/// path (cancelled, kicked, error): the task is spawned once per `run`
/// and must not outlive it.
struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

pub struct Service {
    cfg: ClientConfig,
    config_path: PathBuf,
    watch: bool,
    on_remote_removed: Arc<dyn Fn(String) + Send + Sync>,
}

impl Service {
    pub fn new(
        cfg: ClientConfig,
        config_path: impl Into<PathBuf>,
        watch: bool,
        on_remote_removed: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Self {
        Self {
            cfg,
            config_path: config_path.into(),
            watch,
            on_remote_removed,
        }
    }

    pub async fn run(
        self,
        cancel: CancellationToken,
        mut on_status: impl FnMut(ClientStatus),
        mut on_log: impl FnMut(String),
        on_tunnel_remote: OnTunnelRemote,
        on_remotes_clear: Arc<dyn Fn() + Send + Sync>,
        on_p2p_status: OnP2pStatus,
    ) -> Result<()> {
        let mut session_id = session_id::load(&self.config_path);
        if !session_id.is_empty() {
            tracing::info!(%session_id, "restored persisted session_id");
        }

        // #2 slice 2: the watch task owns the config file across
        // reconnects. It applies tunnel diffs to the live session and
        // keeps the shared config in sync, so the next login registers
        // the file's current state.
        let watch_shared = Arc::new(WatchShared::new(self.cfg.clone()));
        let _watch_guard = if self.watch {
            let shared = Arc::clone(&watch_shared);
            let path = self.config_path.clone();
            let watch_cancel = cancel.clone();
            AbortOnDrop(Some(tokio::spawn(async move {
                run_watch_loop(path, shared, watch_cancel).await;
            })))
        } else {
            AbortOnDrop(None)
        };

        let mut first_attempt = true;
        // #4, slice 2: how many logins this process has attempted after
        // the first. Sent in `Login.reconnect_attempt` so the server can
        // record it in the reconnect history; 0 on the first login.
        let mut reconnect_attempt: u32 = 0;
        let mut backoff_secs = RECONNECT_BASE_SECS;
        loop {
            if cancel.is_cancelled() {
                tracing::info!("client service cancelled");
                return Ok(());
            }

            on_remotes_clear();

            if first_attempt {
                on_status(ClientStatus::Starting);
                on_log("INFO  connecting to server".into());
            } else {
                on_status(ClientStatus::Reconnecting);
            }

            // The config for this login: the watched (current) one when
            // `--watch` is on, the startup one otherwise.
            let cfg = if self.watch {
                watch_shared.cfg_snapshot()
            } else {
                self.cfg.clone()
            };
            // One op channel per session. The sender is installed only
            // once login has registered all tunnels (in `on_connected`),
            // so a watch op can never race the login's own registrations.
            let (watch_tx, watch_rx) = if self.watch {
                let (tx, rx) = mpsc::channel(32);
                (Some(tx), Some(rx))
            } else {
                (None, None)
            };
            let watch_shared_install = Arc::clone(&watch_shared);

            let end = Control::start(
                &cfg,
                session_id.clone(),
                reconnect_attempt,
                &self.config_path,
                cancel.clone(),
                || {
                    on_status(ClientStatus::Running);
                    on_log("INFO  connected to server".into());
                    if let Some(tx) = watch_tx {
                        watch_shared_install.set_session_tx(Some(tx));
                    }
                },
                Arc::clone(&on_tunnel_remote),
                Arc::clone(&on_p2p_status),
                watch_rx.map(|rx| WatchCtx {
                    rx,
                    on_remote_removed: Arc::clone(&self.on_remote_removed),
                }),
            )
            .await;

            on_remotes_clear();
            watch_shared.set_session_tx(None);

            match end {
                Ok(SessionEnd::Kicked {
                    session_id: rid,
                    reason,
                }) => {
                    let safe_reason = sanitize_for_logging(&reason);
                    tracing::warn!(
                        session_id = %rid,
                        reason = %safe_reason,
                        "kicked by server — stopping (no reconnect)"
                    );
                    on_log(format!("WARN  kicked by server: {safe_reason}"));
                    return Ok(());
                }
                Ok(SessionEnd::Disconnected { session_id: rid }) => {
                    if cancel.is_cancelled() {
                        tracing::info!(session_id = %rid, "session ended after cancel");
                        return Ok(());
                    }
                    session_id = rid;
                    on_log("WARN  disconnected from server".into());
                    on_status(ClientStatus::Reconnecting);
                    backoff_secs = RECONNECT_BASE_SECS;
                }
                Err(e) => {
                    if cancel.is_cancelled() {
                        tracing::info!("session error after cancel: {e}");
                        return Ok(());
                    }
                    on_log(format!("ERROR failed to connect: {e}"));
                    on_status(ClientStatus::Reconnecting);
                }
            }

            first_attempt = false;
            // #4, slice 2: the next login (if any) is a reconnect
            // attempt. Kicked/cancelled paths return above, so this only
            // runs when a retry follows.
            reconnect_attempt = reconnect_attempt.saturating_add(1);
            let delay = backoff_secs;
            on_log(format!("INFO  retrying in {delay}s"));
            tracing::info!(delay_secs = delay, "reconnect backoff");

            tokio::select! {
                _ = cancel.cancelled() => {
                    tracing::info!("client service cancelled during backoff");
                    return Ok(());
                }
                _ = sleep(Duration::from_secs(delay)) => {}
            }

            backoff_secs = backoff_secs
                .saturating_mul(2)
                .clamp(RECONNECT_BASE_SECS, RECONNECT_MAX_SECS);
        }
    }
}
