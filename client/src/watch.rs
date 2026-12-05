//! #2 slice 2: client `--watch` — apply `[[tunnels]]` changes from
//! `orbien.toml` without restarting and without dropping the tunnels that
//! did not change.
//!
//! Watching is poll-based on purpose: the file is re-read every 250 ms and
//! its content hashed, so write-in-place, write-to-temp-then-rename,
//! truncate-then-write and symlink swaps (Kubernetes ConfigMap style) are
//! all the same code path, on every platform, with no new dependency
//! (see `AGENTS.md`: no new dependency if it can be avoided). A changed
//! file is applied only after its hash is stable for 300 ms, so one editor
//! save is one reload and a half-written file is never applied; an invalid
//! file leaves the running tunnels untouched.
//!
//! Applies are serialized: the watch task sends one op at a time to the
//! live control session and awaits its outcome before sending the next, so
//! two overlapping applies can never interleave their `NewTunnel` and
//! `CloseTunnel` messages. A file change that arrives during an apply is
//! picked up by the next poll tick as a follow-up apply.

use crate::sanitize::sanitize_for_logging;
use orbien_core::config::{
    config_file_permission_warning, sanitize_config_load_error, ClientConfig, TunnelConfig,
};
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// How often the config file is re-read for changes.
const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// A changed file is applied only after its content hash is unchanged for
/// this long.
const DEBOUNCE_QUIET: Duration = Duration::from_millis(300);

/// One tunnel change sent to the live control session. The `done` channel
/// carries the outcome once the server has answered (or the op timed out);
/// it is dropped without a value when the session ends first.
pub enum WatchOp {
    Add {
        tunnel: Box<TunnelConfig>,
        done: oneshot::Sender<OpOutcome>,
    },
    Remove {
        name: String,
        done: oneshot::Sender<OpOutcome>,
    },
    Modify {
        new: Box<TunnelConfig>,
        old: Box<TunnelConfig>,
        done: oneshot::Sender<OpOutcome>,
    },
}

/// Outcome of one [`WatchOp`], as observed by the control session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpOutcome {
    Applied,
    Failed(String),
}

/// Everything the control session needs to serve watch ops, passed to
/// `Control::start` when `--watch` is on.
pub struct WatchCtx {
    pub rx: mpsc::Receiver<WatchOp>,
    pub on_remote_removed: Arc<dyn Fn(String) + Send + Sync>,
}

/// State shared between the watch task and the service run loop: the
/// currently applied config (used for the next login after a reconnect)
/// and the sender for the live control session, if one is connected.
pub struct WatchShared {
    cfg: Mutex<ClientConfig>,
    session_tx: Mutex<Option<mpsc::Sender<WatchOp>>>,
}

impl WatchShared {
    pub fn new(cfg: ClientConfig) -> Self {
        Self {
            cfg: Mutex::new(cfg),
            session_tx: Mutex::new(None),
        }
    }

    pub fn cfg_snapshot(&self) -> ClientConfig {
        self.cfg
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_session_tx(&self, tx: Option<mpsc::Sender<WatchOp>>) {
        *self
            .session_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = tx;
    }

    fn session_tx(&self) -> Option<mpsc::Sender<WatchOp>> {
        self.session_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn remove_tunnel(&self, name: &str) {
        let mut cfg = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
        cfg.tunnels.retain(|t| t.name != name);
    }

    fn upsert_tunnel(&self, tunnel: TunnelConfig) {
        let mut cfg = self.cfg.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = cfg.tunnels.iter_mut().find(|t| t.name == tunnel.name) {
            *slot = tunnel;
        } else {
            cfg.tunnels.push(tunnel);
        }
    }

    fn set_tunnels(&self, tunnels: Vec<TunnelConfig>) {
        self.cfg.lock().unwrap_or_else(|e| e.into_inner()).tunnels = tunnels;
    }
}

/// The `{ added, removed, modified }` tunnel diff for one reload.
/// `modified` holds `(new, old)` pairs; the old definition is kept so a
/// rejected modify can restore it.
#[derive(Debug, Default, PartialEq)]
pub struct TunnelDiff {
    pub added: Vec<TunnelConfig>,
    pub removed: Vec<String>,
    pub modified: Vec<(TunnelConfig, TunnelConfig)>,
}

impl TunnelDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }
}

/// Compute the tunnel diff between the running config and a freshly loaded
/// one, keyed by tunnel name. A tunnel counts as modified when any of its
/// fields differ (`TunnelConfig: PartialEq`); reordering alone is not a
/// change. Duplicate names are rejected by `ClientConfig::validate`, so
/// each name appears at most once on either side.
pub fn diff_tunnels(old: &[TunnelConfig], new: &[TunnelConfig]) -> TunnelDiff {
    let old_by_name: HashMap<&str, &TunnelConfig> =
        old.iter().map(|t| (t.name.as_str(), t)).collect();
    let new_by_name: HashMap<&str, &TunnelConfig> =
        new.iter().map(|t| (t.name.as_str(), t)).collect();
    let mut diff = TunnelDiff::default();
    for t in new {
        match old_by_name.get(t.name.as_str()) {
            None => diff.added.push(t.clone()),
            Some(o) if *o != t => diff.modified.push((t.clone(), (*o).clone())),
            _ => {}
        }
    }
    for t in old {
        if !new_by_name.contains_key(t.name.as_str()) {
            diff.removed.push(t.name.clone());
        }
    }
    diff
}

/// Content hash for change detection. Only compared against hashes computed
/// earlier in this same run, so `DefaultHasher` (process-local) is enough.
///
/// ponytail: deliberately not a cryptographic hash — a collision would only
/// delay one reload until the next file change, and the file is re-read on
/// every tick anyway.
pub fn content_hash(bytes: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

/// Decides when a changed file is stable enough to apply: the content hash
/// must be unchanged for [`DEBOUNCE_QUIET`]. Pure over `(hash, now)` so
/// tests can drive it with a fake clock.
pub struct Debouncer {
    last_applied: u64,
    candidate: Option<(u64, Instant)>,
}

impl Debouncer {
    pub fn new(initial_hash: u64) -> Self {
        Self {
            last_applied: initial_hash,
            candidate: None,
        }
    }

    /// Returns true when `hash` has been stable long enough to apply.
    /// Callers must call [`Debouncer::mark_applied`] after the apply
    /// (success or terminal failure — a failed load is retried only when
    /// the content changes again, so a broken file does not spam the log).
    pub fn observe(&mut self, hash: u64, now: Instant) -> bool {
        if hash == self.last_applied {
            self.candidate = None;
            return false;
        }
        match self.candidate {
            Some((h, since)) if h == hash => {
                if now.duration_since(since) >= DEBOUNCE_QUIET {
                    self.candidate = None;
                    true
                } else {
                    false
                }
            }
            _ => {
                self.candidate = Some((hash, now));
                false
            }
        }
    }

    pub fn mark_applied(&mut self, hash: u64) {
        self.last_applied = hash;
        self.candidate = None;
    }
}

/// Poll `config_path` until `cancel` fires, applying tunnel diffs as the
/// file changes. Runs for the lifetime of the client, across reconnects:
/// while no session is connected, ops are skipped and the shared config is
/// updated wholesale, so the next login registers the file's current state.
pub async fn run_watch_loop(
    config_path: PathBuf,
    shared: Arc<WatchShared>,
    cancel: CancellationToken,
) {
    // Seed the fingerprint from the file as loaded at startup, so the first
    // poll does not re-apply the running config.
    let initial = tokio::fs::read(&config_path)
        .await
        .map(|b| content_hash(&b))
        .unwrap_or(0);
    let mut debouncer = Debouncer::new(initial);
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {}
        }
        let bytes = match tokio::fs::read(&config_path).await {
            Ok(b) => b,
            Err(e) => {
                // Transient (editor mid-rename): keep the last good state
                // and retry on the next tick.
                tracing::debug!(error = %e, "watch: config file temporarily unreadable");
                continue;
            }
        };
        let hash = content_hash(&bytes);
        if !debouncer.observe(hash, Instant::now()) {
            continue;
        }
        apply_change(&config_path, &shared, hash, &mut debouncer).await;
    }
}

async fn apply_change(
    config_path: &Path,
    shared: &Arc<WatchShared>,
    hash: u64,
    debouncer: &mut Debouncer,
) {
    match ClientConfig::load(config_path) {
        Ok(new_cfg) => {
            // #2: the file holds the login token — warn at each reload,
            // like at startup, when it is readable by anyone but its owner.
            if let Some(w) = config_file_permission_warning(config_path) {
                tracing::warn!("{w}");
            }
            let diff = diff_tunnels(&shared.cfg_snapshot().tunnels, &new_cfg.tunnels);
            if diff.is_empty() {
                tracing::info!(
                    "config file changed; no tunnel changes (other settings need a restart to take effect)"
                );
                debouncer.mark_applied(hash);
                return;
            }
            tracing::info!(
                added = ?diff.added.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
                removed = ?diff.removed,
                modified = ?diff.modified.iter().map(|(n, _)| n.name.as_str()).collect::<Vec<_>>(),
                "config reload: applying tunnel diff"
            );
            let (applied, failed) = apply_diff(shared, &diff, &new_cfg.tunnels).await;
            debouncer.mark_applied(hash);
            tracing::info!(applied, failed, "config reload finished");
        }
        Err(e) => {
            // Never log config contents: the sanitizer keeps only the bare
            // parse message / fixed read prefix (shared with the server
            // reload endpoint).
            tracing::error!(
                "config reload rejected: {}",
                sanitize_config_load_error(&e)
            );
            debouncer.mark_applied(hash);
        }
    }
}

/// Send the diff's ops to the live session one at a time, awaiting each
/// outcome, and keep the shared config in sync with what is actually live.
/// Returns `(applied, failed)`.
///
/// When the session is gone mid-apply, the remaining changes are written to
/// the shared config wholesale: the next login registers the file's current
/// state, so nothing is lost.
async fn apply_diff(
    shared: &Arc<WatchShared>,
    diff: &TunnelDiff,
    new_tunnels: &[TunnelConfig],
) -> (usize, usize) {
    let mut applied = 0;
    let mut failed = 0;
    // Removals first (frees names/ports), then modifies, then adds.
    for name in &diff.removed {
        match send_op(shared, |done| WatchOp::Remove {
            name: name.clone(),
            done,
        })
        .await
        {
            Some(OpOutcome::Applied) => {
                shared.remove_tunnel(name);
                applied += 1;
            }
            Some(OpOutcome::Failed(reason)) => {
                tracing::error!(
                    tunnel = %name,
                    reason = %sanitize_for_logging(&reason),
                    "watch: failed to remove tunnel"
                );
                failed += 1;
            }
            None => {
                tracing::info!(
                    "watch: client disconnected; remaining tunnel changes apply on reconnect"
                );
                shared.set_tunnels(new_tunnels.to_vec());
                return (applied, failed);
            }
        }
    }
    for (new, old) in &diff.modified {
        match send_op(shared, |done| WatchOp::Modify {
            new: Box::new(new.clone()),
            old: Box::new(old.clone()),
            done,
        })
        .await
        {
            Some(OpOutcome::Applied) => {
                shared.upsert_tunnel(new.clone());
                applied += 1;
            }
            Some(OpOutcome::Failed(reason)) => {
                tracing::error!(
                    tunnel = %new.name,
                    reason = %sanitize_for_logging(&reason),
                    "watch: failed to modify tunnel; old tunnel restored"
                );
                failed += 1;
            }
            None => {
                tracing::info!(
                    "watch: client disconnected; remaining tunnel changes apply on reconnect"
                );
                shared.set_tunnels(new_tunnels.to_vec());
                return (applied, failed);
            }
        }
    }
    for tunnel in &diff.added {
        match send_op(shared, |done| WatchOp::Add {
            tunnel: Box::new(tunnel.clone()),
            done,
        })
        .await
        {
            Some(OpOutcome::Applied) => {
                shared.upsert_tunnel(tunnel.clone());
                applied += 1;
            }
            Some(OpOutcome::Failed(reason)) => {
                tracing::error!(
                    tunnel = %tunnel.name,
                    reason = %sanitize_for_logging(&reason),
                    "watch: failed to add tunnel"
                );
                failed += 1;
            }
            None => {
                tracing::info!(
                    "watch: client disconnected; remaining tunnel changes apply on reconnect"
                );
                shared.set_tunnels(new_tunnels.to_vec());
                return (applied, failed);
            }
        }
    }
    (applied, failed)
}

/// Send one op to the live session and await its outcome. `None` means
/// there is no live session (or it died while the op was in flight).
async fn send_op(
    shared: &Arc<WatchShared>,
    make: impl FnOnce(oneshot::Sender<OpOutcome>) -> WatchOp,
) -> Option<OpOutcome> {
    let tx = shared.session_tx()?;
    let (done_tx, done_rx) = oneshot::channel();
    tx.send(make(done_tx)).await.ok()?;
    done_rx.await.ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbien_core::config::TunnelTransportConfig;

    fn tcp(name: &str, remote_port: u16) -> TunnelConfig {
        TunnelConfig {
            name: name.into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8080".into(),
            remote_port,
            ..Default::default()
        }
    }

    fn http(name: &str, domains: &[&str]) -> TunnelConfig {
        TunnelConfig {
            name: name.into(),
            protocol: "http".into(),
            service: "127.0.0.1:8080".into(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn diff_empty_on_identical_configs() {
        let old = vec![tcp("a", 9001), http("b", &["b.example.com"])];
        let new = old.clone();
        assert!(diff_tunnels(&old, &new).is_empty());
    }

    #[test]
    fn diff_reorder_is_not_a_change() {
        let old = vec![tcp("a", 9001), tcp("b", 9002)];
        let new = vec![tcp("b", 9002), tcp("a", 9001)];
        assert!(diff_tunnels(&old, &new).is_empty());
    }

    #[test]
    fn diff_added_and_removed() {
        let old = vec![tcp("a", 9001), tcp("gone", 9002)];
        let new = vec![tcp("a", 9001), tcp("fresh", 9003)];
        let diff = diff_tunnels(&old, &new);
        assert_eq!(diff.added, vec![tcp("fresh", 9003)]);
        assert_eq!(diff.removed, vec!["gone".to_string()]);
        assert!(diff.modified.is_empty());
    }

    #[test]
    fn diff_modified_covers_each_field() {
        // One case per field that makes a tunnel "modified".
        let cases: Vec<(TunnelConfig, TunnelConfig)> = vec![
            (tcp("a", 9001), tcp("a", 9002)), // remote_port
            (
                tcp("a", 9001),
                TunnelConfig {
                    service: "127.0.0.1:9090".into(),
                    ..tcp("a", 9001)
                },
            ), // service
            (
                tcp("a", 9001),
                TunnelConfig {
                    protocol: "udp".into(),
                    ..tcp("a", 9001)
                },
            ), // protocol
            (http("a", &["a.example.com"]), http("a", &["b.example.com"])), // domains
            (
                tcp("a", 9001),
                TunnelConfig {
                    transport: TunnelTransportConfig {
                        bandwidth: 10.0,
                        ..Default::default()
                    },
                    ..tcp("a", 9001)
                },
            ), // bandwidth
            (
                tcp("a", 9001),
                TunnelConfig {
                    max_connections: 5,
                    ..tcp("a", 9001)
                },
            ), // max_connections
        ];
        for (old_t, new_t) in cases {
            let diff = diff_tunnels(std::slice::from_ref(&old_t), std::slice::from_ref(&new_t));
            assert_eq!(
                diff.modified,
                vec![(new_t.clone(), old_t.clone())],
                "expected a modify for {old_t:?} -> {new_t:?}"
            );
            assert!(diff.added.is_empty() && diff.removed.is_empty());
        }
    }

    #[test]
    fn content_hash_is_stable_and_sensitive() {
        assert_eq!(content_hash(b"abc"), content_hash(b"abc"));
        assert_ne!(content_hash(b"abc"), content_hash(b"abd"));
        assert_ne!(content_hash(b"abc"), content_hash(b"ab"));
    }

    #[test]
    fn debouncer_needs_a_quiet_period() {
        let start = Instant::now();
        let mut d = Debouncer::new(content_hash(b"v1"));
        // Unchanged content never fires.
        assert!(!d.observe(content_hash(b"v1"), start));
        // First sighting of a change does not fire yet.
        assert!(!d.observe(content_hash(b"v2"), start));
        // Still changing within the quiet period does not fire.
        assert!(!d.observe(content_hash(b"v2"), start + Duration::from_millis(100)));
        // Stable for the full quiet period fires once.
        assert!(d.observe(content_hash(b"v2"), start + Duration::from_millis(300)));
        // After applying, the same content is quiet.
        d.mark_applied(content_hash(b"v2"));
        assert!(!d.observe(content_hash(b"v2"), start + Duration::from_millis(400)));
    }

    #[test]
    fn debouncer_resets_when_the_content_keeps_changing() {
        let start = Instant::now();
        let mut d = Debouncer::new(content_hash(b"v1"));
        assert!(!d.observe(content_hash(b"v2"), start));
        // A different hash restarts the quiet period.
        assert!(!d.observe(content_hash(b"v3"), start + Duration::from_millis(200)));
        assert!(!d.observe(content_hash(b"v3"), start + Duration::from_millis(400)));
        // Only after 300 ms of stability on v3 does it fire.
        assert!(d.observe(content_hash(b"v3"), start + Duration::from_millis(500)));
    }
}
