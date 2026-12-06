//! Per-session tunnel health store (#4).
//!
//! The client probes each tunnel's local backend and reports state
//! changes (`healthy` / `unhealthy`) over the control stream. This
//! module stores one entry per tunnel registered on the session, plus
//! the definition hash the client sent at registration. It is the
//! single source the ingress gateways consult before accepting a
//! visitor connection, and the dashboard snapshot reads it for the
//! `health` field of each tunnel.
//!
//! Rules:
//! - A tunnel starts `unknown` and keeps that state until the first
//!   report; the server never guesses. A session that never reports
//!   (old client, or no `healthCheck` configured) leaves every tunnel
//!   `unknown`.
//! - Only reports for tunnels this session registered are accepted,
//!   and only the states a client may send (`healthy` / `unhealthy`).
//!   Anything else is ignored, never stored.
//! - When a tunnel is re-registered with a changed definition
//!   (different service or health check) the stored state resets to
//!   `unknown`: the old probe results describe a backend that no
//!   longer exists. An unchanged re-registration keeps its state.
//! - Reports are rate-limited per session (60/min): a misbehaving or
//!   compromised client cannot flood the server with reports; a
//!   rejected report is only logged, the session is not kicked.
//! - One entry per registered tunnel — bounded by the server's
//!   `maxTunnelsPerClient` — so the store cannot grow without bound.

use orbien_core::msg::HealthState;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Capability the server advertises in `LoginResp` (#4) and the client
/// advertises in `Login`. The client sends `HealthReport` only when
/// the server advertised it, so a new client never sends an unknown
/// message to an old server. The client crate carries its own copy of
/// this string; the two must match.
pub const CAPABILITY_HEALTH_REPORT_V1: &str = "health-report-v1";

/// How many health reports one session may send per minute (#4).
/// Reports only fire on state changes (plus once after login), so a
/// well-behaved client sends a handful per hour; 60/min leaves ample
/// headroom while bounding a flood.
pub const HEALTH_REPORTS_PER_MINUTE: u32 = 60;

/// Per-tunnel health entry: the last reported state and the
/// definition hash from `NewTunnel`.
#[derive(Debug, Clone)]
pub struct TunnelHealth {
    pub state: HealthState,
    /// Hash of the registered definition (service + health check);
    /// see `definition_hash`.
    pub def_hash: u64,
}

impl TunnelHealth {
    fn new(def_hash: u64) -> Self {
        Self {
            state: HealthState::Unknown,
            def_hash,
        }
    }
}

/// Per-session health table, owned by `Control` (#4).
#[derive(Debug)]
pub struct HealthStore {
    entries: HashMap<String, TunnelHealth>,
    /// Reports seen in the current minute window, for the rate limit.
    reports_this_minute: u32,
    /// Start of the current rate-limit window.
    window_start: Instant,
}

impl HealthStore {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            reports_this_minute: 0,
            window_start: Instant::now(),
        }
    }

    /// Register a tunnel (called on `NewTunnel`, before the tunnel is
    /// started). An unchanged re-registration keeps the stored state;
    /// a changed definition resets it to `unknown`.
    pub fn note_registered(&mut self, name: &str, def_hash: u64) {
        match self.entries.get_mut(name) {
            Some(entry) if entry.def_hash == def_hash => {}
            _ => {
                self.entries
                    .insert(name.to_string(), TunnelHealth::new(def_hash));
            }
        }
    }

    /// Drop a tunnel's entry (called when the tunnel is closed).
    pub fn note_closed(&mut self, name: &str) {
        self.entries.remove(name);
    }

    /// Current health of a tunnel: `unknown` when never registered or
    /// never reported.
    pub fn state(&self, name: &str) -> HealthState {
        self.entries
            .get(name)
            .map(|e| e.state)
            .unwrap_or(HealthState::Unknown)
    }

    /// Apply a client report. Returns `Some(new_state)` when the
    /// stored state actually changed, `None` when the report was
    /// ignored (unknown tunnel, unreportable state, rate limit) or a
    /// no-op repeat.
    pub fn apply_report(&mut self, name: &str, state: HealthState) -> Option<HealthState> {
        // Only the states a client may send; `unknown` / `offline` are
        // server-side only and are never stored from a report.
        if !matches!(state, HealthState::Healthy | HealthState::Unhealthy) {
            tracing::debug!(tunnel = %name, "ignoring health report with unreportable state");
            return None;
        }
        // Snapshot the current state first (the shared borrow ends
        // here), so the rate-limit check below can borrow `self`.
        let Some(current) = self.entries.get(name).map(|e| e.state) else {
            tracing::debug!(tunnel = %name, "ignoring health report for unregistered tunnel");
            return None;
        };
        if current == state {
            return None;
        }
        if !self.rate_limit_ok() {
            tracing::warn!(tunnel = %name, "health report rate limit exceeded, ignoring");
            return None;
        }
        if let Some(entry) = self.entries.get_mut(name) {
            entry.state = state;
        }
        Some(state)
    }

    /// Snapshot for the dashboard: (name, state) for every tunnel this
    /// session registered. The caller decides how to merge it with the
    /// tunnel list.
    pub fn snapshot(&self) -> Vec<(String, HealthState)> {
        self.entries
            .iter()
            .map(|(name, entry)| (name.clone(), entry.state))
            .collect()
    }

    fn rate_limit_ok(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.window_start) >= Duration::from_secs(60) {
            self.window_start = now;
            self.reports_this_minute = 0;
        }
        if self.reports_this_minute >= HEALTH_REPORTS_PER_MINUTE {
            return false;
        }
        self.reports_this_minute += 1;
        true
    }
}

impl Default for HealthStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Hash of the registered definition (#4): the service address plus
/// the health-check settings, so a re-registration with a changed
/// definition can be told from an unchanged one. The hash is
/// process-local (DefaultHasher) — it is never persisted or compared
/// across restarts, only within one session's lifetime.
pub fn definition_hash(
    service: &str,
    health_check: &Option<orbien_core::config::HealthCheckConfig>,
) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    service.hash(&mut hasher);
    if let Some(hc) = health_check {
        hc.probe_type.hash(&mut hasher);
        hc.interval_secs.hash(&mut hasher);
        hc.timeout_secs.hash(&mut hasher);
        hc.unhealthy_threshold.hash(&mut hasher);
        hc.healthy_threshold.hash(&mut hasher);
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbien_core::config::HealthCheckConfig;

    #[test]
    fn unknown_until_first_report() {
        let mut store = HealthStore::new();
        assert_eq!(store.state("web"), HealthState::Unknown);
        store.note_registered("web", 1);
        assert_eq!(store.state("web"), HealthState::Unknown);
    }

    #[test]
    fn report_stores_state_and_ignores_repeats() {
        let mut store = HealthStore::new();
        store.note_registered("web", 1);
        assert_eq!(
            store.apply_report("web", HealthState::Healthy),
            Some(HealthState::Healthy)
        );
        assert_eq!(store.state("web"), HealthState::Healthy);
        assert_eq!(store.apply_report("web", HealthState::Healthy), None);
        assert_eq!(
            store.apply_report("web", HealthState::Unhealthy),
            Some(HealthState::Unhealthy)
        );
    }

    #[test]
    fn report_for_unregistered_tunnel_ignored() {
        let mut store = HealthStore::new();
        assert_eq!(store.apply_report("ghost", HealthState::Healthy), None);
        assert_eq!(store.state("ghost"), HealthState::Unknown);
    }

    #[test]
    fn report_with_unreportable_state_ignored() {
        let mut store = HealthStore::new();
        store.note_registered("web", 1);
        assert_eq!(store.apply_report("web", HealthState::Unknown), None);
        assert_eq!(store.apply_report("web", HealthState::Offline), None);
        assert_eq!(store.state("web"), HealthState::Unknown);
    }

    #[test]
    fn unchanged_reregistration_keeps_state_changed_resets() {
        let mut store = HealthStore::new();
        store.note_registered("web", 1);
        store.apply_report("web", HealthState::Healthy);
        store.note_registered("web", 1);
        assert_eq!(store.state("web"), HealthState::Healthy);
        store.note_registered("web", 2);
        assert_eq!(store.state("web"), HealthState::Unknown);
    }

    #[test]
    fn close_drops_entry() {
        let mut store = HealthStore::new();
        store.note_registered("web", 1);
        store.apply_report("web", HealthState::Healthy);
        store.note_closed("web");
        assert_eq!(store.state("web"), HealthState::Unknown);
    }

    #[test]
    fn rate_limit_caps_reports_per_minute() {
        let mut store = HealthStore::new();
        store.note_registered("web", 1);
        // 60 reports: alternate states so every report is a change.
        for i in 0..HEALTH_REPORTS_PER_MINUTE {
            let state = if i % 2 == 0 {
                HealthState::Healthy
            } else {
                HealthState::Unhealthy
            };
            assert!(store.apply_report("web", state).is_some(), "report {i}");
        }
        // The 61st report is dropped even though it is a change.
        assert_eq!(store.apply_report("web", HealthState::Healthy), None);
        assert_eq!(store.state("web"), HealthState::Unhealthy);
    }

    #[test]
    fn definition_hash_distinguishes_service_and_settings() {
        let h1 = definition_hash("127.0.0.1:8080", &None);
        let h2 = definition_hash("127.0.0.1:8080", &None);
        let h3 = definition_hash("127.0.0.1:8081", &None);
        let h4 = definition_hash("127.0.0.1:8080", &Some(HealthCheckConfig::default()));
        let hc = HealthCheckConfig {
            interval_secs: 30,
            ..Default::default()
        };
        let h5 = definition_hash("127.0.0.1:8080", &Some(hc));
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_ne!(h1, h4);
        assert_ne!(h4, h5);
    }
}
