//! Backend health probing (#4).
//!
//! The client probes each tunnel's local `service` with a TCP connect
//! and reports state changes to the server over the control stream.
//! The probe loop and the hysteresis state machine live here; the
//! server only stores the reported state and gates new visitor
//! connections on it. A tunnel with no `healthCheck` configured is
//! never probed and its health stays `unknown` server-side.

use orbien_core::config::HealthCheckConfig;
use orbien_core::msg::{HealthReport, HealthState, Message};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Capability the client advertises in `Login` (#4) and the server
/// advertises in `LoginResp`. The client sends `HealthReport` only
/// when the server advertised it, so a new client never sends an
/// unknown message to an old server.
pub const CAPABILITY_HEALTH_REPORT_V1: &str = "health-report-v1";

/// Hysteresis state machine for one tunnel's probes (#4). Pure: no
/// clock, no I/O — feed probe results, get state changes.
///
/// - `unknown` → `healthy` on the first success.
/// - `healthy` → `unhealthy` only after `unhealthy_threshold`
///   consecutive failures, not before.
/// - `unhealthy` → `healthy` only after `healthy_threshold`
///   consecutive successes; a single success while unhealthy does not
///   flip the state, and a failure in between resets the success
///   counter.
/// - A probe timeout counts as a failure; the caller maps it to
///   `false` before feeding it here.
#[derive(Debug, Clone)]
pub struct HealthStateMachine {
    cfg: HealthCheckConfig,
    state: HealthState,
    consecutive_failures: u32,
    consecutive_successes: u32,
}

impl HealthStateMachine {
    pub fn new(cfg: HealthCheckConfig) -> Self {
        Self {
            cfg,
            state: HealthState::Unknown,
            consecutive_failures: 0,
            consecutive_successes: 0,
        }
    }

    /// Feed one probe result. Returns `Some(new_state)` when the
    /// reported state changes, else `None`.
    pub fn on_probe(&mut self, success: bool) -> Option<HealthState> {
        if success {
            self.consecutive_failures = 0;
            match self.state {
                HealthState::Unknown => {
                    self.state = HealthState::Healthy;
                    self.consecutive_successes = 0;
                    Some(HealthState::Healthy)
                }
                HealthState::Unhealthy => {
                    self.consecutive_successes = self.consecutive_successes.saturating_add(1);
                    if self.consecutive_successes >= self.cfg.healthy_threshold {
                        self.state = HealthState::Healthy;
                        self.consecutive_successes = 0;
                        Some(HealthState::Healthy)
                    } else {
                        None
                    }
                }
                // Healthy (or Offline, which the prober never holds):
                // nothing to count.
                _ => {
                    self.consecutive_successes = 0;
                    None
                }
            }
        } else {
            self.consecutive_successes = 0;
            match self.state {
                HealthState::Unhealthy => {
                    self.consecutive_failures = 0;
                    None
                }
                _ => {
                    self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                    if self.consecutive_failures >= self.cfg.unhealthy_threshold {
                        self.state = HealthState::Unhealthy;
                        self.consecutive_failures = 0;
                        Some(HealthState::Unhealthy)
                    } else {
                        None
                    }
                }
            }
        }
    }
}

/// Probe one tunnel's backend until `cancel` fires. Probes immediately,
/// then once per `interval_secs`; each probe is a TCP connect bounded
/// by `timeout_secs` (a timeout counts as a failure). State changes
/// are sent on `tx`; a full channel blocks briefly, which is fine —
/// reports are rare and the forwarder drains them promptly.
pub async fn run_probe_loop(
    tunnel_name: String,
    service_addr: String,
    cfg: HealthCheckConfig,
    cancel: CancellationToken,
    tx: mpsc::Sender<HealthReport>,
) {
    let mut machine = HealthStateMachine::new(cfg.clone());
    let interval = Duration::from_secs(cfg.interval_secs.max(1));
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    loop {
        let ok = probe_once(&service_addr, timeout).await;
        if let Some(state) = machine.on_probe(ok) {
            tracing::info!(
                tunnel = %tunnel_name,
                state = state.as_str(),
                "health state changed"
            );
            let report = HealthReport {
                tunnel_name: tunnel_name.clone(),
                state,
            };
            tokio::select! {
                _ = cancel.cancelled() => return,
                res = tx.send(report) => {
                    if res.is_err() {
                        return;
                    }
                }
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(interval) => {}
        }
    }
}

/// One TCP connect probe. Returns `true` when the backend accepted
/// the connection within the timeout; anything else (refused, DNS
/// failure, timeout) is a failed probe. The socket is closed
/// immediately — the probe only checks reachability.
async fn probe_once(service_addr: &str, timeout: Duration) -> bool {
    match tokio::time::timeout(timeout, TcpStream::connect(service_addr)).await {
        Ok(Ok(_stream)) => true,
        Ok(Err(e)) => {
            tracing::debug!(addr = %service_addr, error = %e, "health probe failed");
            false
        }
        Err(_) => {
            tracing::debug!(addr = %service_addr, "health probe timed out");
            false
        }
    }
}

/// Serialize one report for the control stream. Split out so the
/// forwarder in `control::session` stays a one-liner.
pub fn report_message(report: HealthReport) -> Message {
    Message::HealthReport(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(unhealthy: u32, healthy: u32) -> HealthCheckConfig {
        HealthCheckConfig {
            unhealthy_threshold: unhealthy,
            healthy_threshold: healthy,
            ..HealthCheckConfig::default()
        }
    }

    #[test]
    fn unknown_becomes_healthy_on_first_success() {
        let mut m = HealthStateMachine::new(cfg(3, 2));
        assert_eq!(m.on_probe(true), Some(HealthState::Healthy));
        // Further successes change nothing.
        assert_eq!(m.on_probe(true), None);
    }

    #[test]
    fn healthy_becomes_unhealthy_only_after_threshold_failures() {
        let mut m = HealthStateMachine::new(cfg(3, 2));
        assert_eq!(m.on_probe(true), Some(HealthState::Healthy));
        // The first two failures flip nothing (both None); only the
        // third — the threshold — reports Unhealthy.
        assert_eq!(m.on_probe(false), None);
        assert_eq!(m.on_probe(false), None);
        assert_eq!(m.on_probe(false), Some(HealthState::Unhealthy));
    }

    #[test]
    fn unknown_needs_threshold_failures_to_go_unhealthy() {
        let mut m = HealthStateMachine::new(cfg(3, 2));
        assert_eq!(m.on_probe(false), None);
        assert_eq!(m.on_probe(false), None);
        assert_eq!(m.on_probe(false), Some(HealthState::Unhealthy));
    }

    #[test]
    fn unhealthy_needs_threshold_successes_to_recover() {
        let mut m = HealthStateMachine::new(cfg(3, 2));
        assert_eq!(m.on_probe(true), Some(HealthState::Healthy));
        for _ in 0..3 {
            m.on_probe(false);
        }
        // One success does not flip it.
        assert_eq!(m.on_probe(true), None);
        assert_eq!(m.on_probe(true), Some(HealthState::Healthy));
    }

    #[test]
    fn failure_between_successes_resets_recovery_counter() {
        let mut m = HealthStateMachine::new(cfg(3, 2));
        assert_eq!(m.on_probe(true), Some(HealthState::Healthy));
        for _ in 0..3 {
            m.on_probe(false);
        }
        assert_eq!(m.on_probe(true), None);
        assert_eq!(m.on_probe(false), None);
        // The success before the failure no longer counts: one more
        // success is still not enough, the second one flips it.
        assert_eq!(m.on_probe(true), None);
        assert_eq!(m.on_probe(true), Some(HealthState::Healthy));
    }

    #[test]
    fn success_between_failures_resets_failure_counter() {
        let mut m = HealthStateMachine::new(cfg(3, 2));
        assert_eq!(m.on_probe(true), Some(HealthState::Healthy));
        assert_eq!(m.on_probe(false), None);
        assert_eq!(m.on_probe(false), None);
        assert_eq!(m.on_probe(true), None);
        // Two failures after the success do not reach the threshold —
        // the success reset the counter — only the third flips it.
        assert_eq!(m.on_probe(false), None);
        assert_eq!(m.on_probe(false), None);
        assert_eq!(m.on_probe(false), Some(HealthState::Unhealthy));
    }
}
