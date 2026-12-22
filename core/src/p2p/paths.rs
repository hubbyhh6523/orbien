//! Multipath selection state machine for the Direct channel
//! (tsubasa-borrow P3, clean-room mechanism implementation).
//!
//! A Direct session may hold several candidate flows (local
//! socket x peer candidate). Data rides the active flow; a
//! rotating trial flow is probed continuously so a better path
//! is noticed without spraying data everywhere. Switching is
//! deliberately sticky: a challenger must beat the active flow
//! by a clear margin (loss difference over the threshold, or
//! much lower RTT at similar loss) for several consecutive
//! evaluations before traffic moves, so one lucky probe never
//! flaps the session.
//!
//! Pure logic, no sockets and no clock: callers feed probe
//! outcomes (`Some(rtt)` for an acked probe, `None` for a lost
//! one) and read back the active flow. That keeps the policy
//! unit-testable with simulated loss, which matters because
//! the dev VM cannot send UDP at all.

use std::time::Duration;

/// Loss-rate difference (absolute, 0..=1) a challenger must
/// beat the active flow by to count as clearly better.
pub const SWITCH_LOSS_MARGIN: f64 = 0.05;
/// Consecutive qualifying evaluations before a switch.
pub const SWITCH_SUSTAIN_WINDOWS: u32 = 5;
/// Minimum probe outcomes on a flow before it can challenge.
pub const MIN_SAMPLES: u64 = 5;
const EWMA_ALPHA: f64 = 0.2;
/// Loss reacts faster than RTT so a recovered flow stops
/// looking lossy within a few probes (anti-flap).
const LOSS_EWMA_ALPHA: f64 = 0.5;

#[derive(Debug, Clone, Default)]
pub struct FlowStats {
    pub sent: u64,
    pub acked: u64,
    loss_ewma: f64,
    rtt_ewma_ms: Option<f64>,
}

impl FlowStats {
    pub fn loss_rate(&self) -> f64 {
        self.loss_ewma
    }
    pub fn rtt_ms(&self) -> Option<f64> {
        self.rtt_ewma_ms
    }
    fn record(&mut self, outcome: Option<Duration>) {
        self.sent += 1;
        let lost = if outcome.is_some() { 0.0 } else { 1.0 };
        if self.sent == 1 {
            self.loss_ewma = lost;
        } else {
            self.loss_ewma += LOSS_EWMA_ALPHA * (lost - self.loss_ewma);
        }
        if let Some(rtt) = outcome {
            self.acked += 1;
            let ms = rtt.as_secs_f64() * 1000.0;
            self.rtt_ewma_ms = Some(match self.rtt_ewma_ms {
                Some(prev) => prev + EWMA_ALPHA * (ms - prev),
                None => ms,
            });
        }
    }
    /// Lower is better. Loss dominates: 5% loss outweighs any
    /// plausible RTT difference on these links.
    fn score(&self) -> f64 {
        self.loss_ewma * 10_000.0 + self.rtt_ewma_ms.unwrap_or(1_000.0)
    }
}

#[derive(Debug, Clone)]
pub struct PathSelector {
    flows: Vec<FlowStats>,
    active: usize,
    challenger: Option<usize>,
    challenger_wins: u32,
    trial_cursor: usize,
    pub switches: u64,
}

impl PathSelector {
    pub fn new(flow_count: usize) -> Self {
        assert!(flow_count >= 1, "at least one flow");
        Self {
            flows: vec![FlowStats::default(); flow_count],
            active: 0,
            challenger: None,
            challenger_wins: 0,
            trial_cursor: 0,
            switches: 0,
        }
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }
    pub fn active(&self) -> usize {
        self.active
    }
    pub fn stats(&self, flow: usize) -> &FlowStats {
        &self.flows[flow]
    }

    /// Next non-active flow to probe, rotating so every
    /// candidate gets measured. `None` in single-path mode.
    pub fn next_trial(&mut self) -> Option<usize> {
        if self.flows.len() < 2 {
            return None;
        }
        for _ in 0..self.flows.len() {
            self.trial_cursor = (self.trial_cursor + 1) % self.flows.len();
            if self.trial_cursor != self.active {
                return Some(self.trial_cursor);
            }
        }
        None
    }

    /// Feed one probe outcome; returns the active flow after
    /// any switch this outcome triggered.
    pub fn record(&mut self, flow: usize, outcome: Option<Duration>) -> usize {
        self.flows[flow].record(outcome);
        self.evaluate(flow);
        self.active
    }

    fn clearly_better(&self, cand: usize) -> bool {
        let active = &self.flows[self.active];
        let c = &self.flows[cand];
        if c.sent < MIN_SAMPLES {
            return false;
        }
        // Active flow with no samples yet (just switched):
        // give it time to prove itself before judging.
        if active.sent < MIN_SAMPLES {
            return false;
        }
        if active.loss_rate() - c.loss_rate() > SWITCH_LOSS_MARGIN {
            return true;
        }
        // Similar loss: only a large RTT win justifies moving.
        (c.loss_rate() - active.loss_rate()).abs() <= SWITCH_LOSS_MARGIN
            && matches!((c.rtt_ms(), active.rtt_ms()), (Some(cr), Some(ar)) if cr < ar * 0.7)
            && c.score() < active.score()
    }

    fn evaluate(&mut self, recorded: usize) {
        if self.flows.len() < 2 {
            return;
        }
        let best = (0..self.flows.len())
            .filter(|&i| i != self.active && self.clearly_better(i))
            .min_by(|&a, &b| {
                self.flows[a]
                    .score()
                    .partial_cmp(&self.flows[b].score())
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
        match best {
            Some(cand) if self.challenger == Some(cand) => {
                // Sustain counts challenger samples only: a
                // burst of active-flow outcomes (e.g. its
                // recovery acks) must not complete the window
                // on stale challenger stats.
                if recorded == cand {
                    self.challenger_wins += 1;
                }
                if self.challenger_wins >= SWITCH_SUSTAIN_WINDOWS {
                    self.active = cand;
                    self.switches += 1;
                    self.challenger = None;
                    self.challenger_wins = 0;
                    // Fresh comparison baseline for the new
                    // active flow; stale stats would make it
                    // look artificially good/bad vs challengers.
                    self.flows[cand] = FlowStats::default();
                }
            }
            Some(cand) => {
                self.challenger = Some(cand);
                self.challenger_wins = 1;
            }
            None => {
                self.challenger = None;
                self.challenger_wins = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack(ms: u64) -> Option<Duration> {
        Some(Duration::from_millis(ms))
    }

    #[test]
    fn single_path_never_switches_or_trials() {
        let mut s = PathSelector::new(1);
        for _ in 0..100 {
            assert_eq!(s.record(0, None), 0);
        }
        assert_eq!(s.next_trial(), None);
        assert_eq!(s.switches, 0);
    }

    #[test]
    fn trial_rotates_over_non_active() {
        let mut s = PathSelector::new(3);
        let trials: Vec<usize> = (0..4).map(|_| s.next_trial().unwrap()).collect();
        assert_eq!(trials, vec![1, 2, 1, 2]);
    }

    /// Simulated dual-path: active loses 20%, trial is clean.
    /// Traffic must move to the clean path, but only after the
    /// sustain window, not on the first good probe.
    #[test]
    fn switches_to_low_loss_path_after_sustain() {
        let mut s = PathSelector::new(2);
        // Build history: flow0 20% loss, flow1 clean, same RTT.
        for i in 0..40 {
            s.record(0, if i % 5 == 0 { None } else { ack(70) });
            s.record(1, ack(70));
        }
        assert_eq!(s.active(), 1, "moved off the lossy path");
        assert_eq!(s.switches, 1);
    }

    #[test]
    fn brief_challenger_blip_does_not_flap() {
        let mut s = PathSelector::new(2);
        for _ in 0..20 {
            s.record(0, ack(70));
            s.record(1, ack(70));
        }
        // Active loses one probe, then recovers: EWMA blip
        // must not complete the sustain window.
        s.record(0, None);
        for _ in 0..20 {
            s.record(0, ack(70));
            s.record(1, ack(70));
        }
        assert_eq!(s.active(), 0);
        assert_eq!(s.switches, 0);
    }

    #[test]
    fn large_rtt_win_at_equal_loss_switches() {
        let mut s = PathSelector::new(2);
        for _ in 0..40 {
            s.record(0, ack(300));
            s.record(1, ack(60));
        }
        assert_eq!(s.active(), 1);
    }

    #[test]
    fn small_rtt_difference_stays() {
        let mut s = PathSelector::new(2);
        for _ in 0..40 {
            s.record(0, ack(70));
            s.record(1, ack(60));
        }
        assert_eq!(s.active(), 0, "14% RTT win is not worth a switch");
        assert_eq!(s.switches, 0);
    }

    #[test]
    fn unmeasured_challenger_cannot_win() {
        let mut s = PathSelector::new(2);
        for _ in 0..30 {
            s.record(0, None); // active totally lossy
        }
        s.record(1, ack(10)); // one lucky probe
        assert_eq!(s.active(), 0, "needs MIN_SAMPLES first");
    }
}
