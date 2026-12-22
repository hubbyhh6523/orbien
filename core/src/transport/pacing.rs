//! Egress pacing for the P2P direct channel (tsubasa-borrow P1).
//!
//! Pure logic with a virtual clock (callers pass `now` as a
//! monotonic [`Duration`] since channel start) so every piece is
//! unit-testable without sleeping:
//!
//! - [`TokenBucket`] smooths bursts to a configured rate instead
//!   of shrinking any window: queueing delay on the path comes
//!   mostly from bursts filling middlebox queues, and spreading
//!   the same bytes evenly removes most of it at no throughput
//!   cost.
//! - [`DelayGradient`] only corrects the rate ceiling: queueing
//!   delay = current RTT - baseline (window minimum) RTT. Above
//!   the target it cuts the rate proportionally
//!   ((baseline+target)/rtt, at most once per RTT epoch so
//!   one standing queue cannot be cut repeatedly), below it
//!   probes up +10% per sample (auto starts at 1 MiB/s; no
//!   slow-start doubling -- overshooting link rate before
//!   the first queueing sample returns builds a standing
//!   KCP queue that collapses throughput). In
//!   compete mode (default) it
//!   does not yield to cross traffic that fills the queue: the
//!   ceiling may probe above measured throughput. With compete
//!   off the ceiling is capped at measured throughput x 1.1.
//! - [`DrrScheduler`] is a per-stream deficit-round-robin fair
//!   queue for the writer egress, so one bulk stream cannot
//!   monopolise the paced rate. (Slow-consumer isolation on the
//!   receive side is already handled by per-stream credit;
//!   this is send-side fairness only.)

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

/// Parsed `[p2p] pacing` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacingMode {
    Off,
    Auto,
    /// Fixed ceiling in bytes/sec; the delay gradient may still
    /// lower the effective rate below it under queueing.
    Fixed(u64),
}

impl PacingMode {
    /// `"off"` | `"auto"` | `"<rate>"` where rate accepts plain
    /// bytes/sec or a suffix: `k`/`m`/`g` = KiB/MiB/GiB per sec,
    /// `kbps`/`mbps`/`gbps` = decimal bits per sec.
    pub fn parse(s: &str) -> Result<Self, String> {
        let v = s.trim().to_ascii_lowercase();
        match v.as_str() {
            "" | "off" | "false" | "0" => return Ok(Self::Off),
            "auto" => return Ok(Self::Auto),
            _ => {}
        }
        let (num, mult, bits) = if let Some(n) = v.strip_suffix("gbps") {
            (n, 1_000_000_000f64, true)
        } else if let Some(n) = v.strip_suffix("mbps") {
            (n, 1_000_000f64, true)
        } else if let Some(n) = v.strip_suffix("kbps") {
            (n, 1_000f64, true)
        } else if let Some(n) = v.strip_suffix('g') {
            (n, (1u64 << 30) as f64, false)
        } else if let Some(n) = v.strip_suffix('m') {
            (n, (1u64 << 20) as f64, false)
        } else if let Some(n) = v.strip_suffix('k') {
            (n, (1u64 << 10) as f64, false)
        } else {
            (v.as_str(), 1f64, false)
        };
        let n: f64 = num
            .trim()
            .parse()
            .map_err(|_| format!("invalid pacing rate {s:?}"))?;
        if !n.is_finite() || n <= 0.0 {
            return Err(format!("invalid pacing rate {s:?}"));
        }
        let bytes = n * mult / if bits { 8.0 } else { 1.0 };
        if bytes < 1.0 || bytes > (1u64 << 40) as f64 {
            return Err(format!("pacing rate {s:?} out of range"));
        }
        Ok(Self::Fixed(bytes as u64))
    }

    pub fn is_off(self) -> bool {
        matches!(self, Self::Off)
    }
}

/// Token bucket over a virtual clock. Burst capacity is one
/// max-size frame so a single frame is never split by pacing,
/// but back-to-back frames are spread at the rate.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate_bps: u64,
    burst: u64,
    tokens: f64,
    last: Duration,
}

impl TokenBucket {
    pub fn new(rate_bps: u64, burst: u64, now: Duration) -> Self {
        Self {
            rate_bps: rate_bps.max(1),
            burst: burst.max(1),
            tokens: burst as f64,
            last: now,
        }
    }

    pub fn set_rate(&mut self, rate_bps: u64, now: Duration) {
        self.refill(now);
        self.rate_bps = rate_bps.max(1);
    }

    pub fn rate(&self) -> u64 {
        self.rate_bps
    }

    fn refill(&mut self, now: Duration) {
        if now > self.last {
            let add = (now - self.last).as_secs_f64() * self.rate_bps as f64;
            self.tokens = (self.tokens + add).min(self.burst as f64);
            self.last = now;
        }
    }

    /// How long until `bytes` may be sent (zero = send now).
    /// Does not consume; pair with [`Self::consume`].
    pub fn wait_for(&mut self, bytes: usize, now: Duration) -> Duration {
        self.refill(now);
        let need = bytes as f64 - self.tokens;
        if need <= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(need / self.rate_bps as f64)
        }
    }

    pub fn consume(&mut self, bytes: usize, now: Duration) {
        self.refill(now);
        // May go negative for an oversized frame; the debt is
        // repaid by refill before the next frame goes out.
        self.tokens -= bytes as f64;
    }
}

/// Delay-gradient rate controller. Feed one RTT sample per
/// ping/pong (existing channel heartbeat; no extra probes) plus
/// the measured send throughput over the recent window.
#[derive(Debug, Clone)]
pub struct DelayGradient {
    rate_bps: u64,
    ceiling_bps: u64,
    target: Duration,
    compete: bool,
    baseline_rtt: Option<Duration>,
    baseline_at: Duration,
    /// Earliest time of the next decrease: one cut per RTT
    /// epoch, so samples of the same standing queue do not
    /// halve the rate repeatedly into the floor.
    next_decrease_at: Duration,
}

impl DelayGradient {
    /// Auto mode starts here (8 Mbps) and probes +10% per
    /// sample. No slow-start doubling: netns retest showed
    /// doubling past link rate before the first queueing
    /// sample returns dumps a standing queue into KCP's
    /// send buffer, RTT inflates to seconds, and throughput
    /// collapses to window/RTT. At the 250ms sample cadence
    /// +10% reaches 20 Mbps in ~2.5s, fast enough.
    pub const AUTO_INITIAL_BPS: u64 = 1024 * 1024;
    pub const MIN_BPS: u64 = 16 * 1024;
    /// Baseline RTT window: re-baseline at least this often so a
    /// route change does not pin a stale minimum forever.
    const BASELINE_WINDOW: Duration = Duration::from_secs(30);

    pub fn new(mode: PacingMode, target: Duration, compete: bool) -> Self {
        let (rate, ceiling) = match mode {
            PacingMode::Fixed(r) => (r, r),
            _ => (Self::AUTO_INITIAL_BPS, u64::MAX),
        };
        Self {
            rate_bps: rate,
            ceiling_bps: ceiling,
            target,
            compete,
            baseline_rtt: None,
            baseline_at: Duration::ZERO,
            next_decrease_at: Duration::ZERO,
        }
    }

    pub fn rate(&self) -> u64 {
        self.rate_bps
    }

    /// One RTT sample. `measured_bps` is recent egress
    /// throughput (0 = unknown). Returns the new rate.
    pub fn on_rtt(&mut self, rtt: Duration, measured_bps: u64, now: Duration) -> u64 {
        match self.baseline_rtt {
            None => {
                self.baseline_rtt = Some(rtt);
                self.baseline_at = now;
            }
            Some(base) if rtt < base => {
                self.baseline_rtt = Some(rtt);
                self.baseline_at = now;
            }
            Some(_) if now.saturating_sub(self.baseline_at) > Self::BASELINE_WINDOW => {
                self.baseline_rtt = Some(rtt);
                self.baseline_at = now;
            }
            _ => {}
        }
        let queue = rtt.saturating_sub(self.baseline_rtt.unwrap_or(rtt));
        // In-band ping rides behind the in-flight credit
        // window (up to 512 KiB of data already queued in
        // KCP), so measured queueing has a floor of roughly
        // half-window / throughput even on an empty path.
        // A target below that floor is unreachable: the
        // controller cuts to the rate floor and RTT inflates
        // to seconds (netns collapse). Floor the effective
        // target at that in-flight drain time; only queueing
        // beyond it is path queueing worth cutting for.
        let target = if measured_bps > 0 {
            let inflight_drain =
                Duration::from_secs_f64((256 * 1024) as f64 / measured_bps as f64);
            self.target.max(inflight_drain)
        } else {
            self.target
        };
        if queue > target && now < self.next_decrease_at {
            // Same queue episode as the last cut: hold. The
            // backlog ahead of this sample was queued before
            // the cut took effect, so it says nothing new.
        } else if queue > target {
            self.next_decrease_at = now + rtt.min(Duration::from_secs(2));
            // Vegas-style proportional cut: scale the rate by
            // (baseline+target)/rtt so a queue far over target
            // drains in about one epoch instead of halving
            // repeatedly while RTT inflates. Bounded to -90%.
            let base = self.baseline_rtt.unwrap_or(rtt).as_secs_f64();
            let factor = ((base + target.as_secs_f64()) / rtt.as_secs_f64()).clamp(0.1, 0.95);
            self.rate_bps = ((self.rate_bps as f64 * factor) as u64).max(Self::MIN_BPS);
        } else {
            self.rate_bps = ((self.rate_bps as f64 * 1.1) as u64).max(Self::MIN_BPS);
        }
        // Ceiling: fixed mode never exceeds the configured rate.
        // Auto + compete probes freely; auto without compete is
        // capped at measured x 1.1 so it yields to cross traffic.
        let cap = if self.ceiling_bps != u64::MAX {
            self.ceiling_bps
        } else if !self.compete && measured_bps > 0 {
            (measured_bps as f64 * 1.1) as u64
        } else {
            u64::MAX
        };
        self.rate_bps = self.rate_bps.min(cap).max(Self::MIN_BPS);
        self.rate_bps
    }
}

/// Deficit round robin over per-stream queues. Quantum is one
/// typical TCP chunk; deficit carries across rounds so large
/// frames are not starved by small ones.
#[derive(Debug)]
pub struct DrrScheduler<T> {
    queues: HashMap<u32, VecDeque<T>>,
    order: VecDeque<u32>,
    deficit: HashMap<u32, i64>,
    quantum: i64,
    len: usize,
}

impl<T> DrrScheduler<T> {
    pub fn new(quantum: usize) -> Self {
        Self {
            queues: HashMap::new(),
            order: VecDeque::new(),
            deficit: HashMap::new(),
            quantum: quantum.max(1) as i64,
            len: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push(&mut self, stream: u32, item: T) {
        let q = self.queues.entry(stream).or_default();
        if q.is_empty() && !self.order.contains(&stream) {
            self.order.push_back(stream);
        }
        q.push_back(item);
        self.len += 1;
    }

    /// Pop the next item in DRR order; `size` is its byte cost.
    pub fn pop(&mut self, size: impl Fn(&T) -> usize) -> Option<(u32, T)> {
        loop {
            let stream = *self.order.front()?;
            let empty = self.queues.get(&stream).is_none_or(|q| q.is_empty());
            if empty {
                self.order.pop_front();
                self.deficit.remove(&stream);
                continue;
            }
            let deficit = self.deficit.entry(stream).or_insert(0);
            if *deficit <= 0 {
                *deficit += self.quantum;
            }
            let front_size = size(self.queues[&stream].front().unwrap()) as i64;
            if front_size > *deficit && self.order.len() > 1 {
                // Cannot afford this frame yet; let other streams
                // go first this round, deficit keeps accruing.
                let s = self.order.pop_front().unwrap();
                self.order.push_back(s);
                // Avoid spinning when nobody can afford a frame:
                // if every queued stream is in the same state,
                // the loop still terminates because deficits
                // grow each visit... guard by checking the next
                // stream after a full rotation via deficit sum.
                if self
                    .order
                    .iter()
                    .all(|id| self.deficit.get(id).copied().unwrap_or(0) > 0)
                    && self.order.iter().all(|id| {
                        let q = &self.queues[id];
                        q.front()
                            .map(|f| size(f) as i64 > self.deficit[id])
                            .unwrap_or(false)
                    })
                {
                    // Nobody can afford; send the front anyway
                    // (oversized frame) rather than deadlock.
                    let stream = *self.order.front().unwrap();
                    let item = self.queues.get_mut(&stream).unwrap().pop_front().unwrap();
                    *self.deficit.get_mut(&stream).unwrap() -= size(&item) as i64;
                    self.len -= 1;
                    self.rotate_if_empty(stream);
                    return Some((stream, item));
                }
                continue;
            }
            let item = self.queues.get_mut(&stream).unwrap().pop_front().unwrap();
            *self.deficit.get_mut(&stream).unwrap() -= size(&item) as i64;
            self.len -= 1;
            if self.deficit[&stream] <= 0 {
                let s = self.order.pop_front().unwrap();
                if !self.queues[&s].is_empty() {
                    self.order.push_back(s);
                } else {
                    self.deficit.remove(&s);
                }
            }
            return Some((stream, item));
        }
    }

    fn rotate_if_empty(&mut self, stream: u32) {
        if self.queues.get(&stream).is_none_or(|q| q.is_empty()) {
            self.order.retain(|id| *id != stream);
            self.deficit.remove(&stream);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn parse_modes_and_rates() {
        assert_eq!(PacingMode::parse("off").unwrap(), PacingMode::Off);
        assert_eq!(PacingMode::parse(" AUTO ").unwrap(), PacingMode::Auto);
        assert_eq!(
            PacingMode::parse("1048576").unwrap(),
            PacingMode::Fixed(1048576)
        );
        assert_eq!(PacingMode::parse("4m").unwrap(), PacingMode::Fixed(4 << 20));
        assert_eq!(
            PacingMode::parse("32mbps").unwrap(),
            PacingMode::Fixed(4_000_000)
        );
        assert!(PacingMode::parse("fast").is_err());
        assert!(PacingMode::parse("-1m").is_err());
        assert!(PacingMode::parse("0mbps").is_err());
    }

    #[test]
    fn bucket_spreads_burst_at_rate() {
        // 1 MiB/s, burst 64 KiB: first 64 KiB immediate, next
        // 64 KiB waits ~62.5ms, tokens refill over virtual time.
        let mut b = TokenBucket::new(1 << 20, 64 * 1024, Duration::ZERO);
        assert_eq!(b.wait_for(64 * 1024, Duration::ZERO), Duration::ZERO);
        b.consume(64 * 1024, Duration::ZERO);
        let wait = b.wait_for(64 * 1024, Duration::ZERO);
        assert!(wait > ms(60) && wait < ms(65), "{wait:?}");
        assert_eq!(b.wait_for(64 * 1024, ms(100)), Duration::ZERO);
    }

    #[test]
    fn gradient_steps_down_over_target_and_probes_up_under() {
        let mut g = DelayGradient::new(PacingMode::Fixed(4_000_000), ms(30), true);
        // Baseline 69ms.
        assert_eq!(g.on_rtt(ms(69), 0, Duration::ZERO), 4_000_000);
        // Queue 358ms (427 loaded, >>2x target): proportional
        // cut (69+30)/427 = 0.232.
        let r = g.on_rtt(ms(427), 0, ms(100));
        assert_eq!(r, 927_400);
        // Back under target: +10% probe, capped at fixed ceiling.
        let r = g.on_rtt(ms(80), 0, ms(200));
        assert_eq!(r, 1_020_140);
    }

    #[test]
    fn auto_compete_probes_past_measured_non_compete_caps() {
        let mut compete = DelayGradient::new(PacingMode::Auto, ms(30), true);
        compete.on_rtt(ms(50), 0, Duration::ZERO);
        for i in 1..20 {
            compete.on_rtt(ms(55), 600_000, ms(i * 100));
        }
        assert!(compete.rate() > 660_000, "compete probes past measured*1.1");

        let mut yield_ = DelayGradient::new(PacingMode::Auto, ms(30), false);
        yield_.on_rtt(ms(50), 0, Duration::ZERO);
        for i in 1..20 {
            yield_.on_rtt(ms(55), 600_000, ms(i * 100));
        }
        assert_eq!(yield_.rate(), 660_000, "capped at measured*1.1");
    }

    #[test]
    fn auto_probe_reaches_line_rate_without_overshoot_doubling() {
        // +10% per 250ms sample from 1 MiB/s: >=20 Mbps in
        // ~2.5s, no doubling past link rate into a standing
        // queue (netns collapse regression).
        let mut g = DelayGradient::new(PacingMode::Auto, ms(30), true);
        g.on_rtt(ms(50), 0, Duration::ZERO);
        for i in 1..=10 {
            g.on_rtt(ms(55), 0, ms(i * 250));
        }
        assert!(
            g.rate() >= 2_500_000,
            ">=20 Mbps within 2.5s, got {} B/s",
            g.rate()
        );
        assert!(g.rate() < 3_000_000, "no overshoot doubling");
    }

    #[test]
    fn sustained_queue_cuts_once_per_rtt_epoch_not_to_floor() {
        // Regression (netns 20mbit+25ms): one standing queue
        // (RTT 900ms, baseline 50ms) sampled every 250ms must
        // be cut once per RTT epoch, not per sample; after
        // the proportional cut the queue drains and the rate
        // probes back up instead of pinning the floor.
        let mut g = DelayGradient::new(PacingMode::Auto, ms(30), true);
        g.on_rtt(ms(50), 0, Duration::ZERO);
        for i in 1..=4 {
            g.on_rtt(ms(900), 0, ms(i * 250));
        }
        // One -90% proportional cut from 1 MiB/s, held through
        // the epoch despite three more queueing samples.
        assert_eq!(g.rate(), 115_343);
        // Queue drained: +10% probes recover.
        for i in 5..=14 {
            g.on_rtt(ms(55), 0, ms(i * 250));
        }
        assert!(g.rate() > 250_000, "recovery stalled at {}", g.rate());
    }

    #[test]
    fn inflight_backlog_queueing_does_not_cut_rate() {
        // Netns trace: RTT 281ms on a 50ms baseline at
        // 1.13 MB/s measured is the in-flight credit window
        // draining, not path queueing; cutting for it
        // collapsed throughput. No cut, probe continues.
        let mut g = DelayGradient::new(PacingMode::Auto, ms(30), true);
        g.on_rtt(ms(50), 0, Duration::ZERO);
        let before = g.rate();
        g.on_rtt(ms(281), 1_128_612, ms(250));
        assert!(g.rate() > before, "cut for in-flight backlog");
        // Queueing far beyond in-flight drain still cuts.
        let before = g.rate();
        g.on_rtt(ms(2000), 1_128_612, ms(500));
        assert!(g.rate() < before, "real queueing must cut");
    }

    #[test]
    fn drr_alternates_streams_fairly() {
        let mut d = DrrScheduler::new(32 * 1024);
        for _ in 0..10 {
            d.push(1, 32 * 1024usize);
        }
        d.push(2, 32 * 1024usize);
        // Stream 2's only frame must not wait behind all of
        // stream 1: it comes out second.
        let first = d.pop(|n| *n).unwrap().0;
        let second = d.pop(|n| *n).unwrap().0;
        assert_eq!((first, second), (1, 2));
        // Remaining stream-1 frames all drain.
        let mut count = 0;
        while d.pop(|n| *n).is_some() {
            count += 1;
        }
        assert_eq!(count, 9);
        assert!(d.is_empty());
    }

    #[test]
    fn drr_oversized_frames_do_not_deadlock() {
        let mut d = DrrScheduler::new(1024);
        d.push(1, 64 * 1024usize);
        d.push(2, 64 * 1024usize);
        assert!(d.pop(|n| *n).is_some());
        assert!(d.pop(|n| *n).is_some());
        assert!(d.is_empty());
    }
}
