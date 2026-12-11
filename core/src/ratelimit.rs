//! A tiny "log at most once per interval" throttle, shared by the
//! accept-error logs, the control read loop, the P2P handler and (since
//! #17) the client-side SOCKS5 auth-failure logs. Moved from the server
//! so the client can reuse it. One instance per log site: the first call
//! in an interval passes, the rest are dropped until the interval has
//! elapsed.
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct LogThrottle {
    last: Mutex<Instant>,
    interval: Duration,
}

impl LogThrottle {
    pub fn new(interval: Duration) -> Self {
        Self {
            // Start far in the past so the first call always passes.
            last: Mutex::new(Instant::now() - interval - Duration::from_secs(1)),
            interval,
        }
    }

    /// True if the caller may log now; false if a log already went out
    /// within this interval.
    pub fn should_log(&self) -> bool {
        let mut last = self.last.lock().expect("log throttle lock");
        let now = Instant::now();
        if now.duration_since(*last) >= self.interval {
            *last = now;
            true
        } else {
            false
        }
    }
}

/// Like [`LogThrottle`], but counts the calls it suppresses so the
/// next emitted line can report how many events it stands for (#77:
/// pre-login cap rejections were DEBUG-only and invisible at the
/// default level, while pre-login timeouts warned per connection and
/// could flood the log under a scan; both now emit at most one
/// aggregated WARN per interval).
pub struct AggregatedLogThrottle {
    state: Mutex<(Instant, u64)>,
    interval: Duration,
}

impl AggregatedLogThrottle {
    pub fn new(interval: Duration) -> Self {
        Self {
            // Start far in the past so the first call always passes.
            state: Mutex::new((Instant::now() - interval - Duration::from_secs(1), 0)),
            interval,
        }
    }

    /// Record one event. Returns `Some(suppressed)` when the caller
    /// may log now, where `suppressed` is how many events were
    /// swallowed since the last emitted line; `None` when this event
    /// is swallowed into the next aggregate.
    pub fn record(&self) -> Option<u64> {
        let mut state = self.state.lock().expect("log throttle lock");
        let now = Instant::now();
        if now.duration_since(state.0) >= self.interval {
            state.0 = now;
            Some(std::mem::take(&mut state.1))
        } else {
            state.1 += 1;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttle_passes_once_per_interval() {
        let t = LogThrottle::new(Duration::from_secs(10));
        assert!(t.should_log());
        for _ in 0..100 {
            assert!(!t.should_log());
        }
    }

    #[test]
    fn aggregated_counts_suppressed_between_emits() {
        let t = AggregatedLogThrottle::new(Duration::from_millis(50));
        assert_eq!(t.record(), Some(0), "first event emits at once");
        for _ in 0..100 {
            assert_eq!(t.record(), None);
        }
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            t.record(),
            Some(100),
            "next emit reports the swallowed count"
        );
        assert_eq!(t.record(), None);
    }

    #[test]
    fn throttle_passes_again_after_interval() {
        let t = LogThrottle::new(Duration::from_millis(50));
        assert!(t.should_log());
        assert!(!t.should_log());
        std::thread::sleep(Duration::from_millis(60));
        assert!(t.should_log());
    }
}
