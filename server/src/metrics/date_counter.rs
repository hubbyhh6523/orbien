use super::ClockFn;
use chrono::NaiveDate;
use std::sync::Mutex;

#[derive(Debug)]
pub struct DateCounter {
    inner: Mutex<Inner>,
    /// #5: the clock is injected so tests can cross a day boundary
    /// without waiting for midnight; production code uses wall time.
    clock: ClockFn,
}

#[derive(Debug)]
struct Inner {
    reserve_days: usize,
    counts: Vec<i64>,
    last_date: NaiveDate,
}

impl DateCounter {
    pub fn with_clock(reserve_days: usize, clock: ClockFn) -> Self {
        let reserve_days = reserve_days.max(1);
        Self {
            inner: Mutex::new(Inner {
                reserve_days,
                counts: vec![0; reserve_days],
                last_date: clock.now().date_naive(),
            }),
            clock,
        }
    }

    fn today(&self) -> NaiveDate {
        self.clock.now().date_naive()
    }

    pub fn today_count(&self) -> i64 {
        let mut g = self.inner.lock().expect("date counter lock");
        g.rotate(self.today());
        g.counts[0]
    }

    pub fn last_days(&self, days: usize) -> Vec<i64> {
        let mut g = self.inner.lock().expect("date counter lock");
        g.rotate(self.today());
        let n = days.min(g.reserve_days);
        g.counts[..n].to_vec()
    }

    pub fn inc(&self, delta: i64) {
        let mut g = self.inner.lock().expect("date counter lock");
        g.rotate(self.today());
        g.counts[0] = g.counts[0].saturating_add(delta);
    }
}

impl Inner {
    fn rotate(&mut self, today: NaiveDate) {
        if today <= self.last_date {
            return;
        }
        let days = (today - self.last_date).num_days();
        if days <= 0 {
            return;
        }
        let shift = days as usize;
        if shift >= self.reserve_days {
            self.counts.fill(0);
        } else {
            self.counts.rotate_right(shift);
            for slot in self.counts.iter_mut().take(shift) {
                *slot = 0;
            }
        }
        self.last_date = today;
    }
}
