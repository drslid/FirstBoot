//! Rate limits: a token bucket per key, and a per-day counter.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// A token bucket: `burst` calls at once, refilled at `per_minute`.
pub struct Limiter {
    burst: f64,
    per_sec: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl Limiter {
    pub fn new(per_minute: u32, burst: u32) -> Self {
        Self {
            burst: f64::from(burst.max(1)),
            per_sec: f64::from(per_minute) / 60.0,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Take one token. False when the key is over its limit.
    pub fn allow(&self, key: &str) -> bool {
        self.allow_at(key, Instant::now())
    }

    /// Give back the token that `allow` took: a sign-in that succeeded is no sign of guessing.
    pub fn refund(&self, key: &str) {
        if let Some((tokens, _)) = self.buckets.lock().unwrap().get_mut(key) {
            *tokens = (*tokens + 1.0).min(self.burst);
        }
    }

    fn allow_at(&self, key: &str, now: Instant) -> bool {
        let mut m = self.buckets.lock().unwrap();
        if m.len() > 10_000 {
            // Forget keys that have fully refilled: they carry no information.
            let (burst, per_sec) = (self.burst, self.per_sec);
            m.retain(|_, (t, at)| *t + now.duration_since(*at).as_secs_f64() * per_sec < burst);
        }
        let (tokens, at) = m.entry(key.to_string()).or_insert((self.burst, now));
        *tokens = (*tokens + now.duration_since(*at).as_secs_f64() * self.per_sec).min(self.burst);
        *at = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Counts events per key per UTC day.
pub struct DailyBudget {
    limit: u32,
    counts: Mutex<HashMap<String, (u64, u32)>>,
}

impl DailyBudget {
    pub fn new(limit: u32) -> Self {
        Self {
            limit,
            counts: Mutex::new(HashMap::new()),
        }
    }

    pub fn take(&self, key: &str, now_secs: u64) -> bool {
        let day = now_secs / 86_400;
        let mut m = self.counts.lock().unwrap();
        if m.len() > 10_000 {
            m.retain(|_, (d, _)| *d == day);
        }
        let e = m.entry(key.to_string()).or_insert((day, 0));
        if e.0 != day {
            *e = (day, 0);
        }
        if e.1 >= self.limit {
            return false;
        }
        e.1 += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bucket_limits_and_refills() {
        let l = Limiter::new(60, 3);
        let t0 = Instant::now();
        assert!(l.allow_at("a", t0) && l.allow_at("a", t0) && l.allow_at("a", t0));
        assert!(!l.allow_at("a", t0));
        assert!(l.allow_at("b", t0), "keys are independent");
        assert!(l.allow_at("a", t0 + Duration::from_secs(2)));
    }

    #[test]
    fn a_refund_gives_the_token_back_up_to_the_burst() {
        let l = Limiter::new(0, 2);
        let t0 = Instant::now();
        assert!(l.allow_at("a", t0) && l.allow_at("a", t0));
        assert!(!l.allow_at("a", t0));
        l.refund("a");
        assert!(l.allow_at("a", t0));
        l.refund("a");
        l.refund("a");
        l.refund("a");
        assert!(l.allow_at("a", t0) && l.allow_at("a", t0) && !l.allow_at("a", t0));
    }

    #[test]
    fn daily_budget_resets() {
        let b = DailyBudget::new(2);
        assert!(b.take("g", 100) && b.take("g", 100));
        assert!(!b.take("g", 100));
        assert!(b.take("g", 100 + 86_400));
    }
}
