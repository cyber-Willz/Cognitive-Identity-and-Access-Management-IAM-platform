//! Token-bucket rate limiting keyed by client (IP address).
use parking_lot::Mutex;
use std::collections::HashMap;
use std::time::Instant;

pub struct RateLimiter {
    rate: f64,
    burst: f64,
    max_keys: usize,
    state: Mutex<HashMap<String, (f64, Instant)>>,
}

impl RateLimiter {
    /// `rate` requests/second sustained, `burst` bucket size. `rate <= 0` disables limiting.
    pub fn new(rate: f64, burst: f64) -> Self {
        Self { rate, burst: burst.max(1.0), max_keys: 100_000, state: Mutex::new(HashMap::new()) }
    }

    pub fn enabled(&self) -> bool {
        self.rate > 0.0
    }

    /// Returns true if a request from `key` is allowed now.
    pub fn allow(&self, key: &str) -> bool {
        self.allow_at(key, Instant::now())
    }

    fn allow_at(&self, key: &str, now: Instant) -> bool {
        if !self.enabled() {
            return true;
        }
        let mut m = self.state.lock();
        if m.len() >= self.max_keys && !m.contains_key(key) {
            // Bound memory under address-spray: drop buckets that have refilled completely.
            let full_after = self.burst / self.rate;
            m.retain(|_, (_, t)| now.duration_since(*t).as_secs_f64() < full_after);
            if m.len() >= self.max_keys {
                return false; // still saturated: fail closed for new, unknown clients
            }
        }
        let e = m.entry(key.to_string()).or_insert((self.burst, now));
        let elapsed = now.duration_since(e.1).as_secs_f64();
        e.0 = (e.0 + elapsed * self.rate).min(self.burst);
        e.1 = now;
        if e.0 >= 1.0 {
            e.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn burst_then_refill_and_per_key_isolation() {
        let l = RateLimiter::new(2.0, 3.0);
        let t0 = Instant::now();
        assert!(l.allow_at("a", t0) && l.allow_at("a", t0) && l.allow_at("a", t0));
        assert!(!l.allow_at("a", t0), "burst exhausted");
        assert!(l.allow_at("b", t0), "other clients unaffected");
        assert!(!l.allow_at("a", t0 + Duration::from_millis(400)));
        assert!(l.allow_at("a", t0 + Duration::from_millis(600)), "0.6s * 2/s refills one token");
        assert!(!l.allow_at("a", t0 + Duration::from_millis(600)));
    }

    #[test]
    fn disabled_allows_everything_and_memory_is_bounded() {
        assert!(RateLimiter::new(0.0, 1.0).allow("x"));
        let mut l = RateLimiter::new(1.0, 1.0);
        l.max_keys = 3;
        let t0 = Instant::now();
        for k in ["a", "b", "c"] {
            assert!(l.allow_at(k, t0));
        }
        assert!(!l.allow_at("d", t0), "table saturated: unknown clients are refused, not tracked");
        assert!(l.allow_at("d", t0 + Duration::from_secs(5)), "idle buckets are evicted after refilling");
    }
}
