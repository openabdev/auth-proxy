//! The deny token bucket (design 4A item 2).
//!
//! Denies of the held route are bounded: 200 per second with a burst of 400. Past the bucket a
//! deny is counted, not written, and one `deny_rate_limited` record with the count is written at
//! most once per second. The bucket is pure: the caller passes the monotonic clock, so tests use a
//! mock clock.

/// Tokens added per second.
pub const DENY_RATE_PER_SEC: u64 = 200;
/// Largest number of denies that pass in one burst.
pub const DENY_BURST: u64 = 400;
/// At most one summary record per this many milliseconds.
pub const SUMMARY_EVERY_MS: u64 = 1000;

/// Milli-tokens, so that a refill of one deny takes 5 ms without a float.
const MILLI: u64 = 1000;

#[derive(Debug)]
pub struct DenyBucket {
    /// Milli-tokens available.
    milli: u64,
    last_ms: u64,
    suppressed: u64,
    last_summary_ms: u64,
}

/// What to do with one deny.
#[derive(Debug, PartialEq, Eq)]
pub enum Deny {
    /// Write the deny record.
    Pass,
    /// Count it and do not write it.
    Limited,
}

impl DenyBucket {
    pub fn new(now_ms: u64) -> DenyBucket {
        DenyBucket {
            milli: DENY_BURST * MILLI,
            last_ms: now_ms,
            suppressed: 0,
            last_summary_ms: now_ms,
        }
    }

    fn refill(&mut self, now_ms: u64) {
        let dt = now_ms.saturating_sub(self.last_ms);
        self.last_ms = self.last_ms.max(now_ms);
        // `DENY_RATE_PER_SEC` tokens per 1000 ms is `DENY_RATE_PER_SEC` milli-tokens per ms.
        let add = dt.saturating_mul(DENY_RATE_PER_SEC);
        self.milli = self.milli.saturating_add(add).min(DENY_BURST * MILLI);
    }

    /// Take one token for a deny at `now_ms`.
    pub fn take(&mut self, now_ms: u64) -> Deny {
        self.refill(now_ms);
        if self.milli >= MILLI {
            self.milli -= MILLI;
            Deny::Pass
        } else {
            self.suppressed += 1;
            Deny::Limited
        }
    }

    /// The count of denies suppressed since the last summary, when a summary is due at `now_ms`.
    /// Taking it resets the count and starts the next second.
    pub fn summary_due(&mut self, now_ms: u64) -> Option<u64> {
        if self.suppressed == 0 || now_ms.saturating_sub(self.last_summary_ms) < SUMMARY_EVERY_MS {
            return None;
        }
        self.last_summary_ms = now_ms;
        Some(std::mem::take(&mut self.suppressed))
    }

    /// The count suppressed so far, regardless of the second, for the summary at shutdown.
    pub fn take_all(&mut self, now_ms: u64) -> Option<u64> {
        if self.suppressed == 0 {
            return None;
        }
        self.last_summary_ms = now_ms;
        Some(std::mem::take(&mut self.suppressed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_of_400_passes_and_the_rest_is_limited() {
        let mut b = DenyBucket::new(0);
        let passed = (0..1000).filter(|_| b.take(0) == Deny::Pass).count();
        assert_eq!(passed, 400);
        assert_eq!(b.take(0), Deny::Limited);
    }

    #[test]
    fn it_refills_at_200_per_second() {
        let mut b = DenyBucket::new(0);
        for _ in 0..400 {
            assert_eq!(b.take(0), Deny::Pass);
        }
        assert_eq!(b.take(0), Deny::Limited);
        // 100 ms later: 20 tokens.
        let passed = (0..100).filter(|_| b.take(100) == Deny::Pass).count();
        assert_eq!(passed, 20);
        // 5 ms is exactly one token.
        let mut b = DenyBucket::new(0);
        for _ in 0..400 {
            b.take(0);
        }
        assert_eq!(b.take(4), Deny::Limited);
        assert_eq!(b.take(5), Deny::Pass);
    }

    #[test]
    fn the_bucket_never_holds_more_than_the_burst() {
        let mut b = DenyBucket::new(0);
        // A long quiet time does not bank more than 400.
        let passed = (0..1000)
            .filter(|_| b.take(3_600_000) == Deny::Pass)
            .count();
        assert_eq!(passed, 400);
    }

    #[test]
    fn a_steady_rate_below_the_limit_is_never_limited() {
        let mut b = DenyBucket::new(0);
        for ms in 0..10_000u64 {
            // One deny per 10 ms is 100 per second.
            if ms % 10 == 0 {
                assert_eq!(b.take(ms), Deny::Pass);
            }
        }
    }

    #[test]
    fn a_clock_that_goes_back_does_not_refill() {
        let mut b = DenyBucket::new(1000);
        for _ in 0..400 {
            b.take(1000);
        }
        assert_eq!(b.take(0), Deny::Limited);
        assert_eq!(b.take(1000), Deny::Limited);
    }

    #[test]
    fn one_summary_per_second_with_the_count() {
        let mut b = DenyBucket::new(0);
        for _ in 0..400 {
            b.take(0);
        }
        for _ in 0..7 {
            assert_eq!(b.take(0), Deny::Limited);
        }
        assert_eq!(b.summary_due(500), None);
        assert_eq!(b.summary_due(1000), Some(7));
        assert_eq!(b.summary_due(1000), None);
        for _ in 0..3 {
            b.take(1001);
        }
        // Tokens refilled after a second, so nothing was limited here.
        assert_eq!(b.summary_due(1500), None);
        assert_eq!(b.summary_due(2500), None);
    }

    #[test]
    fn take_all_flushes_what_is_left() {
        let mut b = DenyBucket::new(0);
        for _ in 0..402 {
            b.take(0);
        }
        assert_eq!(b.take_all(10), Some(2));
        assert_eq!(b.take_all(10), None);
    }
}
