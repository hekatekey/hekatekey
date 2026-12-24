//! Fixed-window request counting keyed by an arbitrary string (typically
//! `"<endpoint>:<client ip>"`) — the pure window arithmetic plus the
//! [`RateLimitStore`] trait boundary a host implements over storage that
//! every one of its instances shares (`hekatekey-postgres`'s
//! `PgRateLimitStore` is the reference implementation).
//!
//! This is the per-SOURCE half of brute-force protection; the per-ACCOUNT
//! half is [`crate::lockout`]. They cover different attacks and a host
//! wants both: a lockout alone does nothing against credential stuffing
//! (one attempt each against thousands of accounts), and a per-IP limit
//! alone does nothing against a distributed guesser working one account
//! from many addresses.
//!
//! # Fail closed
//!
//! [`check_rate_limit`] returns the store's error unchanged, and a host
//! MUST treat that error as "deny" (a 429/503), never as "allow". A limiter
//! that lets everything through whenever its backing store is slow or down
//! is a limiter an attacker switches off by making the store slow — which,
//! for a store every sign-in attempt writes to, is exactly what a flood of
//! sign-in attempts does. Being unable to sign in during a database outage
//! costs nothing extra: nothing else works during one either.
//!
//! # Why a fixed window
//!
//! One counter row per (key, window), one atomic `INSERT ... ON CONFLICT
//! DO UPDATE ... RETURNING` per request — the cheapest shape that is still
//! exact across instances. Its known weakness (up to 2x the limit in a
//! burst straddling a window boundary) is acceptable for sign-in endpoints,
//! where the per-account lockout bounds the damage of any single burst
//! anyway; a sliding log would cost a row per request to fix it.

use async_trait::async_trait;
use chrono::{DateTime, Duration, TimeZone, Utc};
use hekatekey_core::Error;

/// At most `max_requests` per key in each `window`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitPolicy {
    pub max_requests: u32,
    pub window: Duration,
}

/// The verdict on one request, with what a host needs for the standard
/// `X-RateLimit-*` and `Retry-After` headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    /// The key's count in this window, this request included.
    pub count: u32,
    pub limit: u32,
    /// Requests left in this window after this one (zero once refused).
    pub remaining: u32,
    /// When the current window closes and the count starts over.
    pub reset_at: DateTime<Utc>,
    /// Whole seconds until `reset_at`, rounded up and at least 1, so a
    /// client that honours `Retry-After` never retries into the same
    /// window.
    pub retry_after_secs: u64,
}

/// The start of the fixed window `now` falls into: windows are aligned to
/// the Unix epoch, so every instance of a host computes the same start for
/// the same instant without coordinating. A window shorter than one second
/// is treated as one second.
pub fn window_start(now: DateTime<Utc>, window: Duration) -> DateTime<Utc> {
    let window_ms = window.num_milliseconds().max(1000);
    let now_ms = now.timestamp_millis();
    let start_ms = now_ms - now_ms.rem_euclid(window_ms);
    Utc.timestamp_millis_opt(start_ms).single().unwrap_or(now)
}

/// The window's end — `start` plus the (clamped) window length.
pub fn window_end(start: DateTime<Utc>, window: Duration) -> DateTime<Utc> {
    start + Duration::milliseconds(window.num_milliseconds().max(1000))
}

/// Decide a request given `count`, the key's count in this window
/// INCLUDING the request being decided.
pub fn decide(count: u32, policy: &RateLimitPolicy, now: DateTime<Utc>) -> RateLimitDecision {
    let start = window_start(now, policy.window);
    let reset_at = window_end(start, policy.window);
    let until_reset_ms = (reset_at - now).num_milliseconds().max(0) as u64;
    RateLimitDecision {
        allowed: count <= policy.max_requests,
        count,
        limit: policy.max_requests,
        remaining: policy.max_requests.saturating_sub(count),
        reset_at,
        retry_after_secs: until_reset_ms.div_ceil(1000).max(1),
    }
}

/// Shared counters. Implementations must make [`hit`](Self::hit) atomic
/// across every process sharing the store — two instances counting the
/// same key must never both read N and write N+1.
#[async_trait]
pub trait RateLimitStore: Send + Sync {
    /// Add one to `key`'s counter for the window starting at
    /// `window_start` (which ends at `window_end`, after which the row is
    /// garbage) and return the new count.
    async fn hit(
        &self,
        key: &str,
        window_start: DateTime<Utc>,
        window_end: DateTime<Utc>,
    ) -> Result<u32, Error>;

    /// Delete every counter whose window ended before `before`. Returns how
    /// many were deleted. Housekeeping only — correctness never depends on
    /// it, since [`hit`](Self::hit) keys by window start.
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error>;
}

/// Count one request against `key` at `now` and decide it. An `Err` means
/// the store could not count — see the module doc comment: the caller MUST
/// deny the request.
pub async fn check_rate_limit(
    store: &dyn RateLimitStore,
    key: &str,
    policy: &RateLimitPolicy,
    now: DateTime<Utc>,
) -> Result<RateLimitDecision, Error> {
    let start = window_start(now, policy.window);
    let count = store
        .hit(key, start, window_end(start, policy.window))
        .await?;
    Ok(decide(count, policy, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn at(h: u32, m: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 3, 21, h, m, s).unwrap()
    }

    fn policy(max: u32, secs: i64) -> RateLimitPolicy {
        RateLimitPolicy {
            max_requests: max,
            window: Duration::seconds(secs),
        }
    }

    #[test]
    fn windows_are_epoch_aligned() {
        let window = Duration::minutes(15);
        assert_eq!(window_start(at(10, 7, 31), window), at(10, 0, 0));
        assert_eq!(window_start(at(10, 15, 0), window), at(10, 15, 0));
        assert_eq!(window_start(at(10, 29, 59), window), at(10, 15, 0));
        assert_eq!(window_end(at(10, 15, 0), window), at(10, 30, 0));
    }

    #[test]
    fn requests_up_to_the_limit_pass_and_the_next_is_refused() {
        let p = policy(5, 900);
        for count in 1..=5 {
            let d = decide(count, &p, at(10, 0, 0));
            assert!(d.allowed, "request {count}");
            assert_eq!(d.remaining, 5 - count);
        }
        let sixth = decide(6, &p, at(10, 0, 0));
        assert!(!sixth.allowed);
        assert_eq!(sixth.remaining, 0);
        assert_eq!(sixth.limit, 5);
    }

    #[test]
    fn retry_after_counts_to_the_end_of_the_window_rounded_up() {
        let p = policy(1, 60);
        let d = decide(2, &p, at(10, 0, 20));
        assert_eq!(d.reset_at, at(10, 1, 0));
        assert_eq!(d.retry_after_secs, 40);
        let edge = decide(2, &p, at(10, 0, 59) + Duration::milliseconds(500));
        assert_eq!(edge.retry_after_secs, 1, "never zero");
    }

    #[test]
    fn a_sub_second_window_is_one_second() {
        let start = window_start(at(10, 0, 5), Duration::milliseconds(10));
        assert_eq!(start, at(10, 0, 5));
        assert_eq!(window_end(start, Duration::zero()), at(10, 0, 6));
    }

    struct Counting(Mutex<std::collections::HashMap<(String, DateTime<Utc>), u32>>);

    #[async_trait]
    impl RateLimitStore for Counting {
        async fn hit(
            &self,
            key: &str,
            start: DateTime<Utc>,
            _end: DateTime<Utc>,
        ) -> Result<u32, Error> {
            let mut map = self.0.lock().unwrap();
            let count = map.entry((key.to_string(), start)).or_insert(0);
            *count += 1;
            Ok(*count)
        }
        async fn purge_expired(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
            Ok(0)
        }
    }

    struct Broken;

    #[async_trait]
    impl RateLimitStore for Broken {
        async fn hit(
            &self,
            _key: &str,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
        ) -> Result<u32, Error> {
            Err(Error::Database("down".to_string()))
        }
        async fn purge_expired(&self, _before: DateTime<Utc>) -> Result<u64, Error> {
            Err(Error::Database("down".to_string()))
        }
    }

    #[tokio::test]
    async fn keys_and_windows_are_counted_separately() {
        let store = Counting(Mutex::new(Default::default()));
        let p = policy(2, 60);
        for _ in 0..2 {
            assert!(
                check_rate_limit(&store, "login:10.0.0.1", &p, at(10, 0, 0))
                    .await
                    .unwrap()
                    .allowed
            );
        }
        assert!(
            !check_rate_limit(&store, "login:10.0.0.1", &p, at(10, 0, 30))
                .await
                .unwrap()
                .allowed
        );
        // Another source is unaffected.
        assert!(
            check_rate_limit(&store, "login:10.0.0.2", &p, at(10, 0, 30))
                .await
                .unwrap()
                .allowed
        );
        // The next window starts over.
        assert!(
            check_rate_limit(&store, "login:10.0.0.1", &p, at(10, 1, 0))
                .await
                .unwrap()
                .allowed
        );
    }

    #[tokio::test]
    async fn a_store_error_is_returned_not_swallowed() {
        // The fail-closed contract: an error must reach the caller (which
        // denies), never be turned into an `allowed` decision here.
        let result =
            check_rate_limit(&Broken, "login:10.0.0.1", &policy(5, 60), at(10, 0, 0)).await;
        assert!(result.is_err());
    }
}
