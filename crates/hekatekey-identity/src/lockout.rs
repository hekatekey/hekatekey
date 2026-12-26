//! Per-account lockout after repeated failed sign-in attempts (OWASP ASVS
//! 2.2.1, NIST 800-63B §5.2.2 "rate limiting (throttling)") — the pure
//! window arithmetic plus the [`LockoutStore`] trait boundary a host
//! implements over its own storage (`hekatekey-postgres`'s
//! `PgLockoutStore` is the reference implementation).
//!
//! # The policy
//!
//! [`LockoutPolicy::default`] is: [`DEFAULT_MAX_FAILED_ATTEMPTS`] (5)
//! failures, each one no more than [`DEFAULT_RESET_WINDOW_MINUTES`] (30)
//! minutes after the previous one, lock the account for
//! [`DEFAULT_LOCKOUT_DURATION_MINUTES`] (15) minutes. Concretely:
//!
//! - **Counting.** Every failed password check or failed second-factor
//!   check against an account calls [`register_failure`]. A failure that
//!   comes more than `reset_window` after the previous one starts counting
//!   from 1 again (the counter *decays*): five typos spread across a week
//!   are not an attack and should not lock anybody out.
//! - **Locking.** The failure that brings the count to `max_failed_attempts`
//!   sets `locked_until = now + lockout_duration`. While locked, every
//!   attempt is refused — **including one with the correct password** —
//!   and further failures neither count nor extend the lock. Not extending
//!   is deliberate: an attacker who keeps hammering a locked account must
//!   not be able to keep its real owner out forever, which is exactly what
//!   a sliding lock would let them do.
//! - **Unlocking.** Automatic once `locked_until` passes; the counter reads
//!   as zero from then on (see [`effective_failed_attempts`]) so the owner
//!   gets a full fresh allowance, not one attempt before re-locking. A
//!   successful sign-in (both factors, when the account has MFA) clears it
//!   via [`LockoutStore::clear`], which is also the operation an
//!   administrator's "unlock this account" calls.
//!
//! # Account existence must not leak through this
//!
//! A lockout is state about an account that EXISTS, so it is exactly the
//! kind of thing an attacker probes to enumerate accounts ("this email gets
//! locked after five tries, that one never does"). A host wiring this up
//! must make a locked account's response indistinguishable from a wrong
//! password AND from an unknown email: same status, same body, and the same
//! Argon2 cost — i.e. run the password check anyway and discard its result
//! when the account is locked. `hekatekey-server`'s login handler is the
//! reference for doing that; this module only decides *whether* an account
//! is locked, never what to tell the caller.
//!
//! # Why the rules are pure and the store is not
//!
//! Same split as [`crate::rules`] and [`crate::session::is_session_active`]:
//! [`register_failure`] and friends take the current [`LockoutState`] and
//! `now` and return the next one, so the arithmetic (decay, lock, expiry)
//! is unit-testable at exact instants without a clock or a database. The
//! store's only job is to apply that function atomically per account —
//! two concurrent wrong passwords must count as two, not race each other
//! into one (see `PgLockoutStore::record_failed_attempt`).

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Failed attempts that lock an account.
pub const DEFAULT_MAX_FAILED_ATTEMPTS: u32 = 5;
/// How long a lock lasts.
pub const DEFAULT_LOCKOUT_DURATION_MINUTES: i64 = 15;
/// A failure this long after the previous one starts counting from 1 again.
pub const DEFAULT_RESET_WINDOW_MINUTES: i64 = 30;

/// When an account locks, and for how long. See the module doc comment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockoutPolicy {
    pub max_failed_attempts: u32,
    pub lockout_duration: Duration,
    pub reset_window: Duration,
    /// Locks that grow with the failures, instead of the fixed one.
    pub growth: Option<LockoutGrowth>,
}

/// How a lock grows as failures go on: Keycloak's brute-force settings. The
/// policy's own fields are then its `failureFactor`, `waitIncrementSeconds`
/// and `maxDeltaTimeSeconds`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockoutGrowth {
    pub strategy: GrowthStrategy,
    /// The longest a temporary lock lasts.
    pub longest: Duration,
    /// Two failures closer than this lock the account for `quick_lock`.
    pub quick_window: Duration,
    pub quick_lock: Duration,
    /// Lock for good after `temporary_lockouts` temporary ones.
    pub permanent: bool,
    pub temporary_lockouts: u32,
    /// Lock for good after more wrong second factors than this; 0 never.
    pub second_factor_failures: u32,
}

/// How long the next lock is, in lengths of the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum GrowthStrategy {
    /// One more at every multiple of the limit.
    Multiple,
    /// One more at every failure from the limit on.
    Linear,
}

/// What was wrong in a failed attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailedFactor {
    Password,
    Second,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        LockoutPolicy {
            max_failed_attempts: DEFAULT_MAX_FAILED_ATTEMPTS,
            lockout_duration: Duration::minutes(DEFAULT_LOCKOUT_DURATION_MINUTES),
            reset_window: Duration::minutes(DEFAULT_RESET_WINDOW_MINUTES),
            growth: None,
        }
    }
}

/// What a store remembers about one account's failed attempts. The
/// all-empty [`Default`] is "no failures on record", which is also what a
/// store returns for an account it has no row for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutState {
    /// Failures counted so far in the current window. Read it through
    /// [`effective_failed_attempts`], not directly: a stale count (its
    /// window decayed, or its lock expired) is still stored until the next
    /// write replaces it.
    pub failed_attempts: u32,
    pub last_failed_at: Option<DateTime<Utc>>,
    /// Set by the failure that reached the limit. In the past means the
    /// lock has expired.
    pub locked_until: Option<DateTime<Utc>>,
    /// Temporary locks since the counter was last cleared.
    pub temporary_lockouts: u32,
    /// Wrong second factors since a right one.
    pub second_factor_failures: u32,
    /// Locked until an administrator unlocks it.
    pub permanent: bool,
}

/// What [`register_failure`] produced: the state to persist, and whether
/// THIS failure is the one that locked the account (the moment a host
/// records a `locked_out` audit event — once per lock, not once per
/// refused attempt afterwards).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailureOutcome {
    pub state: LockoutState,
    pub newly_locked: bool,
}

/// Whether the account is locked at `now`.
pub fn is_locked(state: &LockoutState, now: DateTime<Utc>) -> bool {
    state.permanent || state.locked_until.is_some_and(|until| now < until)
}

/// How much longer the lock lasts at `now`; zero when not locked (never
/// negative, even for a lock that expired long ago).
pub fn lockout_remaining(state: &LockoutState, now: DateTime<Utc>) -> Duration {
    match state.locked_until {
        Some(until) if now < until => until - now,
        _ => Duration::zero(),
    }
}

/// The failure count that still matters at `now`: zero once a lock has
/// expired (the owner gets a full fresh allowance) or once the reset
/// window has passed since the last failure (the counter decayed).
pub fn effective_failed_attempts(
    state: &LockoutState,
    policy: &LockoutPolicy,
    now: DateTime<Utc>,
) -> u32 {
    if let Some(growth) = &policy.growth {
        return match state.last_failed_at {
            // Only what locks for good, at once, never decays.
            Some(last) if growth.only_permanent() || now - last <= policy.reset_window => {
                state.failed_attempts
            }
            _ => 0,
        };
    }
    if state.locked_until.is_some_and(|until| now >= until) {
        return 0;
    }
    match state.last_failed_at {
        Some(last) if now - last < policy.reset_window => state.failed_attempts,
        _ => 0,
    }
}

/// The state after one more failed attempt at `now`. A failure against an
/// account that is already locked changes nothing (see the module doc
/// comment on why a lock never slides).
pub fn register_failure(
    state: &LockoutState,
    policy: &LockoutPolicy,
    factor: FailedFactor,
    now: DateTime<Utc>,
) -> FailureOutcome {
    if is_locked(state, now) {
        return FailureOutcome {
            state: *state,
            newly_locked: false,
        };
    }
    let failed_attempts = effective_failed_attempts(state, policy, now).saturating_add(1);
    if let Some(growth) = &policy.growth {
        return growth.register(state, policy, failed_attempts, factor, now);
    }
    // `max(1)`: a policy of zero attempts would otherwise lock on the
    // failure that never happened; one is the smallest meaningful limit.
    let newly_locked = failed_attempts >= policy.max_failed_attempts.max(1);
    FailureOutcome {
        state: LockoutState {
            failed_attempts,
            last_failed_at: Some(now),
            locked_until: newly_locked.then(|| now + policy.lockout_duration),
            temporary_lockouts: u32::from(newly_locked),
            second_factor_failures: count_second_factor(state, factor),
            permanent: false,
        },
        newly_locked,
    }
}

fn count_second_factor(state: &LockoutState, factor: FailedFactor) -> u32 {
    let one = u32::from(factor == FailedFactor::Second);
    state.second_factor_failures.saturating_add(one)
}

impl LockoutState {
    /// The state after [`Cleared::Password`].
    pub fn without_password_failures(&self) -> LockoutState {
        if self.permanent {
            return *self;
        }
        LockoutState {
            second_factor_failures: self.second_factor_failures,
            ..LockoutState::default()
        }
    }
}

impl LockoutGrowth {
    fn only_permanent(&self) -> bool {
        self.permanent && self.temporary_lockouts == 0
    }

    /// `DefaultBruteForceProtector.failure`, with `failures` the count
    /// including this one.
    fn register(
        &self,
        state: &LockoutState,
        policy: &LockoutPolicy,
        failures: u32,
        factor: FailedFactor,
        now: DateTime<Utc>,
    ) -> FailureOutcome {
        // A count that started again takes the locks counted with it, not the
        // wrong second factors: only a right one does.
        let mut lockouts = match failures {
            1 => 0,
            _ => state.temporary_lockouts,
        };
        let second_factor_failures = count_second_factor(state, factor);
        let limit = policy.max_failed_attempts.max(1);
        let steps = match self.strategy {
            _ if self.only_permanent() => 0,
            GrowthStrategy::Multiple => failures / limit,
            GrowthStrategy::Linear => (failures + 1).saturating_sub(limit),
        };
        let steps = i32::try_from(steps).unwrap_or(i32::MAX);
        let mut wait = policy
            .lockout_duration
            .checked_mul(steps)
            .unwrap_or(self.longest);
        let quick = wait <= Duration::zero()
            && state
                .last_failed_at
                .is_some_and(|last| now - last < self.quick_window);
        if quick {
            wait = self.quick_lock;
        }
        let mut locked_until = None;
        if wait > Duration::zero() {
            if !self.only_permanent() {
                wait = wait.min(self.longest);
            }
            if !quick {
                lockouts += 1;
            }
            if quick || !self.permanent || lockouts <= self.temporary_lockouts {
                locked_until = Some(now + wait);
            }
        }
        let permanent = (self.second_factor_failures > 0
            && second_factor_failures > self.second_factor_failures)
            || (self.permanent
                && (lockouts > self.temporary_lockouts
                    || (self.temporary_lockouts == 0 && failures >= limit)));
        FailureOutcome {
            state: LockoutState {
                failed_attempts: failures,
                last_failed_at: Some(now),
                locked_until,
                temporary_lockouts: lockouts,
                second_factor_failures,
                permanent,
            },
            newly_locked: permanent || locked_until.is_some(),
        }
    }
}

/// Whose failed attempts a [`LockoutState`] counts: an account's, in the
/// whole deployment or at one organization that has a policy of its own.
/// The counts are apart, so that no organization locks an account's sign-in
/// anywhere but at itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LockoutKey {
    pub user_id: Uuid,
    /// `None`: the deployment's count.
    pub org_id: Option<Uuid>,
}

impl LockoutKey {
    pub fn deployment(user_id: Uuid) -> Self {
        LockoutKey {
            user_id,
            org_id: None,
        }
    }

    pub fn organization(user_id: Uuid, org_id: Uuid) -> Self {
        LockoutKey {
            user_id,
            org_id: Some(org_id),
        }
    }
}

/// How much [`LockoutStore::clear`] forgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleared {
    /// Failures and temporary locks, after a sign-in without a second factor
    /// or a password reset. Wrong second factors stay counted, and a
    /// permanent lock stays.
    Password,
    /// Everything, after a completed second factor or by an administrator.
    Everything,
}

/// Storage for [`LockoutState`], one per [`LockoutKey`].
#[async_trait]
pub trait LockoutStore: Send + Sync {
    /// The stored state for `key`, or [`LockoutState::default`] when
    /// there is none. Must not error for an unknown user: a login handler
    /// calls this before it knows whether the email matched anyone, and
    /// an error there would be an existence oracle.
    async fn get_lockout_state(&self, key: LockoutKey) -> Result<LockoutState, Error>;

    /// Apply [`register_failure`] to the state stored for `key` at `now`
    /// and persist the result, atomically with respect to other calls for
    /// the same key: N concurrent failures must leave the count N higher,
    /// never fewer.
    async fn record_failed_attempt(
        &self,
        key: LockoutKey,
        policy: &LockoutPolicy,
        factor: FailedFactor,
        now: DateTime<Utc>,
    ) -> Result<FailureOutcome, Error>;

    /// Forget the failures counted for `key`. Idempotent.
    async fn clear(&self, key: LockoutKey, what: Cleared) -> Result<(), Error>;

    /// [`Cleared::Password`] for every count of the account.
    async fn clear_password_failures(&self, user_id: Uuid) -> Result<(), Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(h: u32, m: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 3, 21, h, m, 0).unwrap()
    }

    fn fail_n(policy: &LockoutPolicy, times: u32, now: DateTime<Utc>) -> FailureOutcome {
        let mut outcome = FailureOutcome {
            state: LockoutState::default(),
            newly_locked: false,
        };
        for _ in 0..times {
            outcome = register_failure(&outcome.state, policy, FailedFactor::Password, now);
        }
        outcome
    }

    #[test]
    fn defaults_are_five_attempts_fifteen_minutes_and_a_thirty_minute_window() {
        let policy = LockoutPolicy::default();
        assert_eq!(policy.max_failed_attempts, 5);
        assert_eq!(policy.lockout_duration, Duration::minutes(15));
        assert_eq!(policy.reset_window, Duration::minutes(30));
    }

    #[test]
    fn the_fifth_consecutive_failure_locks_and_the_first_four_do_not() {
        let policy = LockoutPolicy::default();
        let mut state = LockoutState::default();
        for expected in 1..=4 {
            let outcome = register_failure(&state, &policy, FailedFactor::Password, at(10, 0));
            assert_eq!(outcome.state.failed_attempts, expected);
            assert!(!outcome.newly_locked);
            assert!(!is_locked(&outcome.state, at(10, 0)));
            state = outcome.state;
        }
        let fifth = register_failure(&state, &policy, FailedFactor::Password, at(10, 0));
        assert_eq!(fifth.state.failed_attempts, 5);
        assert!(fifth.newly_locked);
        assert!(is_locked(&fifth.state, at(10, 0)));
    }

    #[test]
    fn the_lock_ends_exactly_lockout_duration_after_the_locking_failure() {
        let policy = LockoutPolicy::default();
        let locked = fail_n(&policy, 5, at(10, 0)).state;
        assert_eq!(locked.locked_until, Some(at(10, 15)));
        assert!(is_locked(&locked, at(10, 14)));
        assert!(!is_locked(&locked, at(10, 15)));
        assert!(!is_locked(&locked, at(10, 16)));
    }

    #[test]
    fn a_configured_policy_is_honoured() {
        let policy = LockoutPolicy {
            max_failed_attempts: 3,
            lockout_duration: Duration::minutes(30),
            reset_window: Duration::minutes(30),
            growth: None,
        };
        let outcome = fail_n(&policy, 3, at(10, 0));
        assert!(outcome.newly_locked);
        assert_eq!(outcome.state.locked_until, Some(at(10, 30)));
    }

    #[test]
    fn failures_while_locked_neither_count_nor_extend_the_lock() {
        let policy = LockoutPolicy::default();
        let locked = fail_n(&policy, 5, at(10, 0)).state;
        let again = register_failure(&locked, &policy, FailedFactor::Password, at(10, 10));
        assert!(!again.newly_locked, "only the locking failure reports it");
        assert_eq!(again.state, locked, "a lock never slides");
    }

    #[test]
    fn the_counter_decays_after_the_reset_window() {
        let policy = LockoutPolicy::default();
        let four = fail_n(&policy, 4, at(10, 0)).state;
        assert_eq!(effective_failed_attempts(&four, &policy, at(10, 29)), 4);
        assert_eq!(effective_failed_attempts(&four, &policy, at(10, 31)), 0);
        // So the next failure 31 minutes later is the first again, not the
        // locking fifth.
        let next = register_failure(&four, &policy, FailedFactor::Password, at(10, 31));
        assert_eq!(next.state.failed_attempts, 1);
        assert!(!next.newly_locked);
    }

    #[test]
    fn an_expired_lock_gives_a_full_fresh_allowance() {
        let policy = LockoutPolicy::default();
        let locked = fail_n(&policy, 5, at(10, 0)).state;
        // 10:16 is inside the reset window of the 10:00 failures, but the
        // lock itself expired at 10:15: the count must not carry over.
        assert_eq!(effective_failed_attempts(&locked, &policy, at(10, 16)), 0);
        let next = register_failure(&locked, &policy, FailedFactor::Password, at(10, 16));
        assert_eq!(next.state.failed_attempts, 1);
        assert!(!next.newly_locked);
        assert!(!is_locked(&next.state, at(10, 16)));
    }

    #[test]
    fn remaining_lockout_time_is_never_negative() {
        let policy = LockoutPolicy::default();
        let locked = fail_n(&policy, 5, at(10, 0)).state;
        assert_eq!(lockout_remaining(&locked, at(10, 0)), Duration::minutes(15));
        assert_eq!(lockout_remaining(&locked, at(10, 5)), Duration::minutes(10));
        assert_eq!(lockout_remaining(&locked, at(10, 15)), Duration::zero());
        assert_eq!(lockout_remaining(&locked, at(11, 0)), Duration::zero());
        assert_eq!(
            lockout_remaining(&LockoutState::default(), at(10, 0)),
            Duration::zero()
        );
    }

    #[test]
    fn a_zero_attempt_policy_still_needs_one_failure_to_lock() {
        let policy = LockoutPolicy {
            max_failed_attempts: 0,
            ..LockoutPolicy::default()
        };
        assert!(!is_locked(&LockoutState::default(), at(10, 0)));
        assert!(
            register_failure(
                &LockoutState::default(),
                &policy,
                FailedFactor::Password,
                at(10, 0)
            )
            .newly_locked
        );
    }

    // Keycloak's defaults, except the quick-login check.
    fn growing(strategy: GrowthStrategy) -> LockoutPolicy {
        LockoutPolicy {
            max_failed_attempts: 3,
            lockout_duration: Duration::minutes(1),
            reset_window: Duration::hours(12),
            growth: Some(LockoutGrowth {
                strategy,
                longest: Duration::minutes(15),
                quick_window: Duration::zero(),
                quick_lock: Duration::minutes(1),
                permanent: false,
                temporary_lockouts: 0,
                second_factor_failures: 0,
            }),
        }
    }

    fn with(policy: LockoutPolicy, change: impl Fn(&mut LockoutGrowth)) -> LockoutPolicy {
        let mut growth = policy.growth.unwrap();
        change(&mut growth);
        LockoutPolicy {
            growth: Some(growth),
            ..policy
        }
    }

    /// How long each of `times` failures locks, in minutes, each after the
    /// lock of the one before it ended.
    fn locks(policy: &LockoutPolicy, times: u32) -> Vec<Option<i64>> {
        let mut now = at(1, 0);
        let mut state = LockoutState::default();
        (0..times)
            .map(|_| {
                let outcome = register_failure(&state, policy, FailedFactor::Password, now);
                state = outcome.state;
                let lock = state.locked_until.map(|until| (until - now).num_minutes());
                assert_eq!(outcome.newly_locked, lock.is_some() || state.permanent);
                now = state.locked_until.unwrap_or(now) + Duration::seconds(5);
                lock
            })
            .collect()
    }

    #[test]
    fn locks_grow_at_every_multiple_of_the_limit() {
        let locked = locks(&growing(GrowthStrategy::Multiple), 7);
        let expected = [None, None, Some(1), Some(1), Some(1), Some(2), Some(2)];
        assert_eq!(locked, expected);
    }

    #[test]
    fn locks_grow_at_every_failure_up_to_the_longest() {
        let policy = with(growing(GrowthStrategy::Linear), |growth| {
            growth.longest = Duration::minutes(3)
        });
        let expected = [None, None, Some(1), Some(2), Some(3), Some(3)];
        assert_eq!(locks(&policy, 6), expected);
    }

    #[test]
    fn a_growing_count_starts_again_after_the_window() {
        let policy = growing(GrowthStrategy::Multiple);
        let locked = fail_n(&policy, 3, at(1, 0)).state;
        assert_eq!(locked.temporary_lockouts, 1);
        assert_eq!(effective_failed_attempts(&locked, &policy, at(13, 0)), 3);
        let next = register_failure(&locked, &policy, FailedFactor::Password, at(13, 1));
        assert_eq!(next.state.failed_attempts, 1);
        assert_eq!(next.state.temporary_lockouts, 0);
        assert!(!next.newly_locked);
    }

    #[test]
    fn failures_too_close_together_lock_at_once() {
        let policy = with(growing(GrowthStrategy::Multiple), |growth| {
            growth.quick_window = Duration::seconds(1)
        });
        let first = register_failure(
            &LockoutState::default(),
            &policy,
            FailedFactor::Password,
            at(1, 0),
        );
        assert!(!first.newly_locked);
        let half = at(1, 0) + Duration::milliseconds(500);
        let second = register_failure(&first.state, &policy, FailedFactor::Password, half);
        assert_eq!(second.state.locked_until, Some(half + Duration::minutes(1)));
        assert_eq!(
            second.state.temporary_lockouts, 0,
            "a quick lock is no strike"
        );
        let whole = at(1, 0) + Duration::seconds(1);
        assert!(
            !register_failure(&first.state, &policy, FailedFactor::Password, whole).newly_locked
        );
    }

    #[test]
    fn a_permanent_lock_comes_at_the_limit_and_never_ends() {
        let policy = with(growing(GrowthStrategy::Multiple), |growth| {
            growth.permanent = true
        });
        assert_eq!(locks(&policy, 2), [None, None]);
        let locked = fail_n(&policy, 3, at(1, 0));
        assert!(locked.newly_locked && locked.state.permanent);
        assert!(is_locked(&locked.state, at(1, 0) + Duration::days(3650)));
        // Nor do failures days apart start again.
        let two = fail_n(&policy, 2, at(1, 0)).state;
        let later = at(1, 0) + Duration::days(30);
        let third = register_failure(&two, &policy, FailedFactor::Password, later);
        assert!(third.state.permanent);
    }

    #[test]
    fn a_permanent_lock_can_follow_temporary_ones() {
        let policy = with(growing(GrowthStrategy::Multiple), |growth| {
            growth.permanent = true;
            growth.temporary_lockouts = 2;
        });
        let expected = [None, None, Some(1), Some(1), None];
        assert_eq!(locks(&policy, 5), expected, "the last one is for good");
    }

    #[test]
    fn wrong_second_factors_lock_for_good_when_limited() {
        let policy = with(growing(GrowthStrategy::Multiple), |growth| {
            growth.second_factor_failures = 1
        });
        let once = register_failure(
            &LockoutState::default(),
            &policy,
            FailedFactor::Second,
            at(1, 0),
        );
        assert_eq!(once.state.second_factor_failures, 1);
        assert!(!once.newly_locked);
        let password = register_failure(&once.state, &policy, FailedFactor::Password, at(1, 1));
        assert!(!password.newly_locked);
        // The third failure also locks for a while; the second factor wins.
        let twice = register_failure(&password.state, &policy, FailedFactor::Second, at(1, 2));
        assert!(twice.state.permanent);
    }
}
