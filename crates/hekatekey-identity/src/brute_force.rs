//! An organization's own account lockout, in Keycloak's terms (its realm's
//! "brute force detection"). Zero I/O; what it does is
//! [`crate::lockout`]'s.

use chrono::Duration;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::lockout::{GrowthStrategy, LockoutGrowth, LockoutPolicy};

/// The settings; the defaults are Keycloak's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct BruteForce {
    /// Off, wrong passwords never lock an account of the organization.
    pub protected: bool,
    pub failure_factor: i64,
    pub strategy: GrowthStrategy,
    pub wait_increment_seconds: i64,
    pub max_failure_wait_seconds: i64,
    pub max_delta_time_seconds: i64,
    pub quick_login_check_milliseconds: i64,
    pub minimum_quick_login_wait_seconds: i64,
    pub permanent_lockout: bool,
    pub max_temporary_lockouts: i64,
    pub max_secondary_auth_failures: i64,
}

impl Default for BruteForce {
    fn default() -> Self {
        // `RealmRepresentation`'s and `RepresentationToModel`'s.
        BruteForce {
            protected: true,
            failure_factor: 30,
            strategy: GrowthStrategy::Multiple,
            wait_increment_seconds: 60,
            max_failure_wait_seconds: 900,
            max_delta_time_seconds: 43_200,
            quick_login_check_milliseconds: 1000,
            minimum_quick_login_wait_seconds: 60,
            permanent_lockout: false,
            max_temporary_lockouts: 0,
            max_secondary_auth_failures: 0,
        }
    }
}

type Number = fn(&mut BruteForce) -> &mut i64;

/// The numbers: the realm field, the setting, and the least and most it can
/// be.
const NUMBERS: [(&str, &str, Number, i64, i64); 8] = [
    (
        "failureFactor",
        "failureFactor",
        |own| &mut own.failure_factor,
        1,
        10_000,
    ),
    (
        "waitIncrementSeconds",
        "waitIncrementSeconds",
        |own| &mut own.wait_increment_seconds,
        1,
        YEAR,
    ),
    (
        "maxFailureWaitSeconds",
        "maxFailureWaitSeconds",
        |own| &mut own.max_failure_wait_seconds,
        1,
        YEAR,
    ),
    (
        "maxDeltaTimeSeconds",
        "maxDeltaTimeSeconds",
        |own| &mut own.max_delta_time_seconds,
        1,
        YEAR,
    ),
    (
        "quickLoginCheckMilliSeconds",
        "quickLoginCheckMilliseconds",
        |own| &mut own.quick_login_check_milliseconds,
        0,
        3_600_000,
    ),
    (
        "minimumQuickLoginWaitSeconds",
        "minimumQuickLoginWaitSeconds",
        |own| &mut own.minimum_quick_login_wait_seconds,
        0,
        YEAR,
    ),
    (
        "maxTemporaryLockouts",
        "maxTemporaryLockouts",
        |own| &mut own.max_temporary_lockouts,
        0,
        10_000,
    ),
    (
        "maxSecondaryAuthFailures",
        "maxSecondaryAuthFailures",
        |own| &mut own.max_secondary_auth_failures,
        0,
        10_000,
    ),
];
const YEAR: i64 = 31_536_000;

const PROTECTED: &str = "bruteForceProtected";
const PERMANENT: &str = "permanentLockout";
const STRATEGY: &str = "bruteForceStrategy";

/// Whether the realm field `name` is one of these settings.
pub fn is_brute_force(name: &str) -> bool {
    [PROTECTED, PERMANENT, STRATEGY].contains(&name)
        || NUMBERS.iter().any(|(field, ..)| *field == name)
}

fn count(number: i64) -> u32 {
    u32::try_from(number.max(0)).unwrap_or(u32::MAX)
}

impl BruteForce {
    /// The settings that say what `policy` does.
    pub fn of(policy: Option<&LockoutPolicy>) -> Self {
        let Some(policy) = policy else {
            return BruteForce {
                protected: false,
                ..BruteForce::default()
            };
        };
        let lock = policy.lockout_duration.num_seconds();
        let growth = policy.growth.unwrap_or(LockoutGrowth {
            strategy: GrowthStrategy::Multiple,
            longest: policy.lockout_duration,
            quick_window: Duration::zero(),
            quick_lock: Duration::zero(),
            permanent: false,
            temporary_lockouts: 0,
            second_factor_failures: 0,
        });
        BruteForce {
            protected: true,
            failure_factor: i64::from(policy.max_failed_attempts),
            strategy: growth.strategy,
            wait_increment_seconds: lock,
            max_failure_wait_seconds: growth.longest.num_seconds(),
            max_delta_time_seconds: policy.reset_window.num_seconds(),
            quick_login_check_milliseconds: growth.quick_window.num_milliseconds(),
            minimum_quick_login_wait_seconds: growth.quick_lock.num_seconds(),
            permanent_lockout: growth.permanent,
            max_temporary_lockouts: i64::from(growth.temporary_lockouts),
            max_secondary_auth_failures: i64::from(growth.second_factor_failures),
        }
    }

    /// The policy, unless accounts are not protected.
    pub fn policy(&self) -> Option<LockoutPolicy> {
        self.protected.then(|| LockoutPolicy {
            max_failed_attempts: count(self.failure_factor),
            lockout_duration: Duration::seconds(self.wait_increment_seconds),
            reset_window: Duration::seconds(self.max_delta_time_seconds),
            growth: Some(LockoutGrowth {
                strategy: self.strategy,
                longest: Duration::seconds(self.max_failure_wait_seconds),
                quick_window: Duration::milliseconds(self.quick_login_check_milliseconds),
                quick_lock: Duration::seconds(self.minimum_quick_login_wait_seconds),
                permanent: self.permanent_lockout,
                temporary_lockouts: count(self.max_temporary_lockouts),
                second_factor_failures: count(self.max_secondary_auth_failures),
            }),
        })
    }

    /// Every number out of range: the setting, and why.
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let mut own = self.clone();
        NUMBERS
            .iter()
            .filter(|(_, _, number, min, max)| !(min..=max).contains(&&*number(&mut own)))
            .map(|(_, name, _, min, max)| (*name, format!("must be between {min} and {max}")))
            .collect()
    }

    /// The realm fields that say these settings.
    pub fn fields(&self) -> Map<String, Value> {
        let mut own = self.clone();
        let mut fields = Map::new();
        fields.insert(PROTECTED.into(), json!(self.protected));
        fields.insert(PERMANENT.into(), json!(self.permanent_lockout));
        fields.insert(STRATEGY.into(), json!(self.strategy));
        for (field, _, number, ..) in NUMBERS {
            fields.insert(field.into(), json!(*number(&mut own)));
        }
        fields
    }

    /// These settings with the realm fields `body` has. One left out or
    /// `null` stays as it is.
    pub fn with(&self, body: &Map<String, Value>) -> Result<Self, String> {
        let mut own = self.clone();
        let given = |name: &str| body.get(name).filter(|value| !value.is_null());
        for (name, switch) in [
            (PROTECTED, &mut own.protected),
            (PERMANENT, &mut own.permanent_lockout),
        ] {
            if let Some(value) = given(name) {
                *switch = value
                    .as_bool()
                    .ok_or_else(|| format!("{name}: true or false"))?;
            }
        }
        if let Some(value) = given(STRATEGY) {
            own.strategy = serde_json::from_value(value.clone())
                .map_err(|_| format!("{STRATEGY}: MULTIPLE or LINEAR"))?;
        }
        for (field, _, number, min, max) in NUMBERS {
            if let Some(value) = given(field) {
                *number(&mut own) = value
                    .as_i64()
                    .filter(|number| (min..=max).contains(number))
                    .ok_or_else(|| format!("{field}: from {min} to {max}"))?;
            }
        }
        Ok(own)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn a_realm_reads_back_as_written() {
        let own = BruteForce::default()
            .with(&object(json!({
                "bruteForceProtected": true, "permanentLockout": true,
                "maxTemporaryLockouts": 2, "bruteForceStrategy": "LINEAR",
                "maxFailureWaitSeconds": 600, "minimumQuickLoginWaitSeconds": 30,
                "waitIncrementSeconds": 20, "quickLoginCheckMilliSeconds": 500,
                "maxDeltaTimeSeconds": 3600, "failureFactor": 4,
                "maxSecondaryAuthFailures": 5, "realm": "acme"
            })))
            .unwrap();
        assert!(own.problems().is_empty());
        assert_eq!(BruteForce::of(own.policy().as_ref()), own);
        assert_eq!(BruteForce::default().with(&own.fields()).unwrap(), own);
        assert!(own.fields().keys().all(|name| is_brute_force(name)));
    }

    #[test]
    fn the_deployments_lock_reads_as_one_that_does_not_grow() {
        let policy = LockoutPolicy::default();
        let shown = BruteForce::of(Some(&policy));
        assert_eq!(shown.failure_factor, 5);
        assert_eq!(shown.wait_increment_seconds, 900);
        assert_eq!(shown.max_failure_wait_seconds, 900);
        assert_eq!(shown.quick_login_check_milliseconds, 0);
        assert!(shown.problems().is_empty());
    }

    #[test]
    fn off_is_no_policy() {
        let off = BruteForce::default().with(&object(json!({ "bruteForceProtected": false })));
        assert_eq!(off.unwrap().policy(), None);
        assert!(!BruteForce::of(None).protected);
    }

    #[test]
    fn wrong_values_are_refused() {
        for wrong in [
            json!({ "failureFactor": 0 }),
            json!({ "failureFactor": "3" }),
            json!({ "waitIncrementSeconds": -1 }),
            json!({ "bruteForceStrategy": "EXPONENTIAL" }),
            json!({ "permanentLockout": "yes" }),
        ] {
            assert!(BruteForce::default().with(&object(wrong)).is_err());
        }
        let own = BruteForce {
            failure_factor: 0,
            ..BruteForce::default()
        };
        assert_eq!(own.problems()[0].0, "failureFactor");
    }
}
