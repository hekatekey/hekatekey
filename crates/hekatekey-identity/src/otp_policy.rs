//! An organization's policy for the one-time codes of authenticator apps
//! under the names of Keycloak (`OTPPolicy`, the realm's `otpPolicy*`
//! fields). Zero I/O; the codes are [`crate::otp`]'s.
//!
//! The type, algorithm, digits, period and initial counter are those a device
//! is enrolled with and keeps. The window and whether a code may be used
//! again count for every device, each time it signs in.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::otp::{
    NewOtp, OtpAlgorithm, OtpCheck, OtpChoice, OtpKind, OtpParameters, MAX_OTP_INITIAL_COUNTER,
    MAX_OTP_PERIOD, MAX_OTP_WINDOW,
};

/// The settings; the defaults are Keycloak's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct OtpPolicy {
    #[serde(rename = "type")]
    pub kind: OtpKind,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    /// Seconds a TOTP code lasts.
    pub period: u32,
    /// The first counter of an HOTP device.
    pub initial_counter: u32,
    /// How many codes before (TOTP alone) and after the expected one count.
    pub look_ahead_window: u32,
    /// Whether a TOTP code may be used more than once.
    pub code_reusable: bool,
}

impl Default for OtpPolicy {
    fn default() -> Self {
        let (own, check) = (OtpParameters::default(), OtpCheck::default());
        Self {
            kind: own.kind,
            algorithm: own.algorithm,
            digits: own.digits,
            period: own.period,
            initial_counter: own.initial_counter,
            look_ahead_window: check.window,
            code_reusable: check.reusable,
        }
    }
}

const TYPE: &str = "otpPolicyType";
const ALGORITHM: &str = "otpPolicyAlgorithm";
const DIGITS: &str = "otpPolicyDigits";
const PERIOD: &str = "otpPolicyPeriod";
const COUNTER: &str = "otpPolicyInitialCounter";
const WINDOW: &str = "otpPolicyLookAheadWindow";
const REUSABLE: &str = "otpPolicyCodeReusable";
/// The realm attribute in which Keycloak keeps [`OtpPolicy::code_reusable`].
pub const REUSABLE_ATTRIBUTE: &str = "realmReusableOtpCode";

/// Whether the realm field `name` is one of these settings.
pub fn is_otp_policy(name: &str) -> bool {
    [TYPE, ALGORITHM, DIGITS, PERIOD, COUNTER, WINDOW, REUSABLE].contains(&name)
}

impl OtpPolicy {
    /// What a device is enrolled with.
    pub fn parameters(&self) -> OtpParameters {
        OtpParameters {
            kind: self.kind,
            algorithm: self.algorithm,
            digits: self.digits,
            period: self.period,
            initial_counter: self.initial_counter,
        }
    }

    /// The enrollment of a device, `additional` to others or not.
    pub fn enrollment(&self, additional: bool) -> NewOtp {
        NewOtp {
            parameters: self.parameters(),
            window: self.look_ahead_window,
            additional,
        }
    }

    /// How a code of `device` is checked.
    pub fn check(&self, device: OtpChoice) -> OtpCheck {
        OtpCheck {
            device,
            window: self.look_ahead_window,
            reusable: self.code_reusable,
        }
    }

    /// What holds under each of `policies`: for a check before it is known
    /// which one is in force.
    pub fn strictest(policies: impl IntoIterator<Item = Self>) -> Self {
        policies
            .into_iter()
            .reduce(|one, other| Self {
                look_ahead_window: one.look_ahead_window.min(other.look_ahead_window),
                code_reusable: one.code_reusable && other.code_reusable,
                ..one
            })
            .unwrap_or_default()
    }

    /// Every value out of range: the setting, and why.
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let mut problems = self.parameters().problems();
        if self.look_ahead_window > MAX_OTP_WINDOW {
            let why = format!("must be from 0 to {MAX_OTP_WINDOW}");
            problems.push(("lookAheadWindow", why));
        }
        problems
    }

    /// The realm fields that say these settings.
    pub fn fields(&self) -> Map<String, Value> {
        let fields = json!({
            TYPE: self.kind, ALGORITHM: self.algorithm, DIGITS: self.digits,
            PERIOD: self.period, COUNTER: self.initial_counter,
            WINDOW: self.look_ahead_window, REUSABLE: self.code_reusable,
        });
        match fields {
            Value::Object(fields) => fields,
            _ => Map::new(),
        }
    }

    /// These settings with the realm fields `body` has. One left out or
    /// `null` stays as it is.
    pub fn with(&self, body: &Map<String, Value>) -> Result<Self, String> {
        let mut own = *self;
        let given = |name: &str| body.get(name).filter(|value| !value.is_null());
        // The field of the realm says it better than the attribute it is kept
        // in.
        let attribute = given("attributes").and_then(|all| all.get(REUSABLE_ATTRIBUTE));
        if let Some(reusable) = attribute.filter(|value| !value.is_null()) {
            own.code_reusable = match reusable.as_str() {
                Some("true") => true,
                Some("false" | "") => false,
                _ => return Err(format!("{REUSABLE_ATTRIBUTE}: \"true\" or \"false\"")),
            };
        }
        if let Some(kind) = given(TYPE) {
            let kind = kind.as_str().and_then(OtpKind::parse);
            own.kind = kind.ok_or_else(|| format!("{TYPE}: totp or hotp"))?;
        }
        if let Some(algorithm) = given(ALGORITHM) {
            let algorithm = algorithm.as_str().and_then(OtpAlgorithm::parse);
            own.algorithm = algorithm
                .ok_or_else(|| format!("{ALGORITHM}: HmacSHA1, HmacSHA256 or HmacSHA512"))?;
        }
        if let Some(digits) = given(DIGITS) {
            let digits = digits.as_u64().filter(|digits| matches!(digits, 6 | 8));
            own.digits = digits.ok_or_else(|| format!("{DIGITS}: 6 or 8"))? as u8;
        }
        for (field, number, min, max) in [
            (PERIOD, &mut own.period, 1, MAX_OTP_PERIOD),
            (
                COUNTER,
                &mut own.initial_counter,
                0,
                MAX_OTP_INITIAL_COUNTER,
            ),
            (WINDOW, &mut own.look_ahead_window, 0, MAX_OTP_WINDOW),
        ] {
            if let Some(value) = given(field) {
                *number = value
                    .as_u64()
                    .and_then(|number| u32::try_from(number).ok())
                    .filter(|number| (min..=max).contains(number))
                    .ok_or_else(|| format!("{field}: from {min} to {max}"))?;
            }
        }
        if let Some(reusable) = given(REUSABLE) {
            own.code_reusable = reusable
                .as_bool()
                .ok_or_else(|| format!("{REUSABLE}: true or false"))?;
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
        let fields = object(json!({
            "otpPolicyType": "hotp", "otpPolicyAlgorithm": "HmacSHA512",
            "otpPolicyDigits": 8, "otpPolicyPeriod": 60, "otpPolicyInitialCounter": 7,
            "otpPolicyLookAheadWindow": 3, "otpPolicyCodeReusable": true
        }));
        let own = OtpPolicy::default().with(&fields).unwrap();
        assert!(own.problems().is_empty());
        assert_eq!(own.fields(), fields);
        assert!(fields.keys().all(|name| is_otp_policy(name)));
        assert!(crate::keycloak_realm::realm_unknown(&fields).is_empty());
        assert!(crate::keycloak_realm::realm_without_effect(&fields).is_empty());
        let stored = serde_json::to_value(own).unwrap();
        assert_eq!(serde_json::from_value::<OtpPolicy>(stored).unwrap(), own);
    }

    #[test]
    fn the_attribute_counts_unless_the_field_says_otherwise() {
        let mut body = object(json!({ "attributes": { "realmReusableOtpCode": "true" } }));
        assert!(OtpPolicy::default().with(&body).unwrap().code_reusable);
        body.insert(REUSABLE.into(), json!(false));
        assert!(!OtpPolicy::default().with(&body).unwrap().code_reusable);
    }

    #[test]
    fn wrong_values_are_refused() {
        for wrong in [
            json!({ "otpPolicyType": "sms" }),
            json!({ "otpPolicyAlgorithm": "HmacMD5" }),
            json!({ "otpPolicyDigits": 7 }),
            json!({ "otpPolicyPeriod": 0 }),
            json!({ "otpPolicyPeriod": "30" }),
            json!({ "otpPolicyLookAheadWindow": 51 }),
            json!({ "otpPolicyInitialCounter": -1 }),
            json!({ "otpPolicyCodeReusable": "yes" }),
            json!({ "attributes": { "realmReusableOtpCode": "yes" } }),
        ] {
            assert!(OtpPolicy::default().with(&object(wrong)).is_err());
        }
        let own = OtpPolicy {
            look_ahead_window: 51,
            ..OtpPolicy::default()
        };
        assert_eq!(own.problems()[0].0, "lookAheadWindow");
    }

    #[test]
    fn the_strictest_lets_through_only_what_all_do() {
        let lax = OtpPolicy {
            look_ahead_window: 5,
            code_reusable: true,
            ..OtpPolicy::default()
        };
        let both = OtpPolicy::strictest([lax, OtpPolicy::default()]);
        assert_eq!((both.look_ahead_window, both.code_reusable), (1, false));
        assert_eq!(OtpPolicy::strictest([lax]), lax);
        assert_eq!(OtpPolicy::strictest([]), OtpPolicy::default());
    }
}
