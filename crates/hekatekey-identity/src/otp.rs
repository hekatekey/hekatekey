//! One-time codes of an authenticator app: HOTP (RFC 4226) and TOTP (RFC
//! 6238) with the parameters Keycloak knows, and the devices of one account.
//! Zero I/O: a store loads an [`OtpAccount`], calls one of its methods and
//! saves it, all in one transaction, so that every rule about replays, labels
//! and pending enrollments is here once.
//!
//! # Replay prevention
//!
//! Each device has the counter of the next code it accepts. A code that
//! matches moves it past its own, in the same transaction, so neither that
//! code nor an older one is accepted again. For HOTP the counter is the
//! number of codes used; for TOTP it is the time step. A realm may let a TOTP
//! code be used again while its window lasts
//! ([`OtpCheck::reusable`], Keycloak's `otpPolicyCodeReusable`); the counter
//! moves all the same, so turning that off takes effect at once.

use aws_lc_rs::hmac;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use totp_rs::Secret;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The most devices one account has.
pub const MAX_OTP_DEVICES: usize = 20;
/// The longest label of a device, in characters, as Keycloak's column.
pub const MAX_OTP_LABEL_LEN: usize = 255;
/// How long an enrollment waits for its first code.
pub const PENDING_OTP_TTL_SECS: i64 = 15 * 60;
/// The longest `period`, in seconds.
pub const MAX_OTP_PERIOD: u32 = 120;
/// The most codes before and after the expected one that are accepted.
pub const MAX_OTP_WINDOW: u32 = 50;
/// The highest counter a new HOTP device starts from.
pub const MAX_OTP_INITIAL_COUNTER: u32 = i32::MAX as u32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpKind {
    #[default]
    Totp,
    Hotp,
}

impl OtpKind {
    /// As Keycloak and the `otpauth://` URI write it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Hotp => "hotp",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Self::Totp, Self::Hotp]
            .into_iter()
            .find(|kind| kind.as_str() == name)
    }
}

/// The hash of the HMAC, named as Keycloak does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtpAlgorithm {
    #[default]
    #[serde(rename = "HmacSHA1")]
    Sha1,
    #[serde(rename = "HmacSHA256")]
    Sha256,
    #[serde(rename = "HmacSHA512")]
    Sha512,
}

impl OtpAlgorithm {
    const ALL: [Self; 3] = [Self::Sha1, Self::Sha256, Self::Sha512];

    /// Keycloak's name of it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "HmacSHA1",
            Self::Sha256 => "HmacSHA256",
            Self::Sha512 => "HmacSHA512",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|one| one.as_str() == name)
    }

    /// The `otpauth://` URI's name of it.
    pub fn uri_name(self) -> &'static str {
        &self.as_str()["Hmac".len()..]
    }

    /// The HOTP value of `counter`, before it is cut to digits: RFC 4226
    /// §5.3.
    fn truncated(self, key: &[u8], counter: u64) -> u32 {
        let hash = match self {
            Self::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha512 => hmac::HMAC_SHA512,
        };
        let digest = hmac::sign(&hmac::Key::new(hash, key), &counter.to_be_bytes());
        let digest = digest.as_ref();
        let offset = usize::from(digest[digest.len() - 1] & 0x0f);
        let four = [
            digest[offset] & 0x7f,
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ];
        u32::from_be_bytes(four)
    }
}

/// What a device computes its codes with. Fixed when it is enrolled: the app
/// that has the secret knows nothing of a policy that changes later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct OtpParameters {
    #[serde(rename = "type")]
    pub kind: OtpKind,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    /// Seconds a TOTP code lasts.
    pub period: u32,
    /// The first counter of a HOTP device.
    pub initial_counter: u32,
}

impl Default for OtpParameters {
    /// Keycloak's, which every authenticator app knows.
    fn default() -> Self {
        Self {
            kind: OtpKind::Totp,
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            initial_counter: 0,
        }
    }
}

impl OtpParameters {
    /// What is wrong with them: the field and why.
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let mut problems = Vec::new();
        if !matches!(self.digits, 6 | 8) {
            problems.push(("digits", "must be 6 or 8".to_string()));
        }
        if !(1..=MAX_OTP_PERIOD).contains(&self.period) {
            problems.push(("period", format!("must be from 1 to {MAX_OTP_PERIOD}")));
        }
        if self.initial_counter > MAX_OTP_INITIAL_COUNTER {
            let most = MAX_OTP_INITIAL_COUNTER;
            problems.push(("initialCounter", format!("must be from 0 to {most}")));
        }
        problems
    }

    /// The time step of `now`, of a TOTP device.
    fn step(&self, now: DateTime<Utc>) -> u64 {
        now.timestamp().max(0) as u64 / u64::from(self.period.max(1))
    }

    fn code(&self, key: &[u8], counter: u64) -> Zeroizing<String> {
        let digits = u32::from(self.digits.clamp(1, 9));
        let value = self.algorithm.truncated(key, counter) % 10_u32.pow(digits);
        let width = digits as usize;
        Zeroizing::new(format!("{value:0width$}"))
    }

    /// The code of `secret_base32` at `counter`.
    pub fn code_at(&self, secret_base32: &str, counter: u64) -> Result<String, Error> {
        Ok(self.code(&key_of(secret_base32)?, counter).to_string())
    }

    /// The TOTP code of `secret_base32` at `now`, as the app shows it.
    pub fn code_now(&self, secret_base32: &str, now: DateTime<Utc>) -> Result<String, Error> {
        self.code_at(secret_base32, self.step(now))
    }

    /// The counter of the code `typed` among those acceptable now, `next`
    /// being the first that was not used.
    fn matching(
        &self,
        secret_base32: &str,
        typed: &str,
        next: u64,
        check: &OtpCheck,
        now: DateTime<Utc>,
    ) -> Result<Option<u64>, Error> {
        if typed.len() != usize::from(self.digits) {
            return Ok(None);
        }
        let key = key_of(secret_base32)?;
        let window = u64::from(check.window.min(MAX_OTP_WINDOW));
        let (first, last) = match self.kind {
            OtpKind::Hotp => (next, next.saturating_add(window)),
            OtpKind::Totp => {
                let step = self.step(now);
                let first = step.saturating_sub(window);
                let first = if check.reusable {
                    first
                } else {
                    first.max(next)
                };
                (first, step.saturating_add(window))
            }
        };
        // All of them, whichever matches: the time says nothing of which.
        let mut found = None;
        for counter in first..=last {
            let same = self.code(&key, counter).as_bytes().ct_eq(typed.as_bytes());
            if bool::from(same) && found.is_none() {
                found = Some(counter);
            }
        }
        Ok(found)
    }

    /// The `otpauth://` URI an authenticator app scans.
    pub fn otpauth_url(&self, secret_base32: &str, issuer: &str, account: &str) -> String {
        // A colon ends the issuer in the label.
        let encode = |text: &str| -> String {
            let text = text.replace(':', "");
            url::form_urlencoded::byte_serialize(text.as_bytes())
                .collect::<String>()
                .replace('+', "%20")
        };
        let (issuer, account) = (encode(issuer), encode(account));
        let moving = match self.kind {
            OtpKind::Totp => format!("period={}", self.period),
            OtpKind::Hotp => format!("counter={}", self.initial_counter),
        };
        format!(
            "otpauth://{}/{issuer}:{account}?secret={secret_base32}&digits={}&algorithm={}&issuer={issuer}&{moving}",
            self.kind.as_str(),
            self.digits,
            self.algorithm.uri_name(),
        )
    }
}

fn key_of(secret_base32: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Never say what the secret was.
    let secret = Secret::try_from_base32(secret_base32)
        .map_err(|_| Error::Internal("an OTP secret is not valid base32".to_string()))?;
    Ok(Zeroizing::new(secret.as_bytes().to_vec()))
}

/// Which devices a code may be of.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OtpChoice {
    /// The first one, as Keycloak does when nobody chose.
    #[default]
    First,
    /// The one the user chose.
    Device(Uuid),
    /// Any: for who proves a second factor outside a sign-in page.
    Any,
}

/// How a realm checks a code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OtpCheck {
    pub device: OtpChoice,
    /// How many codes before and after the expected one count (for HOTP only
    /// after).
    pub window: u32,
    /// Whether a TOTP code may be used more than once.
    pub reusable: bool,
}

impl Default for OtpCheck {
    fn default() -> Self {
        Self {
            device: OtpChoice::First,
            window: 1,
            reusable: false,
        }
    }
}

/// An enrollment to begin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewOtp {
    pub parameters: OtpParameters,
    /// [`OtpCheck::window`] for its first code.
    pub window: u32,
    /// Whether it is to join the devices the account has. Otherwise it is
    /// refused when there is one: whoever holds a session but no device
    /// cannot bring in their own.
    pub additional: bool,
}

impl Default for NewOtp {
    fn default() -> Self {
        Self {
            parameters: OtpParameters::default(),
            window: OtpCheck::default().window,
            additional: false,
        }
    }
}

/// A new secret, shown once.
#[derive(Clone, PartialEq, Eq)]
pub struct OtpEnrollment {
    pub secret_base32: String,
    pub parameters: OtpParameters,
}

impl OtpEnrollment {
    /// A random secret of 160 bits (RFC 4226 §4), or as long as a longer hash.
    pub fn generate(parameters: OtpParameters) -> Self {
        let mut secret = Zeroizing::new(match parameters.algorithm {
            OtpAlgorithm::Sha1 => vec![0_u8; 20],
            OtpAlgorithm::Sha256 => vec![0_u8; 32],
            OtpAlgorithm::Sha512 => vec![0_u8; 64],
        });
        OsRng.fill_bytes(&mut secret);
        Self {
            secret_base32: Secret::new(secret.to_vec().into_boxed_slice()).to_base32(),
            parameters,
        }
    }

    pub fn otpauth_url(&self, issuer: &str, account: &str) -> String {
        self.parameters
            .otpauth_url(&self.secret_base32, issuer, account)
    }
}

impl std::fmt::Debug for OtpEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtpEnrollment")
            .field("secret_base32", &"[REDACTED]")
            .field("parameters", &self.parameters)
            .finish()
    }
}

impl Drop for OtpEnrollment {
    fn drop(&mut self) {
        self.secret_base32.zeroize();
    }
}

impl ZeroizeOnDrop for OtpEnrollment {}

/// A device of an account, without its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtpDevice {
    pub id: Uuid,
    /// Empty when its user gave none.
    pub label: String,
    pub parameters: OtpParameters,
    /// The counter of the next code.
    pub next_counter: u64,
    pub created_at: DateTime<Utc>,
}

/// A device that comes from another server.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportedOtp {
    pub label: String,
    pub parameters: OtpParameters,
    pub secret_base32: Zeroizing<String>,
    pub next_counter: u64,
    /// `None`: now.
    pub created_at: Option<DateTime<Utc>>,
}

impl ImportedOtp {
    /// A device without a label that has `secret_base32` and the default
    /// parameters.
    pub fn of_secret(secret_base32: &str) -> Self {
        Self {
            label: String::new(),
            parameters: OtpParameters::default(),
            secret_base32: Zeroizing::new(secret_base32.to_string()),
            next_counter: 0,
            created_at: None,
        }
    }
}

impl std::fmt::Debug for ImportedOtp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedOtp")
            .field("label", &self.label)
            .field("parameters", &self.parameters)
            .field("secret_base32", &"[REDACTED]")
            .finish()
    }
}

/// A device as a store keeps it: `secret` is what
/// [`TotpSeedKeeper`](crate::totp_seed::TotpSeedKeeper) made of it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeptDevice {
    id: Uuid,
    label: String,
    parameters: OtpParameters,
    secret: String,
    next_counter: u64,
    created_at: DateTime<Utc>,
}

/// An enrollment that waits for its first code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pending {
    parameters: OtpParameters,
    window: u32,
    additional: bool,
    secret: String,
    begun_at: DateTime<Utc>,
    /// When the account's sign-ins had been ended last, as it began.
    sign_ins_since: Option<DateTime<Utc>>,
}

/// The OTP devices of one account, in the order of preference, and the
/// enrollment in progress. What is serialized is what stores keep.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpAccount {
    devices: Vec<KeptDevice>,
    pending: Option<Pending>,
}

impl std::fmt::Debug for OtpAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtpAccount")
            .field("devices", &self.devices())
            .field("pending", &self.pending.is_some())
            .finish()
    }
}

/// A label as it is kept, or why it cannot be one.
pub fn otp_label(typed: &str) -> Result<String, Error> {
    let label = typed.trim();
    if label.chars().count() > MAX_OTP_LABEL_LEN {
        let most = format!("must have at most {MAX_OTP_LABEL_LEN} characters");
        return Err(Error::invalid("userLabel", most));
    }
    if label.chars().any(char::is_control) {
        return Err(Error::invalid(
            "userLabel",
            "must not have control characters",
        ));
    }
    Ok(label.to_string())
}

/// Opens a stored secret.
type Open<'a> = &'a (dyn Fn(&str) -> Result<Zeroizing<String>, Error> + Sync);

impl OtpAccount {
    /// Of an account the store kept one confirmed `secret` of, from before
    /// there were several: for the migration to this.
    pub fn of_one(secret: &str, next_counter: u64, created_at: DateTime<Utc>) -> Self {
        Self {
            devices: vec![KeptDevice {
                id: Uuid::now_v7(),
                label: String::new(),
                parameters: OtpParameters::default(),
                secret: secret.to_string(),
                next_counter,
                created_at,
            }],
            pending: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        !self.devices.is_empty()
    }

    pub fn devices(&self) -> Vec<OtpDevice> {
        let public = |kept: &KeptDevice| OtpDevice {
            id: kept.id,
            label: kept.label.clone(),
            parameters: kept.parameters,
            next_counter: kept.next_counter,
            created_at: kept.created_at,
        };
        self.devices.iter().map(public).collect()
    }

    /// Whether each device `earlier` had is still here.
    pub fn has_all_of(&self, earlier: &Self) -> bool {
        let here = |device: &KeptDevice| self.position(device.id).is_some();
        earlier.devices.iter().all(here)
    }

    /// Start over with `new`, whose sealed secret is `secret`.
    pub fn enroll(
        &mut self,
        new: NewOtp,
        secret: String,
        sign_ins_since: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<(), Error> {
        if let Some((field, why)) = new.parameters.problems().into_iter().next() {
            return Err(Error::invalid(field, why));
        }
        if self.is_enabled() && !new.additional {
            let message = "an authenticator app is already set up for this user";
            return Err(Error::invalid("mfa", message));
        }
        if self.devices.len() >= MAX_OTP_DEVICES {
            let message = format!("a user has at most {MAX_OTP_DEVICES} authenticator apps");
            return Err(Error::invalid("mfa", message));
        }
        self.pending = Some(Pending {
            parameters: new.parameters,
            window: new.window,
            additional: new.additional,
            secret,
            begun_at: now,
            sign_ins_since,
        });
        Ok(())
    }

    /// The enrollment that a sign-in began which has not ended since, while
    /// it lasts.
    fn pending(
        &self,
        sign_ins_since: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Option<&Pending> {
        let lasts = Duration::seconds(PENDING_OTP_TTL_SECS);
        self.pending
            .as_ref()
            .filter(|pending| pending.sign_ins_since == sign_ins_since)
            .filter(|pending| now < pending.begun_at + lasts)
            // Another device came first: this enrollment began as if there
            // were none.
            .filter(|pending| pending.additional || !self.is_enabled())
    }

    /// Finish the enrollment with its first `code`, and call the device
    /// `label`. `NotFound` when there is none to finish, `Forbidden` when the
    /// code is wrong, `Validation` when the label cannot be, `Conflict` when
    /// another device has it.
    pub fn confirm(
        &mut self,
        code: &str,
        label: &str,
        sign_ins_since: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
        open: Open<'_>,
    ) -> Result<Uuid, Error> {
        let pending = self
            .pending(sign_ins_since, now)
            .cloned()
            .ok_or_else(|| Error::not_found("Mfa", "pending"))?;
        let secret = open(&pending.secret)?;
        let parameters = pending.parameters;
        let first = match parameters.kind {
            OtpKind::Totp => 0,
            OtpKind::Hotp => u64::from(parameters.initial_counter),
        };
        let check = OtpCheck {
            window: pending.window,
            ..OtpCheck::default()
        };
        let matched = parameters
            .matching(&secret, code, first, &check, now)?
            .ok_or_else(|| Error::Forbidden("invalid one-time code".to_string()))?;
        // Said only to whoever has the secret.
        let label = otp_label(label)?;
        if self.is_enabled() && label.is_empty() {
            return Err(Error::invalid("userLabel", "name this device"));
        }
        self.require_free(&label, None)?;
        let id = Uuid::now_v7();
        self.pending = None;
        self.devices.push(KeptDevice {
            id,
            label,
            parameters,
            secret: pending.secret,
            next_counter: matched.saturating_add(1),
            created_at: now,
        });
        Ok(id)
    }

    fn require_free(&self, label: &str, but: Option<Uuid>) -> Result<(), Error> {
        let taken = |kept: &KeptDevice| {
            Some(kept.id) != but && kept.label.to_lowercase() == label.to_lowercase()
        };
        if !label.is_empty() && self.devices.iter().any(taken) {
            let message = "Device already exists with the same name";
            return Err(Error::Conflict(message.to_string()));
        }
        Ok(())
    }

    /// The device `code` is of, which is used up by that.
    pub fn verify(
        &mut self,
        code: &str,
        check: &OtpCheck,
        now: DateTime<Utc>,
        open: Open<'_>,
    ) -> Result<Option<Uuid>, Error> {
        let asked = match check.device {
            OtpChoice::First => 0..self.devices.len().min(1),
            OtpChoice::Any => 0..self.devices.len(),
            OtpChoice::Device(id) => match self.position(id) {
                Some(at) => at..at + 1,
                None => return Ok(None),
            },
        };
        for device in &mut self.devices[asked] {
            let secret = open(&device.secret)?;
            let next = device.next_counter;
            let matched = device
                .parameters
                .matching(&secret, code, next, check, now)?;
            if let Some(counter) = matched {
                device.next_counter = next.max(counter.saturating_add(1));
                return Ok(Some(device.id));
            }
        }
        Ok(None)
    }

    fn position(&self, id: Uuid) -> Option<usize> {
        self.devices.iter().position(|device| device.id == id)
    }

    /// Returns whether there was one.
    pub fn remove(&mut self, id: Uuid) -> bool {
        let at = self.position(id);
        if let Some(at) = at {
            self.devices.remove(at);
            // It was begun on the word of what is gone.
            self.pending = None;
        }
        at.is_some()
    }

    /// Returns whether there is one.
    pub fn rename(&mut self, id: Uuid, label: &str) -> Result<bool, Error> {
        let Some(at) = self.position(id) else {
            return Ok(false);
        };
        let label = otp_label(label)?;
        self.require_free(&label, Some(id))?;
        self.devices[at].label = label;
        Ok(true)
    }

    /// Put `id` right after the device `after`, or first. Returns whether
    /// both are there.
    pub fn reorder(&mut self, id: Uuid, after: Option<Uuid>) -> bool {
        let Some(from) = self.position(id) else {
            return false;
        };
        if after.is_some_and(|after| self.position(after).is_none()) {
            return false;
        }
        if after == Some(id) {
            return true;
        }
        let device = self.devices.remove(from);
        let to = after
            .and_then(|after| self.position(after))
            .map_or(0, |at| at + 1);
        self.devices.insert(to, device);
        true
    }

    /// The devices of an account that has none here. Labels that repeat are
    /// kept: they were like that there.
    pub fn of_import(
        devices: &[ImportedOtp],
        now: DateTime<Utc>,
        seal: &dyn Fn(&str) -> Result<String, Error>,
    ) -> Result<Self, Error> {
        if devices.len() > MAX_OTP_DEVICES {
            let message = format!("a user has at most {MAX_OTP_DEVICES} authenticator apps");
            return Err(Error::invalid("mfa", message));
        }
        let kept = |one: &ImportedOtp| {
            if let Some((field, why)) = one.parameters.problems().into_iter().next() {
                return Err(Error::invalid(field, why));
            }
            Ok(KeptDevice {
                id: Uuid::now_v7(),
                label: otp_label(&one.label)?,
                parameters: one.parameters,
                secret: seal(&one.secret_base32)?,
                next_counter: one.next_counter,
                created_at: one.created_at.unwrap_or(now),
            })
        };
        Ok(Self {
            devices: devices.iter().map(kept).collect::<Result<_, _>>()?,
            pending: None,
        })
    }

    /// Seal each secret that `is_sealed` says is not. Returns whether there
    /// was one.
    pub fn seal(
        &mut self,
        is_sealed: fn(&str) -> bool,
        seal: &dyn Fn(&str) -> Result<String, Error>,
    ) -> Result<bool, Error> {
        let mut changed = false;
        let devices = self.devices.iter_mut().map(|device| &mut device.secret);
        let pending = self.pending.iter_mut().map(|pending| &mut pending.secret);
        for secret in devices.chain(pending) {
            if !is_sealed(secret) {
                *secret = seal(secret)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    /// As it is stored.
    pub fn to_json(&self) -> Result<String, Error> {
        serde_json::to_string(self).map_err(|e| Error::Internal(e.to_string()))
    }

    /// As it was stored. The error does not quote it.
    pub fn from_json(stored: &str) -> Result<Self, Error> {
        serde_json::from_str(stored)
            .map_err(|_| Error::Database("unreadable OTP devices".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn base32(ascii: &str) -> String {
        Secret::new(ascii.as_bytes().into()).to_base32()
    }

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(seconds, 0).unwrap()
    }

    fn open(stored: &str) -> Result<Zeroizing<String>, Error> {
        Ok(Zeroizing::new(stored.to_string()))
    }

    fn with(kind: OtpKind) -> OtpParameters {
        OtpParameters {
            kind,
            ..OtpParameters::default()
        }
    }

    /// An account with one device of `parameters`, and its secret.
    fn account(parameters: OtpParameters) -> (OtpAccount, String) {
        let mut account = OtpAccount::default();
        let secret = add(&mut account, parameters, "");
        (account, secret)
    }

    fn add(account: &mut OtpAccount, parameters: OtpParameters, label: &str) -> String {
        let secret = OtpEnrollment::generate(parameters).secret_base32.clone();
        let new = NewOtp {
            parameters,
            additional: account.is_enabled(),
            ..NewOtp::default()
        };
        account.enroll(new, secret.clone(), None, at(0)).unwrap();
        let first = parameters.code_at(&secret, 0).unwrap();
        account.confirm(&first, label, None, at(0), &open).unwrap();
        secret
    }

    #[test]
    fn hotp_follows_rfc_4226() {
        let secret = base32("12345678901234567890");
        let codes = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, code) in (0..).zip(codes) {
            let computed = with(OtpKind::Hotp).code_at(&secret, counter).unwrap();
            assert_eq!(computed, code);
        }
    }

    #[test]
    fn totp_follows_rfc_6238_with_each_hash() {
        let digits = "1234567890123456789012345678901234567890123456789012345678901234";
        for (algorithm, length, at_59, at_2005) in [
            (OtpAlgorithm::Sha1, 20, "94287082", "07081804"),
            (OtpAlgorithm::Sha256, 32, "46119246", "68084774"),
            (OtpAlgorithm::Sha512, 64, "90693936", "25091201"),
        ] {
            let parameters = OtpParameters {
                algorithm,
                digits: 8,
                ..OtpParameters::default()
            };
            let secret = base32(&digits[..length]);
            assert_eq!(parameters.code_now(&secret, at(59)).unwrap(), at_59);
            let then = at(1_111_111_109);
            assert_eq!(parameters.code_now(&secret, then).unwrap(), at_2005);
        }
    }

    #[test]
    fn a_totp_code_counts_once_and_no_older_one_after_it() {
        let (mut account, secret) = account(with(OtpKind::Totp));
        let code = |step| with(OtpKind::Totp).code_at(&secret, step).unwrap();
        let now = at(100 * 30);
        let check = OtpCheck::default();
        let mut verify = |step: u64| {
            let found = account.verify(&code(step), &check, now, &open).unwrap();
            found.is_some()
        };
        assert!(!verify(98) && !verify(102), "outside the window");
        assert!(verify(100));
        assert!(!verify(100), "used");
        assert!(!verify(99), "older than one that was used");
        assert!(verify(101));
    }

    #[test]
    fn a_reusable_code_counts_again_until_the_realm_says_otherwise() {
        let (mut account, secret) = account(with(OtpKind::Totp));
        let code = with(OtpKind::Totp).code_at(&secret, 100).unwrap();
        let now = at(100 * 30);
        let reusable = OtpCheck {
            reusable: true,
            ..OtpCheck::default()
        };
        for _ in 0..2 {
            assert!(account
                .verify(&code, &reusable, now, &open)
                .unwrap()
                .is_some());
        }
        let once = OtpCheck::default();
        assert!(account.verify(&code, &once, now, &open).unwrap().is_none());
    }

    #[test]
    fn an_hotp_counter_only_moves_forward() {
        let parameters = with(OtpKind::Hotp);
        let (mut account, secret) = account(parameters);
        let check = OtpCheck {
            window: 2,
            // Means nothing for these.
            reusable: true,
            ..OtpCheck::default()
        };
        let mut verify = |counter| {
            let code = parameters.code_at(&secret, counter).unwrap();
            account
                .verify(&code, &check, at(0), &open)
                .unwrap()
                .is_some()
        };
        assert!(!verify(0), "the one that confirmed it");
        assert!(!verify(4), "three ahead");
        assert!(verify(3));
        assert!(!verify(1) && !verify(2) && !verify(3));
        assert!(verify(4));
    }

    #[test]
    fn a_code_of_another_length_is_none() {
        let (mut account, secret) = account(with(OtpKind::Totp));
        let long = OtpParameters {
            digits: 8,
            ..OtpParameters::default()
        };
        let code = long.code_at(&secret, 100).unwrap();
        let verified = account.verify(&code, &OtpCheck::default(), at(3000), &open);
        assert!(verified.unwrap().is_none());
    }

    #[test]
    fn a_code_is_of_the_device_that_was_asked_for() {
        let parameters = with(OtpKind::Totp);
        let (mut account, _) = account(parameters);
        let secret = add(&mut account, parameters, "tablet");
        let second = account.devices()[1].id;
        let code = parameters.code_at(&secret, 100).unwrap();
        let mut verify = |device| {
            let check = OtpCheck {
                device,
                ..OtpCheck::default()
            };
            account.verify(&code, &check, at(3000), &open).unwrap()
        };
        assert_eq!(verify(OtpChoice::First), None);
        assert_eq!(verify(OtpChoice::Device(Uuid::now_v7())), None);
        assert_eq!(verify(OtpChoice::Device(second)), Some(second));
        assert_eq!(verify(OtpChoice::Any), None, "used");
    }

    #[test]
    fn an_enrollment_is_refused_beside_a_device_unless_it_says_so() {
        let (mut account, _) = account(OtpParameters::default());
        let plain = account.enroll(NewOtp::default(), "s".into(), None, at(0));
        assert_eq!(plain.unwrap_err().status_code(), 400);

        // One that began when there was none does not join either.
        let mut racing = OtpAccount::default();
        let parameters = OtpParameters::default();
        let secret = OtpEnrollment::generate(parameters).secret_base32.clone();
        racing
            .enroll(NewOtp::default(), secret.clone(), None, at(0))
            .unwrap();
        racing.devices = account.devices.clone();
        let code = parameters.code_at(&secret, 0).unwrap();
        let late = racing.confirm(&code, "mine", None, at(0), &open);
        assert!(late.unwrap_err().is_not_found());
    }

    #[test]
    fn an_enrollment_ends_with_its_sign_in_and_with_time() {
        let parameters = OtpParameters::default();
        let begun = Some(at(5));
        let secret = OtpEnrollment::generate(parameters).secret_base32.clone();
        let mut account = OtpAccount::default();
        account
            .enroll(NewOtp::default(), secret.clone(), begun, at(0))
            .unwrap();
        let late = at(PENDING_OTP_TTL_SECS);
        for (since, now) in [(None, at(0)), (Some(at(6)), at(0)), (begun, late)] {
            let code = parameters.code_now(&secret, now).unwrap();
            let refused = account.confirm(&code, "", since, now, &open);
            assert!(refused.unwrap_err().is_not_found());
        }
        let code = parameters.code_now(&secret, at(0)).unwrap();
        account.confirm(&code, "", begun, at(0), &open).unwrap();
        // And is over once it is done.
        let again = account.confirm(&code, "x", begun, at(0), &open);
        assert!(again.unwrap_err().is_not_found());
    }

    #[test]
    fn labels_are_unique_and_a_second_device_needs_one() {
        let (mut account, _) = account(OtpParameters::default());
        let parameters = OtpParameters::default();
        add(&mut account, parameters, " Phone ");
        assert_eq!(account.devices()[1].label, "Phone");
        let secret = OtpEnrollment::generate(parameters).secret_base32.clone();
        let new = NewOtp {
            parameters,
            additional: true,
            ..NewOtp::default()
        };
        account.enroll(new, secret.clone(), None, at(0)).unwrap();
        let code = parameters.code_at(&secret, 0).unwrap();
        let long = "x".repeat(MAX_OTP_LABEL_LEN + 1);
        let refusals = [
            ("", 400),
            (" ", 400),
            ("PHONE", 409),
            ("a\u{7}", 400),
            (&long, 400),
        ];
        for (label, status) in refusals {
            let refused = account.confirm(&code, label, None, at(0), &open);
            assert_eq!(refused.unwrap_err().status_code(), status, "{label:?}");
        }
        account
            .confirm(&code, "Tablet", None, at(0), &open)
            .unwrap();

        let [_, phone, tablet] = &account.devices()[..] else {
            panic!("three devices");
        };
        assert!(account.rename(tablet.id, "phone").is_err());
        assert!(account.rename(phone.id, "phone").unwrap(), "its own");
        assert!(!account.rename(Uuid::now_v7(), "other").unwrap());
    }

    #[test]
    fn devices_are_moved_and_removed_one_by_one() {
        let (mut account, _) = account(OtpParameters::default());
        add(&mut account, OtpParameters::default(), "b");
        add(&mut account, OtpParameters::default(), "c");
        let ids: Vec<Uuid> = account.devices().iter().map(|one| one.id).collect();
        let order = |account: &OtpAccount| -> Vec<usize> {
            let devices = account.devices();
            let place = |one: &OtpDevice| ids.iter().position(|id| *id == one.id).unwrap();
            devices.iter().map(place).collect()
        };
        assert!(account.reorder(ids[2], None));
        assert_eq!(order(&account), [2, 0, 1]);
        assert!(account.reorder(ids[2], Some(ids[1])));
        assert_eq!(order(&account), [0, 1, 2]);
        assert!(account.reorder(ids[0], Some(ids[0])));
        assert!(!account.reorder(ids[0], Some(Uuid::now_v7())));
        assert!(!account.reorder(Uuid::now_v7(), None));
        assert!(account.remove(ids[1]) && !account.remove(ids[1]));
        assert_eq!(order(&account), [0, 2]);
    }

    #[test]
    fn what_is_stored_reads_back_and_debug_shows_no_secret() {
        let (mut account, secret) = account(OtpParameters::default());
        let stored = account.to_json().unwrap();
        assert_eq!(OtpAccount::from_json(&stored).unwrap(), account);
        assert!(!format!("{account:?}").contains(&secret));
        let sealed = |stored: &str| stored.starts_with("sealed:");
        let seal = |plain: &str| Ok(format!("sealed:{plain}"));
        assert!(account.seal(sealed, &seal).unwrap());
        assert!(!account.seal(sealed, &seal).unwrap());
        let bad = OtpAccount::from_json(&secret).unwrap_err();
        assert!(!bad.to_string().contains(&secret));
    }

    #[test]
    fn the_uri_carries_the_parameters() {
        let parameters = OtpParameters {
            algorithm: OtpAlgorithm::Sha512,
            digits: 8,
            period: 60,
            ..OtpParameters::default()
        };
        assert_eq!(
            parameters.otpauth_url("JBSWY3DP", "Acme Inc", "ada@acme.test"),
            "otpauth://totp/Acme%20Inc:ada%40acme.test?secret=JBSWY3DP&digits=8\
             &algorithm=SHA512&issuer=Acme%20Inc&period=60"
        );
        let counted = OtpParameters {
            initial_counter: 7,
            ..with(OtpKind::Hotp)
        };
        let url = counted.otpauth_url("JBSWY3DP", "A:cme", "x");
        assert!(url.starts_with("otpauth://hotp/Acme:x?") && url.ends_with("&counter=7"));
    }

    #[test]
    fn parameters_out_of_bounds_are_refused() {
        let good = OtpParameters::default();
        assert!(good.problems().is_empty());
        for bad in [
            OtpParameters { digits: 7, ..good },
            OtpParameters { period: 0, ..good },
            OtpParameters {
                period: 121,
                ..good
            },
            OtpParameters {
                initial_counter: u32::MAX,
                ..good
            },
        ] {
            assert_eq!(bad.problems().len(), 1);
            let new = NewOtp {
                parameters: bad,
                ..NewOtp::default()
            };
            let refused = OtpAccount::default().enroll(new, "s".into(), None, at(0));
            assert_eq!(refused.unwrap_err().status_code(), 400);
        }
    }
}
