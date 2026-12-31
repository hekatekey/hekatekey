//! The OAuth 2.0 Device Authorization Grant (RFC 8628): codes, the state of
//! one device authorization, and the polling rules. Zero I/O; storage is
//! [`DeviceAuthorizationStore`] (`hekatekey-postgres`).
//!
//! # Codes
//!
//! - The **device code** is what the device polls with: 256 random bits,
//!   base64url ([`generate_device_code`], §5.2 "very high entropy"). Only
//!   its SHA-256 is stored.
//! - The **user code** is what a person types on another screen: eight
//!   characters of the base-20 alphabet `BCDFGHJKLMNPQRSTVWXZ` (§6.1: no
//!   vowels, so no words; no digits, so nothing to confuse with `O`/`I`),
//!   shown as `XXXX-XXXX` — 20⁸ ≈ 2.56·10¹⁰ codes (34.5 bits). With a few
//!   hundred codes live at any time and the per-address attempt limit the
//!   server applies, guessing one is infeasible (§5.1). Input is
//!   normalized ([`normalize_user_code`]): case, spaces and dashes do not
//!   matter.
//!
//! # Polling (§3.5)
//!
//! A device that polls again before its interval has passed gets
//! `slow_down`, and its interval grows by five seconds for good
//! ([`PollDecision`]).

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// `grant_type` of the device access token request (§3.4).
pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The user-code alphabet (RFC 8628 §6.1).
pub const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
/// Characters in a user code (without the dash).
pub const USER_CODE_LENGTH: usize = 8;
/// How much the interval grows on `slow_down` (§3.5).
pub const SLOW_DOWN_SECONDS: i64 = 5;

/// A fresh device code (256 bits, base64url).
pub fn generate_device_code() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 of a device code, hex: how it is stored and looked up.
pub fn hash_device_code(code: &str) -> String {
    Sha256::digest(code.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A fresh user code, normalized (`BCDFGHJK`). Uniform: rejection sampling
/// keeps the alphabet's 20 letters equally likely.
pub fn generate_user_code() -> String {
    let mut out = String::with_capacity(USER_CODE_LENGTH);
    while out.len() < USER_CODE_LENGTH {
        let mut byte = [0u8; 1];
        OsRng.fill_bytes(&mut byte);
        // 240 = 12 × 20: bytes at or above it would bias the draw.
        if byte[0] < 240 {
            out.push(USER_CODE_ALPHABET[(byte[0] % 20) as usize] as char);
        }
    }
    out
}

/// `BCDFGHJK` → `BCDF-GHJK`, how a code is shown.
pub fn format_user_code(normalized: &str) -> String {
    if normalized.len() == USER_CODE_LENGTH {
        format!("{}-{}", &normalized[..4], &normalized[4..])
    } else {
        normalized.to_string()
    }
}

/// What a person typed, as stored: upper case, without the separators
/// people add (spaces, dashes, dots). `None` when what is left is not a
/// user code at all (wrong length, a character outside the alphabet) — no
/// lookup is needed for that.
pub fn normalize_user_code(input: &str) -> Option<String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '.' | '\u{2010}'..='\u{2015}'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (cleaned.len() == USER_CODE_LENGTH && cleaned.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)))
        .then_some(cleaned)
}

/// Where a device authorization stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    /// Waiting for the user.
    Pending,
    /// The user approved: the next poll gets the tokens.
    Approved,
    /// The user declined: `access_denied`.
    Denied,
    /// The tokens were issued: the device code is spent.
    Consumed,
}

impl DeviceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceStatus::Pending => "pending",
            DeviceStatus::Approved => "approved",
            DeviceStatus::Denied => "denied",
            DeviceStatus::Consumed => "consumed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(DeviceStatus::Pending),
            "approved" => Some(DeviceStatus::Approved),
            "denied" => Some(DeviceStatus::Denied),
            "consumed" => Some(DeviceStatus::Consumed),
            _ => None,
        }
    }
}

/// What a device asked for (§3.1), validated.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRequest {
    /// Scope tokens, sorted and unique.
    pub scopes: Vec<String>,
    /// RFC 8707 resources.
    #[serde(default)]
    pub resources: Vec<String>,
    /// RFC 9396 authorization details, validated.
    #[serde(default)]
    pub authorization_details: Option<serde_json::Value>,
    /// RFC 7636 S256 challenge, when the device sent one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge: Option<String>,
    /// `S256` when `code_challenge` is set. `plain` is not stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge_method: Option<String>,
}

/// What the user granted: everything the token endpoint needs to mint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedGrant {
    pub user_id: Uuid,
    pub org_id: Uuid,
    /// A server-side session started for this grant (not the browser's): the
    /// tokens live and die with it.
    pub session_id: Uuid,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
    pub auth_time: DateTime<Utc>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    /// Granted (possibly enriched) authorization details.
    #[serde(default)]
    pub authorization_details: Option<serde_json::Value>,
    /// The agent the grant is delegated to (CIBA started by an agent).
    #[serde(default)]
    pub agent_id: Option<Uuid>,
}

/// One device authorization as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceAuthorization {
    pub device_code_hash: String,
    /// Normalized.
    pub user_code: String,
    pub client_id: String,
    pub request: DeviceRequest,
    pub status: DeviceStatus,
    pub grant: Option<ApprovedGrant>,
    /// Seconds between polls, as last told to the device.
    pub interval_seconds: i64,
    pub last_polled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl DeviceAuthorization {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

/// A poll's verdict on timing (§3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollDecision {
    /// On time. `interval` stays.
    OnTime,
    /// Too soon: answer `slow_down`; the interval is now `interval`.
    SlowDown { interval: i64 },
}

/// Whether a poll at `now` respects `interval` after `last` (a first poll
/// always does). A poll that is too soon raises the interval by
/// [`SLOW_DOWN_SECONDS`].
pub fn poll_decision(
    last: Option<DateTime<Utc>>,
    interval: i64,
    now: DateTime<Utc>,
) -> PollDecision {
    match last {
        // One second of slack for clocks and network jitter.
        Some(last) if now - last < Duration::seconds(interval) - Duration::seconds(1) => {
            PollDecision::SlowDown {
                interval: interval + SLOW_DOWN_SECONDS,
            }
        }
        _ => PollDecision::OnTime,
    }
}

/// A new device authorization.
#[derive(Clone, Debug)]
pub struct NewDeviceAuthorization {
    pub device_code_hash: String,
    pub user_code: String,
    pub client_id: String,
    pub org_id: Option<Uuid>,
    pub request: DeviceRequest,
    pub interval_seconds: i64,
    pub expires_at: DateTime<Utc>,
}

/// What recording a poll found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevicePoll {
    /// No such device code.
    Unknown,
    /// The authorization as it was when polled, and the timing verdict
    /// (already recorded: the new `last_polled_at`, and the new interval on
    /// `slow_down`).
    Found {
        authorization: Box<DeviceAuthorization>,
        decision: PollDecision,
    },
}

/// Device authorization storage.
#[async_trait]
pub trait DeviceAuthorizationStore: Send + Sync {
    /// Store a new authorization. A user code that collides with a stored
    /// one is a validation error on `user_code` — the caller draws another.
    async fn create(&self, new: NewDeviceAuthorization) -> Result<(), Error>;

    /// The pending, unexpired authorization with this normalized user code.
    async fn find_pending_by_user_code(
        &self,
        user_code: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<DeviceAuthorization>, Error>;

    /// By device code hash, whatever its state.
    async fn get(&self, device_code_hash: &str) -> Result<Option<DeviceAuthorization>, Error>;

    /// Record a poll at `now` (atomically with the timing decision).
    async fn poll(&self, device_code_hash: &str, now: DateTime<Utc>) -> Result<DevicePoll, Error>;

    /// Pending → approved with `grant`. `false` when it was no longer
    /// pending (decided already, or expired).
    async fn approve(
        &self,
        device_code_hash: &str,
        grant: &ApprovedGrant,
        now: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// Pending → denied. `false` when it was no longer pending.
    async fn deny(&self, device_code_hash: &str, now: DateTime<Utc>) -> Result<bool, Error>;

    /// Approved → consumed, exactly once: the grant for the one caller that
    /// wins, `None` for everyone else.
    async fn consume(
        &self,
        device_code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ApprovedGrant>, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: rfc8628-6.1-a, rfc8628-5.1-a
    #[test]
    fn user_codes_use_the_base_20_alphabet_and_are_uniform_enough() {
        let mut seen = std::collections::HashSet::new();
        let mut counts = [0usize; 20];
        for _ in 0..2000 {
            let code = generate_user_code();
            assert_eq!(code.len(), USER_CODE_LENGTH);
            for b in code.bytes() {
                assert!(USER_CODE_ALPHABET.contains(&b), "{code}");
                counts[USER_CODE_ALPHABET.iter().position(|a| *a == b).unwrap()] += 1;
            }
            seen.insert(code);
        }
        assert_eq!(seen.len(), 2000, "no repeats in a small sample");
        // 16000 letters over 20 symbols: each near 800.
        assert!(counts.iter().all(|c| (600..1000).contains(c)), "{counts:?}");
        // No vowels (no words), no digits (nothing to confuse with O/I/l).
        for confusing in b"AEIOUY0123456789" {
            assert!(!USER_CODE_ALPHABET.contains(confusing));
        }
        // 20^8 codes: 34.5 bits.
        assert!((20f64).powi(8).log2() > 34.0);
    }

    // req: rfc8628-6.1-b
    #[test]
    fn typed_codes_are_normalized() {
        assert_eq!(
            normalize_user_code("bcdf-ghjk").as_deref(),
            Some("BCDFGHJK")
        );
        assert_eq!(
            normalize_user_code(" BCDF GHJK ").as_deref(),
            Some("BCDFGHJK")
        );
        assert_eq!(
            normalize_user_code("BCDF\u{2013}GHJK").as_deref(),
            Some("BCDFGHJK")
        );
        assert_eq!(normalize_user_code("BCDF-GHJ"), None);
        assert_eq!(
            normalize_user_code("ABCD-EFGH"),
            None,
            "vowels are not in the alphabet"
        );
        assert_eq!(format_user_code("BCDFGHJK"), "BCDF-GHJK");
    }

    // req: rfc8628-5.2-a
    #[test]
    fn device_codes_are_256_bit_and_stored_hashed() {
        let code = generate_device_code();
        assert_eq!(URL_SAFE_NO_PAD.decode(&code).unwrap().len(), 32);
        assert_ne!(code, generate_device_code());
        assert_eq!(hash_device_code(&code).len(), 64);
        assert_eq!(hash_device_code(&code), hash_device_code(&code));
    }

    // req: rfc8628-3.5-c
    #[test]
    fn polling_too_fast_slows_the_device_down() {
        let now = Utc::now();
        assert_eq!(poll_decision(None, 5, now), PollDecision::OnTime);
        assert_eq!(
            poll_decision(Some(now - Duration::seconds(5)), 5, now),
            PollDecision::OnTime
        );
        assert_eq!(
            poll_decision(Some(now - Duration::seconds(1)), 5, now),
            PollDecision::SlowDown { interval: 10 }
        );
        assert_eq!(
            poll_decision(Some(now - Duration::seconds(6)), 10, now),
            PollDecision::SlowDown { interval: 15 }
        );
        for status in [
            DeviceStatus::Pending,
            DeviceStatus::Approved,
            DeviceStatus::Denied,
            DeviceStatus::Consumed,
        ] {
            assert_eq!(DeviceStatus::parse(status.as_str()), Some(status));
        }
    }
}
