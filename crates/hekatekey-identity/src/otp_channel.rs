//! Hexagonal domain port and cryptographic engine for one-time passcodes (OTP)
//! delivered over Email, SMS, WhatsApp, or Telegram.
//!
//! **Why a trait and not a provider.** Delivery providers (SMTP, Meta WhatsApp
//! Cloud API, Telegram Gateway/Bot API, a signed HTTP webhook) are deployment
//! infrastructure concerns with credentials, TLS, and retry rules that belong
//! in outer adapters, not the identity domain. This module fixes the channel
//! types, the cryptographic challenge lifecycle, and the [`OtpSender`] port —
//! mirroring [`crate::mailer`].
//!
//! **Live codes are credentials.** [`OtpDelivery`] deliberately does not
//! implement `Debug`, and [`OtpChallenge`] never stores the plaintext code
//! (only a salted, domain-separated keyed HMAC-SHA256 tag checked in constant
//! time).

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

use crate::mailer::{compose, redact_email, Look, Mailer, Part};
use crate::oidc::is_e164;

/// Default lifetime of an issued OTP challenge (5 minutes).
pub const DEFAULT_OTP_TTL_SECS: u64 = 300;

/// Maximum failed verification attempts before a challenge is burned.
pub const MAX_OTP_ATTEMPTS: u32 = 5;

/// Number of decimal digits in generated OTP codes.
pub const OTP_DIGITS: usize = 6;

const OTP_MODULUS: u32 = 1_000_000;
const OTP_SALT_BYTES: usize = 16;
const OTP_HASH_DOMAIN: &str = "hekatekey-otp-v1";

/// Delivery channel for a one-time passcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtpChannel {
    Email,
    Sms,
    #[serde(rename = "whatsapp")]
    WhatsApp,
    Telegram,
}

impl OtpChannel {
    /// Every supported channel in canonical order.
    pub const ALL: [OtpChannel; 4] = [
        OtpChannel::Email,
        OtpChannel::Sms,
        OtpChannel::WhatsApp,
        OtpChannel::Telegram,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            OtpChannel::Email => "email",
            OtpChannel::Sms => "sms",
            OtpChannel::WhatsApp => "whatsapp",
            OtpChannel::Telegram => "telegram",
        }
    }
}

impl fmt::Display for OtpChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OtpChannel {
    type Err = Error;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "email" => Ok(OtpChannel::Email),
            "sms" => Ok(OtpChannel::Sms),
            "whatsapp" => Ok(OtpChannel::WhatsApp),
            "telegram" => Ok(OtpChannel::Telegram),
            other => Err(Error::bad_request(format!(
                "unsupported OTP channel `{other}`: expected `email`, `sms`, `whatsapp`, or `telegram`"
            ))),
        }
    }
}

/// Purpose for which an OTP is issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpPurpose {
    Login,
    SecondFactor,
    VerifyPhone,
}

impl OtpPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            OtpPurpose::Login => "login",
            OtpPurpose::SecondFactor => "second_factor",
            OtpPurpose::VerifyPhone => "verify_phone",
        }
    }
}

impl fmt::Display for OtpPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One outbound OTP message handed to an [`OtpSender`] adapter.
///
/// Deliberately does **not** implement `Debug` because it carries a live
/// one-time code.
#[derive(Clone, PartialEq, Eq)]
pub struct OtpDelivery {
    pub channel: OtpChannel,
    pub recipient: String,
    pub code: String,
    pub ttl_seconds: u64,
    pub purpose: OtpPurpose,
    pub locale: Option<String>,
    pub realm_name: String,
}

/// Hexagonal outbound port for sending one-time passcodes across channels.
#[async_trait]
pub trait OtpSender: Send + Sync {
    /// Hand `delivery` to the configured transport for `delivery.channel`.
    /// Implementations must never include `delivery.code` or provider secrets
    /// in errors or info-level logs.
    async fn send(&self, delivery: &OtpDelivery) -> Result<(), Error>;

    /// Whether this sender handles `channel` at all.
    fn supports(&self, channel: OtpChannel) -> bool;

    /// Whether `send` actually delivers externally (vs. logging/dropping in
    /// development mode).
    fn delivers(&self, channel: OtpChannel) -> bool {
        self.supports(channel)
    }

    /// Channels supported by this sender, in canonical order.
    fn enabled_channels(&self) -> Vec<OtpChannel> {
        OtpChannel::ALL
            .into_iter()
            .filter(|&channel| self.supports(channel))
            .collect()
    }
}

/// Generate a uniform 6-digit decimal OTP code (`"000000"`..=`"999999"`) using
/// `OsRng` with rejection sampling to eliminate modulo bias.
pub fn generate_otp_code() -> String {
    let limit = (u32::MAX / OTP_MODULUS) * OTP_MODULUS;
    loop {
        let sample = OsRng.next_u32();
        if sample < limit {
            return format!("{:06}", sample % OTP_MODULUS);
        }
    }
}

/// Result of verifying a submitted OTP code against an [`OtpChallenge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtpVerifyOutcome {
    Verified,
    Invalid,
    Expired,
    Exhausted,
    AlreadyConsumed,
}

/// Serializable, single-use, brute-force-bounded OTP challenge.
///
/// The plaintext code is never stored — only a per-challenge 128-bit random
/// salt and a domain-separated **keyed HMAC-SHA256** tag bound to channel,
/// recipient, and the server's secret key. Reading persisted challenge records
/// without the server's HMAC key cannot brute-force the 6-digit code offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpChallenge {
    pub channel: OtpChannel,
    pub purpose: OtpPurpose,
    pub recipient: String,
    pub salt_hex: String,
    pub code_hash_hex: String,
    pub expires_at: DateTime<Utc>,
    pub attempts: u32,
    pub max_attempts: u32,
    pub consumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
}

impl OtpChallenge {
    /// Issue a fresh OTP challenge keyed with `hmac_key` and return
    /// `(challenge, plaintext_code)`.
    pub fn issue(
        hmac_key: &[u8],
        channel: OtpChannel,
        purpose: OtpPurpose,
        recipient: impl Into<String>,
        user_id: Option<Uuid>,
        ttl_seconds: u64,
        now: DateTime<Utc>,
    ) -> Result<(Self, String), Error> {
        if hmac_key.is_empty() {
            return Err(Error::Internal(
                "OTP HMAC key must not be empty".to_string(),
            ));
        }
        let recipient = recipient.into();
        let code = generate_otp_code();
        let mut salt = [0u8; OTP_SALT_BYTES];
        OsRng.fill_bytes(&mut salt);
        let salt_hex = encode_hex(&salt);
        let mac = compute_otp_mac(
            hmac_key, &salt_hex, channel, purpose, user_id, &recipient, &code,
        )?;
        let ttl = i64::try_from(ttl_seconds.max(1)).unwrap_or(DEFAULT_OTP_TTL_SECS as i64);
        let challenge = Self {
            channel,
            purpose,
            recipient,
            salt_hex,
            code_hash_hex: encode_hex(&mac),
            expires_at: now + Duration::seconds(ttl),
            attempts: 0,
            max_attempts: MAX_OTP_ATTEMPTS,
            consumed: false,
            user_id,
        };
        Ok((challenge, code))
    }

    /// Whether this challenge can still accept a verification attempt at `now`
    /// (not yet consumed, not expired, and below `max_attempts`).
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        !self.consumed && now < self.expires_at && self.attempts < self.max_attempts
    }

    /// Verify `submitted` in constant time using `hmac_key`, enforcing
    /// single-use consumption, expiration, and `max_attempts` burn.
    pub fn verify_and_consume(
        &mut self,
        hmac_key: &[u8],
        submitted: &str,
        now: DateTime<Utc>,
    ) -> OtpVerifyOutcome {
        if self.consumed {
            return OtpVerifyOutcome::AlreadyConsumed;
        }
        if now >= self.expires_at {
            return OtpVerifyOutcome::Expired;
        }
        if self.attempts >= self.max_attempts {
            return OtpVerifyOutcome::Exhausted;
        }

        let normalized: String = submitted.chars().filter(|c| !c.is_whitespace()).collect();
        let matched = if hmac_key.is_empty() {
            false
        } else {
            match (
                compute_otp_mac(
                    hmac_key,
                    &self.salt_hex,
                    self.channel,
                    self.purpose,
                    self.user_id,
                    &self.recipient,
                    &normalized,
                ),
                decode_hex_32(&self.code_hash_hex),
            ) {
                (Ok(candidate), Some(expected)) => bool::from(candidate.ct_eq(&expected)),
                _ => false,
            }
        };

        self.attempts = self.attempts.saturating_add(1);
        if matched {
            self.consumed = true;
            OtpVerifyOutcome::Verified
        } else if self.attempts >= self.max_attempts {
            OtpVerifyOutcome::Exhausted
        } else {
            OtpVerifyOutcome::Invalid
        }
    }
}

fn update_length_prefixed(mac: &mut HmacSha256, bytes: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| Error::bad_request("OTP challenge field exceeds maximum length"))?;
    mac.update(&len.to_be_bytes());
    mac.update(bytes);
    Ok(())
}

fn compute_otp_mac(
    hmac_key: &[u8],
    salt_hex: &str,
    channel: OtpChannel,
    purpose: OtpPurpose,
    user_id: Option<Uuid>,
    recipient: &str,
    code: &str,
) -> Result<[u8; 32], Error> {
    let mut mac = HmacSha256::new_from_slice(hmac_key)
        .map_err(|_| Error::Internal("initializing OTP HMAC".to_string()))?;
    update_length_prefixed(&mut mac, OTP_HASH_DOMAIN.as_bytes())?;
    update_length_prefixed(&mut mac, salt_hex.as_bytes())?;
    update_length_prefixed(&mut mac, channel.as_str().as_bytes())?;
    update_length_prefixed(&mut mac, purpose.as_str().as_bytes())?;
    match user_id {
        Some(uid) => {
            mac.update(&[1u8]);
            mac.update(uid.as_bytes());
        }
        None => {
            mac.update(&[0u8]);
        }
    }
    update_length_prefixed(&mut mac, recipient.as_bytes())?;
    update_length_prefixed(&mut mac, code.as_bytes())?;
    Ok(mac.finalize().into_bytes().into())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let bytes = raw.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = [0u8; 32];
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Normalize and strictly validate a phone number as E.164 (`+<digits>`).
///
/// Accepts optional visual separators (` `, `-`, `(`, `)`) when the input
/// begins with `+`, strips them, and enforces [`crate::oidc::is_e164`] with no
/// extension suffix.
pub fn normalize_e164(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('+') {
        return Err(Error::bad_request(
            "phone number must start with `+` in E.164 format (e.g. +15551234567)",
        ));
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '(' | ')'))
        .collect();
    if cleaned.starts_with("+0") || cleaned.contains(';') || !is_e164(&cleaned) {
        return Err(Error::bad_request(
            "phone number must be valid E.164 (e.g. +15551234567)",
        ));
    }
    Ok(cleaned)
}

/// Canonical verified phone lookup/uniqueness key when `verified == Some(true)`.
///
/// Rejects `;ext=` suffixes and non-E.164 numbers so storage backends and API
/// handlers always agree on one canonical verified phone key.
pub fn canonical_verified_phone(
    phone: Option<&str>,
    verified: Option<bool>,
) -> Result<Option<String>, Error> {
    match (verified, phone) {
        (Some(true), Some(raw)) => normalize_e164(raw).map(Some),
        (Some(true), None) => Err(Error::bad_request(
            "phone_number_verified requires a phone_number",
        )),
        _ => Ok(None),
    }
}

/// Redact a phone number for safe operational logging (`+5511999991234` -> `+55***1234`).
pub fn redact_phone(phone: &str) -> String {
    let trimmed = phone.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if trimmed.starts_with('+') && chars.len() >= 8 {
        let prefix: String = chars[..3].iter().collect();
        let suffix: String = chars[chars.len() - 4..].iter().collect();
        format!("{prefix}***{suffix}")
    } else if trimmed.starts_with('+') && chars.len() >= 3 {
        let prefix: String = chars[..2].iter().collect();
        format!("{prefix}***")
    } else {
        "***".to_string()
    }
}

/// Redact an OTP recipient according to its delivery channel.
pub fn redact_recipient(channel: OtpChannel, recipient: &str) -> String {
    match channel {
        OtpChannel::Email => redact_email(recipient),
        OtpChannel::Sms | OtpChannel::WhatsApp => redact_phone(recipient),
        OtpChannel::Telegram => {
            if recipient.trim().starts_with('+') {
                redact_phone(recipient)
            } else {
                "***".to_string()
            }
        }
    }
}

/// Whether `locale` requests Portuguese (`pt` / `pt-BR` / `pt-PT`).
pub fn is_portuguese(locale: Option<&str>) -> bool {
    locale.map(str::trim).is_some_and(|tag| {
        tag.eq_ignore_ascii_case("pt") || tag.to_ascii_lowercase().starts_with("pt-")
    })
}

/// Render concise localized plain-text OTP message suitable for SMS/WhatsApp.
pub fn format_otp_message(delivery: &OtpDelivery) -> String {
    let mins = delivery.ttl_seconds.div_ceil(60).max(1);
    let realm = if delivery.realm_name.trim().is_empty() {
        "Hekatekey"
    } else {
        delivery.realm_name.trim()
    };
    if is_portuguese(delivery.locale.as_deref()) {
        match delivery.purpose {
            OtpPurpose::Login => format!(
                "{realm}: seu codigo de acesso e {}. Valido por {} min. Nao compartilhe este codigo.",
                delivery.code, mins
            ),
            OtpPurpose::SecondFactor => format!(
                "{realm}: seu codigo de verificacao em duas etapas e {}. Valido por {} min. Nao compartilhe este codigo.",
                delivery.code, mins
            ),
            OtpPurpose::VerifyPhone => format!(
                "{realm}: seu codigo para confirmar seu telefone e {}. Valido por {} min.",
                delivery.code, mins
            ),
        }
    } else {
        match delivery.purpose {
            OtpPurpose::Login => format!(
                "{realm}: your sign-in code is {}. Valid for {} min. Do not share this code.",
                delivery.code, mins
            ),
            OtpPurpose::SecondFactor => format!(
                "{realm}: your two-factor verification code is {}. Valid for {} min. Do not share this code.",
                delivery.code, mins
            ),
            OtpPurpose::VerifyPhone => format!(
                "{realm}: your phone verification code is {}. Valid for {} min.",
                delivery.code, mins
            ),
        }
    }
}

/// Development OTP sender: logs the redacted recipient at `info` and the live
/// code only at `debug` (mirroring [`crate::mailer::LogMailer`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct LogOtpSender;

#[async_trait]
impl OtpSender for LogOtpSender {
    async fn send(&self, delivery: &OtpDelivery) -> Result<(), Error> {
        tracing::info!(
            channel = %delivery.channel,
            purpose = %delivery.purpose,
            to = %redact_recipient(delivery.channel, &delivery.recipient),
            realm = %delivery.realm_name,
            "OTP not sent (log sender); code logged at debug level only"
        );
        tracing::debug!(
            channel = %delivery.channel,
            purpose = %delivery.purpose,
            to = %delivery.recipient,
            code = %delivery.code,
            ttl_seconds = delivery.ttl_seconds,
            "log OTP sender code (contains live credential, development only)"
        );
        Ok(())
    }

    fn supports(&self, _channel: OtpChannel) -> bool {
        true
    }

    fn delivers(&self, _channel: OtpChannel) -> bool {
        false
    }
}

/// No-op OTP sender that advertises no enabled channels.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopOtpSender;

#[async_trait]
impl OtpSender for NoopOtpSender {
    async fn send(&self, _delivery: &OtpDelivery) -> Result<(), Error> {
        Err(Error::bad_request("OTP delivery is not configured"))
    }

    fn supports(&self, _channel: OtpChannel) -> bool {
        false
    }

    fn delivers(&self, _channel: OtpChannel) -> bool {
        false
    }
}

/// Domain adapter delivering [`OtpChannel::Email`] codes through any [`Mailer`].
#[derive(Clone)]
pub struct EmailOtpAdapter {
    mailer: Arc<dyn Mailer>,
}

impl EmailOtpAdapter {
    pub fn new(mailer: Arc<dyn Mailer>) -> Self {
        Self { mailer }
    }
}

#[async_trait]
impl OtpSender for EmailOtpAdapter {
    async fn send(&self, delivery: &OtpDelivery) -> Result<(), Error> {
        if delivery.channel != OtpChannel::Email {
            return Err(Error::bad_request(format!(
                "email OTP adapter does not support channel `{}`",
                delivery.channel
            )));
        }
        let mins = delivery.ttl_seconds.div_ceil(60).max(1);
        let realm = if delivery.realm_name.trim().is_empty() {
            "Hekatekey"
        } else {
            delivery.realm_name.trim()
        };
        let pt = is_portuguese(delivery.locale.as_deref());
        let look = Look {
            language: if pt {
                "pt-BR".to_string()
            } else {
                "en".to_string()
            },
            name: realm.to_string(),
            ..Look::default()
        };
        let (subject, intro, footer) = if pt {
            let subject = match delivery.purpose {
                OtpPurpose::Login => format!("{realm}: seu codigo de acesso"),
                OtpPurpose::SecondFactor => format!("{realm}: codigo de verificacao"),
                OtpPurpose::VerifyPhone => format!("{realm}: codigo de confirmacao"),
            };
            let intro = match delivery.purpose {
                OtpPurpose::Login => "Use o codigo abaixo para concluir seu acesso:",
                OtpPurpose::SecondFactor => {
                    "Use o codigo abaixo para concluir sua verificacao em duas etapas:"
                }
                OtpPurpose::VerifyPhone => "Use o codigo abaixo para confirmar sua conta:",
            };
            let footer = format!(
                "Este codigo expira em {mins} minuto(s). Se voce nao solicitou este codigo, ignore esta mensagem."
            );
            (subject, intro, footer)
        } else {
            let subject = match delivery.purpose {
                OtpPurpose::Login => format!("{realm}: your sign-in code"),
                OtpPurpose::SecondFactor => format!("{realm}: your verification code"),
                OtpPurpose::VerifyPhone => format!("{realm}: your confirmation code"),
            };
            let intro = match delivery.purpose {
                OtpPurpose::Login => "Use the code below to finish signing in:",
                OtpPurpose::SecondFactor => {
                    "Use the code below to complete two-factor verification:"
                }
                OtpPurpose::VerifyPhone => "Use the code below to confirm your account:",
            };
            let footer = format!(
                "This code expires in {mins} minute(s). If you did not request it, you can ignore this email."
            );
            (subject, intro, footer)
        };
        let message = compose(
            &delivery.recipient,
            &look,
            &subject,
            &[
                Part::Text(intro.to_string()),
                Part::Code(delivery.code.clone()),
                Part::Text(footer),
            ],
        );
        self.mailer.send(&message).await
    }

    fn supports(&self, channel: OtpChannel) -> bool {
        channel == OtpChannel::Email
    }

    fn delivers(&self, channel: OtpChannel) -> bool {
        channel == OtpChannel::Email && self.mailer.delivers()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::mailer::EmailMessage;

    #[test]
    fn channel_parsing_and_display_roundtrip() {
        for (raw, expected) in [
            ("email", OtpChannel::Email),
            ("EMAIL", OtpChannel::Email),
            ("sms", OtpChannel::Sms),
            ("whatsapp", OtpChannel::WhatsApp),
            (" WhatsApp ", OtpChannel::WhatsApp),
            ("telegram", OtpChannel::Telegram),
            (" TELEGRAM ", OtpChannel::Telegram),
        ] {
            let parsed: OtpChannel = raw.parse().unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), expected.as_str());
        }
        assert!("pigeon".parse::<OtpChannel>().is_err());
        assert_eq!(
            redact_recipient(OtpChannel::Telegram, "+5511999991234"),
            "+55***1234"
        );
        assert_eq!(redact_recipient(OtpChannel::Telegram, "123456789"), "***");
    }

    #[test]
    fn generated_codes_are_six_ascii_digits() {
        for _ in 0..256 {
            let code = generate_otp_code();
            assert_eq!(code.len(), OTP_DIGITS);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn challenge_never_stores_plaintext_and_enforces_hmac_key_expiry_attempts_and_single_use() {
        let key = b"server-derived-otp-hmac-key-32b!";
        let wrong_key = b"different-server-otp-hmac-key-00";
        let now = Utc::now();

        assert!(OtpChallenge::issue(
            b"",
            OtpChannel::Sms,
            OtpPurpose::Login,
            "+5511999991234",
            None,
            DEFAULT_OTP_TTL_SECS,
            now,
        )
        .is_err());

        let (mut challenge, code) = OtpChallenge::issue(
            key,
            OtpChannel::Sms,
            OtpPurpose::Login,
            "+5511999991234",
            None,
            DEFAULT_OTP_TTL_SECS,
            now,
        )
        .unwrap();
        let serialized = serde_json::to_string(&challenge).unwrap();
        assert!(!serialized.contains(&code));
        assert_eq!(challenge.salt_hex.len(), 32);
        assert_eq!(challenge.code_hash_hex.len(), 64);

        // Wrong server HMAC key fails even with the correct code.
        assert_eq!(
            challenge.verify_and_consume(wrong_key, &code, now + Duration::seconds(2)),
            OtpVerifyOutcome::Invalid
        );
        assert_eq!(challenge.attempts, 1);
        assert!(!challenge.consumed);

        // Cross-purpose and cross-user tampering both fail verification.
        let mut wrong_purpose = challenge.clone();
        wrong_purpose.purpose = OtpPurpose::SecondFactor;
        assert_eq!(
            wrong_purpose.verify_and_consume(key, &code, now + Duration::seconds(3)),
            OtpVerifyOutcome::Invalid
        );
        let mut wrong_user = challenge.clone();
        wrong_user.user_id = Some(Uuid::now_v7());
        assert_eq!(
            wrong_user.verify_and_consume(key, &code, now + Duration::seconds(3)),
            OtpVerifyOutcome::Invalid
        );

        // Wrong code increments attempts without consuming.
        let wrong = if code == "000000" { "111111" } else { "000000" };
        assert_eq!(
            challenge.verify_and_consume(key, wrong, now + Duration::seconds(5)),
            OtpVerifyOutcome::Invalid
        );
        assert_eq!(challenge.attempts, 2);
        assert!(!challenge.consumed);

        // Whitespace in submitted code is tolerated; valid code consumes once.
        let spaced = format!("{} {}", &code[..3], &code[3..]);
        assert_eq!(
            challenge.verify_and_consume(key, &spaced, now + Duration::seconds(10)),
            OtpVerifyOutcome::Verified
        );
        assert!(challenge.consumed);
        assert_eq!(
            challenge.verify_and_consume(key, &code, now + Duration::seconds(11)),
            OtpVerifyOutcome::AlreadyConsumed
        );

        // Expiry check.
        let (mut expiring, exp_code) = OtpChallenge::issue(
            key,
            OtpChannel::Email,
            OtpPurpose::SecondFactor,
            "ada@example.test",
            None,
            60,
            now,
        )
        .unwrap();
        assert_eq!(
            expiring.verify_and_consume(key, &exp_code, now + Duration::seconds(60)),
            OtpVerifyOutcome::Expired
        );

        // Attempt exhaustion burns challenge on the 5th wrong attempt.
        let (mut burn, burn_code) = OtpChallenge::issue(
            key,
            OtpChannel::WhatsApp,
            OtpPurpose::VerifyPhone,
            "+15551234567",
            None,
            DEFAULT_OTP_TTL_SECS,
            now,
        )
        .unwrap();
        let bad = if burn_code == "999999" {
            "888888"
        } else {
            "999999"
        };
        for _ in 0..(MAX_OTP_ATTEMPTS - 1) {
            assert_eq!(
                burn.verify_and_consume(key, bad, now + Duration::seconds(1)),
                OtpVerifyOutcome::Invalid
            );
        }
        assert_eq!(
            burn.verify_and_consume(key, bad, now + Duration::seconds(2)),
            OtpVerifyOutcome::Exhausted
        );
        assert!(!burn.is_active(now + Duration::seconds(2)));
        // Even the real code is refused once exhausted.
        assert_eq!(
            burn.verify_and_consume(key, &burn_code, now + Duration::seconds(3)),
            OtpVerifyOutcome::Exhausted
        );

        let (exp_ch, _) = OtpChallenge::issue(
            key,
            OtpChannel::Email,
            OtpPurpose::Login,
            "exp@example.test",
            None,
            60,
            now,
        )
        .unwrap();
        assert!(exp_ch.is_active(now));
        assert!(!exp_ch.is_active(now + Duration::seconds(60)));

        // Length-prefixed framing prevents NUL-byte cross-field collisions.
        let mac_a = compute_otp_mac(
            key,
            "00112233445566778899aabbccddeeff",
            OtpChannel::Email,
            OtpPurpose::Login,
            None,
            "user@example.test\x00123",
            "456",
        )
        .unwrap();
        let mac_b = compute_otp_mac(
            key,
            "00112233445566778899aabbccddeeff",
            OtpChannel::Email,
            OtpPurpose::Login,
            None,
            "user@example.test",
            "123\x00456",
        )
        .unwrap();
        assert_ne!(mac_a, mac_b);
    }

    #[test]
    fn normalize_e164_and_redact_phone() {
        assert_eq!(
            normalize_e164(" +55 (11) 99999-1234 ").unwrap(),
            "+5511999991234"
        );
        assert_eq!(normalize_e164("+15551234567").unwrap(), "+15551234567");
        for bad in [
            "5511999991234",
            "+0551199999",
            "+1234567890123456",
            "+15551234567;ext=12",
            "+abc",
            "",
        ] {
            assert!(normalize_e164(bad).is_err(), "expected error for {bad:?}");
        }
        assert_eq!(redact_phone("+5511999991234"), "+55***1234");
        assert_eq!(redact_phone("+15551234567"), "+15***4567");
        assert_eq!(redact_phone("+12345"), "+1***");
        assert_eq!(redact_phone("invalid"), "***");
    }

    struct CapturingMailer {
        sent: Mutex<Vec<EmailMessage>>,
        delivers: bool,
    }

    #[async_trait]
    impl Mailer for CapturingMailer {
        async fn send(&self, message: &EmailMessage) -> Result<(), Error> {
            self.sent.lock().unwrap().push(message.clone());
            Ok(())
        }

        fn delivers(&self) -> bool {
            self.delivers
        }
    }

    #[tokio::test]
    async fn email_otp_adapter_renders_localized_messages_and_rejects_other_channels() {
        let mailer = Arc::new(CapturingMailer {
            sent: Mutex::new(Vec::new()),
            delivers: true,
        });
        let adapter = EmailOtpAdapter::new(mailer.clone());
        assert!(adapter.supports(OtpChannel::Email));
        assert!(adapter.delivers(OtpChannel::Email));
        assert!(!adapter.supports(OtpChannel::Sms));
        assert!(!adapter.supports(OtpChannel::WhatsApp));
        assert_eq!(adapter.enabled_channels(), vec![OtpChannel::Email]);

        adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Email,
                recipient: "ada@example.test".to_string(),
                code: "482910".to_string(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: Some("pt-BR".to_string()),
                realm_name: "Acme".to_string(),
            })
            .await
            .unwrap();

        {
            let sent = mailer.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].to, "ada@example.test");
            assert!(sent[0].subject.contains("Acme"));
            assert!(sent[0].subject.contains("codigo de acesso"));
            assert!(sent[0].text_body.contains("482910"));
            assert!(sent[0].html_body.as_deref().unwrap().contains("482910"));
            assert!(sent[0]
                .html_body
                .as_deref()
                .unwrap()
                .contains("lang=\"pt-BR\""));
        }

        let wrong_channel = adapter
            .send(&OtpDelivery {
                channel: OtpChannel::Sms,
                recipient: "+15551234567".to_string(),
                code: "123456".to_string(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: None,
                realm_name: "Acme".to_string(),
            })
            .await;
        assert!(wrong_channel.is_err());
    }

    #[tokio::test]
    async fn log_and_noop_senders_report_capabilities_accurately() {
        let log = LogOtpSender;
        assert_eq!(log.enabled_channels().len(), 4);
        assert!(!log.delivers(OtpChannel::Email));
        assert!(!log.delivers(OtpChannel::Sms));
        assert!(!log.delivers(OtpChannel::WhatsApp));
        assert!(!log.delivers(OtpChannel::Telegram));
        log.send(&OtpDelivery {
            channel: OtpChannel::Sms,
            recipient: "+5511999991234".to_string(),
            code: "112233".to_string(),
            ttl_seconds: 300,
            purpose: OtpPurpose::Login,
            locale: None,
            realm_name: "Acme".to_string(),
        })
        .await
        .unwrap();

        let noop = NoopOtpSender;
        assert!(noop.enabled_channels().is_empty());
        assert!(noop
            .send(&OtpDelivery {
                channel: OtpChannel::Email,
                recipient: "ada@example.test".to_string(),
                code: "112233".to_string(),
                ttl_seconds: 300,
                purpose: OtpPurpose::Login,
                locale: None,
                realm_name: "Acme".to_string(),
            })
            .await
            .is_err());
    }
}
