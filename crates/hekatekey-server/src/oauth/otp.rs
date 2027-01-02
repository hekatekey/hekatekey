//! Shared hexagonal multi-channel OTP operations for OAuth 2.1 / OIDC
//! passwordless sign-in (`email`, `sms`, `whatsapp`, `telegram`) and secondary
//! MFA.
//!
//! Both the headless JSON interaction API ([`super::headless`]) and the hosted
//! HTML pages ([`super::pages`]) delegate here so rate limiting, strict
//! anti-enumeration, keyed HMAC-SHA256 verification, atomic single-use
//! consumption, atomic 5-attempt caps, factor-class separation, no-downgrade
//! MFA policy, passkey-only enforcement, directory-account protection, lockout,
//! and audit trails are identical on both surfaces.

use axum::http::StatusCode;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::lockout::FailedFactor;
use hekatekey_identity::mailer::redact_email;
use hekatekey_identity::mfa::SecondFactorCode;
use hekatekey_identity::mfa_challenge::{
    generate_challenge_token, hash_challenge_token, FirstFactor,
};
use hekatekey_identity::oidc::{amr_for, amr_for_otp, amr_for_otp_with_second_factor};
use hekatekey_identity::otp::OtpChoice;
use hekatekey_identity::otp_channel::{
    normalize_e164, redact_phone, OtpChallenge, OtpChannel, OtpDelivery, OtpPurpose,
    OtpVerifyOutcome, DEFAULT_OTP_TTL_SECS,
};
use hekatekey_identity::rate_limit::RateLimitPolicy;
use serde_json::json;
use uuid::Uuid;

use super::authorize;
use super::interaction::{self, Authenticated, Interaction, PendingSecondFactor};
use super::pages::Outcome;
use crate::auth::evidence::Evidence;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::HekatekeyState;
use crate::ui::i18n::Locale;
use crate::ApiError;

/// Per-interaction OTP send cap (5 sends per 15-minute window).
const OTP_SEND_INTERACTION_POLICY: RateLimitPolicy = RateLimitPolicy {
    max_requests: 5,
    window: Duration::seconds(900),
};

/// Per-recipient OTP send cap (5 sends per 15-minute window).
const OTP_SEND_TARGET_POLICY: RateLimitPolicy = RateLimitPolicy {
    max_requests: 5,
    window: Duration::seconds(900),
};

/// Replay-store namespace enforcing atomic single-use OTP consumption across
/// concurrent requests and multiple server instances.
const OTP_CONSUME_REPLAY_NAMESPACE: &str = "otp-consume";

/// Distinct authentication factor class for an OTP delivery channel.
///
/// All phone-bound channels (`sms`, `whatsapp`, `telegram`) share a single
/// [`OtpFactorClass::Phone`] so a single phone number can never satisfy both
/// primary authentication and secondary MFA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OtpFactorClass {
    Email,
    Phone,
}

/// Map `channel` to its underlying authentication factor class.
pub(crate) fn factor_class(channel: OtpChannel) -> OtpFactorClass {
    match channel {
        OtpChannel::Email => OtpFactorClass::Email,
        OtpChannel::Sms | OtpChannel::WhatsApp | OtpChannel::Telegram => OtpFactorClass::Phone,
    }
}

/// Result of requesting an OTP send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OtpSendOutcome {
    /// Challenge stored (real or anti-enumeration dummy) and delivery dispatched when eligible.
    Sent {
        channel: OtpChannel,
        redacted: String,
    },
    /// Channel not enabled, disallowed by realm policy, or invalid identifier/state.
    BadRequest(&'static str),
    /// Rate limit exceeded.
    RateLimited,
}

/// Redact a recipient address/phone according to its delivery channel.
pub(crate) fn redacted_recipient(channel: OtpChannel, recipient: &str) -> String {
    match channel {
        OtpChannel::Email => redact_email(recipient),
        OtpChannel::Sms | OtpChannel::WhatsApp | OtpChannel::Telegram => redact_phone(recipient),
    }
}

/// Localized i18n key for displaying an OTP channel name.
pub(crate) fn channel_label_key(channel: OtpChannel) -> &'static str {
    match channel {
        OtpChannel::Email => "otp.channel.email",
        OtpChannel::Sms => "otp.channel.sms",
        OtpChannel::WhatsApp => "otp.channel.whatsapp",
        OtpChannel::Telegram => "otp.channel.telegram",
    }
}

/// Whether passwordless OTP sign-in is permitted for `org_id`.
///
/// Refused when the realm's browser authentication flow disables password
/// sign-in (for example, passkey-only realms with
/// `webauthn-authenticator-passwordless = REQUIRED`).
pub(crate) async fn otp_login_allowed(
    state: &HekatekeyState,
    org_id: Option<Uuid>,
) -> Result<bool, ApiError> {
    let Some(org_id) = org_id else {
        return Ok(true);
    };
    let methods =
        crate::keycloak::admin::authentication_flows::browser_login_methods(state, org_id).await?;
    Ok(methods.password_enabled)
}

/// Realm or deployment display name for outbound OTP messages.
async fn display_realm_name(state: &HekatekeyState, org_id: Option<Uuid>) -> String {
    if let Some(realm) = crate::keycloak::current() {
        return realm.name;
    }
    if let Some(org_id) = org_id {
        if let Ok(org) = state.orgs.get_organization(org_id).await {
            return org.name;
        }
    }
    crate::ui::render::DEFAULT_NAME.to_string()
}

/// Reload the latest persisted state of `interaction` after acquiring the
/// per-interaction turn lock so concurrent requests never operate on a stale
/// snapshot. Returns `Ok(false)` if the interaction already expired or closed.
async fn refresh_interaction(
    state: &HekatekeyState,
    interaction: &mut Interaction,
) -> Result<bool, ApiError> {
    let Some(fresh) = interaction::load_bound(state, interaction.id, None).await? else {
        return Ok(false);
    };
    *interaction = fresh;
    Ok(true)
}

/// Atomically verify and consume `challenge` inside `interaction`:
///
/// 1. Enforces non-consumed, non-expired, and `attempts < max_attempts`.
/// 2. Increments the distributed atomic attempt counter (`otp_verify_attempts`)
///    keyed by `(interaction.id, challenge.salt_hex)` so parallel guesses can
///    never exceed `max_attempts`.
/// 3. Runs constant-time keyed HMAC-SHA256 verification using
///    `state.otp_hmac_key()`.
/// 4. On match, atomically claims single-use consumption in `jwt_replay`
///    (`otp-consume`) so parallel requests carrying the same valid code can
///    never both succeed.
async fn verify_and_consume_atomically(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    challenge: &mut OtpChallenge,
    code: &str,
) -> Result<OtpVerifyOutcome, ApiError> {
    let now = Utc::now();
    if challenge.consumed {
        return Ok(OtpVerifyOutcome::AlreadyConsumed);
    }
    if now >= challenge.expires_at {
        return Ok(OtpVerifyOutcome::Expired);
    }
    if challenge.attempts >= challenge.max_attempts {
        return Ok(OtpVerifyOutcome::Exhausted);
    }

    let challenge_key = format!("{}:{}", interaction.id, challenge.salt_hex);
    let attempts_policy = RateLimitPolicy {
        max_requests: challenge.max_attempts,
        window: Duration::seconds(DEFAULT_OTP_TTL_SECS as i64 + 60),
    };
    if login_hardening::count_request(
        state,
        "otp_verify_attempts",
        &challenge_key,
        client_ctx,
        attempts_policy,
    )
    .await
    .is_err()
    {
        challenge.attempts = challenge.max_attempts;
        interaction.state.otp_challenge = Some(challenge.clone());
        interaction::save(state, interaction).await?;
        return Ok(OtpVerifyOutcome::Exhausted);
    }

    let hmac_key = state.otp_hmac_key()?;
    let outcome = challenge.verify_and_consume(hmac_key.as_ref(), code, now);
    if outcome == OtpVerifyOutcome::Verified {
        let first = state
            .storage
            .jwt_replay
            .record(
                OTP_CONSUME_REPLAY_NAMESPACE,
                &challenge_key,
                challenge.expires_at,
            )
            .await
            .map_err(|e| crate::internal_error("consuming OTP challenge", e))?;
        if !first {
            // A concurrent request already won single-use consumption; do not
            // overwrite the interaction state it persisted.
            return Ok(OtpVerifyOutcome::AlreadyConsumed);
        }
    }

    interaction.state.otp_challenge = Some(challenge.clone());
    interaction::save(state, interaction).await?;
    Ok(outcome)
}

/// OTP channels eligible as a second factor for `user_id` under strict MFA
/// hardening invariants:
///
/// 1. **No downgrade of stronger factors:** never offers OTP if the user
///    already has TOTP or WebAuthn/passkeys enrolled.
/// 2. **No email 2FA when email password reset is enabled:** refuses
///    [`OtpChannel::Email`] whenever `resetPasswordAllowed` is `true`.
/// 3. **Factor-class separation:** excludes the entire [`OtpFactorClass`] of
///    `primary_otp_channel` (e.g., an `sms` primary excludes `sms`, `whatsapp`,
///    and `telegram`), and fails closed if `primary_amr == Some("otp")` with
///    an unknown primary channel.
pub(crate) async fn eligible_mfa_otp_channels(
    state: &HekatekeyState,
    org_id: Option<Uuid>,
    user_id: Uuid,
    primary_amr: Option<&str>,
    primary_otp_channel: Option<OtpChannel>,
) -> Result<Vec<(OtpChannel, String)>, ApiError> {
    let enabled = state.otp_sender.enabled_channels();
    if enabled.is_empty() {
        return Ok(Vec::new());
    }

    // Fail-closed: never downgrade an account that already has TOTP or passkeys enrolled.
    let totp = state
        .hardening
        .mfa
        .is_totp_enabled(user_id)
        .await
        .map_err(|e| crate::internal_error("reading MFA status", e))?;
    if totp {
        return Ok(Vec::new());
    }
    let passkeys = state
        .storage
        .webauthn
        .list_credentials_for_account(user_id)
        .await
        .map_err(|e| crate::internal_error("reading WebAuthn credentials", e))?;
    if !passkeys.is_empty() {
        return Ok(Vec::new());
    }

    // Fail-closed: if the primary factor was OTP without a recorded channel
    // (e.g. an existing SSO session stepping up), do not allow another OTP.
    if primary_amr == Some("otp") && primary_otp_channel.is_none() {
        return Ok(Vec::new());
    }
    let excluded_class = primary_otp_channel.map(factor_class);

    // Email OTP must not act as a second factor when email password reset is
    // enabled (otherwise inbox access satisfies both factors).
    let reset_password_allowed = match org_id {
        Some(oid) => state.org_settings(oid).await?.reset_password_allowed,
        None => state.global_settings().await?.reset_password_allowed,
    };

    let profile = state
        .provider
        .oidc
        .user_profile(user_id)
        .await
        .map_err(|e| crate::internal_error("loading user profile for OTP MFA", e))?;
    let Some(profile) = profile else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for channel in enabled {
        if excluded_class == Some(factor_class(channel)) {
            continue;
        }
        match channel {
            OtpChannel::Email => {
                if reset_password_allowed {
                    continue;
                }
                if profile.email_verified == Some(true) {
                    if let Some(email) = profile.email.as_deref().filter(|s| !s.is_empty()) {
                        out.push((OtpChannel::Email, email.to_string()));
                    }
                }
            }
            OtpChannel::Sms | OtpChannel::WhatsApp | OtpChannel::Telegram => {
                if profile.phone_number_verified == Some(true) {
                    if let Some(phone) = profile.phone_number.as_deref().filter(|s| !s.is_empty()) {
                        if let Ok(e164) = normalize_e164(phone) {
                            out.push((channel, e164));
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// List all MFA method identifiers available for `user_id` during
/// `Step::SecondFactor` (`totp`, `webauthn`, or — only when neither is
/// enrolled — eligible OTP channels).
pub(crate) async fn available_mfa_methods(
    state: &HekatekeyState,
    org_id: Option<Uuid>,
    user_id: Uuid,
    primary_amr: Option<&str>,
    primary_otp_channel: Option<OtpChannel>,
) -> Result<Vec<String>, ApiError> {
    let mut methods = Vec::new();
    let totp = state
        .hardening
        .mfa
        .is_totp_enabled(user_id)
        .await
        .map_err(|e| crate::internal_error("reading MFA status", e))?;
    if totp {
        methods.push("totp".to_string());
    }
    let passkeys = state
        .storage
        .webauthn
        .list_credentials_for_account(user_id)
        .await
        .map_err(|e| crate::internal_error("reading WebAuthn credentials", e))?;
    if !passkeys.is_empty() {
        methods.push("webauthn".to_string());
    }
    if methods.is_empty() {
        for (channel, _) in
            eligible_mfa_otp_channels(state, org_id, user_id, primary_amr, primary_otp_channel)
                .await?
        {
            methods.push(channel.as_str().to_string());
        }
    }
    Ok(methods)
}

/// Start passwordless OTP sign-in by issuing a keyed HMAC-SHA256 challenge and
/// dispatching a one-time code asynchronously over `channel` (`email`, `sms`,
/// `whatsapp`, `telegram`).
///
/// **Strict anti-enumeration:**
/// - If no active, verified, unlocked, non-directory, org-eligible account
///   matches `raw_identifier`, stores a dummy `OtpChallenge` (`user_id: None`),
///   sends nothing, and returns the exact same [`OtpSendOutcome::Sent`] shape.
/// - For eligible accounts, outbound delivery is dispatched asynchronously via
///   `tokio::spawn` so upstream gateway failures or latency never create an
///   account-enumeration oracle.
pub(crate) async fn send_login_otp(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    channel: OtpChannel,
    raw_identifier: &str,
    locale: Locale,
) -> Result<OtpSendOutcome, ApiError> {
    if !state.otp_sender.supports(channel) {
        return Ok(OtpSendOutcome::BadRequest("otp.error.channel"));
    }
    if login_hardening::enforce_rate_limit(state, "otp_send", client_ctx)
        .await
        .is_some()
    {
        return Ok(OtpSendOutcome::RateLimited);
    }
    if login_hardening::count_request(
        state,
        "otp_send_interaction",
        &interaction.id.to_string(),
        client_ctx,
        OTP_SEND_INTERACTION_POLICY,
    )
    .await
    .is_err()
    {
        return Ok(OtpSendOutcome::RateLimited);
    }

    let normalized = match channel {
        OtpChannel::Email => match crate::auth::routes::normalize_email(raw_identifier) {
            Ok(email) => email,
            Err(_) => return Ok(OtpSendOutcome::BadRequest("action.error.email")),
        },
        OtpChannel::Sms | OtpChannel::WhatsApp | OtpChannel::Telegram => {
            match normalize_e164(raw_identifier) {
                Ok(phone) => phone,
                Err(_) => return Ok(OtpSendOutcome::BadRequest("otp.error.phone")),
            }
        }
    };

    let target_bucket = interaction::sha256_hex(&format!("{}:{normalized}", channel.as_str()));
    if login_hardening::count_request(
        state,
        "otp_send_target",
        &target_bucket,
        client_ctx,
        OTP_SEND_TARGET_POLICY,
    )
    .await
    .is_err()
    {
        return Ok(OtpSendOutcome::RateLimited);
    }

    let _interaction_turn = login_hardening::turn(state, interaction.id).await;
    if !refresh_interaction(state, interaction).await? {
        return Ok(OtpSendOutcome::BadRequest("otp.error.invalid"));
    }

    let client = authorize::client_of(state, &interaction.state.request).await?;
    let policy = super::resources::client_policy(state, &client).await?;
    let client_org = client.org_id.filter(|_| !policy.all_organizations);
    let realm_org = crate::keycloak::current().map(|r| r.org_id).or(client_org);

    // Passkey-only realms (`webauthn-authenticator-passwordless = REQUIRED`)
    // must not allow passwordless OTP sign-in.
    if !otp_login_allowed(state, realm_org).await? {
        return Ok(OtpSendOutcome::BadRequest("otp.error.channel"));
    }

    let hmac_key = state.otp_hmac_key()?;
    let redacted = redacted_recipient(channel, &normalized);

    // Resolve an active, verified, unlocked, non-directory, org-eligible
    // account (or None for strict anti-enumeration).
    let candidate_id: Option<Uuid> = match channel {
        OtpChannel::Email => match state.orgs.get_user_by_email(&normalized).await {
            Ok(user) => {
                let profile = state
                    .provider
                    .oidc
                    .user_profile(user.user_id)
                    .await
                    .map_err(|e| crate::internal_error("loading profile for email OTP", e))?;
                let verified = profile.is_some_and(|p| p.email_verified == Some(true));
                verified.then_some(user.user_id)
            }
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(crate::internal_error("looking up email for OTP", e)),
        },
        OtpChannel::Sms | OtpChannel::WhatsApp | OtpChannel::Telegram => state
            .provider
            .oidc
            .user_by_verified_phone(&normalized)
            .await
            .map_err(|e| crate::internal_error("looking up verified phone for OTP", e))?,
    };

    let mut eligible_user_id = None;
    let mut delivery_org = client_org;
    if let Some(uid) = candidate_id {
        let disabled = crate::auth::admin_routes::user_disabled(state, uid).await?;
        let directory_managed = crate::ldap::password::link_of(state, uid)
            .await
            .map_err(|e| crate::internal_error("checking directory membership for OTP", e))?
            .is_some();
        if !disabled && !directory_managed {
            let orgs = authorize::eligible_organizations(state, uid, client_org).await?;
            if let Some(first) = orgs.first() {
                let org_allows_otp = otp_login_allowed(state, Some(first.id)).await?;
                let locked = login_hardening::is_account_locked(state, uid, Some(first.id)).await?;
                if org_allows_otp && !locked {
                    eligible_user_id = Some(uid);
                    delivery_org = Some(first.id);
                }
            }
        }
    }

    let now = Utc::now();
    let Some(uid) = eligible_user_id else {
        // Strict anti-enumeration: store a dummy challenge and send nothing.
        let (dummy, _unused_code) = OtpChallenge::issue(
            hmac_key.as_ref(),
            channel,
            OtpPurpose::Login,
            &normalized,
            None,
            DEFAULT_OTP_TTL_SECS,
            now,
        )
        .map_err(|e| crate::internal_error("issuing dummy login OTP challenge", e))?;
        interaction.state.otp_challenge = Some(dummy);
        interaction::save(state, interaction).await?;
        return Ok(OtpSendOutcome::Sent { channel, redacted });
    };

    let (challenge, code) = OtpChallenge::issue(
        hmac_key.as_ref(),
        channel,
        OtpPurpose::Login,
        &normalized,
        Some(uid),
        DEFAULT_OTP_TTL_SECS,
        now,
    )
    .map_err(|e| crate::internal_error("issuing login OTP challenge", e))?;
    // Persist the keyed-MAC challenge BEFORE dispatching delivery.
    interaction.state.otp_challenge = Some(challenge);
    interaction::save(state, interaction).await?;

    let realm_name = display_realm_name(state, delivery_org).await;
    let delivery = OtpDelivery {
        channel,
        recipient: normalized,
        code,
        ttl_seconds: DEFAULT_OTP_TTL_SECS,
        purpose: OtpPurpose::Login,
        locale: Some(locale.tag().to_string()),
        realm_name,
    };

    // Dispatch outbound delivery asynchronously so upstream gateway errors or
    // latency cannot create an account-enumeration oracle.
    let async_state = state.clone();
    let async_client = client_ctx.clone();
    let async_redacted = redacted.clone();
    tokio::spawn(async move {
        match async_state.otp_sender.send(&delivery).await {
            Ok(()) => {
                let mut ev = async_client
                    .event(AuditEventType::MfaChallengeIssued)
                    .target_user(uid)
                    .metadata(json!({
                        "purpose": "login",
                        "channel": channel.as_str(),
                        "recipient": async_redacted,
                    }));
                if let Some(org_id) = delivery_org {
                    ev = ev.org(org_id);
                }
                login_hardening::record(&async_state, ev).await;
            }
            Err(err) => {
                tracing::warn!(
                    user_id = %uid,
                    channel = channel.as_str(),
                    recipient = %async_redacted,
                    error = %err,
                    "asynchronous login OTP delivery failed"
                );
            }
        }
    });

    Ok(OtpSendOutcome::Sent { channel, redacted })
}

/// Verify a passwordless login OTP code against the interaction's active
/// [`OtpChallenge`] (`purpose == Login`) with atomic attempt counting and
/// atomic single-use consumption.
pub(crate) async fn verify_login_otp(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    code: &str,
) -> Result<Outcome, ApiError> {
    if login_hardening::enforce_rate_limit(state, "login", client_ctx)
        .await
        .is_some()
    {
        return Ok(Outcome::RateLimited);
    }

    let _interaction_turn = login_hardening::turn(state, interaction.id).await;
    if !refresh_interaction(state, interaction).await? {
        return Ok(Outcome::Refused("otp.error.invalid"));
    }

    let client = authorize::client_of(state, &interaction.state.request).await?;
    let policy = super::resources::client_policy(state, &client).await?;
    let client_org = client.org_id.filter(|_| !policy.all_organizations);
    let realm_org = crate::keycloak::current().map(|r| r.org_id).or(client_org);

    if !otp_login_allowed(state, realm_org).await? {
        interaction.state.otp_challenge = None;
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("otp.error.channel"));
    }

    let Some(mut challenge) = interaction
        .state
        .otp_challenge
        .clone()
        .filter(|c| c.purpose == OtpPurpose::Login)
    else {
        return Ok(Outcome::Refused("otp.error.invalid"));
    };

    let outcome =
        verify_and_consume_atomically(state, client_ctx, interaction, &mut challenge, code).await?;

    if outcome != OtpVerifyOutcome::Verified {
        if let Some(uid) = challenge.user_id {
            let org_id = authorize::eligible_organizations(state, uid, client_org)
                .await
                .ok()
                .and_then(|orgs| orgs.first().map(|o| o.id));
            login_hardening::record_credential_failure(
                state,
                uid,
                org_id,
                FailedFactor::Password,
                client_ctx,
            )
            .await;
            let mut ev = client_ctx
                .event(AuditEventType::LoginFailed)
                .target_user(uid)
                .metadata(json!({
                    "method": "otp",
                    "channel": challenge.channel.as_str(),
                }));
            if let Some(org_id) = org_id {
                ev = ev.org(org_id);
            }
            login_hardening::record(state, ev).await;
        }
        return Ok(Outcome::Refused("otp.error.invalid"));
    }

    let Some(user_id) = challenge.user_id else {
        // Dummy challenge for non-existent/ineligible account: always refuse.
        return Ok(Outcome::Refused("otp.error.invalid"));
    };

    let _user_turn = login_hardening::turn(state, user_id).await;
    if crate::auth::admin_routes::user_disabled(state, user_id).await? {
        interaction.state.otp_challenge = None;
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("login.error.account"));
    }

    // LDAP-directory-managed accounts must always authenticate against their
    // directory and cannot bypass directory revocation via local OTP.
    if crate::ldap::password::link_of(state, user_id)
        .await
        .map_err(|e| crate::internal_error("checking directory membership for OTP", e))?
        .is_some()
    {
        interaction.state.otp_challenge = None;
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("login.error.account"));
    }

    let orgs = authorize::eligible_organizations(state, user_id, client_org).await?;
    let Some(first) = orgs.first() else {
        interaction.state.otp_challenge = None;
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("login.error.account"));
    };

    if !otp_login_allowed(state, Some(first.id)).await? {
        interaction.state.otp_challenge = None;
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("otp.error.channel"));
    }

    if login_hardening::is_account_locked(state, user_id, Some(first.id)).await? {
        interaction.state.otp_challenge = None;
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("otp.error.invalid"));
    }

    let evidence = Evidence::of(state, user_id).await?;
    interaction.state.forget_sign_in();

    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::LoginSucceeded)
            .org(first.id)
            .actor_user(user_id)
            .metadata(json!({
                "method": "otp",
                "channel": challenge.channel.as_str(),
            })),
    )
    .await;

    // Never bypass enrolled second factors (TOTP or WebAuthn); mandatory realm
    // MFA and `verifyEmail` are also enforced downstream by `authorize::advance`.
    let totp = state
        .hardening
        .mfa
        .is_totp_enabled(user_id)
        .await
        .map_err(|e| crate::internal_error("reading MFA status", e))?;
    let passkeys = state
        .storage
        .webauthn
        .list_credentials_for_account(user_id)
        .await
        .map_err(|e| crate::internal_error("reading WebAuthn credentials", e))?;

    if totp || !passkeys.is_empty() {
        let token = generate_challenge_token();
        let hash = hash_challenge_token(&token);
        state
            .hardening
            .challenges
            .create_challenge(
                user_id,
                first.id,
                &hash,
                state
                    .org_settings(first.id)
                    .await?
                    .hardening
                    .mfa_challenge_ttl,
                evidence.first_step(FirstFactor::SentCode),
            )
            .await
            .map_err(|e| crate::internal_error("starting an MFA challenge", e))?;
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::MfaChallengeIssued)
                .org(first.id)
                .target_user(user_id),
        )
        .await;
        interaction.state.pending_second_factor = Some(PendingSecondFactor {
            user_id,
            challenge_hash: hash,
            federated_org: None,
            evidence: Some(evidence),
            primary_amr: Some("otp".to_string()),
            primary_otp_channel: Some(challenge.channel),
            completed_at: Some(Utc::now()),
        });
    } else {
        interaction.state.authenticated = Some(Authenticated {
            user_id,
            auth_time: Utc::now(),
            amr: amr_for_otp(),
            federated_org: None,
            evidence: Some(evidence),
            primary_otp_channel: Some(challenge.channel),
            execution_times: std::collections::BTreeMap::new(),
        });
    }
    interaction::save(state, interaction).await?;
    Ok(Outcome::Advanced)
}

/// Issue and deliver a second-factor OTP code during `Step::SecondFactor`.
pub(crate) async fn send_mfa_otp(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    channel: OtpChannel,
    locale: Locale,
) -> Result<OtpSendOutcome, ApiError> {
    if !state.otp_sender.supports(channel) {
        return Ok(OtpSendOutcome::BadRequest("otp.error.channel"));
    }
    if login_hardening::enforce_rate_limit(state, "mfa", client_ctx)
        .await
        .is_some()
    {
        return Ok(OtpSendOutcome::RateLimited);
    }
    if login_hardening::count_request(
        state,
        "otp_mfa_send_interaction",
        &interaction.id.to_string(),
        client_ctx,
        OTP_SEND_INTERACTION_POLICY,
    )
    .await
    .is_err()
    {
        return Ok(OtpSendOutcome::RateLimited);
    }

    let _interaction_turn = login_hardening::turn(state, interaction.id).await;
    if !refresh_interaction(state, interaction).await? {
        return Ok(OtpSendOutcome::BadRequest("mfa.error.expired"));
    }

    let Some(pending) = interaction.state.pending_second_factor.clone() else {
        return Ok(OtpSendOutcome::BadRequest("mfa.error.expired"));
    };

    let holds = match pending.evidence {
        Some(evidence) => evidence.holds(state, pending.user_id, None).await?,
        None => false,
    };
    let open = state
        .hardening
        .challenges
        .find_open_challenge(&pending.challenge_hash, Utc::now())
        .await
        .map_err(|e| crate::internal_error("reading an MFA challenge", e))?;
    let Some(mfa_challenge) = open.filter(|_| holds) else {
        interaction.state.pending_second_factor = None;
        interaction.state.otp_challenge = None;
        interaction::save(state, interaction).await?;
        return Ok(OtpSendOutcome::BadRequest("mfa.error.expired"));
    };

    let eligible = eligible_mfa_otp_channels(
        state,
        Some(mfa_challenge.org_id),
        pending.user_id,
        pending.primary_amr.as_deref(),
        pending.primary_otp_channel,
    )
    .await?;
    let Some((_, recipient)) = eligible.into_iter().find(|(c, _)| *c == channel) else {
        return Ok(OtpSendOutcome::BadRequest("otp.error.channel"));
    };

    let target_bucket = interaction::sha256_hex(&format!("mfa:{}:{recipient}", channel.as_str()));
    if login_hardening::count_request(
        state,
        "otp_send_target",
        &target_bucket,
        client_ctx,
        OTP_SEND_TARGET_POLICY,
    )
    .await
    .is_err()
    {
        return Ok(OtpSendOutcome::RateLimited);
    }

    let hmac_key = state.otp_hmac_key()?;
    let redacted = redacted_recipient(channel, &recipient);
    let (challenge, code) = OtpChallenge::issue(
        hmac_key.as_ref(),
        channel,
        OtpPurpose::SecondFactor,
        &recipient,
        Some(pending.user_id),
        DEFAULT_OTP_TTL_SECS,
        Utc::now(),
    )
    .map_err(|e| crate::internal_error("issuing MFA OTP challenge", e))?;
    interaction.state.otp_challenge = Some(challenge);
    interaction::save(state, interaction).await?;

    let realm_name = display_realm_name(state, Some(mfa_challenge.org_id)).await;
    let delivery = OtpDelivery {
        channel,
        recipient,
        code,
        ttl_seconds: DEFAULT_OTP_TTL_SECS,
        purpose: OtpPurpose::SecondFactor,
        locale: Some(locale.tag().to_string()),
        realm_name,
    };
    state
        .otp_sender
        .send(&delivery)
        .await
        .map_err(|e| crate::internal_error("delivering MFA OTP", e))?;

    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::MfaChallengeIssued)
            .org(mfa_challenge.org_id)
            .target_user(pending.user_id)
            .metadata(json!({
                "purpose": "second_factor",
                "channel": channel.as_str(),
                "recipient": redacted,
            })),
    )
    .await;

    Ok(OtpSendOutcome::Sent { channel, redacted })
}

/// Complete `Step::SecondFactor` using a code of the authenticator app
/// `device`, a backup code or a pending
/// multi-channel OTP challenge (`email`, `sms`, `whatsapp`, `telegram`).
pub(crate) async fn verify_second_factor(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    interaction: &mut Interaction,
    code: &str,
    device: OtpChoice,
    explicit_channel: Option<OtpChannel>,
) -> Result<Outcome, ApiError> {
    if login_hardening::enforce_rate_limit(state, "mfa", client_ctx)
        .await
        .is_some()
    {
        return Ok(Outcome::RateLimited);
    }

    let _interaction_turn = login_hardening::turn(state, interaction.id).await;
    if !refresh_interaction(state, interaction).await? {
        return Ok(Outcome::Refused("mfa.error.expired"));
    }

    let Some(pending) = interaction.state.pending_second_factor.clone() else {
        return Ok(Outcome::Refused("mfa.error.expired"));
    };
    let challenges = &state.hardening.challenges;
    let expire = |interaction: &mut Interaction| {
        interaction.state.pending_second_factor = None;
        interaction.state.otp_challenge = None;
    };
    let holds = match pending.evidence {
        Some(evidence) => evidence.holds(state, pending.user_id, None).await?,
        None => false,
    };
    let challenge = challenges
        .find_open_challenge(&pending.challenge_hash, Utc::now())
        .await
        .map_err(|e| crate::internal_error("reading an MFA challenge", e))?;
    if !holds {
        crate::auth::evidence::record_ended(state, client_ctx, pending.user_id, None).await;
    }
    let Some(challenge) = challenge.filter(|_| holds) else {
        expire(interaction);
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("mfa.error.expired"));
    };
    let _user_turn = login_hardening::turn(state, pending.user_id).await;
    let at = Some(challenge.org_id);
    if login_hardening::is_account_locked(state, pending.user_id, at).await? {
        let _ = challenges
            .consume_challenge(challenge.challenge_id, Utc::now())
            .await;
        expire(interaction);
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("login.error.rate_limited"));
    }

    // Re-evaluate OTP MFA eligibility fail-closed (no TOTP/passkey downgrade,
    // no email 2FA when password reset is enabled, factor-class separation).
    let eligible_otp = eligible_mfa_otp_channels(
        state,
        Some(challenge.org_id),
        pending.user_id,
        pending.primary_amr.as_deref(),
        pending.primary_otp_channel,
    )
    .await?;
    let otp_channel_allowed = |ch: OtpChannel| eligible_otp.iter().any(|(c, _)| *c == ch);

    let mut verified_method: Option<String> = None;

    // 1. If an explicit OTP channel was specified, verify strictly against the
    //    pending SecondFactor OTP challenge for that eligible channel.
    if let Some(wanted_channel) = explicit_channel {
        if !otp_channel_allowed(wanted_channel) {
            return Ok(Outcome::Refused("otp.error.channel"));
        }
        if let Some(mut otp) = interaction.state.otp_challenge.clone().filter(|c| {
            c.purpose == OtpPurpose::SecondFactor
                && c.channel == wanted_channel
                && c.user_id == Some(pending.user_id)
        }) {
            let outcome =
                verify_and_consume_atomically(state, client_ctx, interaction, &mut otp, code)
                    .await?;
            if outcome == OtpVerifyOutcome::Verified {
                verified_method = Some(format!("{}_otp", wanted_channel.as_str()));
            }
        }
    } else {
        // 2. No explicit channel: try TOTP / backup code first without burning
        //    any pending OTP challenge; if that does not match, verify against
        //    an active eligible SecondFactor OTP challenge (only when neither
        //    TOTP nor WebAuthn is enrolled).
        let organization = interaction.state.organization_id.or(pending.federated_org);
        let account = (pending.user_id, organization);
        let method = crate::auth::mfa_routes::check_second_factor(state, account, device, code);
        if let Some(method) = method.await? {
            verified_method = Some(method.to_string());
        } else if let Some(mut otp) = interaction.state.otp_challenge.clone().filter(|c| {
            c.purpose == OtpPurpose::SecondFactor
                && c.user_id == Some(pending.user_id)
                && otp_channel_allowed(c.channel)
        }) {
            let outcome =
                verify_and_consume_atomically(state, client_ctx, interaction, &mut otp, code)
                    .await?;
            if outcome == OtpVerifyOutcome::Verified {
                verified_method = Some(format!("{}_otp", otp.channel.as_str()));
            }
        }
    }

    let Some(method) = verified_method else {
        let _ = challenges
            .record_failed_attempt(challenge.challenge_id)
            .await;
        login_hardening::record_credential_failure(
            state,
            pending.user_id,
            Some(challenge.org_id),
            FailedFactor::Second,
            client_ctx,
        )
        .await;
        let failed_method = explicit_channel
            .map(|c| format!("{}_otp", c.as_str()))
            .unwrap_or_else(|| SecondFactorCode::classify(code).method().to_string());
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::MfaFailed)
                .org(challenge.org_id)
                .target_user(pending.user_id)
                .metadata(json!({ "method": failed_method })),
        )
        .await;
        return Ok(Outcome::Refused("mfa.error.code"));
    };

    if !challenges
        .consume_challenge(challenge.challenge_id, Utc::now())
        .await
        .map_err(|e| crate::internal_error("completing an MFA challenge", e))?
    {
        expire(interaction);
        interaction::save(state, interaction).await?;
        return Ok(Outcome::Refused("mfa.error.expired"));
    }

    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::MfaVerified)
            .org(challenge.org_id)
            .actor_user(pending.user_id)
            .metadata(json!({ "method": method })),
    )
    .await;

    let base_amr = match pending.primary_amr.as_deref() {
        Some("otp") => amr_for_otp_with_second_factor(&method),
        Some("x509") => crate::mtls::x509_user::amr_for_x509(Some(&method)),
        _ => amr_for(Some(&method)),
    };
    let amr = match pending.federated_org {
        Some(_) => crate::auth::federated::vouched_by_directory(base_amr),
        None => base_amr,
    };

    interaction.state.pending_second_factor = None;
    interaction.state.otp_challenge = None;
    let auth_time = Utc::now();
    let mut execution_times = std::collections::BTreeMap::new();
    if method == "totp" {
        if let Some(completed_at) = pending.completed_at {
            execution_times.insert(
                hekatekey_identity::keycloak_import::AMR_PASSWORD_FORM.to_string(),
                completed_at.timestamp(),
            );
        }
        execution_times.insert(
            hekatekey_identity::keycloak_import::AMR_OTP_FORM.to_string(),
            auth_time.timestamp(),
        );
    }
    interaction.state.authenticated = Some(Authenticated {
        user_id: pending.user_id,
        auth_time,
        amr,
        federated_org: pending.federated_org,
        evidence: pending.evidence,
        primary_otp_channel: None,
        execution_times,
    });
    interaction::save(state, interaction).await?;
    Ok(Outcome::Advanced)
}

/// Convert a channel string parameter into [`OtpChannel`], rejecting unknown
/// channels with `400 Bad Request`.
pub(crate) fn parse_channel(raw: &str) -> Result<OtpChannel, ApiError> {
    raw.parse::<OtpChannel>()
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))
}
