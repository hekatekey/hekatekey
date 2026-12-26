//! The code that proves an email address (`VERIFY_EMAIL`): mailed to it, and
//! typed on the page of the interaction that asked for it.

use chrono::{Duration, Utc};
use hekatekey_identity::authorization::constant_time_eq;
use hekatekey_identity::mailer::verification_email;
use hekatekey_identity::rate_limit::RateLimitPolicy;
use rand_core::{OsRng, RngCore};
use uuid::Uuid;

use crate::auth::login_hardening::{count_request, ClientContext};
use crate::auth::{sign_in_name, HekatekeyState};
use crate::keycloak::mail::mailer_of_account;
use crate::oauth::interaction::{self, sha256_hex, EmailCode, Interaction};
use crate::{internal_error, ApiError};

/// Letters and digits that are not taken for one another; 32 of them, so
/// that a random byte picks one evenly.
const ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const LENGTH: usize = 8;
const LASTING_MINUTES: i64 = 15;
/// Codes an account may be mailed in an hour.
const SENDS: u32 = 5;
/// Tries at the codes of one interaction in an hour.
const TRIES: u32 = 10;

pub(crate) enum Unverified {
    Address(String),
    /// The address the member has is verified.
    Nothing,
    NoAddress,
}

/// The address of `user_id` in `org_id` still to be verified: the account's,
/// or the one its directory gives a member without.
pub(crate) async fn unverified_address(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Unverified, ApiError> {
    let failed = |e| internal_error("reading the email", e);
    let account = state.orgs.get_user(user_id).await.map_err(failed)?;
    if let Some(address) = account.email {
        let profile = state.storage.oidc.user_profile(user_id).await;
        let verified = profile.map_err(failed)?.and_then(|p| p.email_verified);
        return Ok(match verified {
            Some(true) => Unverified::Nothing,
            _ => Unverified::Address(address),
        });
    }
    let address = sign_in_name::directory_email(&state.storage, Some(org_id), user_id).await;
    Ok(match address.map_err(failed)? {
        Some(address) => Unverified::Address(address),
        None => Unverified::NoAddress,
    })
}

/// Whether `interaction` has a code out to `address` that is still good.
pub(crate) fn is_waiting(interaction: &Interaction, address: &str) -> bool {
    let code = interaction.state.email_code.as_ref();
    code.is_some_and(|code| code.address == address && code.expires_at > Utc::now())
}

fn an_hour(max_requests: u32) -> RateLimitPolicy {
    RateLimitPolicy {
        max_requests,
        window: Duration::hours(1),
    }
}

fn generate() -> String {
    let mut bytes = [0u8; LENGTH];
    OsRng.fill_bytes(&mut bytes);
    let letters = bytes.iter().map(|b| ALPHABET[usize::from(b % 32)] as char);
    letters.collect()
}

fn hashed(interaction: &Interaction, code: &str) -> String {
    sha256_hex(&format!("{}:{code}", interaction.id))
}

/// Mail a new code to `address`, in place of any before it. `Some`: why there
/// is none, for the page to say.
pub(crate) async fn send(
    state: &HekatekeyState,
    client: &ClientContext,
    interaction: &mut Interaction,
    user_id: Uuid,
    address: &str,
) -> Result<Option<&'static str>, ApiError> {
    let account = user_id.to_string();
    let counted = count_request(state, "email_code", &account, client, an_hour(SENDS));
    if counted.await.is_err() {
        return Ok(Some("action.error.email_limit"));
    }
    let code = generate();
    let settings = state.global_settings().await?;
    let message = verification_email(address, &code, LASTING_MINUTES);
    // It proves the address for all of the account's organizations.
    let sent = match mailer_of_account(state, user_id, &settings).await {
        Ok(mailer) => mailer.send(&message).await,
        Err(e) => Err(e),
    };
    if let Err(e) = sent {
        tracing::warn!(error = %e, %user_id, "a verification email was not sent");
        return Ok(Some("action.error.email_not_sent"));
    }
    interaction.state.email_code = Some(EmailCode {
        address: address.to_string(),
        hash: hashed(interaction, &code),
        expires_at: Utc::now() + Duration::minutes(LASTING_MINUTES),
    });
    interaction::save(state, interaction).await?;
    Ok(None)
}

/// `None` if `typed` is the code sent to `address`, else what to say.
pub(crate) async fn check(
    state: &HekatekeyState,
    client: &ClientContext,
    interaction: &Interaction,
    address: &str,
    typed: &str,
) -> Option<&'static str> {
    let id = interaction.id.to_string();
    let counted = count_request(state, "email_code_try", &id, client, an_hour(TRIES));
    if counted.await.is_err() {
        return Some("action.error.email_tries");
    }
    let typed: String = typed.split_whitespace().collect();
    let typed = hashed(interaction, &typed.to_ascii_uppercase());
    let sent = interaction.state.email_code.as_ref();
    let right = is_waiting(interaction, address)
        && sent.is_some_and(|sent| constant_time_eq(sent.hash.as_bytes(), typed.as_bytes()));
    (!right).then_some("action.error.email_code")
}

/// Mark `address` verified, if it is still the account's own: an account
/// keeps no mark for an address only its directory gives.
pub(crate) async fn verified(
    state: &HekatekeyState,
    user_id: Uuid,
    address: &str,
) -> Result<(), ApiError> {
    let failed = |e| internal_error("marking the email verified", e);
    let account = state.orgs.get_user(user_id).await.map_err(failed)?;
    if account.email.as_deref() == Some(address) {
        let oidc = &state.storage.oidc;
        oidc.set_email_verified(user_id, true)
            .await
            .map_err(failed)?;
    }
    Ok(())
}
