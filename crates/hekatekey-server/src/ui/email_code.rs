//! The code that proves an email address (`VERIFY_EMAIL`): mailed to it, and
//! typed on the page of the interaction that asked for it.

use super::letters::{language_of, Letters};
use chrono::{Duration, Utc};
use hekatekey_identity::authorization::constant_time_eq;
use hekatekey_identity::rate_limit::RateLimitPolicy;
use rand_core::{OsRng, RngCore};
use uuid::Uuid;

use crate::auth::login_hardening::{count_request, ClientContext};
use crate::auth::HekatekeyState;
use crate::keycloak::account;
use crate::keycloak::mail::{mailer_of_account, sender_about};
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

/// The email a member has in an organization.
pub(crate) enum Unverified {
    /// To be verified. `of_account`: the account keeps the mark, which is of
    /// its own address only; else the membership does, for this organization.
    Address {
        address: String,
        of_account: bool,
    },
    Nothing,
    NoAddress,
}

/// The address `org_id` shows for `user_id`, still to be verified.
pub(crate) async fn unverified_address(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Unverified, ApiError> {
    let member = account::member(state, org_id, user_id).await?;
    let Some(address) = account::email(&member) else {
        return Ok(Unverified::NoAddress);
    };
    let own = member.email.as_deref();
    let of_account = own.is_some_and(|own| own.eq_ignore_ascii_case(&address));
    if of_account {
        let profile = state.storage.oidc.user_profile(user_id).await;
        let profile = profile.map_err(|e| internal_error("reading the email", e))?;
        if profile.and_then(|p| p.email_verified) == Some(true) {
            return Ok(Unverified::Nothing);
        }
    } else if let Some(store) = &state.storage.required_actions {
        let proved = store.verified_emails(org_id, &[user_id]).await;
        let proved = proved.map_err(|e| internal_error("reading the verified email", e))?;
        if proved
            .get(&user_id)
            .is_some_and(|proved| proved.eq_ignore_ascii_case(&address))
        {
            return Ok(Unverified::Nothing);
        }
    }
    Ok(Unverified::Address {
        address,
        of_account,
    })
}

/// Whether `interaction` has a code out to `address` that is still good.
pub(crate) fn is_waiting(interaction: &Interaction, address: &str) -> bool {
    let code = interaction.state.email_code.as_ref();
    code.is_some_and(|code| code.address == address && code.expires_at > Utc::now())
}

pub(crate) fn an_hour(max_requests: u32) -> RateLimitPolicy {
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
    let sender = sender_about(state, user_id)
        .await
        .map_err(|e| internal_error("verification email: sender", e))?;
    let settings = match sender {
        Some(org_id) => state.org_settings(org_id).await?,
        None => state.global_settings().await?,
    };
    let locale = language_of(state, &settings, Some(user_id)).await;
    let message =
        Letters::of(state, sender, locale)
            .await
            .verification(address, &code, LASTING_MINUTES);
    // It proves the address for all of the account's organizations.
    let sent = match mailer_of_account(state, user_id, &settings).await {
        Ok(mailer) => mailer.send(&message).await.map(|()| mailer.delivers()),
        Err(e) => Err(e),
    };
    let delivered = match sent {
        Ok(delivered) => delivered,
        Err(e) => {
            tracing::warn!(error = %e, %user_id, "a verification email was not sent");
            return Ok(Some("action.error.email_not_sent"));
        }
    };
    interaction.state.email_code = Some(EmailCode {
        address: address.to_string(),
        hash: hashed(interaction, &code),
        expires_at: Utc::now() + Duration::minutes(LASTING_MINUTES),
    });
    interaction::save(state, interaction).await?;
    if !delivered {
        // The code is good, for a developer who reads it in the log.
        tracing::warn!(%user_id, "a verification email went nowhere: no mail server is configured");
        return Ok(Some("action.error.email_not_sent"));
    }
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

/// Mark `address` verified: the account's own for every organization, another
/// for `org_id` alone. Whether there was something to mark.
pub(crate) async fn verified(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    address: &str,
    of_account: bool,
) -> Result<bool, ApiError> {
    if !of_account {
        let Some(store) = &state.storage.required_actions else {
            return Ok(false);
        };
        let marked = store.set_verified_email(org_id, user_id, Some(address));
        return marked
            .await
            .map_err(|e| internal_error("marking the email verified", e));
    }
    let marked = state.storage.oidc.verify_email(user_id, address).await;
    marked.map_err(|e| internal_error("marking the email verified", e))
}
