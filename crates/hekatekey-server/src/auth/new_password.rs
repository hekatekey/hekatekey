//! Setting a password: the deployment's policy, then the rules of every
//! organization the account belongs to (an account has one password, and
//! each organization is owed its own rules).

use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::password_rules::{PasswordOwner, PasswordRules};
use hekatekey_identity::session::PasswordSeen;
use uuid::Uuid;

use super::routes::{bad_request, validate_password_for_policy};
use super::{argon2_pool, sign_in_name, HekatekeyState};
use crate::ldap::password::{is_kept_here, keeper, Keeper};
use crate::{internal_error, ApiError};

/// Who a password is checked for.
#[derive(Clone, Copy)]
pub(crate) enum Holder<'a> {
    /// An account that exists.
    Account(Uuid),
    /// An account about to be created, as a member of an organization.
    Member {
        org_id: Uuid,
        user_name: Option<&'a str>,
        email: Option<&'a str>,
    },
}

/// Refuse `password` if a rule that binds `holder` does.
pub(crate) async fn check(
    state: &HekatekeyState,
    holder: Holder<'_>,
    password: &str,
) -> Result<(), ApiError> {
    let user_id = match holder {
        Holder::Member {
            org_id,
            user_name,
            email,
        } => {
            let settings = state.org_settings(org_id).await?;
            let user_name = user_name.or(email);
            let owner = PasswordOwner { user_name, email };
            return check_first(state, &settings.password_rules, owner, password).await;
        }
        Holder::Account(user_id) => user_id,
    };
    let mfa = state.hardening.mfa.is_totp_enabled(user_id).await;
    validate_password_for_policy(state, password, mfa.unwrap_or(false)).await?;
    // A directory has rules of its own, and keeps no history here.
    let in_directory = match keeper(state, user_id).await? {
        Keeper::Directory(directory, _) if !directory.validate_password_policy => return Ok(()),
        Keeper::Directory(..) => true,
        Keeper::Here | Keeper::ReadOnly => false,
    };
    let user = state
        .orgs
        .get_user(user_id)
        .await
        .map_err(|e| internal_error("loading the user", e))?;
    let mut looking_back = Vec::new();
    for org_id in organizations(state, user_id).await? {
        let settings = state.org_settings(org_id).await?;
        let own = sign_in_name::user_name(state, org_id, user_id).await?;
        let owner = PasswordOwner {
            user_name: own.as_deref().or(user.email.as_deref()),
            email: user.email.as_deref(),
        };
        refused(settings.password_rules.check(password, owner))?;
        if settings.password_rules.looks_back() && !in_directory {
            looking_back.push(settings.password_rules.clone());
        }
    }
    if looking_back.is_empty() {
        return Ok(());
    }
    not_used_before(state, user_id, password, &looking_back).await
}

/// As [`check`], for the first password of an account of `owner`'s, in an
/// organization with these rules that may not exist yet.
pub(crate) async fn check_first(
    state: &HekatekeyState,
    rules: &PasswordRules,
    owner: PasswordOwner<'_>,
    password: &str,
) -> Result<(), ApiError> {
    validate_password_for_policy(state, password, false).await?;
    refused(rules.check(password, owner))
}

fn refused(
    checked: Result<(), hekatekey_identity::password_rules::RuleViolation>,
) -> Result<(), ApiError> {
    checked.map_err(|violation| bad_request(violation.to_string()))
}

async fn organizations(state: &HekatekeyState, user_id: Uuid) -> Result<Vec<Uuid>, ApiError> {
    let organizations = state.orgs.list_organizations_for_user(user_id).await;
    let organizations =
        organizations.map_err(|e| internal_error("listing a user's organizations", e))?;
    Ok(organizations.into_iter().map(|org| org.org_id).collect())
}

/// One Argon2 verification per password still remembered.
async fn not_used_before(
    state: &HekatekeyState,
    user_id: Uuid,
    password: &str,
    rules: &[PasswordRules],
) -> Result<(), ApiError> {
    let failed = |e: Error| internal_error("reading the previous passwords", e);
    let now = Utc::now();
    let mut used = Vec::new();
    match state.credentials.get_password_hash(user_id).await {
        Ok(hash) => used.push((0, hash, now)),
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(failed(e)),
    }
    let previous = state.credentials.previous_passwords(user_id).await;
    for (place, previous) in (1..).zip(previous.map_err(failed)?) {
        used.push((place, previous.password_hash, previous.set_at));
    }
    for (place, hash, set_at) in used {
        let violation = rules
            .iter()
            .find_map(|rules| rules.remembers(place, set_at, now));
        let Some(violation) = violation else { continue };
        let same = argon2_pool::verify_password(password.to_string(), hash).await;
        if same.map_err(failed)? {
            return Err(bad_request(violation.to_string()));
        }
    }
    Ok(())
}

/// How many of the account's previous passwords its organizations look back
/// at.
pub(crate) async fn keeps(state: &HekatekeyState, user_id: Uuid) -> Result<usize, ApiError> {
    let mut keep = 0;
    for org_id in organizations(state, user_id).await? {
        keep = keep.max(state.org_settings(org_id).await?.password_rules.keeps());
    }
    Ok(keep)
}

/// Replace the password of an account with one that passed [`check`], and
/// keep the old one for as long as the rules look back. Not if another one
/// than the one `seen` has taken its place: `false`.
pub(crate) async fn store(
    state: &HekatekeyState,
    user_id: Uuid,
    password_hash: &str,
    seen: PasswordSeen,
) -> Result<bool, ApiError> {
    let keep = keeps(state, user_id).await?;
    let credentials = &state.credentials;
    let stored = credentials.set_password_hash(user_id, password_hash, keep, Some(seen));
    stored
        .await
        .map_err(|e| internal_error("changing the password", e))
}

/// Whether the rules of `org_id` want the account's password changed before
/// it signs in. Not one a directory keeps: its age is the directory's.
pub(crate) async fn expired(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let settings = state.org_settings(org_id).await?;
    if !settings.password_rules.expires() {
        return Ok(false);
    }
    if !is_kept_here(state, user_id).await? {
        return Ok(false);
    }
    let set_at = state.credentials.password_set_at(user_id).await;
    let set_at = set_at.map_err(|e| internal_error("reading the password's age", e))?;
    Ok(set_at.is_some_and(|set_at| settings.password_rules.expired(set_at, Utc::now())))
}
