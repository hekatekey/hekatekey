//! Setting a password: the deployment's policy, then the rules of every
//! organization the account belongs to (an account has one password, and
//! each organization is owed its own rules).

use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::password_policy::PasswordPolicyViolation;
use hekatekey_identity::password_rules::{PasswordOwner, PasswordRules, RuleViolation};
use hekatekey_identity::session::PasswordSeen;
use uuid::Uuid;

use super::routes::validate_password_for_policy;
use super::{argon2_pool, sign_in_name, HekatekeyState};
use crate::ldap::password::{is_kept_here, keeper, Keeper};
use crate::{internal_error, ApiError};

/// Structured password policy violation safe for localized UI rendering
/// (contains only rule thresholds, never user-supplied secrets or PII).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PasswordViolation {
    TooShort(usize),
    TooLong(usize),
    Digits(usize),
    LowerCase(usize),
    UpperCase(usize),
    SpecialChars(usize),
    UserName,
    ContainsUserName,
    Email,
    Pattern,
    Common,
    BreachedInHibp,
    History(usize),
    Age(i64),
    Unreadable,
}

impl From<RuleViolation> for PasswordViolation {
    fn from(value: RuleViolation) -> Self {
        match value {
            RuleViolation::TooShort(n) => Self::TooShort(n),
            RuleViolation::TooLong(n) => Self::TooLong(n),
            RuleViolation::Digits(n) => Self::Digits(n),
            RuleViolation::LowerCase(n) => Self::LowerCase(n),
            RuleViolation::UpperCase(n) => Self::UpperCase(n),
            RuleViolation::SpecialChars(n) => Self::SpecialChars(n),
            RuleViolation::UserName => Self::UserName,
            RuleViolation::ContainsUserName => Self::ContainsUserName,
            RuleViolation::Email => Self::Email,
            RuleViolation::Pattern => Self::Pattern,
            RuleViolation::Common => Self::Common,
            RuleViolation::History(n) => Self::History(n),
            RuleViolation::Age(days) => Self::Age(days),
            RuleViolation::Unreadable => Self::Unreadable,
        }
    }
}

impl From<PasswordPolicyViolation> for PasswordViolation {
    fn from(value: PasswordPolicyViolation) -> Self {
        match value {
            PasswordPolicyViolation::TooShort { required, .. } => Self::TooShort(required),
            PasswordPolicyViolation::TooLong { max, .. } => Self::TooLong(max),
            PasswordPolicyViolation::CommonlyBreached => Self::Common,
            PasswordPolicyViolation::BreachedInHibp { .. } => Self::BreachedInHibp,
        }
    }
}

fn push_violation(out: &mut Vec<PasswordViolation>, violation: PasswordViolation) {
    match violation {
        PasswordViolation::TooShort(n) => {
            if let Some(PasswordViolation::TooShort(existing)) = out
                .iter_mut()
                .find(|v| matches!(v, PasswordViolation::TooShort(_)))
            {
                *existing = (*existing).max(n);
                return;
            }
        }
        PasswordViolation::TooLong(n) => {
            if let Some(PasswordViolation::TooLong(existing)) = out
                .iter_mut()
                .find(|v| matches!(v, PasswordViolation::TooLong(_)))
            {
                *existing = (*existing).min(n);
                return;
            }
        }
        PasswordViolation::Digits(n) => {
            if let Some(PasswordViolation::Digits(existing)) = out
                .iter_mut()
                .find(|v| matches!(v, PasswordViolation::Digits(_)))
            {
                *existing = (*existing).max(n);
                return;
            }
        }
        PasswordViolation::LowerCase(n) => {
            if let Some(PasswordViolation::LowerCase(existing)) = out
                .iter_mut()
                .find(|v| matches!(v, PasswordViolation::LowerCase(_)))
            {
                *existing = (*existing).max(n);
                return;
            }
        }
        PasswordViolation::UpperCase(n) => {
            if let Some(PasswordViolation::UpperCase(existing)) = out
                .iter_mut()
                .find(|v| matches!(v, PasswordViolation::UpperCase(_)))
            {
                *existing = (*existing).max(n);
                return;
            }
        }
        PasswordViolation::SpecialChars(n) => {
            if let Some(PasswordViolation::SpecialChars(existing)) = out
                .iter_mut()
                .find(|v| matches!(v, PasswordViolation::SpecialChars(_)))
            {
                *existing = (*existing).max(n);
                return;
            }
        }
        PasswordViolation::History(n) => {
            if let Some(PasswordViolation::History(existing)) = out
                .iter_mut()
                .find(|v| matches!(v, PasswordViolation::History(_)))
            {
                *existing = (*existing).max(n);
                return;
            }
        }
        PasswordViolation::Age(days) => {
            if let Some(PasswordViolation::Age(existing)) = out
                .iter_mut()
                .find(|v| matches!(v, PasswordViolation::Age(_)))
            {
                *existing = (*existing).max(days);
                return;
            }
        }
        other => {
            if out.contains(&other) {
                return;
            }
        }
    }
    out.push(violation);
}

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
    checked.map_err(|violation| {
        ApiError::password_policy(
            violation.to_string(),
            violation.keycloak_message_key(),
            violation.keycloak_params(),
        )
    })
}

async fn organizations(state: &HekatekeyState, user_id: Uuid) -> Result<Vec<Uuid>, ApiError> {
    let organizations = state.orgs.list_organizations_for_user(user_id).await;
    let organizations =
        organizations.map_err(|e| internal_error("listing a user's organizations", e))?;
    Ok(organizations.into_iter().map(|org| org.org_id).collect())
}

/// Check `password` for `holder` and return every violated policy rule so
/// hosted UI pages can present specific, localized feedback.
pub(crate) async fn check_violations(
    state: &HekatekeyState,
    holder: Holder<'_>,
    password: &str,
) -> Result<Result<(), Vec<PasswordViolation>>, ApiError> {
    let mut violations = Vec::new();
    let policy = state
        .settings
        .snapshot()
        .await
        .map_err(|e| internal_error("loading password policy", e))?
        .global()
        .password_policy
        .clone();

    let user_id = match holder {
        Holder::Member {
            org_id,
            user_name,
            email,
        } => {
            if let Err(v) = policy.validate(password, false) {
                push_violation(&mut violations, v.into());
            }
            let settings = state.org_settings(org_id).await?;
            let user_name = user_name.or(email);
            let owner = PasswordOwner { user_name, email };
            for v in settings.password_rules.check_all(password, owner) {
                push_violation(&mut violations, v.into());
            }
            if violations.is_empty() && policy.hibp_check_enabled {
                if let Err(e) = validate_password_for_policy(state, password, false).await {
                    if e.status() == axum::http::StatusCode::BAD_REQUEST {
                        push_violation(&mut violations, PasswordViolation::BreachedInHibp);
                    } else {
                        return Err(e);
                    }
                }
            }
            return Ok(if violations.is_empty() {
                Ok(())
            } else {
                Err(violations)
            });
        }
        Holder::Account(user_id) => user_id,
    };

    let mfa = state
        .hardening
        .mfa
        .is_totp_enabled(user_id)
        .await
        .unwrap_or(false);
    if let Err(v) = policy.validate(password, mfa) {
        push_violation(&mut violations, v.into());
    }
    let in_directory = match keeper(state, user_id).await? {
        Keeper::Directory(directory, _) if !directory.validate_password_policy => {
            if violations.is_empty() && policy.hibp_check_enabled {
                if let Err(e) = validate_password_for_policy(state, password, mfa).await {
                    if e.status() == axum::http::StatusCode::BAD_REQUEST {
                        push_violation(&mut violations, PasswordViolation::BreachedInHibp);
                    } else {
                        return Err(e);
                    }
                }
            }
            return Ok(if violations.is_empty() {
                Ok(())
            } else {
                Err(violations)
            });
        }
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
        for v in settings.password_rules.check_all(password, owner) {
            push_violation(&mut violations, v.into());
        }
        if settings.password_rules.looks_back() && !in_directory {
            looking_back.push(settings.password_rules.clone());
        }
    }
    if violations.is_empty() && policy.hibp_check_enabled {
        if let Err(e) = validate_password_for_policy(state, password, mfa).await {
            if e.status() == axum::http::StatusCode::BAD_REQUEST {
                push_violation(&mut violations, PasswordViolation::BreachedInHibp);
            } else {
                return Err(e);
            }
        }
    }
    if violations.is_empty() && !looking_back.is_empty() {
        if let Some(v) = find_used_before(state, user_id, password, &looking_back).await? {
            push_violation(&mut violations, v.into());
        }
    }
    Ok(if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    })
}

/// One Argon2 verification per password still remembered.
async fn not_used_before(
    state: &HekatekeyState,
    user_id: Uuid,
    password: &str,
    rules: &[PasswordRules],
) -> Result<(), ApiError> {
    match find_used_before(state, user_id, password, rules).await? {
        Some(violation) => Err(ApiError::password_policy(
            violation.to_string(),
            violation.keycloak_message_key(),
            violation.keycloak_params(),
        )),
        None => Ok(()),
    }
}

async fn find_used_before(
    state: &HekatekeyState,
    user_id: Uuid,
    password: &str,
    rules: &[PasswordRules],
) -> Result<Option<RuleViolation>, ApiError> {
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
            return Ok(Some(violation));
        }
    }
    Ok(None)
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
