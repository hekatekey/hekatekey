//! Who a typed sign-in name is.
//!
//! An email names an account of the deployment. A user name names a member
//! of one organization, so it is only accepted where the organization is
//! known before the password is: a realm's endpoints, and an interaction of
//! an organization's own client. Anywhere else only an email works.
//!
//! **Nothing is revealed.** The queries depend on what was typed and where,
//! never on what they find, and the caller answers for `None` as for a wrong
//! password (`login_hardening::check_password`).
//!
//! **An email is its owner's.** A name with an `@` is looked up as a
//! member's email before it is as a user name (Keycloak's
//! `KeycloakModelUtils.java:341`), and storage refuses a user name that is
//! another member's email.

use std::collections::HashMap;

use hekatekey_identity::oauth_client::OAuthClient;
use hekatekey_identity::oidc::UserProfile;
use hekatekey_identity::org_store::User;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::storage::Storage;
use uuid::Uuid;

use super::HekatekeyState;
use crate::{internal_error, ApiError};

/// The organization whose user names a sign-in for `client` accepts.
pub(crate) async fn organization_of(
    state: &HekatekeyState,
    client: &OAuthClient,
) -> Result<Option<Uuid>, ApiError> {
    if let Some(realm) = crate::keycloak::current() {
        return Ok(Some(realm.org_id));
    }
    let policy = crate::oauth::resources::client_policy(state, client).await?;
    Ok(client.org_id.filter(|_| !policy.all_organizations))
}

/// What the sign-in page of `org` asks for; the suffix of its label's key.
pub(crate) async fn asked_for(
    state: &HekatekeyState,
    org: Option<Uuid>,
) -> Result<&'static str, ApiError> {
    let Some(org) = org else { return Ok("email") };
    let settings = state.org_settings(org).await?;
    Ok(if settings.login_with_email_allowed {
        "username_or_email"
    } else {
        "username"
    })
}

/// The account `name` signs in to, in `org` or (`None`) anywhere.
pub(crate) async fn resolve(
    state: &HekatekeyState,
    org: Option<Uuid>,
    name: &str,
) -> Result<Option<User>, ApiError> {
    let email = name.trim().to_ascii_lowercase();
    let Some(org) = org else {
        return found(state.orgs.get_user_by_email(&email).await);
    };
    let by_email = email.contains('@') && state.org_settings(org).await?.login_with_email_allowed;
    let member = member(state, org, name, by_email).await?;
    let member = found(state.orgs.get_user(member.unwrap_or(Uuid::nil())).await)?;
    if !by_email {
        return Ok(member);
    }
    // Someone who is no member yet: the flow decides what they may do. Asked
    // for a member too, so that both take as long.
    let account = found(state.orgs.get_user_by_email(&email).await)?;
    Ok(member.or(account))
}

/// The member `name` signs in as, if `org` has one.
pub(crate) async fn member_id(
    state: &HekatekeyState,
    org: Uuid,
    name: &str,
) -> Result<Option<Uuid>, ApiError> {
    let by_email = state.org_settings(org).await?.login_with_email_allowed;
    member(state, org, name, by_email).await
}

/// Whether `email` is a member's user name in `org`: an account with that
/// email cannot join it.
pub(crate) async fn taken_by_a_member(
    state: &HekatekeyState,
    org: Uuid,
    email: &str,
) -> Result<bool, ApiError> {
    Ok(member(state, org, email, false).await?.is_some())
}

async fn member(
    state: &HekatekeyState,
    org: Uuid,
    name: &str,
    by_email: bool,
) -> Result<Option<Uuid>, ApiError> {
    let Some(key) = user_name_key(name) else {
        return Ok(None);
    };
    let found = state.storage.scim.member_named(org, &key, by_email).await;
    found.map_err(|e| internal_error("looking up a member by name", e))
}

/// The email a directory states for a member whose account has none, in `org`
/// (`None`: the member's own). It is the organization's word, and not used
/// while another member goes by it.
pub(crate) async fn directory_email(
    storage: &Storage,
    org: Option<Uuid>,
    user_id: Uuid,
) -> Result<Option<String>, hekatekey_core::Error> {
    let Some(directories) = &storage.directories else {
        return Ok(None);
    };
    let org = match org {
        Some(org) => Some(org),
        None => directories.organization_of(user_id).await?,
    };
    let Some(org) = org else { return Ok(None) };
    if directories.link_of(org, user_id).await?.is_none() {
        return Ok(None);
    }
    let member = storage.scim.get_user(org, "", user_id).await?;
    let email = member.and_then(|member| {
        let emails = member.provisioned?.document.remove("emails")?;
        emails[0]["value"].as_str().map(str::to_string)
    });
    let Some(key) = email.as_deref().and_then(user_name_key) else {
        return Ok(None);
    };
    let whose = storage.scim.member_named(org, &key, true).await?;
    Ok(email.filter(|_| whose == Some(user_id)))
}

/// Give `profile` the member's [`directory_email`] if it has none: verified
/// if they proved it in `org`.
pub(crate) async fn fill_email(
    storage: &Storage,
    org: Uuid,
    user_id: Uuid,
    profile: &mut UserProfile,
) -> Result<(), hekatekey_core::Error> {
    if profile.email.is_none() {
        profile.email = directory_email(storage, Some(org), user_id).await?;
        let Some(email) = &profile.email else {
            return Ok(());
        };
        let proved = match &storage.required_actions {
            Some(store) => store.verified_emails(org, &[user_id]).await?,
            None => HashMap::new(),
        };
        let proved = proved.get(&user_id);
        profile.email_verified = Some(proved.is_some_and(|p| p.eq_ignore_ascii_case(email)));
    }
    Ok(())
}

fn found(user: Result<User, hekatekey_core::Error>) -> Result<Option<User>, ApiError> {
    match user {
        Ok(user) => Ok(Some(user)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(internal_error("looking up an account", e)),
    }
}

/// What `user` signs in to `org` with: their email if it works there, else
/// their user name.
pub(crate) async fn of_user(
    state: &HekatekeyState,
    org: Option<Uuid>,
    user: &User,
) -> Result<Option<String>, ApiError> {
    let Some(org) = org else {
        return Ok(user.email.clone());
    };
    let settings = state.org_settings(org).await?;
    if let Some(email) = user
        .email
        .clone()
        .filter(|_| settings.login_with_email_allowed)
    {
        return Ok(Some(email));
    }
    Ok(user_name(state, org, user.user_id)
        .await?
        .or_else(|| user.email.clone()))
}

/// How a page of `org` or an authenticator app names `user`: by their email,
/// else by their user name.
pub(crate) async fn label(
    state: &HekatekeyState,
    org: Uuid,
    user: &User,
) -> Result<String, ApiError> {
    if let Some(email) = &user.email {
        return Ok(email.clone());
    }
    let name = user_name(state, org, user.user_id).await?;
    Ok(name.unwrap_or_else(|| user.user_id.to_string()))
}

/// The user name `user_id` has in `org`, if it is not their email.
pub(crate) async fn user_name(
    state: &HekatekeyState,
    org: Uuid,
    user_id: Uuid,
) -> Result<Option<String>, ApiError> {
    let name = state.storage.scim.user_name(org, user_id).await;
    name.map_err(|e| internal_error("reading a user name", e))
}
