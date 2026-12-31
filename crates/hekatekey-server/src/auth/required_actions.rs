//! What an organization demands of a member before signing in
//! ([`hekatekey_identity::required_actions`]).
//!
//! Enforced where a session starts (`super::routes::start_session`), so
//! that no way in goes around it, and by each grant that needs no session of
//! its own. The pages that carry an action out are
//! `crate::ui::required_action`. What the account cannot do ([`barriers`]) is
//! kept and not asked until it can, which the audit log says. A session or a
//! refresh token from before an action was demanded goes on, as in Keycloak:
//! the next authorization asks. A password older than the organization
//! accepts is asked for in the same way, of whoever signs in with it.

use axum::http::StatusCode;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::ldap::config::EditMode;
use hekatekey_identity::required_actions::{RealmActions, RequiredAction};
use uuid::Uuid;

use super::login_hardening::{record, ClientContext};
use super::new_password;
use super::HekatekeyState;
use crate::keycloak::account;
use crate::ldap::password::{edit_mode, keeper, link_of, Keeper};
use crate::{internal_error, ApiError};

/// What Keycloak's token endpoint says of a user with required actions.
pub(crate) const NOT_SET_UP: &str = "Account is not fully set up";

/// The actions of `org_id`.
pub(crate) async fn realm_actions(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<RealmActions, Error> {
    let changed = match &state.storage.required_actions {
        Some(store) => store.realm_actions(org_id).await?,
        None => Vec::new(),
    };
    Ok(RealmActions::new(changed))
}

/// Why an account cannot do an action, as it is now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Barrier {
    /// A directory keeps what the action changes, and takes no change.
    Directory,
    /// Its user signs in with an identity provider only.
    NoCredentials,
    /// It has no email to verify.
    NoEmail,
}

impl Barrier {
    pub fn why(self) -> &'static str {
        match self {
            Barrier::Directory => "the user's directory keeps what it changes",
            Barrier::NoCredentials => "the user has no password or passkey here",
            Barrier::NoEmail => "the user has no email",
        }
    }
}

/// Those of `actions` that `user_id` cannot do in `org_id`, and why. `email`:
/// whether they have one, if that is about to change.
pub(crate) async fn barriers(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    actions: &[RequiredAction],
    email: Option<bool>,
) -> Result<Vec<(RequiredAction, Barrier)>, ApiError> {
    let failed = |e| internal_error("reading what an account can do", e);
    let mut found = Vec::new();
    let link = link_of(state, user_id).await.map_err(failed)?;
    if actions.iter().any(|action| action.changes_credentials()) {
        let own = link.is_some() || has_credentials(state, user_id).await.map_err(failed)?;
        let has_federated = if !own {
            !state
                .storage
                .broker_identities
                .list_for_account(org_id, user_id)
                .await
                .map_err(failed)?
                .is_empty()
                || !state
                    .storage
                    .saml_identities
                    .list_for_account(org_id, user_id)
                    .await
                    .map_err(failed)?
                    .is_empty()
        } else {
            false
        };
        // One directory's password opens no other organization.
        let takes_passwords = match &link {
            Some(link) if link.org_id == org_id => {
                !matches!(keeper(state, user_id).await?, Keeper::ReadOnly)
            }
            _ => false,
        };
        for action in actions.iter().filter(|action| action.changes_credentials()) {
            if link.is_some() {
                if *action != RequiredAction::UpdatePassword || !takes_passwords {
                    found.push((*action, Barrier::Directory));
                }
            } else if !own && (*action != RequiredAction::UpdatePassword || has_federated) {
                found.push((*action, Barrier::NoCredentials));
            }
        }
    }
    let of_profile = [
        RequiredAction::UpdateProfile,
        RequiredAction::VerifyEmail,
        RequiredAction::UpdateEmail,
    ];
    if !actions.iter().any(|action| of_profile.contains(action)) {
        return Ok(found);
    }
    let profile = account::profile_fields(&account::member(state, org_id, user_id).await?);
    let has = |field: &str| match email {
        Some(has) if field == "email" => has,
        _ => profile[field]
            .as_str()
            .is_some_and(|text| !text.trim().is_empty()),
    };
    let mut may_complete_profile = true;
    let mut may_edit_directory = true;
    if link.is_some() {
        let mode = edit_mode(state, user_id).await.map_err(failed)?;
        may_edit_directory = matches!(mode, None | Some(EditMode::Unsynced));
        if !["email", "firstName", "lastName"].into_iter().all(has) {
            may_complete_profile = may_edit_directory;
        }
    }
    let profile_first = may_complete_profile && actions.contains(&RequiredAction::UpdateProfile);
    for action in actions {
        match action {
            RequiredAction::UpdateProfile if !may_complete_profile => {
                found.push((*action, Barrier::Directory))
            }
            RequiredAction::UpdateEmail if !may_edit_directory => {
                found.push((*action, Barrier::Directory))
            }
            // The profile's page asks for one.
            RequiredAction::VerifyEmail if !has("email") && !profile_first => {
                found.push((*action, Barrier::NoEmail))
            }
            _ => {}
        }
    }
    Ok(found)
}

/// Whether `user_id` can sign in by themselves.
pub(crate) async fn has_credentials(state: &HekatekeyState, user_id: Uuid) -> Result<bool, Error> {
    match state.credentials.get_password_hash(user_id).await {
        Ok(_) => return Ok(true),
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }
    let passkeys = state.storage.webauthn.list_credentials_for_account(user_id);
    Ok(!passkeys.await?.is_empty())
}

/// What an organization demands of a member who signs in.
pub(crate) struct Demands {
    /// To do before signing in, in order.
    pub asked: Vec<RequiredAction>,
    /// Not asked while the account cannot do it.
    pub not_asked: Vec<(RequiredAction, Barrier)>,
    /// `UPDATE_PASSWORD` is asked, or would be if nobody demanded it, because
    /// the password they signed in with is too old for the organization.
    pub password_expired: bool,
}

/// What `org_id` demands of `user_id`, who signed in with `amr`. An action the
/// organization has disabled waits until it is enabled; an expired password
/// does not.
pub(crate) async fn demands(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    amr: &[String],
) -> Result<Demands, ApiError> {
    let mut demands = demanded(state, org_id, user_id).await?;
    // Whoever came in by a passkey or an identity provider did not use it.
    let used_password = amr.iter().any(|method| method == "pwd");
    demands.password_expired =
        used_password && new_password::expired(state, org_id, user_id).await?;
    let change = RequiredAction::UpdatePassword;
    if demands.password_expired && !demands.asked.contains(&change) {
        demands.asked.insert(0, change);
    }
    Ok(demands)
}

/// The part of [`demands`] that is kept with the member.
async fn demanded(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Demands, ApiError> {
    let failed = |e| internal_error("reading required actions", e);
    let mut demands = Demands {
        asked: Vec::new(),
        not_asked: Vec::new(),
        password_expired: false,
    };
    let mut raw = match &state.storage.required_actions {
        Some(store) => store
            .demanded(org_id, &[user_id])
            .await
            .map_err(failed)?
            .remove(&user_id)
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let mut mandatory_mfa = false;
    if crate::keycloak::admin::authentication_flows::mfa_required(state, org_id).await? {
        let totp = state
            .hardening
            .mfa
            .is_totp_enabled(user_id)
            .await
            .map_err(failed)?;
        let passkeys = state
            .storage
            .webauthn
            .list_credentials_for_account(user_id)
            .await
            .map_err(failed)?;
        if !totp && passkeys.is_empty() {
            mandatory_mfa = true;
            if !raw.contains(&RequiredAction::ConfigureTotp) {
                raw.push(RequiredAction::ConfigureTotp);
            }
        }
    }
    if state.org_settings(org_id).await?.verify_email
        && !raw.contains(&RequiredAction::VerifyEmail)
        && matches!(
            crate::ui::email_code::unverified_address(state, org_id, user_id).await?,
            crate::ui::email_code::Unverified::Address { .. }
        )
    {
        raw.push(RequiredAction::VerifyEmail);
    }
    if !raw.is_empty() {
        let actions = realm_actions(state, org_id).await.map_err(failed)?;
        demands.asked = actions.asked(&raw);
        if mandatory_mfa && !demands.asked.contains(&RequiredAction::ConfigureTotp) {
            demands.asked.push(RequiredAction::ConfigureTotp);
        }
    }
    if demands.asked.is_empty() {
        return Ok(demands);
    }
    demands.not_asked = barriers(state, org_id, user_id, &demands.asked, None).await?;
    let not_asked = &demands.not_asked;
    demands
        .asked
        .retain(|action| not_asked.iter().all(|(other, _)| other != action));
    // An email to verify comes with the profile, whatever their order.
    if let Some(at) = position(&demands.asked, RequiredAction::VerifyEmail) {
        let profile = position(&demands.asked, RequiredAction::UpdateProfile);
        if profile.is_some_and(|profile| at < profile)
            && lacks_email(state, org_id, user_id).await?
        {
            let verify = demands.asked.remove(at);
            demands.asked.push(verify);
        }
    }
    // For accounts setting their initial password after email verification
    // (passwordless registration), always verify email before choosing the
    // initial password regardless of configured action priorities.
    if let (Some(verify_at), Some(pwd_at)) = (
        position(&demands.asked, RequiredAction::VerifyEmail),
        position(&demands.asked, RequiredAction::UpdatePassword),
    ) {
        if verify_at > pwd_at && !has_credentials(state, user_id).await.map_err(failed)? {
            let verify = demands.asked.remove(verify_at);
            demands.asked.insert(pwd_at, verify);
        }
    }
    Ok(demands)
}

fn position(actions: &[RequiredAction], wanted: RequiredAction) -> Option<usize> {
    actions.iter().position(|action| *action == wanted)
}

async fn lacks_email(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let member = account::member(state, org_id, user_id).await?;
    Ok(account::email(&member).is_none())
}

/// What `user_id`, who signed in with `amr`, must do before a session in
/// `org_id`, in order.
pub(crate) async fn outstanding(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    amr: &[String],
) -> Result<Vec<RequiredAction>, ApiError> {
    Ok(demands(state, org_id, user_id, amr).await?.asked)
}

/// Whether one of `asked`, by organization, changes how `user_id` signs in
/// and was demanded by someone, not by the organization's defaults.
pub(crate) async fn credentials_demanded(
    state: &HekatekeyState,
    user_id: Uuid,
    asked: &[(Uuid, RequiredAction)],
) -> Result<bool, ApiError> {
    let Some(store) = &state.storage.required_actions else {
        return Ok(false);
    };
    let by_someone = store.demanded_by_someone(user_id).await;
    let by_someone = by_someone.map_err(|e| internal_error("reading required actions", e))?;
    Ok(asked
        .iter()
        .any(|one| one.1.changes_credentials() && by_someone.contains(one)))
}

/// 403 while something is [`outstanding`]; else what is not asked, for
/// [`record_not_asked`].
pub(crate) async fn require_none(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    amr: &[String],
) -> Result<Vec<(RequiredAction, Barrier)>, ApiError> {
    let demands = demands(state, org_id, user_id, amr).await?;
    if demands.asked.is_empty() {
        return Ok(demands.not_asked);
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        format!(
            "account_action_required: this organization asks you to complete {} first: sign in \
             through one of its applications",
            aliases(&demands.asked)
        ),
    ))
}

pub(crate) fn aliases(actions: &[RequiredAction]) -> String {
    let aliases: Vec<&str> = actions.iter().map(|action| action.alias()).collect();
    aliases.join(", ")
}

/// Why each of `actions` waits, for the audit log. The log hides what a name
/// with "password" holds, so the alias is a value.
pub(crate) fn reasons(actions: &[(RequiredAction, Barrier)]) -> Vec<serde_json::Value> {
    let reason = |(action, barrier): &(RequiredAction, Barrier)| serde_json::json!({ "action": action.alias(), "reason": barrier.why() });
    actions.iter().map(reason).collect()
}

/// A session of `user_id` started without `not_asked`: who demands it learns
/// so from the audit log.
pub(crate) async fn record_not_asked(
    state: &HekatekeyState,
    client: &ClientContext,
    org_id: Uuid,
    user_id: Uuid,
    not_asked: &[(RequiredAction, Barrier)],
) {
    if not_asked.is_empty() {
        return;
    }
    tracing::warn!(%org_id, %user_id, ?not_asked, "signed in without required actions the account cannot do");
    let event = client
        .event(AuditEventType::RequiredActionsNotAsked)
        .org(org_id)
        .actor_user(user_id)
        .target_user(user_id)
        .metadata(serde_json::json!({ "actions": reasons(not_asked) }));
    record(state, event).await;
}

/// The user did `action` in `org_id`: what other organizations demand stays.
pub(crate) async fn completed(
    state: &HekatekeyState,
    client: &ClientContext,
    org_id: Uuid,
    user_id: Uuid,
    action: RequiredAction,
) -> Result<(), ApiError> {
    let demanded = match &state.storage.required_actions {
        Some(store) => store
            .completed(org_id, user_id, action)
            .await
            .map_err(|e| internal_error("completing a required action", e))?,
        None => false,
    };
    let realm_demanded = !demanded
        && action == RequiredAction::VerifyEmail
        && state
            .org_settings(org_id)
            .await
            .is_ok_and(|settings| settings.verify_email);
    if demanded || realm_demanded {
        record(
            state,
            client
                .event(AuditEventType::RequiredActionCompleted)
                .org(org_id)
                .actor_user(user_id)
                .target_user(user_id)
                .metadata(serde_json::json!({ "action": action.alias() })),
        )
        .await;
    }
    Ok(())
}

/// [`completed`], where a failure must not undo what the user is told: they
/// are only asked again.
pub(crate) async fn completed_or_log(
    state: &HekatekeyState,
    client: &ClientContext,
    org_id: Uuid,
    user_id: Uuid,
    action: RequiredAction,
) {
    if let Err(e) = completed(state, client, org_id, user_id, action).await {
        tracing::warn!(error = %e.message(), %user_id, "a required action is still demanded");
    }
}

/// The user chose a password with a link, which is of no organization: it
/// counts for the only one the account is in, and for none of several.
pub(crate) async fn password_reset(state: &HekatekeyState, client: &ClientContext, user_id: Uuid) {
    match state.orgs.list_organizations_for_user(user_id).await {
        Ok(organizations) => {
            if let [only] = organizations.as_slice() {
                let action = RequiredAction::UpdatePassword;
                completed_or_log(state, client, only.org_id, user_id, action).await
            }
        }
        Err(e) => tracing::warn!(error = %e, %user_id, "a password change may be asked again"),
    }
}
