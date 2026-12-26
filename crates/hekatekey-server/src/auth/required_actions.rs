//! What an organization demands of a member before signing in
//! ([`hekatekey_identity::required_actions`]).
//!
//! Enforced where a session starts (`super::routes::start_oidc_session`), so
//! that no way in goes around it, and by each grant that needs no session of
//! its own. The pages that carry an action out are
//! `crate::ui::required_action`. A session or a refresh token from before an
//! action was demanded goes on, as in Keycloak: the next authorization asks.

use axum::http::StatusCode;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::required_actions::{RealmActions, RequiredAction};
use uuid::Uuid;

use super::login_hardening::{record, ClientContext};
use super::HekatekeyState;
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

/// What `user_id` must do before signing in to `org_id`, in order. An action
/// the organization has disabled waits until it is enabled.
pub(crate) async fn outstanding(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Vec<RequiredAction>, ApiError> {
    let failed = |e| internal_error("reading required actions", e);
    let Some(store) = &state.storage.required_actions else {
        return Ok(Vec::new());
    };
    let demanded = store.demanded(org_id, &[user_id]).await.map_err(failed)?;
    match demanded.get(&user_id) {
        None => Ok(Vec::new()),
        Some(demanded) => Ok(realm_actions(state, org_id)
            .await
            .map_err(failed)?
            .asked(demanded)),
    }
}

/// 403 while something is [`outstanding`].
pub(crate) async fn require_none(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), ApiError> {
    let outstanding = outstanding(state, org_id, user_id).await?;
    if outstanding.is_empty() {
        return Ok(());
    }
    let aliases: Vec<&str> = outstanding.iter().map(|action| action.alias()).collect();
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        format!(
            "account_action_required: this organization asks you to complete {} first: sign in \
             through one of its applications",
            aliases.join(", ")
        ),
    ))
}

/// The user did `action` in `org_id`: what other organizations demand stays.
pub(crate) async fn completed(
    state: &HekatekeyState,
    client: &ClientContext,
    org_id: Uuid,
    user_id: Uuid,
    action: RequiredAction,
) -> Result<(), ApiError> {
    let Some(store) = &state.storage.required_actions else {
        return Ok(());
    };
    let demanded = store
        .completed(org_id, user_id, action)
        .await
        .map_err(|e| internal_error("completing a required action", e))?;
    if demanded {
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

/// The user chose a password with a link, which is of no organization: it
/// counts for the only one the account is in, and for none of several.
pub(crate) async fn password_reset(
    state: &HekatekeyState,
    client: &ClientContext,
    user_id: Uuid,
) -> Result<(), ApiError> {
    let organizations = state
        .orgs
        .list_organizations_for_user(user_id)
        .await
        .map_err(|e| internal_error("listing organizations", e))?;
    match organizations.as_slice() {
        [only] => {
            let action = RequiredAction::UpdatePassword;
            completed(state, client, only.org_id, user_id, action).await
        }
        _ => Ok(()),
    }
}
