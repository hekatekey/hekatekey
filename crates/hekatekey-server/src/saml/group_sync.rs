//! The groups an identity provider decides about: those an administrator
//! mapped, and among them none that administers the realm.

use axum::http::StatusCode;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::saml::models::{GroupMapping, SamlIdentityProvider, MAX_GROUP_MAPPINGS};
use serde_json::json;
use uuid::Uuid;

use super::audit_saml;
use crate::auth::login_hardening::ClientContext;
use crate::keycloak::admin::group_administers;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError};

const MAX_VALUE_LEN: usize = 255;

async fn exists(state: &HekatekeyState, org_id: Uuid, group_id: Uuid) -> Result<bool, ApiError> {
    match state.storage.groups.get_group(org_id, group_id).await {
        Ok(_) => Ok(true),
        Err(e) if e.is_not_found() => Ok(false),
        Err(e) => Err(internal_error("loading a group", e)),
    }
}

/// Refuse mappings to groups of elsewhere or that administer the realm. Those
/// in `existing` were checked: a group deleted or promoted since then does not
/// stop another change, and [`apply`] leaves it alone.
pub(super) async fn check_mappings(
    state: &HekatekeyState,
    org_id: Uuid,
    mappings: &[GroupMapping],
    existing: &[GroupMapping],
) -> Result<(), ApiError> {
    let refused = |message: String| Err(ApiError::new(StatusCode::BAD_REQUEST, message));
    if mappings.len() > MAX_GROUP_MAPPINGS {
        return refused(format!("at most {MAX_GROUP_MAPPINGS} groupMappings"));
    }
    for mapping in mappings.iter().filter(|m| !existing.contains(m)) {
        if mapping.value.is_empty() || mapping.value.len() > MAX_VALUE_LEN {
            return refused(format!(
                "a groupMappings value must be 1 to {MAX_VALUE_LEN} bytes"
            ));
        }
        if !exists(state, org_id, mapping.group_id).await? {
            return refused(format!(
                "no group {} in this organization",
                mapping.group_id
            ));
        }
        if group_administers(state, org_id, mapping.group_id).await? {
            return refused(format!(
                "group {} administers the realm: an identity provider cannot decide who is in it",
                mapping.group_id
            ));
        }
    }
    Ok(())
}

/// Put `user_id` in the mapped groups the provider `asserted`, and out of the
/// others it is mapped to.
pub(super) async fn apply(
    state: &HekatekeyState,
    ctx: &ClientContext,
    provider: &SamlIdentityProvider,
    user_id: Uuid,
    asserted: &[String],
) -> Result<(), ApiError> {
    if provider.settings.group_mappings.is_empty() {
        return Ok(());
    }
    let org_id = provider.org_id;
    let failed = |e| internal_error("synchronizing groups", e);
    let groups = &state.storage.groups;
    let current: Vec<Uuid> = groups
        .list_groups_for_user(org_id, user_id)
        .await
        .map_err(failed)?
        .into_iter()
        .map(|g| g.group_id)
        .collect();
    let (mut added, mut removed, mut refused) = (Vec::new(), Vec::new(), Vec::new());
    for (group_id, member) in provider.settings.memberships(asserted) {
        if current.contains(&group_id) == member || !exists(state, org_id, group_id).await? {
            continue;
        }
        // It may have got the role after it was mapped.
        if group_administers(state, org_id, group_id).await? {
            refused.push(group_id);
        } else if member {
            groups
                .add_group_member(org_id, group_id, user_id)
                .await
                .map_err(failed)?;
            added.push(group_id);
        } else {
            groups
                .remove_group_member(org_id, group_id, user_id)
                .await
                .map_err(failed)?;
            removed.push(group_id);
        }
    }
    if added.is_empty() && removed.is_empty() && refused.is_empty() {
        return Ok(());
    }
    audit_saml(
        state,
        AuditEventType::SamlGroupsSynchronized,
        org_id,
        None,
        Some(user_id),
        ctx,
        json!({
            "providerId": provider.id,
            "alias": provider.alias,
            "added": added,
            "removed": removed,
            "refusedAdministering": refused,
        }),
    )
    .await;
    Ok(())
}
