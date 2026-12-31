//! Execution of Keycloak Identity Provider Mappers and `syncMode` during OIDC
//! and SAML brokered sign-in.
//!
//! Security invariants:
//! - Every role and group lookup is strictly scoped to the broker's own `org_id`.
//! - No mapper may grant any `realm-management` administrative role (directly or
//!   via composite roles) or membership in a group that administers the realm.
//! - No mapper may overwrite a platform operator's or organization owner's
//!   account email, or claim an email owned by another account.

use std::collections::{BTreeMap, HashMap, HashSet};

use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::VerifiedUpstreamIdentity;
use hekatekey_identity::idp_mapper::{
    evaluate, MapperEffects, MapperSource, SyncMode, MAX_USER_ATTRS, REALM_DOC_FIELD,
};
use hekatekey_identity::keycloak_admin_roles::AdminRoles;
use hekatekey_identity::keycloak_storage::{KeycloakRole, RoleHolder};
use hekatekey_identity::org_store::usable_email;
use hekatekey_identity::role::Role;
use hekatekey_identity::saml::ValidatedSamlAssertion;
use hekatekey_identity::scim::token::DEFAULT_PROVISIONING_DOMAIN;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::auth::login_hardening::{self, ClientContext};
use crate::keycloak::account;
use crate::keycloak::admin::{group_administers, groups, role_administers};
use crate::scim::service;
use crate::{internal_error, ApiError, HekatekeyState};

/// Parameters common to OIDC and SAML broker mapper execution.
pub(crate) struct Context<'a> {
    pub org_id: Uuid,
    pub provider_id: Uuid,
    pub alias: &'a str,
    pub sync_mode: SyncMode,
    pub user_id: Uuid,
    pub first_login: bool,
}

/// Apply provider `syncMode` profile sync and configured IdP mappers for an
/// OIDC brokered sign-in.
pub(crate) async fn apply_oidc(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    ctx: Context<'_>,
    identity: &VerifiedUpstreamIdentity,
) -> Result<(), ApiError> {
    crate::keycloak::admin::organizations::enforce_broker_membership_for_user(
        state,
        ctx.org_id,
        ctx.alias,
        ctx.user_id,
        identity.email.as_deref(),
    )
    .await?;
    let given = claim_text(&identity.raw_claims, "given_name");
    let family = claim_text(&identity.raw_claims, "family_name");
    let upstream = UpstreamProfile {
        display_name: identity.display_name.clone(),
        first_name: given,
        last_name: family,
    };
    apply(
        state,
        client_ctx,
        ctx,
        &MapperSource::Oidc(&identity.raw_claims),
        upstream,
    )
    .await
}

/// Apply provider `syncMode` profile sync and configured IdP mappers for a
/// SAML brokered sign-in.
pub(crate) async fn apply_saml(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    ctx: Context<'_>,
    assertion: &ValidatedSamlAssertion,
) -> Result<(), ApiError> {
    crate::keycloak::admin::organizations::enforce_broker_membership_for_user(
        state,
        ctx.org_id,
        ctx.alias,
        ctx.user_id,
        assertion.email.as_deref(),
    )
    .await?;
    let upstream = UpstreamProfile {
        display_name: assertion.display_name.clone(),
        first_name: assertion.given_name.clone(),
        last_name: assertion.surname.clone(),
    };
    apply(
        state,
        client_ctx,
        ctx,
        &MapperSource::Saml(assertion),
        upstream,
    )
    .await
}

struct UpstreamProfile {
    display_name: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
}

async fn apply(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    ctx: Context<'_>,
    source: &MapperSource<'_>,
    upstream: UpstreamProfile,
) -> Result<(), ApiError> {
    let mappers = load_provider_mappers(state, ctx.org_id, ctx.alias).await?;
    let effects = evaluate(&mappers, ctx.sync_mode, ctx.first_login, source);

    // 1. Profile sync (`firstName`, `lastName`, `displayName`, and mapped `email`).
    let sync_profile = ctx.first_login || ctx.sync_mode != SyncMode::Import;
    let first_name = effects
        .first_name
        .clone()
        .or_else(|| sync_profile.then_some(upstream.first_name).flatten());
    let last_name = effects
        .last_name
        .clone()
        .or_else(|| sync_profile.then_some(upstream.last_name).flatten());
    let display_name = sync_profile.then_some(upstream.display_name).flatten();

    apply_profile(
        state,
        client_ctx,
        ctx.org_id,
        ctx.user_id,
        first_name,
        last_name,
        display_name,
        effects.email.clone(),
    )
    .await?;

    // 2. Custom user attributes, roles, and groups require Keycloak storage.
    if state.storage.keycloak.is_none() || effects.is_empty() {
        return Ok(());
    }

    apply_custom_attributes(state, ctx.org_id, ctx.user_id, &effects).await?;
    let role_changes = apply_roles(state, ctx.org_id, ctx.user_id, &effects).await?;
    let group_changes = apply_groups(state, ctx.org_id, ctx.user_id, &effects).await?;

    if !role_changes.is_empty() || !group_changes.is_empty() {
        login_hardening::record(
            state,
            client_ctx
                .event(AuditEventType::OrganizationUpdated)
                .org(ctx.org_id)
                .actor_user(ctx.user_id)
                .target_user(ctx.user_id)
                .metadata(json!({
                    "source": "idp_mappers",
                    "providerId": ctx.provider_id,
                    "alias": ctx.alias,
                    "rolesAdded": role_changes.added,
                    "rolesRemoved": role_changes.removed,
                    "rolesRefusedAdministering": role_changes.refused,
                    "groupsAdded": group_changes.added,
                    "groupsRemoved": group_changes.removed,
                    "groupsRefusedAdministering": group_changes.refused,
                })),
        )
        .await;
    }

    Ok(())
}

fn claim_text(claims: &Map<String, Value>, key: &str) -> Option<String> {
    claims
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .map(str::to_string)
}

async fn load_provider_mappers(
    state: &HekatekeyState,
    org_id: Uuid,
    alias: &str,
) -> Result<Vec<Value>, ApiError> {
    let Some(keycloak) = &state.storage.keycloak else {
        return Ok(Vec::new());
    };
    let doc = keycloak
        .realm_document(org_id)
        .await
        .map_err(|e| internal_error("loading identity provider mappers", e))?;
    Ok(doc
        .get(REALM_DOC_FIELD)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|mapper| {
            mapper
                .get("identityProviderAlias")
                .and_then(Value::as_str)
                .is_some_and(|a| a.eq_ignore_ascii_case(alias))
        })
        .cloned()
        .collect())
}

#[allow(clippy::too_many_arguments)]
async fn apply_profile(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    org_id: Uuid,
    user_id: Uuid,
    first_name: Option<String>,
    last_name: Option<String>,
    display_name: Option<String>,
    mapped_email: Option<String>,
) -> Result<(), ApiError> {
    if first_name.is_none()
        && last_name.is_none()
        && display_name.is_none()
        && mapped_email.is_none()
    {
        return Ok(());
    }

    // Update OIDC profile claims (read by UserInfo and ID tokens).
    if first_name.is_some() || last_name.is_some() || display_name.is_some() {
        let mut profile = state
            .provider
            .oidc
            .user_profile(user_id)
            .await
            .map_err(|e| internal_error("reading user profile", e))?
            .unwrap_or_default();
        let mut changed = false;
        if let Some(first) = &first_name {
            if profile.given_name.as_deref() != Some(first.as_str()) {
                profile.given_name = Some(first.clone());
                changed = true;
            }
        }
        if let Some(last) = &last_name {
            if profile.family_name.as_deref() != Some(last.as_str()) {
                profile.family_name = Some(last.clone());
                changed = true;
            }
        }
        if let Some(name) = &display_name {
            if profile.name.as_deref() != Some(name.as_str()) {
                profile.name = Some(name.clone());
                changed = true;
            }
        }
        if changed {
            state
                .provider
                .oidc
                .set_user_profile(user_id, &profile)
                .await
                .map_err(|e| internal_error("storing user profile", e))?;
        }
    }

    // Mirror firstName / lastName / email onto the realm SCIM record so
    // Keycloak Admin API and Account API reflect the mapped values.
    let record = match state
        .storage
        .scim
        .get_user(org_id, DEFAULT_PROVISIONING_DOMAIN, user_id)
        .await
        .map_err(|e| internal_error("reading member record", e))?
    {
        Some(record) => record,
        None => return Ok(()),
    };

    let mut operations = Vec::new();
    let replace =
        |path: &str, value: Value| json!({ "op": "replace", "path": path, "value": value });

    let existing_first = record
        .provisioned
        .as_ref()
        .and_then(|p| p.document.get("name"))
        .and_then(|n| n.get("givenName"))
        .and_then(Value::as_str);
    let existing_last = record
        .provisioned
        .as_ref()
        .and_then(|p| p.document.get("name"))
        .and_then(|n| n.get("familyName"))
        .and_then(Value::as_str);

    if let Some(first) = &first_name {
        if existing_first != Some(first.as_str()) {
            operations.push(replace("name.givenName", Value::String(first.clone())));
        }
    }
    if let Some(last) = &last_name {
        if existing_last != Some(last.as_str()) {
            operations.push(replace("name.familyName", Value::String(last.clone())));
        }
    }

    let mut new_email: Option<String> = None;
    if let Some(raw_email) = mapped_email {
        if let Some(valid) = usable_email(&raw_email) {
            let normalized = valid.to_ascii_lowercase();
            let same = account::email(&record)
                .is_some_and(|existing| existing.eq_ignore_ascii_case(&normalized));
            if !same && can_update_email(state, org_id, user_id, &normalized).await? {
                operations.push(replace(
                    "emails",
                    json!([{ "value": &normalized, "primary": true, "type": "work" }]),
                ));
                new_email = Some(normalized);
            }
        }
    }

    if operations.is_empty() {
        return Ok(());
    }
    if record.provisioned.is_none() {
        operations.insert(0, replace("userName", Value::String(record.user_name())));
    }

    let patch = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": operations,
    });
    let ctx =
        account::self_service(state, org_id, user_id, Role::Admin, client_ctx.clone()).await?;
    let id = user_id.to_string();
    let result = if let Some(email) = new_email.as_deref() {
        // Try updating both SCIM email and account email; on conflict/refusal,
        // strip the `emails` operation before retrying non-email profile fields
        // so a conflicting email is never written into the SCIM document either.
        match service::patch_user_and_email(&ctx, &id, &patch, Some(email)).await {
            Ok(_) => Ok(()),
            Err(e) if e.status == 400 || e.status == 403 || e.status == 409 => {
                let non_email_ops: Vec<Value> = operations
                    .into_iter()
                    .filter(|op| op.get("path").and_then(Value::as_str) != Some("emails"))
                    .collect();
                let has_profile_updates = non_email_ops
                    .iter()
                    .any(|op| op.get("path").and_then(Value::as_str) != Some("userName"));
                if !has_profile_updates {
                    Ok(())
                } else {
                    let fallback = json!({
                        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                        "Operations": non_email_ops,
                    });
                    service::patch_user(&ctx, &id, &fallback, None)
                        .await
                        .map(|_| ())
                        .or(Ok(()))
                }
            }
            Err(e) => Err(e),
        }
    } else {
        service::patch_user(&ctx, &id, &patch, None)
            .await
            .map(|_| ())
    };
    if let Err(e) = result {
        // Profile sync must not block an otherwise valid broker login when an
        // owner/protected account refuses an automated SCIM profile write.
        if e.status >= 500 {
            return Err(account::scim_error(e));
        }
        tracing::warn!(%org_id, %user_id, error = %e.detail, "broker mapper skipped SCIM profile update");
    }
    Ok(())
}

async fn can_update_email(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    email: &str,
) -> Result<bool, ApiError> {
    if state
        .storage
        .admin
        .is_platform_admin(user_id)
        .await
        .map_err(|e| internal_error("checking platform operator", e))?
    {
        return Ok(false);
    }
    let orgs = state
        .orgs
        .list_organizations_for_user(user_id)
        .await
        .map_err(|e| internal_error("listing user organizations", e))?;
    if orgs.len() != 1 || orgs[0].org_id != org_id {
        return Ok(false);
    }
    let membership = state
        .orgs
        .get_membership(org_id, user_id)
        .await
        .map_err(|e| internal_error("reading membership", e))?;
    if membership.role.can_manage() {
        return Ok(false);
    }
    if let Some(keycloak) = &state.storage.keycloak {
        let held = keycloak
            .effective_roles(org_id, user_id)
            .await
            .map_err(|e| internal_error("checking effective roles", e))?;
        if !AdminRoles::among(org_id, &held).is_empty() {
            return Ok(false);
        }
    }
    match state.orgs.get_user_by_email(email).await {
        Ok(other) if other.user_id != user_id => Ok(false),
        Ok(_) => Ok(true),
        Err(e) if e.is_not_found() => Ok(true),
        Err(e) => Err(internal_error("checking mapped email availability", e)),
    }
}

async fn apply_custom_attributes(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    effects: &MapperEffects,
) -> Result<(), ApiError> {
    if effects.set_attributes.is_empty() && effects.clear_attributes.is_empty() {
        return Ok(());
    }
    let keycloak = state.keycloak();
    let mut attrs: Map<String, Value> = keycloak
        .user_attributes(org_id, &[user_id])
        .await
        .map_err(|e| internal_error("reading user attributes", e))?
        .remove(&user_id)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let mut changed = false;
    for key in &effects.clear_attributes {
        if attrs.remove(key).is_some() {
            changed = true;
        }
    }
    for (key, values) in &effects.set_attributes {
        if attrs.len() >= MAX_USER_ATTRS && !attrs.contains_key(key) {
            continue;
        }
        let next = Value::Array(values.iter().map(|v| Value::String(v.clone())).collect());
        if attrs.get(key) != Some(&next) {
            attrs.insert(key.clone(), next);
            changed = true;
        }
    }
    if changed {
        keycloak
            .set_user_attributes(org_id, user_id, &Value::Object(attrs))
            .await
            .map_err(|e| internal_error("updating mapped user attributes", e))?;
    }
    Ok(())
}

#[derive(Default)]
struct ChangeLog {
    added: Vec<Uuid>,
    removed: Vec<Uuid>,
    refused: Vec<Uuid>,
}

impl ChangeLog {
    fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.refused.is_empty()
    }
}

async fn apply_roles(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    effects: &MapperEffects,
) -> Result<ChangeLog, ApiError> {
    let mut log = ChangeLog::default();
    if effects.grant_roles.is_empty() && effects.revoke_roles.is_empty() {
        return Ok(log);
    }
    let keycloak = state.keycloak();
    let all_roles = keycloak
        .all_roles(org_id)
        .await
        .map_err(|e| internal_error("listing realm roles for IdP mapper", e))?;
    let client_ids = keycloak
        .keycloak_client_ids(org_id)
        .await
        .map_err(|e| internal_error("listing client ids for IdP mapper", e))?;
    let by_kc_client_id: HashMap<&str, &str> = client_ids
        .iter()
        .map(|(hk_id, kc_id)| (kc_id.as_str(), hk_id.as_str()))
        .collect();

    let held: HashSet<Uuid> = keycloak
        .held_roles(org_id, RoleHolder::User(user_id))
        .await
        .map_err(|e| internal_error("reading user role mappings", e))?
        .into_iter()
        .map(|role| role.role_id)
        .collect();

    let resolve = |target: &str| -> Option<Uuid> {
        resolve_role_in_org(&all_roles, &by_kc_client_id, target)
    };

    let mut grant_ids = HashSet::new();
    for target in &effects.grant_roles {
        let Some(role_id) = resolve(target) else {
            continue;
        };
        if role_administers(state, org_id, role_id).await? {
            log.refused.push(role_id);
            continue;
        }
        grant_ids.insert(role_id);
        if !held.contains(&role_id) {
            keycloak
                .set_role_mapping(org_id, RoleHolder::User(user_id), role_id, true)
                .await
                .map_err(|e| internal_error("granting mapped role", e))?;
            log.added.push(role_id);
        }
    }

    for target in &effects.revoke_roles {
        let Some(role_id) = resolve(target) else {
            continue;
        };
        if grant_ids.contains(&role_id) || !held.contains(&role_id) {
            continue;
        }
        if role_administers(state, org_id, role_id).await? {
            log.refused.push(role_id);
            continue;
        }
        keycloak
            .set_role_mapping(org_id, RoleHolder::User(user_id), role_id, false)
            .await
            .map_err(|e| internal_error("revoking mapped role", e))?;
        log.removed.push(role_id);
    }

    Ok(log)
}

fn resolve_role_in_org(
    all_roles: &[KeycloakRole],
    by_kc_client_id: &HashMap<&str, &str>,
    target: &str,
) -> Option<Uuid> {
    // 1. Exact realm role match (handles realm role names containing '.').
    if let Some(role) = all_roles
        .iter()
        .find(|r| r.client_id.is_none() && r.name == target)
    {
        return Some(role.role_id);
    }
    // 2. Client role formatted as "<clientId>.<roleName>".
    let (client_name, role_name) = target.split_once('.')?;
    let hk_client_id = by_kc_client_id
        .get(client_name)
        .copied()
        .unwrap_or(client_name);
    all_roles
        .iter()
        .find(|r| r.client_id.as_deref() == Some(hk_client_id) && r.name == role_name)
        .map(|r| r.role_id)
}

async fn apply_groups(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    effects: &MapperEffects,
) -> Result<ChangeLog, ApiError> {
    let mut log = ChangeLog::default();
    if effects.grant_groups.is_empty() && effects.revoke_groups.is_empty() {
        return Ok(log);
    }
    let by_path: BTreeMap<String, hekatekey_identity::group::Group> =
        groups::group_paths(state, org_id)
            .await
            .map_err(|e| ApiError::new(e.status(), e.message()))?
            .into_iter()
            .collect();
    let current: HashSet<Uuid> = state
        .storage
        .groups
        .list_groups_for_user(org_id, user_id)
        .await
        .map_err(|e| internal_error("reading user groups", e))?
        .into_iter()
        .map(|g| g.group_id)
        .collect();

    let resolve = |target: &str| -> Option<Uuid> { resolve_group_in_org(&by_path, target) };

    let mut grant_ids = HashSet::new();
    for target in &effects.grant_groups {
        let Some(group_id) = resolve(target) else {
            continue;
        };
        if group_administers(state, org_id, group_id).await? {
            log.refused.push(group_id);
            continue;
        }
        grant_ids.insert(group_id);
        if !current.contains(&group_id) {
            state
                .storage
                .groups
                .add_group_member(org_id, group_id, user_id)
                .await
                .map_err(|e| internal_error("adding mapped group membership", e))?;
            log.added.push(group_id);
        }
    }

    for target in &effects.revoke_groups {
        let Some(group_id) = resolve(target) else {
            continue;
        };
        if grant_ids.contains(&group_id) || !current.contains(&group_id) {
            continue;
        }
        if group_administers(state, org_id, group_id).await? {
            log.refused.push(group_id);
            continue;
        }
        state
            .storage
            .groups
            .remove_group_member(org_id, group_id, user_id)
            .await
            .map_err(|e| internal_error("removing mapped group membership", e))?;
        log.removed.push(group_id);
    }

    Ok(log)
}

fn resolve_group_in_org(
    by_path: &BTreeMap<String, hekatekey_identity::group::Group>,
    target: &str,
) -> Option<Uuid> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if let Some(group) = by_path.get(&normalized) {
        return Some(group.group_id);
    }
    let mut matches = by_path
        .values()
        .filter(|g| g.name == trimmed)
        .map(|g| g.group_id);
    let first = matches.next()?;
    if matches.next().is_some() {
        // Ambiguous bare group name across different parent paths: require full path.
        return None;
    }
    Some(first)
}
