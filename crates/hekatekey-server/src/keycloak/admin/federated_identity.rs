//! `/admin/realms/{realm}/users/{id}/federated-identity[/{provider}]` and
//! `/admin/realms/{realm}/users/{id}/federated-identity-links`: list, pre-link
//! and unlink upstream OpenID Connect and SAML identity providers on a member.
//!
//! Matches Keycloak's `UserResource` (`FederatedIdentityRepresentation` and
//! `FederatedIdentityLinkRepresentation`) for both protocols while preserving
//! Hekatekey's privilege boundaries:
//! - only a member (never a service account) holds federated links;
//! - linking and unlinking respect the caller's administration ceiling, and
//!   never alter a platform operator unless the caller is one, or an
//!   organization owner unless the caller is an operator or a direct owner
//!   session;
//! - every link names a provider that exists in the realm, is checked against
//!   the provider's current version, and never overwrites a subject already
//!   linked to another account.

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    FederatedIdentityLink, FederatedIdentityStore, IdentityProvider, ProviderPreset,
    ProviderVersion,
};
use hekatekey_identity::keycloak_admin_roles::AdminRole::{
    ManageIdentityProviders, ManageUsers, ViewIdentityProviders,
};
use hekatekey_identity::role::Role;
use hekatekey_identity::saml::SamlIdentityProvider;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::service_accounts::{account, account_to_change, Account};
use super::{db, object, page, Admin, KcError, KcResult, Realm};
use crate::auth::federated::is_restricted_session;
use crate::{HekatekeyState, Principal};

/// Longest `userId` or `userName` accepted for an external identity.
const MAX_EXTERNAL_FIELD_LEN: usize = 512;
/// Longest `search` filter accepted on `federated-identity-links`.
const MAX_SEARCH_LEN: usize = 256;
/// Largest page size returned by `federated-identity-links`.
const MAX_PAGE_SIZE: i64 = 1000;

/// Metadata of a realm identity provider (OIDC or SAML) needed to render
/// `FederatedIdentityRepresentation` and `FederatedIdentityLinkRepresentation`.
#[derive(Clone, Debug)]
struct ProviderMeta {
    id: Uuid,
    alias: String,
    provider_id: &'static str,
    display_name: String,
    social: bool,
    enabled: bool,
}

impl ProviderMeta {
    fn from_oidc(provider: &IdentityProvider) -> Self {
        let display_name = if provider.display_name.trim().is_empty() {
            provider.provider_preset.display_name().to_string()
        } else {
            provider.display_name.clone()
        };
        Self {
            id: provider.id,
            alias: provider.alias.clone(),
            provider_id: provider.provider_preset.keycloak_id(),
            display_name,
            social: is_social(provider.provider_preset),
            enabled: provider.enabled,
        }
    }

    fn from_saml(provider: &SamlIdentityProvider) -> Self {
        let display_name = if provider.display_name.trim().is_empty() {
            provider.alias.clone()
        } else {
            provider.display_name.clone()
        };
        Self {
            id: provider.id,
            alias: provider.alias.clone(),
            provider_id: "saml",
            display_name,
            social: false,
            enabled: provider.enabled,
        }
    }
}

fn is_social(preset: ProviderPreset) -> bool {
    !matches!(
        preset,
        ProviderPreset::GenericOidc | ProviderPreset::GenericOauth2
    )
}

pub(super) enum ResolvedProvider {
    Oidc(Box<IdentityProvider>),
    Saml(Box<SamlIdentityProvider>),
}

impl ResolvedProvider {
    pub(super) fn id(&self) -> Uuid {
        match self {
            ResolvedProvider::Oidc(p) => p.id,
            ResolvedProvider::Saml(p) => p.id,
        }
    }

    pub(super) fn alias(&self) -> &str {
        match self {
            ResolvedProvider::Oidc(p) => &p.alias,
            ResolvedProvider::Saml(p) => &p.alias,
        }
    }

    pub(super) fn protocol(&self) -> &'static str {
        match self {
            ResolvedProvider::Oidc(_) => "oidc",
            ResolvedProvider::Saml(_) => "saml",
        }
    }

    pub(super) fn version(&self) -> ProviderVersion {
        match self {
            ResolvedProvider::Oidc(p) => ProviderVersion {
                id: p.id,
                updated_at: p.updated_at,
            },
            ResolvedProvider::Saml(p) => ProviderVersion {
                id: p.id,
                updated_at: p.updated_at,
            },
        }
    }

    pub(super) fn store<'s>(&self, state: &'s HekatekeyState) -> &'s dyn FederatedIdentityStore {
        match self {
            ResolvedProvider::Oidc(_) => state.storage.broker_identities.as_ref(),
            ResolvedProvider::Saml(_) => state.storage.saml_identities.as_ref(),
        }
    }
}

pub(super) async fn resolve_provider(
    state: &HekatekeyState,
    org_id: Uuid,
    alias: &str,
) -> KcResult<Option<ResolvedProvider>> {
    if let Some(oidc) = state
        .storage
        .identity_providers
        .get_by_alias(org_id, alias)
        .await
        .map_err(db("reading an identity provider"))?
    {
        return Ok(Some(ResolvedProvider::Oidc(Box::new(oidc))));
    }
    if let Some(saml) = state
        .saml
        .store
        .get_provider_by_alias(org_id, alias)
        .await
        .map_err(db("reading a SAML identity provider"))?
    {
        return Ok(Some(ResolvedProvider::Saml(Box::new(saml))));
    }
    Ok(None)
}

async fn realm_providers(state: &HekatekeyState, org_id: Uuid) -> KcResult<Vec<ProviderMeta>> {
    let oidc = state
        .storage
        .identity_providers
        .list(org_id)
        .await
        .map_err(db("listing identity providers"))?;
    let saml = state
        .saml
        .store
        .list_providers(org_id)
        .await
        .map_err(db("listing SAML identity providers"))?;
    let mut out: Vec<ProviderMeta> = oidc.iter().map(ProviderMeta::from_oidc).collect();
    out.extend(saml.iter().map(ProviderMeta::from_saml));
    Ok(out)
}

async fn account_links(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
) -> KcResult<Vec<FederatedIdentityLink>> {
    let mut links = state
        .storage
        .broker_identities
        .list_for_account(org_id, user_id)
        .await
        .map_err(db("listing federated identities"))?;
    let saml = state
        .storage
        .saml_identities
        .list_for_account(org_id, user_id)
        .await
        .map_err(db("listing SAML federated identities"))?;
    links.extend(saml);
    Ok(links)
}

/// Refuse changing federated links when:
/// - the caller is acting from a federated user session (must be a direct
///   sign-in, service account or API key);
/// - the target is a platform operator unless the caller is one;
/// - the target is an organization owner unless the caller is an operator or a
///   direct owner session;
/// - the target account belongs to more than one organization unless the
///   caller is a platform operator.
async fn check_privileged_target(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    user_id: Uuid,
    for_mutation: bool,
) -> KcResult<()> {
    if for_mutation {
        if let Principal::User { session_id, .. } = &admin.principal {
            if is_restricted_session(state, *session_id).await? {
                return Err(KcError::new(
                    StatusCode::FORBIDDEN,
                    "changing federated identities requires a direct sign-in",
                ));
            }
        }
    }
    if admin.operator {
        return Ok(());
    }
    if state.storage.admin.is_platform_admin(user_id).await? {
        return Err(KcError::new(
            StatusCode::FORBIDDEN,
            "this would reach administration rights you do not hold",
        ));
    }
    let membership = state.orgs.get_membership(realm.org_id, user_id).await?;
    if membership.role == Role::Owner {
        let direct_owner = match &admin.principal {
            Principal::User {
                role: Role::Owner,
                session_id,
                ..
            } if !admin.is_limited() => !is_restricted_session(state, *session_id).await?,
            _ => false,
        };
        if !direct_owner {
            return Err(KcError::new(
                StatusCode::FORBIDDEN,
                "this would reach administration rights you do not hold",
            ));
        }
    }
    if for_mutation && state.orgs.list_organizations_for_user(user_id).await?.len() > 1 {
        return Err(KcError::new(
            StatusCode::FORBIDDEN,
            "the account belongs to another organization as well: only a platform operator may \
             change its federated identities",
        ));
    }
    Ok(())
}

fn identity_representation(alias: &str, link: &FederatedIdentityLink) -> Value {
    let mut rep = json!({
        "identityProvider": alias,
        "userId": link.external_subject,
    });
    if let Some(name) = &link.external_email {
        rep["userName"] = Value::String(name.clone());
    }
    rep
}

fn link_representation(meta: &ProviderMeta, link: Option<&FederatedIdentityLink>) -> Value {
    let mut rep = json!({
        "identityProvider": meta.alias,
        "providerId": meta.provider_id,
        "displayName": meta.display_name,
        "social": meta.social,
    });
    if let Some(link) = link {
        rep["userId"] = Value::String(link.external_subject.clone());
        if let Some(name) = &link.external_email {
            rep["userName"] = Value::String(name.clone());
        }
    }
    rep
}

/// Keycloak `UserResource.matchesSearch`: exact when wrapped in `"..."`,
/// case-insensitive infix when wrapped in `*...*`, otherwise case-insensitive
/// prefix (stripping a trailing `*`).
fn matches_search(meta: &ProviderMeta, raw: Option<&str>) -> bool {
    let Some(search) = raw.filter(|s| !s.trim().is_empty()) else {
        return true;
    };
    if search.len() > 1 && search.starts_with('"') && search.ends_with('"') {
        let exact = &search[1..search.len() - 1];
        return meta.alias == exact || meta.display_name == exact;
    }
    let alias_lower = meta.alias.to_lowercase();
    let display_lower = meta.display_name.to_lowercase();
    if search.len() > 1 && search.starts_with('*') && search.ends_with('*') {
        let needle = search[1..search.len() - 1].to_lowercase();
        return alias_lower.contains(&needle) || display_lower.contains(&needle);
    }
    let prefix = search.strip_suffix('*').unwrap_or(search).to_lowercase();
    alias_lower.starts_with(&prefix) || display_lower.starts_with(&prefix)
}

pub(super) fn optional_string_field<'a>(
    body: &'a Map<String, Value>,
    field: &str,
) -> KcResult<Option<&'a str>> {
    match body.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.as_str())),
        Some(_) => Err(KcError::bad_request(format!("{field} must be a string"))),
    }
}

pub(super) fn validate_external_value<'a>(
    raw: &'a str,
    field: &str,
    required: bool,
) -> KcResult<Option<&'a str>> {
    if raw.trim().is_empty() {
        return if required {
            Err(KcError::bad_request(format!("{field} is required")))
        } else {
            Ok(None)
        };
    }
    if raw.len() > MAX_EXTERNAL_FIELD_LEN {
        return Err(KcError::bad_request(format!(
            "{field} exceeds maximum length of {MAX_EXTERNAL_FIELD_LEN} bytes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(KcError::bad_request(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(Some(raw))
}

/// `GET /admin/realms/{realm}/users/{id}/federated-identity`.
pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let Account::Member(user) = account(&state, realm.org_id, &id).await? else {
        return Ok(Json(json!([])));
    };
    let providers: HashMap<Uuid, ProviderMeta> = realm_providers(&state, realm.org_id)
        .await?
        .into_iter()
        .map(|p| (p.id, p))
        .collect();
    let links = account_links(&state, realm.org_id, user.user_id).await?;
    let mut rows: Vec<(String, String, Value)> = links
        .iter()
        .filter_map(|link| {
            let meta = providers.get(&link.provider_id)?;
            Some((
                meta.alias.to_lowercase(),
                link.external_subject.clone(),
                identity_representation(&meta.alias, link),
            ))
        })
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(Json(Value::Array(
        rows.into_iter().map(|(_, _, v)| v).collect(),
    )))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct LinksQuery {
    #[serde(default, deserialize_with = "super::lenient_bool")]
    linked: Option<bool>,
    search: Option<String>,
    first: Option<i64>,
    max: Option<i64>,
}

/// `GET /admin/realms/{realm}/users/{id}/federated-identity-links`.
pub(super) async fn links(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(q): Query<LinksQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    if q.search
        .as_deref()
        .is_some_and(|s| s.len() > MAX_SEARCH_LEN)
    {
        return Err(KcError::bad_request(format!(
            "search exceeds maximum length of {MAX_SEARCH_LEN} bytes"
        )));
    }
    let linked = q.linked.unwrap_or(true);
    let max = q.max.map(|m| m.clamp(0, MAX_PAGE_SIZE)).or(Some(100));

    let found = if linked {
        account(&state, realm.org_id, &id).await?
    } else {
        if !admin.holds(&[ManageUsers])
            || !admin.holds(&[ViewIdentityProviders, ManageIdentityProviders])
        {
            return Err(KcError::forbidden());
        }
        let target = account_to_change(&state, &admin, &realm, &id).await?;
        if let Account::Member(ref user) = target {
            check_privileged_target(&state, &admin, &realm, user.user_id, false).await?;
        }
        target
    };
    let Account::Member(user) = found else {
        return Ok(Json(json!([])));
    };

    let providers = realm_providers(&state, realm.org_id).await?;
    let existing = account_links(&state, realm.org_id, user.user_id).await?;

    let mut rows: Vec<(String, String, Value)> = if linked {
        let by_id: HashMap<Uuid, &ProviderMeta> = providers.iter().map(|p| (p.id, p)).collect();
        existing
            .iter()
            .filter_map(|link| {
                let meta = *by_id.get(&link.provider_id)?;
                matches_search(meta, q.search.as_deref()).then(|| {
                    (
                        meta.alias.to_lowercase(),
                        link.external_subject.clone(),
                        link_representation(meta, Some(link)),
                    )
                })
            })
            .collect()
    } else {
        let linked_ids: HashSet<Uuid> = existing.iter().map(|l| l.provider_id).collect();
        providers
            .iter()
            .filter(|meta| {
                meta.enabled
                    && !linked_ids.contains(&meta.id)
                    && matches_search(meta, q.search.as_deref())
            })
            .map(|meta| {
                (
                    meta.alias.to_lowercase(),
                    String::new(),
                    link_representation(meta, None),
                )
            })
            .collect()
    };

    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let items: Vec<Value> = rows.into_iter().map(|(_, _, v)| v).collect();
    Ok(Json(Value::Array(page(items, q.first, max))))
}

/// `POST /admin/realms/{realm}/users/{id}/federated-identity/{provider}`.
pub(super) async fn add(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, provider_alias)): Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let user = account_to_change(&state, &admin, &realm, &id)
        .await?
        .member()?;
    check_privileged_target(&state, &admin, &realm, user.user_id, true).await?;

    let body = object(body)?;
    let user_id_raw = optional_string_field(&body, "userId")?
        .ok_or_else(|| KcError::bad_request("userId is required"))?;
    let external_subject =
        validate_external_value(user_id_raw, "userId", true)?.expect("required field");
    let external_email = match optional_string_field(&body, "userName")? {
        Some(raw) => validate_external_value(raw, "userName", false)?,
        None => None,
    };
    let body_provider = optional_string_field(&body, "identityProvider")?;

    let provider = resolve_provider(&state, realm.org_id, &provider_alias)
        .await?
        .ok_or_else(|| KcError::not_found("Identity provider not found"))?;
    if let Some(given) = body_provider.filter(|s| !s.trim().is_empty()) {
        if !given.eq_ignore_ascii_case(provider.alias()) {
            return Err(KcError::bad_request(
                "identityProvider in body does not match path",
            ));
        }
    }

    let store = provider.store(&state);
    let existing = store
        .list_for_account(realm.org_id, user.user_id)
        .await
        .map_err(db("checking existing federated identities"))?;
    if existing
        .iter()
        .any(|link| link.provider_id == provider.id())
    {
        return Err(KcError::conflict("User is already linked with provider"));
    }
    if store
        .find_by_subject(provider.id(), external_subject)
        .await
        .map_err(db("checking federated identity conflict"))?
        .is_some()
    {
        return Err(KcError::conflict(
            "Federated identity is already linked to another user",
        ));
    }

    let linked = store
        .link(
            user.user_id,
            realm.org_id,
            provider.version(),
            external_subject,
            external_email,
        )
        .await
        .map_err(db("linking a federated identity"))?;
    let Some(linked) = linked else {
        return Err(KcError::conflict("Identity provider changed while linking"));
    };
    if linked.account_id != user.user_id {
        return Err(KcError::conflict(
            "Federated identity is already linked to another user",
        ));
    }

    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::BrokerIdentityLinked,
            Some(user.user_id),
            json!({
                "adminAction": "link",
                "providerId": provider.id(),
                "alias": provider.alias(),
                "protocol": provider.protocol(),
                "linkId": linked.id,
            }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /admin/realms/{realm}/users/{id}/federated-identity/{provider}`.
pub(super) async fn remove(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, provider_alias)): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let user = account_to_change(&state, &admin, &realm, &id)
        .await?
        .member()?;
    check_privileged_target(&state, &admin, &realm, user.user_id, true).await?;

    let provider = resolve_provider(&state, realm.org_id, &provider_alias)
        .await?
        .ok_or_else(|| KcError::not_found("Link not found"))?;
    let removed = provider
        .store(&state)
        .unlink(realm.org_id, user.user_id, provider.id())
        .await
        .map_err(db("removing a federated identity"))?;
    if !removed {
        return Err(KcError::not_found("Link not found"));
    }

    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::ScimUserUpdated,
            Some(user.user_id),
            json!({
                "federatedIdentity": "removed",
                "providerId": provider.id(),
                "alias": provider.alias(),
                "protocol": provider.protocol(),
            }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(alias: &str, display_name: &str) -> ProviderMeta {
        ProviderMeta {
            id: Uuid::nil(),
            alias: alias.into(),
            provider_id: "oidc",
            display_name: display_name.into(),
            social: false,
            enabled: true,
        }
    }

    #[test]
    fn search_modes_follow_keycloak_rules() {
        let corp = meta("corp-okta", "Corporate Okta");
        assert!(matches_search(&corp, None));
        assert!(matches_search(&corp, Some("   ")));
        assert!(matches_search(&corp, Some("CORP")));
        assert!(matches_search(&corp, Some("corp*")));
        assert!(matches_search(&corp, Some("corporate")));
        assert!(!matches_search(&corp, Some("okta")));
        assert!(matches_search(&corp, Some("*okta*")));
        assert!(matches_search(&corp, Some("\"corp-okta\"")));
        assert!(!matches_search(&corp, Some("\"CORP-OKTA\"")));
        assert!(matches_search(&corp, Some("\"Corporate Okta\"")));
    }

    #[test]
    fn external_values_enforce_bounds_and_control_chars() {
        assert!(validate_external_value("", "userId", true).is_err());
        assert!(validate_external_value("   ", "userId", true).is_err());
        assert_eq!(
            validate_external_value("  ", "userName", false).unwrap(),
            None
        );
        assert!(validate_external_value("bad\nval", "userId", true).is_err());
        assert!(validate_external_value("bad\0val", "userId", true).is_err());
        let long = "a".repeat(MAX_EXTERNAL_FIELD_LEN + 1);
        assert!(validate_external_value(&long, "userId", true).is_err());
        let ok = "a".repeat(MAX_EXTERNAL_FIELD_LEN);
        assert_eq!(
            validate_external_value(&ok, "userId", true).unwrap(),
            Some(ok.as_str())
        );
    }
}
