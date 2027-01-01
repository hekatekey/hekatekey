//! `GET /admin/{realm}/console/whoami`: Keycloak Admin Console identity &
//! realm-access discovery (`AdminConsole.whoAmI` / `WhoAmI.java`).
//!
//! Used by `@keycloak/keycloak-admin-client`'s `whoAmI.find()` and Admin
//! Console clients to learn the authenticated caller's `userId`, `displayName`,
//! `locale`, `createRealm` capability, and per-realm `realm_access` role map.
//!
//! Tenant isolation:
//! - Platform operators calling `/admin/master/console/whoami` (or any realm)
//!   receive `createRealm: true` and `realm_access` across `master` and all
//!   deployment realms.
//! - Non-operator realm administrators may only call `/admin/{own_realm}/console/whoami`
//!   (any other realm or `master` returns `403 Forbidden` without probing
//!   whether the target realm exists), receive `createRealm: false`, and only
//!   ever see their own realm and their own effective `realm-management` roles
//!   in `realm_access`.

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::keycloak_admin_roles::AdminRole;
use serde::{Deserialize, Serialize};

use super::permissions::Need;
use super::{
    db, ensure_master_realm, find_realm, realm_name, Admin, KcError, KcResult, MASTER_ORG_ID,
    MASTER_REALM,
};
use crate::{HekatekeyState, Principal};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WhoAmIQuery {
    current_realm: Option<String>,
}

/// Keycloak `org.keycloak.services.resources.admin.info.WhoAmI` representation.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct WhoAmI {
    pub realm: String,
    #[serde(rename = "userId")]
    pub user_id: String,
    #[serde(rename = "displayName")]
    pub display_name: String,
    pub locale: String,
    #[serde(rename = "createRealm")]
    pub create_realm: bool,
    pub temporary: bool,
    pub realm_access: BTreeMap<String, Vec<String>>,
}

fn all_admin_role_names() -> Vec<String> {
    AdminRole::ALL
        .iter()
        .map(|role| role.name().to_string())
        .collect()
}

fn master_operator_roles() -> Vec<String> {
    let mut roles = Vec::with_capacity(AdminRole::ALL.len() + 2);
    roles.push("admin".to_string());
    roles.push("create-realm".to_string());
    roles.extend(all_admin_role_names());
    roles
}

fn caller_roles_for_own_realm(admin: &Admin) -> Vec<String> {
    if !admin.is_limited() {
        return all_admin_role_names();
    }
    AdminRole::ALL
        .iter()
        .filter(|role| admin.holds(&[**role]))
        .map(|role| role.name().to_string())
        .collect()
}

/// `GET /admin/{realm}/console/whoami`.
pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(query): Query<WhoAmIQuery>,
) -> KcResult<Response> {
    let (resolved_realm, locale_org_id, realm_access) = if admin.operator {
        let target = if realm == MASTER_REALM {
            ensure_master_realm(&state).await?
        } else {
            admin.realm(&state, &realm).await?
        };
        let locale_org = match query
            .current_realm
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(current) if current == MASTER_REALM => ensure_master_realm(&state).await?.org_id,
            Some(current) => {
                find_realm(&state, current)
                    .await?
                    .ok_or_else(|| KcError::not_found("Realm not found."))?
                    .org_id
            }
            None => target.org_id,
        };

        let mut access = BTreeMap::new();
        access.insert(MASTER_REALM.to_string(), master_operator_roles());
        let rows = state
            .keycloak()
            .realms()
            .await
            .map_err(db("listing realms for whoAmI"))?;
        let full_roles = all_admin_role_names();
        for org in rows {
            if org.org_id == MASTER_ORG_ID {
                continue;
            }
            access.insert(realm_name(org.org_id, org.slug), full_roles.clone());
        }
        (target.name, locale_org, access)
    } else {
        if !admin.meets(Need::AnyRole) {
            return Err(KcError::forbidden());
        }
        let own_org_id = admin.principal.org_id();
        let own_org = state
            .keycloak()
            .realm(own_org_id)
            .await
            .map_err(db("loading caller realm for whoAmI"))?
            .ok_or_else(KcError::forbidden)?;
        let own_name = realm_name(own_org.org_id, own_org.slug);
        if realm == MASTER_REALM || realm != own_name {
            return Err(KcError::forbidden());
        }
        if let Some(current) = query
            .current_realm
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if current != own_name {
                return Err(KcError::forbidden());
            }
        }
        let roles = caller_roles_for_own_realm(&admin);
        if roles.is_empty() {
            return Err(KcError::forbidden());
        }
        let mut access = BTreeMap::new();
        access.insert(own_name.clone(), roles);
        (own_name, own_org_id, access)
    };

    let (user_id, display_name) = match &admin.principal {
        Principal::User { user_id, .. } => {
            let name = match state.orgs.get_user(*user_id).await {
                Ok(user) => user
                    .display_name
                    .filter(|s| !s.trim().is_empty())
                    .or(user.email)
                    .unwrap_or_else(|| user_id.to_string()),
                Err(_) => user_id.to_string(),
            };
            (user_id.to_string(), name)
        }
        Principal::ApiKey { client_id, .. } => (client_id.to_string(), client_id.to_string()),
        Principal::Agent { .. } => return Err(KcError::forbidden()),
    };

    let locale = state
        .org_settings(locale_org_id)
        .await
        .ok()
        .and_then(|s| s.languages.fallback.clone())
        .filter(|l| !l.trim().is_empty())
        .unwrap_or_else(|| "en".to_string());

    let body = WhoAmI {
        realm: resolved_realm,
        user_id,
        display_name,
        locale,
        create_realm: admin.operator,
        temporary: false,
        realm_access,
    };

    let mut response = Json(body).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_operator_roles_include_admin_and_create_realm() {
        let roles = master_operator_roles();
        assert!(roles.iter().any(|r| r == "admin"));
        assert!(roles.iter().any(|r| r == "create-realm"));
        assert!(roles.iter().any(|r| r == "manage-realm"));
        assert!(roles.iter().any(|r| r == "view-users"));
    }

    #[test]
    fn whoami_serializes_with_keycloak_field_names() {
        let mut realm_access = BTreeMap::new();
        realm_access.insert("acme".to_string(), vec!["view-users".to_string()]);
        let payload = WhoAmI {
            realm: "acme".to_string(),
            user_id: "u-1".to_string(),
            display_name: "Ada Lovelace".to_string(),
            locale: "en".to_string(),
            create_realm: false,
            temporary: false,
            realm_access,
        };
        let json = serde_json::to_value(&payload).unwrap();
        assert_eq!(json["realm"], "acme");
        assert_eq!(json["userId"], "u-1");
        assert_eq!(json["displayName"], "Ada Lovelace");
        assert_eq!(json["locale"], "en");
        assert_eq!(json["createRealm"], false);
        assert_eq!(json["temporary"], false);
        assert_eq!(
            json["realm_access"]["acme"],
            serde_json::json!(["view-users"])
        );
    }
}
