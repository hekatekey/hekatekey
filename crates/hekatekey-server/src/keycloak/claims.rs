//! Keycloak's claim shapes, added to the tokens a realm route issues.
//!
//! Keycloak adapters and libraries read these:
//!
//! | Claim | Token | Value |
//! |-------|-------|-------|
//! | `typ` | access / ID / refresh | `Bearer` / `ID` / `Refresh` (`Offline` for an `offline_access` refresh token: [`refresh_token_typ`]) |
//! | `azp` | access | the client the token was issued to, by Keycloak `clientId` (the Hekatekey id for a client without one) |
//! | `preferred_username` | access, ID, UserInfo | the member's user name in the realm (what the Admin API, SCIM and an import set), else the user's email; `service-account-{clientId}` (lowercase) for a client's own token |
//! | `clientId`, `clientHost`, `clientAddress` | access, ID | in a client's own token: its Keycloak `clientId` and the address it asked from (Keycloak's service account mappers, which call the first one `client_id` or, in older realms, `clientId`: a token has both) |
//! | `allowed-origins` | access | the client's web origins: its redirect URIs' origins and its policy's `webOrigins` (Keycloak's `web-origins` scope, `+` included); absent when none |
//! | `groups` | access | the full paths of the groups the user (or the client's service account) is a direct member of (what Keycloak's group membership mapper adds, `full.path` on); absent when none |
//! | `email`, `email_verified`, `name`, … | access, ID | the standard claims the `email` / `profile` scopes release (as in UserInfo) |
//! | `realm_access.roles` | access | the member's Hekatekey role in the organization (`owner`, `admin`, `member`, `viewer`, `super_admin`), then the realm roles they hold (directly, through a group or a parent group, and through composites), then Keycloak's default composite `default-roles-{realm}` and its members `offline_access` and `uma_authorization` |
//! | `resource_access.{clientId}.roles` | access | the client roles they hold the same way, by Keycloak `clientId`; and `account`: `manage-account`, `manage-account-links`, `view-profile` — what every Keycloak user holds on the built-in `account` client; a member manages their own account here too |
//! | `client_id` | access | the same as `azp`, except for a `clientId` in the form of one of Hekatekey's own ids ([`super::client_ids`]) |
//! | `aud` | ID, signed UserInfo, logout token, JARM response | the client, by Keycloak `clientId` |
//! | `aud` | access | the resource the token is for (the realm by default), then the client by Keycloak `clientId` (what an audience mapper adds in Keycloak), then `account` (Keycloak's audience resolve mapper: every token carries the `account` client roles) |
//! | `jti` | ID | a fresh id |
//! | `sid` | access, ID, refresh | the sign-in; in an access token Hekatekey's refresh family (an id of its own, also good for revocation), in an ID token the browser session |
//!
//! Roles come from `hekatekey_identity::keycloak_storage` (created through
//! the Admin REST API or imported). Scopes stay in `scope`, Hekatekey's own claims (`org_id`, `role`,
//! `kind`) stay too.

use std::collections::BTreeMap;

use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{service_account_username, RoleClaims};
use hekatekey_identity::oidc::claims_for;
use hekatekey_identity::token::{AccessTokenClaims, Audience, TokenSubjectKind};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::Realm;
use crate::auth::sign_in_name::fill_email;
use crate::ApiError;

/// What every Keycloak user holds on the built-in `account` client.
const ACCOUNT_ROLES: [&str; 3] = ["manage-account", "manage-account-links", "view-profile"];

/// The realm roles of a member with Hekatekey role `role` (none for a
/// client's own token: only the defaults) who also holds `held`.
pub fn realm_roles(realm: &str, role: Option<&str>, held: &[String]) -> Vec<String> {
    let mut roles: Vec<String> = role.into_iter().map(str::to_string).collect();
    for name in held.iter().cloned().chain([
        format!("default-roles-{realm}"),
        "offline_access".to_string(),
        "uma_authorization".to_string(),
    ]) {
        if !roles.contains(&name) {
            roles.push(name);
        }
    }
    roles
}

/// `resource_access`: the client roles held, and the `account` client's.
pub fn resource_access(held: &BTreeMap<String, Vec<String>>) -> Value {
    resource_access_for(held, true)
}

fn resource_access_for(held: &BTreeMap<String, Vec<String>>, include_account: bool) -> Value {
    let mut access = Map::new();
    let mut account: Vec<String> = if include_account {
        ACCOUNT_ROLES.iter().map(|r| r.to_string()).collect()
    } else {
        Vec::new()
    };
    for (client, names) in held {
        if client == "account" {
            if include_account {
                account.extend(
                    names
                        .iter()
                        .filter(|n| !account.contains(n))
                        .cloned()
                        .collect::<Vec<_>>(),
                );
            }
        } else {
            access.insert(client.clone(), json!({ "roles": names }));
        }
    }
    if !account.is_empty() {
        access.insert("account".into(), json!({ "roles": account }));
    }
    Value::Object(access)
}

/// The user name of `user_id` in the realm, else their email.
pub(crate) async fn username(realm: &Realm, user_id: Uuid) -> Result<Option<String>, Error> {
    if let Some(name) = realm.storage.scim.user_name(realm.org_id, user_id).await? {
        return Ok(Some(name));
    }
    let profile = realm.storage.oidc.user_profile(user_id).await?;
    Ok(profile.and_then(|profile| profile.email))
}

/// The standard claims of `user_id`'s profile that `scopes` release
/// (`profile`, `email`, …, as UserInfo does), and the member's user name as
/// `preferred_username`.
async fn profile_claims(
    realm: &Realm,
    user_id: Uuid,
    scopes: &[String],
) -> Result<Map<String, Value>, Error> {
    let profile = realm.storage.oidc.user_profile(user_id).await?;
    let mut profile = profile.unwrap_or_default();
    if scopes.iter().any(|scope| scope == "email") {
        fill_email(&realm.storage, realm.org_id, user_id, &mut profile).await?;
    }
    let mut claims = claims_for(&profile, scopes, None);
    claims.remove("updated_at");
    // The name the user signs in with here, never the one their profile
    // offers: applications tell users apart by it.
    claims.remove("preferred_username");
    if let Some(name) = username(realm, user_id).await? {
        claims.insert("preferred_username".into(), json!(name));
    }
    Ok(claims)
}

/// Whether a token's audience targets only the realm's default audience (not
/// a separate resource server).
fn targets_only_default_audience(aud: &Audience, default_audience: &str) -> bool {
    match aud {
        Audience::One(one) => one == default_audience,
        Audience::Many(many) => !many.is_empty() && many.iter().all(|a| a == default_audience),
    }
}

/// Add Keycloak's claims to an access token about to be signed.
pub(crate) async fn enrich_access_token(
    realm: &Realm,
    claims: &mut AccessTokenClaims,
) -> Result<(), Error> {
    let client = super::client_ids::published(&claims.client_id).await?;
    let mut extra = Map::new();
    extra.insert("typ".into(), json!("Bearer"));
    // Keycloak `TokenManager.initToken`: `azp` is the client's `clientId`.
    extra.insert("azp".into(), json!(client));
    let origins = allowed_origins(realm, &claims.client_id).await?;
    if !origins.is_empty() {
        extra.insert("allowed-origins".into(), json!(origins));
    }
    let scopes: Vec<String> = claims.scope.split(' ').map(str::to_string).collect();
    let is_delegated = claims.act.is_some() || claims.agent_id.is_some();
    let is_handoff = claims.may_act.is_some();
    let allows_account = claims.kind == TokenSubjectKind::User
        && !is_delegated
        && !is_handoff
        && targets_only_default_audience(&claims.aud, &realm.default_audience)
        && scopes.iter().any(|s| s == "openid" || s == "profile");
    match claims.kind {
        TokenSubjectKind::User => {
            if let Some(user_id) = claims.subject_uuid() {
                extra.extend(profile_claims(realm, user_id, &scopes).await?);
            }
            let held = match claims.subject_uuid() {
                Some(user_id) => realm.keycloak().role_claims(realm.org_id, user_id).await?,
                None => RoleClaims::default(),
            };
            let role = claims.role.map(|role| role.as_str());
            extra.insert(
                "realm_access".into(),
                json!({ "roles": realm_roles(&realm.name, role, &held.realm) }),
            );
            let access = resource_access_for(&held.clients, allows_account);
            if !access.as_object().is_none_or(Map::is_empty) {
                extra.insert("resource_access".into(), access);
            }
            if let Some(user_id) = claims.subject_uuid() {
                let groups = realm.keycloak().group_paths(realm.org_id, user_id).await?;
                if !groups.is_empty() {
                    extra.insert("groups".into(), json!(groups));
                }
            }
        }
        // A client's token has the roles and groups of its service account;
        // an agent's or an API key's subject is none, and holds nothing.
        _ => {
            let subject = claims.subject_uuid().unwrap_or_default();
            let store = realm.keycloak();
            let username = store
                .service_account(realm.org_id, subject)
                .await?
                .map(|account| account.username)
                .unwrap_or_else(|| service_account_username(&client));
            extra.insert("preferred_username".into(), json!(username));
            let held = store.role_claims(realm.org_id, subject).await?;
            extra.insert(
                "realm_access".into(),
                json!({ "roles": realm_roles(&realm.name, None, &held.realm) }),
            );
            let access = resource_access_for(&held.clients, false);
            if !access.as_object().is_none_or(Map::is_empty) {
                extra.insert("resource_access".into(), access);
            }
            let groups = store.group_paths(realm.org_id, subject).await?;
            if !groups.is_empty() {
                extra.insert("groups".into(), json!(groups));
            }
        }
    }
    // Keycloak clients (keycloak-connect, Spring's audience validators)
    // expect their own client id in `aud`: added after the resource the
    // token is for, which stays first. Only direct interactive user tokens
    // for the realm itself carry the `account` audience.
    let mut audiences: Vec<String> = match &claims.aud {
        Audience::One(one) => vec![one.clone()],
        Audience::Many(many) => many.clone(),
    };
    if !is_handoff && !audiences.iter().any(|a| a == &client) {
        audiences.push(client);
    }
    if allows_account && !audiences.iter().any(|a| a == "account") {
        audiences.push("account".to_string());
    }
    claims.aud = Audience::Many(audiences);
    // Never over a claim of Hekatekey's own.
    for (name, value) in extra {
        claims.extra.entry(name).or_insert(value);
    }
    Ok(())
}

/// The `typ` of a Keycloak refresh token: `Offline` when it outlives its
/// session, else `Refresh` (Keycloak `TokenUtil.TOKEN_TYPE_OFFLINE` /
/// `TOKEN_TYPE_REFRESH`).
pub fn refresh_token_typ(offline: bool) -> &'static str {
    if offline {
        OFFLINE_TYP
    } else {
        REFRESH_TYP
    }
}

pub(crate) const REFRESH_TYP: &str = "Refresh";
pub(crate) const OFFLINE_TYP: &str = "Offline";

/// The origin (`scheme://host[:port]`, lowercase) of an `http(s)` URI.
fn origin_of(uri: &str) -> Option<String> {
    let url = url::Url::parse(uri).ok()?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return None;
    }
    Some(url.origin().ascii_serialization().to_ascii_lowercase())
}

/// `allowed-origins`: client `client_id`'s redirect URIs' origins, then its
/// policy's `webOrigins`, without repeats (Keycloak
/// `AllowedWebOriginsProtocolMapper`, with `+` for the redirect URIs).
async fn allowed_origins(realm: &Realm, client_id: &str) -> Result<Vec<String>, Error> {
    let (redirects, web_origins) = realm.keycloak().client_origin_sources(client_id).await?;
    let mut origins: Vec<String> = Vec::new();
    for origin in redirects
        .iter()
        .filter_map(|uri| origin_of(uri))
        .chain(web_origins.iter().map(|o| o.to_ascii_lowercase()))
    {
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    Ok(origins)
}

/// What Keycloak's service account mappers add to a client's own token
/// (`ServiceAccountConstants`): who asked, and from where.
pub(crate) async fn service_account_claims(
    client_id: &str,
    address: Option<String>,
) -> Result<Map<String, Value>, Error> {
    let name = super::client_ids::published(client_id).await?;
    let mut claims = Map::new();
    claims.insert("clientId".into(), json!(name));
    if let Some(address) = address {
        claims.insert("clientHost".into(), json!(address));
        claims.insert("clientAddress".into(), json!(address));
    }
    Ok(claims)
}

/// Add Keycloak's claims to an ID token's `extra` claims: `typ`, and the
/// profile claims `scopes` release (Keycloak puts them in the ID token as
/// well as in UserInfo).
pub(crate) async fn enrich_id_token(
    realm: &Realm,
    user_id: Uuid,
    scopes: &[String],
    extra: &mut Map<String, Value>,
) -> Result<(), ApiError> {
    let claims = profile_claims(realm, user_id, scopes)
        .await
        .map_err(|e| crate::internal_error("loading the profile", e))?;
    extra.insert("typ".into(), json!("ID"));
    extra
        .entry("jti")
        .or_insert_with(|| json!(Uuid::new_v4().to_string()));
    for (name, value) in claims {
        if name == "preferred_username" {
            // Never another name than the access token's.
            extra.insert(name, value);
        } else {
            extra.entry(name).or_insert(value);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realm_roles_are_the_member_role_then_keycloaks_defaults() {
        assert_eq!(
            realm_roles("acme", Some("owner"), &[]),
            [
                "owner",
                "default-roles-acme",
                "offline_access",
                "uma_authorization"
            ]
        );
        assert_eq!(realm_roles("acme", None, &[]).len(), 3);
        assert_eq!(
            realm_roles("acme", Some("member"), &["reader".to_string()])[..2],
            ["member", "reader"]
        );
    }

    #[test]
    fn offline_access_refresh_tokens_are_typ_offline() {
        assert_eq!(refresh_token_typ(true), "Offline");
        assert_eq!(refresh_token_typ(false), "Refresh");
    }

    #[test]
    fn origins_are_scheme_host_and_port() {
        assert_eq!(
            origin_of("https://App.example.test:8443/cb?x=1").as_deref(),
            Some("https://app.example.test:8443")
        );
        assert_eq!(origin_of("com.example.app:/cb"), None);
    }

    #[test]
    fn resource_access_names_held_client_roles_and_the_account_client() {
        let held = BTreeMap::from([("acme-web".to_string(), vec!["web-admin".to_string()])]);
        let access = resource_access(&held);
        assert_eq!(access["acme-web"]["roles"], json!(["web-admin"]));
        assert_eq!(access["account"]["roles"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn resource_access_for_omits_account_roles_when_disabled() {
        let held = BTreeMap::from([
            ("acme-web".to_string(), vec!["web-admin".to_string()]),
            ("account".to_string(), vec!["manage-account".to_string()]),
        ]);
        let access = resource_access_for(&held, false);
        assert_eq!(access["acme-web"]["roles"], json!(["web-admin"]));
        assert!(access.get("account").is_none());
    }

    #[test]
    fn targets_only_default_audience_distinguishes_default_and_resource_tokens() {
        let default_aud = "https://api.acme.test";
        assert!(targets_only_default_audience(
            &Audience::One(default_aud.into()),
            default_aud
        ));
        assert!(!targets_only_default_audience(
            &Audience::One("https://reports.acme.test".into()),
            default_aud
        ));
        assert!(!targets_only_default_audience(
            &Audience::Many(vec!["https://reports.acme.test".into(), default_aud.into(),]),
            default_aud
        ));
    }
}
