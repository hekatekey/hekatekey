//! Two registries the provider keeps beside the clients themselves:
//!
//! - **Resources** (RFC 8707): the APIs tokens can be issued for, each by
//!   its resource indicator, registered for every organization or for one.
//!   A `resource` request parameter must name one available to the
//!   organization the token is for; it becomes the access token's `aud`.
//!   Platform operators manage every resource (`/admin/resources`); owners
//!   and admins manage their organization's
//!   (`/organizations/current/resources`).
//! - **Client policies**: what only the provider decides about a client,
//!   never the client itself — so dynamic registration can never set it.
//!   Platform operators only (`/admin/oauth-clients/{client_id}/policy`).

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::authorization::{validate_resource_indicator, ResourceServer};
use hekatekey_identity::oauth_client::{validate_redirect_uri, ApplicationType, OAuthClient};
use hekatekey_identity::role::Role;
use hekatekey_identity::session_lifetimes::ClientLifetimes;
use hekatekey_identity::storage::StoredClientPolicy;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::login_hardening::{record_action, ClientContext};
use crate::auth::token_routes::TokenSettings;
use crate::auth::{CurrentUser, HekatekeyState};
use crate::settings::EffectiveSettings;
use crate::{internal_error, ApiError, ErrorResponse};

// ── client policies ──────────────────────────────────────────────────────

/// The provider's policy for one client. See the module doc comment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientPolicy {
    /// A client the deployment operates itself: no consent screen (except
    /// under `prompt=consent`). Default false.
    #[serde(default)]
    pub first_party: bool,
    /// Default true. `false` lets a CONFIDENTIAL client make OpenID Connect
    /// requests without PKCE (OpenID Connect Core has no PKCE; the
    /// conformance suite's clients need this). A public client always
    /// needs PKCE whatever this says.
    #[serde(default = "yes")]
    pub require_pkce: bool,
    /// Default false: only members of the client's own organization may
    /// authorize it. True: members of any organization may (a platform
    /// application; they choose, or the `organization` parameter names,
    /// which one).
    #[serde(default)]
    pub all_organizations: bool,
    /// First-party clients only: people are sent here (with
    /// `?interaction=<id>`) to sign in through the client's own UI, driving
    /// the headless interaction API.
    #[serde(default)]
    pub headless_login_uri: Option<String>,
    /// Origins allowed to call the headless API from a browser (CORS).
    #[serde(default)]
    pub headless_origins: Vec<String>,
    /// Hold this client to a FAPI 2.0 profile (`fapi2-security` or
    /// `fapi2-message-signing`) whatever its organization's; `null`
    /// follows the organization. It can only make the client stricter.
    #[serde(default)]
    pub fapi_profile: Option<crate::fapi::FapiProfile>,
    /// Origins allowed to call the token, PAR, UserInfo, introspection and
    /// revocation endpoints from a browser (CORS), besides the origins of
    /// the client's redirect URIs.
    #[serde(default)]
    pub web_origins: Vec<String>,
    /// Token and session lifetimes of the client's own, in seconds:
    /// `accessTokenSeconds` (60 to the deployment's), `sessionIdleSeconds`,
    /// `sessionMaxSeconds`, `offlineSessionIdleSeconds` and
    /// `offlineSessionMaxSeconds`. What is absent follows the organization.
    #[serde(default)]
    #[schema(value_type = Object)]
    pub lifetimes: ClientLifetimes,
}

fn yes() -> bool {
    true
}

impl Default for ClientPolicy {
    fn default() -> Self {
        ClientPolicy::from(StoredClientPolicy::default())
    }
}

impl From<StoredClientPolicy> for ClientPolicy {
    fn from(stored: StoredClientPolicy) -> Self {
        ClientPolicy {
            first_party: stored.first_party,
            require_pkce: stored.require_pkce,
            all_organizations: stored.all_organizations,
            headless_login_uri: stored.headless_login_uri,
            headless_origins: stored.headless_origins,
            fapi_profile: stored
                .fapi_profile
                .and_then(|raw| serde_json::from_value(serde_json::Value::String(raw)).ok()),
            web_origins: stored.web_origins,
            lifetimes: stored.lifetimes,
        }
    }
}

impl ClientPolicy {
    pub(crate) fn stored(&self) -> StoredClientPolicy {
        StoredClientPolicy {
            first_party: self.first_party,
            require_pkce: self.require_pkce,
            all_organizations: self.all_organizations,
            headless_login_uri: self.headless_login_uri.clone(),
            headless_origins: self.headless_origins.clone(),
            fapi_profile: self
                .fapi_profile
                .map(|profile| profile.as_str().to_string()),
            web_origins: self.web_origins.clone(),
            lifetimes: self.lifetimes.clone(),
        }
    }

    /// Every problem with this policy, and with the lifetimes it changes
    /// from `before`, for a client of an organization with `tokens`.
    pub fn problems(&self, before: &ClientLifetimes, tokens: &TokenSettings) -> Vec<String> {
        let mut problems: Vec<String> = self
            .lifetimes
            .problems(before, tokens.longest_access_token_ttl, &tokens.sessions)
            .into_iter()
            .map(|problem| format!("lifetimes.{problem}"))
            .collect();
        if let Some(uri) = &self.headless_login_uri {
            if !self.first_party {
                problems.push(
                    "headlessLoginUri: only first-party clients may render their own sign-in"
                        .to_string(),
                );
            }
            let web = validate_redirect_uri(uri, ApplicationType::Web).is_ok()
                && (uri.starts_with("https://") || uri.starts_with("http://"));
            if !web {
                problems.push(
                    "headlessLoginUri: an https URL (http only on loopback), no fragment"
                        .to_string(),
                );
            }
        }
        for origin in &self.headless_origins {
            if !is_origin(origin) {
                problems.push(format!(
                    "headlessOrigins: `{origin}` is not an origin (scheme://host[:port], https unless loopback)"
                ));
            }
        }
        for origin in &self.web_origins {
            if !is_origin(origin) {
                problems.push(format!(
                    "webOrigins: `{origin}` is not an origin (scheme://host[:port], https unless loopback)"
                ));
            }
        }
        problems
    }
}

pub(crate) fn is_origin(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|url| {
        let loopback = url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        (url.scheme() == "https" || (url.scheme() == "http" && loopback))
            && url.host_str().is_some()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && !raw.ends_with('/')
    })
}

/// The policy in force for `client`.
pub(crate) async fn client_policy(
    state: &HekatekeyState,
    client: &OAuthClient,
) -> Result<ClientPolicy, ApiError> {
    state
        .provider
        .oidc
        .client_policy(&client.client_id)
        .await
        .map(ClientPolicy::from)
        .map_err(|e| internal_error("loading the client policy", e))
}

async fn existing_client(state: &HekatekeyState, client_id: &str) -> Result<OAuthClient, ApiError> {
    crate::clients::lookup_client_even_disabled(state, client_id)
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "no such client"))
}

/// A client's provider policy.
#[utoipa::path(get, path = "/admin/oauth-clients/{client_id}/policy", tag = "oauth",
    params(("client_id" = String, Path, description = "The client id")),
    responses((status = 200, description = "The policy (defaults when none was set)", body = ClientPolicy),
              (status = 403, description = "Not a platform operator", body = ErrorResponse),
              (status = 404, description = "No such client", body = ErrorResponse)))]
pub async fn get_client_policy(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(client_id): Path<String>,
) -> Result<Json<ClientPolicy>, ApiError> {
    crate::auth::settings_routes::require_operator(&state, &user).await?;
    let client = existing_client(&state, &client_id).await?;
    Ok(Json(shown_policy(&state, &client).await?))
}

/// The settings for a client of `org_id`, or the deployment's for a client
/// of none.
pub(crate) async fn settings_of(
    state: &HekatekeyState,
    org_id: Option<Uuid>,
) -> Result<Arc<EffectiveSettings>, ApiError> {
    match org_id {
        Some(org_id) => state.org_settings(org_id).await,
        None => state.global_settings().await,
    }
}

/// The policy as it is in force: one stored when the deployment's access
/// tokens lasted longer is capped by it.
async fn shown_policy(
    state: &HekatekeyState,
    client: &OAuthClient,
) -> Result<ClientPolicy, ApiError> {
    let mut policy = client_policy(state, client).await?;
    let longest = settings_of(state, client.org_id)
        .await?
        .tokens
        .longest_access_token_ttl;
    policy.lifetimes = policy.lifetimes.in_force(longest);
    Ok(policy)
}

/// Replace a client's provider policy (platform operators only).
#[utoipa::path(put, path = "/admin/oauth-clients/{client_id}/policy", tag = "oauth", request_body = ClientPolicy,
    params(("client_id" = String, Path, description = "The client id")),
    responses((status = 200, description = "Stored", body = ClientPolicy),
              (status = 400, description = "Invalid policy", body = ErrorResponse),
              (status = 403, description = "Not a platform operator", body = ErrorResponse),
              (status = 404, description = "No such client", body = ErrorResponse)))]
pub async fn put_client_policy(
    State(state): State<HekatekeyState>,
    context: ClientContext,
    user: CurrentUser,
    Path(client_id): Path<String>,
    Json(policy): Json<ClientPolicy>,
) -> Result<Json<ClientPolicy>, ApiError> {
    crate::auth::settings_routes::require_operator(&state, &user).await?;
    let client = existing_client(&state, &client_id).await?;
    let before = client_policy(&state, &client).await?;
    let settings = settings_of(&state, client.org_id).await?;
    let problems = policy.problems(&before.lifetimes, &settings.tokens);
    if !problems.is_empty() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, problems.join("; ")));
    }
    state
        .provider
        .oidc
        .set_client_policy(&client.client_id, &policy.stored(), Some(user.user_id))
        .await
        .map_err(|e| internal_error("storing the client policy", e))?;
    record_action(
        &state,
        &context,
        &user,
        AuditEventType::ClientPolicyUpdated,
        client.org_id,
        None,
        serde_json::json!({ "clientId": client.client_id }),
    )
    .await;
    Ok(Json(shown_policy(&state, &client).await?))
}

/// What deleting a client ends: its refresh families (and with them every
/// access token of theirs, RFC 7592 §2.3) and its provider policy.
pub async fn forget_client(state: &HekatekeyState, client_id: &str) {
    match state
        .tokens
        .refresh_store()
        .revoke_families_for_client(client_id)
        .await
    {
        Ok(revoked) if revoked > 0 => {
            tracing::info!(%client_id, revoked, "deleted client's token families revoked")
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!(error = %e, %client_id, "could not revoke a deleted client's tokens")
        }
    }
    if let Err(e) = state.provider.oidc.delete_client_policy(client_id).await {
        tracing::warn!(error = %e, %client_id, "could not delete a deleted client's policy");
    }
}

// ── resources (RFC 8707) ─────────────────────────────────────────────────

/// Whether `resource` is registered for tokens of `org_id`: globally or
/// for that organization.
pub(crate) async fn is_registered(
    state: &HekatekeyState,
    resource: &str,
    org_id: Uuid,
) -> Result<bool, ApiError> {
    Ok(state
        .provider
        .authorization
        .find_resource(resource, Some(org_id))
        .await
        .map_err(|e| internal_error("resource lookup", e))?
        .is_some())
}

/// Every resource indicator tokens of `org_id` may carry as `aud` besides
/// the default audience: the global registrations and, with an
/// organization, its own.
pub(crate) async fn registered_resources(
    state: &HekatekeyState,
    org_id: Option<Uuid>,
) -> Result<Vec<String>, ApiError> {
    let store = &state.provider.authorization;
    let mut out: Vec<String> = store
        .list_resources(None)
        .await
        .map_err(|e| internal_error("listing resources", e))?
        .into_iter()
        .map(|r| r.resource)
        .collect();
    if let Some(org) = org_id {
        for resource in store
            .list_resources(Some(org))
            .await
            .map_err(|e| internal_error("listing resources", e))?
        {
            if !out.contains(&resource.resource) {
                out.push(resource.resource);
            }
        }
    }
    Ok(out)
}

fn platform(e: Error) -> ApiError {
    match e.status_code() {
        400 => ApiError::new(StatusCode::BAD_REQUEST, e.to_string()),
        404 => ApiError::new(StatusCode::NOT_FOUND, e.to_string()),
        _ => internal_error("resource registry", e),
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceRequest {
    /// The resource indicator (an absolute URI without a fragment), e.g.
    /// `https://api.example.com`. Becomes the `aud` of tokens for it.
    pub resource: String,
    pub name: String,
    /// Operators: register it for one organization; omit for every
    /// organization.
    pub organization_id: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResourceView {
    pub resource: String,
    pub name: String,
    pub organization_id: Option<Uuid>,
    pub created_at: chrono::DateTime<Utc>,
}

fn resource_view(resource: ResourceServer) -> ResourceView {
    ResourceView {
        resource: resource.resource,
        name: resource.name,
        organization_id: resource.org_id,
        created_at: resource.created_at,
    }
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct ResourceQuery {
    /// Operators: this organization's resources; omit for the global ones.
    pub organization_id: Option<Uuid>,
    /// For deletion: the resource indicator.
    pub resource: Option<String>,
}

fn require_manager(user: &CurrentUser) -> Result<(), ApiError> {
    if matches!(user.role, Role::Owner | Role::Admin | Role::SuperAdmin) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only owners and admins manage this organization's resources",
        ))
    }
}

async fn create_resource(
    state: &HekatekeyState,
    client: &ClientContext,
    user: &CurrentUser,
    org: Option<Uuid>,
    request: ResourceRequest,
) -> Result<ResourceView, ApiError> {
    validate_resource_indicator(&request.resource)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("resource: {e}")))?;
    if !hekatekey_resource::metadata::is_valid_resource(&request.resource)
        || request.resource.len() > 512
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "resource: an absolute https URL without a fragment (http only on a loopback host), at most 512 characters",
        ));
    }
    let name = request.name.trim();
    if name.is_empty() || name.chars().count() > 120 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "name: 1 to 120 characters",
        ));
    }
    let created = state
        .provider
        .authorization
        .create_resource(&ResourceServer {
            resource: request.resource,
            org_id: org,
            name: name.to_string(),
            created_at: Utc::now(),
        })
        .await
        .map_err(platform)?;
    record_action(
        state,
        client,
        user,
        AuditEventType::ResourceCreated,
        org,
        None,
        serde_json::json!({ "resource": created.resource }),
    )
    .await;
    Ok(resource_view(created))
}

/// Register an API (RFC 8707 resource) globally or for one organization.
#[utoipa::path(post, path = "/admin/resources", tag = "oauth", request_body = ResourceRequest,
    responses((status = 201, description = "Registered", body = ResourceView),
              (status = 400, description = "Invalid or already registered", body = ErrorResponse)))]
pub async fn admin_create_resource(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(request): Json<ResourceRequest>,
) -> Result<(StatusCode, Json<ResourceView>), ApiError> {
    crate::auth::settings_routes::require_operator(&state, &user).await?;
    let org = request.organization_id;
    if let Some(org) = org {
        crate::auth::routes::require_organization(&state, org).await?;
    }
    Ok((
        StatusCode::CREATED,
        Json(create_resource(&state, &client, &user, org, request).await?),
    ))
}

/// Register an API (RFC 8707 resource) for the current organization.
#[utoipa::path(post, path = "/organizations/current/resources", tag = "oauth", request_body = ResourceRequest,
    responses((status = 201, description = "Registered", body = ResourceView),
              (status = 400, description = "Invalid or already registered", body = ErrorResponse)))]
pub async fn org_create_resource(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(request): Json<ResourceRequest>,
) -> Result<(StatusCode, Json<ResourceView>), ApiError> {
    require_manager(&user)?;
    Ok((
        StatusCode::CREATED,
        Json(create_resource(&state, &client, &user, Some(user.org_id), request).await?),
    ))
}

/// The global resources, or one organization's.
#[utoipa::path(get, path = "/admin/resources", tag = "oauth", params(ResourceQuery),
    responses((status = 200, description = "Resources", body = [ResourceView])))]
pub async fn admin_list_resources(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Query(query): Query<ResourceQuery>,
) -> Result<Json<Vec<ResourceView>>, ApiError> {
    crate::auth::settings_routes::require_operator(&state, &user).await?;
    let list = state
        .provider
        .authorization
        .list_resources(query.organization_id)
        .await
        .map_err(platform)?;
    Ok(Json(list.into_iter().map(resource_view).collect()))
}

/// The current organization's resources.
#[utoipa::path(get, path = "/organizations/current/resources", tag = "oauth",
    responses((status = 200, description = "Resources", body = [ResourceView])))]
pub async fn org_list_resources(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<ResourceView>>, ApiError> {
    require_manager(&user)?;
    let list = state
        .provider
        .authorization
        .list_resources(Some(user.org_id))
        .await
        .map_err(platform)?;
    Ok(Json(list.into_iter().map(resource_view).collect()))
}

/// Unregister a resource (`?resource=...[&organizationId=...]`).
#[utoipa::path(delete, path = "/admin/resources", tag = "oauth", params(ResourceQuery),
    responses((status = 204, description = "Deleted"), (status = 404, description = "Not registered", body = ErrorResponse)))]
pub async fn admin_delete_resource(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Query(query): Query<ResourceQuery>,
) -> Result<StatusCode, ApiError> {
    crate::auth::settings_routes::require_operator(&state, &user).await?;
    let resource = query
        .resource
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "resource is required"))?;
    state
        .provider
        .authorization
        .delete_resource(&resource, query.organization_id)
        .await
        .map_err(platform)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::ResourceDeleted,
        query.organization_id,
        None,
        serde_json::json!({ "resource": resource }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Unregister one of the current organization's resources.
#[utoipa::path(delete, path = "/organizations/current/resources", tag = "oauth", params(ResourceQuery),
    responses((status = 204, description = "Deleted"), (status = 404, description = "Not registered", body = ErrorResponse)))]
pub async fn org_delete_resource(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Query(query): Query<ResourceQuery>,
) -> Result<StatusCode, ApiError> {
    require_manager(&user)?;
    let resource = query
        .resource
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "resource is required"))?;
    state
        .provider
        .authorization
        .delete_resource(&resource, Some(user.org_id))
        .await
        .map_err(platform)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::ResourceDeleted,
        Some(user.org_id),
        None,
        serde_json::json!({ "resource": resource }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ── organization slugs ───────────────────────────────────────────────────

/// An organization's slug: the short name the `organization` authorization
/// parameter may use instead of the id.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlugDocument {
    /// 2 to 63 characters of `a-z`, `0-9` and `-`, not starting or ending
    /// with `-`. `null` removes the slug.
    pub slug: Option<String>,
}

/// Whether `slug` is an acceptable organization slug.
pub fn is_valid_slug(slug: &str) -> bool {
    (2..=63).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
        && Uuid::parse_str(slug).is_err()
}

/// Set or clear the current organization's slug.
#[utoipa::path(put, path = "/organizations/current/slug", tag = "oauth", request_body = SlugDocument,
    responses((status = 200, description = "Stored", body = SlugDocument),
              (status = 400, description = "Invalid or taken", body = ErrorResponse)))]
pub async fn put_organization_slug(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Json(document): Json<SlugDocument>,
) -> Result<Json<SlugDocument>, ApiError> {
    if !matches!(user.role, Role::Owner | Role::SuperAdmin) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only owners set the organization's slug",
        ));
    }
    crate::auth::federated::require_direct_sign_in(&state, &user).await?;
    let slug = document.slug.map(|slug| slug.trim().to_ascii_lowercase());
    if slug.as_deref().is_some_and(|slug| !is_valid_slug(slug)) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "slug: 2 to 63 characters of a-z, 0-9 and -, not at either end",
        ));
    }
    state
        .provider
        .oidc
        .set_organization_slug(user.org_id, slug.as_deref())
        .await
        .map_err(platform)?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::OrganizationUpdated,
        Some(user.org_id),
        None,
        serde_json::json!({ "changes": ["slug"] }),
    )
    .await;
    Ok(Json(SlugDocument { slug }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_short_lowercase_names_never_ids() {
        assert!(is_valid_slug("acme"));
        assert!(is_valid_slug("acme-2"));
        for bad in [
            "a",
            "-acme",
            "acme-",
            "Acme",
            "acme_co",
            "0190f1e2-7a2b-7c3d-8e4f-5a6b7c8d9e0f",
        ] {
            assert!(!is_valid_slug(bad), "{bad}");
        }
    }

    #[test]
    fn policies_default_to_the_strict_choice_and_are_validated() {
        let policy = ClientPolicy::default();
        assert!(!policy.first_party && policy.require_pkce && !policy.all_organizations);
        let parsed: ClientPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, policy);
        let bad = ClientPolicy {
            headless_login_uri: Some("ftp://x".into()),
            headless_origins: vec!["https://app.example/".into(), "http://evil.example".into()],
            ..ClientPolicy::default()
        };
        let problems = bad
            .problems(&ClientLifetimes::default(), &TokenSettings::default())
            .join("; ");
        assert!(problems.contains("only first-party"));
        assert!(problems.contains("https URL"));
        assert!(problems.contains("https://app.example/"));
        assert!(problems.contains("http://evil.example"));
        let good = ClientPolicy {
            first_party: true,
            headless_login_uri: Some("https://app.example/login".into()),
            headless_origins: vec!["https://app.example".into(), "http://localhost:3000".into()],
            ..ClientPolicy::default()
        };
        assert!(good
            .problems(&ClientLifetimes::default(), &TokenSettings::default())
            .is_empty());
    }
}
