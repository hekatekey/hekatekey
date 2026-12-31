//! `…/clients/{id}/evaluate-scopes`: what a client's scopes and mappers
//! would put in a token, before anyone signs in
//! (`ClientScopeEvaluateResource.java`). The example tokens are claims, not
//! tokens: nothing is signed and no session is opened.

use axum::extract::{Path, Query, State};
use axum::Json;
use chrono::Utc;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::oauth_client::OAuthClient;
use hekatekey_identity::oidc::{IdTokenClaims, IdTokenGrant, ACR_ONE_FACTOR};
use hekatekey_identity::protocol_mapper::SignIn;
use hekatekey_identity::role::Role;
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_identity::token::{AccessTokenClaims, Audience};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::{any_client_by_uuid, client_by_uuid, org_clients, ClientIds};
use super::roles::{brief, container_roles, membership_role, render, AnyRole, Container};
use super::service_accounts::{account, Account};
use super::{Admin, KcError, KcResult, Realm};
use crate::auth::token_routes::TokenConfig;
use crate::keycloak::claims::{
    self, enrich_access_token, enrich_id_token, extend_userinfo, RealmContext, Scopes, Source,
};
use crate::keycloak::client_ids;
use crate::oauth::code_grant::id_token_algorithm;
use crate::HekatekeyState;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Evaluated {
    #[serde(default)]
    scope: String,
    user_id: Option<String>,
    #[serde(default)]
    audience: String,
}

/// The realm as its token endpoint knows it.
async fn token_realm(
    state: &HekatekeyState,
    realm: &Realm,
) -> KcResult<(crate::keycloak::Realm, TokenConfig)> {
    let tokens = crate::keycloak::oidc::realm_named(state, &realm.name).await?;
    let (realm, _) = tokens.ok_or_else(|| {
        KcError::not_found("access tokens are not configured: set the issuer setting")
    })?;
    let org_id = realm.org_id;
    let config = crate::keycloak::scoped(
        realm.clone(),
        crate::auth::token_routes::token_config(state, Some(org_id)),
    )
    .await?
    .ok_or_else(|| {
        KcError::not_found("access tokens are not configured: set the issuer setting")
    })?;
    Ok((realm, config))
}

/// The scopes `asked` names that `client` may ask for, and its default
/// ones. Unlike a real request, an unknown name is left out.
fn requested(
    configuration: &hekatekey_identity::keycloak_storage::TokenConfiguration,
    client: &OAuthClient,
    asked: &str,
) -> Vec<String> {
    let known: Vec<String> = asked
        .split_whitespace()
        .filter(|name| {
            *name == "openid"
                || client
                    .metadata
                    .scope
                    .as_deref()
                    .is_some_and(|own| own.split(' ').any(|own| own == *name))
                || configuration
                    .scopes
                    .iter()
                    .any(|s| s.name == **name && !s.api)
        })
        .map(str::to_string)
        .collect();
    configuration.with_defaults(&known)
}

pub(super) async fn protocol_mappers(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(query): Query<Evaluated>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let client = client_by_uuid(&state, &realm, &id).await?;
    let (tokens, _) = token_realm(&state, &realm).await?;
    let configuration = claims::configuration(&tokens, &client.client_id).await?;
    let asked: Vec<String> = query.scope.split_whitespace().map(str::to_string).collect();
    let mut shown = Vec::new();
    let mut show = |mappers: &[hekatekey_identity::protocol_mapper::ProtocolMapper],
                    container: Value| {
        for mapper in mappers {
            let mut one = container.clone();
            one["mapperId"] = json!(mapper.id);
            one["mapperName"] = json!(mapper.name);
            one["protocolMapper"] = json!(mapper.protocol_mapper);
            shown.push(one);
        }
    };
    for scope in configuration.asked(&asked) {
        show(
            &scope.mappers,
            json!({ "containerId": scope.scope_id, "containerName": scope.name,
                    "containerType": "client-scope" }),
        );
    }
    show(
        &configuration.mappers,
        json!({ "containerId": client_uuid(&client.client_id), "containerName": "",
                "containerType": "client" }),
    );
    Ok(Json(Value::Array(shown)))
}

/// The roles of a container (the realm, by name, or a client) the client
/// may have in its tokens, or those it may not.
async fn scope_mappings(
    state: HekatekeyState,
    admin: Admin,
    (realm, id, container): (String, String, String),
    query: Evaluated,
    granted: bool,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let client = client_by_uuid(&state, &realm, &id).await?;
    let (container, container_name) = if container == realm.name {
        (Container::Realm, None)
    } else {
        let owner = any_client_by_uuid(&state, &realm, &container)
            .await
            .map_err(|_| KcError::not_found("Role Container not found"))?;
        let ids = ClientIds::load(&state, &realm).await?;
        let name = ids.of(&owner.client_id).to_string();
        (Container::Client(Box::new(owner)), Some(name))
    };
    let (tokens, _) = token_realm(&state, &realm).await?;
    let configuration = claims::configuration(&tokens, &client.client_id).await?;
    let asked: Vec<String> = query.scope.split_whitespace().map(str::to_string).collect();
    let in_scope = |role: &AnyRole| {
        !configuration.restricted
            || configuration
                .roles
                .iter()
                .chain(configuration.asked(&asked).flat_map(|scope| &scope.roles))
                .any(|own| own.name == role.name() && own.client == container_name)
    };
    let mut roles = container_roles(&state, &realm, &container).await?;
    roles.retain(|role| in_scope(role) == granted);
    let shown = render(&state, &realm, &roles).await?;
    Ok(Json(shown.into_iter().map(brief).collect()))
}

pub(super) async fn granted(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String, String)>,
    Query(query): Query<Evaluated>,
) -> KcResult<Json<Value>> {
    scope_mappings(state, admin, path, query, true).await
}

pub(super) async fn not_granted(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String, String)>,
    Query(query): Query<Evaluated>,
) -> KcResult<Json<Value>> {
    scope_mappings(state, admin, path, query, false).await
}

/// An access token's claims for a user, and what they were made from.
struct Example {
    realm: crate::keycloak::Realm,
    source: std::sync::Arc<Source>,
    requested: Vec<String>,
    role: Option<Role>,
    claims: AccessTokenClaims,
    id_token_alg: SigningAlgorithm,
}

impl Example {
    async fn new(
        state: &HekatekeyState,
        admin: &Admin,
        (realm, id): (String, String),
        query: &Evaluated,
    ) -> KcResult<Self> {
        let realm = admin.realm(state, &realm).await?;
        let client = client_by_uuid(state, &realm, &id).await?;
        let user_id = query
            .user_id
            .as_deref()
            .ok_or_else(|| KcError::not_found("No userId provided"))?;
        if !admin.sees_users() {
            return Err(KcError::new(
                axum::http::StatusCode::FORBIDDEN,
                "You have no access to this user",
            ));
        }
        let user = account(state, realm.org_id, user_id)
            .await
            .map_err(|_| KcError::not_found("No user found"))?;
        let (tokens, config) = token_realm(state, &realm).await?;
        let user_id = user.user_id();
        let source = Source::load(&tokens, &client.client_id, Some(user_id)).await?;
        let requested = requested(source.configuration(), &client, &query.scope);
        let role = match &user {
            Account::Member(_) => Some(membership_role(state, &realm, user_id).await?),
            Account::Service(_) => None,
        };
        let mut grant = match role {
            Some(role) => config.user_grant(
                user_id,
                realm.org_id,
                ScopeSet::default(),
                role,
                Uuid::new_v4(),
                Utc::now() + config.access_token_ttl(),
            ),
            None => config.client_grant(user_id, realm.org_id, ScopeSet::default()),
        };
        grant.client_id = client.client_id.clone();
        let now = Utc::now();
        let mut claims = AccessTokenClaims::new(grant, now);
        if role.is_some() {
            claims.auth_time = Some(now.timestamp());
            claims.acr = Some(ACR_ONE_FACTOR.to_string());
        }
        let source = std::sync::Arc::new(source);
        let context = RealmContext {
            source: Some(source.clone()),
            requested: Some(requested.clone()),
            ..RealmContext::default()
        };
        let access_alg = crate::fapi::access_token_algorithm(
            client.metadata.access_token_signed_response_alg.as_deref(),
            config.access_token_alg(),
            config.settings.pqc_only,
        );
        enrich_access_token(&tokens, &mut claims, access_alg, context).await?;
        let id_token_alg = id_token_algorithm(
            crate::fapi::profile_for(state, &client)
                .await
                .map_err(|e| KcError::internal("the client's profile", e.message()))?,
            &client,
            &config,
        );
        let mut example = Self {
            realm: tokens,
            source,
            requested,
            role,
            claims,
            id_token_alg,
        };
        example.narrow(state, &realm, &query.audience).await?;
        Ok(example)
    }

    /// Keep only the audiences asked for, which must all be there
    /// (`TokenManager.restrictRequestedAudience`). The names of no client
    /// are not looked at.
    async fn narrow(
        &mut self,
        state: &HekatekeyState,
        realm: &Realm,
        audience: &str,
    ) -> KcResult<()> {
        if audience.trim().is_empty() {
            return Ok(());
        }
        let clients = org_clients(state, realm).await?;
        let ids = ClientIds::load(state, realm).await?;
        let wanted: Vec<String> = audience
            .split_whitespace()
            .filter(|name| clients.iter().any(|c| ids.of(&c.client_id) == *name))
            .map(str::to_string)
            .collect();
        if wanted.is_empty() {
            return Ok(());
        }
        let missing: Vec<&str> = wanted
            .iter()
            .filter(|name| !self.claims.aud.contains(name))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return Err(KcError::not_found(format!(
                "Requested audience not available: {}",
                missing.join(", ")
            )));
        }
        if let Some(Value::Object(access)) = self.claims.extra.get_mut("resource_access") {
            access.retain(|client, _| wanted.contains(client));
        }
        self.claims.aud = Audience::Many(wanted);
        Ok(())
    }

    fn sign_in(&self) -> SignIn {
        SignIn {
            auth_time: self.role.map(|_| self.claims.iat),
            acr: self.role.map(|_| ACR_ONE_FACTOR.to_string()),
            ..SignIn::default()
        }
    }
}

pub(super) async fn access_token(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String)>,
    Query(query): Query<Evaluated>,
) -> KcResult<Json<Value>> {
    let example = Example::new(&state, &admin, path, &query).await?;
    let mut claims = example.claims;
    // A signed token names the client by its Keycloak id.
    let named = client_ids::claim(&claims.client_id);
    claims.client_id = crate::keycloak::scoped(example.realm, named).await?;
    Ok(Json(json!(claims)))
}

pub(super) async fn id_token(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String)>,
    Query(query): Query<Evaluated>,
) -> KcResult<Json<Value>> {
    let example = Example::new(&state, &admin, path, &query).await?;
    let now = Utc::now();
    let mut extra = Map::new();
    extra.insert("org_id".into(), json!(example.realm.org_id));
    let mut claims = IdTokenClaims::new(
        IdTokenGrant {
            issuer: example.claims.iss.clone(),
            subject: example.claims.sub.clone(),
            client_id: example.source.configuration().client_id.clone(),
            auth_time: now,
            nonce: None,
            acr: example.sign_in().acr,
            amr: Vec::new(),
            sid: Some(Uuid::new_v4().to_string()),
            access_token: None,
            code: None,
            alg: example.id_token_alg,
            ttl: chrono::Duration::seconds((example.claims.exp - now.timestamp()).max(1)),
            extra,
        },
        now,
    );
    claims.exp = example.claims.exp;
    enrich_id_token(
        &example.realm,
        (
            &example.source,
            Scopes {
                requested: &example.requested,
                granted: example.role.map(|_| example.requested.as_slice()),
                issued: None,
            },
        ),
        example.role,
        example.sign_in(),
        &|_| false,
        &mut claims,
        example.id_token_alg,
    )
    .await?;
    Ok(Json(json!(claims)))
}

pub(super) async fn userinfo(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String)>,
    Query(query): Query<Evaluated>,
) -> KcResult<Json<Value>> {
    let example = Example::new(&state, &admin, path, &query).await?;
    let mut body = Map::new();
    let sign_in = example.sign_in();
    extend_userinfo(
        &example.realm,
        &example.claims,
        example.source.local_user_id(),
        sign_in,
        &mut body,
    )
    .await?;
    body.entry("sub").or_insert(json!(example.claims.sub));
    Ok(Json(Value::Object(body)))
}
