//! A sign-in a SAML Service Provider asked for: the request, kept in an
//! interaction (see [`crate::oauth::interaction`]) while the user signs in on
//! the hosted pages, and the signed response that ends it at the Service
//! Provider's assertion consumer service.
//!
//! The interaction's client is the Service Provider ([`client`]): it belongs
//! to one organization, so only that organization's active members get an
//! assertion, and it never asks for consent (an administrator of the
//! organization registered it).

use std::collections::BTreeSet;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::oauth_client::{ClientMetadata, ClientSource, OAuthClient};
use hekatekey_identity::oidc::ACR_TWO_FACTOR;
use hekatekey_identity::org_store::User;
use hekatekey_identity::saml::authn_context::AuthnContext;
use hekatekey_identity::saml::idp::{
    build_signed_saml_response, build_signed_status_response, post_binding_csp,
    render_post_binding_html, SamlAttribute, SamlResponseBuildParams,
};
use hekatekey_identity::saml::logout::REPLAY_WINDOW;
use hekatekey_identity::saml::models::{AssertionAttributes, SamlServiceProvider};
use hekatekey_identity::saml::store::NewSamlParticipant;
use hekatekey_identity::saml::{
    name_id, ATTRNAME_FORMAT_BASIC, NAMEID_FORMAT_EMAIL, NAMEID_FORMAT_PERSISTENT,
    NAMEID_FORMAT_TRANSIENT, STATUS_INVALID_NAME_ID_POLICY, STATUS_NO_AUTHN_CONTEXT,
    STATUS_NO_PASSIVE, STATUS_REQUEST_DENIED,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::audit_saml;
use super::sp_routes::random_nonce;
use crate::auth::login_hardening::ClientContext;
use crate::auth::sign_in_name;
use crate::oauth::authorize::{
    self, AuthorizationRequest, Flow, Prompt, Rejection, RequestedOrganization, ResponseMode,
};
use crate::oauth::interaction::sha256_hex;
use crate::oauth::{interaction, no_store, see_other};
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError};

const ASSERTION_TTL_MINUTES: i64 = 5;

/// What the response needs from a validated `AuthnRequest`, or from an
/// IdP-initiated sign-in URL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlSignIn {
    pub org_id: Uuid,
    /// The identity provider the request was sent to.
    pub idp_entity_id: String,
    pub sp_id: Uuid,
    pub sp_entity_id: String,
    /// The registered assertion consumer service the response goes to.
    pub acs_url: String,
    /// The certificate registered then, which the request was checked against.
    pub sp_x509_cert_pem: Option<String>,
    /// `None` for a sign-in the Service Provider did not ask for.
    pub request_id: Option<String>,
    pub name_id_format: String,
    pub relay_state: Option<String>,
    /// `ForceAuthn`: an earlier sign-in does not count.
    pub force_authn: bool,
    /// `IsPassive`: never show a page.
    pub is_passive: bool,
    /// How the user has to sign in (`RequestedAuthnContext`).
    pub authn_context: AuthnContext,
}

/// How the request reached the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Arrival {
    /// A top-level `GET`: the browser sent its cookies.
    Redirect,
    /// A form another site submitted: `SameSite=Lax` cookies are missing.
    Post,
}

/// Who signed in, and how.
pub(crate) struct Subject<'a> {
    pub user_id: Uuid,
    pub auth_time: DateTime<Utc>,
    pub amr: &'a [String],
    pub session_id: Uuid,
}

/// Keep the request and take the browser through whatever the user still
/// has to do, which may be nothing.
pub(super) async fn begin(
    state: &HekatekeyState,
    headers: &HeaderMap,
    ctx: &ClientContext,
    sign_in: SamlSignIn,
    arrival: Arrival,
    idp_hint: Option<String>,
) -> Result<Response, ApiError> {
    if state.is_sealed() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this server is sealed: unseal it before signing SAML assertions",
        ));
    }
    let settings = state.org_settings(sign_in.org_id).await?;
    let (secret, cookie) = interaction::browser_binding(headers, settings.auth.secure_cookies);
    let created = interaction::create(
        state,
        &secret,
        AuthorizationRequest {
            idp_hint,
            ..authorization_request(sign_in)
        },
        settings.oauth.interaction_ttl,
    )
    .await?;
    let response = match arrival {
        Arrival::Redirect => authorize::run_interaction(state, headers, ctx, created).await,
        // Resumed by a navigation, which carries the session cookie.
        Arrival::Post => {
            let base = crate::ui::render::base_path(state).await;
            see_other(&format!(
                "{base}/oauth/authorize/resume?interaction={}",
                created.id
            ))
        }
    };
    let mut response = interaction::with_cookies(response, cookie.into_iter().collect());
    no_store(&mut response);
    Ok(response)
}

/// Service Providers are clients of their own kind: this names no OAuth
/// client, so no OAuth client's policy ever applies to one.
pub(crate) fn client_id(sp_id: Uuid) -> String {
    format!("saml:{sp_id}")
}

fn authorization_request(sign_in: SamlSignIn) -> AuthorizationRequest {
    // Two factors are asked for the way an application makes them essential.
    let claims = sign_in.authn_context.two_factors().then(
        || json!({ "id_token": { "acr": { "essential": true, "values": [ACR_TWO_FACTOR] } } }),
    );
    AuthorizationRequest {
        client_id: client_id(sign_in.sp_id),
        redirect_uri: None,
        effective_redirect_uri: sign_in.acs_url.clone(),
        response_mode: ResponseMode::FormPost,
        state: None,
        scopes: Vec::new(),
        openid: false,
        nonce: None,
        code_challenge: None,
        code_challenge_method: None,
        prompt: Prompt {
            none: sign_in.is_passive,
            login: sign_in.force_authn,
            ..Prompt::default()
        },
        max_age: None,
        id_token_hint_sub: None,
        login_hint: None,
        ui_locales: Vec::new(),
        claims_locales: Vec::new(),
        acr_values: Vec::new(),
        display: None,
        claims,
        resources: Vec::new(),
        organization: Some(RequestedOrganization {
            raw: sign_in.org_id.to_string(),
            org_id: Some(sign_in.org_id),
        }),
        dpop_jkt: None,
        authorization_details: None,
        device: None,
        approval: None,
        saml: Some(sign_in),
        pushed_request: None,
        signed_request: false,
        kc_action: None,
        idp_hint: None,
        fapi_profile: crate::fapi::FapiProfile::None,
        response_type_none: false,
        additional_params: Default::default(),
    }
}

/// The Service Provider as registered now, if it may still get the response.
async fn service_provider(
    state: &HekatekeyState,
    sign_in: &SamlSignIn,
) -> Result<SamlServiceProvider, ApiError> {
    if crate::keycloak::current().is_some_and(|realm| realm.org_id != sign_in.org_id) {
        return Err(crate::keycloak::other_realm());
    }
    state
        .saml
        .store
        .get_service_provider_by_entity_id(sign_in.org_id, &sign_in.sp_entity_id)
        .await
        .map_err(|e| internal_error("loading SAML SP client", e))?
        .filter(|sp| {
            sp.id == sign_in.sp_id
                && sp.enabled
                && sp.accepts_acs(&sign_in.acs_url)
                && sp.sp_x509_cert_pem == sign_in.sp_x509_cert_pem
        })
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "the SAML Service Provider is no longer registered",
            )
        })
}

/// The Service Provider as the client the hosted pages show.
pub(crate) async fn client(
    state: &HekatekeyState,
    sign_in: &SamlSignIn,
) -> Result<OAuthClient, ApiError> {
    let sp = service_provider(state, sign_in).await?;
    let host = url::Url::parse(&sp.entity_id)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string));
    let name = sp.settings.name.or(host).unwrap_or(sp.entity_id);
    Ok(OAuthClient {
        client_id: client_id(sp.id),
        org_id: Some(sp.org_id),
        metadata: ClientMetadata {
            client_name: Some(name),
            ..ClientMetadata::default()
        },
        source: ClientSource::Admin,
        enabled: true,
        created_at: sp.created_at,
        updated_at: sp.updated_at,
        has_secret: false,
        secret_expires_at: None,
        last_used_at: None,
    })
}

/// The user is signed in to the organization: deliver the assertion.
pub(crate) async fn deliver(
    state: &HekatekeyState,
    ctx: &ClientContext,
    flow: &mut Flow,
    sign_in: &SamlSignIn,
    subject: Subject<'_>,
) -> Result<Response, Rejection> {
    let sp = service_provider(state, sign_in).await?;
    if let Some(interaction) = &flow.interaction {
        let completed = state
            .provider
            .oidc
            .complete_interaction(interaction.id, Utc::now())
            .await
            .map_err(|e| internal_error("completing the interaction", e))?;
        if !completed {
            return Err(Rejection::Page {
                code: "invalid_request",
                description_key: "error.interaction_expired",
            });
        }
    }
    check_first_answer(state, &sp, sign_in).await?;
    let response = assertion(state, ctx, &sp, sign_in, subject).await?;
    Ok(interaction::with_cookies(
        response,
        std::mem::take(&mut flow.cookies),
    ))
}

/// A request gets one assertion. Arriving again it may start another sign-in
/// (a reloaded page), but an assertion for it would be one somebody replayed.
async fn check_first_answer(
    state: &HekatekeyState,
    sp: &SamlServiceProvider,
    sign_in: &SamlSignIn,
) -> Result<(), ApiError> {
    let Some(request_id) = &sign_in.request_id else {
        return Ok(());
    };
    // Past this, a copy is too old to start a sign-in, and the last one it
    // started has expired.
    let settings = state.org_settings(sp.org_id).await?;
    let until = Utc::now() + REPLAY_WINDOW + settings.oauth.interaction_ttl;
    let first = state
        .storage
        .jwt_replay
        .record(
            &format!("saml-request:{}", sp.id),
            &sha256_hex(request_id),
            until,
        )
        .await
        .map_err(|e| internal_error("recording the SAML request", e))?;
    if first {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "this SAML request was already answered",
        ))
    }
}

/// The user's `NameID` in the format of the answer; `None` when there is no
/// value of that format.
async fn name_id(
    state: &HekatekeyState,
    sp: &SamlServiceProvider,
    format: &str,
    user: &User,
) -> Result<Option<String>, ApiError> {
    match format {
        NAMEID_FORMAT_EMAIL => Ok(user.email.clone()),
        NAMEID_FORMAT_TRANSIENT => Ok(Some(name_id::generated())),
        NAMEID_FORMAT_PERSISTENT => state
            .saml
            .store
            .persistent_name_id(
                sp.org_id,
                user.user_id,
                &sp.entity_id,
                &name_id::generated(),
            )
            .await
            .map(Some)
            .map_err(|e| internal_error("loading the user's persistent NameID", e)),
        _ => Ok(sign_in_name::user_name(state, sp.org_id, user.user_id)
            .await?
            .or_else(|| user.email.clone())),
    }
}

/// Collect the user's effective SAML role names, applying any configured
/// `saml-hardcode-role-mapper` and `saml-role-name-mapper` protocol mappers.
async fn effective_roles(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    mappers: &[hekatekey_identity::saml::models::SamlProtocolMapper],
) -> Result<Vec<String>, ApiError> {
    let failed = |e| internal_error("loading the user's roles", e);
    let membership = state.orgs.get_membership(org_id, user_id).await;
    let mut entries: Vec<(Option<String>, String)> =
        vec![(None, membership.map_err(failed)?.role.as_str().to_string())];
    if let Some(keycloak) = &state.storage.keycloak {
        let held = keycloak
            .role_claims(org_id, user_id)
            .await
            .map_err(failed)?;
        for role in held.realm {
            entries.push((None, role));
        }
        for (client, roles) in held.clients {
            for role in roles {
                entries.push((Some(client.clone()), role));
            }
        }
    }
    for mapper in mappers {
        if matches!(
            mapper.protocol_mapper.as_str(),
            "saml-hardcode-role-mapper" | "saml-hardcoded-role-mapper"
        ) {
            if let Some(role) = mapper_cfg(mapper, "role") {
                entries.push((None, role.to_string()));
            }
        }
    }
    for mapper in mappers {
        if mapper.protocol_mapper == "saml-role-name-mapper" {
            if let (Some(from), Some(to)) = (
                mapper_cfg(mapper, "role"),
                mapper_cfg(mapper, "new.role.name"),
            ) {
                for (client, name) in &mut entries {
                    let matches = name == from
                        || client
                            .as_deref()
                            .is_some_and(|c| format!("{c}.{name}") == from);
                    if matches {
                        *client = None;
                        *name = to.to_string();
                    }
                }
            }
        }
    }
    let names: BTreeSet<String> = entries.into_iter().map(|(_, name)| name).collect();
    Ok(names.into_iter().collect())
}

fn mapper_cfg<'a>(
    mapper: &'a hekatekey_identity::saml::models::SamlProtocolMapper,
    key: &str,
) -> Option<&'a str> {
    mapper
        .config
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Keycloak's default mapper: one `Role` attribute per role the user has,
/// the membership role among them, as in a realm's access tokens.
async fn roles(
    state: &HekatekeyState,
    org_id: Uuid,
    user_id: Uuid,
    mappers: &[hekatekey_identity::saml::models::SamlProtocolMapper],
) -> Result<Vec<SamlAttribute>, ApiError> {
    let names = effective_roles(state, org_id, user_id, mappers).await?;
    Ok(names
        .into_iter()
        .map(|name| SamlAttribute {
            name: "Role".into(),
            name_format: Some(ATTRNAME_FORMAT_BASIC.into()),
            friendly_name: None,
            values: vec![name],
        })
        .collect())
}

async fn assertion(
    state: &HekatekeyState,
    ctx: &ClientContext,
    sp: &SamlServiceProvider,
    sign_in: &SamlSignIn,
    subject: Subject<'_>,
) -> Result<Response, ApiError> {
    let Subject {
        user_id,
        auth_time,
        amr,
        session_id,
    } = subject;
    let org_id = sign_in.org_id;
    let mut user = state
        .orgs
        .get_user(user_id)
        .await
        .map_err(|e| internal_error("loading user for SAML assertion", e))?;
    if user.email.is_none() {
        user.email = sign_in_name::directory_email(&state.storage, Some(org_id), user_id)
            .await
            .map_err(|e| internal_error("reading a directory's email", e))?;
    }
    let Some(name_id) = name_id(state, sp, &sign_in.name_id_format, &user).await? else {
        return refuse(state, ctx, sign_in, Refusal::NoNameId).await;
    };
    let Some(authn_context) = sign_in.authn_context.class_for(amr) else {
        return refuse(state, ctx, sign_in, Refusal::NoAuthnContext).await;
    };
    let session_index = session_index(session_id, sp.id);
    let signer = state.saml.signer(state, org_id).await?;
    let settings = &sp.settings;
    let mut params = SamlResponseBuildParams {
        idp_entity_id: &sign_in.idp_entity_id,
        sp_entity_id: &sp.entity_id,
        acs_url: &sign_in.acs_url,
        in_response_to: sign_in.request_id.as_deref(),
        name_id: &name_id,
        name_id_format: &sign_in.name_id_format,
        session_index: &session_index,
        sign_response: sp.sign_response,
        sign_assertion: sp.sign_assertion,
        now: Utc::now(),
        authn_instant: auth_time,
        authn_context,
        assertion_ttl: settings
            .assertion_lifespan
            .map(|seconds| Duration::seconds(seconds.into()))
            .unwrap_or(Duration::minutes(ASSERTION_TTL_MINUTES)),
        omit_authn_statement: !settings.authn_statement,
        one_time_use: settings.one_time_use,
        ..SamlResponseBuildParams::default()
    };
    let (profile, groups);
    let mut mapped_attributes: Vec<SamlAttribute> = Vec::new();
    let mut effective_mappers = settings.protocol_mappers.clone();
    if let Some(kc) = state.storage.keycloak.as_deref() {
        let mut wanted_scopes = settings.default_client_scopes.clone();
        if settings.attributes == AssertionAttributes::Roles
            && !wanted_scopes
                .iter()
                .any(|name| name == hekatekey_identity::saml::keycloak::ROLE_LIST_SCOPE)
        {
            wanted_scopes.push(hekatekey_identity::saml::keycloak::ROLE_LIST_SCOPE.to_string());
        }
        if !wanted_scopes.is_empty() {
            if let Ok(all_scopes) = kc.client_scopes(org_id).await {
                for scope in all_scopes {
                    if hekatekey_identity::keycloak_representation::scope::protocol_of(&scope)
                        != hekatekey_identity::saml::keycloak::PROTOCOL
                        || !wanted_scopes.contains(&scope.name)
                    {
                        continue;
                    }
                    if let Ok(scope_mappers) = kc
                        .protocol_mappers(
                            org_id,
                            &hekatekey_identity::keycloak_storage::MapperContainer::Scope(
                                scope.scope_id,
                            ),
                        )
                        .await
                    {
                        for mapper in scope_mappers {
                            if let Some(saml_mapper) =
                                hekatekey_identity::saml::keycloak::from_protocol_mapper(&mapper)
                            {
                                if !effective_mappers
                                    .iter()
                                    .any(|existing| existing.name == saml_mapper.name)
                                {
                                    effective_mappers.push(saml_mapper);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let has_role_list_mapper = effective_mappers
        .iter()
        .any(|m| m.protocol_mapper == "saml-role-list-mapper");
    match settings.attributes {
        AssertionAttributes::None => {}
        AssertionAttributes::Roles => {
            if !has_role_list_mapper {
                mapped_attributes
                    .extend(self::roles(state, org_id, user_id, &effective_mappers).await?);
            }
        }
        AssertionAttributes::Profile => {
            profile = state
                .provider
                .oidc
                .user_profile(user_id)
                .await
                .map_err(|e| internal_error("loading the user's profile", e))?
                .unwrap_or_default();
            groups = state
                .storage
                .groups
                .list_groups_for_user(org_id, user_id)
                .await
                .map_err(|e| internal_error("listing the user's groups", e))?
                .into_iter()
                .map(|group| group.name)
                .collect::<Vec<String>>();
            params.email = user.email.as_deref();
            params.given_name = profile.given_name.as_deref();
            params.surname = profile.family_name.as_deref();
            params.display_name = profile.name.as_deref().or(user.display_name.as_deref());
            params.groups = &groups;
        }
    }
    if !effective_mappers.is_empty() {
        let note_ctx = SessionNoteContext {
            session_id,
            session_index: &session_index,
            client_id: &sp.entity_id,
            org_id,
            auth_time,
            amr,
            ip_address: ctx.ip,
            idp_entity_id: &sign_in.idp_entity_id,
        };
        let extra =
            mapped_saml_attributes(state, org_id, &user, &note_ctx, &effective_mappers).await?;
        mapped_attributes.extend(extra);
    }
    if !mapped_attributes.is_empty() {
        params.attributes = &mapped_attributes;
    }
    let built = build_signed_saml_response(&params, &signer)
        .map_err(|e| internal_error("signing SAML Response", e))?;

    // Before the assertion leaves: a session nobody can end is worse than a
    // sign-in to repeat.
    state
        .saml
        .store
        .record_participant(&NewSamlParticipant {
            session_id,
            org_id,
            user_id,
            sp_id: sp.id,
            idp_entity_id: sign_in.idp_entity_id.clone(),
            session_index: session_index.clone(),
            name_id: name_id.clone(),
            name_id_format: sign_in.name_id_format.clone(),
        })
        .await
        .map_err(|e| internal_error("recording the session's Service Provider", e))?;
    audit_saml(
        state,
        AuditEventType::SamlAssertionIssued,
        org_id,
        Some(user_id),
        Some(user_id),
        ctx,
        json!({
            "clientId": client_id(sp.id),
            "spEntityId": sp.entity_id,
            "assertionId": built.assertion_id,
            "inResponseTo": sign_in.request_id,
        }),
    )
    .await;
    Ok(post_response(
        &sign_in.acs_url,
        &built.base64,
        sign_in.relay_state.as_deref(),
    ))
}

struct SessionNoteContext<'a> {
    session_id: Uuid,
    session_index: &'a str,
    client_id: &'a str,
    org_id: Uuid,
    auth_time: DateTime<Utc>,
    amr: &'a [String],
    ip_address: Option<std::net::IpAddr>,
    idp_entity_id: &'a str,
}

/// Evaluate configured Keycloak SAML protocol mappers for `user` in `org_id`.
async fn mapped_saml_attributes(
    state: &HekatekeyState,
    org_id: Uuid,
    user: &User,
    note_ctx: &SessionNoteContext<'_>,
    mappers: &[hekatekey_identity::saml::models::SamlProtocolMapper],
) -> Result<Vec<SamlAttribute>, ApiError> {
    let mut out = Vec::new();
    let mut loaded_profile: Option<hekatekey_identity::oidc::UserProfile> = None;
    let mut loaded_scim: Option<Option<hekatekey_identity::scim::store::ScimUserRecord>> = None;
    let mut loaded_attrs: Option<serde_json::Map<String, serde_json::Value>> = None;
    let mut loaded_groups: Option<Vec<String>> = None;
    let mut loaded_roles: Option<Vec<String>> = None;

    for mapper in mappers {
        let cfg = |key: &str| mapper_cfg(mapper, key);
        if matches!(
            mapper.protocol_mapper.as_str(),
            "saml-role-name-mapper" | "saml-hardcode-role-mapper" | "saml-hardcoded-role-mapper"
        ) {
            continue;
        }
        let default_attr_name = if mapper.protocol_mapper == "saml-role-list-mapper" {
            "Role"
        } else {
            &mapper.name
        };
        let attr_name = cfg("attribute.name")
            .unwrap_or(default_attr_name)
            .to_string();
        let friendly_name = cfg("friendly.name").map(str::to_string);
        let name_format = cfg("attribute.nameformat")
            .map(|fmt| match fmt {
                "Basic" | "basic" => ATTRNAME_FORMAT_BASIC.to_string(),
                "URI Reference" | "URI" | "uri" => {
                    "urn:oasis:names:tc:SAML:2.0:attrname-format:uri".to_string()
                }
                "Unspecified" | "unspecified" => {
                    "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified".to_string()
                }
                other => other.to_string(),
            })
            .or_else(|| Some(ATTRNAME_FORMAT_BASIC.to_string()));

        let mut split_per_value = false;
        let values: Vec<String> = match mapper.protocol_mapper.as_str() {
            "saml-hardcode-attribute-mapper" | "saml-hardcoded-attribute-mapper" => {
                cfg("attribute.value")
                    .map(|v| vec![v.to_string()])
                    .unwrap_or_default()
            }
            "saml-user-session-note-mapper" => {
                let note = cfg("user.session.note").unwrap_or("");
                let resolved = match note {
                    "clientId" | "client_id" => Some(note_ctx.client_id.to_string()),
                    "sessionId" | "session_id" => Some(note_ctx.session_id.to_string()),
                    "sessionIndex" | "session_index" => Some(note_ctx.session_index.to_string()),
                    "ipAddress" | "ip_address" => note_ctx.ip_address.map(|ip| ip.to_string()),
                    "organizationId" | "org_id" => Some(note_ctx.org_id.to_string()),
                    "authTime" | "auth_time" => Some(note_ctx.auth_time.timestamp().to_string()),
                    "idpEntityId" => Some(note_ctx.idp_entity_id.to_string()),
                    "amr" => (!note_ctx.amr.is_empty()).then(|| note_ctx.amr.join(" ")),
                    "IDENTITY_PROVIDER" | "IDENTITY_PROVIDER_IDENTITY"
                        if crate::auth::federated::is_federated(note_ctx.amr) =>
                    {
                        let links = state
                            .storage
                            .broker_identities
                            .list_for_account(org_id, user.user_id)
                            .await
                            .map_err(|e| internal_error("loading federated identities", e))?;
                        if let Some(link) = links.first() {
                            if note == "IDENTITY_PROVIDER" {
                                state
                                    .storage
                                    .identity_providers
                                    .get_by_id(link.provider_id)
                                    .await
                                    .map_err(|e| internal_error("loading identity provider", e))?
                                    .filter(|p| p.org_id == org_id)
                                    .map(|p| p.alias)
                            } else {
                                Some(link.external_subject.clone())
                            }
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                resolved.into_iter().collect()
            }
            "saml-user-property-mapper" => {
                let prop = cfg("user.attribute").unwrap_or("");
                if loaded_scim.is_none() {
                    let record = state
                        .storage
                        .scim
                        .get_user(
                            org_id,
                            hekatekey_identity::scim::token::DEFAULT_PROVISIONING_DOMAIN,
                            user.user_id,
                        )
                        .await
                        .map_err(|e| internal_error("loading user SCIM record", e))?;
                    loaded_scim = Some(record);
                }
                if loaded_profile.is_none() {
                    loaded_profile = Some(
                        state
                            .provider
                            .oidc
                            .user_profile(user.user_id)
                            .await
                            .map_err(|e| internal_error("loading user profile", e))?
                            .unwrap_or_default(),
                    );
                }
                let scim_doc = loaded_scim
                    .as_ref()
                    .and_then(Option::as_ref)
                    .and_then(|r| r.provisioned.as_ref())
                    .map(|p| &p.document);
                let scim_text = |path: &[&str]| -> Option<String> {
                    let mut cur = scim_doc?.get(path[0])?;
                    for key in &path[1..] {
                        cur = cur.get(*key)?;
                    }
                    cur.as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                };
                let profile = loaded_profile.as_ref().expect("loaded above");
                let value = match prop {
                    "email" => loaded_scim
                        .as_ref()
                        .and_then(Option::as_ref)
                        .and_then(crate::keycloak::account::email)
                        .or_else(|| user.email.clone()),
                    "firstName" => {
                        scim_text(&["name", "givenName"]).or_else(|| profile.given_name.clone())
                    }
                    "lastName" => {
                        scim_text(&["name", "familyName"]).or_else(|| profile.family_name.clone())
                    }
                    "username" => sign_in_name::user_name(state, org_id, user.user_id)
                        .await?
                        .or_else(|| user.email.clone()),
                    "id" => Some(user.user_id.to_string()),
                    "fullName" | "displayName" => {
                        profile.name.clone().or_else(|| user.display_name.clone())
                    }
                    _ => None,
                };
                value.into_iter().collect()
            }
            "saml-user-attribute-mapper" => {
                let key = cfg("user.attribute").unwrap_or("");
                split_per_value = cfg("single").is_some_and(|v| v.eq_ignore_ascii_case("false"));
                if loaded_attrs.is_none() {
                    let attrs = match &state.storage.keycloak {
                        Some(kc) => kc
                            .user_attributes(org_id, &[user.user_id])
                            .await
                            .map_err(|e| internal_error("loading user attributes", e))?
                            .remove(&user.user_id)
                            .and_then(|v| v.as_object().cloned())
                            .unwrap_or_default(),
                        None => serde_json::Map::new(),
                    };
                    loaded_attrs = Some(attrs);
                }
                match loaded_attrs.as_ref().and_then(|m| m.get(key)) {
                    Some(serde_json::Value::Array(arr)) => arr
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect(),
                    Some(serde_json::Value::String(s)) if !s.is_empty() => vec![s.clone()],
                    _ => Vec::new(),
                }
            }
            "saml-group-membership-mapper" => {
                let full_path = cfg("full.path").is_none_or(|v| v != "false");
                split_per_value = cfg("single").is_some_and(|v| v.eq_ignore_ascii_case("false"));
                if loaded_groups.is_none() {
                    let paths = match &state.storage.keycloak {
                        Some(kc) => kc
                            .group_paths(org_id, user.user_id)
                            .await
                            .map_err(|e| internal_error("loading user group paths", e))?,
                        None => Vec::new(),
                    };
                    loaded_groups = Some(paths);
                }
                let paths = loaded_groups.as_ref().expect("loaded above");
                if full_path {
                    paths.clone()
                } else {
                    paths
                        .iter()
                        .filter_map(|p| p.rsplit('/').next().map(str::to_string))
                        .collect()
                }
            }
            "saml-role-list-mapper" => {
                let single = cfg("single").is_some_and(|v| v.eq_ignore_ascii_case("true"));
                split_per_value = !single;
                if loaded_roles.is_none() {
                    loaded_roles =
                        Some(effective_roles(state, org_id, user.user_id, mappers).await?);
                }
                loaded_roles.as_ref().expect("loaded above").clone()
            }
            _ => Vec::new(),
        };

        if !values.is_empty() {
            if split_per_value {
                for value in values {
                    out.push(SamlAttribute {
                        name: attr_name.clone(),
                        name_format: name_format.clone(),
                        friendly_name: friendly_name.clone(),
                        values: vec![value],
                    });
                }
            } else {
                out.push(SamlAttribute {
                    name: attr_name,
                    name_format,
                    friendly_name,
                    values,
                });
            }
        }
    }
    Ok(out)
}

/// Why a sign-in ended without an assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// It needs a page, and the request was passive.
    NoPassive,
    /// The user may not use this Service Provider.
    Denied,
    /// The user has no identifier of the format asked for.
    NoNameId,
    /// The user cannot sign in the way asked for.
    NoAuthnContext,
}

impl Refusal {
    /// `error`: the OAuth error the sign-in ended with.
    pub(crate) fn of(sign_in: &SamlSignIn, error: &str) -> Self {
        if error == "unmet_authentication_requirements" {
            Refusal::NoAuthnContext
        } else if sign_in.is_passive {
            Refusal::NoPassive
        } else {
            Refusal::Denied
        }
    }

    fn status(self) -> &'static str {
        match self {
            Refusal::NoPassive => STATUS_NO_PASSIVE,
            Refusal::Denied => STATUS_REQUEST_DENIED,
            Refusal::NoNameId => STATUS_INVALID_NAME_ID_POLICY,
            Refusal::NoAuthnContext => STATUS_NO_AUTHN_CONTEXT,
        }
    }
}

/// Tell the Service Provider that no assertion comes of its request.
pub(crate) async fn refuse(
    state: &HekatekeyState,
    ctx: &ClientContext,
    sign_in: &SamlSignIn,
    refusal: Refusal,
) -> Result<Response, ApiError> {
    let sp = service_provider(state, sign_in).await?;
    let signer = state.saml.signer(state, sp.org_id).await?;
    let built = build_signed_status_response(
        &sign_in.idp_entity_id,
        &sign_in.acs_url,
        sign_in.request_id.as_deref(),
        refusal.status(),
        Utc::now(),
        &signer,
    )
    .map_err(|e| internal_error("signing SAML Response", e))?;
    audit_saml(
        state,
        AuditEventType::AuthorizationDenied,
        sign_in.org_id,
        None,
        None,
        ctx,
        json!({
            "clientId": client_id(sp.id),
            "spEntityId": sp.entity_id,
            "status": refusal.status(),
            "inResponseTo": sign_in.request_id,
        }),
    )
    .await;
    Ok(post_response(
        &sign_in.acs_url,
        &built.base64,
        sign_in.relay_state.as_deref(),
    ))
}

/// The `SessionIndex` Service Provider `sp_id` gets: a one-way reference,
/// since the session id itself is what the session cookie holds, and nobody
/// else's, since knowing it is what ends the session.
fn session_index(session_id: Uuid, sp_id: Uuid) -> String {
    let digest = sha256_hex(&format!("saml-session-index:{session_id}:{sp_id}"));
    format!("_{}", &digest[..32])
}

fn post_response(url: &str, saml_response: &str, relay_state: Option<&str>) -> Response {
    post_to(url, "SAMLResponse", saml_response, relay_state, &[])
}

/// The page that posts `value` as `field` to `url` (the HTTP-POST binding).
/// `next`: where else the browser may be redirected in answer.
pub(super) fn post_to(
    url: &str,
    field: &str,
    value: &str,
    relay_state: Option<&str>,
    next: &[String],
) -> Response {
    let nonce = random_nonce();
    let html = render_post_binding_html(url, field, value, relay_state, &nonce);
    let targets: Vec<&str> = std::iter::once(url)
        .chain(next.iter().map(String::as_str))
        .collect();
    let mut response = (StatusCode::OK, html).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(csp) = HeaderValue::from_str(&post_binding_csp(&targets, &nonce)) {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    no_store(&mut response);
    response
}
