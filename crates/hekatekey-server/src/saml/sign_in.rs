//! A sign-in a SAML Service Provider asked for: the request, kept in an
//! interaction (see [`crate::oauth::interaction`]) while the user signs in on
//! the hosted pages, and the signed response that ends it at the Service
//! Provider's assertion consumer service.
//!
//! The interaction's client is the Service Provider ([`client`]): it belongs
//! to one organization, so only that organization's active members get an
//! assertion, and it never asks for consent (an administrator of the
//! organization registered it).

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::oauth_client::{ClientMetadata, ClientSource, OAuthClient};
use hekatekey_identity::saml::idp::{
    build_signed_saml_response, build_signed_status_response, post_binding_csp,
    render_post_binding_html, SamlResponseBuildParams,
};
use hekatekey_identity::saml::models::SamlServiceProvider;
use hekatekey_identity::saml::{
    AUTHN_CONTEXT_PASSWORD_PROTECTED, AUTHN_CONTEXT_UNSPECIFIED, STATUS_INVALID_NAME_ID_POLICY,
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
use crate::oauth::{interaction, no_store, see_other};
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError};

const ASSERTION_TTL_MINUTES: i64 = 5;

/// What the response needs from a validated `AuthnRequest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlSignIn {
    pub org_id: Uuid,
    /// The identity provider the request was sent to.
    pub idp_entity_id: String,
    pub sp_id: Uuid,
    pub sp_entity_id: String,
    /// The assertion consumer service registered when the request arrived.
    pub acs_url: String,
    /// The certificate registered then, which the request was checked against.
    pub sp_x509_cert_pem: Option<String>,
    pub request_id: String,
    pub name_id_format: Option<String>,
    pub relay_state: Option<String>,
    /// `ForceAuthn`: an earlier sign-in does not count.
    pub force_authn: bool,
    /// `IsPassive`: never show a page.
    pub is_passive: bool,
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
) -> Result<Response, ApiError> {
    if state.is_sealed() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this server is sealed: unseal it before signing SAML assertions",
        ));
    }
    let settings = state.global_settings().await?;
    let (secret, cookie) = interaction::browser_binding(headers, settings.auth.secure_cookies);
    let created = interaction::create(
        state,
        &secret,
        authorization_request(sign_in),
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
fn client_id(sp_id: Uuid) -> String {
    format!("saml:{sp_id}")
}

fn authorization_request(sign_in: SamlSignIn) -> AuthorizationRequest {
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
        claims: None,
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
        kc_action: None,
        idp_hint: None,
        fapi_profile: crate::fapi::FapiProfile::None,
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
                && sp.acs_url == sign_in.acs_url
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
    let name = url::Url::parse(&sp.entity_id)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or(sp.entity_id);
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
    let response = assertion(state, ctx, &sp, sign_in, subject).await?;
    Ok(interaction::with_cookies(
        response,
        std::mem::take(&mut flow.cookies),
    ))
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
    let user = state
        .orgs
        .get_user(user_id)
        .await
        .map_err(|e| internal_error("loading user for SAML assertion", e))?;
    let email = match &user.email {
        Some(email) => Some(email.clone()),
        None => sign_in_name::directory_email(&state.storage, Some(org_id), user_id)
            .await
            .map_err(|e| internal_error("reading a directory's email", e))?,
    };
    let profile = state
        .provider
        .oidc
        .user_profile(user_id)
        .await
        .map_err(|e| internal_error("loading the user's profile", e))?;
    let groups: Vec<String> = state
        .storage
        .groups
        .list_groups_for_user(org_id, user_id)
        .await
        .map_err(|e| internal_error("listing the user's groups", e))?
        .into_iter()
        .map(|group| group.name)
        .collect();

    let signer = state.saml.signer(state).await?;
    let name_id_format = sign_in
        .name_id_format
        .as_deref()
        .unwrap_or(&sp.name_id_format);
    let name_id = if name_id_format.contains("persistent") {
        user_id.to_string()
    } else if let Some(email) = &email {
        email.clone()
    } else if name_id_format.ends_with("emailAddress") {
        return refuse(state, ctx, sign_in, Refusal::NoEmail).await;
    } else {
        sign_in_name::label(state, org_id, &user).await?
    };
    let built = build_signed_saml_response(
        &SamlResponseBuildParams {
            idp_entity_id: &sign_in.idp_entity_id,
            sp_entity_id: &sp.entity_id,
            acs_url: &sp.acs_url,
            in_response_to: Some(&sign_in.request_id),
            name_id: &name_id,
            name_id_format,
            session_index: &session_index(session_id),
            email: email.as_deref(),
            given_name: profile.as_ref().and_then(|p| p.given_name.as_deref()),
            surname: profile.as_ref().and_then(|p| p.family_name.as_deref()),
            display_name: profile
                .as_ref()
                .and_then(|p| p.name.as_deref())
                .or(user.display_name.as_deref()),
            groups: &groups,
            sign_response: sp.sign_response,
            sign_assertion: sp.sign_assertion,
            now: Utc::now(),
            authn_instant: auth_time,
            authn_context: if amr.iter().any(|method| method == "pwd") {
                AUTHN_CONTEXT_PASSWORD_PROTECTED
            } else {
                AUTHN_CONTEXT_UNSPECIFIED
            },
            assertion_ttl: Duration::minutes(ASSERTION_TTL_MINUTES),
        },
        &signer,
    )
    .map_err(|e| internal_error("signing SAML Response", e))?;

    audit_saml(
        state,
        AuditEventType::SamlAssertionIssued,
        org_id,
        Some(user_id),
        Some(user_id),
        ctx,
        json!({
            "clientId": sp.id,
            "spEntityId": sp.entity_id,
            "assertionId": built.assertion_id,
            "inResponseTo": sign_in.request_id,
        }),
    )
    .await;
    Ok(post_to(
        &sp.acs_url,
        &built.base64,
        sign_in.relay_state.as_deref(),
    ))
}

/// Why a sign-in ended without an assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// It needs a page, and the request was passive.
    NoPassive,
    /// The user may not use this Service Provider.
    Denied,
    /// It names users by email, and this one has none.
    NoEmail,
}

impl Refusal {
    pub(crate) fn of(sign_in: &SamlSignIn) -> Self {
        if sign_in.is_passive {
            Refusal::NoPassive
        } else {
            Refusal::Denied
        }
    }

    fn status(self) -> &'static str {
        match self {
            Refusal::NoPassive => STATUS_NO_PASSIVE,
            Refusal::Denied => STATUS_REQUEST_DENIED,
            Refusal::NoEmail => STATUS_INVALID_NAME_ID_POLICY,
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
    let signer = state.saml.signer(state).await?;
    let built = build_signed_status_response(
        &sign_in.idp_entity_id,
        &sp.acs_url,
        &sign_in.request_id,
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
            "clientId": sp.id,
            "spEntityId": sp.entity_id,
            "status": refusal.status(),
            "inResponseTo": sign_in.request_id,
        }),
    )
    .await;
    Ok(post_to(
        &sp.acs_url,
        &built.base64,
        sign_in.relay_state.as_deref(),
    ))
}

/// The `SessionIndex` a Service Provider sees: a one-way reference, since the
/// session id itself is what the session cookie holds.
pub(super) fn session_index(session_id: Uuid) -> String {
    format!("_{}", session_ref(session_id).simple())
}

/// The page that posts `saml_response` to `url` (the HTTP-POST binding).
pub(super) fn post_to(url: &str, saml_response: &str, relay_state: Option<&str>) -> Response {
    let nonce = random_nonce();
    let html = render_post_binding_html(url, "SAMLResponse", saml_response, relay_state, &nonce);
    let mut response = (StatusCode::OK, html).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(csp) = HeaderValue::from_str(&post_binding_csp(url, &nonce)) {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    no_store(&mut response);
    response
}
