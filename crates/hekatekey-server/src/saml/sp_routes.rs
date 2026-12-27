//! Phase 1 — SAML 2.0 Service Provider (SP) HTTP endpoints:
//! - `GET /saml/{org}/metadata` — SP Metadata XML
//! - `GET /saml/{org}/{alias}/login` — SP-initiated AuthnRequest (HTTP-Redirect or HTTP-POST)
//! - `POST /saml/{org}/{alias}/acs` — Assertion Consumer Service (validates signature,
//!   InResponseTo replay protection, links/JIT-provisions user, starts session cookie, audits)

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Form;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    validate_return_to, AccountResolutionPolicy, ProviderVersion, VerifiedUpstreamIdentity,
};
use hekatekey_identity::oidc::UserProfile;
use hekatekey_identity::saml::idp::{post_binding_csp, render_post_binding_html};
use hekatekey_identity::saml::metadata::generate_sp_metadata;
use hekatekey_identity::saml::models::{
    SamlAuthRequestRecord, SamlIdentityProvider, ValidatedSamlAssertion,
};
use hekatekey_identity::saml::sp::{
    build_authn_request, encode_post_binding, encode_redirect_binding, generate_saml_id,
    validate_saml_response, AuthnRequestParams, SamlResponseValidationParams,
    DEFAULT_SAML_CLOCK_SKEW_SECONDS,
};
use hekatekey_identity::saml::NAMEID_FORMAT_EMAIL;
use rand_core::{OsRng, RngCore as _};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{audit_saml, effective_base_url, group_sync, provider_metadata, resolve_org};
use crate::auth::evidence::{self, Evidence};
use crate::auth::federated::{self, FederatedFlow, AMR_FEDERATED};
use crate::auth::login_hardening::ClientContext;
use crate::auth::routes::SignedIn;
use crate::broker::account::{self, Protocol, Refusal, Voucher};
use crate::oauth::{interaction, no_store};
use crate::state::HekatekeyState;
use crate::ui::render;
use crate::{internal_error, ApiError, ErrorResponse};

const AUTHN_REQUEST_TTL_MINUTES: i64 = 10;

/// How much longer than it is accepted an assertion's id is remembered: for
/// the time a request takes, and between the clocks of two instances.
const REPLAY_MARGIN: Duration = Duration::minutes(5);

#[derive(Deserialize)]
pub struct SpMetadataQuery {
    pub alias: Option<String>,
}

#[derive(Deserialize)]
pub struct SpLoginQuery {
    pub binding: Option<String>,
    #[serde(alias = "RelayState")]
    pub relay_state: Option<String>,
}

#[derive(Deserialize)]
pub struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

/// The entity id and the ACS URL a provider knows the organization by: always
/// with the organization's id, whichever name the request had. A slug may be
/// given, changed or taken away after the provider was told.
fn names(base: &str, org_id: Uuid, alias: Option<&str>) -> (String, String) {
    let base = format!("{base}/saml/{org_id}");
    let acs = match alias {
        Some(alias) => format!("{base}/{alias}/acs"),
        None => format!("{base}/acs"),
    };
    (format!("{base}/metadata"), acs)
}

/// Publish SAML 2.0 Service Provider metadata XML for an organization.
#[utoipa::path(
    get,
    path = "/saml/{org}/metadata",
    security(()),
    tag = "saml",
    params(
        ("org" = String, Path, description = "Organization UUID or slug"),
        ("alias" = Option<String>, Query, description = "Optional IdP alias to specialize the ACS URL"),
    ),
    responses(
        (status = 200, description = "SAML 2.0 SP Metadata XML", content_type = "application/samlmetadata+xml"),
        (status = 404, description = "Organization not found", body = ErrorResponse),
    )
)]
pub async fn sp_metadata(
    State(state): State<HekatekeyState>,
    Path(org): Path<String>,
    Query(query): Query<SpMetadataQuery>,
) -> Result<Response, ApiError> {
    let (org_id, _) = resolve_org(&state, &org).await?;
    let base = effective_base_url(&state, org_id).await?;
    let alias = match query
        .alias
        .as_deref()
        .map(str::trim)
        .filter(|alias| !alias.is_empty())
    {
        Some(raw) => Some(
            hekatekey_identity::saml::models::validate_alias(raw)
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?,
        ),
        None => None,
    };
    let (entity_id, acs_url) = names(&base, org_id, alias.as_deref());
    let xml = generate_sp_metadata(&entity_id, &acs_url, NAMEID_FORMAT_EMAIL, None);
    let mut response = (StatusCode::OK, xml).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
    );
    Ok(response)
}

/// Initiate SP-initiated SAML 2.0 SSO against a configured upstream Identity Provider.
#[utoipa::path(
    get,
    path = "/saml/{org}/{alias}/login",
    security(()),
    tag = "saml",
    params(
        ("org" = String, Path, description = "Organization UUID or slug"),
        ("alias" = String, Path, description = "Configured SAML IdP alias"),
        ("binding" = Option<String>, Query, description = "`redirect` (default) or `post`"),
        ("relay_state" = Option<String>, Query, description = "Optional safe relative RelayState"),
    ),
    responses(
        (status = 303, description = "Redirect to upstream IdP with deflated SAMLRequest"),
        (status = 200, description = "Auto-submitting HTTP-POST form (when binding=post)"),
        (status = 404, description = "Organization or SAML IdP not found", body = ErrorResponse),
        (status = 503, description = "The IdP's metadata has expired", body = ErrorResponse),
    )
)]
pub async fn sp_login(
    State(state): State<HekatekeyState>,
    ctx: ClientContext,
    Path((org, alias)): Path<(String, String)>,
    Query(query): Query<SpLoginQuery>,
) -> Result<Response, ApiError> {
    if let Some(refused) =
        crate::auth::login_hardening::enforce_oauth_rate_limit(&state, "saml-sp-login", &ctx).await
    {
        return Ok(refused);
    }
    let (org_id, _) = resolve_org(&state, &org).await?;
    let provider = provider(&state, org_id, &alias).await?;
    let relay_state = query.relay_state.as_deref().and_then(validate_return_to);
    let start_with = Start {
        target: relay_state.clone(),
        interaction_id: None,
        authenticated_since: None,
        relay_state,
        post: query
            .binding
            .as_deref()
            .is_some_and(|b| b.eq_ignore_ascii_case("post")),
    };
    start(&state, &ctx, provider, start_with).await
}

async fn provider(
    state: &HekatekeyState,
    org_id: Uuid,
    alias: &str,
) -> Result<SamlIdentityProvider, ApiError> {
    crate::broker::saml_provider(state, org_id, alias)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML identity provider not found"))
}

/// The sign-in to start with a provider.
pub(crate) struct Start {
    /// Where the browser goes once signed in: a path of this server.
    pub target: Option<String>,
    /// The application's request the sign-in is for. The caller checked that
    /// it is this browser's and can be continued.
    pub interaction_id: Option<Uuid>,
    /// The user must have been authenticated since then: the provider is
    /// asked to do it again, whatever session it has.
    pub authenticated_since: Option<DateTime<Utc>>,
    /// Sent to the provider. Its answer's is not read.
    pub relay_state: Option<String>,
    /// By the HTTP-POST binding.
    pub post: bool,
}

/// Send the browser to `provider` with an `AuthnRequest`.
pub(crate) async fn start(
    state: &HekatekeyState,
    ctx: &ClientContext,
    provider: SamlIdentityProvider,
    start: Start,
) -> Result<Response, ApiError> {
    let org_id = provider.org_id;
    let provider = provider_metadata::up_to_date(state, ctx, provider).await?;
    hekatekey_identity::saml::models::validate_http_url("ssoUrl", &provider.sso_url)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let base = effective_base_url(state, org_id).await?;
    let (sp_entity_id, acs_url) = names(&base, org_id, Some(&provider.alias));

    let now = Utc::now();
    let request_id = generate_saml_id();
    state
        .saml
        .store
        .store_auth_request(&SamlAuthRequestRecord {
            request_id: request_id.clone(),
            org_id,
            provider_id: provider.id,
            relay_state: start.target,
            interaction_id: start.interaction_id,
            authenticated_since: start.authenticated_since,
            created_at: now,
            expires_at: now + Duration::minutes(AUTHN_REQUEST_TTL_MINUTES),
            consumed_at: None,
        })
        .await
        .map_err(|e| internal_error("storing SAML AuthnRequest", e))?;

    let binding = federated::binding_cookie(
        FederatedFlow::Saml,
        &request_id,
        Duration::minutes(AUTHN_REQUEST_TTL_MINUTES),
        state.org_settings(org_id).await?.auth.secure_cookies,
    );
    let relay_state = start.relay_state.as_deref();
    let authn_xml = build_authn_request(&AuthnRequestParams {
        id: &request_id,
        issue_instant: now,
        destination: &provider.sso_url,
        acs_url: &acs_url,
        sp_entity_id: &sp_entity_id,
        name_id_format: &provider.name_id_format,
        force_authn: start.authenticated_since.is_some(),
    });

    if start.post {
        let payload = encode_post_binding(&authn_xml);
        let nonce = random_nonce();
        let html = render_post_binding_html(
            &provider.sso_url,
            "SAMLRequest",
            &payload,
            relay_state,
            &nonce,
        );
        let csp = post_binding_csp(&[&provider.sso_url], &nonce);
        let mut resp = (StatusCode::OK, html).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        if let Ok(v) = HeaderValue::from_str(&csp) {
            resp.headers_mut()
                .insert(header::CONTENT_SECURITY_POLICY, v);
        }
        resp.headers_mut()
            .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
        resp.headers_mut().append(header::SET_COOKIE, binding);
        no_store(&mut resp);
        return Ok(resp);
    }

    let redirect_url = encode_redirect_binding(&provider.sso_url, &authn_xml, relay_state)
        .map_err(|e| internal_error("encoding SAML redirect binding", e))?;
    let mut resp = StatusCode::SEE_OTHER.into_response();
    let loc = HeaderValue::from_str(&redirect_url)
        .map_err(|e| internal_error("building SAML redirect Location header", e))?;
    resp.headers_mut().insert(header::LOCATION, loc);
    resp.headers_mut().append(header::SET_COOKIE, binding);
    no_store(&mut resp);
    Ok(resp)
}

/// Assertion Consumer Service (ACS): receive and validate an HTTP-POST `SAMLResponse`,
/// enforce single-use `InResponseTo` & assertion ID replay protection, link or JIT-provision
/// the user, issue an `HttpOnly SameSite=Lax` session cookie, and record an audit event. A
/// response to no request is refused unless the provider has `allowIdpInitiated`.
#[utoipa::path(
    post,
    path = "/saml/{org}/{alias}/acs",
    security(()),
    tag = "saml",
    params(
        ("org" = String, Path, description = "Organization UUID or slug"),
        ("alias" = String, Path, description = "Configured SAML IdP alias"),
    ),
    responses(
        (status = 303, description = "Signed in; session cookie set and redirected"),
        (status = 400, description = "Invalid, tampered, replayed, or expired SAMLResponse", body = ErrorResponse),
        (status = 403, description = "User not provisioned or account suspended", body = ErrorResponse),
        (status = 404, description = "Organization or SAML IdP not found", body = ErrorResponse),
        (status = 503, description = "The IdP's metadata has expired", body = ErrorResponse),
    )
)]
pub async fn sp_acs(
    State(state): State<HekatekeyState>,
    Path((org, alias)): Path<(String, String)>,
    ctx: ClientContext,
    headers: HeaderMap,
    Form(form): Form<AcsForm>,
) -> Result<Response, ApiError> {
    if let Some(refused) =
        crate::auth::login_hardening::enforce_oauth_rate_limit(&state, "saml-sp-acs", &ctx).await
    {
        return Ok(refused);
    }
    let (org_id, _) = resolve_org(&state, &org).await?;
    let provider = provider(&state, org_id, &alias).await?;
    let provider = provider_metadata::up_to_date(&state, &ctx, provider).await?;
    match accept(&state, &ctx, &headers, &provider, &form).await {
        Ok(response) => Ok(response),
        Err(refusal) => {
            let details = json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "reason": refusal.reason,
            });
            let event = AuditEventType::SamlLoginFailed;
            audit_saml(&state, event, org_id, None, None, &ctx, details).await;
            Err(refusal.error)
        }
    }
}

/// Validate the response and sign its user in.
async fn accept(
    state: &HekatekeyState,
    ctx: &ClientContext,
    headers: &HeaderMap,
    provider: &SamlIdentityProvider,
    form: &AcsForm,
) -> Result<Response, Refusal> {
    let org_id = provider.org_id;
    let base = effective_base_url(state, org_id).await?;
    let (sp_entity_id, acs_url) = names(&base, org_id, Some(&provider.alias));
    let now = Utc::now();
    let bad_request =
        |reason: &'static str| Refusal::new(reason, ApiError::new(StatusCode::BAD_REQUEST, reason));

    // 1. Validate XML signature, XXE, XSW, Issuer, Destination, Recipient, Audience, lifetime.
    let assertion = validate_saml_response(
        &form.saml_response,
        &SamlResponseValidationParams {
            idp_entity_id: &provider.entity_id,
            idp_x509_certs_pem: &provider.x509_certs_pem,
            sp_entity_id: &sp_entity_id,
            acs_url: &acs_url,
            expected_in_response_to: None,
            require_in_response_to: !provider.settings.allow_idp_initiated,
            want_assertions_signed: provider.want_assertions_signed,
            now,
            clock_skew_seconds: DEFAULT_SAML_CLOCK_SKEW_SECONDS,
        },
    )
    .map_err(|e| {
        Refusal::new(
            e.to_string(),
            ApiError::new(StatusCode::BAD_REQUEST, e.to_string()),
        )
    })?;

    // 2. The answer to a request is taken once, in the browser that made it.
    let secure = state.org_settings(org_id).await?.auth.secure_cookies;
    let request = match assertion.in_response_to.as_deref() {
        Some(id) => {
            if !federated::started_here(headers, FederatedFlow::Saml, id, secure) {
                return Err(bad_request(
                    "this sign-in was not started in this browser; start it again",
                ));
            }
            let consumed = state
                .saml
                .store
                .consume_auth_request(org_id, provider.id, id, now)
                .await
                .map_err(|e| internal_error("consuming SAML AuthnRequest", e))?;
            Some(consumed.ok_or_else(|| {
                bad_request("SAML InResponseTo is unknown, expired, or already used")
            })?)
        }
        // Validated above: the provider may sign in without being asked.
        None => None,
    };

    // The Web SSO profile requires it (section 4.1.4.2), and without it nobody
    // knows how old the sign-in is.
    let authn_instant = assertion.authn_instant.ok_or_else(|| {
        bad_request("the SAML assertion does not say when the user was authenticated")
    })?;
    let since = request.as_ref().and_then(|r| r.authenticated_since);
    let skew = Duration::seconds(DEFAULT_SAML_CLOCK_SKEW_SECONDS);
    if since.is_some_and(|since| authn_instant + skew < since) {
        return Err(bad_request(
            "the application asked for a new sign-in and the identity provider answered with an \
             earlier one",
        ));
    }

    // 3. An assertion is taken once, whatever it answers: its id is kept for
    //    longer than it is valid.
    let replay_until = assertion.accepted_until + REPLAY_MARGIN;
    let first_use = state
        .saml
        .store
        .record_assertion_id(org_id, provider.id, &assertion.assertion_id, replay_until)
        .await
        .map_err(|e| internal_error("recording SAML assertion replay guard", e))?;
    if !first_use {
        return Err(bad_request("SAML assertion has already been consumed"));
    }

    // 4. The application's request the sign-in is for must still be open. The
    //    browser's cookie does not come with a form another site posts, but
    //    this is the browser that request was checked against.
    let mut interaction = match request.as_ref().and_then(|r| r.interaction_id) {
        Some(id) => Some(
            interaction::load_bound(state, id, None)
                .await?
                .filter(|interaction| account::can_continue(interaction, org_id))
                .ok_or_else(|| {
                    bad_request("the sign-in request has expired: start again from the application")
                })?,
        ),
        None => None,
    };

    // 5. Find, link or provision the account, and check its standing.
    let began_at = evidence::begin(state).await?;
    let principal = assertion.principal(&provider.settings.principal);
    let subject = principal.ok_or_else(|| {
        bad_request("the SAML assertion does not say in one value of a usable length which user it is about")
    })?;
    let identity = upstream_identity(&assertion, subject);
    let resolved = account::resolve(
        state,
        ctx,
        &Voucher {
            org_id,
            provider: ProviderVersion {
                id: provider.id,
                updated_at: provider.updated_at,
            },
            alias: &provider.alias,
            issuer: &provider.entity_id,
            protocol: Protocol::Saml,
            policy: AccountResolutionPolicy {
                jit_provisioning: provider.jit_provisioning,
                link_by_verified_email: provider.settings.link_by_email,
                without_email: false,
            },
        },
        &identity,
    )
    .await?;
    let user_id = resolved.user_id;
    if resolved.provisioned
        && (identity.display_name.is_some()
            || assertion.given_name.is_some()
            || assertion.surname.is_some())
    {
        let profile = UserProfile {
            name: identity.display_name.clone(),
            given_name: assertion.given_name.clone(),
            family_name: assertion.surname.clone(),
            ..UserProfile::default()
        };
        state
            .provider
            .oidc
            .set_user_profile(user_id, &profile)
            .await
            .map_err(|e| internal_error("storing a provisioned user's profile", e))?;
    }

    // 6. The groups the provider decides about.
    group_sync::apply(state, ctx, provider, user_id, &assertion.groups).await?;

    // 7. Start the session and go on by a navigation, which carries cookies.
    let by_provider = Evidence::since(state, user_id, began_at)
        .await?
        .map(|evidence| evidence.by_provider(org_id, provider.id, Protocol::Saml));
    let held = match by_provider {
        Some(evidence) => evidence.check(state, user_id, Some(org_id)).await?,
        None => None,
    };
    let (Some(evidence), Some(held)) = (by_provider, held) else {
        evidence::record_ended(state, ctx, user_id, Some(org_id)).await;
        return Err(evidence::ended().into());
    };
    let mut signed_in = SignedIn {
        auth_time: now,
        amr: vec![AMR_FEDERATED.to_string(), "saml".to_string()],
        remember_me: interaction.as_ref().is_some_and(|i| i.state.remember_me),
        proof: held,
    };
    let waiting = interaction.as_ref();
    let started = account::start_session(state, ctx, org_id, user_id, &signed_in, waiting);
    let session = match started.await {
        Ok(session) => session,
        // The user is in a browser, with nothing here to go on to.
        Err(e) if waiting.is_none() && e.status() == StatusCode::FORBIDDEN => {
            let what = json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "reason": e.message(),
            });
            let event = AuditEventType::SamlLoginFailed;
            audit_saml(state, event, org_id, None, Some(user_id), ctx, what).await;
            let locale = render::locale_for(headers, &[], None);
            let key = "error.sign_in_elsewhere";
            let page =
                render::error_page(state, headers, Some(org_id), locale, "access_denied", key);
            let mut response = page.await;
            if let Some(request) = &request {
                let cookie = federated::clear_binding_cookie(
                    FederatedFlow::Saml,
                    &request.request_id,
                    secure,
                );
                response.headers_mut().append(header::SET_COOKIE, cookie);
            }
            return Ok(response);
        }
        Err(e) => return Err(e.into()),
    };
    // The session lasts from now on, but the user may have signed in to the
    // provider long before.
    signed_in.auth_time = authn_instant.min(now);
    let id = session.as_ref().map(|session| session.session_id);
    if let Some(id) = id {
        state
            .provider
            .oidc
            .set_session_authentication(id, signed_in.auth_time, &signed_in.amr)
            .await
            .map_err(|e| internal_error("recording the session's authentication", e))?;
    }
    if let Some(interaction) = &mut interaction {
        account::authenticate(state, interaction, org_id, user_id, id, signed_in, evidence).await?;
    }
    audit_saml(
        state,
        AuditEventType::SamlLoginSucceeded,
        org_id,
        Some(user_id),
        Some(user_id),
        ctx,
        json!({
            "providerId": provider.id,
            "alias": provider.alias,
            "entityId": provider.entity_id,
            "assertionId": assertion.assertion_id,
            "resolution": resolved.how,
            "idpInitiated": request.is_none(),
        }),
    )
    .await;
    if let Some(id) = id {
        crate::ssf::events::session_established(state, user_id, org_id, id, None).await;
    }

    // Where this server meant to go, for a request of its own.
    let target = match &request {
        Some(request) => request.relay_state.clone(),
        None => form.relay_state.as_deref().and_then(validate_return_to),
    };
    let mut cookies: Vec<_> = session.map(|session| session.cookie).into_iter().collect();
    if let Some(request) = &request {
        cookies.push(federated::clear_binding_cookie(
            FederatedFlow::Saml,
            &request.request_id,
            secure,
        ));
    }
    let response = crate::oauth::see_other(target.as_deref().unwrap_or("/"));
    let mut response = interaction::with_cookies(response, cookies);
    no_store(&mut response);
    Ok(response)
}

/// The user `subject` the assertion is about. Its email is an attribute, or the NameID
/// when its format says it is one; what merely looks like one is not. SAML
/// has no word for a verified email: whether the provider's is taken is the
/// administrator's decision (`linkByEmail`).
fn upstream_identity(
    assertion: &ValidatedSamlAssertion,
    subject: &str,
) -> VerifiedUpstreamIdentity {
    let email = assertion
        .email
        .as_deref()
        .or_else(|| {
            let named = assertion.name_id_format.as_deref() == Some(NAMEID_FORMAT_EMAIL)
                && assertion.name_id.contains('@');
            named.then_some(assertion.name_id.as_str())
        })
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let display_name = assertion.display_name.clone().or_else(|| {
        let names = [&assertion.given_name, &assertion.surname];
        let names: Vec<&str> = names.into_iter().flatten().map(String::as_str).collect();
        (!names.is_empty()).then(|| names.join(" "))
    });
    VerifiedUpstreamIdentity {
        subject: subject.to_string(),
        former_subject: None,
        email,
        email_verified: true,
        display_name,
        username: None,
        raw_claims: serde_json::Map::new(),
    }
}

pub(crate) fn random_nonce() -> String {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}
