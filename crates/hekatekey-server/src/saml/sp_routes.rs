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
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::oidc::UserProfile;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::idp::{post_binding_csp, render_post_binding_html};
use hekatekey_identity::saml::metadata::generate_sp_metadata;
use hekatekey_identity::saml::models::SamlAuthRequestRecord;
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

use super::{audit_saml, effective_base_url, resolve_org};
use crate::auth::admin_routes::access_blocked;
use crate::auth::federated::{self, FederatedFlow, AMR_FEDERATED};
use crate::auth::login_hardening::ClientContext;
use crate::auth::sign_in_name;
use crate::oauth::no_store;
use crate::state::HekatekeyState;
use crate::ui::render;
use crate::{internal_error, ApiError, ErrorResponse};

const AUTHN_REQUEST_TTL_MINUTES: i64 = 10;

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
    let (org_id, org_ref) = resolve_org(&state, &org).await?;
    let base = effective_base_url(&state, org_id).await?;
    let entity_id = format!("{base}/saml/{org_ref}/metadata");
    let acs_url = match query
        .alias
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(alias) => format!("{base}/saml/{org_ref}/{alias}/acs"),
        None => format!("{base}/saml/{org_ref}/acs"),
    };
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
    )
)]
pub async fn sp_login(
    State(state): State<HekatekeyState>,
    Path((org, alias)): Path<(String, String)>,
    Query(query): Query<SpLoginQuery>,
) -> Result<Response, ApiError> {
    let (org_id, org_ref) = resolve_org(&state, &org).await?;
    let provider = state
        .saml
        .store
        .get_provider_by_alias(org_id, &alias)
        .await
        .map_err(|e| internal_error("loading SAML provider", e))?
        .filter(|p| p.enabled)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML identity provider not found"))?;

    let base = effective_base_url(&state, org_id).await?;
    let sp_entity_id = format!("{base}/saml/{org_ref}/metadata");
    let acs_url = format!("{base}/saml/{org_ref}/{alias}/acs");

    let now = Utc::now();
    let request_id = generate_saml_id();
    let safe_relay = query
        .relay_state
        .as_deref()
        .and_then(sanitize_relay_state)
        .map(str::to_string);

    state
        .saml
        .store
        .store_auth_request(&SamlAuthRequestRecord {
            request_id: request_id.clone(),
            org_id,
            provider_id: provider.id,
            relay_state: safe_relay.clone(),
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

    let authn_xml = build_authn_request(&AuthnRequestParams {
        id: &request_id,
        issue_instant: now,
        destination: &provider.sso_url,
        acs_url: &acs_url,
        sp_entity_id: &sp_entity_id,
        name_id_format: &provider.name_id_format,
        force_authn: false,
    });

    if query
        .binding
        .as_deref()
        .is_some_and(|b| b.eq_ignore_ascii_case("post"))
    {
        let payload = encode_post_binding(&authn_xml);
        let nonce = random_nonce();
        let html = render_post_binding_html(
            &provider.sso_url,
            "SAMLRequest",
            &payload,
            safe_relay.as_deref(),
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

    let redirect_url =
        encode_redirect_binding(&provider.sso_url, &authn_xml, safe_relay.as_deref())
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
/// the user, issue an `HttpOnly SameSite=Lax` session cookie, and record an audit event.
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
    )
)]
pub async fn sp_acs(
    State(state): State<HekatekeyState>,
    Path((org, alias)): Path<(String, String)>,
    ctx: ClientContext,
    headers: HeaderMap,
    Form(form): Form<AcsForm>,
) -> Result<Response, ApiError> {
    let (org_id, org_ref) = resolve_org(&state, &org).await?;
    let provider = state
        .saml
        .store
        .get_provider_by_alias(org_id, &alias)
        .await
        .map_err(|e| internal_error("loading SAML provider", e))?
        .filter(|p| p.enabled)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML identity provider not found"))?;

    let base = effective_base_url(&state, org_id).await?;
    let sp_entity_id = format!("{base}/saml/{org_ref}/metadata");
    let acs_url = format!("{base}/saml/{org_ref}/{alias}/acs");
    let now = Utc::now();

    // 1. Validate XML signature, XXE, XSW, Issuer, Destination, Recipient, Audience, lifetime.
    let assertion = match validate_saml_response(
        &form.saml_response,
        &SamlResponseValidationParams {
            idp_entity_id: &provider.entity_id,
            idp_x509_certs_pem: &provider.x509_certs_pem,
            sp_entity_id: &sp_entity_id,
            acs_url: &acs_url,
            expected_in_response_to: None,
            require_in_response_to: true,
            want_assertions_signed: provider.want_assertions_signed,
            now,
            clock_skew_seconds: DEFAULT_SAML_CLOCK_SKEW_SECONDS,
        },
    ) {
        Ok(a) => a,
        Err(err) => {
            audit_saml(
                &state,
                AuditEventType::SamlLoginFailed,
                org_id,
                None,
                None,
                &ctx,
                json!({
                    "providerId": provider.id,
                    "alias": provider.alias,
                    "reason": err.to_string(),
                }),
            )
            .await;
            return Err(ApiError::new(StatusCode::BAD_REQUEST, err.to_string()));
        }
    };

    // 2. Enforce single-use InResponseTo request consumption (replay protection).
    let in_response_to = assertion
        .in_response_to
        .as_deref()
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "missing InResponseTo"))?;
    let secure = state.org_settings(org_id).await?.auth.secure_cookies;
    if !federated::started_here(&headers, FederatedFlow::Saml, in_response_to, secure) {
        audit_saml(
            &state,
            AuditEventType::SamlLoginFailed,
            org_id,
            None,
            None,
            &ctx,
            json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "reason": "the sign-in was not started in this browser",
            }),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "this sign-in was not started in this browser; start it again",
        ));
    }
    let consumed = state
        .saml
        .store
        .consume_auth_request(org_id, provider.id, in_response_to, now)
        .await
        .map_err(|e| internal_error("consuming SAML AuthnRequest", e))?;
    let Some(req_record) = consumed else {
        audit_saml(
            &state,
            AuditEventType::SamlLoginFailed,
            org_id,
            None,
            None,
            &ctx,
            json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "reason": "unknown, expired, or replayed InResponseTo",
            }),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "SAML InResponseTo is unknown, expired, or already used",
        ));
    };

    // 3. Secondary replay protection on the assertion ID itself.
    let replay_until = assertion.not_on_or_after.max(now + Duration::minutes(10));
    let first_use = state
        .saml
        .store
        .record_assertion_id(org_id, provider.id, &assertion.assertion_id, replay_until)
        .await
        .map_err(|e| internal_error("recording SAML assertion replay guard", e))?;
    if !first_use {
        audit_saml(
            &state,
            AuditEventType::SamlLoginFailed,
            org_id,
            None,
            None,
            &ctx,
            json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "reason": "replayed assertion ID",
            }),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "SAML assertion has already been consumed",
        ));
    }

    // 4. Resolve federated identity or JIT-provision the user & membership.
    let email = assertion
        .email
        .as_deref()
        .or_else(|| {
            assertion
                .name_id
                .contains('@')
                .then_some(assertion.name_id.as_str())
        })
        .map(|s| s.trim().to_ascii_lowercase());

    let display_name = assertion.display_name.clone().or_else(|| {
        match (&assertion.given_name, &assertion.surname) {
            (Some(g), Some(s)) => Some(format!("{g} {s}")),
            (Some(g), None) => Some(g.clone()),
            (None, Some(s)) => Some(s.clone()),
            (None, None) => None,
        }
    });

    let mut user_id = state
        .storage
        .federated_identities
        .find(org_id, &provider.entity_id, &assertion.name_id)
        .await
        .map_err(|e| internal_error("looking up federated SAML identity", e))?;

    if user_id.is_none() {
        if let Some(ref email_addr) = email {
            if let Some(existing_member) = state
                .storage
                .federated_identities
                .member_by_email(org_id, email_addr)
                .await
                .map_err(|e| internal_error("looking up member by email", e))?
            {
                let linked = state
                    .storage
                    .federated_identities
                    .link(
                        org_id,
                        &provider.entity_id,
                        &assertion.name_id,
                        existing_member,
                    )
                    .await
                    .map_err(|e| internal_error("linking federated SAML identity", e))?;
                user_id = Some(linked);
            } else if provider.jit_provisioning {
                // An account that exists outside this organization joins by
                // accepting an invitation, never on this provider's word.
                match state.orgs.get_user_by_email(email_addr).await {
                    Ok(_) => {
                        audit_saml(
                            &state,
                            AuditEventType::SamlLoginFailed,
                            org_id,
                            None,
                            None,
                            &ctx,
                            json!({
                                "providerId": provider.id,
                                "alias": provider.alias,
                                "reason": "the account exists outside this organization",
                            }),
                        )
                        .await;
                        return Err(ApiError::new(
                            StatusCode::FORBIDDEN,
                            "no matching user in this organization; ask for an invitation",
                        ));
                    }
                    Err(e) if e.is_not_found() => {}
                    Err(e) => return Err(internal_error("looking up user by email", e)),
                }
                if sign_in_name::taken_by_a_member(&state, org_id, email_addr).await? {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "this email is another member's user name in this organization",
                    ));
                }
                let created = state
                    .orgs
                    .upsert_user(Uuid::now_v7(), Some(email_addr), display_name.as_deref())
                    .await
                    .map_err(|e| internal_error("JIT provisioning SAML user", e))?
                    .user_id;
                state
                    .orgs
                    .add_member(org_id, created, Role::Member, MemberStatus::Active)
                    .await
                    .map_err(|e| internal_error("JIT adding SAML member", e))?;
                let linked = state
                    .storage
                    .federated_identities
                    .link(org_id, &provider.entity_id, &assertion.name_id, created)
                    .await
                    .map_err(|e| internal_error("linking JIT SAML user", e))?;
                if assertion.given_name.is_some()
                    || assertion.surname.is_some()
                    || display_name.is_some()
                {
                    let profile = UserProfile {
                        name: display_name.clone(),
                        given_name: assertion.given_name.clone(),
                        family_name: assertion.surname.clone(),
                        ..UserProfile::default()
                    };
                    let _ = state.provider.oidc.set_user_profile(linked, &profile).await;
                }
                user_id = Some(linked);
            }
        }
    }

    let Some(user_id) = user_id else {
        audit_saml(
            &state,
            AuditEventType::SamlLoginFailed,
            org_id,
            None,
            None,
            &ctx,
            json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "reason": "user not found and JIT provisioning is disabled or email missing",
            }),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "no matching user in this organization and JIT provisioning is not available",
        ));
    };

    // 5. Verify membership is active and not disabled/suspended.
    let membership = state
        .orgs
        .get_membership(org_id, user_id)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::FORBIDDEN,
                "user is not a member of this organization",
            )
        })?;
    if membership.status != MemberStatus::Active
        || access_blocked(&state, Some(user_id), org_id).await?
    {
        audit_saml(
            &state,
            AuditEventType::SamlLoginFailed,
            org_id,
            None,
            Some(user_id),
            &ctx,
            json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "reason": "account or organization access is suspended or disabled",
            }),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "account or organization access is suspended",
        ));
    }

    // 6. Optional JIT group sync: match or create org groups named in assertion.groups.
    if provider.jit_provisioning && !assertion.groups.is_empty() {
        if let Ok(existing_groups) = state.storage.groups.list_groups_for_org(org_id).await {
            for group_name in &assertion.groups {
                let target_group_id = match existing_groups
                    .iter()
                    .find(|g| g.name.eq_ignore_ascii_case(group_name))
                {
                    Some(g) => Some(g.group_id),
                    None => state
                        .storage
                        .groups
                        .create_group(org_id, group_name, None)
                        .await
                        .ok()
                        .map(|g| g.group_id),
                };
                if let Some(gid) = target_group_id {
                    let _ = state
                        .storage
                        .groups
                        .add_group_member(org_id, gid, user_id)
                        .await;
                }
            }
        }
    }

    // 7. Create session, record authentication AMR, emit audit event, and set HttpOnly SameSite=Lax cookie.
    let started = crate::auth::routes::start_oidc_session(
        &state,
        user_id,
        org_id,
        &ctx,
        now,
        &[AMR_FEDERATED.to_string(), "saml".to_string()],
        false,
    )
    .await;
    let session = match started {
        Ok(session) => session,
        // The user is in a browser, with nothing here to go on to.
        Err(e) if e.status() == StatusCode::FORBIDDEN => {
            let what = json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "reason": e.message(),
            });
            let event = AuditEventType::SamlLoginFailed;
            audit_saml(&state, event, org_id, None, Some(user_id), &ctx, what).await;
            let locale = render::locale_for(&headers, &[], None);
            let key = "error.sign_in_elsewhere";
            let page =
                render::error_page(&state, &headers, Some(org_id), locale, "access_denied", key);
            let mut response = page.await;
            response.headers_mut().append(
                header::SET_COOKIE,
                federated::clear_binding_cookie(FederatedFlow::Saml, in_response_to, secure),
            );
            return Ok(response);
        }
        Err(e) => return Err(e),
    };

    audit_saml(
        &state,
        AuditEventType::SamlLoginSucceeded,
        org_id,
        Some(user_id),
        Some(user_id),
        &ctx,
        json!({
            "providerId": provider.id,
            "alias": provider.alias,
            "entityId": provider.entity_id,
            "assertionId": assertion.assertion_id,
        }),
    )
    .await;

    let redirect_target = form
        .relay_state
        .as_deref()
        .and_then(sanitize_relay_state)
        .or_else(|| {
            req_record
                .relay_state
                .as_deref()
                .and_then(sanitize_relay_state)
        })
        .unwrap_or("/");

    let mut response = StatusCode::SEE_OTHER.into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, session.cookie);
    response.headers_mut().append(
        header::SET_COOKIE,
        federated::clear_binding_cookie(FederatedFlow::Saml, in_response_to, secure),
    );
    if let Ok(loc) = HeaderValue::from_str(redirect_target) {
        response.headers_mut().insert(header::LOCATION, loc);
    }
    no_store(&mut response);
    Ok(response)
}

/// Only accept safe relative path RelayState values (starting with `/` and not `//` or `/\`)
/// to prevent open-redirect attacks after ACS sign-in.
fn sanitize_relay_state(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.starts_with('/')
        && !trimmed.starts_with("//")
        && !trimmed.starts_with("/\\")
        && !trimmed.chars().any(|c| c.is_control())
    {
        Some(trimmed)
    } else {
        None
    }
}

pub(crate) fn random_nonce() -> String {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}
