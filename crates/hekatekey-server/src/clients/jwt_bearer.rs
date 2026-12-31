//! The token endpoint for OAuth clients, and the JWT-bearer authorization
//! grant (RFC 7523 §2.1) with the Identity Assertion JWT Authorization
//! Grant profile (ID-JAG).
//!
//! [`oauth_client_grant`] is what `POST /oauth/token` hands a request whose
//! client is an OAuth client (or whose grant is the JWT-bearer grant):
//!
//! - the client authenticates ([`super::authenticator`]);
//! - it must have registered the grant type (`unauthorized_client`
//!   otherwise);
//! - `client_credentials`: a confidential client gets an access token for
//!   its organization, with the scopes it registered (or the subset it
//!   asks for), as its service account
//!   ([`crate::keycloak::admin::service_accounts`]), whose id is `sub`: a
//!   UUID derived from the client id
//!   ([`hekatekey_identity::oauth_client::client_subject_uuid`]) unless an
//!   import brought one. A disabled service account gets no token.
//!   `client_id` is the client id. With `openid` in the request's `scope`
//!   an ID token comes too; a refresh token never does (RFC 6749 §4.4.3).
//! - `refresh_token`: delegated to the existing refresh grant.
//! - An agent's client (`crate::auth::agent_routes`) gets the agent's own
//!   token from `client_credentials` instead, within the agent's ceilings,
//!   and only while the agent is live.
//!
//! A client registered with `dpop_bound_access_tokens` must send a DPoP
//! proof with every token request (`invalid_dpop_proof` otherwise); with a
//! proof, whatever access token is issued is bound to its key (RFC 9449).
//! A client registered with `tls_client_certificate_bound_access_tokens`
//! must make every token request over mutual TLS (`invalid_request`
//! otherwise), and every access token it gets is bound to that
//! certificate (`cnf.x5t#S256`, RFC 8705 §3).
//! - `urn:ietf:params:oauth:grant-type:jwt-bearer`: see below.
//!
//! # The JWT-bearer grant
//!
//! A client of an organization exchanges an assertion issued by one of
//! the organization's trusted issuers (the `jwtBearerIssuers` organization
//! setting) for an access token of the user the assertion names:
//!
//! 1. The client must authenticate — this server requires client
//!    authentication for the grant (RFC 7523 §3.1 lets it), because the
//!    client's organization is what decides which issuers are trusted. A
//!    metadata document client belongs to no organization and cannot use
//!    it.
//! 2. The assertion must be exactly one JWT from a trusted issuer (exact
//!    `iss`), signed with its keys (inline or fetched from its `jwks_uri`,
//!    refetched once for rotation), in one of its algorithms, with `sub`,
//!    an `aud` of this server's issuer or token endpoint, a valid
//!    `exp`/`nbf`, and a `jti` never used before when it carries one (an
//!    ID-JAG must). An ID-JAG (`typ: oauth-id-jag+jwt`) must name the
//!    authenticated client in `client_id`.
//! 3. Account linking: the `(issuer, sub)` pair already linked to a user
//!    of the organization, else — when the issuer allows it — the active
//!    member whose email equals the assertion's `email` with
//!    `email_verified: true`, which links the pair for next time. Never a
//!    platform operator: an organization's issuer cannot vouch for one.
//! 4. The user must be an active member, neither blocked nor locked. The token carries
//!    what the member's role grants (narrowed by the client's registered
//!    `scope`, and by the request's `scope`, which must be a subset).
//! 5. The access token is backed by a server-side session and refresh
//!    family (so every revocation path applies), lasting as long as the
//!    access token; no refresh token is returned. Like every session an
//!    identity provider vouched for, it holds in this organization only
//!    (`crate::auth::federated`).
//!
//! Any problem with the assertion is `invalid_grant` (RFC 7523 §3.1).

use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::Response;
use chrono::{Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::client_assertion::{
    grant_issuer, single_jwt, verify_authorization_grant, AssertionError, AssertionRules,
};
use hekatekey_identity::jose::{JwsError, TimeRules, VerificationKeys};
use hekatekey_identity::oauth_client::{
    client_subject_uuid, OAuthClient, TokenEndpointAuthMethod, GRANT_AUTHORIZATION_CODE,
    GRANT_CLIENT_CREDENTIALS, GRANT_JWT_BEARER, GRANT_PASSWORD, GRANT_REFRESH_TOKEN,
};
use hekatekey_identity::protocol_mapper::SignIn;
use hekatekey_identity::refresh::{
    family_absolute_expiry, generate_refresh_token, hash_refresh_token, next_idle_expiry,
    NewRefreshFamily,
};
use hekatekey_identity::role::MemberStatus;
use hekatekey_identity::session::{NewSession, SessionLimits, SessionToken};
use hekatekey_identity::token::{parse_scope_string, AccessTokenGrant, TokenSubjectKind};
use serde_json::json;
use uuid::Uuid;

use super::authenticator::{
    authenticate, AuthEndpoint, AuthenticatedClient, ClientAuthError, PresentedCredentials,
};
use super::settings::{IssuerKeys, TrustedAssertionIssuer};
use crate::auth::evidence::{self, Evidence};
use crate::auth::federated::AMR_FEDERATED;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::required_actions;
use crate::auth::token_routes::{
    org_config, role_scopes, token_response, token_type_of, ClaimExtras, OAuthError, TokenConfig,
    TokenRequest, TokenResponse,
};
use crate::keycloak::claims::{service_account_notes, RealmContext, Source};
use crate::state::HekatekeyState;
use hekatekey_resource::dpop::VerifiedProof;

/// A [`ClientAuthError`] as the RFC 6749 §5.2 error the endpoints answer.
pub(crate) fn client_auth_error(e: ClientAuthError) -> OAuthError {
    match e {
        ClientAuthError::InvalidRequest(description) => OAuthError::invalid_request(description),
        ClientAuthError::InvalidClient { description, basic } => {
            let mut error = OAuthError::invalid_client(basic);
            error.description = description;
            error
        }
        ClientAuthError::RateLimited {
            status,
            description,
            headers,
        } => OAuthError::new(
            status,
            if status == StatusCode::TOO_MANY_REQUESTS {
                "too_many_requests"
            } else {
                "temporarily_unavailable"
            },
            description,
        )
        .with_headers(headers),
        ClientAuthError::Server {
            description,
            sealed,
        } => {
            let err = OAuthError::new(
                if sealed {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                },
                if sealed {
                    "temporarily_unavailable"
                } else {
                    "server_error"
                },
                description,
            );
            if sealed {
                let mut headers = axum::http::HeaderMap::new();
                headers.insert(
                    axum::http::header::RETRY_AFTER,
                    axum::http::HeaderValue::from_static("5"),
                );
                err.with_headers(headers)
            } else {
                err
            }
        }
    }
}

/// The scopes a client registered (its `scope` metadata), as far as they
/// are well-formed scope names.
pub(crate) fn registered_scopes(client: &OAuthClient) -> ScopeSet {
    ScopeSet::from_stored(
        &client
            .metadata
            .scope
            .as_deref()
            .unwrap_or_default()
            .split(' ')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>(),
    )
}

fn unauthorized_client(description: impl Into<String>) -> OAuthError {
    OAuthError::new(StatusCode::BAD_REQUEST, "unauthorized_client", description)
}

/// Whether the request proves what the client's tokens must be bound to.
pub(crate) fn require_sender_constraint(
    client: &AuthenticatedClient,
    proof: Option<&VerifiedProof>,
) -> Result<(), OAuthError> {
    // RFC 9449 §5.2.
    if client.client.metadata.requires_dpop() && proof.is_none() {
        return Err(OAuthError::dpop_required(
            "this client must send a DPoP proof (dpop_bound_access_tokens)",
        ));
    }
    // RFC 8705 §3.4.
    if client.missing_bound_certificate() {
        return Err(missing_certificate());
    }
    // FAPI 2.0 §5.3.2.1-3, -4, -5, -6, §5.4.1: FAPI clients authenticate with
    // private_key_jwt or mutual TLS, and every access token is
    // sender-constrained by a DPoP proof signed with PS256, ES256 or EdDSA,
    // or else by the TLS client certificate.
    if client.profile.is_fapi() {
        if !crate::fapi::is_fapi_auth_method(client.method) {
            return Err(OAuthError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "under the FAPI 2.0 profile clients authenticate with private_key_jwt or mutual TLS",
            ));
        }
        match proof {
            Some(proof) if !crate::fapi::is_fapi_algorithm_name(proof.alg.as_str()) => {
                return Err(OAuthError::dpop_required(
                    "under the FAPI 2.0 profile DPoP proofs are signed with PS256, ES256 or EdDSA",
                ))
            }
            Some(_) => {}
            None if client.certificate.is_none() => {
                return Err(OAuthError::invalid_request(
                    "under the FAPI 2.0 profile access tokens are sender-constrained: \
                     send a DPoP proof or make the request over mutual TLS",
                ))
            }
            None => {}
        }
    }
    Ok(())
}

/// A client registered for certificate-bound tokens asked without a TLS
/// client certificate.
pub(crate) fn missing_certificate() -> OAuthError {
    OAuthError::invalid_request(
        "this client must make token requests over mutual TLS \
         (tls_client_certificate_bound_access_tokens)",
    )
}

/// `POST /oauth/token` for an OAuth client. See the module doc comment.
pub(crate) async fn oauth_client_grant(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    credentials: &PresentedCredentials,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    let grant_type = request
        .grant_type
        .as_deref()
        .ok_or_else(|| OAuthError::invalid_request("grant_type is required"))?;
    let credentials = credentials.clone().with_client_context(client_ctx.clone());
    let client = Box::pin(authenticate(state, &credentials, AuthEndpoint::Token))
        .await
        .map_err(client_auth_error)?;
    let device = hekatekey_identity::device::GRANT_DEVICE_CODE;
    let ciba = hekatekey_identity::backchannel::GRANT_CIBA;
    match grant_type {
        GRANT_AUTHORIZATION_CODE
        | GRANT_CLIENT_CREDENTIALS
        | GRANT_JWT_BEARER
        | GRANT_REFRESH_TOKEN => {}
        g if g == device || g == ciba => {}
        // Whether the client may is `password_grant`'s to say. The same
        // for the UMA ticket grant: a resource server does not register it.
        GRANT_PASSWORD if crate::keycloak::current().is_some() => {}
        grant if grant == crate::keycloak::uma::GRANT && crate::keycloak::current().is_some() => {}
        _ => {
            return Err(OAuthError::new(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                format!("grant type {grant_type:?} is not supported for this client"),
            ))
        }
    }
    // CIBA: an agent's client may poll for the requests its agent made
    // without registering the grant (see `crate::oauth::ciba`).
    let agent_polls = grant_type == ciba
        && crate::auth::agent_routes::agent_for_client(state, &client.client)
            .await?
            .is_some();
    let says_itself =
        grant_type == GRANT_PASSWORD || grant_type == crate::keycloak::uma::GRANT || agent_polls;
    if !client.client.allows_grant(grant_type) && !says_itself {
        return Err(unauthorized_client(format!(
            "this client is not registered for the {grant_type} grant"
        )));
    }
    require_sender_constraint(&client, proof)?;
    if grant_type == crate::keycloak::uma::GRANT {
        return crate::keycloak::uma::ticket_grant(state, &client, request, proof).await;
    }
    let agent = crate::auth::agent_routes::agent_for_client(state, &client.client).await?;
    if grant_type == device {
        return Box::pin(crate::oauth::device::device_code_grant(
            state, client_ctx, &client, request, proof,
        ))
        .await;
    }
    if grant_type == ciba {
        return Box::pin(crate::oauth::ciba::ciba_grant(
            state, client_ctx, &client, request, proof,
        ))
        .await;
    }
    match (grant_type, agent) {
        (GRANT_CLIENT_CREDENTIALS, Some(agent)) => {
            Box::pin(crate::auth::agent_routes::agent_client_credentials(
                state, &agent, &client, request, proof,
            ))
            .await
        }
        (GRANT_CLIENT_CREDENTIALS, None) => {
            Box::pin(client_credentials(
                state, client_ctx, &client, request, proof,
            ))
            .await
        }
        (GRANT_PASSWORD, None) => {
            Box::pin(crate::oauth::password_grant::password_grant(
                state, client_ctx, &client, request, proof,
            ))
            .await
        }
        // The authorization-code grant and refresh tokens bound to this
        // client belong to the OpenID Provider (`crate::oauth::code_grant`).
        (GRANT_AUTHORIZATION_CODE, None) => {
            Box::pin(crate::oauth::code_grant::authorization_code_grant(
                state, client_ctx, &client, request, proof,
            ))
            .await
        }
        (GRANT_REFRESH_TOKEN, None) => {
            Box::pin(crate::oauth::code_grant::oauth_client_refresh(
                state, client_ctx, &client, request, proof,
            ))
            .await
        }
        (_, Some(_)) => Err(unauthorized_client(
            "an agent obtains tokens with client_credentials and token exchange only",
        )),
        (_, None) => Box::pin(jwt_bearer(state, client_ctx, &client, request, proof)).await,
    }
}

/// The scopes of a request without a user at hand, in a realm: the client
/// scopes asked for and the default ones, and the API scopes asked for
/// among `api` (all of them when none is asked for). `None` outside a realm.
async fn realm_scopes(
    client: &AuthenticatedClient,
    raw: Option<&str>,
    api: &ScopeSet,
) -> Result<Option<Vec<String>>, OAuthError> {
    let asked: Vec<String> = match raw {
        None => api.to_stored(),
        Some(raw) => raw.split_ascii_whitespace().map(str::to_string).collect(),
    };
    crate::keycloak::claims::requested_scopes(&client.client.client_id, &asked, |name| {
        api.allows(name)
    })
    .await
    .map_err(|e| OAuthError::server("the client's scopes", e))?
    .transpose()
    .map_err(|name| {
        OAuthError::invalid_scope(format!(
            "the scope `{}` is not available to this client",
            crate::oauth::authorize::sanitize_description(&name)
        ))
    })
}

/// The OpenID Connect scopes a client may ask for its own token, without
/// registering them: they release nothing but its service account's name.
const SERVICE_ACCOUNT_SCOPES: [&str; 3] = ["openid", "profile", "email"];

async fn client_credentials(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    client: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    if client.method == TokenEndpointAuthMethod::None {
        return Err(unauthorized_client(
            "a public client cannot use the client_credentials grant",
        ));
    }
    let org_id = client
        .client
        .org_id
        .ok_or_else(|| unauthorized_client("this client belongs to no organization"))?;
    let config = org_config(state, org_id).await?;
    let catalog = state
        .org_settings(org_id)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?
        .scope_catalog
        .scopes()
        .clone();
    let granted = registered_scopes(&client.client).intersect(&catalog);
    let in_realm = realm_scopes(client, request.scope.as_deref(), &granted).await?;
    let scopes = match (&in_realm, request.scope.as_deref()) {
        (Some(names), _) => ScopeSet::from_stored(names),
        (None, None) => granted,
        (None, Some(raw)) => {
            let requested = parse_scope_string(raw)
                .filter(|scopes| !scopes.is_empty())
                .ok_or_else(|| OAuthError::invalid_scope("malformed or empty scope"))?;
            let mut allowed = granted;
            for scope in requested
                .iter()
                .filter(|s| SERVICE_ACCOUNT_SCOPES.contains(&s.as_str()))
            {
                allowed.insert(scope.clone());
            }
            if !requested.is_subset_of(&allowed) {
                return Err(OAuthError::invalid_scope(
                    "the requested scope exceeds what this client is registered for",
                ));
            }
            requested
        }
    };
    let account = crate::keycloak::admin::service_accounts::ensure(state, &client.client)
        .await
        .map_err(|e| OAuthError::server("the client's service account", e))?;
    if let Some(account) = account.as_ref().filter(|a| !a.enabled) {
        // Keycloak's answer (`ClientCredentialsGrantType.java`).
        return Err(OAuthError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_request",
            format!("User '{}' disabled", account.username),
        ));
    }
    let subject = account.map_or_else(
        || client_subject_uuid(&client.client.client_id),
        |account| account.user_id,
    );
    let realm = match crate::keycloak::current() {
        Some(realm) => {
            let source = Source::load(&realm, &client.client.client_id, Some(subject))
                .await
                .map_err(|e| OAuthError::server("the client's scopes", e))?;
            RealmContext {
                sign_in: SignIn {
                    notes: service_account_notes(&source, client_ctx.ip_string()),
                    ..SignIn::default()
                },
                source: Some(Arc::new(source)),
                requested: in_realm,
                ..RealmContext::default()
            }
        }
        None => RealmContext::default(),
    };
    let openid = scopes.allows("openid");
    let audience = crate::auth::token_routes::requested_audience(
        state,
        &config,
        Some(org_id),
        &request.resource,
    )
    .await?;
    let (access_token, claims) = state
        .tokens
        .mint_with(
            crate::fapi::access_token_algorithm(
                client
                    .client
                    .metadata
                    .access_token_signed_response_alg
                    .as_deref(),
                config.access_token_alg(),
                config.settings.pqc_only,
            ),
            AccessTokenGrant {
                issuer: config.issuer.clone(),
                audience: config.audience(),
                kind: TokenSubjectKind::Client,
                subject,
                org_id,
                scopes,
                client_id: client.client.client_id.clone(),
                role: None,
                family_id: None,
                ttl: config.access_token_ttl_for(&client.lifetimes),
                more_audiences: Vec::new(),
                auth_time: None,
                acr: None,
                amr: None,
            },
            ClaimExtras {
                cnf_jkt: proof.map(|p| p.jkt.clone()),
                cnf_x5t: client.certificate_binding_with(proof.is_some()),
                audience: Some(audience),
                realm: realm.clone(),
                ..ClaimExtras::default()
            },
        )
        .await
        .map_err(|e| OAuthError::server("minting an access token", e))?;
    let id_token = if openid {
        Some(
            crate::oauth::code_grant::service_account_id_token(
                state,
                client,
                &config,
                &claims,
                &access_token,
                realm
                    .source
                    .as_deref()
                    .zip(realm.requested.as_deref())
                    .map(|(source, scopes)| (source, scopes, realm.sign_in.clone())),
            )
            .await?,
        )
    } else {
        None
    };
    Ok(token_response(TokenResponse {
        access_token,
        token_type: token_type_of(&claims),
        expires_in: claims.exp - claims.iat,
        refresh_token: None,
        scope: claims.scope,
        issued_token_type: None,
        id_token,
    }))
}

fn grant_error(e: AssertionError) -> OAuthError {
    OAuthError::invalid_grant(format!("the assertion is invalid: {e}"))
}

async fn jwt_bearer(
    state: &HekatekeyState,
    client_ctx: &ClientContext,
    client: &AuthenticatedClient,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    if client.method == TokenEndpointAuthMethod::None {
        return Err(unauthorized_client(
            "a public client cannot use the jwt-bearer grant",
        ));
    }
    let org_id = client.client.org_id.ok_or_else(|| {
        unauthorized_client("a client ID metadata document client cannot use the jwt-bearer grant")
    })?;
    let raw = request
        .assertion
        .as_deref()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| OAuthError::invalid_request("assertion is required"))?;
    let jws = single_jwt(raw).map_err(grant_error)?;
    let settings = state
        .org_settings(org_id)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    let issuer_name =
        grant_issuer(&jws).ok_or_else(|| grant_error(AssertionError::UntrustedIssuer))?;
    let issuer: &TrustedAssertionIssuer = settings
        .clients
        .jwt_bearer_issuers
        .iter()
        .find(|trusted| trusted.issuer == issuer_name)
        .ok_or_else(|| grant_error(AssertionError::UntrustedIssuer))?;
    if !issuer.allowed_clients.is_empty()
        && !issuer
            .allowed_clients
            .iter()
            .any(|allowed| allowed == &client.client.client_id)
    {
        return Err(unauthorized_client(
            "this client may not present assertions from that issuer",
        ));
    }
    // Keycloak requires the identity-provider alias. This server has the
    // assertion issuer, so the list is compared to `iss`. Absent does not
    // limit the grant.
    if let Some(allowed) = client
        .client
        .metadata
        .jwt_authorization_grant_idp
        .as_deref()
    {
        if !hekatekey_identity::keycloak_client::cfg_delimiter_contains(allowed, &issuer_name) {
            return Err(OAuthError::invalid_grant(
                "Identity Provider is not allowed for the client",
            ));
        }
    }
    // Keycloak keys this map by the identity-provider alias. This server
    // looks up the assertion issuer. A matching list replaces the issuer
    // and the token endpoint. No matching key, and an absent attribute,
    // keep those defaults. Bad JSON refuses before the signature check.
    let custom_audiences = match client
        .client
        .metadata
        .jwt_authorization_grant_audience
        .as_deref()
    {
        Some(raw) => {
            hekatekey_identity::keycloak_client::jwt_grant_audience_list(raw, &issuer_name)
                .map_err(OAuthError::invalid_grant)?
        }
        None => None,
    };
    let restrict_audiences = custom_audiences.is_some();
    let config = org_config(state, org_id).await?;
    let now = Utc::now();
    let audiences = match custom_audiences {
        Some(list) => list,
        None => {
            let mut audiences = vec![config.issuer.clone(), config.endpoint("/oauth/token")];
            if let Some(alias) = &config.settings.mtls.base_url {
                audiences.push(format!("{alias}/oauth/token"));
            }
            audiences
        }
    };
    let mut allowed_algs = issuer.algorithms.clone();
    if config.settings.pqc_only {
        allowed_algs.retain(|alg| alg.is_post_quantum());
    }
    let rules = AssertionRules {
        audiences,
        allowed_algs,
        time: TimeRules {
            now,
            leeway_seconds: config.clock_leeway().num_seconds(),
            require_exp: true,
            max_lifetime_seconds: Some(settings.clients.assertion_max_lifetime.num_seconds()),
        },
        require_jti: false,
        audience_as_string: false,
    };
    let claimed = jws
        .unverified_claims()
        .ok()
        .and_then(|claims| claims.get("client_id")?.as_str().map(str::to_string));
    let presenting =
        crate::keycloak::client_ids::named_in(&client.client.client_id, claimed.as_deref())
            .await
            .map_err(|e| OAuthError::server("client lookup", e))?;
    let presenting = Some(presenting.as_str());
    let verified = match &issuer.keys {
        IssuerKeys::Inline(keys) => verify_authorization_grant(
            &jws,
            &issuer.issuer,
            VerificationKeys::Public(keys),
            &rules,
            presenting,
        ),
        IssuerKeys::Remote(uri) => {
            let mut result = Err(AssertionError::Jws(JwsError::NoMatchingKey));
            for force in [false, true] {
                let keys = state
                    .oauth
                    .remote_keys
                    .get(
                        state.oauth.fetcher.as_ref(),
                        uri,
                        force,
                        settings.clients.jwks_fetch_timeout,
                    )
                    .await
                    .map_err(|e| OAuthError::invalid_grant(format!("the issuer's keys: {e}")))?;
                result = verify_authorization_grant(
                    &jws,
                    &issuer.issuer,
                    VerificationKeys::Public(&keys),
                    &rules,
                    presenting,
                );
                if !matches!(
                    result,
                    Err(AssertionError::Jws(
                        JwsError::NoMatchingKey | JwsError::BadSignature
                    ))
                ) {
                    break;
                }
            }
            result
        }
    };
    // Keycloak checks any allowed audience first, then refuses more than
    // one. That second check applies only when this client's list names
    // the assertion issuer. The default grant still accepts any match.
    let grant = match verified {
        Err(AssertionError::WrongAudience) if restrict_audiences => {
            return Err(OAuthError::invalid_grant("Invalid token audience"));
        }
        other => other.map_err(grant_error)?,
    };
    if restrict_audiences {
        let presented = match grant.claims.get("aud") {
            Some(serde_json::Value::String(_)) => 1,
            Some(serde_json::Value::Array(items)) => items.len(),
            _ => 0,
        };
        if presented > 1 {
            return Err(OAuthError::invalid_grant("Multiple audiences not allowed"));
        }
    }
    if grant.id_jag && !issuer.id_jag {
        return Err(OAuthError::invalid_grant(
            "identity assertion grants from this issuer are not accepted",
        ));
    }
    if let Some(jti) = &grant.jti {
        let first_use = state
            .oauth
            .replay
            .record(
                &format!("grant:{org_id}:{}", grant.issuer),
                jti,
                rules.time.accepted_until(grant.exp),
            )
            .await
            .map_err(|e| OAuthError::server("recording an assertion", e))?;
        if !first_use {
            return Err(grant_error(AssertionError::Replayed));
        }
    }

    let began_at = evidence::begin(state)
        .await
        .map_err(|_| OAuthError::server("reading the clock", "the storage did not answer"))?;
    // Account linking: the linked subject, else a verified email.
    let federation = &state.oauth.federation;
    let linked = federation
        .find(org_id, &grant.issuer, &grant.subject)
        .await
        .map_err(|e| OAuthError::server("looking up a linked account", e))?;
    let user_id = match linked {
        Some(user_id) => user_id,
        None => {
            let email = grant
                .email
                .as_deref()
                .filter(|_| issuer.link_by_email && grant.email_verified)
                .ok_or_else(|| {
                    OAuthError::invalid_grant(
                        "no account of this organization is linked to the assertion's subject",
                    )
                })?;
            let user_id = federation
                .member_by_email(org_id, email)
                .await
                .map_err(|e| OAuthError::server("looking up a member", e))?
                .ok_or_else(|| {
                    OAuthError::invalid_grant(
                        "no member of this organization has the assertion's email",
                    )
                })?;
            refuse_operator(state, user_id).await?;
            let user_id = federation
                .link(org_id, &grant.issuer, &grant.subject, user_id)
                .await
                .map_err(|e| OAuthError::server("linking an account", e))?;
            let linked = client_ctx
                .event(AuditEventType::BrokerIdentityLinked)
                .org(org_id)
                .actor_user(user_id)
                .target_user(user_id)
                .metadata(json!({
                    "issuer": grant.issuer,
                    "subject": grant.subject,
                    "clientId": client.client.client_id,
                }));
            login_hardening::record(state, linked).await;
            user_id
        }
    };
    let membership = state
        .orgs
        .get_membership(org_id, user_id)
        .await
        .ok()
        .filter(|m| m.status == MemberStatus::Active)
        .ok_or_else(|| OAuthError::invalid_grant("the user is not an active member"))?;
    // A linked account may have become an operator since.
    refuse_operator(state, user_id).await?;
    if crate::auth::admin_routes::access_blocked(state, Some(user_id), org_id)
        .await
        .map_err(|_| OAuthError::server("checking access", "access check failed"))?
    {
        return Err(OAuthError::invalid_grant(
            "the user may not act in this organization",
        ));
    }
    // As at any identity provider's sign-in.
    if login_hardening::is_locked_at(state, user_id, org_id, client_ctx)
        .await
        .map_err(|_| OAuthError::server("checking the lockout", "lockout check failed"))?
    {
        return Err(OAuthError::invalid_grant("the account is locked"));
    }
    let demands = required_actions::demands(state, org_id, user_id, &[])
        .await
        .map_err(|_| OAuthError::server("reading required actions", "lookup failed"))?;
    if !demands.asked.is_empty() {
        return Err(OAuthError::invalid_grant(required_actions::NOT_SET_UP));
    }

    // Scopes: the role's, narrowed by the client's registration and the
    // request.
    let mut granted = role_scopes(state, org_id, membership.role)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    granted = if client.client.metadata.scope.is_some() {
        granted.intersect(&registered_scopes(&client.client))
    } else {
        // What it never registered, it may still ask for, but not to
        // administer the organization.
        let scopes = granted.to_stored();
        ScopeSet::from_stored(
            &scopes
                .iter()
                .filter(|scope| !super::is_administrative_scope(scope))
                .collect::<Vec<_>>(),
        )
    };
    // The assertion's own `scope` is the most that its issuer grants.
    let vouched = match grant.scope.as_deref() {
        None => None,
        Some(raw) => Some(
            parse_scope_string(raw)
                .ok_or_else(|| OAuthError::invalid_scope("malformed scope in the assertion"))?,
        ),
    };
    let requested = request.scope.as_deref().or(grant.scope.as_deref());
    if let Some(vouched) = vouched {
        // In a realm too, where the names include client scopes.
        let named = requested.unwrap_or_default().split_ascii_whitespace();
        if named.into_iter().any(|name| !vouched.allows(name)) {
            return Err(OAuthError::invalid_scope(
                "the requested scope exceeds the assertion's `scope`",
            ));
        }
    }
    let in_realm = realm_scopes(client, requested, &granted).await?;
    let scopes = match (&in_realm, requested) {
        (Some(names), _) => ScopeSet::from_stored(names),
        (None, None) => granted,
        (None, Some(raw)) => {
            let requested = parse_scope_string(raw)
                .ok_or_else(|| OAuthError::invalid_scope("malformed scope"))?;
            if !requested.is_subset_of(&granted) {
                return Err(OAuthError::invalid_scope(
                    "the requested scope exceeds what the user and client may hold",
                ));
            }
            requested
        }
    };

    // A session and family behind the token, as long as the token, which a
    // session of the organization must be able to last. Nobody uses this one.
    let limits = config.settings.sessions.session(false);
    let ttl = config
        .access_token_ttl_for(&client.lifetimes)
        .min(limits.idle.unwrap_or(limits.max))
        .min(limits.max);
    let ended = || OAuthError::invalid_grant("the user was signed out meanwhile");
    let failed = |e: crate::ApiError| OAuthError::server("reading the account", e.message());
    let evidence = Evidence::since(state, user_id, began_at).await;
    let evidence = evidence.map_err(failed)?.ok_or_else(ended)?;
    let held = evidence.check(state, user_id, Some(org_id)).await;
    let held = held.map_err(failed)?.ok_or_else(ended)?;
    let session = state.sessions.create_session(NewSession {
        // Nobody holds the token: this session has no browser.
        session_id: SessionToken::generate().session_id(),
        user_id,
        org_id,
        limits: SessionLimits::lasting(ttl),
        ip_address: None,
        user_agent: Some("jwt-bearer grant"),
        proof: held.proof(),
    });
    let session = session
        .await
        .map_err(|e| OAuthError::server("starting a session", e))?
        .ok_or_else(ended)?;
    state
        .provider
        .oidc
        .set_session_authentication(session.session_id, now, &[AMR_FEDERATED.to_string()])
        .await
        .map_err(|e| OAuthError::server("recording the session's authentication", e))?;
    required_actions::record_not_asked(state, client_ctx, org_id, user_id, &demands.not_asked)
        .await;
    let policy = config
        .settings
        .sessions
        .refresh(false, false, &client.lifetimes);
    let absolute = family_absolute_expiry(now, policy, session.expires_at);
    let unreturned = generate_refresh_token();
    let family = state
        .tokens
        .refresh
        .create_family(
            NewRefreshFamily {
                org_id,
                user_id,
                session_id: session.session_id,
                scopes: scopes.clone(),
                absolute_expires_at: absolute,
                // Bound to the client that exchanged the assertion.
                client_id: client.client.client_id.clone(),
                offline: false,
                context: None,
            },
            &hash_refresh_token(&unreturned),
            next_idle_expiry(now, Duration::zero(), absolute),
        )
        .await
        .map_err(|e| OAuthError::server("starting a token family", e))?;
    let audience = crate::auth::token_routes::requested_audience(
        state,
        &config,
        Some(org_id),
        &request.resource,
    )
    .await?;
    let (access_token, claims) = state
        .tokens
        .mint_with(
            crate::fapi::access_token_algorithm(
                client
                    .client
                    .metadata
                    .access_token_signed_response_alg
                    .as_deref(),
                config.access_token_alg(),
                config.settings.pqc_only,
            ),
            AccessTokenGrant {
                issuer: config.issuer.clone(),
                audience: config.audience(),
                kind: TokenSubjectKind::User,
                subject: user_id,
                org_id,
                scopes,
                client_id: client.client.client_id.clone(),
                role: Some(membership.role),
                family_id: Some(family.family_id),
                ttl: TokenConfig::within(ttl, absolute),
                more_audiences: Vec::new(),
                auth_time: None,
                acr: None,
                amr: None,
            },
            ClaimExtras {
                cnf_jkt: proof.map(|p| p.jkt.clone()),
                cnf_x5t: client.certificate_binding_with(proof.is_some()),
                audience: Some(audience),
                realm: RealmContext {
                    requested: in_realm,
                    ..RealmContext::default()
                },
                ..ClaimExtras::default()
            },
        )
        .await
        .map_err(|e| OAuthError::server("minting an access token", e))?;
    login_hardening::record(
        state,
        client_ctx
            .event(AuditEventType::TokenIssued)
            .org(org_id)
            .actor_user(user_id)
            .metadata(json!({
                "grant": GRANT_JWT_BEARER,
                "clientId": client.client.client_id,
                "issuer": grant.issuer,
                "subject": grant.subject,
                "familyId": family.family_id,
                "jti": claims.jti,
            })),
    )
    .await;
    Ok(token_response(TokenResponse {
        access_token,
        token_type: token_type_of(&claims),
        expires_in: claims.exp - claims.iat,
        refresh_token: None,
        scope: claims.scope,
        issued_token_type: None,
        id_token: None,
    }))
}

/// Operators run the deployment: an organization's issuer never speaks for
/// one.
async fn refuse_operator(state: &HekatekeyState, user_id: Uuid) -> Result<(), OAuthError> {
    let operator = state
        .storage
        .admin
        .is_platform_admin(user_id)
        .await
        .map_err(|e| OAuthError::server("checking platform operator", e))?;
    if operator {
        return Err(OAuthError::invalid_grant(
            "a platform operator signs in directly",
        ));
    }
    Ok(())
}
