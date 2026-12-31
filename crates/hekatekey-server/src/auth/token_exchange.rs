//! OAuth 2.0 Token Exchange (RFC 8693) at `POST /oauth/token` with
//! `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`.
//!
//! # Inputs
//!
//! - `subject_token` + `subject_token_type`: an access token of this
//!   deployment (`...:access_token`, or `...:jwt` for one), a refresh token
//!   (`...:refresh_token`, only when the `tokenExchange.acceptRefreshTokens`
//!   setting is on), or an ID token of this deployment (`...:id_token`, or
//!   `...:jwt` for a JWT that is not an access token). Every check that
//!   decides whether the token is live applies: signature, issuer, expiry,
//!   the denylist, the refresh family, membership, and the kill switch of
//!   every agent in its chain.
//! - `actor_token` + `actor_token_type` (optional): an access token of the
//!   party that will act — an agent, which must be the client making the
//!   request.
//! - `resource` / `audience` (repeatable), `scope`, `requested_token_type`
//!   (`...:access_token`; `...:id-jag` is recognized and refused for now).
//!   On a realm, `...:id_token` is issued for the holder's own access token:
//!   the ID token is the `access_token` field, `token_type` is `N_A`, and
//!   `issued_token_type` is the ID token type. `...:refresh_token` is issued
//!   only when the client attribute
//!   `standard.token.exchange.enableRefreshRequestedTokenType` is exactly
//!   `SAME_SESSION`, `use.refresh.tokens` is on, and the subject is that
//!   same client's live online session. The new refresh token is another
//!   family of that session. It keeps the scopes, audiences and
//!   authorization details of the token just issued, and the client
//!   certificate when that token is bound to one. A later refresh that names
//!   a subset of those scopes issues only that subset. Neither token
//!   outlives the subject token.
//!
//! # What gets issued
//!
//! Always an access token for the subject, never more than the subject
//! token: its scope a subset of the subject token's (and of the acting
//! agent's ceiling), its audience a subset of the subject token's (a token
//! for the deployment as a whole may be narrowed to any registered
//! resource; under a realm, `audience` may also name a client id the
//! subject token already carries, which is Keycloak's standard token
//! exchange, and that parameter does not add a client the token does not
//! already name), its lifetime no longer than the subject token's. Which of
//! three cases applies depends on who asks:
//!
//! - **Downscoping** — the token's own holder (the client it was issued to,
//!   or, for a DPoP-bound token, whoever proves its key) narrows it. The
//!   delegation chain, if any, is kept. With the `requested_actor`
//!   extension (an agent id) the result is instead a short-lived,
//!   unbound token only good for token exchange (`aud` = the token
//!   endpoint) whose `may_act` names that agent: how a user hands an agent
//!   the right to act for them without handing over their own token. Only
//!   that agent can exchange it, for no more than the audience of the token
//!   it was made from (`may_act.aud`, when that is not the deployment as a
//!   whole).
//! - **Delegation** — an agent (named by `actor_token`, or the agent
//!   authenticating when it does not hold the subject token) obtains a
//!   token for the subject with an `act` claim naming it, nesting any
//!   earlier actors (user → agent → sub-agent). It must be allowed to act
//!   for the subject by BOTH its organization's policy (the agent's
//!   `mayActFor`: its sponsor, any member, or nobody) and the subject
//!   token's `may_act`, when it has one; the chain may not exceed
//!   `tokenExchange.maxDelegationDepth`. Decisions consider the subject and
//!   the current actor only; earlier actors are history (RFC 8693 §4.1).
//! - **Impersonation** — any other client obtaining a token for the subject
//!   without being recorded in `act`. Refused unless the
//!   `tokenExchange.allowImpersonation` setting (global or per
//!   organization) is on, and then still bound by `may_act`.
//!
//! # Errors (RFC 8693 §2.2.2)
//!
//! A malformed request or an invalid or unacceptable subject or actor token
//! — including one the actor may not act for — is `invalid_request` (the
//! RFC's choice, not `invalid_grant`); a scope beyond the subject's is
//! `invalid_scope`; a `resource`/`audience` that is unknown or beyond the
//! subject's is `invalid_target`.
//!
//! # Afterwards
//!
//! Each exchange writes a `token_exchanged` audit event with the subject,
//! the full actor chain, the audience, the scope and the new `jti`, and a
//! lineage row: revoking the subject access token (RFC 7009) revokes every
//! token exchanged from it, recursively, and a token exchanged from a user's
//! token keeps that user's refresh family, so ending the sign-in ends them
//! all. An ID token exchange records the issued ID token's `jti`, not the
//! access token minted to decide its scope and expiry.

use std::collections::BTreeMap;

use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::agent::Agent;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::delegation::{
    may_act_permits, narrow_audience, narrow_scopes, token_type, DelegationChain, InputTokenType,
    NarrowingError, RequestedTokenType,
};
use hekatekey_identity::refresh::{
    family_absolute_expiry, generate_refresh_token, hash_refresh_token, is_family_live,
    looks_like_refresh_token, next_idle_expiry, GrantContext, NewRefreshFamily, RefreshFamily,
};
use hekatekey_identity::role::Role;
use hekatekey_identity::token::{
    parse_scope_string, AccessTokenClaims, AccessTokenGrant, ActorClaim, Audience, MayAct,
    TokenSubjectKind, FIRST_PARTY_CLIENT_ID,
};
use hekatekey_resource::dpop::VerifiedProof;
use hekatekey_resource::jose::{
    parse_public_jwk_set, CompactJws, JwkSet, JwsAlgorithm, JwsError, VerificationKeys,
};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::login_hardening::{record, ClientContext};
use super::token_routes::{
    audience_of, authenticate_token_client, client_not_before, issued_at, lifetimes_of, live_agent,
    member_in_good_standing, member_standing, org_config, refresh_family_id, refresh_use,
    resolve_access_token, role_scopes, token_type_of, user_not_before, AudienceRule, ClaimExtras,
    OAuthError, TokenClient, TokenConfig, TokenRequest, TokenResponse,
};
use super::{HekatekeyState, Principal};
use crate::keycloak::claims::{ClientScopes, RealmContext};

/// Lifetime of a `requested_actor` hand-off token.
const HANDOFF_TTL_SECONDS: i64 = 300;

/// A validated subject (or actor) token, reduced to what the exchange
/// decides on.
#[derive(Clone, Debug)]
struct TokenFacts {
    kind: TokenSubjectKind,
    sub: Uuid,
    org_id: Uuid,
    /// What the token can do now (its scope within the principal's current
    /// ceiling).
    scopes: ScopeSet,
    /// In a realm, its client scopes: the exchanged token has those that the
    /// client it is issued to has too.
    client_scopes: ClientScopes,
    /// The client it was issued to.
    client_id: String,
    /// `azp` claim of a Keycloak-compatible access token, if any.
    azp: Option<String>,
    aud: Audience,
    act: Option<ActorClaim>,
    may_act: Option<MayAct>,
    cnf_jkt: Option<String>,
    /// The TLS client certificate it is bound to (RFC 8705).
    cnf_x5t: Option<String>,
    family_id: Option<Uuid>,
    /// The user session, when `sid` on the subject token is that session
    /// and the family lives in `grant_id`.
    session_sid: Option<String>,
    /// Its `jti`, when it is an access token (lineage).
    jti: Option<Uuid>,
    exp: i64,
    role: Option<Role>,
    /// RFC 9396: what the token was granted for; an exchanged token never
    /// carries more.
    authorization_details: Option<Value>,
    /// Whether this token (or one it was exchanged from) was downscoped.
    downscoped: bool,
    /// When the user last authenticated, from the token or its grant.
    auth_time: Option<i64>,
    /// Authentication context class of that sign-in.
    acr: Option<String>,
    /// Authentication methods of that sign-in.
    amr: Option<Vec<String>>,
    /// Notes of the sign-in. They live on the refresh family, not the JWT.
    notes: BTreeMap<String, String>,
}

fn invalid_subject(why: &str) -> OAuthError {
    OAuthError::invalid_request(format!(
        "the subject_token is invalid or unacceptable: {why}"
    ))
}

fn invalid_actor(why: &str) -> OAuthError {
    OAuthError::invalid_request(format!("the actor_token is invalid or unacceptable: {why}"))
}

fn narrowing_error(e: NarrowingError) -> OAuthError {
    match e {
        NarrowingError::ScopeWidened | NarrowingError::ScopeOverActorCeiling => {
            OAuthError::invalid_scope(e.to_string())
        }
        NarrowingError::UnknownTarget(_) | NarrowingError::TargetWidened(_) => {
            OAuthError::invalid_target(e.to_string())
        }
    }
}

/// The client id string a [`TokenClient`] is known by in tokens.
fn client_id_of(client: &TokenClient) -> String {
    match client {
        TokenClient::Public => FIRST_PARTY_CLIENT_ID.to_string(),
        TokenClient::ApiKey(client) => client.client_id.to_string(),
        TokenClient::OAuth { client, .. } => client.client.client_id.clone(),
    }
}

/// The agent a [`TokenClient`] is, if it is one.
fn agent_of(client: &TokenClient) -> Option<&Agent> {
    match client {
        TokenClient::OAuth { agent, .. } => agent.as_deref(),
        _ => None,
    }
}

/// The grant.
#[tracing::instrument(skip_all, name = "oauth.token_exchange")]
pub(crate) async fn grant(
    auth: &HekatekeyState,
    client_ctx: &ClientContext,
    global: &TokenConfig,
    headers: &HeaderMap,
    request: &TokenRequest,
    proof: Option<&VerifiedProof>,
) -> Result<Response, OAuthError> {
    // ── the request itself ──
    let subject_token = request
        .subject_token
        .as_deref()
        .ok_or_else(|| OAuthError::invalid_request("subject_token is required"))?;
    let subject_type = request
        .subject_token_type
        .as_deref()
        .ok_or_else(|| OAuthError::invalid_request("subject_token_type is required"))?;
    match (
        request.actor_token.is_some(),
        request.actor_token_type.is_some(),
    ) {
        (true, false) => {
            return Err(OAuthError::invalid_request(
                "actor_token_type is required with actor_token",
            ))
        }
        (false, true) => {
            return Err(OAuthError::invalid_request(
                "actor_token_type must not be sent without actor_token",
            ))
        }
        _ => {}
    }
    let requested_type = RequestedTokenType::parse(request.requested_token_type.as_deref())
        .ok_or_else(|| {
            OAuthError::invalid_request(
                "requested_token_type must be urn:ietf:params:oauth:token-type:access_token",
            )
        })?;
    if requested_type == RequestedTokenType::IdJag {
        return Err(OAuthError::invalid_request(
            "issuing identity assertion grants (id-jag) is not supported yet",
        ));
    }
    // Outside a realm this stays the access-token exchange. Keycloak's
    // refresh and ID-token requested types are realm token exchange.
    if matches!(
        requested_type,
        RequestedTokenType::RefreshToken | RequestedTokenType::IdToken
    ) && crate::keycloak::current().is_none()
    {
        return Err(refresh_type_unsupported());
    }
    let mut targets: Vec<String> = Vec::new();
    for resource in &request.resource {
        if !hekatekey_identity::delegation::is_absolute_uri_without_fragment(resource) {
            return Err(OAuthError::invalid_target(
                "resource must be an absolute URI without a fragment",
            ));
        }
        targets.push(resource.clone());
    }
    targets.extend(request.audience.iter().cloned());
    let requested_scopes = match request.scope.as_deref() {
        None => None,
        Some(raw) => Some(
            parse_scope_string(raw)
                .filter(|scopes| !scopes.is_empty())
                .ok_or_else(|| OAuthError::invalid_scope("malformed or empty scope"))?,
        ),
    };

    // ── who asks ──
    let client = authenticate_token_client(auth, client_ctx, headers, request).await?;
    let client_id = client_id_of(&client);
    if let TokenClient::OAuth { client, .. } = &client {
        if !client
            .client
            .allows_grant(hekatekey_identity::delegation::TOKEN_EXCHANGE_GRANT)
        {
            return Err(OAuthError::unauthorized_client(
                "this client is not registered for the token-exchange grant",
            ));
        }
        crate::clients::jwt_bearer::require_sender_constraint(client, proof)?;
    }
    if let TokenClient::ApiKey(api_key) = &client {
        let settings = auth
            .dpop
            .bindings()
            .client_token_settings(api_key.client_id)
            .await
            .map_err(|e| OAuthError::server("loading client settings", e))?
            .unwrap_or_default();
        if settings.dpop_bound_access_tokens && proof.is_none() {
            return Err(OAuthError::dpop_required(
                "this client must send a DPoP proof (dpop_bound_access_tokens)",
            ));
        }
    }
    // The certificate the issued token is bound to, by the client's
    // registration or its FAPI profile.
    let client_x5t = match &client {
        TokenClient::OAuth { client, .. } => client.certificate_binding_with(proof.is_some()),
        _ => None,
    };

    // ── the subject ──
    let subject_kind = InputTokenType::parse(subject_type)
        .ok_or_else(|| invalid_subject("unsupported subject_token_type"))?;
    let mut subject = subject_facts(auth, global, subject_token, subject_kind, &client_id).await?;
    let config = org_config(auth, subject.org_id).await?;
    if !config.settings.exchange.enabled {
        return Err(OAuthError::unauthorized_client(
            "token exchange is not enabled for this organization",
        ));
    }

    // A client scope asked for by name narrows to it; what is left are the
    // scopes of this server's API.
    let requested_scopes = requested_scopes.map(|requested| {
        let said = std::mem::take(&mut subject.client_scopes.said);
        let (client, api): (Vec<_>, Vec<_>) = requested
            .iter()
            .cloned()
            .partition(|scope| said.iter().any(|name| name == scope.as_str()));
        subject.client_scopes.said = client.iter().map(|s| s.as_str().to_string()).collect();
        api.into_iter().collect::<ScopeSet>()
    });

    // ── the actor ──
    let actor_token_agent = match (
        request.actor_token.as_deref(),
        request.actor_token_type.as_deref(),
    ) {
        (Some(token), Some(kind)) => Some(
            actor_agent(
                auth,
                token,
                kind,
                &client,
                subject.org_id,
                proof,
                request.client_certificate.as_deref(),
            )
            .await?,
        ),
        _ => None,
    };

    // ── the holder ──
    let dpop_matches = match &subject.cnf_jkt {
        Some(jkt) => proof.is_some_and(|p| bool::from(p.jkt.as_bytes().ct_eq(jkt.as_bytes()))),
        None => true,
    };
    if subject.cnf_jkt.is_some() && !dpop_matches {
        return Err(invalid_subject(
            "it is DPoP-bound: only a proof of its key can exchange it",
        ));
    }
    let holder = subject.client_id == client_id && dpop_matches;
    // A certificate-bound subject token: only over mutual TLS with its
    // certificate (RFC 8705 §3), whatever else the request proves.
    if let Some(x5t) = &subject.cnf_x5t {
        let presented = request
            .client_certificate
            .as_deref()
            .map(hekatekey_identity::mtls::ClientCertificate::thumbprint);
        if !presented
            .is_some_and(|presented| hekatekey_identity::mtls::thumbprints_match(presented, x5t))
        {
            return Err(invalid_subject(
                "it is bound to a TLS client certificate: only a request over mutual TLS \
                 with that certificate can exchange it",
            ));
        }
    }

    // A refresh token is another online family of this client's own live
    // session. An ID token is only for that same holder. Checked before
    // anything is minted.
    if requested_type == RequestedTokenType::IdToken
        && (!holder
            || request.requested_actor.is_some()
            || request.actor_token.is_some()
            || subject.kind != TokenSubjectKind::User)
    {
        return Err(refresh_type_unsupported());
    }
    let same_session = if requested_type == RequestedTokenType::RefreshToken {
        if !holder || request.requested_actor.is_some() || request.actor_token.is_some() {
            return Err(refresh_type_unsupported());
        }
        Some(same_session_refresh(auth, &config, &client, &subject).await?)
    } else {
        None
    };

    let acting_agent: Option<Agent> = match (actor_token_agent, agent_of(&client)) {
        (Some(agent), _) => Some(agent),
        (None, Some(agent)) if !holder => Some(agent.clone()),
        _ => None,
    };
    // An agent presenting a token it already acts through (or its own
    // token) is narrowing it, not adding itself to the chain again.
    let acting_agent = acting_agent.filter(|agent| {
        let id = agent.agent_id.to_string();
        let current = subject.act.as_ref().map(|act| act.sub.as_str());
        !(current == Some(id.as_str())
            || (subject.kind == TokenSubjectKind::Agent && subject.sub == agent.agent_id))
    });

    let outcome = match (acting_agent, holder) {
        (Some(agent), _) => {
            if request.requested_actor.is_some() {
                return Err(OAuthError::invalid_request(
                    "requested_actor is for a token's own holder",
                ));
            }
            delegate(
                auth,
                &config,
                DelegationInput {
                    subject: &subject,
                    agent: &agent,
                    client: &client,
                    requested: requested_scopes.as_ref(),
                    targets: &targets,
                    proof,
                },
            )
            .await?
        }
        // Handed to an agent, it is that agent's to exchange (above) and
        // nobody else's, the client it came from included.
        (None, true) if subject.may_act.is_some() => {
            return Err(invalid_subject(
                "only the agent its may_act names can exchange it",
            ));
        }
        (None, true) => match request.requested_actor.as_deref() {
            Some(raw) => {
                handoff(
                    auth,
                    &config,
                    &subject,
                    &client,
                    raw,
                    requested_scopes.as_ref(),
                    &targets,
                )
                .await?
            }
            None => {
                downscope(
                    auth,
                    &config,
                    &subject,
                    &client,
                    requested_scopes.as_ref(),
                    &targets,
                    proof,
                )
                .await?
            }
        },
        (None, false) => {
            impersonate(
                auth,
                &config,
                &subject,
                &client,
                requested_scopes.as_ref(),
                &targets,
                proof,
            )
            .await?
        }
    };

    // ── issue ──
    let mut outcome = outcome;
    // What is handed to an agent is the agent's to present, not the client's.
    if client_x5t.is_some() && outcome.mode != "handoff" {
        outcome.extras.cnf_x5t = client_x5t.clone();
    }
    // RFC 9396: the subject's authorization details, narrowed by the
    // request's when it sends any, and filtered to the issued audiences (§9.1).
    let details = crate::oauth::code_grant::narrow_authorization_details(
        subject.authorization_details.as_ref(),
        request,
    )?;
    let details = if outcome.mode == "handoff" {
        details
    } else {
        let issued_audiences: Vec<String> = match &outcome.extras.audience {
            Some(Audience::One(aud)) => vec![aud.clone()],
            Some(Audience::Many(auds)) => auds.clone(),
            None => vec![config.audience()],
        };
        details
            .as_ref()
            .and_then(Value::as_array)
            .map(|entries| {
                hekatekey_identity::authorization_details::for_audience(entries, &issued_audiences)
            })
            .filter(|filtered| !filtered.is_empty())
            .map(Value::Array)
    };
    outcome.extras.authorization_details = details.clone();
    let access_alg = match &client {
        TokenClient::OAuth { client, .. } => crate::fapi::access_token_algorithm(
            client
                .client
                .metadata
                .access_token_signed_response_alg
                .as_deref(),
            config.access_token_alg(),
            config.settings.pqc_only,
        ),
        TokenClient::ApiKey(_) | TokenClient::Public => config.access_token_alg(),
    };
    let (access_token, claims) = auth
        .tokens
        .mint_with_downscoped(
            access_alg,
            outcome.grant,
            outcome.extras,
            outcome.mode == "downscope" || subject.downscoped,
        )
        .await
        .map_err(|e| OAuthError::server("minting an access token", e))?;
    let access_jti = Uuid::parse_str(&claims.jti).map_err(|e| OAuthError::server("jti", e))?;
    let access_expires = claims
        .expires_at()
        .ok_or_else(|| OAuthError::server("minting an access token", "bad exp"))?;
    // Issue the ID token before lineage or the audit. A refusal writes
    // neither, and the recorded jti is the issued ID token's, not this
    // access token's.
    let exchanged_id = if requested_type == RequestedTokenType::IdToken {
        Some(issue_exchanged_id_token(auth, &config, &client, &subject, &claims).await?)
    } else {
        None
    };
    let (lineage_jti, lineage_exp, audit_jti, audit_aud, audit_bound) = match &exchanged_id {
        Some(id) => (
            id.jti,
            id.expires_at,
            id.jti.to_string(),
            id.aud.clone(),
            false,
        ),
        None => (
            access_jti,
            access_expires,
            claims.jti.clone(),
            serde_json::json!(claims.aud),
            claims.cnf.is_some(),
        ),
    };
    auth.dpop
        .bindings()
        .record_lineage(
            lineage_jti,
            claims.org_id,
            subject.jti,
            subject.family_id,
            lineage_exp,
        )
        .await
        .map_err(|e| OAuthError::server("recording token lineage", e))?;
    let actors: Vec<Value> = claims
        .act
        .as_ref()
        .map(|act| {
            act.chain()
                .iter()
                .map(|a| serde_json::json!({ "sub": a.sub, "kind": a.kind.map(|k| k.as_str()) }))
                .collect()
        })
        .unwrap_or_default();
    let mut event = ClientContext::default()
        .event(AuditEventType::TokenExchanged)
        .org(claims.org_id)
        .metadata(serde_json::json!({
            "mode": outcome.mode,
            "subject": subject.sub,
            "subjectKind": subject.kind.as_str(),
            "clientId": client_id,
            "actors": actors,
            "audience": audit_aud,
            "scope": claims.scope,
            "jti": audit_jti,
            "parentJti": subject.jti,
            "bound": audit_bound,
        }));
    if subject.kind == TokenSubjectKind::User {
        event = event.target_user(subject.sub);
    }
    if let TokenClient::ApiKey(api_key) = &client {
        event = event.actor_client(api_key.client_id);
    }
    let (refresh_token, issued_token_type) = if exchanged_id.is_some() {
        (None, token_type::ID_TOKEN)
    } else if let Some(same) = same_session {
        let refresh = issue_same_session_refresh(
            auth,
            SameSessionRefreshInput {
                config: &config,
                client: &client,
                same: &same,
                issued: &claims,
                authorization_details: details.as_ref(),
                proof,
                x5t: client_x5t.as_deref(),
            },
        )
        .await?;
        (Some(refresh), token_type::REFRESH_TOKEN)
    } else {
        (None, token_type::ACCESS_TOKEN)
    };
    // After the refresh family or the ID token exists, so a refusal does
    // not record an exchange that the client never received.
    record(auth, event).await;
    let (access_token, token_type, expires_in) = match exchanged_id {
        Some(id) => (id.token, "N_A".to_string(), id.expires_in),
        None => (
            access_token,
            token_type_of(&claims),
            claims.exp - claims.iat,
        ),
    };
    Ok(crate::oauth::code_grant::token_response_with_details(
        TokenResponse {
            access_token,
            token_type,
            expires_in,
            refresh_token,
            scope: claims.scope,
            issued_token_type: Some(issued_token_type.to_string()),
            id_token: None,
        },
        details.as_ref(),
    ))
}

/// Why a refresh `requested_token_type` was refused. Same error as an
/// unknown type: the client is not allowed to ask for one.
fn refresh_type_unsupported() -> OAuthError {
    OAuthError::invalid_request(
        "requested_token_type must be urn:ietf:params:oauth:token-type:access_token",
    )
}

struct ExchangedIdToken {
    token: String,
    expires_in: i64,
    jti: Uuid,
    expires_at: DateTime<Utc>,
    aud: Value,
}

/// The ID token Keycloak returns for `requested_token_type` `...:id_token`.
/// It takes the access token's expiry, so it does not outlive the subject,
/// and it carries the scopes that access token was given.
async fn issue_exchanged_id_token(
    auth: &HekatekeyState,
    config: &TokenConfig,
    client: &TokenClient,
    subject: &TokenFacts,
    access: &AccessTokenClaims,
) -> Result<ExchangedIdToken, OAuthError> {
    if subject.downscoped
        || subject.act.is_some()
        || subject.may_act.is_some()
        || !subject
            .aud
            .is_general(&config.audience(), subject.azp.as_deref())
    {
        return Err(OAuthError::invalid_grant(
            "a downscoped, delegated, or audience-restricted token cannot be exchanged for an ID token",
        ));
    }
    let TokenClient::OAuth {
        client: authenticated,
        ..
    } = client
    else {
        return Err(refresh_type_unsupported());
    };
    let realm = crate::keycloak::current().ok_or_else(refresh_type_unsupported)?;
    let oauth_client = &authenticated.client;
    let source =
        crate::keycloak::claims::Source::load(&realm, &oauth_client.client_id, Some(subject.sub))
            .await
            .map_err(|e| OAuthError::server("the client's scopes and the user", e))?;
    let settings = auth
        .org_settings(subject.org_id)
        .await
        .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?;
    let subjects = auth
        .oauth
        .subject_resolver()
        .await
        .map_err(|e| OAuthError::server("subject identifiers", e))?;
    let published = crate::keycloak::client_ids::published(&oauth_client.client_id)
        .await
        .map_err(|e| OAuthError::server("client lookup", e))?;
    let alg =
        crate::oauth::code_grant::id_token_algorithm(authenticated.profile, oauth_client, config);
    let known_auth_time = access.auth_time.or(subject.auth_time);
    let auth_time_at = known_auth_time.and_then(|stamp| DateTime::from_timestamp(stamp, 0));
    // `IdTokenGrant.auth_time` cannot be absent. A placeholder is cleared
    // below when the subject and its grant recorded none.
    let auth_time = auth_time_at.unwrap_or_else(Utc::now);
    let acr = access.acr.clone().or_else(|| subject.acr.clone());
    let amr = access
        .amr
        .clone()
        .or_else(|| subject.amr.clone())
        .unwrap_or_default();
    let jti = Uuid::new_v4();
    let mut extra = Map::new();
    extra.insert("org_id".into(), Value::String(subject.org_id.to_string()));
    extra.insert("jti".into(), Value::String(jti.to_string()));
    if let Some(family) = subject.family_id {
        extra.insert(GRANT_ID_CLAIM.into(), Value::String(family.to_string()));
    }
    let mut id_claims = hekatekey_identity::oidc::IdTokenClaims::new(
        hekatekey_identity::oidc::IdTokenGrant {
            issuer: config.issuer.clone(),
            subject: subjects.subject_for(oauth_client, subject.sub),
            client_id: published,
            auth_time,
            nonce: None,
            acr,
            amr,
            sid: access.sid.map(|id| id.to_string()),
            access_token: None,
            code: None,
            alg,
            ttl: settings.oauth.id_token_ttl,
            extra,
        },
        Utc::now(),
    );
    if auth_time_at.is_none() {
        id_claims.auth_time = None;
    }
    if id_claims.exp > access.exp {
        id_claims.exp = access.exp;
    }
    if id_claims.exp <= id_claims.iat {
        return Err(refresh_type_unsupported());
    }
    let names = issued_scope_names(access);
    let sign_in = hekatekey_identity::protocol_mapper::SignIn {
        auth_time: auth_time_at.map(|stamp| stamp.timestamp()),
        acr: id_claims.acr.clone(),
        amr: id_claims.amr.clone(),
        session_id: access
            .sid
            .map(|id| id.to_string())
            .or_else(|| subject.session_sid.clone()),
        notes: subject.notes.clone(),
        ..hekatekey_identity::protocol_mapper::SignIn::default()
    };
    crate::keycloak::claims::enrich_id_token(
        &realm,
        (
            &source,
            crate::keycloak::claims::Scopes {
                requested: &names,
                granted: Some(&names),
                issued: Some(&names),
            },
        ),
        access.role,
        sign_in,
        &|name| name == "auth_time" && oauth_client.requires_auth_time(),
        &mut id_claims,
        alg,
    )
    .await
    .map_err(|e| OAuthError::server("the ID token's claims", e))?;
    let token = auth
        .tokens
        .sign(
            alg,
            Some(hekatekey_identity::oidc::ID_TOKEN_TYP),
            &id_claims,
        )
        .await
        .map_err(|e| OAuthError::server("signing the ID token", e))?;
    let issued_jti = id_claims
        .extra
        .get("jti")
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok())
        .ok_or_else(|| OAuthError::server("the ID token's jti", "missing"))?;
    let expires_at = DateTime::from_timestamp(id_claims.exp, 0)
        .ok_or_else(|| OAuthError::server("the ID token's exp", "bad exp"))?;
    let aud = serde_json::to_value(&id_claims.aud)
        .map_err(|e| OAuthError::server("the ID token's audience", e))?;
    Ok(ExchangedIdToken {
        token,
        expires_in: id_claims.exp - id_claims.iat,
        jti: issued_jti,
        expires_at,
        aud,
    })
}

/// The live online session a refresh token may be added to.
struct SameSessionRefresh {
    org_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    remember_me: bool,
    session_expires_at: chrono::DateTime<Utc>,
    /// The sign-in's session facts (time, acr, nonce, sid). The scopes,
    /// audiences and authorization details are replaced by the exchanged token.
    context: Option<hekatekey_identity::refresh::GrantContext>,
    subject_exp: i64,
}

const REFRESH_REQUESTED_ATTRIBUTE: &str = "standard.token.exchange.enableRefreshRequestedTokenType";

/// `SAME_SESSION` is the only value Keycloak honors. Absent, `NO`, and any
/// other spelling, including `true`, stay off.
async fn refresh_requested_same_session(
    client: &hekatekey_identity::oauth_client::OAuthClient,
) -> Result<bool, OAuthError> {
    let Some(realm) = crate::keycloak::current() else {
        return Ok(false);
    };
    let extras = realm
        .keycloak()
        .client_extras(&client.client_id)
        .await
        .map_err(|e| OAuthError::server("the client's token exchange", e))?;
    let value = extras
        .as_ref()
        .and_then(|extras| extras.pointer(&format!("/attributes/{REFRESH_REQUESTED_ATTRIBUTE}")))
        .and_then(Value::as_str);
    Ok(value == Some("SAME_SESSION"))
}

/// The subject's own online session, when this client may add a refresh
/// token to it. Anything else is [`refresh_type_unsupported`] and creates
/// no session.
async fn same_session_refresh(
    auth: &HekatekeyState,
    config: &TokenConfig,
    client: &TokenClient,
    subject: &TokenFacts,
) -> Result<SameSessionRefresh, OAuthError> {
    let TokenClient::OAuth { client, .. } = client else {
        return Err(refresh_type_unsupported());
    };
    if !refresh_requested_same_session(&client.client).await? {
        return Err(refresh_type_unsupported());
    }
    if !client.client.metadata.issues_refresh_token() {
        return Err(refresh_type_unsupported());
    }
    if subject.kind != TokenSubjectKind::User {
        return Err(refresh_type_unsupported());
    }
    let Some(family_id) = subject.family_id else {
        return Err(refresh_type_unsupported());
    };
    let status = auth
        .tokens
        .refresh_store()
        .family_status(family_id)
        .await
        .map_err(|e| OAuthError::server("reading the session", e))?;
    let Some(status) = status else {
        return Err(refresh_type_unsupported());
    };
    if status.family.offline || status.family.client_id != client.client.client_id {
        return Err(refresh_type_unsupported());
    }
    let Some(session) = status.session else {
        return Err(refresh_type_unsupported());
    };
    if !session.is_active(&config.settings.sessions.rule(), Utc::now()) {
        return Err(refresh_type_unsupported());
    }
    Ok(SameSessionRefresh {
        org_id: status.family.org_id,
        user_id: status.family.user_id,
        session_id: status.family.session_id,
        remember_me: session.remember_me,
        session_expires_at: session.expires_at,
        context: status.family.context,
        subject_exp: subject.exp,
    })
}

/// Scopes the exchanged access token carries: those in `scope`, and the
/// client scopes that claim leaves out. A later refresh of this family
/// reissues these, not the sign-in that the subject token was narrowed from.
fn issued_scope_names(claims: &AccessTokenClaims) -> Vec<String> {
    let mut names: Vec<String> = claims
        .scope
        .split_whitespace()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect();
    if let Some(extra) = claims
        .extra
        .get(hekatekey_identity::protocol_mapper::APPLIED_SCOPES)
        .and_then(Value::as_array)
    {
        for name in extra.iter().filter_map(Value::as_str) {
            if !names.iter().any(|have| have == name) {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

struct SameSessionRefreshInput<'a> {
    config: &'a TokenConfig,
    client: &'a TokenClient,
    same: &'a SameSessionRefresh,
    issued: &'a AccessTokenClaims,
    authorization_details: Option<&'a Value>,
    proof: Option<&'a VerifiedProof>,
    x5t: Option<&'a str>,
}

/// A new online refresh family on `same`'s session. Its absolute end is the
/// session's, and never later than the subject token. Its grant is the
/// exchanged token's, so a refresh cannot widen what this exchange narrowed.
async fn issue_same_session_refresh(
    auth: &HekatekeyState,
    input: SameSessionRefreshInput<'_>,
) -> Result<String, OAuthError> {
    let SameSessionRefreshInput {
        config,
        client,
        same,
        issued,
        authorization_details,
        proof,
        x5t,
    } = input;
    let TokenClient::OAuth { client, .. } = client else {
        return Err(refresh_type_unsupported());
    };
    let now = Utc::now();
    let policy = config
        .settings
        .sessions
        .refresh(false, same.remember_me, &client.lifetimes);
    let subject_end = chrono::DateTime::from_timestamp(same.subject_exp, 0).unwrap_or(now);
    let absolute = family_absolute_expiry(now, policy, same.session_expires_at).min(subject_end);
    if absolute <= now {
        return Err(refresh_type_unsupported());
    }
    let refresh_token = generate_refresh_token();
    let scopes = issued_scope_names(issued);
    let mut context = same.context.clone().unwrap_or_default();
    context.openid = scopes.iter().any(|scope| scope == "openid");
    context.scopes = scopes.clone();
    // Stops a refresh from applying default client scopes this exchange left out.
    context.issued = Some(scopes.clone());
    context.resources = match &issued.aud {
        Audience::One(one) => vec![one.clone()],
        Audience::Many(many) => many.clone(),
    };
    context.authorization_details = authorization_details.cloned();
    context.downscoped = context.downscoped || issued.downscoped;
    context.role_ceiling = match (context.role_ceiling, issued.role) {
        (Some(existing), Some(cap)) => Some(existing.lesser(cap)),
        (Some(existing), None) => Some(existing),
        (None, Some(cap)) => Some(cap),
        (None, None) => None,
    };
    let family = auth
        .tokens
        .refresh_store()
        .create_family(
            NewRefreshFamily {
                org_id: same.org_id,
                user_id: same.user_id,
                session_id: same.session_id,
                scopes: ScopeSet::from_stored(&scopes),
                absolute_expires_at: absolute,
                client_id: client.client.client_id.clone(),
                offline: false,
                context: Some(context),
            },
            &hash_refresh_token(&refresh_token),
            next_idle_expiry(now, policy.idle_timeout, absolute),
        )
        .await
        .map_err(|e| OAuthError::server("starting a token family", e))?;
    if let Some(proof) = proof {
        auth.dpop
            .bindings()
            .bind_family(family.family_id, &proof.jkt)
            .await
            .map_err(|e| OAuthError::server("binding a token family", e))?;
    }
    if let Some(x5t) = x5t {
        super::token_routes::bind_refresh_family_to_certificate(auth, family.family_id, x5t)
            .await?;
    }
    Ok(refresh_token)
}

struct Outcome {
    mode: &'static str,
    grant: AccessTokenGrant,
    extras: ClaimExtras,
}

/// The lifetime of a token `client` exchanges `subject` for: that of its
/// access tokens, never past the subject token's own expiry.
fn ttl_within(
    config: &TokenConfig,
    client: &TokenClient,
    subject: &TokenFacts,
    cap: Option<i64>,
) -> Result<Duration, OAuthError> {
    let remaining = subject.exp - Utc::now().timestamp();
    if remaining <= 0 {
        return Err(invalid_subject("it has expired"));
    }
    let own = match client {
        TokenClient::OAuth { client, .. } => config.access_token_ttl_for(&client.lifetimes),
        TokenClient::ApiKey(_) | TokenClient::Public => config.access_token_ttl(),
    };
    let mut seconds = own.num_seconds().min(remaining);
    if let Some(cap) = cap {
        seconds = seconds.min(cap);
    }
    Ok(Duration::seconds(seconds))
}

/// The subject token's audience as far as narrowing is concerned. One handed
/// to an agent is only good at the token endpoint, and counts as one for what
/// its `may_act` says, or for the deployment as a whole. Any other stands for
/// its own audience, also when that is the token endpoint, registered as a
/// resource.
fn strip_keycloak_compat(aud: &Audience, azp: Option<&str>) -> Audience {
    let Some(client) = azp else {
        return aud.clone();
    };
    let Audience::Many(many) = aud else {
        return aud.clone();
    };
    let mut filtered = many
        .iter()
        .filter(|a| a.as_str() != client && a.as_str() != "account")
        .cloned();
    match (filtered.next(), filtered.next()) {
        (None, _) => aud.clone(),
        (Some(only), None) => Audience::One(only),
        (Some(first), Some(second)) => Audience::Many(
            std::iter::once(first)
                .chain(std::iter::once(second))
                .chain(filtered)
                .collect(),
        ),
    }
}

fn narrowing_base(config: &TokenConfig, subject: &TokenFacts) -> Audience {
    let aud = match &subject.may_act {
        Some(may_act) if subject.aud.contains(&config.token_endpoint()) => may_act
            .aud
            .clone()
            .unwrap_or_else(|| Audience::One(config.audience())),
        _ => subject.aud.clone(),
    };
    if aud.is_general(&config.audience(), subject.azp.as_deref()) {
        Audience::One(config.audience())
    } else {
        strip_keycloak_compat(&aud, subject.azp.as_deref())
    }
}

/// The audience [`narrow_audience`] sees.
///
/// A requested client id that the subject token already carries stays in
/// the base, including `azp`, which [`narrowing_base`] sets aside when it is
/// only there for Keycloak clients. A general token stays general: callers
/// register a client id only when the subject token already names it, so
/// generality does not mint an audience the token did not have.
fn base_for(config: &TokenConfig, subject: &TokenFacts, requested: &[String]) -> Audience {
    let base = narrowing_base(config, subject);
    if base.is_only(&config.audience()) {
        return base;
    }
    let mut many = match base {
        Audience::One(one) => vec![one],
        Audience::Many(many) => many,
    };
    for target in requested {
        if subject.aud.contains(target) && !many.iter().any(|aud| aud == target) {
            many.push(target.clone());
        }
    }
    match many.len() {
        1 => Audience::One(many.remove(0)),
        _ => Audience::Many(many),
    }
}

fn grant_for(
    config: &TokenConfig,
    subject: &TokenFacts,
    scopes: ScopeSet,
    client_id: String,
    ttl: Duration,
) -> AccessTokenGrant {
    AccessTokenGrant {
        issuer: config.issuer.clone(),
        audience: config.audience(),
        kind: subject.kind,
        subject: subject.sub,
        org_id: subject.org_id,
        scopes,
        client_id,
        role: subject.role,
        family_id: subject.family_id,
        ttl,
        more_audiences: Vec::new(),
        auth_time: subject.auth_time,
        acr: subject.acr.clone(),
        amr: subject.amr.clone(),
    }
}

/// What a realm's exchanged token is made from: the client scopes and the
/// roles the subject token has.
fn realm_context(subject: &TokenFacts) -> RealmContext {
    let ClientScopes {
        said,
        unsaid,
        roles,
        ..
    } = subject.client_scopes.clone();
    let mut context = RealmContext {
        roles,
        issued: Some(said.into_iter().chain(unsaid).collect()),
        ..RealmContext::default()
    };
    context.sign_in.session_id = subject.session_sid.clone();
    context.sign_in.auth_time = subject.auth_time;
    context.sign_in.acr = subject.acr.clone();
    context.sign_in.amr = subject.amr.clone();
    context.sign_in.notes = subject.notes.clone();
    context
}

/// Keycloak's answer when `audience` does not name a client (HTTP 400, not
/// the 401 of a failed client authentication).
fn audience_not_a_client(description: &str) -> OAuthError {
    OAuthError::new(StatusCode::BAD_REQUEST, "invalid_client", description)
}

/// Audiences for an exchange.
///
/// A `resource` is already an absolute URI and stays on the RFC 8693 path.
/// Under a realm, any other `audience` is a Keycloak `clientId`
/// (`AbstractTokenExchangeProvider.getTargetAudienceClients`): an unknown id
/// is `invalid_client` ("Audience not found"), a disabled client is
/// `invalid_client` ("Client disabled"), and an enabled client the subject
/// token does not already name is `invalid_request` ("Requested audience not
/// available"). The parameter restricts; it does not add an audience.
async fn exchange_targets(
    auth: &HekatekeyState,
    org_id: Uuid,
    subject_aud: &Audience,
    targets: &[String],
) -> Result<(Vec<String>, Vec<String>), OAuthError> {
    let mut registered = crate::oauth::resources::registered_resources(auth, Some(org_id))
        .await
        .map_err(|e| OAuthError::server("listing resources", e.message()))?;
    let mut resolved = Vec::with_capacity(targets.len());
    let mut missing: Vec<String> = Vec::new();
    let in_realm = crate::keycloak::current().is_some();
    for target in targets {
        let absolute = hekatekey_identity::delegation::is_absolute_uri_without_fragment(target);
        if absolute || registered.iter().any(|resource| resource == target) {
            resolved.push(target.clone());
            continue;
        }
        if !in_realm {
            resolved.push(target.clone());
            continue;
        }
        // The caller names the Keycloak `clientId`. The store keeps
        // Hekatekey's own id. The token's `aud` keeps the name the caller
        // sent.
        let internal = match auth.keycloak().hekatekey_client_id(org_id, target).await {
            Ok(Some(internal)) => internal,
            Ok(None) => target.clone(),
            Err(error) => {
                return Err(OAuthError::server("looking up an audience client", error));
            }
        };
        match auth.oauth.store.get_in_org(org_id, &internal).await {
            Ok(client) if !client.enabled => {
                return Err(audience_not_a_client("Client disabled"));
            }
            Ok(_) => {
                let audience = target.clone();
                if subject_aud.contains(&audience) {
                    if !registered.iter().any(|resource| resource == &audience) {
                        registered.push(audience.clone());
                    }
                    resolved.push(audience);
                } else {
                    missing.push(audience);
                }
            }
            Err(error) if error.is_not_found() => {
                return Err(audience_not_a_client("Audience not found"));
            }
            Err(error) => {
                return Err(OAuthError::server("looking up an audience client", error));
            }
        }
    }
    if !missing.is_empty() {
        return Err(OAuthError::invalid_request(format!(
            "Requested audience not available: {}",
            missing.join(", ")
        )));
    }
    Ok((resolved, registered))
}

struct DelegationInput<'a> {
    subject: &'a TokenFacts,
    agent: &'a Agent,
    client: &'a TokenClient,
    requested: Option<&'a ScopeSet>,
    targets: &'a [String],
    proof: Option<&'a VerifiedProof>,
}

async fn delegate(
    auth: &HekatekeyState,
    config: &TokenConfig,
    input: DelegationInput<'_>,
) -> Result<Outcome, OAuthError> {
    let DelegationInput {
        subject,
        agent,
        client,
        requested,
        targets,
        proof,
    } = input;
    if agent.org_id != subject.org_id {
        return Err(invalid_actor("it belongs to another organization"));
    }
    if subject.kind != TokenSubjectKind::User {
        return Err(invalid_subject("agents act for users only"));
    }
    // Both the organization's policy and the subject's own `may_act`.
    let member = member_in_good_standing(auth, subject.org_id, subject.sub)
        .await
        .map_err(|_| OAuthError::server("checking membership", "membership check failed"))?
        .is_some();
    let policy_allows = agent.may_act_for_user(subject.sub, member);
    let claim_allows = may_act_permits(
        subject.may_act.as_ref(),
        &agent.agent_id.to_string(),
        TokenSubjectKind::Agent,
    )
    .unwrap_or(true);
    if !(policy_allows && claim_allows) {
        return Err(invalid_actor("this agent may not act for the subject"));
    }
    let chain = DelegationChain::extend(
        &agent.agent_id.to_string(),
        TokenSubjectKind::Agent,
        subject.act.as_ref(),
    );
    if chain.depth() > config.settings.exchange.max_delegation_depth as usize {
        return Err(OAuthError::invalid_request(
            "the delegation chain would exceed tokenExchange.maxDelegationDepth",
        ));
    }
    let requires_dpop = match client {
        TokenClient::OAuth { client, .. } => client.client.metadata.requires_dpop(),
        _ => false,
    };
    if requires_dpop && proof.is_none() {
        return Err(OAuthError::dpop_required(
            "this agent must send a DPoP proof (dpop_bound_access_tokens)",
        ));
    }
    let scopes = narrow_scopes(requested, &subject.scopes, &[&agent.allowed_scopes])
        .map_err(narrowing_error)?;
    let (resolved, registered) =
        exchange_targets(auth, subject.org_id, &subject.aud, targets).await?;
    let audiences = narrow_audience(
        &resolved,
        &base_for(config, subject, &resolved),
        &config.audience(),
        &registered,
    )
    .map_err(narrowing_error)?;
    refuse_other_resources(config, agent, &audiences)?;
    let ttl = ttl_within(config, client, subject, None)?;
    Ok(Outcome {
        mode: "delegation",
        grant: grant_for(config, subject, scopes, agent.client_id.clone(), ttl),
        extras: ClaimExtras {
            realm: realm_context(subject),
            cnf_jkt: proof.map(|p| p.jkt.clone()),
            cnf_x5t: None,
            act: Some(chain.act),
            may_act: None,
            agent_id: Some(agent.agent_id),
            audience: Some(audience_of(audiences)),
            authorization_details: None,
            authorization: None,
        },
    })
}

/// An agent gets tokens only for the resources it is allowed
/// (`allowedResources`), or for the deployment itself when it lists none.
fn refuse_other_resources(
    config: &TokenConfig,
    agent: &Agent,
    audiences: &[String],
) -> Result<(), OAuthError> {
    let default = config.audience();
    for aud in audiences {
        let allowed = if *aud == default {
            agent.allowed_resources.is_empty()
        } else {
            agent.allows_resource(aud)
        };
        if !allowed {
            return Err(OAuthError::invalid_target(format!(
                "this agent may not get tokens for `{aud}`"
            )));
        }
    }
    Ok(())
}

async fn downscope(
    auth: &HekatekeyState,
    config: &TokenConfig,
    subject: &TokenFacts,
    client: &TokenClient,
    requested: Option<&ScopeSet>,
    targets: &[String],
    proof: Option<&VerifiedProof>,
) -> Result<Outcome, OAuthError> {
    // The chain's current agent, if any, is still the one acting.
    let agent_id = subject
        .act
        .as_ref()
        .filter(|act| act.kind == Some(TokenSubjectKind::Agent))
        .and_then(|act| Uuid::parse_str(&act.sub).ok())
        .or((subject.kind == TokenSubjectKind::Agent).then_some(subject.sub));
    let subject_agent = match agent_id {
        Some(id) => Some(
            live_agent(auth, subject.org_id, id)
                .await
                .map_err(|_| OAuthError::server("agent lookup", "agent lookup failed"))?
                .ok_or_else(|| invalid_subject("the acting agent is no longer active"))?,
        ),
        None => None,
    };
    let mut ceilings: Vec<ScopeSet> = Vec::new();
    if let Some(agent) = agent_of(client) {
        ceilings.push(agent.allowed_scopes.clone());
    }
    if let Some(agent) = &subject_agent {
        ceilings.push(agent.allowed_scopes.clone());
    }
    let refs: Vec<&ScopeSet> = ceilings.iter().collect();
    let scopes = narrow_scopes(requested, &subject.scopes, &refs).map_err(narrowing_error)?;
    let (resolved, registered) =
        exchange_targets(auth, subject.org_id, &subject.aud, targets).await?;
    let audiences = narrow_audience(
        &resolved,
        &base_for(config, subject, &resolved),
        &config.audience(),
        &registered,
    )
    .map_err(narrowing_error)?;
    if let Some(agent) = agent_of(client) {
        refuse_other_resources(config, agent, &audiences)?;
    }
    if let Some(agent) = &subject_agent {
        refuse_other_resources(config, agent, &audiences)?;
    }
    let ttl = ttl_within(config, client, subject, None)?;
    Ok(Outcome {
        mode: "downscope",
        grant: grant_for(config, subject, scopes, subject.client_id.clone(), ttl),
        extras: ClaimExtras {
            realm: realm_context(subject),
            cnf_jkt: proof.map(|p| p.jkt.clone()).or(subject.cnf_jkt.clone()),
            cnf_x5t: subject.cnf_x5t.clone(),
            act: subject.act.clone(),
            may_act: None,
            agent_id,
            audience: Some(audience_of(audiences)),
            authorization_details: None,
            authorization: None,
        },
    })
}

async fn handoff(
    auth: &HekatekeyState,
    config: &TokenConfig,
    subject: &TokenFacts,
    client: &TokenClient,
    requested_actor: &str,
    requested: Option<&ScopeSet>,
    targets: &[String],
) -> Result<Outcome, OAuthError> {
    if !targets.is_empty() {
        return Err(OAuthError::invalid_request(
            "requested_actor cannot be combined with resource or audience",
        ));
    }
    if subject.kind != TokenSubjectKind::User {
        return Err(invalid_subject(
            "only a user's token can be handed to an agent",
        ));
    }
    let agent_id = Uuid::parse_str(requested_actor)
        .map_err(|_| OAuthError::invalid_request("requested_actor must be an agent id"))?;
    let agent = live_agent(auth, subject.org_id, agent_id)
        .await
        .map_err(|_| OAuthError::server("agent lookup", "agent lookup failed"))?
        .ok_or_else(|| OAuthError::invalid_request("requested_actor is not an active agent"))?;
    if !agent.may_act_for_user(subject.sub, true) {
        return Err(OAuthError::invalid_request(
            "requested_actor may not act for this user (the agent's mayActFor)",
        ));
    }
    let scopes = narrow_scopes(requested, &subject.scopes, &[&agent.allowed_scopes])
        .map_err(narrowing_error)?;
    let ttl = ttl_within(config, client, subject, Some(HANDOFF_TTL_SECONDS))?;
    Ok(Outcome {
        mode: "handoff",
        grant: grant_for(config, subject, scopes, subject.client_id.clone(), ttl),
        extras: ClaimExtras {
            realm: realm_context(subject),
            // Unbound: the agent presents it with its own key.
            cnf_jkt: None,
            cnf_x5t: None,
            act: subject.act.clone(),
            may_act: Some(MayAct {
                sub: agent.agent_id.to_string(),
                kind: Some(TokenSubjectKind::Agent),
                aud: (!subject
                    .aud
                    .is_general(&config.audience(), subject.azp.as_deref()))
                .then(|| strip_keycloak_compat(&subject.aud, subject.azp.as_deref())),
            }),
            agent_id: None,
            audience: Some(Audience::One(config.token_endpoint())),
            authorization_details: None,
            authorization: None,
        },
    })
}

async fn impersonate(
    auth: &HekatekeyState,
    config: &TokenConfig,
    subject: &TokenFacts,
    client: &TokenClient,
    requested: Option<&ScopeSet>,
    targets: &[String],
    proof: Option<&VerifiedProof>,
) -> Result<Outcome, OAuthError> {
    let TokenClient::ApiKey(api_key) = client else {
        return Err(invalid_subject("it was issued to another client"));
    };
    if !config.settings.exchange.allow_impersonation {
        return Err(invalid_subject(
            "it was issued to another client, and impersonation is disabled",
        ));
    }
    if api_key.org_id != subject.org_id {
        return Err(invalid_subject("it belongs to another organization"));
    }
    if may_act_permits(
        subject.may_act.as_ref(),
        &api_key.client_id.to_string(),
        TokenSubjectKind::Client,
    ) == Some(false)
    {
        return Err(invalid_subject("its may_act does not name this client"));
    }
    let scopes =
        narrow_scopes(requested, &subject.scopes, &[&api_key.scopes]).map_err(narrowing_error)?;
    let (resolved, registered) =
        exchange_targets(auth, subject.org_id, &subject.aud, targets).await?;
    let audiences = narrow_audience(
        &resolved,
        &base_for(config, subject, &resolved),
        &config.audience(),
        &registered,
    )
    .map_err(narrowing_error)?;
    let ttl = ttl_within(config, client, subject, None)?;
    let mut realm = realm_context(subject);
    realm.sign_in.notes.insert(
        hekatekey_identity::protocol_mapper::IMPERSONATOR_CLIENT.to_string(),
        api_key.client_id.to_string(),
    );
    Ok(Outcome {
        mode: "impersonation",
        grant: grant_for(config, subject, scopes, api_key.client_id.to_string(), ttl),
        extras: ClaimExtras {
            realm,
            cnf_jkt: proof.map(|p| p.jkt.clone()),
            cnf_x5t: None,
            act: subject.act.clone(),
            may_act: None,
            agent_id: None,
            audience: Some(audience_of(audiences)),
            authorization_details: None,
            authorization: None,
        },
    })
}

// ── reading subject and actor tokens ─────────────────────────────────────

/// The ID token claim naming the grant (the refresh family) it came from.
pub(crate) const GRANT_ID_CLAIM: &str = "grant_id";

/// Sign-in claims a refresh family recorded. Notes are not on the JWT.
type RecordedSignIn = (
    Option<i64>,
    Option<String>,
    Option<Vec<String>>,
    BTreeMap<String, String>,
);

fn recorded_sign_in(context: Option<&GrantContext>) -> RecordedSignIn {
    let Some(context) = context else {
        return (None, None, None, BTreeMap::new());
    };
    (
        context.auth_time.map(|stamp| stamp.timestamp()),
        context.acr.clone(),
        (!context.amr.is_empty()).then(|| context.amr.clone()),
        context.notes.clone(),
    )
}

async fn subject_facts(
    auth: &HekatekeyState,
    config: &TokenConfig,
    token: &str,
    kind: InputTokenType,
    client_id: &str,
) -> Result<TokenFacts, OAuthError> {
    match kind {
        InputTokenType::AccessToken => access_token_facts(auth, token)
            .await
            .map_err(|_| invalid_subject("not a live access token of this server")),
        InputTokenType::RefreshToken => refresh_token_facts(auth, config, token).await,
        InputTokenType::IdToken => id_token_facts(auth, config, token, client_id).await,
        InputTokenType::Jwt => {
            let typ = CompactJws::parse(token)
                .ok()
                .and_then(|jws| jws.header.typ.as_deref().map(str::to_ascii_lowercase));
            if typ.as_deref() == Some("at+jwt") {
                access_token_facts(auth, token)
                    .await
                    .map_err(|_| invalid_subject("not a live access token of this server"))
            } else {
                id_token_facts(auth, config, token, client_id).await
            }
        }
    }
}

async fn access_token_facts(auth: &HekatekeyState, token: &str) -> Result<TokenFacts, ()> {
    let resolved = resolve_access_token(auth, token, AudienceRule::Any)
        .await
        .map_err(|_| ())?;
    let (principal, claims) = (resolved.principal, resolved.claims);
    let (scopes, role) = match &principal {
        Principal::User { scopes, role, .. } => (scopes.clone(), Some(*role)),
        Principal::ApiKey { scopes, .. } | Principal::Agent { scopes, .. } => {
            (scopes.clone(), None)
        }
    };
    let client_scopes = ClientScopes::of_token(&claims).await.map_err(|_| ())?;
    // The member's role now, and no more than the token says.
    let role = role.and_then(|now| Some(now.lesser(client_scopes.role?)));
    let sub = match &principal {
        Principal::User { user_id, .. } => *user_id,
        _ => claims.subject_uuid().ok_or(())?,
    };
    let family_id = refresh_family_id(&claims);
    // A missing family, or a store error, does not reject the token. Notes
    // exist only on the grant, so they stay empty when it cannot be read.
    let recorded = match family_id {
        Some(id) => auth
            .tokens
            .refresh_store()
            .family_status(id)
            .await
            .ok()
            .flatten()
            .and_then(|status| status.family.context),
        None => None,
    };
    let (recorded_auth_time, recorded_acr, recorded_amr, notes) =
        recorded_sign_in(recorded.as_ref());
    Ok(TokenFacts {
        kind: claims.kind,
        sub,
        org_id: claims.org_id,
        scopes,
        client_scopes,
        client_id: claims.client_id.clone(),
        azp: claims
            .extra
            .get("azp")
            .and_then(Value::as_str)
            .map(str::to_string),
        aud: claims.aud.clone(),
        act: claims.act.clone(),
        may_act: claims.may_act.clone(),
        cnf_jkt: claims.bound_jkt().map(str::to_string),
        cnf_x5t: claims.bound_x5t().map(str::to_string),
        family_id,
        session_sid: claims
            .extra
            .get(GRANT_ID_CLAIM)
            .and_then(Value::as_str)
            .is_some()
            .then(|| claims.sid.map(|id| id.to_string()))
            .flatten(),
        jti: Uuid::parse_str(&claims.jti).ok(),
        exp: claims.exp,
        role,
        authorization_details: claims.authorization_details.clone(),
        downscoped: claims.downscoped,
        auth_time: claims.auth_time.or(recorded_auth_time),
        acr: claims.acr.clone().or(recorded_acr),
        amr: claims.amr.clone().or(recorded_amr),
        notes,
    })
}

async fn refresh_token_facts(
    auth: &HekatekeyState,
    config: &TokenConfig,
    token: &str,
) -> Result<TokenFacts, OAuthError> {
    if !config.settings.exchange.accept_refresh_tokens {
        return Err(invalid_subject(
            "refresh tokens are not accepted as subject tokens (tokenExchange.acceptRefreshTokens)",
        ));
    }
    if !looks_like_refresh_token(token) {
        return Err(invalid_subject("not a refresh token"));
    }
    let (status, record) = auth
        .tokens
        .refresh_store()
        .inspect(&hash_refresh_token(token))
        .await
        .map_err(|e| OAuthError::server("reading a refresh token", e))?
        .ok_or_else(|| invalid_subject("unknown refresh token"))?;
    if crate::keycloak::current().is_some_and(|realm| realm.org_id != status.family.org_id) {
        return Err(invalid_subject("unknown refresh token"));
    }
    let own = lifetimes_of(auth, &status.family.client_id).await?;
    let judged = refresh_use(auth, &status, &own).await?;
    if !judged.is_active(&status, &record, Utc::now()) {
        return Err(invalid_subject("the refresh token is not active"));
    }
    let family = status.family;
    let expires = judged.token_ends_at(&family, &record);
    family_facts(auth, config, family, record.created_at, expires.timestamp()).await
}

/// What a grant allows: never more than the user consented to and their role
/// still holds, for the client it was issued to, through the agent it was
/// delegated to (if any), and only while it lives.
async fn family_facts(
    auth: &HekatekeyState,
    config: &TokenConfig,
    family: RefreshFamily,
    issued_at: DateTime<Utc>,
    exp: i64,
) -> Result<TokenFacts, OAuthError> {
    let standing = member_standing(auth, family.org_id, family.user_id)
        .await
        .map_err(|_| OAuthError::server("checking membership", "membership check failed"))?;
    let client_clock = client_not_before(auth, &family.client_id)
        .await
        .map_err(|e| OAuthError::server("checking access", e.message()))?;
    let user_clock = user_not_before(auth, family.org_id, family.user_id)
        .await
        .map_err(|e| OAuthError::server("checking access", e.message()))?;
    let issued = issued_at.timestamp();
    let client_stale =
        hekatekey_identity::keycloak_representation::client::issued_before(client_clock, issued);
    let user_stale =
        hekatekey_identity::keycloak_representation::client::issued_before(user_clock, issued);
    if standing.is_stale(issued_at) || client_stale || user_stale {
        return Err(invalid_subject(
            "the token is older than its organization accepts",
        ));
    }
    let role = standing
        .role
        .ok_or_else(|| invalid_subject("the user is not a member in good standing"))?;
    let context = family.context.as_ref();
    let role = context
        .and_then(|context| context.role_ceiling)
        .map_or(role, |cap| role.lesser(cap));
    let mut scopes = family.scopes.intersect(
        &role_scopes(auth, family.org_id, role)
            .await
            .map_err(|_| OAuthError::server("loading settings", "settings unavailable"))?,
    );
    let act = match context.and_then(|context| context.agent_id) {
        Some(agent_id) => {
            let agent = live_agent(auth, family.org_id, agent_id)
                .await
                .map_err(|_| OAuthError::server("agent lookup", "agent lookup failed"))?
                .ok_or_else(|| invalid_subject("the agent it was granted to is not active"))?;
            scopes = scopes.intersect(&agent.allowed_scopes);
            Some(DelegationChain::extend(&agent_id.to_string(), TokenSubjectKind::Agent, None).act)
        }
        None => None,
    };
    // The audience of the grant's own access tokens.
    let mut audiences = context.map_or_else(Vec::new, |context| context.resources.clone());
    if audiences.is_empty() {
        audiences.push(config.audience());
    }
    let bindings = auth.dpop.bindings();
    let cnf_jkt = bindings
        .family_jkt(family.family_id)
        .await
        .map_err(|e| OAuthError::server("reading a grant", e))?;
    let cnf_x5t = bindings
        .family_x5t(family.family_id)
        .await
        .map_err(|e| OAuthError::server("reading a grant", e))?;
    let granted = context.map_or_else(Vec::new, |context| context.scopes.clone());
    let client_scopes = ClientScopes::of_grant(&family.client_id, &granted, family.user_id, role)
        .await
        .map_err(|e| OAuthError::server("the client's scopes", e))?;
    let role = client_scopes.role;
    let (auth_time, acr, amr, notes) = recorded_sign_in(context);
    Ok(TokenFacts {
        kind: TokenSubjectKind::User,
        sub: family.user_id,
        org_id: family.org_id,
        scopes,
        client_scopes,
        authorization_details: context.and_then(|context| context.authorization_details.clone()),
        client_id: family.client_id,
        azp: None,
        aud: audience_of(audiences),
        act,
        may_act: None,
        cnf_jkt,
        cnf_x5t,
        family_id: Some(family.family_id),
        session_sid: None,
        jti: None,
        exp,
        role,
        downscoped: context.is_some_and(|context| context.downscoped),
        auth_time,
        acr,
        amr,
        notes,
    })
}

/// An ID token (or other non-access-token JWT) this deployment signed,
/// issued to the requesting client. It stands for the grant it came from
/// (its `grant_id` claim), and for no more than that grant.
async fn id_token_facts(
    auth: &HekatekeyState,
    config: &TokenConfig,
    token: &str,
    client_id: &str,
) -> Result<TokenFacts, OAuthError> {
    let jwks = auth
        .tokens
        .jwks()
        .await
        .map_err(|e| OAuthError::server("loading the key set", e))?;
    let jwks = serde_json::to_value(&*jwks)
        .ok()
        .and_then(|value| parse_public_jwk_set(&value).ok())
        .ok_or_else(|| OAuthError::server("loading the key set", "unusable key set"))?;
    let claims = verify_signed_jwt_with_pqc(
        token,
        &jwks,
        &config.issuer,
        config.clock_leeway().num_seconds(),
        Utc::now().timestamp(),
        config.settings.pqc_only,
    )
    .map_err(invalid_subject)?;
    let audience = crate::keycloak::client_ids::published(client_id)
        .await
        .map_err(|e| OAuthError::server("client lookup", e))?;
    let audience_ok = match claims.get("aud") {
        Some(Value::String(one)) => *one == audience,
        Some(Value::Array(many)) => many.iter().any(|a| a.as_str() == Some(audience.as_str())),
        _ => false,
    };
    if !audience_ok {
        return Err(invalid_subject(
            "the ID token was not issued to this client",
        ));
    }
    let grant_id = claims
        .get(GRANT_ID_CLAIM)
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| invalid_subject("the ID token names no grant (grant_id)"))?;
    let status = auth
        .tokens
        .refresh_store()
        .family_status(grant_id)
        .await
        .map_err(|e| OAuthError::server("reading a grant", e))?
        .ok_or_else(|| invalid_subject("the grant it came from is gone"))?;
    let own = lifetimes_of(auth, &status.family.client_id).await?;
    let judged = refresh_use(auth, &status, &own).await?;
    if !is_family_live(&status, &judged.rule.session, Utc::now())
        || status.family.client_id != client_id
    {
        return Err(invalid_subject("the grant it came from has ended"));
    }
    let time = |name| claims.get(name).and_then(Value::as_i64).unwrap_or(0);
    let issued = issued_at(time("iat"));
    let expires = time("exp").min(judged.ends_at(&status.family).timestamp());
    let mut facts = family_facts(auth, config, status.family, issued, expires).await?;
    facts.session_sid = claims
        .get("sid")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(facts)
}

/// Verify a JWT this deployment signed that is NOT an access token (an ID
/// token): under the published keys, `typ` absent or `JWT`, `iss` exactly the
/// issuer, unexpired. Returns its claims.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn verify_signed_jwt(
    token: &str,
    jwks: &JwkSet,
    issuer: &str,
    leeway: i64,
    now: i64,
) -> Result<Map<String, Value>, &'static str> {
    verify_signed_jwt_with_pqc(token, jwks, issuer, leeway, now, false)
}

/// [`verify_signed_jwt`], restricting the signature algorithm allowlist to
/// post-quantum algorithms (`ML-DSA-65`, `ML-DSA-87`) when `pqc_only` is true.
pub(crate) fn verify_signed_jwt_with_pqc(
    token: &str,
    jwks: &JwkSet,
    issuer: &str,
    leeway: i64,
    now: i64,
    pqc_only: bool,
) -> Result<Map<String, Value>, &'static str> {
    let jws = CompactJws::parse(token).map_err(|_| "not a JWT")?;
    match jws.header.typ.as_deref() {
        None => {}
        Some(typ) if typ.eq_ignore_ascii_case("JWT") => {}
        Some(_) => return Err("not an ID token (typ)"),
    }
    let allowed: &[JwsAlgorithm] = if pqc_only {
        &JwsAlgorithm::POST_QUANTUM
    } else {
        &[
            JwsAlgorithm::MlDsa65,
            JwsAlgorithm::MlDsa87,
            JwsAlgorithm::Es256,
            JwsAlgorithm::Ps256,
            JwsAlgorithm::Rs256,
        ]
    };
    match jws.verify(VerificationKeys::Public(jwks), allowed) {
        Ok(_) => {}
        Err(JwsError::AlgorithmNotAllowed(_)) => return Err("algorithm not accepted"),
        Err(JwsError::NoMatchingKey) => return Err("signed by no published key"),
        Err(_) => return Err("bad signature"),
    }
    let claims = jws.claims().map_err(|_| "malformed payload")?;
    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err("issued by another issuer");
    }
    let exp = claims.get("exp").and_then(Value::as_i64).ok_or("no exp")?;
    if exp <= now - leeway {
        return Err("expired");
    }
    if claims
        .get("iat")
        .and_then(Value::as_i64)
        .is_some_and(|iat| iat > now + leeway)
    {
        return Err("issued in the future");
    }
    Ok(claims)
}

/// The agent an actor token names, which must be the authenticated client
/// and, when the token is DPoP-bound, the key of the request's proof.
async fn actor_agent(
    auth: &HekatekeyState,
    token: &str,
    kind: &str,
    client: &TokenClient,
    org_id: Uuid,
    proof: Option<&VerifiedProof>,
    client_certificate: Option<&hekatekey_identity::mtls::ClientCertificate>,
) -> Result<Agent, OAuthError> {
    match InputTokenType::parse(kind) {
        Some(InputTokenType::AccessToken) | Some(InputTokenType::Jwt) => {}
        _ => return Err(invalid_actor("actor tokens must be access tokens")),
    }
    let facts = access_token_facts(auth, token)
        .await
        .map_err(|_| invalid_actor("not a live access token of this server"))?;
    if facts.kind != TokenSubjectKind::Agent {
        return Err(invalid_actor("only agents act for others"));
    }
    let Some(agent) = agent_of(client) else {
        return Err(invalid_actor("the actor must authenticate as itself"));
    };
    if agent.agent_id != facts.sub || facts.org_id != org_id {
        return Err(invalid_actor(
            "it names another agent than the one authenticating",
        ));
    }
    if let Some(jkt) = &facts.cnf_jkt {
        if !proof.is_some_and(|p| bool::from(p.jkt.as_bytes().ct_eq(jkt.as_bytes()))) {
            return Err(invalid_actor(
                "it is DPoP-bound: the request's proof must be signed by its key",
            ));
        }
    }
    if let Some(x5t) = &facts.cnf_x5t {
        let presented =
            client_certificate.map(hekatekey_identity::mtls::ClientCertificate::thumbprint);
        if !presented
            .is_some_and(|presented| hekatekey_identity::mtls::thumbprints_match(presented, x5t))
        {
            return Err(invalid_actor(
                "it is bound to a TLS client certificate: the request must use that certificate",
            ));
        }
    }
    Ok(agent.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hekatekey_identity::signing_key::{
        generate_signing_key, publishable_jwks, KeyEncryptionKey, KeyEncryptionKeyRing,
        LocalEs256Signer, SigningKey, SigningKeyState, TokenSigner,
    };

    const ISS: &str = "https://id.example.test";

    fn signer_and_jwks() -> (LocalEs256Signer, JwkSet) {
        let kek = KeyEncryptionKey::from_bytes(&[9u8; 32]).unwrap();
        let new = generate_signing_key(&kek).unwrap();
        let signer = LocalEs256Signer::open(
            &KeyEncryptionKeyRing::new(kek),
            &new.kid,
            &new.sealed_private,
        )
        .unwrap();
        let key = SigningKey {
            kid: new.kid.clone(),
            alg: new.alg,
            state: SigningKeyState::Active,
            public_jwk: new.public_jwk,
            created_at: Utc::now(),
            activated_at: Some(Utc::now()),
            activate_after: None,
            retire_after: None,
            retired_at: None,
        };
        let jwks = publishable_jwks(&[key], Utc::now());
        let jwks = parse_public_jwk_set(&serde_json::to_value(&jwks).unwrap()).unwrap();
        (signer, jwks)
    }

    async fn sign(signer: &LocalEs256Signer, header: Value, claims: Value) -> String {
        use base64::Engine;
        let b64 = |v: &Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
        };
        let input = format!("{}.{}", b64(&header), b64(&claims));
        let sig = signer.sign(input.as_bytes()).await.unwrap();
        format!(
            "{input}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig)
        )
    }

    // req: rfc8693-2.1-i
    #[tokio::test]
    async fn id_token_subjects_are_verified_as_id_tokens_of_this_issuer() {
        let (signer, jwks) = signer_and_jwks();
        let now = Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": ISS, "sub": Uuid::now_v7().to_string(), "aud": "client-1",
            "exp": now + 300, "iat": now, "org_id": Uuid::now_v7().to_string()
        });
        let header = serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": signer.kid() });
        let good = sign(&signer, header.clone(), claims.clone()).await;
        assert!(verify_signed_jwt(&good, &jwks, ISS, 30, now).is_ok());
        assert_eq!(
            verify_signed_jwt(&good, &jwks, "https://other.example", 30, now),
            Err("issued by another issuer")
        );
        assert_eq!(
            verify_signed_jwt(&good, &jwks, ISS, 30, now + 1000),
            Err("expired")
        );
        let access = sign(
            &signer,
            serde_json::json!({ "alg": "ES256", "typ": "at+jwt", "kid": signer.kid() }),
            claims.clone(),
        )
        .await;
        assert_eq!(
            verify_signed_jwt(&access, &jwks, ISS, 30, now),
            Err("not an ID token (typ)")
        );
        let (other_signer, _) = signer_and_jwks();
        let forged = sign(
            &other_signer,
            serde_json::json!({ "alg": "ES256", "typ": "JWT", "kid": signer.kid() }),
            claims,
        )
        .await;
        assert_eq!(
            verify_signed_jwt(&forged, &jwks, ISS, 30, now),
            Err("bad signature")
        );
    }
}
