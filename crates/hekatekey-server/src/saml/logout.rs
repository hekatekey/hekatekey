//! Single logout (SAML Profiles §4.4): ending a session at every Service
//! Provider it signed in to.
//!
//! **By the browser.** A logout the user sees, whether a Service Provider
//! asked for it ([`requested`]) or the OpenID Connect end-session endpoint
//! did ([`start`]), takes the browser to each Service Provider that wants to
//! be told that way, one after the other. Each stop is a stored, single-use
//! [`Step`]: its id is the `LogoutRequest`'s, so the `LogoutResponse` that
//! names it ([`answered`]) brings the browser to the next one. The last step
//! ends where the logout began.
//!
//! **From server to server.** The back-channel worker tells everyone else
//! ([`deliver_ended`]): Service Providers without front-channel logout, those
//! of sessions that ended without a browser, and those a browser set out for
//! and did not reach in time.
//!
//! A step belongs to whoever holds its unguessable id. It ends no session
//! and says nothing about the user, so nothing else guards it.

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use chrono::{Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::logout::{origin_of, BackchannelOutcome};
use hekatekey_identity::saml::logout::{
    build_logout_request, build_logout_response, check_issue_instant, parse_logout_request_xml,
    parse_logout_response_xml, parse_soap_logout_response, LogoutRequestParams, SamlMessage,
    REPLAY_WINDOW,
};
use hekatekey_identity::saml::models::{
    BackchannelLogoutUrl, ParsedLogoutRequest, SamlBinding, SamlServiceProvider,
};
use hekatekey_identity::saml::store::SamlParticipant;
use hekatekey_identity::saml::xmldsig::extract_public_key_from_pem;
use hekatekey_identity::saml::{generate_saml_id, SamlError};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::effective_base_url;
use super::idp_routes::{invalid, issuer, refused, IdentityProvider, Message};
use super::sign_in::{self, post_to, session_index};
use crate::auth::cookie_session_id;
use crate::auth::login_hardening::ClientContext;
use crate::logout::backchannel::BackchannelClient;
use crate::logout::endpoint::{self, EndedSession, LogoutRequest};
use crate::oauth::interaction::{self, sha256_hex, BrowserSession};
use crate::oauth::{no_store, see_other};
use crate::state::HekatekeyState;
use crate::ui::render;
use crate::{internal_error, ApiError, ErrorResponse};

/// How long the browser has to reach every Service Provider before the
/// worker tells those left.
const BROWSER_TIME: Duration = Duration::minutes(5);
/// How long a `LogoutRequest` of this server's can be used.
const REQUEST_TTL: Duration = Duration::minutes(5);
/// The `browser_hash` of a stored step: no browser's, so the end-session
/// endpoint takes none for a request of its own.
const STEP_MARK: &str = "saml";

/// A Service Provider the browser is to be taken to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Stop {
    participant_id: Uuid,
    sp_id: Uuid,
    idp_entity_id: String,
    session_index: String,
    name_id: String,
    name_id_format: String,
}

impl From<SamlParticipant> for Stop {
    fn from(found: SamlParticipant) -> Self {
        Stop {
            participant_id: found.id,
            sp_id: found.participant.sp_id,
            idp_entity_id: found.participant.idp_entity_id,
            session_index: found.participant.session_index,
            name_id: found.participant.name_id,
            name_id_format: found.participant.name_id_format,
        }
    }
}

/// What a logout ends with.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum End {
    /// The page, or the redirect, an end-session request ends with.
    Oidc(Box<LogoutRequest>),
    /// The `LogoutResponse` a Service Provider waits for.
    Saml(Asker),
}

/// The Service Provider that asked for a logout.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Asker {
    sp_id: Uuid,
    idp_entity_id: String,
    request_id: String,
    relay_state: Option<String>,
    /// The request came by the redirect binding.
    redirect: bool,
}

/// One stop of a browser's way through a logout.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Step {
    org_id: Uuid,
    end: End,
    /// Who was sent a `LogoutRequest` with this step's id.
    asked: Option<Stop>,
    left: Vec<Stop>,
    /// Somebody did not confirm its logout.
    partial: bool,
}

/// What is stored while the browser is away.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Stored {
    Step(Step),
    /// A `LogoutRequest` that came by a form of another site, without the
    /// session cookie: it is looked at again when the browser comes back by
    /// a navigation, with it.
    Request {
        org_id: Uuid,
        asker: Asker,
        name_id: String,
        session_indexes: Vec<String>,
        signed: bool,
    },
}

async fn store(state: &HekatekeyState, id: Uuid, stored: &Stored) -> Result<(), ApiError> {
    let failed = |e: Error| internal_error("storing a SAML logout", e);
    let document =
        serde_json::to_value(stored).map_err(|e| internal_error("storing a SAML logout", e))?;
    let expires = Utc::now() + state.global_settings().await?.logout.request_ttl;
    let logouts = &state.logout.store;
    logouts
        .create_request(id, Some(STEP_MARK), &document, expires)
        .await
        .map_err(failed)
}

async fn stored(state: &HekatekeyState, id: Uuid) -> Result<Stored, ApiError> {
    state
        .logout
        .store
        .open_request(id, Utc::now())
        .await
        .map_err(|e| internal_error("loading a SAML logout", e))?
        .filter(|row| row.browser_hash.as_deref() == Some(STEP_MARK))
        .and_then(|row| serde_json::from_value(row.state).ok())
        .ok_or_else(expired)
}

/// Use `id` up. Only one caller goes on with it.
async fn complete(state: &HekatekeyState, id: Uuid) -> Result<(), ApiError> {
    let first = state
        .logout
        .store
        .complete_request(id, Utc::now())
        .await
        .map_err(|e| internal_error("completing a SAML logout", e))?;
    first.then_some(()).ok_or_else(expired)
}

fn expired() -> ApiError {
    refused("this logout has expired or was already completed")
}

async fn continue_url(state: &HekatekeyState, org_id: Uuid, id: Uuid) -> Result<String, ApiError> {
    let base = effective_base_url(state, org_id).await?;
    Ok(format!("{base}/saml/logout/continue?step={id}"))
}

/// The Service Provider of a stop, disabled or not: it may still have a
/// session.
async fn service_provider(
    state: &HekatekeyState,
    org_id: Uuid,
    id: Uuid,
) -> Result<Option<SamlServiceProvider>, ApiError> {
    state
        .saml
        .store
        .get_service_provider(org_id, id)
        .await
        .map_err(|e| internal_error("loading SAML SP client", e))
}

// ── leaving a session ────────────────────────────────────────────────────

/// The Service Providers the browser is to be taken to because `session_id`
/// is about to end. The worker leaves them to the browser for a while.
pub(crate) async fn stops_of(
    state: &HekatekeyState,
    session_id: Uuid,
    org_id: Uuid,
) -> Result<Vec<Stop>, Error> {
    let store = &state.saml.store;
    let mut stops = Vec::new();
    for participant in store.participants_of_session(session_id).await? {
        let sp = store
            .get_service_provider(org_id, participant.participant.sp_id)
            .await?;
        if sp.is_some_and(|sp| sp.logs_out_in_browser()) {
            stops.push(Stop::from(participant));
        }
    }
    let ids: Vec<Uuid> = stops.iter().map(|stop| stop.participant_id).collect();
    if !ids.is_empty() {
        store.defer_participants(&ids, BROWSER_TIME).await?;
    }
    Ok(stops)
}

/// Take the browser through `stops`, then to `end`. With `frames` (the
/// OpenID Connect front-channel logout URLs), their page comes first.
pub(crate) async fn start(
    state: &HekatekeyState,
    org_id: Uuid,
    stops: Vec<Stop>,
    end: End,
) -> Result<Response, ApiError> {
    let step = Step {
        org_id,
        end,
        asked: None,
        left: stops,
        partial: false,
    };
    advance(state, step).await
}

/// Store the way through `stops` to `end` for later, and return the URL that
/// takes the browser on it.
pub(crate) async fn start_later(
    state: &HekatekeyState,
    org_id: Uuid,
    stops: Vec<Stop>,
    end: End,
) -> Result<String, ApiError> {
    let id = Uuid::new_v4();
    let step = Step {
        org_id,
        end,
        asked: None,
        left: stops,
        partial: false,
    };
    store(state, id, &Stored::Step(step)).await?;
    continue_url(state, org_id, id).await
}

/// Go to the next Service Provider, or to the end.
async fn advance(state: &HekatekeyState, mut step: Step) -> Result<Response, ApiError> {
    while !step.left.is_empty() {
        let stop = step.left.remove(0);
        let Some(sp) = service_provider(state, step.org_id, stop.sp_id).await? else {
            continue;
        };
        let Some((url, binding)) = sp.logout_destination(true) else {
            continue;
        };
        // The worker may have been faster.
        let first = state
            .saml
            .store
            .finish_participant(stop.participant_id)
            .await;
        if !first.map_err(|e| internal_error("ending a SAML session", e))? {
            continue;
        }
        let id = Uuid::new_v4();
        let message = request_to(&stop, url, &format!("_{}", id.simple()));
        let next = destinations(state, &step).await?;
        step.asked = Some(stop);
        let org_id = step.org_id;
        store(state, id, &Stored::Step(step)).await?;
        return send(state, org_id, &message, (url, binding), None, &next).await;
    }
    finish(state, step).await
}

fn request_to(stop: &Stop, destination: &str, id: &str) -> SamlMessage {
    build_logout_request(&LogoutRequestParams {
        id,
        idp_entity_id: &stop.idp_entity_id,
        destination,
        name_id: &stop.name_id,
        name_id_format: &stop.name_id_format,
        session_index: &stop.session_index,
        now: Utc::now(),
        ttl: REQUEST_TTL,
    })
}

/// Everywhere the browser may still be redirected from here: a form's
/// `form-action` policy covers the whole chain.
async fn destinations(state: &HekatekeyState, step: &Step) -> Result<Vec<String>, ApiError> {
    let mut urls = vec![effective_base_url(state, step.org_id).await?];
    for stop in &step.left {
        if let Some(sp) = service_provider(state, step.org_id, stop.sp_id).await? {
            urls.extend(sp.logout_destination(true).map(|(url, _)| url.to_string()));
        }
    }
    match &step.end {
        End::Oidc(request) => urls.extend(request.redirect_target()),
        End::Saml(asker) => {
            if let Some(sp) = service_provider(state, step.org_id, asker.sp_id).await? {
                urls.extend(
                    sp.logout_destination(asker.redirect)
                        .map(|(url, _)| url.to_string()),
                );
            }
        }
    }
    Ok(urls)
}

async fn send(
    state: &HekatekeyState,
    org_id: Uuid,
    message: &SamlMessage,
    (url, binding): (&str, SamlBinding),
    relay_state: Option<&str>,
    next: &[String],
) -> Result<Response, ApiError> {
    let signer = state.saml.signer(state, org_id).await?;
    let failed = |e: SamlError| internal_error("signing a SAML logout message", e);
    Ok(match binding {
        SamlBinding::HttpRedirect => {
            let to = message
                .redirect(url, relay_state, &signer)
                .map_err(failed)?;
            let mut response = see_other(&to);
            no_store(&mut response);
            response
        }
        SamlBinding::HttpPost => post_to(
            url,
            message.parameter(),
            &message.post(&signer).map_err(failed)?,
            relay_state,
            next,
        ),
    })
}

async fn finish(state: &HekatekeyState, step: Step) -> Result<Response, ApiError> {
    match step.end {
        End::Oidc(request) => endpoint::signed_out(state, &request, step.org_id).await,
        End::Saml(asker) => {
            let sp = service_provider(state, step.org_id, asker.sp_id)
                .await?
                .ok_or_else(expired)?;
            let to = sp
                .logout_destination(asker.redirect)
                .ok_or_else(no_logout_url)?;
            let message = build_logout_response(
                &asker.idp_entity_id,
                to.0,
                &asker.request_id,
                step.partial,
                Utc::now(),
            );
            let relay_state = asker.relay_state.as_deref();
            send(state, step.org_id, &message, to, relay_state, &[]).await
        }
    }
}

fn no_logout_url() -> ApiError {
    refused("the SAML Service Provider has no single logout URL")
}

// ── what Service Providers send ──────────────────────────────────────────

/// A `LogoutResponse` to a request of this server's.
pub(super) async fn answered(
    state: &HekatekeyState,
    idp: &IdentityProvider,
    message: &Message,
) -> Result<Response, ApiError> {
    let response = parse_logout_response_xml(&message.xml()?).map_err(invalid)?;
    let id = response
        .in_response_to
        .strip_prefix('_')
        .and_then(|id| Uuid::try_parse(id).ok())
        .ok_or_else(expired)?;
    let Stored::Step(mut step) = stored(state, id).await? else {
        return Err(expired());
    };
    let asked = step
        .asked
        .take()
        .filter(|asked| step.org_id == idp.org_id && asked.idp_entity_id == idp.entity_id)
        .ok_or_else(expired)?;
    let sp = service_provider(state, step.org_id, asked.sp_id)
        .await?
        .filter(|sp| sp.entity_id == response.issuer)
        .ok_or_else(|| refused("the LogoutResponse is another Service Provider's"))?;
    message.verify(&sp, &idp.slo_url, response.destination.as_deref())?;
    check_issue_instant(response.issue_instant, Utc::now()).map_err(invalid)?;
    complete(state, id).await?;
    step.partial |= !response.success;
    advance(state, step).await
}

/// A Service Provider's `LogoutRequest`. It ends sessions it signed the user
/// in to, and no other: the one it names, if signed; the browser's, if named,
/// or if signed for the user signed in there.
pub(super) async fn requested(
    state: &HekatekeyState,
    idp: &IdentityProvider,
    message: &Message,
    headers: &HeaderMap,
    ctx: &ClientContext,
) -> Result<Response, ApiError> {
    let request = parse_logout_request_xml(&message.xml()?).map_err(invalid)?;
    let sp = issuer(state, idp.org_id, &request.issuer).await?;
    message.verify(&sp, &idp.slo_url, request.destination.as_deref())?;
    request.check_time(Utc::now()).map_err(invalid)?;
    if sp.logout_destination(message.is_redirect()).is_none() {
        return Err(no_logout_url());
    }
    check_first_use(state, &sp, &request).await?;
    let asker = Asker {
        sp_id: sp.id,
        idp_entity_id: idp.entity_id.clone(),
        request_id: request.id,
        relay_state: message.relay_state.clone(),
        redirect: message.is_redirect(),
    };
    let signed = sp.requires_signature();
    let mut sessions = Vec::new();
    if signed {
        for index in &request.session_indexes {
            sessions.extend(session_named(state, &sp, index).await?);
        }
    }
    if sessions.is_empty() && cookie_session_id(headers).is_none() && !message.is_redirect() {
        let id = Uuid::new_v4();
        let pending = Stored::Request {
            org_id: sp.org_id,
            asker,
            name_id: request.name_id,
            session_indexes: request.session_indexes,
            signed,
        };
        store(state, id, &pending).await?;
        return Ok(see_other(&continue_url(state, sp.org_id, id).await?));
    }
    if sessions.is_empty() {
        let (name_id, indexes) = (&request.name_id, &request.session_indexes);
        sessions.extend(session_here(state, &sp, headers, name_id, indexes, signed).await?);
    }
    leave(state, ctx, headers, &sp, sessions, asker).await
}

async fn check_first_use(
    state: &HekatekeyState,
    sp: &SamlServiceProvider,
    request: &ParsedLogoutRequest,
) -> Result<(), ApiError> {
    let first = state
        .storage
        .jwt_replay
        .record(
            &format!("saml-logout:{}", sp.id),
            &sha256_hex(&request.id),
            Utc::now() + REPLAY_WINDOW,
        )
        .await
        .map_err(|e| internal_error("recording the LogoutRequest", e))?;
    first
        .then_some(())
        .ok_or_else(|| refused("this LogoutRequest was already used"))
}

/// The open session `sp` knows as `index`.
async fn session_named(
    state: &HekatekeyState,
    sp: &SamlServiceProvider,
    index: &str,
) -> Result<Option<BrowserSession>, ApiError> {
    let found = state
        .saml
        .store
        .participant_by_index(sp.org_id, sp.id, index)
        .await
        .map_err(|e| internal_error("looking up a SAML session", e))?;
    match found {
        Some(found) => interaction::session_by_id(state, found.participant.session_id).await,
        None => Ok(None),
    }
}

/// The browser's own session, if a request of `sp` may end it.
async fn session_here(
    state: &HekatekeyState,
    sp: &SamlServiceProvider,
    headers: &HeaderMap,
    name_id: &str,
    indexes: &[String],
    signed: bool,
) -> Result<Option<BrowserSession>, ApiError> {
    let Some(session) = interaction::browser_session(state, headers).await? else {
        return Ok(None);
    };
    let participants = state
        .saml
        .store
        .participants_of_session(session.session_id)
        .await
        .map_err(|e| internal_error("looking up a SAML session", e))?;
    let known_as = participants
        .iter()
        .find(|p| p.participant.sp_id == sp.id && p.participant.org_id == sp.org_id);
    // Only who signed the user in knows the index; without one, it takes a
    // signature and the user's own identifier.
    let may = match known_as {
        None => false,
        Some(_) if indexes.contains(&session_index(session.session_id)) => true,
        Some(p) => indexes.is_empty() && signed && p.participant.name_id == name_id,
    };
    Ok(may.then_some(session))
}

/// End `sessions` at the request of `sp`, everywhere, and answer it.
async fn leave(
    state: &HekatekeyState,
    ctx: &ClientContext,
    headers: &HeaderMap,
    sp: &SamlServiceProvider,
    sessions: Vec<BrowserSession>,
    asker: Asker,
) -> Result<Response, ApiError> {
    let settings = state.global_settings().await?;
    let (mut stops, mut frames, mut cookies) = (Vec::new(), Vec::new(), Vec::new());
    for session in &sessions {
        // The one that asks has ended its own session.
        let participants = state
            .saml
            .store
            .participants_of_session(session.session_id)
            .await
            .map_err(|e| internal_error("looking up a SAML session", e))?;
        for participant in participants {
            if participant.participant.sp_id == sp.id {
                state
                    .saml
                    .store
                    .finish_participant(participant.id)
                    .await
                    .map_err(|e| internal_error("ending a SAML session", e))?;
            }
        }
        let mut ended = endpoint::end_session(
            state,
            ctx,
            session,
            Some(&sign_in::client_id(sp.id)),
            settings.logout.revoke_offline_tokens,
        )
        .await;
        stops.append(&mut ended.saml);
        frames.extend(frontchannel(state, &ended).await?);
        if cookie_session_id(headers) == Some(session.session_id) {
            cookies = endpoint::cleared_cookies(&settings.auth);
        }
    }
    let end = End::Saml(asker);
    let response = if frames.is_empty() {
        start(state, sp.org_id, stops, end).await?
    } else {
        let next = start_later(state, sp.org_id, stops, end).await?;
        let origins: Vec<String> = frames.iter().filter_map(|frame| origin_of(frame)).collect();
        let page = json!({
            "cancelled": false,
            "problem": null,
            "client": null,
            "frontchannel": { "frames": frames, "continue": next },
        });
        let locale = render::locale_for(headers, &[], None);
        render::render_frontchannel_page(state, Some(sp.org_id), locale, page, &origins).await
    };
    Ok(interaction::with_cookies(response, cookies))
}

/// The front-channel logout URLs of the OpenID Connect clients of a session.
async fn frontchannel(
    state: &HekatekeyState,
    ended: &EndedSession,
) -> Result<Vec<String>, ApiError> {
    match crate::auth::token_routes::token_config(state, None).await? {
        Some(config) => Ok(endpoint::frontchannel_urls(state, &config, ended).await),
        None => Ok(Vec::new()),
    }
}

#[derive(Deserialize)]
pub struct ContinueQuery {
    pub step: Uuid,
}

/// Where a browser goes on with a SAML single logout after a page of this
/// server's.
#[utoipa::path(
    get,
    path = "/saml/logout/continue",
    security(()),
    tag = "saml",
    params(("step" = Uuid, Query, description = "The step, usable once")),
    responses(
        (status = 200, description = "Auto-submit form to the next Service Provider, or the signed-out page", content_type = "text/html"),
        (status = 303, description = "To the next Service Provider, or back to the application"),
        (status = 400, description = "Expired or already used", body = ErrorResponse),
    )
)]
pub async fn continue_logout(
    State(state): State<HekatekeyState>,
    ctx: ClientContext,
    headers: HeaderMap,
    Query(query): Query<ContinueQuery>,
) -> Result<Response, ApiError> {
    match stored(&state, query.step).await? {
        // That one continues with its LogoutResponse.
        Stored::Step(step) if step.asked.is_some() => Err(expired()),
        Stored::Step(step) => {
            complete(&state, query.step).await?;
            advance(&state, step).await
        }
        Stored::Request {
            org_id,
            asker,
            name_id,
            session_indexes,
            signed,
        } => {
            complete(&state, query.step).await?;
            let sp = service_provider(&state, org_id, asker.sp_id)
                .await?
                .filter(|sp| sp.enabled)
                .ok_or_else(expired)?;
            let here =
                session_here(&state, &sp, &headers, &name_id, &session_indexes, signed).await?;
            leave(
                &state,
                &ctx,
                &headers,
                &sp,
                here.into_iter().collect(),
                asker,
            )
            .await
        }
    }
}

// ── from server to server ────────────────────────────────────────────────

/// Tell one Service Provider that a session of its has ended.
async fn deliver(
    state: &HekatekeyState,
    client: &BackchannelClient,
    participant: &SamlParticipant,
) -> Result<BackchannelOutcome, ApiError> {
    let known = &participant.participant;
    let sp = service_provider(state, known.org_id, known.sp_id).await?;
    let Some((sp, url)) = sp
        .as_ref()
        .and_then(|sp| sp.backchannel_logout().map(|url| (sp, url)))
    else {
        // Nowhere to tell it.
        return Ok(BackchannelOutcome::Delivered);
    };
    let signer = state.saml.signer(state, known.org_id).await?;
    let failed = |e: SamlError| internal_error("signing a SAML logout message", e);
    let stop = Stop::from(participant.clone());
    let id = generate_saml_id();
    match url {
        BackchannelLogoutUrl::Post(url) => {
            let field = request_to(&stop, url, &id).post(&signer).map_err(failed)?;
            let answer = client.post_form(url, "SAMLRequest", &field).await;
            // It answers for a browser: with a page, or a redirect.
            Ok(match answer {
                Ok((200..=399, _)) => BackchannelOutcome::Delivered,
                Ok((status, _)) => {
                    hekatekey_identity::logout::classify_backchannel_response(status)
                }
                Err(outcome) => outcome,
            })
        }
        BackchannelLogoutUrl::Soap(url) => {
            let envelope = request_to(&stop, url, &id).soap(&signer).map_err(failed)?;
            let (status, body) = match client.post_soap(url, envelope).await {
                Ok(answer) => answer,
                Err(outcome) => return Ok(outcome),
            };
            if status != 200 {
                return Ok(hekatekey_identity::logout::classify_backchannel_response(
                    status,
                ));
            }
            Ok(match soap_answer(sp, &id, &body) {
                Ok(()) => BackchannelOutcome::Delivered,
                Err(reason) => BackchannelOutcome::Rejected { reason },
            })
        }
    }
}

/// Whether `body` is `sp` confirming the logout request `id`.
fn soap_answer(sp: &SamlServiceProvider, id: &str, body: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(body).map_err(|_| "the answer is not UTF-8".to_string())?;
    let key = match (&sp.sp_x509_cert_pem, sp.requires_signature()) {
        (_, false) => None,
        (Some(pem), true) => Some(extract_public_key_from_pem(pem).map_err(|e| e.to_string())?),
        (None, true) => return Err("no certificate to check the answer with".into()),
    };
    let answer = parse_soap_logout_response(text, key.as_ref()).map_err(|e| e.to_string())?;
    if answer.issuer != sp.entity_id || answer.in_response_to != id {
        return Err("the answer is to another request".into());
    }
    if !answer.success {
        return Err("the Service Provider did not end its session".into());
    }
    Ok(())
}

/// Tell every Service Provider that is due, up to the last. Returns how many
/// accepted and how many attempts failed.
pub(crate) async fn deliver_ended(
    state: &HekatekeyState,
    client: &std::sync::Arc<BackchannelClient>,
    settings: &crate::logout::settings::LogoutSettings,
) -> Result<(u32, u32), Error> {
    const BATCH: u32 = 50;
    let lease = Duration::from_std(settings.backchannel_timeout).unwrap_or(Duration::seconds(5))
        + Duration::seconds(30);
    let (mut delivered, mut failures) = (0, 0);
    loop {
        let claimed = state
            .saml
            .store
            .claim_ended_participants(BATCH, lease)
            .await?;
        let count = claimed.len();
        let mut tasks = tokio::task::JoinSet::new();
        for participant in claimed {
            let (state, client) = (state.clone(), client.clone());
            tasks.spawn(async move {
                let outcome = deliver(&state, &client, &participant).await;
                (participant, outcome)
            });
        }
        while let Some(finished) = tasks.join_next().await {
            let Ok((participant, outcome)) = finished else {
                tracing::error!("a SAML logout task failed");
                continue;
            };
            let outcome = outcome.unwrap_or_else(|_| BackchannelOutcome::Retry {
                reason: "the logout request could not be made".into(),
            });
            let attempt = u32::try_from(participant.attempts).unwrap_or(0) + 1;
            let store = &state.saml.store;
            let (reason, again) = match outcome {
                BackchannelOutcome::Delivered => {
                    store.finish_participant(participant.id).await?;
                    delivered += 1;
                    continue;
                }
                BackchannelOutcome::Retry { reason } => {
                    (reason, attempt < settings.backchannel_max_attempts)
                }
                BackchannelOutcome::Rejected { reason } => (reason, false),
            };
            failures += 1;
            tracing::info!(sp_id = %participant.participant.sp_id, attempt, again, %reason,
                "SAML logout request failed");
            let retry_in = again.then(|| {
                hekatekey_identity::ssf::delivery::retry_delay(
                    attempt,
                    None,
                    crate::logout::backchannel::jitter(),
                )
            });
            store
                .participant_failed(participant.id, retry_in, &reason)
                .await?;
        }
        if count < BATCH as usize {
            return Ok((delivered, failures));
        }
    }
}
