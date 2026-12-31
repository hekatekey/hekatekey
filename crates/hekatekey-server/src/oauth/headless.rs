//! The headless interaction API: a first-party application renders its own
//! sign-in UI and drives the same interaction the hosted pages would, over
//! JSON.
//!
//! # How it works
//!
//! 1. The application sends the browser to `/oauth/authorize` as usual. For
//!    a client registered with a `headlessLoginUri`, the browser is sent
//!    there — `https://app.example.com/login?interaction=<id>` — instead of
//!    the hosted login page.
//! 2. The application reads the interaction (`GET /interaction/{id}`: which
//!    step, what it needs, the CSRF token) and posts each step as JSON:
//!    `POST /interaction/{id}/login` `{email, password, csrf}` (`email` may
//!    be a user name when the state's `signInWith` says so: `email`,
//!    `username` or `username_or_email`),
//!    `/mfa` `{code, csrf}`, `/organization` `{organizationId, csrf}`,
//!    `/consent` `{decision: "approve"|"deny", csrf}`. Every answer is the
//!    new state.
//! 3. When the interaction is `complete`, the application navigates the
//!    browser to `redirectTo` (`/oauth/authorize/resume?interaction=<id>`):
//!    Hekatekey establishes the session there — in its own origin, with its
//!    own cookie — and sends the code to the client's redirect URI.
//!
//! # Security constraints
//!
//! - Only FIRST-PARTY clients with a registered `headlessLoginUri` may use
//!   it (a third party must never see the user's password).
//! - Browser calls are allowed only from the client's registered
//!   `headlessOrigins` (CORS, no credentials); any other `Origin` is
//!   refused. Server-to-server calls (no `Origin`) are allowed — a BFF may
//!   proxy them.
//! - The interaction id is the capability, and the CSRF token is required
//!   on every post; the API never sets cookies. Completing the flow still
//!   needs the browser that STARTED the interaction (its binding cookie is
//!   checked at `/oauth/authorize/resume`), so a sign-in driven elsewhere
//!   cannot be finished in someone else's browser.
//! - The same rate limit, lockout, MFA and audit rules apply as on the
//!   hosted pages.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::oauth_client::OAuthClient;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::authorize::{self, Step};
use super::interaction::{self, Interaction};
use super::pages::{self, Outcome};
use crate::auth::login_hardening::ClientContext;
use crate::auth::sign_in_name;
use crate::auth::HekatekeyState;
use crate::ui::i18n;

fn refuse(status: StatusCode, message: &str) -> Response {
    let mut response = (status, Json(json!({ "error": message }))).into_response();
    super::no_store(&mut response);
    response
}

/// The interaction and its client, if this client may use the headless API
/// and the request's origin is allowed.
async fn load(
    state: &HekatekeyState,
    headers: &HeaderMap,
    id: Uuid,
) -> Result<(Interaction, OAuthClient, Option<HeaderValue>), Response> {
    let interaction = match interaction::load_bound(state, id, None).await {
        // The API belongs to first-party OAuth clients.
        Ok(Some(interaction)) if interaction.state.request.saml.is_none() => interaction,
        Ok(_) => {
            return Err(refuse(
                StatusCode::NOT_FOUND,
                "no such interaction, or it expired",
            ))
        }
        Err(e) => return Err(e.into_response()),
    };
    let client = match crate::clients::lookup_client(
        state,
        &interaction.state.request.client_id,
        None,
    )
    .await
    {
        Ok(client) => client,
        Err(crate::clients::ClientLookupError::Server(e)) => {
            return Err(crate::internal_error("client lookup", e).into_response())
        }
        Err(_) => {
            return Err(refuse(
                StatusCode::NOT_FOUND,
                "no such interaction, or it expired",
            ))
        }
    };
    let policy = match super::resources::client_policy(state, &client).await {
        Ok(policy) => policy,
        Err(e) => return Err(e.into_response()),
    };
    if !policy.first_party || policy.headless_login_uri.is_none() {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "this client may not use the headless interaction API",
        ));
    }
    let allowed_origin = match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => None,
        Some(origin)
            if policy
                .headless_origins
                .iter()
                .any(|allowed| allowed == origin) =>
        {
            HeaderValue::from_str(origin).ok()
        }
        Some(_) => {
            return Err(refuse(
                StatusCode::FORBIDDEN,
                "this origin may not call the headless API",
            ))
        }
    };
    Ok((interaction, client, allowed_origin))
}

fn cors(mut response: Response, origin: Option<HeaderValue>) -> Response {
    if let Some(origin) = origin {
        let headers = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    super::no_store(&mut response);
    response
}

/// The state of an interaction, as the application renders it.
async fn describe(
    state: &HekatekeyState,
    headers: &HeaderMap,
    client_ctx: &ClientContext,
    interaction: Interaction,
    client: &OAuthClient,
    message: Option<&str>,
) -> Response {
    let locale = crate::ui::render::locale_for(
        headers,
        &interaction.state.request.ui_locales,
        interaction.state.locale.as_deref(),
    );
    let strings = i18n::strings(locale, &[]);
    let id = interaction.id;
    let csrf = interaction.state.csrf.clone();
    let resume = match authorize::flow_for(state, headers, interaction.clone(), false).await {
        Ok(flow) => format!(
            "{}/oauth/authorize/resume?interaction={id}",
            flow.config.issuer
        ),
        Err(_) => String::new(),
    };
    let mut flow = match authorize::flow_for(state, headers, interaction, false).await {
        Ok(flow) => flow,
        Err(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "this interaction can no longer continue",
            )
        }
    };
    let mut body = json!({
        "interaction": id,
        "csrf": csrf,
        "locale": locale.tag(),
        "client": { "id": client.client_id, "name": client.display_name(Some(locale.tag())) },
        "error": message.and_then(|key| strings.get(key).cloned()),
        "errorCode": message,
    });
    let step = authorize::advance(state, headers, client_ctx, &mut flow).await;
    let extra = match step {
        Ok(Step::Login) => {
            let org = sign_in_name::organization_of(state, client).await;
            let asked_for = match org {
                Ok(org) => sign_in_name::asked_for(state, org).await,
                Err(e) => Err(e),
            };
            match asked_for {
                Ok(asked_for) => json!({
                    "step": "login",
                    "requiredInputs": ["email", "password"],
                    "signInWith": asked_for,
                }),
                Err(e) => return e.into_response(),
            }
        }
        Ok(Step::Registration) => json!({
            "step": "register",
            "requiredInputs": ["email", "password", "password-confirm"],
        }),
        Ok(Step::SecondFactor) => json!({ "step": "mfa", "requiredInputs": ["code"] }),
        Ok(Step::Organization {
            choices,
            not_member,
        }) => json!({
            "step": "organization",
            "requiredInputs": ["organizationId"],
            "organizations": choices,
            "notMemberOfRequested": not_member,
        }),
        Ok(Step::Consent { scopes, .. }) => {
            if let Some(interaction) = flow.interaction.as_mut() {
                if let Err(e) = pages::offer_scopes(state, interaction, &scopes).await {
                    return e.into_response();
                }
            }
            let descriptions =
                match authorize::scope_descriptions(&client.client_id, &scopes, &strings).await {
                    Ok(descriptions) => descriptions,
                    Err(e) => return e.into_response(),
                };
            json!({
                "step": "consent",
                "requiredInputs": ["decision"],
                "scopes": descriptions,
            })
        }
        // An application-initiated action or first-broker-login step runs in the browser, after resume.
        Ok(Step::Resume)
        | Ok(Step::RequiredAction { .. })
        | Ok(Step::BrokerReview)
        | Ok(Step::BrokerConfirmLink)
        | Ok(Step::Done(_)) => {
            json!({ "step": "complete", "redirectTo": resume })
        }
        // The error is delivered to the client when the browser resumes.
        Err(_) => json!({ "step": "complete", "redirectTo": resume }),
    };
    if let (Some(body), Value::Object(extra)) = (body.as_object_mut(), extra) {
        body.extend(extra);
    }
    Json(body).into_response()
}

/// The current step of an interaction.
#[utoipa::path(get, path = "/interaction/{id}", security(()), tag = "oauth",
    params(("id" = Uuid, Path, description = "The interaction id")),
    responses((status = 200, description = "`step` (login, mfa, organization, consent, complete), the CSRF token, and what the step needs. On login, `signInWith` says what `email` takes: `email`, `username` or `username_or_email`"),
              (status = 403, description = "Not a headless client, or origin not allowed"),
              (status = 404, description = "Unknown or expired")))]
pub async fn get_interaction(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let (interaction, client, origin) = match load(&state, &headers, id).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let response = describe(&state, &headers, &client_ctx, interaction, &client, None).await;
    cors(response, origin)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct StepInput {
    pub csrf: String,
    pub email: Option<String>,
    pub password: Option<String>,
    pub remember_me: bool,
    pub code: Option<String>,
    pub organization_id: Option<String>,
    pub decision: Option<String>,
}

/// Submit one step (`login`, `mfa`, `organization` or `consent`) as JSON.
#[utoipa::path(post, path = "/interaction/{id}/{step}", security(()), tag = "oauth",
    params(("id" = Uuid, Path, description = "The interaction id"),
           ("step" = String, Path, description = "login, mfa, organization or consent")),
    request_body(content = String, content_type = "application/json",
                 description = "{csrf, email, password, rememberMe?} | {csrf, code} | {csrf, organizationId} | {csrf, decision}"),
    responses((status = 200, description = "The new state (as GET)"),
              (status = 400, description = "Bad input or CSRF token"),
              (status = 429, description = "Too many attempts from this address")))]
pub async fn post_step(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    Path((id, step)): Path<(Uuid, String)>,
    body: Bytes,
) -> Response {
    let (mut interaction, client, origin) = match load(&state, &headers, id).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let Ok(input) = serde_json::from_slice::<StepInput>(&body) else {
        return cors(
            refuse(StatusCode::BAD_REQUEST, "the body must be a JSON object"),
            origin,
        );
    };
    if !interaction.csrf_matches(&input.csrf) {
        return cors(
            refuse(StatusCode::BAD_REQUEST, "invalid CSRF token"),
            origin,
        );
    }
    let outcome = match step.as_str() {
        "login" => {
            pages::login(
                &state,
                &client_ctx,
                &mut interaction,
                input.email.as_deref().unwrap_or_default(),
                input.password.as_deref().unwrap_or_default(),
                input.remember_me,
            )
            .await
        }
        "mfa" => {
            pages::second_factor(
                &state,
                &client_ctx,
                &mut interaction,
                input.code.as_deref().unwrap_or_default(),
            )
            .await
        }
        "organization" => {
            pages::pick_organization(
                &state,
                &mut interaction,
                input.organization_id.as_deref().unwrap_or_default(),
            )
            .await
        }
        "consent" => {
            let mut flow =
                match authorize::flow_for(&state, &headers, interaction.clone(), false).await {
                    Ok(flow) => flow,
                    Err(_) => {
                        return cors(
                            refuse(
                                StatusCode::BAD_REQUEST,
                                "this interaction can no longer continue",
                            ),
                            origin,
                        )
                    }
                };
            let question = match authorize::advance(&state, &headers, &client_ctx, &mut flow).await
            {
                Ok(step) => pages::consent_question(&step),
                Err(_) => None,
            };
            match question {
                Some(question) => {
                    pages::decide_consent(
                        &state,
                        &client_ctx,
                        &mut interaction,
                        &question,
                        input.decision.as_deref() == Some("approve"),
                    )
                    .await
                }
                None => Ok(Outcome::Refused("error.invalid_request")),
            }
        }
        _ => return cors(refuse(StatusCode::NOT_FOUND, "unknown step"), origin),
    };
    let response = match outcome {
        Ok(Outcome::Advanced) => {
            describe(&state, &headers, &client_ctx, interaction, &client, None).await
        }
        Ok(Outcome::Refused(key)) => {
            let mut response = describe(
                &state,
                &headers,
                &client_ctx,
                interaction,
                &client,
                Some(key),
            )
            .await;
            *response.status_mut() = StatusCode::BAD_REQUEST;
            response
        }
        Ok(Outcome::RateLimited) => {
            let mut response = describe(
                &state,
                &headers,
                &client_ctx,
                interaction,
                &client,
                Some("login.error.rate_limited"),
            )
            .await;
            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            response
        }
        Err(e) => e.into_response(),
    };
    cors(response, origin)
}

/// CORS preflight for `/interaction/{id}/{step}`.
pub async fn preflight_step(
    state: State<HekatekeyState>,
    headers: HeaderMap,
    Path((id, _step)): Path<(Uuid, String)>,
) -> Response {
    preflight(state, headers, Path(id)).await
}

/// CORS preflight for the headless API (allowed origins only).
pub async fn preflight(
    State(state): State<HekatekeyState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Response {
    let (_, _, origin) = match load(&state, &headers, id).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let mut response = StatusCode::NO_CONTENT.into_response();
    let h = response.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("content-type"),
    );
    h.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
    cors(response, origin)
}
