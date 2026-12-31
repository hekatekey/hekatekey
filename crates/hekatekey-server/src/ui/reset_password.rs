//! The hosted pages for a forgotten password: asking for a reset link, and
//! choosing a new password from the link.
//!
//! Both also live at `/login/reset-password`: a request without `token`
//! shows the form that mails a link, and one with `token` shows the form
//! that sets the password. Opening a link spends nothing; only the form's
//! POST does. Without a live interaction of this browser — a link opened on
//! another device — the page still works and ends on a result page.

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{i18n, render};
use crate::auth::login_hardening::ClientContext;
use crate::auth::password_reset_routes::{
    forbidden_cross_site, open_reset, redeem, send_if_known, NotReset, ResetPage,
};
use crate::auth::{is_same_origin, HekatekeyState};
use crate::oauth::interaction::{self, Interaction};
use crate::oauth::pages;
use crate::ui::templates::Page;

const PATH: &str = "/login/reset-password";

#[derive(Deserialize)]
pub struct ResetPageQuery {
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub interaction: Option<Uuid>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub kc_locale: Option<String>,
}

struct Frame {
    base: String,
    locale: super::i18n::Locale,
    org: Option<Uuid>,
    interaction: Option<Interaction>,
}

async fn frame(
    state: &HekatekeyState,
    headers: &HeaderMap,
    interaction: Option<Interaction>,
    lang: Option<&str>,
    kc_locale: Option<&str>,
) -> Frame {
    let base = render::base_path(state).await;
    let locale = if let Some(locale) = lang.and_then(super::i18n::Locale::from_tag) {
        locale
    } else if let Some(picked) = render::selected_kc_locale(kc_locale) {
        picked
    } else {
        match &interaction {
            Some(interaction) => pages::locale_of(headers, interaction),
            None => render::locale_for(headers, &[], None),
        }
    };
    let org = match &interaction {
        Some(interaction) => pages::theme_org(state, interaction, None).await,
        None => None,
    }
    .or_else(|| crate::keycloak::current().map(|realm| realm.org_id));
    Frame {
        base,
        locale,
        org,
        interaction,
    }
}

fn back_url(frame: &Frame) -> String {
    match &frame.interaction {
        Some(interaction) => format!("{}/login?interaction={}", frame.base, interaction.id),
        None => format!("{}/login", frame.base),
    }
}

fn text_of(locale: super::i18n::Locale, key: &str) -> String {
    i18n::strings(locale, &[])
        .get(key)
        .cloned()
        .unwrap_or_else(|| key.to_string())
}

async fn allowed_here(state: &HekatekeyState, org: Option<Uuid>) -> Result<bool, crate::ApiError> {
    match org {
        Some(org_id) => {
            crate::auth::password_reset_routes::self_service_reset_allowed(state, org_id).await
        }
        None => Ok(true),
    }
}

struct ResetView<'a> {
    mode: &'static str,
    allowed: bool,
    email: Option<&'a str>,
    token: Option<&'a str>,
    error: Option<String>,
    name: Option<String>,
}

async fn render_reset(
    state: &HekatekeyState,
    frame: &Frame,
    view: ResetView<'_>,
    status: StatusCode,
) -> Response {
    let interaction = frame.interaction.as_ref();
    let ask_url = match interaction {
        Some(interaction) => format!("{}{}?interaction={}", frame.base, PATH, interaction.id),
        None => format!("{}{}", frame.base, PATH),
    };
    let context = json!({
        "interaction": interaction.map(|i| i.id.to_string()).unwrap_or_default(),
        "csrf": interaction.map(|i| i.state.csrf.clone()).unwrap_or_default(),
        "urls": { "action": format!("{}{}", frame.base, PATH), "back": back_url(frame) },
        "form": { "error": view.error, "name": view.name },
        "reset": {
            "mode": view.mode,
            "allowed": view.allowed,
            "email": view.email.unwrap_or_default(),
            "token": view.token.unwrap_or_default(),
            "ask_url": ask_url,
        },
    });
    render::render_page(state, frame.org, frame.locale, Page::Reset, context, status).await
}

#[utoipa::path(get, path = "/login/reset-password", security(()), tag = "oauth",
    params(("token" = Option<String>, Query, description = "A reset token, or none to ask for a link"),
           ("interaction" = Option<Uuid>, Query, description = "The interaction id"),
           ("lang" = Option<String>, Query, description = "`en` or `pt-BR`")),
    responses((status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn reset_password_page(
    State(state): State<HekatekeyState>,
    headers: HeaderMap,
    Query(query): Query<ResetPageQuery>,
) -> Response {
    let interaction = match query.interaction {
        Some(id) => interaction::load(&state, id, &headers).await.ok().flatten(),
        None => None,
    };
    let chosen = query.kc_locale.clone();
    let frame = frame(
        &state,
        &headers,
        interaction,
        query.lang.as_deref(),
        query.kc_locale.as_deref(),
    )
    .await;
    let response = match query
        .token
        .as_deref()
        .filter(|token| !token.trim().is_empty())
    {
        Some(token) => match open_reset(&state, token).await {
            Ok(Some((reset, _))) => {
                let view = ResetView {
                    mode: "choose",
                    allowed: true,
                    email: Some(&reset.email),
                    token: Some(token),
                    error: None,
                    name: None,
                };
                render_reset(&state, &frame, view, StatusCode::OK).await
            }
            Ok(None) => {
                let view = ResetView {
                    mode: "invalid",
                    allowed: true,
                    email: None,
                    token: None,
                    error: None,
                    name: None,
                };
                render_reset(&state, &frame, view, StatusCode::OK).await
            }
            Err(e) => e.into_response(),
        },
        None => match allowed_here(&state, frame.org).await {
            Ok(allowed) => {
                let view = ResetView {
                    mode: "ask",
                    allowed,
                    email: None,
                    token: None,
                    error: None,
                    name: None,
                };
                render_reset(&state, &frame, view, StatusCode::OK).await
            }
            Err(e) => e.into_response(),
        },
    };
    render::with_chosen_locale_cookie(&state, response, chosen.as_deref()).await
}

#[utoipa::path(post, path = "/login/reset-password", security(()), tag = "oauth",
    request_body(content = String, content_type = "application/x-www-form-urlencoded",
                 description = "Optional interaction and csrf, and either name to ask for a link or token, password and password_confirm to set one"),
    responses((status = 303, description = "Back to sign in"), (status = 200, description = "The page", content_type = "text/html", body = String)))]
pub async fn reset_password_submit(
    State(state): State<HekatekeyState>,
    client_ctx: ClientContext,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_same_origin(&headers) {
        return forbidden_cross_site().into_response();
    }
    let params = pages::form(&body);
    let id = params
        .get("interaction")
        .ok()
        .flatten()
        .and_then(|raw| Uuid::parse_str(raw).ok());
    let interaction = match id {
        Some(id) => interaction::load(&state, id, &headers).await.ok().flatten(),
        None => None,
    };
    if let Some(interaction) = &interaction {
        let csrf = params.get("csrf").ok().flatten().unwrap_or_default();
        if !interaction.csrf_matches(csrf) {
            return forbidden_cross_site().into_response();
        }
    }
    let lang = params.get("lang").ok().flatten().map(str::to_string);
    let frame = frame(&state, &headers, interaction, lang.as_deref(), None).await;

    if let Some(token) = params.get("token").ok().flatten() {
        let password = params.get("password").ok().flatten().unwrap_or("");
        let confirm = params.get("password_confirm").ok().flatten();
        if confirm.is_some_and(|confirm| confirm != password) {
            let key = "action.error.password_mismatch";
            let email = open_reset(&state, token)
                .await
                .ok()
                .flatten()
                .map(|(reset, _)| reset.email);
            let view = ResetView {
                mode: "choose",
                allowed: true,
                email: email.as_deref(),
                token: Some(token),
                error: Some(text_of(frame.locale, key)),
                name: None,
            };
            return render_reset(&state, &frame, view, StatusCode::BAD_REQUEST).await;
        }
        return match redeem(&state, &client_ctx, token, password.to_string()).await {
            Ok(_) => match frame.interaction.clone() {
                Some(mut interaction) => {
                    pages::back_to(
                        &state,
                        &mut interaction,
                        "/login",
                        "login.notice.password_changed",
                    )
                    .await
                }
                None => {
                    let extra = json!({
                        "result": { "kind": "password", "outcome": "approved" },
                        "client": { "name": "" },
                        "urls": { "back": back_url(&frame) },
                    });
                    render::render_page(
                        &state,
                        frame.org,
                        frame.locale,
                        Page::Result,
                        extra,
                        StatusCode::OK,
                    )
                    .await
                }
            },
            Err(NotReset::Link) => {
                let view = ResetView {
                    mode: "invalid",
                    allowed: true,
                    email: None,
                    token: None,
                    error: None,
                    name: None,
                };
                render_reset(&state, &frame, view, StatusCode::OK).await
            }
            Err(NotReset::Limited(response)) => response,
            Err(NotReset::Password(e)) => {
                let status = match e.status().is_client_error() {
                    true => e.status(),
                    false => StatusCode::BAD_REQUEST,
                };
                let (email, message) = match open_reset(&state, token).await {
                    Ok(Some((reset, _))) => {
                        let msg = match crate::auth::new_password::check_violations(
                            &state,
                            crate::auth::new_password::Holder::Account(reset.user_id),
                            password,
                        )
                        .await
                        {
                            Ok(Err(violations)) => {
                                super::password_errors::format_violations(frame.locale, &violations)
                            }
                            _ => e.message().to_string(),
                        };
                        (Some(reset.email), msg)
                    }
                    _ => (None, e.message().to_string()),
                };
                let view = ResetView {
                    mode: "choose",
                    allowed: true,
                    email: email.as_deref(),
                    token: Some(token),
                    error: Some(message),
                    name: None,
                };
                render_reset(&state, &frame, view, status).await
            }
            Err(NotReset::Directory(e)) => {
                let status = match e.status().is_client_error() {
                    true => e.status(),
                    false => StatusCode::BAD_REQUEST,
                };
                let message = e.message().to_string();
                let view = ResetView {
                    mode: "choose",
                    allowed: true,
                    email: None,
                    token: Some(token),
                    error: Some(message),
                    name: None,
                };
                render_reset(&state, &frame, view, status).await
            }
            Err(NotReset::Failed(e)) => e.into_response(),
        };
    }

    let allowed = match allowed_here(&state, frame.org).await {
        Ok(allowed) => allowed,
        Err(e) => return e.into_response(),
    };
    let name = params
        .get("name")
        .ok()
        .flatten()
        .or_else(|| params.get("email").ok().flatten())
        .map(str::trim)
        .filter(|name| !name.is_empty());
    let Some(name) = name else {
        let view = ResetView {
            mode: "ask",
            allowed,
            email: None,
            token: None,
            error: Some(text_of(frame.locale, "reset.error.name")),
            name: None,
        };
        return render_reset(&state, &frame, view, StatusCode::BAD_REQUEST).await;
    };
    if !allowed {
        let view = ResetView {
            mode: "ask",
            allowed: false,
            email: None,
            token: None,
            error: None,
            name: None,
        };
        return render_reset(&state, &frame, view, StatusCode::OK).await;
    }
    let global = match state.global_settings().await {
        Ok(global) => global,
        Err(e) => return e.into_response(),
    };
    let Some(issuer) = global
        .issuer
        .clone()
        .or_else(|| global.auth.public_url.clone())
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "the server has no public address to link to",
        )
            .into_response();
    };
    let interaction_id = frame.interaction.as_ref().map(|i| i.id);
    send_if_known(
        &state,
        &client_ctx,
        frame.org,
        name.to_string(),
        ResetPage::Hosted {
            issuer,
            interaction: interaction_id,
        },
        frame.locale,
    );
    match frame.interaction.clone() {
        Some(mut interaction) => {
            pages::back_to(
                &state,
                &mut interaction,
                "/login",
                "login.notice.reset_sent",
            )
            .await
        }
        None => {
            let view = ResetView {
                mode: "sent",
                allowed: true,
                email: None,
                token: None,
                error: None,
                name: None,
            };
            render_reset(&state, &frame, view, StatusCode::OK).await
        }
    }
}
