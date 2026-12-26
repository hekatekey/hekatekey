//! `GET /realms/{realm}/broker/{alias}/token`: what an identity provider
//! issued for the signed-in user, for an application to use the provider's
//! API (Keycloak `IdentityBrokerService.retrieveToken`).
//!
//! The provider must keep its tokens (`storeToken`), and the access token
//! presented must carry the role `read-token` of the client `broker`.

use axum::http::request::Parts;
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::keycloak_admin_roles::{BROKER, READ_TOKEN};

use super::account::{client_roles, error, signed_in};
use super::Realm;
use crate::broker::token;
use crate::{cors, HekatekeyState};

pub(super) async fn serve(
    state: &HekatekeyState,
    realm: &Realm,
    alias: &str,
    parts: &Parts,
) -> Response {
    match parts.method {
        Method::OPTIONS => cors::bearer_preflight(state, &parts.headers).await,
        Method::GET => {
            let mut response = read(state, realm, alias, parts).await;
            cors::allow_bearer(state, &parts.headers, &mut response).await;
            response
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn read(state: &HekatekeyState, realm: &Realm, alias: &str, parts: &Parts) -> Response {
    let user = match signed_in(state, realm, &format!("/broker/{alias}/token"), parts).await {
        Ok(user) => user,
        Err(response) => return response,
    };
    let roles = client_roles(&user.claims, BROKER);
    if !roles.iter().any(|role| role == READ_TOKEN) {
        return error(
            StatusCode::FORBIDDEN,
            "the token does not have the role read-token of the client broker",
        );
    }
    let providers = &state.storage.identity_providers;
    let provider = match providers.get_by_alias(realm.org_id, alias).await {
        Ok(provider) => provider.filter(|p| p.enabled),
        Err(e) => return crate::internal_error("loading identity provider", e).into_response(),
    };
    let Some(provider) = provider else {
        return error(StatusCode::NOT_FOUND, "no such identity provider");
    };
    if !provider.settings.store_tokens {
        return error(
            StatusCode::BAD_REQUEST,
            "the identity provider does not keep its tokens",
        );
    }
    match token::current(state, &provider, user.user_id).await {
        Ok(Some(kept)) => {
            let no_store = HeaderValue::from_static("no-store");
            ([(header::CACHE_CONTROL, no_store)], Json(kept)).into_response()
        }
        Ok(None) => error(
            StatusCode::NOT_FOUND,
            "no token of the user is kept for the identity provider",
        ),
        Err(e) => e.into_response(),
    }
}
