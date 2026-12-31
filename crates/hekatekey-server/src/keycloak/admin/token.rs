//! `POST /realms/master/protocol/openid-connect/token`: how Keycloak's
//! admin tools obtain their token.
//!
//! - `grant_type=password&client_id=admin-cli&username=...&password=...`:
//!   a platform operator signs in with their email and password. Only with
//!   the `keycloakAdmin.passwordGrant` setting on: OAuth 2.1 removes the
//!   resource owner password credentials grant, and this is its one
//!   bootstrap use (see
//!   `crate::auth::token_routes::operator_password_grant`).
//! - `grant_type=refresh_token` and `grant_type=client_credentials` (an API
//!   key holding [`super::ADMIN_SCOPE`]): Hekatekey's own token endpoint
//!   answers, exactly as at `POST /oauth/token`.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use super::MASTER_ORG_ID;
use crate::auth::login_hardening::ClientContext;
use crate::auth::token_routes::{operator_password_grant, OAuthError, TokenRouteError};
use crate::mtls::PresentedCertificate;
use crate::HekatekeyState;

/// The client id Keycloak's admin tools sign in with.
pub const ADMIN_CLI: &str = "admin-cli";

/// Resolve a Keycloak `clientId` registered in the `master` realm to its
/// Hekatekey `wsc_…` id, leaving native client ids untouched.
async fn resolve_master_client_id(state: &HekatekeyState, raw: &str) -> String {
    if hekatekey_identity::oauth_client::looks_like_client_id(raw) {
        return raw.to_string();
    }
    state
        .keycloak()
        .hekatekey_client_id(MASTER_ORG_ID, raw)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| raw.to_string())
}

async fn rewrite_master_basic_auth(state: &HekatekeyState, headers: &mut HeaderMap) {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
    else {
        return;
    };
    let Ok(bytes) = STANDARD.decode(raw.trim()) else {
        return;
    };
    let Ok(decoded) = String::from_utf8(bytes) else {
        return;
    };
    let Some((user, pass)) = decoded.split_once(':') else {
        return;
    };
    let raw_id = form_urlencoded::parse(format!("a={user}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| user.to_string());
    let resolved = resolve_master_client_id(state, &raw_id).await;
    if resolved == raw_id {
        return;
    }
    let encoded_id: String = form_urlencoded::byte_serialize(resolved.as_bytes()).collect();
    let combined = format!("{encoded_id}:{pass}");
    let header_val = format!("Basic {}", STANDARD.encode(combined.as_bytes()));
    if let Ok(value) = HeaderValue::from_str(&header_val) {
        headers.insert(header::AUTHORIZATION, value);
    }
}

pub(super) async fn token(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    certificate: PresentedCertificate,
    mut headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Response, TokenRouteError> {
    let mut pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(&body).map_err(|_| {
        OAuthError::invalid_request("the body is not valid application/x-www-form-urlencoded")
    })?;
    let param = |name: &str| {
        pairs
            .iter()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.as_str())
    };
    match param("grant_type") {
        Some("password") => {
            if param("client_id") != Some(ADMIN_CLI) {
                return Err(OAuthError::unauthorized_client(
                    "the password grant is only for client_id=admin-cli",
                )
                .into());
            }
            let settings = state.global_settings().await?;
            if !settings.keycloak_admin.password_grant {
                return Err(OAuthError::new(
                    StatusCode::BAD_REQUEST,
                    "unsupported_grant_type",
                    "the password grant is off: an operator can turn it on with the \
                     keycloakAdmin.passwordGrant setting, or use client_credentials",
                )
                .into());
            }
            let (Some(username), Some(password)) = (param("username"), param("password")) else {
                return Err(
                    OAuthError::invalid_request("username and password are required").into(),
                );
            };
            operator_password_grant(&state, &client, username, password).await
        }
        Some("refresh_token") if param("client_id") == Some(ADMIN_CLI) => {
            // The admin-cli family is the first-party one: refreshed without
            // client authentication, so the public client id goes.
            let forwarded: Vec<&(String, String)> =
                pairs.iter().filter(|(k, _)| k != "client_id").collect();
            let body = serde_urlencoded::to_string(forwarded)
                .map_err(|e| OAuthError::server("re-encoding a token request", e))?;
            crate::auth::token_routes::token_endpoint(
                State(state),
                client,
                certificate,
                headers,
                uri,
                Bytes::from(body),
            )
            .await
        }
        _ => {
            rewrite_master_basic_auth(&state, &mut headers).await;
            let mut changed = false;
            for (k, v) in &mut pairs {
                if k == "client_id" && !v.is_empty() {
                    let resolved = resolve_master_client_id(&state, v).await;
                    if resolved != *v {
                        *v = resolved;
                        changed = true;
                    }
                }
            }
            let body = if changed {
                let encoded = serde_urlencoded::to_string(&pairs)
                    .map_err(|e| OAuthError::server("re-encoding a token request", e))?;
                Bytes::from(encoded)
            } else {
                body
            };
            crate::auth::token_routes::token_endpoint(
                State(state),
                client,
                certificate,
                headers,
                uri,
                body,
            )
            .await
        }
    }
}
