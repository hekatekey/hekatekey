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
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;

use crate::auth::login_hardening::ClientContext;
use crate::auth::token_routes::{operator_password_grant, OAuthError, TokenRouteError};
use crate::mtls::PresentedCertificate;
use crate::HekatekeyState;

/// The client id Keycloak's admin tools sign in with.
pub const ADMIN_CLI: &str = "admin-cli";

pub(super) async fn token(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    certificate: PresentedCertificate,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Response, TokenRouteError> {
    let pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(&body).map_err(|_| {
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
