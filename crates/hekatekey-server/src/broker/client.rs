//! This server as a client of an upstream provider: how it authenticates at
//! the token endpoint, and what it asks there and of the UserInfo endpoint.

use axum::http::StatusCode;
use chrono::Utc;
use hekatekey_identity::broker::{
    apple_client_secret, assertion_claims, broker_secret_label, parse_token_response,
    secret_assertion, ClientAuthMethod, ClientCredentials, IdentityProvider,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::BROKER_FETCH_LIMITS;
use crate::clients::fetch::FetchedResponse;
use crate::{internal_error, ApiError, HekatekeyState};

pub(super) fn bad_gateway(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, message)
}

fn client_secret(
    state: &HekatekeyState,
    provider: &IdentityProvider,
) -> Result<Option<Zeroizing<String>>, ApiError> {
    let Some(sealed) = &provider.encrypted_client_secret else {
        return Ok(None);
    };
    if state.is_sealed() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "this server is sealed; unseal it before completing broker sign-in",
        ));
    }
    let label = broker_secret_label(provider.org_id, provider.id);
    let plain = state
        .tokens
        .open_secret(&label, sealed)
        .map_err(|e| internal_error("opening upstream client secret", e))?;
    let text = String::from_utf8(plain.to_vec())
        .map_err(|e| internal_error("decoding upstream client secret", e))?;
    Ok(Some(Zeroizing::new(text)))
}

fn credentials(
    state: &HekatekeyState,
    provider: &IdentityProvider,
) -> Result<ClientCredentials, ApiError> {
    let settings = &provider.settings;
    let preset = provider.provider_preset;
    let client_id = provider.client_id.as_str();
    let client_id_param = preset.client_id_param();
    let now = Utc::now();
    let secret = client_secret(state, provider)?;
    let secret = secret.as_ref().map(|s| s.as_str());
    let required = || {
        let missing = "the identity provider has no client secret";
        secret.ok_or_else(|| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, missing))
    };
    if let (Some(team), Some(key)) = (&settings.team_id, &settings.key_id) {
        let jwt = apple_client_secret(required()?, team, key, client_id, now)
            .map_err(|e| internal_error("signing the Apple client secret", e))?;
        return Ok(ClientCredentials::post_named(
            client_id_param,
            client_id,
            Some(&jwt),
        ));
    }
    let algorithm = settings
        .assertion_algorithm(preset)
        .map_err(|e| internal_error("reading the client authentication", e))?;
    if let Some(alg) = algorithm {
        let audience = settings.client_assertion_audience.as_deref();
        let audience = audience.unwrap_or(&provider.token_endpoint);
        let claims = assertion_claims(client_id, audience, now);
        let assertion = secret_assertion(alg, required()?, &claims)
            .map_err(|e| internal_error("signing an upstream client assertion", e))?;
        return Ok(ClientCredentials::assertion_named(
            client_id_param,
            client_id,
            assertion,
        ));
    }
    Ok(match settings.client_auth(preset) {
        ClientAuthMethod::ClientSecretBasic => {
            ClientCredentials::basic_named(client_id_param, client_id, required()?, false)
        }
        ClientAuthMethod::ClientSecretBasicUnencoded => {
            ClientCredentials::basic_named(client_id_param, client_id, required()?, true)
        }
        _ => ClientCredentials::post_named(client_id_param, client_id, secret),
    })
}

/// Ask the provider's token endpoint for tokens. `grant` is the form without
/// the client's credentials.
pub(super) async fn request_token(
    state: &HekatekeyState,
    provider: &IdentityProvider,
    grant: &[(&str, &str)],
) -> Result<Map<String, Value>, ApiError> {
    let credentials = credentials(state, provider)?;
    let mut form: Vec<(String, String)> = grant
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    form.extend(credentials.form);
    let basic = credentials.basic.as_ref();
    let response = state
        .oauth
        .fetcher
        .post_form(
            &provider.token_endpoint,
            &form,
            basic.map(|(user, password)| (user.as_str(), password.as_str())),
            BROKER_FETCH_LIMITS,
        )
        .await
        .map_err(|e| bad_gateway(format!("upstream token exchange failed: {e}")))?;
    if response.status != 200 {
        return Err(bad_gateway(format!(
            "upstream token endpoint answered HTTP {}",
            response.status
        )));
    }
    let answer = parse_token_response(&response.body, response.content_type.as_deref())
        .map_err(|_| bad_gateway("upstream token endpoint did not return a token response"))?;
    // GitHub and Slack return errors with HTTP 200.
    if answer.get("error").is_some_and(|error| !error.is_null())
        || answer.get("ok").and_then(Value::as_bool) == Some(false)
    {
        return Err(bad_gateway("upstream token endpoint refused the request"));
    }
    Ok(answer)
}

/// The JSON the provider answers at `url`, asked with `bearer` or, when it
/// is in the URL already, without.
pub(super) async fn read_json(
    state: &HekatekeyState,
    url: &str,
    bearer: Option<&str>,
) -> Result<Value, ApiError> {
    let fetcher = state.oauth.fetcher.as_ref();
    let fetched = match bearer {
        Some(token) => {
            fetcher
                .get_with_bearer(url, token, BROKER_FETCH_LIMITS)
                .await
        }
        None => fetcher.get(url, BROKER_FETCH_LIMITS).await,
    };
    let FetchedResponse { status, body, .. } =
        fetched.map_err(|e| bad_gateway(format!("fetching upstream userinfo failed: {e}")))?;
    if status != 200 {
        return Err(bad_gateway(format!(
            "upstream userinfo endpoint answered HTTP {status}"
        )));
    }
    let value: Value = serde_json::from_slice(&body)
        .map_err(|_| bad_gateway("upstream userinfo response is not JSON"))?;
    // Slack returns errors with HTTP 200 and `{"ok": false}`.
    if value.get("ok").and_then(Value::as_bool) == Some(false) {
        return Err(bad_gateway(
            "upstream userinfo endpoint refused the request",
        ));
    }
    Ok(value)
}
