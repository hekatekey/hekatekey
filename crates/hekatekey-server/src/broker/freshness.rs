//! How recent a sign-in through an OpenID Connect provider is: what the
//! application asked for is asked of the provider, and what the provider says
//! (`auth_time`) is what this server says. SAML has `ForceAuthn` and
//! `AuthnInstant` for the same (`crate::saml::sp_routes`).

use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::broker::{IdentityProvider, ProviderPreset, ID_TOKEN_LEEWAY_SECONDS};
use serde_json::{Map, Value};

use super::account::authenticated_since;
use crate::oauth::interaction::Interaction;
use crate::ApiError;

/// `authorize_url` with the `prompt=login` or `max_age` of the request that
/// waits for this sign-in. Google refuses `prompt=login`, and a provider
/// without ID tokens knows neither.
pub(super) fn ask(
    authorize_url: String,
    provider: &IdentityProvider,
    interaction: Option<&Interaction>,
    now: DateTime<Utc>,
) -> Result<String, ApiError> {
    let Some((interaction, since)) =
        interaction.and_then(|i| authenticated_since(i, now).map(|since| (i, since)))
    else {
        return Ok(authorize_url);
    };
    if provider.jwks_uri.is_none() {
        return Ok(authorize_url);
    }
    let mut url = url::Url::parse(&authorize_url)
        .map_err(|e| crate::internal_error("reading the authorization URL", e))?;
    if since < now {
        if let Some(max_age) = interaction.state.request.max_age {
            url.query_pairs_mut()
                .append_pair("max_age", &max_age.to_string());
        }
    } else if provider.provider_preset != ProviderPreset::Google {
        url.query_pairs_mut().append_pair("prompt", "login");
    }
    Ok(url.into())
}

/// When the user authenticated: the ID token's `auth_time`, or `now` when the
/// provider does not say. Refused when it says a time before `since`.
pub(super) fn auth_time(
    claims: &Map<String, Value>,
    since: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, ApiError> {
    let Some(said) = claims
        .get("auth_time")
        .and_then(Value::as_i64)
        .and_then(|seconds| DateTime::from_timestamp(seconds, 0))
    else {
        return Ok(now);
    };
    let leeway = Duration::seconds(ID_TOKEN_LEEWAY_SECONDS);
    if since.is_some_and(|since| said + leeway < since) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "the application asked for a new sign-in and the identity provider answered with an \
             earlier one",
        ));
    }
    Ok(said.min(now))
}
