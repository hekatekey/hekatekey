//! How recent a sign-in through an OpenID Connect provider is: what the
//! application asked for is asked of the provider, and what the provider says
//! (`auth_time`) is what this server says. SAML has `ForceAuthn` and
//! `AuthnInstant` for the same (`crate::saml::sp_routes`).

use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::broker::{IdentityProvider, SignInAge, ID_TOKEN_LEEWAY_SECONDS};
use hekatekey_identity::jose::numeric_claim;
use serde_json::{Map, Value};

use super::account::authenticated_since;
use crate::oauth::interaction::Interaction;
use crate::ApiError;

/// `auth_time`, asked for as Google documents.
const GOOGLE_CLAIMS: &str = r#"{"id_token":{"auth_time":{"essential":true}}}"#;

/// Since when the user must have signed in at the provider for `interaction`,
/// if its request does not take any earlier sign-in. One that must be new
/// (`prompt=login`, `max_age=0`, an action that wants it) is no older than
/// `started`, when the user was sent there; `max_age` counts from `now`.
pub(super) fn since(
    interaction: Option<&Interaction>,
    started: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let since = authenticated_since(&interaction?.state.request, now)?;
    Some(if since < now { since } else { started })
}

/// `authorize_url`, asking for the sign-in the request that waits for it
/// wants, and for its `auth_time`: `max_age` makes that claim required
/// (OpenID Connect Core §2). Refused when the provider would not say.
pub(super) fn ask(
    authorize_url: String,
    provider: &IdentityProvider,
    interaction: Option<&Interaction>,
    now: DateTime<Utc>,
) -> Result<String, ApiError> {
    let Some(since) = since(interaction, now, now) else {
        return Ok(authorize_url);
    };
    let mut url = url::Url::parse(&authorize_url)
        .map_err(|e| crate::internal_error("reading the authorization URL", e))?;
    match provider.provider_preset.sign_in_age() {
        SignInAge::PromptAndMaxAge if since < now => {
            let age = (now - since).num_seconds().to_string();
            url.query_pairs_mut().append_pair("max_age", &age);
        }
        SignInAge::PromptAndMaxAge => {
            url.query_pairs_mut()
                .append_pair("prompt", "login")
                .append_pair("max_age", "0");
        }
        SignInAge::EssentialClaim => {
            url.query_pairs_mut().append_pair("claims", GOOGLE_CLAIMS);
        }
        SignInAge::Unasked => {}
        SignInAge::Unknown => return Err(unknown_age()),
    }
    Ok(url.into())
}

/// When the user authenticated: the ID token's `auth_time`, or `now` when the
/// provider does not say and nobody asked. Refused when it is before `since`,
/// not said although there is a `since`, or yet to come.
pub(super) fn auth_time(
    provider: SignInAge,
    claims: &Map<String, Value>,
    since: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, ApiError> {
    let said = match provider {
        // What describes the user is no ID token, whatever it has.
        SignInAge::Unknown => None,
        _ => numeric_claim(claims, "auth_time").map_err(|e| refused(&e.to_string()))?,
    };
    let Some(said) = said else {
        return if since.is_some() {
            Err(unknown_age())
        } else {
            Ok(now)
        };
    };
    let leeway = Duration::seconds(ID_TOKEN_LEEWAY_SECONDS);
    let said = DateTime::from_timestamp(said, 0)
        .filter(|said| *said <= now + leeway)
        .ok_or_else(|| refused("the identity provider's auth_time is not a time in the past"))?;
    // On this side the leeway is taken from a time of this server's.
    let earliest = since.and_then(|since| since.checked_sub_signed(leeway));
    if earliest.is_some_and(|earliest| said < earliest) {
        return Err(refused(
            "the application asked for a new sign-in and the identity provider answered with an \
             earlier one",
        ));
    }
    Ok(said.min(now))
}

fn unknown_age() -> ApiError {
    refused(
        "the application asked for a new or recent sign-in, and this identity provider does not \
         say when the user signed in (auth_time)",
    )
}

fn refused(why: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_auth_time_is_a_number_of_the_past_within_what_was_asked() {
        let now = Utc::now();
        let at = now.timestamp();
        let hour_ago = Some(now - Duration::hours(1));
        let read = |said: Value, since| {
            let claims = json!({ "auth_time": said });
            let provider = SignInAge::PromptAndMaxAge;
            auth_time(provider, claims.as_object().unwrap(), since, now)
                .ok()
                .map(|t| t.timestamp())
        };
        for (said, since, kept) in [
            (Value::Null, None, Some(at)),
            (Value::Null, hour_ago, None),
            (json!(at - 60), hour_ago, Some(at - 60)),
            (json!((at - 60) as f64 + 0.5), hour_ago, Some(at - 60)),
            (json!((at - 7_200) as f64 + 0.5), hour_ago, None),
            (json!(at - 3_630), hour_ago, Some(at - 3_630)),
            (json!(at - 3_700), hour_ago, None),
            (json!(at - 3_700), None, Some(at - 3_700)),
            // A clock a little ahead is not in the future.
            (json!(at + 30), None, Some(at)),
            (json!(at + 120), None, None),
            (json!(DateTime::<Utc>::MAX_UTC.timestamp()), hour_ago, None),
            (json!(i64::MAX), None, None),
            (json!(i64::MIN), None, None),
            (json!(DateTime::<Utc>::MIN_UTC.timestamp()), hour_ago, None),
            (json!("1700000000"), None, None),
            (json!([at]), hour_ago, None),
        ] {
            assert_eq!(read(said.clone(), since), kept, "{said} since {since:?}");
        }
        // Asked for an age before all time, any sign-in will do.
        let ever = Some(DateTime::<Utc>::MIN_UTC);
        assert_eq!(read(json!(0), ever), Some(0));
    }
}
