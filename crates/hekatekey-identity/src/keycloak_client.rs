//! Keycloak client attributes and the client metadata they mean.
//!
//! Keycloak keeps most OpenID Connect settings of a client as string
//! attributes (`OIDCConfigAttributes.java`). Here each one has a single home:
//! the attributes this server acts on live in the client's metadata, and
//! [`attributes_of`] reads them back from it, so what the Admin API shows is
//! what is in force. The caller keeps the rest as they are.

use serde_json::{json, Map, Value};

use crate::backchannel::GRANT_CIBA;
use crate::delegation::TOKEN_EXCHANGE_GRANT;
use crate::device::GRANT_DEVICE_CODE;
use crate::oauth_client::GRANT_JWT_BEARER;

pub const POST_LOGOUT_REDIRECT_URIS: &str = "post.logout.redirect.uris";
pub const PKCE_METHOD: &str = "pkce.code.challenge.method";

const FRONTCHANNEL_LOGOUT_URL: &str = "frontchannel.logout.url";
const FRONTCHANNEL_LOGOUT_SESSION: &str = "frontchannel.logout.session.required";
const JWKS_URL: &str = "jwks.url";
const USE_JWKS_URL: &str = "use.jwks.url";
const JWKS_STRING: &str = "jwks.string";
const USE_JWKS_STRING: &str = "use.jwks.string";
const USE_REFRESH_TOKENS: &str = "use.refresh.tokens";
const CLIENT_CREDENTIALS_REFRESH: &str = "client_credentials.use_refresh_token";
const REQUEST_OBJECT_REQUIRED: &str = "request.object.required";
const TOKEN_ENDPOINT_AUTH_SIGNING_MAX_EXP: &str = "token.endpoint.auth.signing.max.exp";

/// Attributes that are a metadata member with another name.
const TEXT: &[(&str, &str)] = &[
    ("backchannel.logout.url", "backchannel_logout_uri"),
    ("logoUri", "logo_uri"),
    ("tosUri", "tos_uri"),
    ("policyUri", "policy_uri"),
    ("sectorIdentifierUri", "sector_identifier_uri"),
    ("x509.subjectdn", "tls_client_auth_subject_dn"),
    ("x509.issuerdn", "tls_client_auth_issuer_dn"),
    (
        "ciba.backchannel.token.delivery.mode",
        "backchannel_token_delivery_mode",
    ),
    (
        "ciba.backchannel.client.notification.endpoint",
        "backchannel_client_notification_endpoint",
    ),
    (
        "ciba.backchannel.auth.request.signing.alg",
        "backchannel_authentication_request_signing_alg",
    ),
    (
        "token.endpoint.auth.signing.alg",
        "token_endpoint_auth_signing_alg",
    ),
    (
        "id.token.signed.response.alg",
        "id_token_signed_response_alg",
    ),
    (
        "access.token.signed.response.alg",
        "access_token_signed_response_alg",
    ),
    (
        "id.token.encrypted.response.alg",
        "id_token_encrypted_response_alg",
    ),
    (
        "id.token.encrypted.response.enc",
        "id_token_encrypted_response_enc",
    ),
    (
        "user.info.response.signature.alg",
        "userinfo_signed_response_alg",
    ),
    (
        "user.info.encrypted.response.alg",
        "userinfo_encrypted_response_alg",
    ),
    (
        "user.info.encrypted.response.enc",
        "userinfo_encrypted_response_enc",
    ),
    ("request.object.signature.alg", "request_object_signing_alg"),
    (
        "request.object.encryption.alg",
        "request_object_encryption_alg",
    ),
    (
        "request.object.encryption.enc",
        "request_object_encryption_enc",
    ),
    (
        "authorization.signed.response.alg",
        "authorization_signed_response_alg",
    ),
    (
        "authorization.encrypted.response.alg",
        "authorization_encrypted_response_alg",
    ),
    (
        "authorization.encrypted.response.enc",
        "authorization_encrypted_response_enc",
    ),
];

/// Keycloak `Boolean.parseBoolean`, the same rule as [`FLAGS`].
const LIGHTWEIGHT: &[(&str, &str)] = &[
    (
        "client.use.lightweight.access.token.enabled",
        "use_lightweight_access_token",
    ),
    (
        "allow.userinfo.with.lightweight.access.token",
        "allow_userinfo_with_lightweight_access_token",
    ),
];

/// Keycloak `Boolean.parseBoolean`: only the word true, in any letter case.
const FLAGS: &[(&str, &str)] = &[
    (
        "backchannel.logout.session.required",
        "backchannel_logout_session_required",
    ),
    (
        "backchannel.logout.revoke.offline.tokens",
        "backchannel_logout_revoke_offline_tokens",
    ),
    ("logout.confirmation.enabled", "logout_confirmation_enabled"),
    (
        "client.introspection.response.allow.jwt.claim.enabled",
        "introspection_response_jwt_claim",
    ),
    ("dpop.bound.access.tokens", "dpop_bound_access_tokens"),
    (
        "tls.client.certificate.bound.access.tokens",
        "tls_client_certificate_bound_access_tokens",
    ),
    (
        "x509.allow.regex.pattern.comparison",
        "tls_client_auth_subject_dn_regex",
    ),
    (
        "require.pushed.authorization.requests",
        "require_pushed_authorization_requests",
    ),
];

/// Lists Keycloak joins with `##`.
const LISTS: &[(&str, &str)] = &[
    ("request.uris", "request_uris"),
    ("default.acr.values", "default_acr_values"),
];

const GRANTS: &[(&str, &str)] = &[
    (
        "oauth2.device.authorization.grant.enabled",
        GRANT_DEVICE_CODE,
    ),
    ("oidc.ciba.grant.enabled", GRANT_CIBA),
    ("standard.token.exchange.enabled", TOKEN_EXCHANGE_GRANT),
    ("oauth2.jwt.authorization.grant.enabled", GRANT_JWT_BEARER),
];

fn strings(value: Option<&Value>) -> Vec<&str> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// Whether `piece` is one item of a Keycloak `##` list
/// (`Constants.CFG_DELIMITER_PATTERN`, `\s*##\s*`). Whitespace belongs to
/// the delimiter only. The ends of `raw` are not trimmed. A trailing empty
/// piece is dropped, as in Java `String.split`.
pub fn cfg_delimiter_contains(raw: &str, piece: &str) -> bool {
    cfg_delimiter_pieces(raw).contains(&piece)
}

fn cfg_delimiter_pieces(raw: &str) -> Vec<&str> {
    let bytes = raw.as_bytes();
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'#' && index + 1 < bytes.len() && bytes[index + 1] == b'#' {
            let mut left = index;
            while left > start && bytes[left - 1].is_ascii_whitespace() {
                left -= 1;
            }
            pieces.push(&raw[start..left]);
            index += 2;
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            start = index;
        } else {
            index += 1;
        }
    }
    pieces.push(&raw[start..]);
    while pieces.len() > 1 && pieces.last() == Some(&"") {
        pieces.pop();
    }
    pieces
}

/// Keycloak `MapperTypeSerializer.deserialize` for
/// `oauth2.jwt.authorization.grant.audience`, looked up by `issuer`.
///
/// The stored value is a JSON list of `{key,value}` objects. Values whose
/// `key` equals `issuer` come back in encounter order (`Ok(Some)`, even
/// when that list is empty). `Ok(None)` when no pair uses `issuer`: the
/// caller keeps the issuer and the token endpoint. Anything that is not
/// that list is Keycloak's deserialize error, including an empty string.
pub fn jwt_grant_audience_list(raw: &str, issuer: &str) -> Result<Option<Vec<String>>, String> {
    let refused = || format!("Could not deserialize json: {raw}");
    let Some(items) = serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|value| value.as_array().cloned())
    else {
        return Err(refused());
    };
    let mut matched = Vec::new();
    let mut saw_issuer = false;
    for item in items {
        let Some(pair) = item.as_object() else {
            return Err(refused());
        };
        let (Some(key), Some(value)) = (
            pair.get("key").and_then(Value::as_str),
            pair.get("value").and_then(Value::as_str),
        ) else {
            return Err(refused());
        };
        if key == issuer {
            saw_issuer = true;
            matched.push(value.to_string());
        }
    }
    Ok(saw_issuer.then_some(matched))
}

/// The value of an attribute; Keycloak reads an empty one as absent.
fn text<'a>(attributes: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    attributes
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// Keycloak `Boolean.parseBoolean` for `use.refresh.tokens`.
/// Absent, or empty after trim, is `None`: refresh tokens are issued.
/// `true` in any letter case is `Some(true)`. Any other value is `Some(false)`.
pub fn use_refresh_tokens_enabled(value: Option<&str>) -> Option<bool> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.eq_ignore_ascii_case("true"))
}

/// Epoch seconds, including `0` and a negative value. A non-integer is refused.
fn epoch_seconds(attributes: &Map<String, Value>, name: &str) -> Result<Option<i64>, String> {
    match text(attributes, name) {
        None => Ok(None),
        Some(raw) => raw
            .parse::<i64>()
            .map(Some)
            .map_err(|_| format!("{name}: must be epoch seconds")),
    }
}

fn put(metadata: &mut Map<String, Value>, member: &str, value: Option<Value>) {
    match value {
        Some(value) => metadata.insert(member.to_string(), value),
        None => metadata.remove(member),
    };
}

/// A grant switch that is off in `metadata` while `value` is the word true
/// after trimming.
///
/// The four grant attributes live in `grant_types`. A realm file leaves a
/// padded word off, because `Boolean.parseBoolean` does not trim. Keeping
/// that word beside the client makes the next Admin update trim it and
/// register the grant. `false` and `yes` are not this shape. A value the
/// request itself sends is applied later, and the Admin API still trims it.
pub fn stray_grant_switch(name: &str, value: &Value, metadata: &Map<String, Value>) -> bool {
    let Some((_, grant)) = GRANTS.iter().find(|(attr, _)| *attr == name) else {
        return false;
    };
    let on = strings(metadata.get("grant_types")).contains(grant);
    !on && value
        .as_str()
        .is_some_and(|raw| raw.trim().eq_ignore_ascii_case("true"))
}

/// Add or remove `grant` in the metadata's grant types.
pub fn set_grant(metadata: &mut Map<String, Value>, grant: &str, on: bool) {
    let mut grants = strings(metadata.get("grant_types"));
    grants.retain(|g| *g != grant);
    if on {
        grants.push(grant);
    }
    let grants = json!(grants);
    metadata.insert("grant_types".into(), grants);
}

/// The URIs the attribute allows: `+` is the redirect URIs, `-` none, and
/// without the attribute it is the redirect URIs
/// (`OIDCAdvancedConfigWrapper.getPostLogoutRedirectUris`).
pub fn post_logout_uris(attribute: Option<&str>, redirect_uris: &[&str]) -> Vec<String> {
    let mut allowed: Vec<String> = Vec::new();
    for uri in attribute.unwrap_or("+").split("##").map(str::trim) {
        let uris = match uri {
            "" | "-" => &[][..],
            "+" => redirect_uris,
            _ => &[uri][..],
        };
        for uri in uris {
            if !allowed.iter().any(|a| a == uri) {
                allowed.push(uri.to_string());
            }
        }
    }
    allowed
}

/// The attributes that say what `metadata` (a client's, as JSON) holds.
pub fn attributes_of(metadata: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    let mut set = |name: &str, value: &str| {
        out.insert(name.to_string(), Value::String(value.to_string()));
    };
    for (name, member) in TEXT
        .iter()
        .chain(&[(FRONTCHANNEL_LOGOUT_URL, "frontchannel_logout_uri")])
    {
        if let Some(value) = metadata.get(*member).and_then(Value::as_str) {
            set(name, value);
        }
    }
    for (name, member) in FLAGS.iter().chain(&[(
        FRONTCHANNEL_LOGOUT_SESSION,
        "frontchannel_logout_session_required",
    )]) {
        if let Some(value) = metadata.get(*member).and_then(Value::as_bool) {
            set(name, if value { "true" } else { "false" });
        }
    }
    for (name, member) in LIGHTWEIGHT {
        if let Some(value) = metadata.get(*member).and_then(Value::as_bool) {
            set(name, if value { "true" } else { "false" });
        }
    }
    if let Some(value) = metadata.get("use_refresh_tokens").and_then(Value::as_bool) {
        set(USE_REFRESH_TOKENS, if value { "true" } else { "false" });
    }
    // Absent means false here and true in Keycloak: say it.
    if metadata.contains_key("frontchannel_logout_uri")
        && !metadata.contains_key("frontchannel_logout_session_required")
    {
        set(FRONTCHANNEL_LOGOUT_SESSION, "false");
    }
    for (name, member) in LISTS {
        let list = strings(metadata.get(*member));
        if !list.is_empty() {
            set(name, &list.join("##"));
        }
    }
    if let Some(value) = metadata
        .get("jwt_authorization_grant_idp")
        .and_then(Value::as_str)
    {
        set("oauth2.jwt.authorization.grant.idp", value);
    }
    if let Some(value) = metadata
        .get("jwt_authorization_grant_audience")
        .and_then(Value::as_str)
    {
        set("oauth2.jwt.authorization.grant.audience", value);
    }
    let grants = strings(metadata.get("grant_types"));
    for (name, grant) in GRANTS {
        if grants.contains(grant) {
            set(name, "true");
        }
    }
    if let Some(mode) = metadata
        .get("request_object_required")
        .and_then(Value::as_str)
        .filter(|mode| *mode == "request only" || *mode == "request_uri only")
    {
        set(REQUEST_OBJECT_REQUIRED, mode);
    } else if metadata.get("require_signed_request_object") == Some(&Value::Bool(true)) {
        set(REQUEST_OBJECT_REQUIRED, "request or request_uri");
    }
    if let Some(max_exp) = metadata
        .get("token_endpoint_auth_signing_max_exp")
        .and_then(Value::as_i64)
    {
        set(TOKEN_ENDPOINT_AUTH_SIGNING_MAX_EXP, &max_exp.to_string());
    }
    if let Some(seconds) = metadata
        .get("secret_expiration_time")
        .and_then(Value::as_i64)
        .filter(|seconds| *seconds > 0)
    {
        set("client.secret.expiration.time", &seconds.to_string());
    }
    // The hash stays in metadata. A read shows a mask, including while the
    // plaintext is still waiting to be hashed, so the secret is not kept
    // beside the metadata.
    let rotated_stored = metadata
        .get("secret_rotated_hash")
        .and_then(Value::as_str)
        .is_some_and(|hash| !hash.is_empty())
        || metadata
            .get("secret_rotated_plaintext")
            .and_then(Value::as_str)
            .is_some_and(|secret| !secret.is_empty());
    if rotated_stored {
        set("client.secret.rotated", "**********");
    }
    if let Some(seconds) = metadata
        .get("secret_rotated_creation_time")
        .and_then(Value::as_i64)
    {
        set("client.secret.rotated.creation.time", &seconds.to_string());
    }
    if let Some(seconds) = metadata
        .get("secret_rotated_expiration_time")
        .and_then(Value::as_i64)
    {
        set(
            "client.secret.rotated.expiration.time",
            &seconds.to_string(),
        );
    }
    if let Some(uri) = metadata.get("jwks_uri").and_then(Value::as_str) {
        set(JWKS_URL, uri);
        set(USE_JWKS_URL, "true");
    }
    if let Some(jwks) = metadata.get("jwks") {
        set(JWKS_STRING, &jwks.to_string());
        set(USE_JWKS_STRING, "true");
    }
    if let Some(pem) = metadata
        .get("jwt_credential_certificate")
        .and_then(Value::as_str)
    {
        set("jwt.credential.certificate", pem);
    }
    if let Some(pem) = metadata
        .get("jwt_credential_public_key")
        .and_then(Value::as_str)
    {
        set("jwt.credential.public.key", pem);
    }
    if let Some(kid) = metadata.get("jwt_credential_kid").and_then(Value::as_str) {
        set("jwt.credential.kid", kid);
    }
    // Without the attribute Keycloak allows the redirect URIs; `-` is none.
    let redirects = strings(metadata.get("redirect_uris"));
    let post_logout = strings(metadata.get("post_logout_redirect_uris"));
    if post_logout != redirects {
        let joined = post_logout.join("##");
        set(
            POST_LOGOUT_REDIRECT_URIS,
            if joined.is_empty() { "-" } else { &joined },
        );
    }
    out
}

/// Write what `attributes` (all of the client's, not only the changed ones)
/// mean into `metadata`. The front-channel URL counts only while the client
/// uses front-channel logout, as in Keycloak.
pub fn apply_attributes(
    attributes: &Map<String, Value>,
    frontchannel_logout: bool,
    metadata: &mut Map<String, Value>,
) -> Result<(), String> {
    for (name, member) in TEXT {
        // Keycloak's names for "no preference".
        let value = text(attributes, name).filter(|v| !matches!(*v, "any" | "unsigned"));
        put(metadata, member, value.map(Value::from));
    }
    for (name, member) in FLAGS {
        // `text` already trims. `yes` and every other word stay off.
        let value =
            text(attributes, name).map(|value| Value::Bool(value.eq_ignore_ascii_case("true")));
        put(metadata, member, value);
    }
    for (name, member) in LIGHTWEIGHT {
        let value = text(attributes, name).map(|v| Value::Bool(v.eq_ignore_ascii_case("true")));
        put(metadata, member, value);
    }
    for (name, member) in LISTS {
        let value = text(attributes, name).map(|v| {
            json!(v
                .split("##")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .collect::<Vec<_>>())
        });
        put(metadata, member, value);
    }
    // Keycloak `Boolean.parseBoolean`: only the word true, in any letter case.
    // `text` already trims. `yes` and every other word stay off.
    for (name, grant) in GRANTS {
        set_grant(
            metadata,
            grant,
            text(attributes, name).is_some_and(|value| value.eq_ignore_ascii_case("true")),
        );
    }
    // Admin trims, then drops a blank value, so a blank list is absent.
    // A realm file keeps the raw string, including empty, and does not trim.
    put(
        metadata,
        "jwt_authorization_grant_idp",
        text(attributes, "oauth2.jwt.authorization.grant.idp").map(Value::from),
    );
    // Admin trims, then drops a blank value. A realm file keeps the raw
    // JSON, including an empty string, and does not trim.
    put(
        metadata,
        "jwt_authorization_grant_audience",
        text(attributes, "oauth2.jwt.authorization.grant.audience").map(Value::from),
    );
    // The refresh grant stays. Issuance omits the token when this is false.
    // Absent means Keycloak still issues one (`isUseRefreshToken`).
    put(
        metadata,
        "use_refresh_tokens",
        use_refresh_tokens_enabled(text(attributes, USE_REFRESH_TOKENS)).map(Value::Bool),
    );

    let front = text(attributes, FRONTCHANNEL_LOGOUT_URL).filter(|_| frontchannel_logout);
    put(metadata, "frontchannel_logout_uri", front.map(Value::from));
    // Keycloak `isFrontChannelLogoutSessionRequired`: absent stays on.
    // Any present value is `Boolean.parseBoolean` (only the word true, any
    // case). `text` already trims. `yes`, `false` and `FALSE` omit iss and sid.
    let session = match text(attributes, FRONTCHANNEL_LOGOUT_SESSION) {
        None => true,
        Some(value) => value.eq_ignore_ascii_case("true"),
    };
    put(
        metadata,
        "frontchannel_logout_session_required",
        front.map(|_| Value::Bool(session)),
    );

    let required = text(attributes, REQUEST_OBJECT_REQUIRED);
    let exclusive = required.filter(|mode| *mode == "request only" || *mode == "request_uri only");
    put(
        metadata,
        "request_object_required",
        exclusive.map(Value::from),
    );
    // Any other value except `not required` still requires one of the two
    // parameters. Keycloak's three phrases are the ones its admin UI sends.
    let signed = required.is_some_and(|mode| mode != "not required");
    put(
        metadata,
        "require_signed_request_object",
        signed.then_some(Value::Bool(true)),
    );

    let expiration = match text(attributes, "client.secret.expiration.time") {
        None => None,
        Some(raw) => {
            let seconds = raw
                .parse::<i64>()
                .map_err(|_| "client.secret.expiration.time: must be epoch seconds".to_string())?;
            // Keycloak expires the secret only when the value is above zero.
            (seconds > 0).then_some(Value::from(seconds))
        }
    };
    put(metadata, "secret_expiration_time", expiration);

    // `**` is the mask a read emits. A new secret stays plaintext only until
    // the caller hashes it. `from_json` drops that temporary member.
    match text(attributes, "client.secret.rotated") {
        None => {
            metadata.remove("secret_rotated_plaintext");
            metadata.remove("secret_rotated_hash");
        }
        Some(value) if value.starts_with("**") => {
            metadata.remove("secret_rotated_plaintext");
        }
        Some(value) => {
            metadata.insert(
                "secret_rotated_plaintext".into(),
                Value::String(value.to_string()),
            );
            metadata.remove("secret_rotated_hash");
        }
    }
    let creation = epoch_seconds(attributes, "client.secret.rotated.creation.time")?;
    put(
        metadata,
        "secret_rotated_creation_time",
        creation.map(Value::from),
    );
    let rotated_expiration = epoch_seconds(attributes, "client.secret.rotated.expiration.time")?;
    put(
        metadata,
        "secret_rotated_expiration_time",
        rotated_expiration.map(Value::from),
    );

    let max_exp = text(attributes, TOKEN_ENDPOINT_AUTH_SIGNING_MAX_EXP)
        .map(|raw| {
            raw.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| raw.parse::<i64>().ok())
                .flatten()
                .filter(|v| (1..=crate::oauth_client::MAX_ASSERTION_MAX_EXP_SECONDS).contains(v))
                .map(Value::from)
                .ok_or_else(|| {
                    format!(
                        "{TOKEN_ENDPOINT_AUTH_SIGNING_MAX_EXP}: must be an integer between 1 and \
                         {} seconds",
                        crate::oauth_client::MAX_ASSERTION_MAX_EXP_SECONDS
                    )
                })
        })
        .transpose()?;
    put(metadata, "token_endpoint_auth_signing_max_exp", max_exp);

    // The URL goes first, unless it is switched off.
    let url =
        text(attributes, JWKS_URL).filter(|_| text(attributes, USE_JWKS_URL) != Some("false"));
    let keys = text(attributes, JWKS_STRING)
        .filter(|_| url.is_none() && text(attributes, USE_JWKS_STRING) != Some("false"))
        .map(|raw| {
            serde_json::from_str::<Value>(raw).map_err(|_| format!("{JWKS_STRING}: not a JWK Set"))
        })
        .transpose()?;
    put(metadata, "jwks_uri", url.map(Value::from));
    put(metadata, "jwks", keys);
    // Keycloak uses this only when neither JWKS source above is in force.
    // The key itself is read at authentication, not copied into `jwks`.
    let certificate = text(attributes, "jwt.credential.certificate");
    put(
        metadata,
        "jwt_credential_certificate",
        certificate.map(Value::from),
    );
    // The same loader uses this only when the certificate above is absent.
    let public_key = text(attributes, "jwt.credential.public.key");
    put(
        metadata,
        "jwt_credential_public_key",
        public_key.map(Value::from),
    );
    // The loader uses this kid for the certificate or the public key above.
    // A JWKS keeps the kids published in the set.
    let kid = text(attributes, "jwt.credential.kid");
    put(metadata, "jwt_credential_kid", kid.map(Value::from));

    if text(attributes, CLIENT_CREDENTIALS_REFRESH) == Some("true") {
        return Err(format!(
            "{CLIENT_CREDENTIALS_REFRESH}: a service account gets no refresh token, it asks again"
        ));
    }
    if text(attributes, PKCE_METHOD).is_some_and(|m| m != "S256") {
        return Err(format!("{PKCE_METHOD}: only S256 is supported"));
    }

    let allowed = post_logout_uris(
        text(attributes, POST_LOGOUT_REDIRECT_URIS),
        &strings(metadata.get("redirect_uris")),
    );
    let allowed = (!allowed.is_empty()).then(|| json!(allowed));
    put(metadata, "post_logout_redirect_uris", allowed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn base() -> Map<String, Value> {
        map(json!({
            "redirect_uris": ["https://app.test/cb"],
            "grant_types": ["authorization_code", "refresh_token"],
        }))
    }

    #[test]
    fn attributes_become_metadata_and_read_back_the_same() {
        let attributes = map(json!({
            "backchannel.logout.url": "https://app.test/bc",
            "backchannel.logout.session.required": "true",
            "dpop.bound.access.tokens": "true",
            "require.pushed.authorization.requests": "false",
            "oauth2.device.authorization.grant.enabled": "true",
            "jwks.url": "https://app.test/jwks",
            "use.jwks.url": "true",
            "request.uris": "https://app.test/1##https://app.test/2",
            "post.logout.redirect.uris": "https://app.test/bye",
        }));
        let mut metadata = base();
        apply_attributes(&attributes, false, &mut metadata).unwrap();
        assert_eq!(
            metadata["backchannel_logout_uri"],
            json!("https://app.test/bc")
        );
        assert_eq!(metadata["dpop_bound_access_tokens"], json!(true));
        assert_eq!(
            metadata["grant_types"],
            json!(["authorization_code", "refresh_token", GRANT_DEVICE_CODE])
        );
        assert_eq!(attributes_of(&metadata), attributes);
        // Again over its own output: nothing moves.
        let before = metadata.clone();
        apply_attributes(&attributes_of(&metadata), false, &mut metadata).unwrap();
        assert_eq!(metadata, before);
    }

    #[test]
    fn an_absent_or_empty_attribute_clears_its_member() {
        let mut metadata = base();
        metadata.insert(
            "backchannel_logout_uri".into(),
            "https://app.test/bc".into(),
        );
        metadata.insert("dpop_bound_access_tokens".into(), true.into());
        let attributes = map(json!({ "backchannel.logout.url": "" }));
        apply_attributes(&attributes, false, &mut metadata).unwrap();
        assert!(!metadata.contains_key("backchannel_logout_uri"));
        assert!(!metadata.contains_key("dpop_bound_access_tokens"));
    }

    #[test]
    fn frontchannel_logout_session_follows_parse_boolean() {
        let mut metadata = base();
        let apply = |metadata: &mut Map<String, Value>, session: Option<&str>| {
            let mut attributes = map(json!({
                "frontchannel.logout.url": "https://app.test/fc",
            }));
            if let Some(session) = session {
                attributes.insert(
                    FRONTCHANNEL_LOGOUT_SESSION.into(),
                    Value::String(session.to_string()),
                );
            }
            apply_attributes(&attributes, true, metadata).unwrap();
        };
        apply(&mut metadata, Some("FALSE"));
        assert_eq!(
            metadata["frontchannel_logout_session_required"],
            json!(false)
        );
        apply(&mut metadata, Some("yes"));
        assert_eq!(
            metadata["frontchannel_logout_session_required"],
            json!(false)
        );
        apply(&mut metadata, Some("TRUE"));
        assert_eq!(
            metadata["frontchannel_logout_session_required"],
            json!(true)
        );
        apply(&mut metadata, None);
        assert_eq!(
            metadata["frontchannel_logout_session_required"],
            json!(true)
        );
    }

    #[test]
    fn a_flag_accepts_any_case_of_true() {
        let mut metadata = base();
        let upper = map(json!({ "dpop.bound.access.tokens": "TRUE" }));
        apply_attributes(&upper, false, &mut metadata).unwrap();
        assert_eq!(metadata["dpop_bound_access_tokens"], json!(true));
        let yes = map(json!({ "dpop.bound.access.tokens": "yes" }));
        apply_attributes(&yes, false, &mut metadata).unwrap();
        assert_eq!(metadata["dpop_bound_access_tokens"], json!(false));
    }

    #[test]
    fn request_object_required_keeps_the_exclusive_mode() {
        let mut metadata = base();
        let uri_only = map(json!({ "request.object.required": "request_uri only" }));
        apply_attributes(&uri_only, false, &mut metadata).unwrap();
        assert_eq!(
            metadata
                .get("request_object_required")
                .and_then(Value::as_str),
            Some("request_uri only")
        );
        assert_eq!(metadata["require_signed_request_object"], json!(true));
        assert_eq!(
            attributes_of(&metadata)["request.object.required"],
            json!("request_uri only")
        );
        let either = map(json!({ "request.object.required": "request or request_uri" }));
        apply_attributes(&either, false, &mut metadata).unwrap();
        assert!(metadata.get("request_object_required").is_none());
        assert_eq!(
            attributes_of(&metadata)["request.object.required"],
            json!("request or request_uri")
        );
        let off = map(json!({ "request.object.required": "not required" }));
        apply_attributes(&off, false, &mut metadata).unwrap();
        assert!(metadata.get("require_signed_request_object").is_none());
        assert!(attributes_of(&metadata)
            .get("request.object.required")
            .is_none());
    }

    #[test]
    fn the_jwt_authorization_grant_follows_its_switch() {
        let mut metadata = base();
        let on = map(json!({ "oauth2.jwt.authorization.grant.enabled": "true" }));
        apply_attributes(&on, false, &mut metadata).unwrap();
        assert!(strings(metadata.get("grant_types")).contains(&GRANT_JWT_BEARER));
        assert_eq!(
            attributes_of(&metadata)["oauth2.jwt.authorization.grant.enabled"],
            json!("true")
        );
        let off = map(json!({ "oauth2.jwt.authorization.grant.enabled": "false" }));
        apply_attributes(&off, false, &mut metadata).unwrap();
        assert!(!strings(metadata.get("grant_types")).contains(&GRANT_JWT_BEARER));
        let upper = map(json!({ "oauth2.jwt.authorization.grant.enabled": "TRUE" }));
        apply_attributes(&upper, false, &mut metadata).unwrap();
        assert!(strings(metadata.get("grant_types")).contains(&GRANT_JWT_BEARER));
        let yes = map(json!({ "oauth2.jwt.authorization.grant.enabled": "yes" }));
        apply_attributes(&yes, false, &mut metadata).unwrap();
        assert!(!strings(metadata.get("grant_types")).contains(&GRANT_JWT_BEARER));
    }

    #[test]
    fn the_jwt_grant_idp_list_keeps_keycloak_delimiter_rules() {
        assert!(cfg_delimiter_contains(
            "https://idp.example",
            "https://idp.example"
        ));
        assert!(cfg_delimiter_contains(
            "other ## https://idp.example",
            "https://idp.example"
        ));
        assert!(!cfg_delimiter_contains("other-idp", "https://idp.example"));
        assert!(!cfg_delimiter_contains("", "https://idp.example"));
        assert!(!cfg_delimiter_contains(
            " https://idp.example",
            "https://idp.example"
        ));
        assert!(!cfg_delimiter_contains("a##", ""));
        assert_eq!(cfg_delimiter_pieces("##"), vec![""]);
        assert_eq!(cfg_delimiter_pieces("a##b##"), vec!["a", "b"]);

        let mut metadata = base();
        let listed = map(json!({
            "oauth2.jwt.authorization.grant.idp": " other ## https://idp.example "
        }));
        apply_attributes(&listed, false, &mut metadata).unwrap();
        assert_eq!(
            metadata["jwt_authorization_grant_idp"],
            json!("other ## https://idp.example")
        );
        assert_eq!(
            attributes_of(&metadata)["oauth2.jwt.authorization.grant.idp"],
            json!("other ## https://idp.example")
        );
        let blank = map(json!({ "oauth2.jwt.authorization.grant.idp": "   " }));
        apply_attributes(&blank, false, &mut metadata).unwrap();
        assert!(metadata.get("jwt_authorization_grant_idp").is_none());
    }

    #[test]
    fn the_jwt_grant_audience_list_groups_pairs_by_issuer() {
        let raw = r#"[{"key":"https://idp.example","value":"allowed-aud"},{"key":"other","value":"no"},{"key":"https://idp.example","value":"allowed-aud2"}]"#;
        assert_eq!(
            jwt_grant_audience_list(raw, "https://idp.example").unwrap(),
            Some(vec!["allowed-aud".to_string(), "allowed-aud2".to_string()])
        );
        assert_eq!(jwt_grant_audience_list(raw, "missing").unwrap(), None);
        assert_eq!(
            jwt_grant_audience_list("[]", "https://idp.example").unwrap(),
            None
        );
        assert_eq!(
            jwt_grant_audience_list("not-json", "https://idp.example").unwrap_err(),
            "Could not deserialize json: not-json"
        );
        assert_eq!(
            jwt_grant_audience_list("", "https://idp.example").unwrap_err(),
            "Could not deserialize json: "
        );
        assert_eq!(
            jwt_grant_audience_list("{}", "https://idp.example").unwrap_err(),
            "Could not deserialize json: {}"
        );
        assert!(jwt_grant_audience_list(r#"[{"key":"a"}]"#, "a").is_err());
        assert!(jwt_grant_audience_list(r#"[{"key":1,"value":"a"}]"#, "a").is_err());
        assert!(jwt_grant_audience_list(r#"["x"]"#, "a").is_err());

        let mut metadata = base();
        let listed = map(json!({
            "oauth2.jwt.authorization.grant.audience": "  [{\"key\":\"https://idp.example\",\"value\":\"allowed-aud\"}]  "
        }));
        apply_attributes(&listed, false, &mut metadata).unwrap();
        assert_eq!(
            metadata["jwt_authorization_grant_audience"],
            json!(r#"[{"key":"https://idp.example","value":"allowed-aud"}]"#)
        );
        assert_eq!(
            attributes_of(&metadata)["oauth2.jwt.authorization.grant.audience"],
            json!(r#"[{"key":"https://idp.example","value":"allowed-aud"}]"#)
        );
        let blank = map(json!({ "oauth2.jwt.authorization.grant.audience": "   " }));
        apply_attributes(&blank, false, &mut metadata).unwrap();
        assert!(metadata.get("jwt_authorization_grant_audience").is_none());
    }

    #[test]
    fn post_logout_uris_default_to_the_redirect_uris() {
        for (value, expected) in [
            (None, json!(["https://app.test/cb"])),
            (Some("+"), json!(["https://app.test/cb"])),
            (
                Some("+##https://app.test/bye"),
                json!(["https://app.test/cb", "https://app.test/bye"]),
            ),
            (Some("-"), Value::Null),
        ] {
            let mut metadata = base();
            let attributes = value
                .map(|v| map(json!({ POST_LOGOUT_REDIRECT_URIS: v })))
                .unwrap_or_default();
            apply_attributes(&attributes, false, &mut metadata).unwrap();
            let got = metadata.get("post_logout_redirect_uris").cloned();
            assert_eq!(got.unwrap_or(Value::Null), expected, "{value:?}");
        }
    }

    #[test]
    fn a_certificate_attribute_is_stored_and_read_back() {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        let attributes = map(json!({ "jwt.credential.certificate": pem }));
        let mut metadata = base();
        apply_attributes(&attributes, false, &mut metadata).unwrap();
        assert_eq!(metadata["jwt_credential_certificate"], json!(pem));
        assert_eq!(
            attributes_of(&metadata)["jwt.credential.certificate"],
            json!(pem)
        );
        let before = metadata.clone();
        apply_attributes(&attributes_of(&metadata), false, &mut metadata).unwrap();
        assert_eq!(metadata, before);
    }

    #[test]
    fn a_public_key_attribute_is_stored_and_read_back() {
        let pem = "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----";
        let attributes = map(json!({ "jwt.credential.public.key": pem }));
        let mut metadata = base();
        apply_attributes(&attributes, false, &mut metadata).unwrap();
        assert_eq!(metadata["jwt_credential_public_key"], json!(pem));
        assert_eq!(
            attributes_of(&metadata)["jwt.credential.public.key"],
            json!(pem)
        );
        let before = metadata.clone();
        apply_attributes(&attributes_of(&metadata), false, &mut metadata).unwrap();
        assert_eq!(metadata, before);
    }

    #[test]
    fn a_kid_attribute_is_stored_and_read_back() {
        let attributes = map(json!({
            "jwt.credential.public.key": "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----",
            "jwt.credential.kid": "credential-1",
        }));
        let mut metadata = base();
        apply_attributes(&attributes, false, &mut metadata).unwrap();
        assert_eq!(metadata["jwt_credential_kid"], json!("credential-1"));
        assert_eq!(
            attributes_of(&metadata)["jwt.credential.kid"],
            json!("credential-1")
        );
        let before = metadata.clone();
        apply_attributes(&attributes_of(&metadata), false, &mut metadata).unwrap();
        assert_eq!(metadata, before);
    }

    #[test]
    fn the_front_channel_url_and_the_key_source_follow_their_switches() {
        let attributes = map(json!({
            "frontchannel.logout.url": "https://app.test/fc",
            "jwks.url": "https://app.test/jwks",
            "use.jwks.url": "false",
            "jwks.string": "{\"keys\":[]}",
            "use.jwks.string": "true",
        }));
        let mut metadata = base();
        apply_attributes(&attributes, false, &mut metadata).unwrap();
        assert!(!metadata.contains_key("frontchannel_logout_uri"));
        assert!(!metadata.contains_key("jwks_uri"));
        assert_eq!(metadata["jwks"], json!({ "keys": [] }));
        apply_attributes(&attributes, true, &mut metadata).unwrap();
        assert_eq!(
            metadata["frontchannel_logout_uri"],
            json!("https://app.test/fc")
        );
    }

    #[test]
    fn what_cannot_be_honoured_is_an_error() {
        for attributes in [
            json!({ "pkce.code.challenge.method": "plain" }),
            json!({ "jwks.string": "not json" }),
            json!({ "token.endpoint.auth.signing.max.exp": "0" }),
            json!({ "token.endpoint.auth.signing.max.exp": "-10" }),
            json!({ "token.endpoint.auth.signing.max.exp": "abc" }),
            json!({ "token.endpoint.auth.signing.max.exp": "86401" }),
        ] {
            assert!(apply_attributes(&map(attributes), false, &mut base()).is_err());
        }
    }

    #[test]
    fn x509_client_attributes_round_trip() {
        let attributes = map(json!({
            "x509.subjectdn": "CN=svc-.*,O=Acme,C=BR",
            "x509.allow.regex.pattern.comparison": "true",
            "x509.issuerdn": "CN=Corp CA,O=Acme,C=BR",
        }));
        let mut metadata = base();
        apply_attributes(&attributes, false, &mut metadata).unwrap();
        assert_eq!(
            metadata["tls_client_auth_subject_dn"],
            json!("CN=svc-.*,O=Acme,C=BR")
        );
        assert_eq!(metadata["tls_client_auth_subject_dn_regex"], json!(true));
        assert_eq!(
            metadata["tls_client_auth_issuer_dn"],
            json!("CN=Corp CA,O=Acme,C=BR")
        );
        let round_trip = attributes_of(&metadata);
        assert_eq!(
            round_trip.get("x509.subjectdn"),
            Some(&json!("CN=svc-.*,O=Acme,C=BR"))
        );
        assert_eq!(
            round_trip.get("x509.allow.regex.pattern.comparison"),
            Some(&json!("true"))
        );
        assert_eq!(
            round_trip.get("x509.issuerdn"),
            Some(&json!("CN=Corp CA,O=Acme,C=BR"))
        );
    }

    #[test]
    fn token_endpoint_auth_signing_max_exp_round_trips_and_clears() {
        let attributes = map(json!({
            "token.endpoint.auth.signing.max.exp": "45",
        }));
        let mut metadata = base();
        apply_attributes(&attributes, false, &mut metadata).unwrap();
        assert_eq!(metadata["token_endpoint_auth_signing_max_exp"], json!(45));
        assert_eq!(
            attributes_of(&metadata).get("token.endpoint.auth.signing.max.exp"),
            Some(&json!("45"))
        );

        let cleared = map(json!({ "token.endpoint.auth.signing.max.exp": "" }));
        apply_attributes(&cleared, false, &mut metadata).unwrap();
        assert!(!metadata.contains_key("token_endpoint_auth_signing_max_exp"));
        assert!(!attributes_of(&metadata).contains_key("token.endpoint.auth.signing.max.exp"));
    }
}
