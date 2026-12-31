//! JWT-Secured Authorization Requests (RFC 9101): an authorization request
//! whose parameters travel as a signed JWT — by value (`request`) or by
//! reference (`request_uri`, fetched by the server).
//!
//! This module decides everything that does not need the network:
//!
//! - [`split_request`] — §5: at most one of `request` / `request_uri`,
//!   and a `client_id` query parameter is required.
//! - [`verify_request_object`] — §6.2: a JWS (never `alg: none`, never a
//!   JWE, which this server does not decrypt) from one of the client's
//!   keys (or its secret, for HMAC), in the algorithm it registered as
//!   `request_object_signing_alg` when it did; §6.3: the `client_id` claim
//!   equals the query parameter; `iss`, when present, is the client;
//!   `aud`, when present, names this server; `exp`/`nbf`/`iat`; no nested
//!   `request`/`request_uri` (§4).
//! - The resulting [`RequestParameters`] hold ONLY the request object's
//!   parameters (§5, §6.3: a parameter repeated in the query string is
//!   ignored) — the caller must not merge the query back in.
//!
//! Fetching a `request_uri` (https only, the client's registered
//! `request_uris` as an allowlist, SSRF-safe) is in the server
//! (`hekatekey_server::clients::request_object`).

use serde_json::{Map, Value};

use crate::client_assertion::single_jwt;
use crate::jose::{
    audiences, check_times, numeric_claim, string_claim, ClaimError, CompactJws, JwsAlgorithm,
    JwsError, TimeRules, VerificationKeys,
};

/// Claims that describe the request object itself, not the authorization
/// request.
const JWT_CLAIMS: [&str; 6] = ["iss", "aud", "exp", "nbf", "iat", "jti"];

/// An error from processing a request object, with its RFC 9101 §7 /
/// OpenID Connect Core §6.4 code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JarError {
    /// `invalid_request`: the request's shape is wrong.
    #[error("invalid_request: {0}")]
    InvalidRequest(String),
    /// `invalid_request_object`: the object is invalid or its signature
    /// does not verify.
    #[error("invalid_request_object: {0}")]
    InvalidRequestObject(String),
    /// `invalid_request_uri`: the `request_uri` could not be used.
    #[error("invalid_request_uri: {0}")]
    InvalidRequestUri(String),
    /// `request_not_supported`.
    #[error("request_not_supported")]
    RequestNotSupported,
    /// `request_uri_not_supported`.
    #[error("request_uri_not_supported")]
    RequestUriNotSupported,
}

impl JarError {
    /// The OAuth `error` code.
    pub fn code(&self) -> &'static str {
        match self {
            JarError::InvalidRequest(_) => "invalid_request",
            JarError::InvalidRequestObject(_) => "invalid_request_object",
            JarError::InvalidRequestUri(_) => "invalid_request_uri",
            JarError::RequestNotSupported => "request_not_supported",
            JarError::RequestUriNotSupported => "request_uri_not_supported",
        }
    }

    /// The `error_description`.
    pub fn description(&self) -> String {
        match self {
            JarError::InvalidRequest(d)
            | JarError::InvalidRequestObject(d)
            | JarError::InvalidRequestUri(d) => d.clone(),
            JarError::RequestNotSupported => "the request parameter is not supported".into(),
            JarError::RequestUriNotSupported => "the request_uri parameter is not supported".into(),
        }
    }

    /// Whether this error indicates that a cached remote JWKS may be stale
    /// (unknown `kid` or signature verification failure) and a throttled
    /// key refetch is justified.
    pub fn is_key_mismatch(&self) -> bool {
        match self {
            JarError::InvalidRequestObject(description) => {
                description == &JwsError::NoMatchingKey.to_string()
                    || description == &JwsError::BadSignature.to_string()
            }
            _ => false,
        }
    }
}

/// How an authorization request carries its request object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestObjectSource {
    /// No request object: plain query parameters.
    None,
    ByValue(String),
    ByReference(String),
}

/// What the server offers (from its settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JarSupport {
    pub by_value: bool,
    pub by_reference: bool,
    /// AS metadata `require_signed_request_object` (§10.5).
    pub require_signed_request_object: bool,
}

impl Default for JarSupport {
    fn default() -> Self {
        JarSupport {
            by_value: true,
            by_reference: true,
            require_signed_request_object: false,
        }
    }
}

/// Keycloak `request.object.required` on the authorization endpoint.
/// [`Either`] keeps the boolean rule. The other two name one parameter
/// (`AuthorizationEndpointRequestParserProcessor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestObjectRequired {
    Either,
    Request,
    RequestUri,
}

impl RequestObjectRequired {
    /// `request only` and `request_uri only`. Every other value is [`Either`].
    pub fn exclusive(value: Option<&str>) -> Self {
        match value {
            Some("request only") => Self::Request,
            Some("request_uri only") => Self::RequestUri,
            _ => Self::Either,
        }
    }
}

/// §5: classify an authorization request's `request` / `request_uri`,
/// requiring `client_id` alongside either and refusing both at once, and
/// §10.5: when the server or the client (`client_requires`) requires
/// signed request objects, refuse a request without one.
pub fn split_request(
    request: Option<&str>,
    request_uri: Option<&str>,
    client_id: Option<&str>,
    support: JarSupport,
    client_requires: bool,
) -> Result<RequestObjectSource, JarError> {
    split_request_with(
        request,
        request_uri,
        client_id,
        support,
        client_requires,
        RequestObjectRequired::Either,
    )
}

/// [`split_request`] plus Keycloak's exclusive `request.object.required`.
pub fn split_request_with(
    request: Option<&str>,
    request_uri: Option<&str>,
    client_id: Option<&str>,
    support: JarSupport,
    client_requires: bool,
    required: RequestObjectRequired,
) -> Result<RequestObjectSource, JarError> {
    if request.is_some() && request_uri.is_some() {
        return Err(JarError::InvalidRequest(
            "request and request_uri must not both be present".into(),
        ));
    }
    match required {
        RequestObjectRequired::Request if request.is_none() => {
            return Err(JarError::InvalidRequest(
                "Client is required to use 'request' parameter.".into(),
            ));
        }
        RequestObjectRequired::RequestUri if request_uri.is_none() => {
            return Err(JarError::InvalidRequest(
                "Client is required to use 'request_uri' parameter.".into(),
            ));
        }
        _ => {}
    }
    let source = match (request, request_uri) {
        (Some(_), Some(_)) => {
            return Err(JarError::InvalidRequest(
                "request and request_uri must not both be present".into(),
            ))
        }
        (Some(object), None) => {
            if !support.by_value {
                return Err(JarError::RequestNotSupported);
            }
            RequestObjectSource::ByValue(object.to_string())
        }
        (None, Some(uri)) => {
            if !support.by_reference {
                return Err(JarError::RequestUriNotSupported);
            }
            RequestObjectSource::ByReference(uri.to_string())
        }
        (None, None) => RequestObjectSource::None,
    };
    if source != RequestObjectSource::None && client_id.is_none_or(str::is_empty) {
        return Err(JarError::InvalidRequest(
            "client_id is required alongside a request object".into(),
        ));
    }
    if source == RequestObjectSource::None
        && (support.require_signed_request_object || client_requires)
    {
        return Err(JarError::InvalidRequest(
            "this client must send its authorization request as a signed request object".into(),
        ));
    }
    Ok(source)
}

/// What a request object is checked against.
#[derive(Debug, Clone)]
pub struct RequestObjectRules {
    /// This server's issuer identifier: `aud`, when present, must contain
    /// it.
    pub issuer: String,
    /// The `client_id` query parameter.
    pub client_id: String,
    /// Allowed algorithms: the client's registered
    /// `request_object_signing_alg` alone when it registered one.
    pub allowed_algs: Vec<JwsAlgorithm>,
    pub time: TimeRules,
    /// Require `aud` (FAPI-style profiles do; RFC 9101 only says SHOULD).
    pub require_aud: bool,
    /// FAPI 2.0 Message Signing §5.3.1: `nbf` and `exp` are required, `nbf`
    /// at most this many seconds old and `exp` at most this many seconds
    /// after `nbf`. `None`: RFC 9101's rules only.
    pub nbf_window_seconds: Option<i64>,
}

/// A verified request object's authorization parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct RequestParameters {
    /// Every authorization parameter of the request object (the JWT claims
    /// `iss`, `aud`, `exp`, `nbf`, `iat`, `jti` removed), including
    /// `client_id`.
    pub parameters: Map<String, Value>,
    /// The object's `jti`, for a replay check.
    pub jti: Option<String>,
    pub exp: Option<i64>,
    pub alg: JwsAlgorithm,
}

impl RequestParameters {
    /// A parameter as the string an ordinary query parameter would be:
    /// strings as is, numbers and booleans as their JSON text, objects and
    /// arrays (e.g. `claims`) as JSON.
    pub fn get(&self, name: &str) -> Option<String> {
        match self.parameters.get(name)? {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        }
    }
}

fn invalid(e: impl std::fmt::Display) -> JarError {
    JarError::InvalidRequestObject(e.to_string())
}

/// §6: verify a request object (by value, or as fetched from a
/// `request_uri`) for the client identified by `rules.client_id`, signed
/// with one of `keys`.
pub fn verify_request_object(
    raw: &str,
    keys: VerificationKeys<'_>,
    rules: &RequestObjectRules,
) -> Result<RequestParameters, JarError> {
    if crate::jose::looks_like_jwe(raw.trim()) {
        return Err(invalid(JwsError::Encrypted));
    }
    let jws: CompactJws = single_jwt(raw).map_err(invalid)?;
    match jws.header.typ.as_deref() {
        None => {}
        Some(typ)
            if typ.eq_ignore_ascii_case("JWT")
                || typ.eq_ignore_ascii_case("oauth-authz-req+jwt") => {}
        Some(_) => {
            return Err(invalid(
                "request object typ must be JWT or oauth-authz-req+jwt",
            ));
        }
    }
    let alg = jws.verify(keys, &rules.allowed_algs).map_err(invalid)?;
    let claims = jws.claims().map_err(invalid)?;
    for nested in ["request", "request_uri"] {
        if claims.contains_key(nested) {
            return Err(invalid(format!(
                "a request object must not contain {nested}"
            )));
        }
    }
    match string_claim(&claims, "client_id") {
        Ok(id) if id == rules.client_id => {}
        Ok(_) => {
            return Err(invalid(
                "the client_id claim differs from the client_id parameter",
            ))
        }
        Err(_) => return Err(invalid("the client_id claim is required")),
    }
    match string_claim(&claims, "iss") {
        Ok(iss) if iss != rules.client_id => {
            return Err(invalid("iss must be the client_id"));
        }
        Ok(_) | Err(ClaimError::Missing(_)) => {}
        Err(e) => return Err(invalid(e)),
    }
    match audiences(&claims) {
        Ok(auds) if !auds.iter().any(|aud| aud == &rules.issuer) => {
            return Err(invalid("aud must identify this authorization server"));
        }
        Ok(_) => {}
        Err(ClaimError::Missing(_)) if !rules.require_aud => {}
        Err(e) => return Err(invalid(e)),
    }
    let exp = check_times(&claims, &rules.time).map_err(invalid)?;
    if let Some(window) = rules.nbf_window_seconds {
        let now = rules.time.now.timestamp();
        let nbf = numeric_claim(&claims, "nbf")
            .map_err(invalid)?
            .ok_or_else(|| invalid("the nbf claim is required"))?;
        let exp = exp.ok_or_else(|| invalid("the exp claim is required"))?;
        if nbf < now - window - rules.time.leeway_seconds {
            return Err(invalid("nbf is too far in the past"));
        }
        if exp - nbf > window {
            return Err(invalid("exp is too long after nbf"));
        }
    }
    let jti = match string_claim(&claims, "jti") {
        Ok(jti) => Some(jti.to_string()),
        Err(ClaimError::Missing(_)) => None,
        Err(e) => return Err(invalid(e)),
    };
    let mut parameters = claims;
    for claim in JWT_CLAIMS {
        parameters.remove(claim);
    }
    Ok(RequestParameters {
        parameters,
        jti,
        exp,
        alg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::{parse_public_jwk_set, JwkSet, JwsSigningKey};
    use chrono::Utc;
    use serde_json::json;

    const CLIENT: &str = "wsc_BBBBBBBBBBBBBBBBBBBBBB";
    const ISSUER: &str = "https://id.example.test";

    fn rules() -> RequestObjectRules {
        RequestObjectRules {
            issuer: ISSUER.into(),
            client_id: CLIENT.into(),
            allowed_algs: JwsAlgorithm::ALL.to_vec(),
            time: TimeRules {
                now: Utc::now(),
                leeway_seconds: 30,
                require_exp: false,
                max_lifetime_seconds: None,
            },
            require_aud: false,
            nbf_window_seconds: None,
        }
    }

    fn key() -> (JwsSigningKey, JwkSet) {
        let key =
            JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &crate::jose::test_rsa_pkcs8())
                .unwrap();
        let set = parse_public_jwk_set(&json!({"keys": [key.public_jwk("rk").unwrap()]})).unwrap();
        (key, set)
    }

    fn object() -> Value {
        json!({"iss": CLIENT, "aud": ISSUER, "client_id": CLIENT,
               "response_type": "code", "scope": "openid",
               "redirect_uri": "https://app.example.com/cb", "state": "s1",
               "max_age": 300, "claims": {"id_token": {"acr": null}},
               "exp": Utc::now().timestamp() + 60, "jti": "ro-1"})
    }

    fn verify(
        key: &JwsSigningKey,
        set: &JwkSet,
        claims: &Value,
    ) -> Result<RequestParameters, JarError> {
        let token = key.sign(&json!({"kid": "rk"}), claims).unwrap();
        verify_request_object(&token, VerificationKeys::Public(set), &rules())
    }

    #[test]
    fn a_jti_is_a_string_that_says_something() {
        let (key, set) = key();
        for jti in [json!(123), json!(""), json!(["ro-1"]), json!({})] {
            let mut claims = object();
            claims["jti"] = jti;
            let refused = verify(&key, &set, &claims);
            assert!(
                matches!(refused, Err(JarError::InvalidRequestObject(_))),
                "{}: {refused:?}",
                claims["jti"]
            );
        }
    }

    // req: rfc9101-6.2-a, rfc9101-6.3-a, rfc9101-4-e, oidc-registration-2-aa
    #[test]
    fn a_signed_request_object_yields_its_parameters() {
        let (key, set) = key();
        let params = verify(&key, &set, &object()).unwrap();
        assert_eq!(params.get("response_type").as_deref(), Some("code"));
        assert_eq!(params.get("client_id").as_deref(), Some(CLIENT));
        assert_eq!(params.get("max_age").as_deref(), Some("300"));
        assert_eq!(
            params.get("claims").as_deref(),
            Some(r#"{"id_token":{"acr":null}}"#)
        );
        assert_eq!(params.jti.as_deref(), Some("ro-1"));
        assert_eq!(params.alg, JwsAlgorithm::Rs256);
        // JWT claims are not authorization parameters.
        for claim in ["iss", "aud", "exp", "jti"] {
            assert!(params.parameters.get(claim).is_none(), "{claim}");
        }
    }

    // req: rfc9101-6.2-e, rfc9101-10.2-a, rfc9101-6.2-a
    #[test]
    fn a_request_object_not_signed_by_the_client_is_invalid() {
        let (_, set) = key();
        let stranger = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let err = verify(&stranger, &set, &object()).unwrap_err();
        assert_eq!(err.code(), "invalid_request_object");
        let (key, set) = key();
        let token = key.sign(&json!({"kid": "rk"}), &object()).unwrap();
        let tampered = format!("{}x", &token[..token.len() - 2]);
        assert_eq!(
            verify_request_object(&tampered, VerificationKeys::Public(&set), &rules())
                .unwrap_err()
                .code(),
            "invalid_request_object"
        );
    }

    // req: rfc9101-5-d, rfc9101-10.1-a, rfc9101-10.5-c, rfc9101-10.5-e, rfc9101-6.2-d
    #[test]
    fn unsigned_request_objects_are_never_accepted() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let (_, set) = key();
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        let payload = URL_SAFE_NO_PAD.encode(object().to_string());
        let unsigned = format!("{header}.{payload}.");
        assert_eq!(
            verify_request_object(&unsigned, VerificationKeys::Public(&set), &rules())
                .unwrap_err()
                .code(),
            "invalid_request_object"
        );
    }

    // req: rfc9101-4-c, rfc9101-6.1-b
    #[test]
    fn encrypted_request_objects_are_refused_as_invalid() {
        let (_, set) = key();
        let err = verify_request_object("a.b.c.d.e", VerificationKeys::Public(&set), &rules())
            .unwrap_err();
        assert_eq!(err.code(), "invalid_request_object");
        assert!(err.description().contains("encrypted"));
    }

    // req: oidc-registration-2-z
    #[test]
    fn the_registered_algorithm_is_the_only_one_accepted() {
        let (key, set) = key();
        let token = key.sign(&json!({"kid": "rk"}), &object()).unwrap();
        let ps_only = RequestObjectRules {
            allowed_algs: vec![JwsAlgorithm::Ps256],
            ..rules()
        };
        assert_eq!(
            verify_request_object(&token, VerificationKeys::Public(&set), &ps_only)
                .unwrap_err()
                .code(),
            "invalid_request_object"
        );
    }

    // req: rfc9101-5-c, rfc9101-6.3-c, rfc9101-6.3-d
    #[test]
    fn the_client_id_claim_must_match_the_parameter() {
        let (key, set) = key();
        let mut other = object();
        other["client_id"] = json!("wsc_CCCCCCCCCCCCCCCCCCCCCC");
        assert_eq!(
            verify(&key, &set, &other).unwrap_err().code(),
            "invalid_request_object"
        );
        let mut missing = object();
        missing.as_object_mut().unwrap().remove("client_id");
        assert!(verify(&key, &set, &missing).is_err());
        let mut wrong_iss = object();
        wrong_iss["iss"] = json!("someone-else");
        assert!(verify(&key, &set, &wrong_iss).is_err());
    }

    // req: rfc9101-4-b
    #[test]
    fn the_audience_when_present_must_be_this_server() {
        let (key, set) = key();
        let mut wrong = object();
        wrong["aud"] = json!("https://other.example");
        assert!(verify(&key, &set, &wrong).is_err());
        let mut absent = object();
        absent.as_object_mut().unwrap().remove("aud");
        assert!(verify(&key, &set, &absent).is_ok());
        let token = key.sign(&json!({"kid": "rk"}), &absent).unwrap();
        let strict = RequestObjectRules {
            require_aud: true,
            ..rules()
        };
        assert!(verify_request_object(&token, VerificationKeys::Public(&set), &strict).is_err());
    }

    // req: rfc9101-4-a
    #[test]
    fn nested_request_parameters_are_refused() {
        let (key, set) = key();
        for nested in ["request", "request_uri"] {
            let mut o = object();
            o[nested] = json!("x");
            assert!(verify(&key, &set, &o).is_err(), "{nested}");
        }
    }

    // req: fapi2-ms-5.3.1-b, fapi2-ms-5.3.1-c, fapi2-ms-5.3.1-d, fapi2-ms-5.3.1-e
    #[test]
    fn the_message_signing_profile_bounds_nbf_and_exp() {
        let (key, set) = key();
        let fapi = RequestObjectRules {
            require_aud: true,
            nbf_window_seconds: Some(3600),
            time: TimeRules {
                require_exp: true,
                ..rules().time
            },
            ..rules()
        };
        let now = Utc::now().timestamp();
        let check = |claims: &Value| {
            let token = key
                .sign(
                    &json!({ "kid": "rk", "typ": "oauth-authz-req+jwt" }),
                    claims,
                )
                .unwrap();
            verify_request_object(&token, VerificationKeys::Public(&set), &fapi)
        };
        let mut good = object();
        good["nbf"] = json!(now);
        good["exp"] = json!(now + 300);
        assert!(check(&good).is_ok(), "typ oauth-authz-req+jwt is accepted");
        let mut multi = good.clone();
        multi["aud"] = json!(["https://other.example", ISSUER]);
        assert!(
            check(&multi).is_ok(),
            "aud may be an array containing the issuer"
        );
        for (claim, value) in [
            ("nbf", Value::Null),
            ("exp", Value::Null),
            ("aud", Value::Null),
            ("aud", json!("https://other.example")),
            ("nbf", json!(now - 3700)),
        ] {
            let mut bad = good.clone();
            if value.is_null() {
                bad.as_object_mut().unwrap().remove(claim);
            } else {
                bad[claim] = value.clone();
                if claim == "nbf" {
                    bad["exp"] = json!(now + 60);
                }
            }
            assert_eq!(
                check(&bad).unwrap_err().code(),
                "invalid_request_object",
                "{claim} {value}"
            );
        }
        let mut long = good.clone();
        long["exp"] = json!(now + 3700);
        assert!(check(&long).is_err(), "exp more than 60 minutes after nbf");
    }

    #[test]
    fn expired_request_objects_are_refused() {
        let (key, set) = key();
        let mut o = object();
        o["exp"] = json!(Utc::now().timestamp() - 600);
        assert!(verify(&key, &set, &o).is_err());
    }

    // req: rfc9101-5-a, rfc9101-5-b, rfc9101-7-b, rfc9101-7-c
    #[test]
    fn the_request_shape_is_checked_first() {
        let support = JarSupport::default();
        assert!(matches!(
            split_request(Some("a"), Some("b"), Some(CLIENT), support, false),
            Err(JarError::InvalidRequest(_))
        ));
        assert!(matches!(
            split_request(Some("a"), None, None, support, false),
            Err(JarError::InvalidRequest(_))
        ));
        assert_eq!(
            split_request(None, Some("https://x/y"), Some(CLIENT), support, false).unwrap(),
            RequestObjectSource::ByReference("https://x/y".into())
        );
        let none = JarSupport {
            by_value: false,
            by_reference: false,
            require_signed_request_object: false,
        };
        assert_eq!(
            split_request(Some("a"), None, Some(CLIENT), none, false)
                .unwrap_err()
                .code(),
            "request_not_supported"
        );
        assert_eq!(
            split_request(None, Some("u"), Some(CLIENT), none, false)
                .unwrap_err()
                .code(),
            "request_uri_not_supported"
        );
    }

    // req: rfc9101-10.5-b, rfc9101-10.5-d, rfc9101-10.5-a
    #[test]
    fn signed_request_objects_can_be_required() {
        let plain = |support, client| split_request(None, None, Some(CLIENT), support, client);
        assert_eq!(
            plain(JarSupport::default(), false).unwrap(),
            RequestObjectSource::None
        );
        assert!(plain(JarSupport::default(), true).is_err());
        let strict = JarSupport {
            require_signed_request_object: true,
            ..JarSupport::default()
        };
        assert!(plain(strict, false).is_err());
    }

    #[test]
    fn request_object_required_picks_one_parameter() {
        let support = JarSupport::default();
        let request_only = split_request_with(
            None,
            Some("https://app.example.test/jar"),
            Some(CLIENT),
            support,
            true,
            RequestObjectRequired::Request,
        )
        .unwrap_err();
        assert_eq!(request_only.code(), "invalid_request");
        assert_eq!(
            request_only.description(),
            "Client is required to use 'request' parameter."
        );
        let uri_only = split_request_with(
            Some("not-a-jwt"),
            None,
            Some(CLIENT),
            support,
            true,
            RequestObjectRequired::RequestUri,
        )
        .unwrap_err();
        assert_eq!(
            uri_only.description(),
            "Client is required to use 'request_uri' parameter."
        );
        assert!(split_request_with(
            Some("object"),
            None,
            Some(CLIENT),
            support,
            true,
            RequestObjectRequired::Either,
        )
        .is_ok());
    }

    // req: rfc9101-5-e, rfc9101-6.3-b
    #[test]
    fn only_the_request_objects_parameters_are_returned() {
        // The query may say otherwise; the caller only ever reads these.
        let (key, set) = key();
        let params = verify(&key, &set, &object()).unwrap();
        assert_eq!(params.get("state").as_deref(), Some("s1"));
        assert_eq!(params.get("nonce"), None);
    }
}
