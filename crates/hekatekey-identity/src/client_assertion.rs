//! JWTs presented to the token endpoint (RFC 7523): as client
//! authentication (`client_assertion`, §2.2, the `private_key_jwt` and
//! `client_secret_jwt` methods of OpenID Connect Core §9) and as an
//! authorization grant (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
//! §2.1), including the Identity Assertion JWT Authorization Grant profile
//! (ID-JAG, `typ: oauth-id-jag+jwt`) built on it.
//!
//! Both follow RFC 7523 §3, in this order: exactly one JWT; a signature
//! from an allowed algorithm and a key the caller trusts (see
//! [`crate::jose`]); `iss`; `sub`; `aud`; `exp`/`nbf`/`iat`; `jti`. Every
//! string comparison is exact (RFC 3986 §6.2.1 simple string comparison).
//!
//! # The audience
//!
//! RFC 7523 §3 lets the authorization server be identified by its issuer
//! or its token endpoint URL. The update in progress (draft-ietf-oauth-
//! rfc7523bis) narrows client assertions to the issuer alone, as a single
//! string, after audience-injection attacks where an assertion addressed to
//! one endpoint of a server was replayed against another. This server
//! accepts the issuer identifier and the token endpoint URL — the two forms
//! deployed clients and the OpenID conformance suite send — as the string
//! or inside an array. The pushed authorization request and backchannel
//! authentication endpoints accept their own URL as well (RFC 9126 §2, CIBA
//! Core §7.1), which no other endpoint does; the caller passes exactly
//! those in [`AssertionRules::audiences`].
//!
//! # Replay
//!
//! A client assertion must carry a `jti` (OpenID Connect Core §9); the
//! caller records `(client_id, jti)` until `exp` and refuses a second use.
//! `exp` may be at most [`AssertionRules::time`]'s `max_lifetime_seconds`
//! ahead, which bounds how long that record is kept.

use serde_json::{Map, Value};

use crate::jose::{
    audiences, check_times, string_claim, ClaimError, CompactJws, JwsAlgorithm, JwsError,
    TimeRules, VerificationKeys,
};

/// `client_assertion_type` for a JWT client assertion.
pub const CLIENT_ASSERTION_TYPE_JWT: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The JWT header `typ` of an Identity Assertion JWT Authorization Grant.
pub const ID_JAG_TYP: &str = "oauth-id-jag+jwt";

/// The value advertised in `authorization_grant_profiles_supported`.
pub const ID_JAG_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:id-jag";

/// Why an assertion was refused. Safe to return as an error description.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AssertionError {
    #[error("the assertion must be exactly one JWT")]
    NotOneJwt,
    #[error(transparent)]
    Jws(#[from] JwsError),
    #[error(transparent)]
    Claim(#[from] ClaimError),
    #[error("iss and sub must both be the client_id")]
    NotTheClient,
    #[error("the aud claim does not identify this authorization server")]
    WrongAudience,
    #[error("the jti claim is required")]
    MissingJti,
    #[error("the assertion was already used")]
    Replayed,
    #[error("the assertion's typ is not accepted here")]
    WrongType,
    #[error("the assertion was issued to another client")]
    WrongClient,
    #[error("the assertion's issuer is not trusted")]
    UntrustedIssuer,
}

/// Parse `raw` as exactly one compact JWS (RFC 7523 §2.1, §2.2: the
/// parameter MUST contain a single JWT).
pub fn single_jwt(raw: &str) -> Result<CompactJws, AssertionError> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c == ',' || c == ';')
        || raw.split('.').count() != 3
    {
        return Err(AssertionError::NotOneJwt);
    }
    Ok(CompactJws::parse(raw)?)
}

/// What an assertion is checked against.
#[derive(Debug, Clone)]
pub struct AssertionRules {
    /// Values of `aud` that identify this server (exact strings).
    pub audiences: Vec<String>,
    /// Algorithms accepted — the client's registered
    /// `token_endpoint_auth_signing_alg` alone when it registered one.
    pub allowed_algs: Vec<JwsAlgorithm>,
    pub time: TimeRules,
    pub require_jti: bool,
    /// `aud` must be a single string, not an array (FAPI 2.0 Security
    /// Profile §5.3.2.1: the issuer identifier "as a string").
    pub audience_as_string: bool,
}

fn check_audience(
    claims: &Map<String, Value>,
    accepted: &[String],
    as_string: bool,
) -> Result<(), AssertionError> {
    if as_string && !claims.get("aud").is_some_and(Value::is_string) {
        return Err(AssertionError::WrongAudience);
    }
    let presented = audiences(claims)?;
    if presented
        .iter()
        .any(|aud| accepted.iter().any(|mine| mine == aud))
    {
        Ok(())
    } else {
        Err(AssertionError::WrongAudience)
    }
}

fn jti(claims: &Map<String, Value>, required: bool) -> Result<Option<String>, AssertionError> {
    match string_claim(claims, "jti") {
        Ok(jti) => Ok(Some(jti.to_string())),
        Err(ClaimError::Missing(_)) if !required => Ok(None),
        Err(ClaimError::Missing(_)) => Err(AssertionError::MissingJti),
        Err(e) => Err(e.into()),
    }
}

/// A string claim that may be absent or null. An empty one is said to be
/// empty, and any other type is malformed, not absent.
fn optional_string(
    claims: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<String>, ClaimError> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(said)) => Ok(Some(said.clone())),
        Some(_) => Err(ClaimError::Malformed(name)),
    }
}

/// The client a client assertion claims to be (`sub`, when `iss` equals
/// it), read WITHOUT verification — only to find which client's keys to
/// verify with when the request carries no `client_id`.
pub fn claimed_client_id(jws: &CompactJws) -> Option<String> {
    let claims = jws.unverified_claims().ok()?;
    let sub = claims.get("sub")?.as_str()?;
    (claims.get("iss")?.as_str()? == sub).then(|| sub.to_string())
}

/// A client assertion that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClientAssertion {
    pub jti: Option<String>,
    pub exp: i64,
    pub alg: JwsAlgorithm,
}

/// RFC 7523 §3 for client authentication: signature, `iss` = `sub` =
/// `client_id`, `aud`, times and `jti`.
pub fn verify_client_assertion(
    jws: &CompactJws,
    client_id: &str,
    keys: VerificationKeys<'_>,
    rules: &AssertionRules,
) -> Result<VerifiedClientAssertion, AssertionError> {
    match jws.header.typ.as_deref() {
        None => {}
        Some(typ)
            if typ.eq_ignore_ascii_case("JWT")
                || typ.eq_ignore_ascii_case("client-authentication+jwt") => {}
        Some(_) => return Err(AssertionError::WrongType),
    }
    let alg = jws.verify(keys, &rules.allowed_algs)?;
    let claims = jws.claims()?;
    let iss = string_claim(&claims, "iss")?;
    let sub = string_claim(&claims, "sub")?;
    if iss != client_id || sub != client_id {
        return Err(AssertionError::NotTheClient);
    }
    check_audience(&claims, &rules.audiences, rules.audience_as_string)?;
    let exp = check_times(&claims, &rules.time)?.ok_or(ClaimError::Missing("exp"))?;
    Ok(VerifiedClientAssertion {
        jti: jti(&claims, rules.require_jti)?,
        exp,
        alg,
    })
}

/// The unverified `iss` of an authorization grant, to find the trusted
/// issuer whose keys verify it.
pub fn grant_issuer(jws: &CompactJws) -> Option<String> {
    jws.unverified_claims()
        .ok()?
        .get("iss")?
        .as_str()
        .map(str::to_string)
}

/// An authorization grant that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGrant {
    pub issuer: String,
    pub subject: String,
    pub jti: Option<String>,
    pub exp: i64,
    /// `email`, when present.
    pub email: Option<String>,
    /// `email_verified` is `true`.
    pub email_verified: bool,
    /// `scope`, when present: an empty one is no scope at all.
    pub scope: Option<String>,
    /// Whether this is an ID-JAG (`typ: oauth-id-jag+jwt`).
    pub id_jag: bool,
    /// An ID-JAG's `client_id`.
    pub client_id: Option<String>,
    pub claims: Map<String, Value>,
}

/// RFC 7523 §3 for an authorization grant from a trusted `issuer` (whose
/// keys are `keys`): signature, `iss` (exactly `issuer`), `sub`, `aud`,
/// times, `jti`. An ID-JAG (header `typ: oauth-id-jag+jwt`) must also name
/// the client presenting it in `client_id`
/// (draft-ietf-oauth-identity-assertion-authz-grant): pass it as
/// `presenting_client`. Other `typ` values than `JWT`/absent/ID-JAG are
/// refused, so an ID token or access token from the same issuer cannot be
/// replayed as a grant.
pub fn verify_authorization_grant(
    jws: &CompactJws,
    issuer: &str,
    keys: VerificationKeys<'_>,
    rules: &AssertionRules,
    presenting_client: Option<&str>,
) -> Result<VerifiedGrant, AssertionError> {
    let id_jag = match jws.header.typ.as_deref() {
        None => false,
        Some(typ) if typ.eq_ignore_ascii_case("JWT") => false,
        Some(typ) if typ.eq_ignore_ascii_case(ID_JAG_TYP) => true,
        Some(_) => return Err(AssertionError::WrongType),
    };
    let _alg = jws.verify(keys, &rules.allowed_algs)?;
    let claims = jws.claims()?;
    if string_claim(&claims, "iss")? != issuer {
        return Err(AssertionError::UntrustedIssuer);
    }
    let subject = string_claim(&claims, "sub")?.to_string();
    check_audience(&claims, &rules.audiences, rules.audience_as_string)?;
    let exp = check_times(&claims, &rules.time)?.ok_or(ClaimError::Missing("exp"))?;
    let client_id = match string_claim(&claims, "client_id") {
        Ok(id) => Some(id.to_string()),
        Err(ClaimError::Missing(_)) => None,
        Err(e) => return Err(e.into()),
    };
    if id_jag && (client_id.is_none() || client_id.as_deref() != presenting_client) {
        return Err(AssertionError::WrongClient);
    }
    Ok(VerifiedGrant {
        issuer: issuer.to_string(),
        subject,
        jti: jti(&claims, rules.require_jti || id_jag)?,
        exp,
        email: optional_string(&claims, "email")?,
        email_verified: claims.get("email_verified") == Some(&Value::Bool(true)),
        scope: optional_string(&claims, "scope")?,
        id_jag,
        client_id,
        claims,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::{parse_public_jwk_set, JwkSet, JwsSigningKey};
    use chrono::Utc;
    use serde_json::json;

    const CLIENT: &str = "wsc_AAAAAAAAAAAAAAAAAAAAAA";
    const ISSUER: &str = "https://id.example.test";
    const TOKEN_ENDPOINT: &str = "https://id.example.test/oauth/token";

    fn rules() -> AssertionRules {
        AssertionRules {
            audiences: vec![ISSUER.into(), TOKEN_ENDPOINT.into()],
            allowed_algs: JwsAlgorithm::ALL.to_vec(),
            time: TimeRules {
                now: Utc::now(),
                leeway_seconds: 30,
                require_exp: true,
                max_lifetime_seconds: Some(3600),
            },
            require_jti: true,
            audience_as_string: false,
        }
    }

    fn key() -> (JwsSigningKey, JwkSet) {
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let set = parse_public_jwk_set(&json!({"keys": [key.public_jwk("k1").unwrap()]})).unwrap();
        (key, set)
    }

    fn claims() -> Value {
        let now = Utc::now().timestamp();
        json!({"iss": CLIENT, "sub": CLIENT, "aud": TOKEN_ENDPOINT,
               "exp": now + 60, "iat": now, "jti": "j-1"})
    }

    fn check(
        key: &JwsSigningKey,
        set: &JwkSet,
        claims: &Value,
    ) -> Result<VerifiedClientAssertion, AssertionError> {
        let token = key.sign(&json!({"kid": "k1"}), claims).unwrap();
        verify_client_assertion(
            &single_jwt(&token)?,
            CLIENT,
            VerificationKeys::Public(set),
            &rules(),
        )
    }

    // req: rfc7523-2.2-b, rfc7523-3-a, rfc7523-3-g
    #[test]
    fn a_valid_private_key_jwt_assertion_verifies() {
        let (key, set) = key();
        let verified = check(&key, &set, &claims()).unwrap();
        assert_eq!(verified.jti.as_deref(), Some("j-1"));
        assert_eq!(verified.alg, JwsAlgorithm::Es256);
        // The issuer identifier, as a string or in an array, also works.
        let mut by_issuer = claims();
        by_issuer["aud"] = json!(ISSUER);
        assert!(check(&key, &set, &by_issuer).is_ok());
        by_issuer["aud"] = json!(["https://other.example", ISSUER]);
        assert!(check(&key, &set, &by_issuer).is_ok());
    }

    // req: rfc7523-2.2-a, rfc7523-2.1-a
    #[test]
    fn more_than_one_jwt_is_refused() {
        let (key, _) = key();
        let token = key.sign(&json!({}), &claims()).unwrap();
        for bad in [
            format!("{token} {token}"),
            format!("{token},{token}"),
            format!("{token}.{token}"),
            String::new(),
            "abc".to_string(),
        ] {
            assert!(single_jwt(&bad).is_err(), "{bad}");
        }
        assert!(single_jwt(&token).is_ok());
    }

    // req: rfc7523-3-b, rfc7523-3-d, rfc7523-3-e, rfc7523-3-c
    #[test]
    fn iss_and_sub_must_be_present_and_exactly_the_client() {
        let (key, set) = key();
        for (claim, value) in [
            ("iss", Value::Null),
            ("sub", Value::Null),
            ("iss", json!("wsc_other")),
            ("sub", json!("wsc_other")),
            ("iss", json!(CLIENT.to_lowercase())),
            ("sub", json!(format!("{CLIENT} "))),
        ] {
            let mut c = claims();
            if value.is_null() {
                c.as_object_mut().unwrap().remove(claim);
            } else {
                c[claim] = value;
            }
            assert!(check(&key, &set, &c).is_err(), "{claim}");
        }
    }

    // req: rfc7523-3-f, rfc7523-3-h, rfc7523-3-i
    #[test]
    fn the_audience_must_name_this_server_exactly() {
        let (key, set) = key();
        for aud in [
            Value::Null,
            json!("https://other.example"),
            json!("https://id.example.test/"),
            json!("https://ID.example.test"),
            json!("https://id.example.test/oauth/par"),
            json!([]),
            json!(["https://other.example"]),
        ] {
            let mut c = claims();
            if aud.is_null() {
                c.as_object_mut().unwrap().remove("aud");
            } else {
                c["aud"] = aud.clone();
            }
            assert!(check(&key, &set, &c).is_err(), "{aud}");
        }
    }

    // req: rfc7523-3-j, rfc7523-3-k, rfc7523-3-l, rfc7523-3-p
    #[test]
    fn expiry_and_not_before_are_enforced() {
        let (key, set) = key();
        let now = Utc::now().timestamp();
        let mut c = claims();
        c.as_object_mut().unwrap().remove("exp");
        assert!(matches!(
            check(&key, &set, &c),
            Err(AssertionError::Claim(ClaimError::Missing("exp")))
        ));
        let mut c = claims();
        c["exp"] = json!(now - 120);
        assert!(matches!(
            check(&key, &set, &c),
            Err(AssertionError::Claim(ClaimError::Expired))
        ));
        let mut c = claims();
        c["nbf"] = json!(now + 120);
        assert!(matches!(
            check(&key, &set, &c),
            Err(AssertionError::Claim(ClaimError::NotYetValid))
        ));
        let mut c = claims();
        c["exp"] = json!("tomorrow");
        assert!(check(&key, &set, &c).is_err());
        let mut c = claims();
        c["exp"] = json!(now + 86_400);
        assert!(matches!(
            check(&key, &set, &c),
            Err(AssertionError::Claim(ClaimError::LifetimeTooLong))
        ));
    }

    #[test]
    fn a_client_assertion_needs_a_jti() {
        let (key, set) = key();
        let mut c = claims();
        c.as_object_mut().unwrap().remove("jti");
        assert_eq!(check(&key, &set, &c), Err(AssertionError::MissingJti));
    }

    // req: rfc7523-3-n, rfc7523-3-o, oidc-registration-2-ad
    #[test]
    fn unsigned_forged_or_unregistered_algorithm_assertions_are_refused() {
        let (key, set) = key();
        let (other, _) = self::key();
        let forged = other.sign(&json!({"kid": "k1"}), &claims()).unwrap();
        assert!(matches!(
            verify_client_assertion(
                &single_jwt(&forged).unwrap(),
                CLIENT,
                VerificationKeys::Public(&set),
                &rules()
            ),
            Err(AssertionError::Jws(JwsError::BadSignature))
        ));
        let token = key.sign(&json!({"kid": "k1"}), &claims()).unwrap();
        let rs_only = AssertionRules {
            allowed_algs: vec![JwsAlgorithm::Rs256],
            ..rules()
        };
        assert!(matches!(
            verify_client_assertion(
                &single_jwt(&token).unwrap(),
                CLIENT,
                VerificationKeys::Public(&set),
                &rs_only
            ),
            Err(AssertionError::Jws(JwsError::AlgorithmNotAllowed(_)))
        ));
    }

    #[test]
    fn client_secret_jwt_verifies_with_the_shared_secret() {
        let secret = b"a client secret of at least 32 bytes!";
        let key = JwsSigningKey::hmac(JwsAlgorithm::Hs256, secret);
        let token = key.sign(&json!({}), &claims()).unwrap();
        let jws = single_jwt(&token).unwrap();
        assert!(
            verify_client_assertion(&jws, CLIENT, VerificationKeys::Secret(secret), &rules())
                .is_ok()
        );
        assert!(
            verify_client_assertion(&jws, CLIENT, VerificationKeys::Secret(b"nope"), &rules())
                .is_err()
        );
        assert_eq!(claimed_client_id(&jws).as_deref(), Some(CLIENT));
    }

    fn grant_claims() -> Value {
        let now = Utc::now().timestamp();
        json!({"iss": "https://idp.example", "sub": "user-42", "aud": ISSUER,
               "exp": now + 60, "iat": now, "jti": "g-1",
               "email": "ada@example.com", "email_verified": true})
    }

    fn check_grant(
        header: Value,
        claims: &Value,
        presenting: Option<&str>,
    ) -> Result<VerifiedGrant, AssertionError> {
        let (key, set) = key();
        let token = key.sign(&header, claims).unwrap();
        let jws = single_jwt(&token)?;
        assert_eq!(grant_issuer(&jws).as_deref(), claims["iss"].as_str());
        verify_authorization_grant(
            &jws,
            "https://idp.example",
            VerificationKeys::Public(&set),
            &AssertionRules {
                require_jti: false,
                ..rules()
            },
            presenting,
        )
    }

    // req: rfc7523-2.1-b, rfc7523-3-a
    #[test]
    fn an_authorization_grant_from_a_trusted_issuer_verifies() {
        let grant = check_grant(json!({"kid": "k1", "typ": "JWT"}), &grant_claims(), None).unwrap();
        assert_eq!(grant.subject, "user-42");
        assert_eq!(grant.email.as_deref(), Some("ada@example.com"));
        assert!(grant.email_verified);
        assert!(!grant.id_jag);
        let mut unverified = grant_claims();
        unverified["email_verified"] = json!("true");
        assert!(
            !check_grant(json!({}), &unverified, None)
                .unwrap()
                .email_verified
        );
    }

    #[test]
    fn an_optional_claim_of_a_grant_is_a_string_or_absent() {
        let with = |name: &str, value: Value| {
            let mut c = grant_claims();
            c[name] = value;
            check_grant(json!({}), &c, None)
        };
        for (value, scope) in [
            (Value::Null, None),
            (json!(""), Some("")),
            (json!("reports:read"), Some("reports:read")),
        ] {
            let grant = with("scope", value).unwrap();
            assert_eq!(grant.scope.as_deref(), scope);
        }
        assert_eq!(
            check_grant(json!({}), &grant_claims(), None).unwrap().scope,
            None
        );
        assert_eq!(with("email", Value::Null).unwrap().email, None);
        for name in ["scope", "email", "jti", "client_id"] {
            for value in [json!(7), json!(["reports:read"]), json!({}), json!(true)] {
                assert_eq!(
                    with(name, value.clone()).unwrap_err(),
                    AssertionError::Claim(ClaimError::Malformed(name)),
                    "{name}: {value}"
                );
            }
        }
    }

    // req: rfc7523-3-b, rfc7523-3-c, rfc7523-3-d
    #[test]
    fn a_grant_must_come_from_exactly_its_issuer_and_name_a_subject() {
        let mut c = grant_claims();
        c["iss"] = json!("https://idp.example/");
        assert_eq!(
            check_grant(json!({}), &c, None).unwrap_err(),
            AssertionError::UntrustedIssuer
        );
        let mut c = grant_claims();
        c.as_object_mut().unwrap().remove("sub");
        assert!(check_grant(json!({}), &c, None).is_err());
        let mut c = grant_claims();
        c.as_object_mut().unwrap().remove("iss");
        assert!(check_grant(json!({}), &c, None).is_err());
    }

    #[test]
    fn other_token_types_cannot_be_replayed_as_grants() {
        assert_eq!(
            check_grant(json!({"typ": "at+jwt"}), &grant_claims(), None).unwrap_err(),
            AssertionError::WrongType
        );
    }

    #[test]
    fn client_assertions_refuse_other_jwt_types() {
        let (key, set) = key();
        let c = claims();
        for allowed_header in [
            json!({ "kid": "k1" }),
            json!({ "kid": "k1", "typ": "JWT" }),
            json!({ "kid": "k1", "typ": "client-authentication+jwt" }),
        ] {
            let token = key.sign(&allowed_header, &c).unwrap();
            let jws = single_jwt(&token).unwrap();
            assert!(verify_client_assertion(
                &jws,
                CLIENT,
                VerificationKeys::Public(&set),
                &rules()
            )
            .is_ok());
        }
        for refused in ["at+jwt", "oauth-authz-req+jwt", "dpop+jwt", ID_JAG_TYP] {
            let token = key
                .sign(&json!({ "kid": "k1", "typ": refused }), &c)
                .unwrap();
            let jws = single_jwt(&token).unwrap();
            assert_eq!(
                verify_client_assertion(&jws, CLIENT, VerificationKeys::Public(&set), &rules())
                    .unwrap_err(),
                AssertionError::WrongType,
                "{refused}"
            );
        }
    }

    #[test]
    fn an_id_jag_must_be_presented_by_the_client_it_names() {
        let mut c = grant_claims();
        c["client_id"] = json!(CLIENT);
        let header = json!({"typ": ID_JAG_TYP});
        let grant = check_grant(header.clone(), &c, Some(CLIENT)).unwrap();
        assert!(grant.id_jag);
        assert_eq!(grant.client_id.as_deref(), Some(CLIENT));
        assert_eq!(
            check_grant(header.clone(), &c, Some("wsc_other")).unwrap_err(),
            AssertionError::WrongClient
        );
        assert_eq!(
            check_grant(header.clone(), &c, None).unwrap_err(),
            AssertionError::WrongClient
        );
        // An ID-JAG needs a jti even when plain grants do not.
        let mut no_jti = c.clone();
        no_jti.as_object_mut().unwrap().remove("jti");
        assert_eq!(
            check_grant(header, &no_jti, Some(CLIENT)).unwrap_err(),
            AssertionError::MissingJti
        );
    }
}
