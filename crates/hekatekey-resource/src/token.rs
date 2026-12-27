//! Verifying a JWT access token (RFC 9068) offline against the issuer's
//! JWKS, and the [`AccessToken`] a resource authorizes on — whether it came
//! from a JWT or from introspection.
//!
//! [`verify_jwt`] checks, in order: size and shape; `typ` is `at+jwt`
//! (RFC 9068 §4: a JWT of any other type — an ID token, a DPoP proof — is
//! never accepted as an access token); `alg` is on the allowlist; the key
//! (by `kid`) is in the JWKS and matches the `alg`; the signature; then
//! `iss` exactly the configured issuer, `aud` containing this resource's
//! identifier (RFC 8707 audience restriction — a token for another resource
//! is refused, RFC 9700 §2.3), `exp` and `nbf`/`iat` with a small leeway,
//! and the presence of `sub`, `client_id`, `iat` and `jti`.

use serde_json::{Map, Value};

use crate::jose::{CompactJws, JwkSet, JwsAlgorithm, JwsError, VerificationKeys};

/// RFC 9068 §2.1.
pub const ACCESS_TOKEN_TYP: &str = "at+jwt";

/// What a resource expects of a token.
#[derive(Clone, Debug)]
pub struct TokenValidation {
    /// The authorization server's issuer identifier, exactly.
    pub issuer: String,
    /// This resource's identifier: the `aud` a token for it carries.
    pub audience: String,
    /// Accepted `alg` values. Default: every algorithm a Hekatekey server can
    /// sign access tokens with, `ML-DSA-65` (its default), `ML-DSA-87`,
    /// `ES256`, `PS256` and `RS256`. Each JWK names its one `alg`, so a
    /// longer list never lets one key verify under another algorithm.
    pub algorithms: Vec<JwsAlgorithm>,
    /// Clock skew tolerated on `exp`/`nbf`/`iat`.
    pub leeway_seconds: i64,
}

impl TokenValidation {
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        TokenValidation {
            issuer: issuer.into(),
            audience: audience.into(),
            algorithms: vec![
                JwsAlgorithm::MlDsa65,
                JwsAlgorithm::MlDsa87,
                JwsAlgorithm::Es256,
                JwsAlgorithm::Ps256,
                JwsAlgorithm::Rs256,
            ],
            leeway_seconds: 30,
        }
    }
}

/// Why a token was refused. A resource answers `invalid_token` for all of
/// them; [`Self::UnknownKey`] also tells the caller to refetch the JWKS once.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("malformed token")]
    Malformed,
    #[error("algorithm not allowed")]
    AlgorithmNotAllowed,
    #[error("not an access token (typ)")]
    WrongType,
    #[error("no published key for this token")]
    UnknownKey,
    #[error("bad signature")]
    BadSignature,
    #[error("wrong issuer")]
    WrongIssuer,
    #[error("not issued for this resource")]
    WrongAudience,
    #[error("expired")]
    Expired,
    #[error("not yet valid")]
    NotYetValid,
    #[error("missing claim {0}")]
    MissingClaim(&'static str),
    #[error("inactive")]
    Inactive,
}

/// One actor of a delegation chain (RFC 8693 §4.1): who is acting, and the
/// actor before them in `act`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Actor {
    pub sub: String,
    pub iss: Option<String>,
    /// Every member of this `act` object, including `sub`/`iss`.
    pub claims: Map<String, Value>,
    pub act: Option<Box<Actor>>,
}

impl Actor {
    fn parse(value: &Value, depth: usize) -> Option<Actor> {
        if depth > 16 {
            return None;
        }
        let claims = value.as_object()?.clone();
        let sub = claims.get("sub")?.as_str()?.to_string();
        let iss = claims
            .get("iss")
            .and_then(Value::as_str)
            .map(str::to_string);
        let act = match claims.get("act") {
            None => None,
            Some(inner) => Some(Box::new(Actor::parse(inner, depth + 1)?)),
        };
        Some(Actor {
            sub,
            iss,
            claims,
            act,
        })
    }

    /// This actor and every prior one, current first.
    pub fn chain(&self) -> Vec<&Actor> {
        let mut out = vec![self];
        let mut next = self.act.as_deref();
        while let Some(actor) = next {
            out.push(actor);
            next = actor.act.as_deref();
        }
        out
    }
}

/// An access token that passed verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessToken {
    /// Every claim.
    pub claims: Map<String, Value>,
    pub iss: String,
    pub sub: String,
    pub aud: Vec<String>,
    pub exp: i64,
    pub client_id: Option<String>,
    pub jti: Option<String>,
    pub scopes: Vec<String>,
    /// `cnf.jkt`: the thumbprint of the DPoP key the token is bound to.
    pub cnf_jkt: Option<String>,
    /// `cnf.x5t#S256`: the thumbprint of the TLS client certificate the
    /// token is bound to (RFC 8705 §3.1).
    pub cnf_x5t_s256: Option<String>,
    /// `act`: who is acting on the subject's behalf, and before them.
    pub act: Option<Actor>,
}

fn string_claim(claims: &Map<String, Value>, name: &'static str) -> Option<String> {
    claims.get(name).and_then(Value::as_str).map(str::to_string)
}

pub(crate) fn int_claim(claims: &Map<String, Value>, name: &str) -> Option<i64> {
    claims.get(name).and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
    })
}

impl AccessToken {
    /// Build from a claims set (a verified JWT payload, or an active
    /// introspection response). Requires `iss`, `sub` and `exp`.
    pub fn from_claims(claims: Map<String, Value>) -> Result<AccessToken, TokenError> {
        let iss = string_claim(&claims, "iss").ok_or(TokenError::MissingClaim("iss"))?;
        let sub = string_claim(&claims, "sub").ok_or(TokenError::MissingClaim("sub"))?;
        let exp = int_claim(&claims, "exp").ok_or(TokenError::MissingClaim("exp"))?;
        let aud = match claims.get("aud") {
            Some(Value::String(one)) => vec![one.clone()],
            Some(Value::Array(many)) => many
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        let scopes = claims
            .get("scope")
            .and_then(Value::as_str)
            .map(|s| {
                s.split(' ')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let (cnf_jkt, cnf_x5t_s256) = match claims.get("cnf") {
            None | Some(Value::Null) => (None, None),
            Some(Value::Object(map)) => {
                let mut jkt = None;
                let mut x5t = None;
                for (key, value) in map {
                    match key.as_str() {
                        "jkt" => {
                            let s = value
                                .as_str()
                                .filter(|s| !s.is_empty())
                                .ok_or(TokenError::Malformed)?;
                            jkt = Some(s.to_string());
                        }
                        "x5t#S256" => {
                            let s = value
                                .as_str()
                                .filter(|s| !s.is_empty())
                                .ok_or(TokenError::Malformed)?;
                            x5t = Some(s.to_string());
                        }
                        _ => return Err(TokenError::Malformed),
                    }
                }
                (jkt, x5t)
            }
            Some(_) => return Err(TokenError::Malformed),
        };
        let act = match claims.get("act") {
            None => None,
            Some(value) => Some(Actor::parse(value, 0).ok_or(TokenError::Malformed)?),
        };
        Ok(AccessToken {
            client_id: string_claim(&claims, "client_id"),
            jti: string_claim(&claims, "jti"),
            iss,
            sub,
            aud,
            exp,
            scopes,
            cnf_jkt,
            cnf_x5t_s256,
            act,
            claims,
        })
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|held| held == scope)
    }

    /// The scopes of `required` this token lacks.
    pub fn missing_scopes<'a>(&self, required: &[&'a str]) -> Vec<&'a str> {
        required
            .iter()
            .copied()
            .filter(|scope| !self.has_scope(scope))
            .collect()
    }

    /// A string claim, e.g. hekatekey's `org_id`, `agent_id` or `kind`.
    pub fn claim_str(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Value::as_str)
    }

    /// The party acting right now: the outermost `act` — the only actor an
    /// access-control decision may consider (RFC 8693 §4.1); earlier actors
    /// are history, available through [`Actor::chain`] for audit.
    pub fn current_actor(&self) -> Option<&Actor> {
        self.act.as_ref()
    }
}

/// Verify `token` against `jwks` under `validation` at `now` (unix seconds).
pub fn verify_jwt(
    token: &str,
    jwks: &JwkSet,
    validation: &TokenValidation,
    now: i64,
) -> Result<AccessToken, TokenError> {
    let jws = CompactJws::parse(token).map_err(|_| TokenError::Malformed)?;
    let alg = jws
        .algorithm()
        .filter(|alg| !alg.is_symmetric() && validation.algorithms.contains(alg))
        .ok_or(TokenError::AlgorithmNotAllowed)?;
    match jws.header.typ.as_deref() {
        Some(typ)
            if typ.eq_ignore_ascii_case(ACCESS_TOKEN_TYP)
                || typ.eq_ignore_ascii_case("application/at+jwt") => {}
        _ => return Err(TokenError::WrongType),
    }
    match jws.verify(VerificationKeys::Public(jwks), &[alg]) {
        Ok(_) => {}
        Err(JwsError::NoMatchingKey) => return Err(TokenError::UnknownKey),
        Err(JwsError::BadSignature) => return Err(TokenError::BadSignature),
        Err(_) => return Err(TokenError::Malformed),
    }
    let claims = jws.claims().map_err(|_| TokenError::Malformed)?;
    let token = AccessToken::from_claims(claims)?;
    if token.iss != validation.issuer {
        return Err(TokenError::WrongIssuer);
    }
    if !token.aud.contains(&validation.audience) {
        return Err(TokenError::WrongAudience);
    }
    let leeway = validation.leeway_seconds.max(0);
    if token.exp <= now.saturating_sub(leeway) {
        return Err(TokenError::Expired);
    }
    let iat = int_claim(&token.claims, "iat").ok_or(TokenError::MissingClaim("iat"))?;
    if iat > now.saturating_add(leeway) {
        return Err(TokenError::NotYetValid);
    }
    if token.claims.contains_key("nbf") {
        let nbf = int_claim(&token.claims, "nbf").ok_or(TokenError::Malformed)?;
        if nbf > now.saturating_add(leeway) {
            return Err(TokenError::NotYetValid);
        }
    }
    if !token.jti.as_deref().is_some_and(|s| !s.is_empty()) {
        return Err(TokenError::MissingClaim("jti"));
    }
    if !token.client_id.as_deref().is_some_and(|s| !s.is_empty()) {
        return Err(TokenError::MissingClaim("client_id"));
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::test_keys::EcKey;
    use serde_json::json;

    const ISS: &str = "https://id.example.com";
    const AUD: &str = "https://mcp.example.com/mcp";
    const NOW: i64 = 1_700_000_000;

    fn setup() -> (EcKey, JwkSet) {
        let key = EcKey::generate();
        let mut jwk = key.public_jwk();
        jwk["kid"] = json!("k1");
        jwk["alg"] = json!("ES256");
        jwk["use"] = json!("sig");
        let set = crate::jose::parse_public_jwk_set(&json!({ "keys": [jwk] })).unwrap();
        (key, set)
    }

    fn claims() -> Value {
        json!({
            "iss": ISS, "sub": "u1", "aud": AUD, "exp": NOW + 600, "iat": NOW, "nbf": NOW,
            "jti": "j1", "client_id": "c1", "scope": "a b",
            "cnf": { "jkt": "thumb" },
            "act": { "sub": "agent-2", "act": { "sub": "agent-1" } }
        })
    }

    fn sign(key: &EcKey, claims: &Value) -> String {
        key.sign(
            &json!({ "alg": "ES256", "typ": "at+jwt", "kid": "k1" }),
            claims,
        )
    }

    fn validation() -> TokenValidation {
        TokenValidation::new(ISS, AUD)
    }

    #[test]
    fn a_valid_token_verifies_with_its_binding_and_actor_chain() {
        let (key, jwks) = setup();
        let token = verify_jwt(&sign(&key, &claims()), &jwks, &validation(), NOW).unwrap();
        assert_eq!(token.sub, "u1");
        assert!(token.has_scope("a") && token.has_scope("b") && !token.has_scope("c"));
        assert_eq!(token.missing_scopes(&["a", "c"]), vec!["c"]);
        assert_eq!(token.cnf_jkt.as_deref(), Some("thumb"));
        let actor = token.current_actor().unwrap();
        assert_eq!(actor.sub, "agent-2");
        let chain: Vec<&str> = actor.chain().iter().map(|a| a.sub.as_str()).collect();
        assert_eq!(chain, vec!["agent-2", "agent-1"]);
    }

    // req: rfc9700-2.3-c, rfc9728-7.4-b
    #[test]
    fn a_token_for_another_resource_is_refused() {
        let (key, jwks) = setup();
        let mut c = claims();
        c["aud"] = json!("https://other.example.com");
        assert_eq!(
            verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW),
            Err(TokenError::WrongAudience)
        );
        c["aud"] = json!(["https://other.example.com", AUD]);
        assert!(verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW).is_ok());
    }

    #[test]
    fn issuer_type_algorithm_and_time_are_checked() {
        let (key, jwks) = setup();
        let mut c = claims();
        c["iss"] = json!("https://evil.example.com");
        assert_eq!(
            verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW),
            Err(TokenError::WrongIssuer)
        );
        let id_token = key.sign(
            &json!({ "alg": "ES256", "typ": "JWT", "kid": "k1" }),
            &claims(),
        );
        assert_eq!(
            verify_jwt(&id_token, &jwks, &validation(), NOW),
            Err(TokenError::WrongType)
        );
        let none = format!(
            "{}.{}.",
            crate::jose::b64_encode(br#"{"alg":"none","typ":"at+jwt"}"#),
            crate::jose::b64_encode(&serde_json::to_vec(&claims()).unwrap())
        );
        assert_eq!(
            verify_jwt(&none, &jwks, &validation(), NOW),
            Err(TokenError::AlgorithmNotAllowed)
        );
        assert_eq!(
            verify_jwt(&sign(&key, &claims()), &jwks, &validation(), NOW + 700),
            Err(TokenError::Expired)
        );
        assert_eq!(
            verify_jwt(&sign(&key, &claims()), &jwks, &validation(), NOW - 100),
            Err(TokenError::NotYetValid)
        );
        let other = EcKey::generate();
        assert_eq!(
            verify_jwt(&sign(&other, &claims()), &jwks, &validation(), NOW),
            Err(TokenError::BadSignature)
        );
        let unknown = key.sign(
            &json!({ "alg": "ES256", "typ": "at+jwt", "kid": "k9" }),
            &claims(),
        );
        assert_eq!(
            verify_jwt(&unknown, &jwks, &validation(), NOW),
            Err(TokenError::UnknownKey)
        );
        let mut c = claims();
        c.as_object_mut().unwrap().remove("jti");
        assert_eq!(
            verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW),
            Err(TokenError::MissingClaim("jti"))
        );
    }

    #[test]
    fn required_and_time_claims_must_have_their_specified_types() {
        let (key, jwks) = setup();

        let mut c = claims();
        c["jti"] = json!(null);
        assert_eq!(
            verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW),
            Err(TokenError::MissingClaim("jti"))
        );

        let mut c = claims();
        c["jti"] = json!("");
        assert_eq!(
            verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW),
            Err(TokenError::MissingClaim("jti"))
        );

        let mut c = claims();
        c["client_id"] = json!(42);
        assert_eq!(
            verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW),
            Err(TokenError::MissingClaim("client_id"))
        );

        let mut c = claims();
        c["iat"] = json!("not-a-number");
        assert_eq!(
            verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW),
            Err(TokenError::MissingClaim("iat"))
        );

        let mut c = claims();
        c["nbf"] = json!("9999999999");
        assert_eq!(
            verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW),
            Err(TokenError::Malformed)
        );
    }

    #[test]
    fn cnf_claim_accepts_only_known_non_empty_confirmation_methods() {
        let (key, jwks) = setup();
        for bad in [
            json!("not-an-object"),
            json!(42),
            json!({ "jkt": "" }),
            json!({ "jkt": 123 }),
            json!({ "x5t#S256": "" }),
            json!({ "x5t#S256": false }),
            json!({ "jwk": { "kty": "EC" } }),
            json!({ "kid": "k1" }),
        ] {
            let mut c = claims();
            c["cnf"] = bad.clone();
            assert_eq!(
                verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW),
                Err(TokenError::Malformed),
                "bad cnf: {bad}"
            );
        }

        let mut c = claims();
        c["cnf"] = json!({ "jkt": "thumb", "x5t#S256": "cert" });
        let parsed = verify_jwt(&sign(&key, &c), &jwks, &validation(), NOW).unwrap();
        assert_eq!(parsed.cnf_jkt.as_deref(), Some("thumb"));
        assert_eq!(parsed.cnf_x5t_s256.as_deref(), Some("cert"));
    }
}
