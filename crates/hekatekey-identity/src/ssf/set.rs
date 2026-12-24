//! Security Event Tokens (RFC 8417) as SSF 1.0 §4 profiles them.
//!
//! [`SetClaims`] builds the payload: `iss`, `iat`, `jti`, `aud`, `txn`,
//! `sub_id` and an `events` object with exactly one event — never `sub`
//! (SSF §4.1.2) and never `exp` (SSF §4.1.7, RFC 8417 §4.1: a SET must not
//! be mistakable for an ID token). [`sign_set`] signs it as a compact JWS
//! with `typ: secevent+jwt` (RFC 8417 §2.3), which also keeps it from
//! being accepted as an access token (`at+jwt`) or an ID token by any
//! verifier that checks `typ`. [`verify_set`] is the receiver side, used
//! by the tests and by anyone embedding this crate as a receiver.

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::jose::{CompactJws, JwkSet, JwsAlgorithm, JwsSigningKey, VerificationKeys};

/// The JOSE `typ` of every SET (RFC 8417 §2.3, SSF 1.0 §4.1.1).
pub const SET_TYP: &str = "secevent+jwt";

/// The media type a SET travels as (RFC 8417 §7.2, RFC 8935 §2).
pub const SET_MEDIA_TYPE: &str = "application/secevent+jwt";

/// No legitimate SET is anywhere near this long.
pub const MAX_SET_BYTES: usize = 64 * 1024;

/// A SET's payload before signing.
#[derive(Clone, Debug, PartialEq)]
pub struct SetClaims {
    pub iss: String,
    /// One receiver; SSF §4.1.8 — a SET goes to one stream's audience.
    pub aud: String,
    pub jti: String,
    pub iat: DateTime<Utc>,
    /// The underlying event (SSF §4.1.9); shared by every SET about it.
    pub txn: Option<String>,
    pub sub_id: Value,
    pub event_type: String,
    pub event: Map<String, Value>,
}

impl SetClaims {
    /// A fresh `jti` (a random UUID: unique across every stream, never
    /// reused) issued now.
    pub fn new(
        iss: &str,
        aud: &str,
        sub_id: Value,
        event_type: &str,
        event: Map<String, Value>,
    ) -> Self {
        SetClaims {
            iss: iss.to_string(),
            aud: aud.to_string(),
            jti: new_jti(),
            iat: Utc::now(),
            txn: None,
            sub_id,
            event_type: event_type.to_string(),
            event,
        }
    }

    pub fn with_txn(mut self, txn: impl Into<String>) -> Self {
        self.txn = Some(txn.into());
        self
    }

    /// The JSON payload. An event without members is `{}` (RFC 8417 §2).
    pub fn to_value(&self) -> Value {
        let mut events = Map::new();
        events.insert(self.event_type.clone(), Value::Object(self.event.clone()));
        let mut claims = Map::new();
        claims.insert("iss".into(), self.iss.clone().into());
        claims.insert("aud".into(), self.aud.clone().into());
        claims.insert("jti".into(), self.jti.clone().into());
        claims.insert("iat".into(), self.iat.timestamp().into());
        if let Some(txn) = &self.txn {
            claims.insert("txn".into(), txn.clone().into());
        }
        claims.insert("sub_id".into(), self.sub_id.clone());
        claims.insert("events".into(), Value::Object(events));
        Value::Object(claims)
    }
}

/// A `jti` unique within every feed of this transmitter.
pub fn new_jti() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Sign `claims` (the output of [`SetClaims::to_value`]) with `key`, naming
/// it `kid`.
pub fn sign_set(key: &JwsSigningKey, kid: &str, claims: &Value) -> Result<String, Error> {
    key.sign(&json!({ "typ": SET_TYP, "kid": kid }), claims)
}

/// Why a SET was refused by [`verify_set`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SetError {
    #[error("not a signed JWT: {0}")]
    Jws(String),
    #[error("typ is not secevent+jwt")]
    WrongType,
    #[error("the SET carries a `{0}` claim, which SSF forbids")]
    ForbiddenClaim(&'static str),
    #[error("the SET lacks `{0}`")]
    MissingClaim(&'static str),
    #[error("`iss` is not the expected issuer")]
    WrongIssuer,
    #[error("`events` must hold exactly one event object")]
    BadEvents,
}

/// Verify a SET as an SSF receiver would: signature against `keys` with
/// one of `algorithms`, `typ`, the required claims, no `sub`/`exp`, `iss`
/// equal to `issuer`, and one event whose payload is an object. Returns the
/// claims.
pub fn verify_set(
    raw: &str,
    keys: &JwkSet,
    algorithms: &[JwsAlgorithm],
    issuer: &str,
) -> Result<Map<String, Value>, SetError> {
    if raw.len() > MAX_SET_BYTES {
        return Err(SetError::Jws("too large".into()));
    }
    let jws = CompactJws::parse(raw).map_err(|e| SetError::Jws(e.to_string()))?;
    let typ = jws.header.typ.as_deref().unwrap_or_default();
    if !typ.eq_ignore_ascii_case(SET_TYP) && !typ.eq_ignore_ascii_case(SET_MEDIA_TYPE) {
        return Err(SetError::WrongType);
    }
    jws.verify(VerificationKeys::Public(keys), algorithms)
        .map_err(|e| SetError::Jws(e.to_string()))?;
    let claims = jws.claims().map_err(|e| SetError::Jws(e.to_string()))?;
    for forbidden in ["sub", "exp"] {
        if claims.contains_key(forbidden) {
            return Err(SetError::ForbiddenClaim(if forbidden == "sub" {
                "sub"
            } else {
                "exp"
            }));
        }
    }
    for required in ["iss", "iat", "jti", "aud", "sub_id", "events"] {
        if !claims.contains_key(required) {
            return Err(SetError::MissingClaim(match required {
                "iss" => "iss",
                "iat" => "iat",
                "jti" => "jti",
                "aud" => "aud",
                "sub_id" => "sub_id",
                _ => "events",
            }));
        }
    }
    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err(SetError::WrongIssuer);
    }
    match claims.get("events") {
        Some(Value::Object(events))
            if events.len() == 1 && events.values().all(Value::is_object) => {}
        _ => return Err(SetError::BadEvents),
    }
    Ok(claims)
}

/// The one event of verified SET claims: its type URI and payload.
pub fn single_event(claims: &Map<String, Value>) -> Option<(&str, &Map<String, Value>)> {
    let events = claims.get("events")?.as_object()?;
    let (event_type, payload) = events.iter().next()?;
    Some((event_type.as_str(), payload.as_object()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::parse_public_jwk_set;
    use crate::security_event::CAEP_SESSION_REVOKED;
    use crate::ssf::{SSF_STREAM_UPDATED, SSF_VERIFICATION};

    const ISS: &str = "https://id.example.com";

    fn rsa_key() -> (JwsSigningKey, JwkSet) {
        let key =
            JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &crate::jose::test_rsa_pkcs8())
                .unwrap();
        let jwks =
            parse_public_jwk_set(&json!({ "keys": [key.public_jwk("k1").unwrap()] })).unwrap();
        (key, jwks)
    }

    fn claims(event_type: &str, event: Map<String, Value>) -> SetClaims {
        SetClaims::new(
            ISS,
            "receiver-1",
            json!({"format": "opaque", "id": "s1"}),
            event_type,
            event,
        )
        .with_txn("t-1")
    }

    fn decode_part(raw: &str, index: usize) -> Value {
        use base64::Engine;
        let part = raw.split('.').nth(index).unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(part)
                .unwrap(),
        )
        .unwrap()
    }

    // req: rfc8417-2.2-a, rfc8417-2.2-b, rfc8417-2.2-c, rfc8417-2.2-e, rfc8417-2.2-k
    // req: rfc8417-2-b, rfc8417-2-a, ssf-4.1.9-a, ssf-4.1.8-a
    #[test]
    fn a_set_carries_the_registered_envelope_claims() {
        let value = claims(CAEP_SESSION_REVOKED, Map::new()).to_value();
        let object = value.as_object().unwrap();
        assert_eq!(object["iss"], ISS);
        assert!(object["iat"].is_i64());
        assert_eq!(object["jti"].as_str().unwrap().len(), 32);
        assert_eq!(object["aud"], "receiver-1");
        assert_eq!(object["txn"], "t-1");
        assert!(object["events"].as_object().is_some_and(|e| !e.is_empty()));
        // Only registered JWT claims, plus SSF's sub_id and RFC 8417's events.
        for key in object.keys() {
            assert!(
                ["iss", "aud", "jti", "iat", "txn", "sub_id", "events"].contains(&key.as_str()),
                "{key}"
            );
        }
    }

    // req: rfc8417-2.2-f, ssf-4.1.2-a, ssf-4.1.7-a, rfc8417-2.2-g, rfc8417-4.1-a
    // req: ssf-3.1.2-a, ssf-3.1.2-b, ssf-3.1.1-a
    #[test]
    fn a_set_never_carries_sub_or_exp_and_names_its_subject_in_sub_id() {
        let (key, jwks) = rsa_key();
        let mut event = Map::new();
        event.insert("state".into(), "abc".into());
        for event_type in [CAEP_SESSION_REVOKED, SSF_VERIFICATION, SSF_STREAM_UPDATED] {
            let raw = sign_set(&key, "k1", &claims(event_type, event.clone()).to_value()).unwrap();
            let payload = decode_part(&raw, 1);
            assert!(payload.get("sub").is_none());
            assert!(payload.get("exp").is_none());
            assert!(payload["sub_id"].is_object());
            assert!(payload["events"][event_type].get("subject").is_none());
            verify_set(&raw, &jwks, &[JwsAlgorithm::Rs256], ISS).unwrap();
        }
    }

    // req: rfc8417-2.3-a, rfc8417-2.3-b, ssf-4.1.1-a, rfc8417-5.1-e, rfc8417-2.4-b
    #[test]
    fn sets_are_signed_and_explicitly_typed() {
        let (key, jwks) = rsa_key();
        let raw = sign_set(
            &key,
            "k1",
            &claims(CAEP_SESSION_REVOKED, Map::new()).to_value(),
        )
        .unwrap();
        let header = decode_part(&raw, 0);
        assert_eq!(header["typ"], "secevent+jwt");
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["kid"], "k1");
        let verified = verify_set(&raw, &jwks, &[JwsAlgorithm::Rs256], ISS).unwrap();
        assert_eq!(verified["aud"], "receiver-1");
        // A tampered payload does not verify.
        let mut parts: Vec<&str> = raw.split('.').collect();
        let forged = {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(br#"{"iss":"https://id.example.com"}"#)
        };
        parts[1] = &forged;
        assert!(verify_set(&parts.join("."), &jwks, &[JwsAlgorithm::Rs256], ISS).is_err());
        // Nor does a JWT typed as something else.
        let access = key
            .sign(
                &json!({ "typ": "at+jwt", "kid": "k1" }),
                &claims(CAEP_SESSION_REVOKED, Map::new()).to_value(),
            )
            .unwrap();
        assert_eq!(
            verify_set(&access, &jwks, &[JwsAlgorithm::Rs256], ISS),
            Err(SetError::WrongType)
        );
    }

    // req: rfc8417-1.2-a, rfc8417-1.2-b, rfc8417-2-c, rfc8417-2.2-h, rfc8417-2.2-i, ssf-4.2.1-a
    #[test]
    fn events_hold_one_uri_keyed_object_and_empty_events_are_empty_objects() {
        let value = claims(CAEP_SESSION_REVOKED, Map::new()).to_value();
        let events = value["events"].as_object().unwrap();
        assert_eq!(events.len(), 1);
        let (uri, payload) = events.iter().next().unwrap();
        assert!(url::Url::parse(uri).is_ok_and(|u| u.scheme() == "https"));
        assert_eq!(payload, &json!({}));
        let (key, jwks) = rsa_key();
        let raw = sign_set(&key, "k1", &value).unwrap();
        let verified = verify_set(&raw, &jwks, &[JwsAlgorithm::Rs256], ISS).unwrap();
        assert_eq!(
            single_event(&verified).map(|(t, _)| t),
            Some(CAEP_SESSION_REVOKED)
        );
    }

    // req: rfc8417-2.2-d
    #[test]
    fn jtis_are_never_reused() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            assert!(seen.insert(claims(CAEP_SESSION_REVOKED, Map::new()).jti));
        }
    }

    #[test]
    fn a_set_for_another_issuer_or_with_forbidden_claims_is_refused() {
        let (key, jwks) = rsa_key();
        let raw = sign_set(
            &key,
            "k1",
            &claims(CAEP_SESSION_REVOKED, Map::new()).to_value(),
        )
        .unwrap();
        assert_eq!(
            verify_set(&raw, &jwks, &[JwsAlgorithm::Rs256], "https://other"),
            Err(SetError::WrongIssuer)
        );
        let mut with_exp = claims(CAEP_SESSION_REVOKED, Map::new()).to_value();
        with_exp["exp"] = json!(1);
        let raw = sign_set(&key, "k1", &with_exp).unwrap();
        assert_eq!(
            verify_set(&raw, &jwks, &[JwsAlgorithm::Rs256], ISS),
            Err(SetError::ForbiddenClaim("exp"))
        );
    }
}
