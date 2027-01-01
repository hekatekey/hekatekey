//! Software statements (RFC 7591 §2.3, §3.1.1): a JWT, signed by a party
//! the authorization server trusts, asserting metadata about the client
//! software. When a registration carries one:
//!
//! - it must be a JWS (signed, never `alg: none`) with an `iss` claim —
//!   otherwise `invalid_software_statement`;
//! - its `iss` must be one of the deployment's trusted statement issuers,
//!   and its signature must verify with that issuer's keys — an issuer this
//!   server does not trust is `unapproved_software_statement`;
//! - `exp`/`nbf`/`iat`, when present, must hold;
//! - its metadata takes precedence over the same members in the plain JSON
//!   body ([`apply_statement`]), and the statement itself is returned
//!   unmodified in the response's `software_statement`.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use crate::jose::{
    check_times, string_claim, CompactJws, JwkSet, JwsAlgorithm, TimeRules, VerificationKeys,
};
use crate::oauth_client::RegistrationError;

/// Claims that describe the statement, not the client.
const STATEMENT_ONLY_CLAIMS: [&str; 6] = ["iss", "aud", "exp", "nbf", "iat", "jti"];

/// A party whose software statements this deployment accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedStatementIssuer {
    pub issuer: String,
    pub keys: JwkSet,
}

/// Verify `raw` against `trusted`; returns the statement's claims.
pub fn verify_statement(
    raw: &str,
    trusted: &[TrustedStatementIssuer],
    now: DateTime<Utc>,
    leeway_seconds: i64,
) -> Result<Map<String, Value>, RegistrationError> {
    verify_statement_with_pqc(raw, trusted, now, leeway_seconds, false)
}

/// Verify `raw` against `trusted`, enforcing post-quantum-only signature
/// algorithms (`ML-DSA-65`, `ML-DSA-87`) when `pqc_only` is `true`.
pub fn verify_statement_with_pqc(
    raw: &str,
    trusted: &[TrustedStatementIssuer],
    now: DateTime<Utc>,
    leeway_seconds: i64,
    pqc_only: bool,
) -> Result<Map<String, Value>, RegistrationError> {
    let jws = CompactJws::parse(raw.trim())
        .map_err(|e| RegistrationError::software_statement(format!("not a signed JWT: {e}")))?;
    if jws.algorithm().is_none() {
        return Err(RegistrationError::software_statement(
            "the software statement must be signed",
        ));
    }
    let unverified = jws.unverified_claims().map_err(|_| {
        RegistrationError::software_statement("the software statement is not a JSON object")
    })?;
    let issuer = string_claim(&unverified, "iss").map_err(|_| {
        RegistrationError::software_statement("the software statement has no iss claim")
    })?;
    let Some(trust) = trusted.iter().find(|t| t.issuer == issuer) else {
        return Err(RegistrationError::unapproved_software_statement(
            "the software statement's issuer is not trusted by this server",
        ));
    };
    let allowed: &[JwsAlgorithm] = if pqc_only {
        &JwsAlgorithm::POST_QUANTUM
    } else {
        &JwsAlgorithm::ASYMMETRIC
    };
    jws.verify(VerificationKeys::Public(&trust.keys), allowed)
        .map_err(|e| RegistrationError::software_statement(format!("signature: {e}")))?;
    let claims = jws.claims().map_err(|_| {
        RegistrationError::software_statement("the software statement is not a JSON object")
    })?;
    check_times(
        &claims,
        &TimeRules {
            now,
            leeway_seconds,
            require_exp: false,
            max_lifetime_seconds: None,
        },
    )
    .map_err(|e| RegistrationError::software_statement(e.to_string()))?;
    Ok(claims)
}

/// The registration body with the statement's metadata laid over it: a
/// member present in both takes the statement's value (RFC 7591 §2.3,
/// §3.1.1, §5). The statement itself is kept in `software_statement`.
pub fn apply_statement(
    body: &Map<String, Value>,
    raw_statement: &str,
    claims: &Map<String, Value>,
) -> Map<String, Value> {
    let mut merged = body.clone();
    for (name, value) in claims {
        if !STATEMENT_ONLY_CLAIMS.contains(&name.as_str()) {
            merged.insert(name.clone(), value.clone());
        }
    }
    merged.insert(
        "software_statement".to_string(),
        Value::String(raw_statement.to_string()),
    );
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::{parse_public_jwk_set, JwsSigningKey};
    use crate::oauth_client::RegistrationErrorCode;
    use serde_json::json;

    fn issuer() -> (JwsSigningKey, TrustedStatementIssuer) {
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let keys = parse_public_jwk_set(&json!({"keys": [key.public_jwk("ss").unwrap()]})).unwrap();
        (
            key,
            TrustedStatementIssuer {
                issuer: "https://vendor.example".into(),
                keys,
            },
        )
    }

    fn statement(key: &JwsSigningKey, claims: Value) -> String {
        key.sign(&json!({"kid": "ss"}), &claims).unwrap()
    }

    // req: rfc7591-2.3-a
    #[test]
    fn a_statement_must_be_signed_and_carry_iss() {
        let (key, trust) = issuer();
        let now = Utc::now();
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let unsigned = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(br#"{"iss":"https://vendor.example"}"#)
        );
        for bad in [
            unsigned,
            "not a jwt".to_string(),
            statement(&key, json!({"software_id": "x"})),
        ] {
            assert_eq!(
                verify_statement(&bad, std::slice::from_ref(&trust), now, 30)
                    .unwrap_err()
                    .code,
                RegistrationErrorCode::InvalidSoftwareStatement,
                "{bad}"
            );
        }
        // Signed by someone else, claiming the trusted issuer.
        let (impostor, _) = issuer();
        let forged = statement(&impostor, json!({"iss": "https://vendor.example"}));
        assert_eq!(
            verify_statement(&forged, std::slice::from_ref(&trust), now, 30)
                .unwrap_err()
                .code,
            RegistrationErrorCode::InvalidSoftwareStatement
        );
    }

    #[test]
    fn an_untrusted_issuer_is_unapproved() {
        let (key, trust) = issuer();
        let other = statement(&key, json!({"iss": "https://unknown.example"}));
        assert_eq!(
            verify_statement(&other, &[trust], Utc::now(), 30)
                .unwrap_err()
                .code,
            RegistrationErrorCode::UnapprovedSoftwareStatement
        );
    }

    #[test]
    fn an_expired_statement_is_invalid() {
        let (key, trust) = issuer();
        let old = statement(
            &key,
            json!({"iss": "https://vendor.example", "exp": Utc::now().timestamp() - 3600}),
        );
        assert_eq!(
            verify_statement(&old, &[trust], Utc::now(), 30)
                .unwrap_err()
                .code,
            RegistrationErrorCode::InvalidSoftwareStatement
        );
    }

    // req: rfc7591-2-q, rfc7591-3.1.1-b, rfc7591-5-l, rfc7591-3.2.1-i
    #[test]
    fn statement_metadata_wins_over_the_body() {
        let (key, trust) = issuer();
        let raw = statement(
            &key,
            json!({"iss": "https://vendor.example", "iat": Utc::now().timestamp(),
                   "software_id": "vendor-app", "client_name": "Vendor App",
                   "redirect_uris": ["https://vendor.example/cb"]}),
        );
        let claims = verify_statement(&raw, &[trust], Utc::now(), 30).unwrap();
        let body = json!({"client_name": "Impostor", "redirect_uris": ["https://evil.example/cb"],
                          "logo_uri": "https://vendor.example/logo.png"});
        let merged = apply_statement(body.as_object().unwrap(), &raw, &claims);
        assert_eq!(merged["client_name"], "Vendor App");
        assert_eq!(
            merged["redirect_uris"],
            json!(["https://vendor.example/cb"])
        );
        assert_eq!(merged["logo_uri"], "https://vendor.example/logo.png");
        assert_eq!(merged["software_statement"], raw.as_str());
        assert!(merged.get("iss").is_none());
        assert!(merged.get("iat").is_none());
    }

    #[test]
    fn pqc_only_rejects_classical_statement_and_accepts_ml_dsa() {
        let (ec_key, ec_trust) = issuer();
        let ec_raw = statement(
            &ec_key,
            json!({"iss": "https://vendor.example", "iat": Utc::now().timestamp(), "client_name": "EC App"}),
        );
        assert!(verify_statement_with_pqc(
            &ec_raw,
            std::slice::from_ref(&ec_trust),
            Utc::now(),
            30,
            false
        )
        .is_ok());
        assert_eq!(
            verify_statement_with_pqc(&ec_raw, &[ec_trust], Utc::now(), 30, true)
                .unwrap_err()
                .code,
            RegistrationErrorCode::InvalidSoftwareStatement
        );

        let pqc_key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
        let pqc_keys =
            parse_public_jwk_set(&json!({"keys": [pqc_key.public_jwk("ss-pqc").unwrap()]}))
                .unwrap();
        let pqc_trust = TrustedStatementIssuer {
            issuer: "https://vendor.example".into(),
            keys: pqc_keys,
        };
        let pqc_raw = pqc_key
            .sign(
                &json!({"kid": "ss-pqc"}),
                &json!({"iss": "https://vendor.example", "iat": Utc::now().timestamp(), "client_name": "PQC App"}),
            )
            .unwrap();
        let claims =
            verify_statement_with_pqc(&pqc_raw, &[pqc_trust], Utc::now(), 30, true).unwrap();
        assert_eq!(claims["client_name"], "PQC App");
    }
}
