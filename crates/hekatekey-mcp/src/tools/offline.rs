//! Offline cryptographic and JWT/JWK inspection utilities for `hekatekey-mcp`.
//!
//! These helpers perform zero network I/O, never emit raw signatures or private
//! key material, and strictly reject any JWK carrying private key parameters.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::McpError;

/// Maximum compact JWS input size accepted by `hekatekey_inspect_token` (64 KiB).
pub const MAX_INSPECT_TOKEN_BYTES: usize = 64 * 1024;

/// Maximum number of keys permitted in a public JWKS for agent registration
/// (matches `hekatekey-server`'s `check_jwks_bounds`).
pub const MAX_AGENT_JWKS_KEYS: usize = 10;

/// Maximum RFC 8693 `act` chain nesting depth inspected.
const MAX_ACT_CHAIN_DEPTH: usize = 16;

/// Maximum JSON nesting depth traversed when scanning for private JWK members.
const MAX_JWK_SCAN_DEPTH: usize = 32;

/// Forbidden private / symmetric key members in public JWKs (RFC 7517, RFC 7518,
/// RFC 8037, draft-ietf-jose-pqc-kem / ML-DSA AKP).
pub const PRIVATE_JWK_MEMBERS: &[&str] =
    &["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "seed"];

fn is_non_empty_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn is_pqc_mldsa_alg(alg: &str) -> bool {
    alg.eq_ignore_ascii_case("ML-DSA-44")
        || alg.eq_ignore_ascii_case("ML-DSA-65")
        || alg.eq_ignore_ascii_case("ML-DSA-87")
}

/// Recursively scan a JSON value for any key in [`PRIVATE_JWK_MEMBERS`],
/// returning the first forbidden key name encountered (or a depth-exceeded marker).
fn find_private_jwk_member(value: &Value, depth: usize) -> Result<Option<&'static str>, McpError> {
    if depth > MAX_JWK_SCAN_DEPTH {
        return Err(McpError::InvalidArgument {
            field: "jwk".into(),
            reason: "JWK nesting depth exceeds safe limit".into(),
        });
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if let Some(&forbidden) = PRIVATE_JWK_MEMBERS.iter().find(|&&m| m == k.as_str()) {
                    return Ok(Some(forbidden));
                }
                if let Some(nested) = find_private_jwk_member(v, depth + 1)? {
                    return Ok(Some(nested));
                }
            }
            Ok(None)
        }
        Value::Array(items) => {
            for item in items {
                if let Some(nested) = find_private_jwk_member(item, depth + 1)? {
                    return Ok(Some(nested));
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// Recursively strip any key in [`PRIVATE_JWK_MEMBERS`] from a JSON value (used
/// to sanitize token headers in `hekatekey_inspect_token`). Fails closed when
/// nesting exceeds [`MAX_JWK_SCAN_DEPTH`] by replacing the deep subtree with
/// `null`. Returns `true` if any private material or overly deep subtree was
/// redacted.
fn strip_private_jwk_members(value: &mut Value, depth: usize) -> bool {
    if depth > MAX_JWK_SCAN_DEPTH {
        *value = Value::Null;
        return true;
    }
    let mut stripped = false;
    match value {
        Value::Object(map) => {
            let before = map.len();
            map.retain(|k, _| !PRIVATE_JWK_MEMBERS.contains(&k.as_str()));
            if map.len() != before {
                stripped = true;
            }
            for v in map.values_mut() {
                if strip_private_jwk_members(v, depth + 1) {
                    stripped = true;
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                if strip_private_jwk_members(item, depth + 1) {
                    stripped = true;
                }
            }
        }
        _ => {}
    }
    stripped
}

/// Compute an RFC 7638 SHA-256 JWK thumbprint (`kid`) for a public JWK.
///
/// Supports `EC`, `RSA`, `OKP`, and post-quantum `AKP` (`ML-DSA-65`/`ML-DSA-87`).
/// Strictly rejects any JWK containing private or symmetric key members
/// (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, `priv`, `seed`) at any nesting
/// depth without echoing any private member values in errors.
pub fn compute_jwk_thumbprint(jwk: &Value) -> Result<Value, McpError> {
    let obj = jwk.as_object().ok_or_else(|| McpError::InvalidArgument {
        field: "jwk".into(),
        reason: "must be a JSON object".into(),
    })?;

    if let Some(forbidden) = find_private_jwk_member(jwk, 0)? {
        return Err(McpError::InvalidArgument {
            field: "jwk".into(),
            reason: format!("private JWK member `{forbidden}` is forbidden in public JWKs"),
        });
    }

    let kty = obj.get("kty").and_then(Value::as_str).unwrap_or("");
    let canonical_val = match kty {
        "AKP" => {
            let alg = is_non_empty_str(obj, "alg").ok_or_else(|| McpError::InvalidArgument {
                field: "jwk".into(),
                reason: "AKP JWK requires non-empty `alg` and `pub` strings".into(),
            })?;
            let pub_key =
                is_non_empty_str(obj, "pub").ok_or_else(|| McpError::InvalidArgument {
                    field: "jwk".into(),
                    reason: "AKP JWK requires non-empty `alg` and `pub` strings".into(),
                })?;
            json!({ "alg": alg, "kty": "AKP", "pub": pub_key })
        }
        "EC" => {
            let crv = is_non_empty_str(obj, "crv").ok_or_else(|| McpError::InvalidArgument {
                field: "jwk".into(),
                reason: "EC JWK requires non-empty `crv`, `x`, and `y` strings".into(),
            })?;
            let x = is_non_empty_str(obj, "x").ok_or_else(|| McpError::InvalidArgument {
                field: "jwk".into(),
                reason: "EC JWK requires non-empty `crv`, `x`, and `y` strings".into(),
            })?;
            let y = is_non_empty_str(obj, "y").ok_or_else(|| McpError::InvalidArgument {
                field: "jwk".into(),
                reason: "EC JWK requires non-empty `crv`, `x`, and `y` strings".into(),
            })?;
            json!({ "crv": crv, "kty": "EC", "x": x, "y": y })
        }
        "RSA" => {
            let e = is_non_empty_str(obj, "e").ok_or_else(|| McpError::InvalidArgument {
                field: "jwk".into(),
                reason: "RSA JWK requires non-empty `e` and `n` strings".into(),
            })?;
            let n = is_non_empty_str(obj, "n").ok_or_else(|| McpError::InvalidArgument {
                field: "jwk".into(),
                reason: "RSA JWK requires non-empty `e` and `n` strings".into(),
            })?;
            json!({ "e": e, "kty": "RSA", "n": n })
        }
        "OKP" => {
            let crv = is_non_empty_str(obj, "crv").ok_or_else(|| McpError::InvalidArgument {
                field: "jwk".into(),
                reason: "OKP JWK requires non-empty `crv` and `x` strings".into(),
            })?;
            let x = is_non_empty_str(obj, "x").ok_or_else(|| McpError::InvalidArgument {
                field: "jwk".into(),
                reason: "OKP JWK requires non-empty `crv` and `x` strings".into(),
            })?;
            json!({ "crv": crv, "kty": "OKP", "x": x })
        }
        _ => {
            return Err(McpError::InvalidArgument {
                field: "jwk".into(),
                reason:
                    "unsupported or incomplete public JWK `kty` (expected EC, RSA, OKP, or AKP)"
                        .into(),
            });
        }
    };

    // serde_json::Map uses BTreeMap by default (preserve_order is off), so
    // serde_json::to_string produces exact lexicographical RFC 7638 member order
    // with no insignificant whitespace.
    let canonical =
        serde_json::to_string(&canonical_val).map_err(|e| McpError::InvalidArgument {
            field: "jwk".into(),
            reason: format!("failed to canonicalize JWK: {e}"),
        })?;
    let digest = Sha256::digest(canonical.as_bytes());
    let kid = URL_SAFE_NO_PAD.encode(digest);

    Ok(json!({
        "kid": kid,
        "kty": kty,
        "alg": obj.get("alg").and_then(Value::as_str),
        "post_quantum": kty == "AKP",
        "canonical_rfc7638": canonical,
    }))
}

/// Strictly validate a public JWKS object before sending it to the server for
/// agent registration (1..=10 valid public keys, zero private key members at
/// any nesting depth).
pub fn validate_public_jwks(jwks: &Value) -> Result<(), McpError> {
    if let Some(forbidden) = find_private_jwk_member(jwks, 0)? {
        return Err(McpError::InvalidArgument {
            field: "jwks".into(),
            reason: format!("private JWK member `{forbidden}` is forbidden in public JWKS"),
        });
    }
    let keys = jwks
        .as_object()
        .and_then(|obj| obj.get("keys"))
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| McpError::InvalidArgument {
            field: "jwks".into(),
            reason: "must be a JWK Set object with a non-empty `keys` array".into(),
        })?;
    if keys.len() > MAX_AGENT_JWKS_KEYS {
        return Err(McpError::InvalidArgument {
            field: "jwks".into(),
            reason: format!("`jwks.keys` must contain at most {MAX_AGENT_JWKS_KEYS} keys"),
        });
    }
    for key in keys {
        let _ = compute_jwk_thumbprint(key)?;
    }
    Ok(())
}

fn decode_b64url(segment: &str, label: &str) -> Result<Vec<u8>, McpError> {
    URL_SAFE_NO_PAD
        .decode(segment.trim_end_matches('='))
        .map_err(|_| McpError::InvalidArgument {
            field: "token".into(),
            reason: format!("invalid base64url encoding in JWT {label}"),
        })
}

fn decode_jwt_object(segment: &str, label: &str) -> Result<Map<String, Value>, McpError> {
    let bytes = decode_b64url(segment, label)?;
    let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| McpError::InvalidArgument {
        field: "token".into(),
        reason: format!("JWT {label} is not valid JSON"),
    })?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(McpError::InvalidArgument {
            field: "token".into(),
            reason: format!("JWT {label} must decode to a JSON object"),
        }),
    }
}

fn extract_act_chain(act: Option<&Value>) -> (Vec<Value>, bool) {
    let mut chain = Vec::new();
    let mut current = act;
    while let Some(Value::Object(obj)) = current {
        if chain.len() >= MAX_ACT_CHAIN_DEPTH {
            return (chain, true);
        }
        chain.push(json!({
            "sub": obj.get("sub").cloned().unwrap_or(Value::Null),
            "iss": obj.get("iss").cloned().unwrap_or(Value::Null),
            "kind": obj.get("kind").cloned().unwrap_or(Value::Null),
        }));
        current = obj.get("act");
    }
    (chain, false)
}

fn format_epoch_seconds(secs: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp(secs, 0)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn strip_auth_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    for prefix in ["Bearer", "DPoP"] {
        let len = prefix.len();
        if trimmed
            .as_bytes()
            .get(..len)
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
            && trimmed
                .as_bytes()
                .get(len)
                .is_some_and(u8::is_ascii_whitespace)
        {
            return trimmed.get(len..).unwrap_or("").trim_start();
        }
    }
    trimmed
}

/// Offline structural inspection and security audit of an RFC 9068 JWT access
/// token or DPoP proof.
pub fn inspect_token(token: &str, now_seconds: i64) -> Result<Value, McpError> {
    if token.len() > MAX_INSPECT_TOKEN_BYTES {
        return Err(McpError::InvalidArgument {
            field: "token".into(),
            reason: format!("exceeds maximum length of {MAX_INSPECT_TOKEN_BYTES} bytes"),
        });
    }
    let cleaned = strip_auth_prefix(token);
    let mut parts = cleaned.split('.');
    let (Some(header_seg), Some(payload_seg), Some(sig_seg), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(McpError::InvalidArgument {
            field: "token".into(),
            reason: "must be a 3-segment compact JWS (`header.payload.signature`)".into(),
        });
    };

    let mut header_val = Value::Object(decode_jwt_object(header_seg, "header")?);
    let claims = decode_jwt_object(payload_seg, "payload")?;
    let sig_bytes = if sig_seg.is_empty() {
        0usize
    } else {
        decode_b64url(sig_seg, "signature")?.len()
    };

    let mut warnings: Vec<String> = Vec::new();

    if strip_private_jwk_members(&mut header_val, 0) {
        warnings.push(
            "Token header contained private key material or overly deep nested data which was redacted from output."
                .into(),
        );
    }

    let (act_chain, act_truncated) = extract_act_chain(claims.get("act"));
    let scopes: Vec<String> = claims
        .get("scope")
        .and_then(Value::as_str)
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();

    let exp = claims.get("exp").and_then(Value::as_i64);
    let expired = exp.map(|e| now_seconds >= e);
    let nbf = claims.get("nbf").and_then(Value::as_i64);

    let alg = header_val
        .as_object()
        .and_then(|h| h.get("alg"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let is_pqc = is_pqc_mldsa_alg(alg);

    let cnf = claims.get("cnf").and_then(Value::as_object);
    let sender_constraint = if let Some(jkt) = cnf.and_then(|c| is_non_empty_str(c, "jkt")) {
        json!({ "type": "dpop", "jkt": jkt })
    } else if let Some(x5t) = cnf.and_then(|c| is_non_empty_str(c, "x5t#S256")) {
        json!({ "type": "mtls", "x5t_s256": x5t })
    } else {
        json!({ "type": "none (bearer)" })
    };

    if alg.is_empty() || alg.eq_ignore_ascii_case("none") {
        warnings.push("Token uses missing or \"none\" signing algorithm.".into());
    } else if alg.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("HS")) {
        warnings.push(format!(
            "Token uses symmetric HMAC algorithm ({alg}) instead of asymmetric signing."
        ));
    }
    if sig_bytes == 0 {
        warnings.push("Token has an empty JWS signature segment.".into());
    }
    if sender_constraint.get("type").and_then(Value::as_str) == Some("none (bearer)") {
        warnings
            .push("Token has no DPoP (cnf.jkt) or mTLS (cnf.x5t#S256) sender constraint.".into());
    }
    match (expired, exp) {
        (Some(true), Some(exp_val)) => {
            warnings.push(format!(
                "Token expired {}s ago.",
                now_seconds.saturating_sub(exp_val)
            ));
        }
        (None, None) => {
            warnings.push("Token has no expiration (exp) claim.".into());
        }
        _ => {}
    }
    if let Some(nbf_val) = nbf {
        if now_seconds < nbf_val {
            let label = format_epoch_seconds(nbf_val).unwrap_or_else(|| format!("epoch {nbf_val}"));
            warnings.push(format!(
                "Token is not valid before {label} ({}s in the future).",
                nbf_val.saturating_sub(now_seconds)
            ));
        }
    }
    if act_truncated {
        warnings.push(format!(
            "Delegation act chain exceeded {MAX_ACT_CHAIN_DEPTH} hops and was truncated."
        ));
    }
    if !act_chain.is_empty() && is_non_empty_str(&claims, "sub").is_none() {
        warnings.push("Delegated act claim present without human/subject sub claim.".into());
    }
    if !act_chain.is_empty()
        && scopes.iter().any(|s| {
            s == "*" || s.eq_ignore_ascii_case("realm-admin") || s.eq_ignore_ascii_case("admin")
        })
    {
        warnings.push(
            "Delegated token carries privileged administrative or wildcard scope; verify least privilege."
                .into(),
        );
    }

    let current_actor = act_chain.first().cloned().unwrap_or(Value::Null);
    Ok(json!({
        "header": header_val,
        "subject_sub": claims.get("sub").cloned().unwrap_or(Value::Null),
        "issuer": claims.get("iss").cloned().unwrap_or(Value::Null),
        "audience": claims.get("aud").cloned().unwrap_or(Value::Null),
        "scopes": scopes,
        "delegation_act_chain": act_chain,
        "current_actor": current_actor,
        "post_quantum": is_pqc,
        "sender_constraint": sender_constraint,
        "authorization_details": claims.get("authorization_details").cloned().unwrap_or(Value::Null),
        "expires_at": exp.and_then(format_epoch_seconds),
        "expired": expired,
        "signature_bytes": sig_bytes,
        "warnings": warnings,
        "note": "Offline structural inspection only. Verify cryptographic signatures against issuer JWKS using hekatekey-resource."
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_jwt(header: Value, payload: Value, sig: &[u8]) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let s = URL_SAFE_NO_PAD.encode(sig);
        format!("{h}.{p}.{s}")
    }

    #[test]
    fn thumbprint_matches_rfc7638_rsa_and_supports_ec_okp_akp() {
        // RFC 7638 Section 3.1 known test vector (RSA)
        let rsa = json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "ignored-by-thumbprint"
        });
        let out = compute_jwk_thumbprint(&rsa).unwrap();
        assert_eq!(out["kid"], "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
        assert_eq!(out["post_quantum"], false);

        // Post-quantum AKP (ML-DSA-65)
        let akp = json!({
            "kty": "AKP",
            "alg": "ML-DSA-65",
            "pub": "AAAA_mldsa65_public_key_bytes"
        });
        let pqc_out = compute_jwk_thumbprint(&akp).unwrap();
        assert_eq!(pqc_out["kty"], "AKP");
        assert_eq!(pqc_out["alg"], "ML-DSA-65");
        assert_eq!(pqc_out["post_quantum"], true);
        assert_eq!(
            pqc_out["canonical_rfc7638"],
            r#"{"alg":"ML-DSA-65","kty":"AKP","pub":"AAAA_mldsa65_public_key_bytes"}"#
        );
        assert_eq!(pqc_out["kid"].as_str().unwrap().len(), 43);

        // EC & OKP
        let ec = json!({ "kty": "EC", "crv": "P-256", "x": "abc", "y": "def" });
        assert_eq!(compute_jwk_thumbprint(&ec).unwrap()["post_quantum"], false);

        let okp = json!({ "kty": "OKP", "crv": "Ed25519", "x": "xyz" });
        assert_eq!(compute_jwk_thumbprint(&okp).unwrap()["post_quantum"], false);
    }

    #[test]
    fn thumbprint_rejects_every_private_member_including_nested_without_echoing_value() {
        for forbidden in PRIVATE_JWK_MEMBERS {
            let secret_val = format!("SUPER_SECRET_{forbidden}_VALUE");
            let mut obj = Map::new();
            obj.insert("kty".into(), json!("EC"));
            obj.insert("crv".into(), json!("P-256"));
            obj.insert("x".into(), json!("abc"));
            obj.insert("y".into(), json!("def"));
            obj.insert((*forbidden).into(), json!(secret_val));

            let err = compute_jwk_thumbprint(&Value::Object(obj)).unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains(forbidden),
                "missing field name in error: {msg}"
            );
            assert!(
                !msg.contains(&secret_val),
                "error must never echo private key value: {msg}"
            );
        }

        // Nested private member inside an unknown field in validate_public_jwks
        let nested_jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "abc",
                "meta": { "backup": [{ "seed": "TOP_SECRET_NESTED_SEED" }] }
            }]
        });
        let err = validate_public_jwks(&nested_jwks).unwrap_err();
        assert!(err.to_string().contains("seed"), "{err}");
        assert!(!err.to_string().contains("TOP_SECRET_NESTED_SEED"), "{err}");

        // Excessive nesting depth (> MAX_JWK_SCAN_DEPTH = 32) must be rejected cleanly.
        let mut deep = json!("leaf");
        for _ in 0..40 {
            deep = json!([deep]);
        }
        let deep_jwk = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "abc",
            "deep": deep
        });
        let err = compute_jwk_thumbprint(&deep_jwk).unwrap_err();
        assert!(err.to_string().contains("nesting depth"), "{err}");
    }

    #[test]
    fn inspect_token_extracts_pqc_dpop_and_nested_act_chain() {
        let jwt = make_jwt(
            json!({ "alg": "ML-DSA-65", "typ": "at+jwt", "kid": "pqc-1" }),
            json!({
                "iss": "https://auth.example.com",
                "sub": "user-human-1",
                "aud": "https://mcp.example.com",
                "scope": "mcp:read orders:read",
                "exp": 2_000_000_000,
                "cnf": { "jkt": "thumbprint-dpop-123" },
                "act": {
                    "sub": "agent-sub-2",
                    "iss": "https://auth.example.com",
                    "kind": "agent",
                    "act": {
                        "sub": "agent-root-1",
                        "kind": "agent"
                    }
                }
            }),
            &[0xAA; 3309],
        );

        let inspected = inspect_token(&format!("DPoP {jwt}"), 1_900_000_000).unwrap();
        assert_eq!(inspected["post_quantum"], true);
        assert_eq!(inspected["subject_sub"], "user-human-1");
        assert_eq!(inspected["sender_constraint"]["type"], "dpop");
        assert_eq!(inspected["sender_constraint"]["jkt"], "thumbprint-dpop-123");
        assert_eq!(
            inspected["delegation_act_chain"].as_array().unwrap().len(),
            2
        );
        assert_eq!(inspected["current_actor"]["sub"], "agent-sub-2");
        assert_eq!(inspected["expired"], false);
        assert_eq!(inspected["signature_bytes"], 3309);
        assert!(inspected["warnings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn inspect_token_handles_multibyte_utf8_and_extreme_timestamps_without_panic() {
        // Multi-byte UTF-8 in `alg` (previously unsafe to byte-slice at index 2)
        let utf8_alg = make_jwt(
            json!({ "alg": "a\u{00e9}", "typ": "JWT" }),
            json!({ "sub": "u1", "exp": i64::MIN, "nbf": i64::MAX }),
            b"sig",
        );
        let inspected = inspect_token(&utf8_alg, 1_900_000_000).unwrap();
        assert_eq!(inspected["header"]["alg"], "a\u{00e9}");
        assert_eq!(inspected["expired"], true);

        // Multi-byte UTF-8 near auth prefix length (6 bytes = "Beare" + 2-byte 'é')
        let err = inspect_token("Beare\u{00e9}.x.y", 1_900_000_000).unwrap_err();
        assert!(
            err.to_string().contains("base64url") || err.to_string().contains("JSON"),
            "{err}"
        );
    }

    #[test]
    fn inspect_token_redacts_header_jwk_private_members_and_warns_on_truncation_and_missing_exp() {
        // Build an 18-hop nested `act` chain (> MAX_ACT_CHAIN_DEPTH = 16)
        let mut act = json!({ "sub": "agent-17" });
        for i in (0..17).rev() {
            act = json!({ "sub": format!("agent-{i}"), "act": act });
        }

        let jwt = make_jwt(
            json!({
                "alg": "ES256",
                "typ": "dpop+jwt",
                "jwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": "pub-x",
                    "y": "pub-y",
                    "d": "LEAKED_DPOP_PRIVATE_D",
                    "extra": { "seed": "LEAKED_NESTED_SEED" }
                }
            }),
            json!({
                "sub": "user-1",
                "cnf": { "jkt": "ok" },
                "act": act
            }),
            b"sig",
        );

        let inspected = inspect_token(&jwt, 1_900_000_000).unwrap();
        let serialized = inspected.to_string();
        assert!(
            !serialized.contains("LEAKED_DPOP_PRIVATE_D"),
            "{serialized}"
        );
        assert!(!serialized.contains("LEAKED_NESTED_SEED"), "{serialized}");
        assert!(inspected["header"]["jwk"].get("d").is_none());
        assert_eq!(inspected["header"]["jwk"]["x"], "pub-x");
        assert_eq!(
            inspected["delegation_act_chain"].as_array().unwrap().len(),
            16
        );

        let warnings: Vec<&str> = inspected["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            warnings.iter().any(|w| w.contains("private key material")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("no expiration (exp)")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("truncated")),
            "{warnings:?}"
        );

        // Deeply nested (40-level) private key inside `header.jwk` must fail closed.
        let mut deep_priv = json!({ "d": "DEEP_HEADER_PRIVATE_913" });
        for _ in 0..40 {
            deep_priv = json!([deep_priv]);
        }
        let deep_jwt = make_jwt(
            json!({
                "alg": "ES256",
                "jwk": { "kty": "EC", "crv": "P-256", "x": "a", "y": "b", "nested": deep_priv }
            }),
            json!({ "sub": "u1", "exp": 2_000_000_000, "cnf": { "jkt": "ok" } }),
            b"sig",
        );
        let deep_out = inspect_token(&deep_jwt, 1_900_000_000).unwrap();
        let deep_str = deep_out.to_string();
        assert!(
            !deep_str.contains("DEEP_HEADER_PRIVATE_913"),
            "deep private material leaked: {deep_str}"
        );
        assert!(deep_out["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("private key material")));

        // Private key inside `header.jwks` (not just `header.jwk`) must also be redacted.
        let jwks_hdr_jwt = make_jwt(
            json!({
                "alg": "ES256",
                "jwks": { "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": "pub", "d": "HEADER_JWKS_PRIVATE_914" }] }
            }),
            json!({ "sub": "u1", "exp": 2_000_000_000, "cnf": { "jkt": "ok" } }),
            b"sig",
        );
        let jwks_out = inspect_token(&jwks_hdr_jwt, 1_900_000_000).unwrap();
        let jwks_str = jwks_out.to_string();
        assert!(
            !jwks_str.contains("HEADER_JWKS_PRIVATE_914"),
            "header.jwks private material leaked: {jwks_str}"
        );
        assert!(jwks_out["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("private key material")));
    }

    #[test]
    fn inspect_token_surfaces_security_and_least_privilege_warnings() {
        let jwt = make_jwt(
            json!({ "alg": "none", "typ": "JWT" }),
            json!({
                "scope": "realm-admin *",
                "exp": 1_000,
                "nbf": 5_000,
                "act": { "sub": "agent-x" }
            }),
            &[],
        );

        let inspected = inspect_token(&format!("Bearer {jwt}"), 2_000).unwrap();
        let warnings: Vec<&str> = inspected["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            warnings.iter().any(|w| w.contains("\"none\"")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("empty JWS signature")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("no DPoP")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("expired")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("not valid before")),
            "{warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("without human/subject sub")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("least privilege")),
            "{warnings:?}"
        );
    }
}
