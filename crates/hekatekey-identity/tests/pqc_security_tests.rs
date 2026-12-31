//! Post-Quantum Cryptography (PQC) negative & security regression tests:
//!
//! - ML-DSA-65 / ML-DSA-87 (NIST FIPS 204) JOSE / JWS algorithm confusion,
//!   cross-variant mismatch, signature tampering, malformed encodings, unknown
//!   `crit` headers, and OIDC SHAKE256 `at_hash` / `c_hash` binding.
//! - ML-KEM-768 (NIST FIPS 203) hybrid root-key sealing negative tests: wrong
//!   passphrase, wrong decapsulation key, tampered AES-GCM / ML-KEM
//!   ciphertexts, tampered AAD/salt/provider, and Argon2id parameter-bound
//!   DoS protection (> 1 GiB memory, > 16 passes, > 16 lanes).

use aws_lc_rs::hmac;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hekatekey_identity::jose::{
    parse_public_jwk_set, CompactJws, JwsAlgorithm, JwsSigningKey, VerificationKeys,
};
use hekatekey_identity::oidc::{half_hash, IdTokenClaims, IdTokenGrant};
use hekatekey_identity::pqc::{
    ml_dsa_verify, HybridMlKem768KeyProvider, MlDsaKeyPair, MlDsaVariant, MlKem768Keypair,
};
use hekatekey_identity::seal::{
    KeyProvider, RootKey, SealError, MAX_ARGON2_M_KIB, MAX_ARGON2_P_COST, MAX_ARGON2_T_COST,
};
use hekatekey_identity::signing_key::{Jwks, SigningAlgorithm};
use hekatekey_identity::token::verify_jws;
use serde_json::{json, Map, Value};

fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn jwks_for(key: &JwsSigningKey, kid: &str) -> (Value, Jwks, hekatekey_identity::jose::JwkSet) {
    let jwk = key.public_jwk(kid).expect("public jwk");
    let raw = json!({ "keys": [jwk] });
    let token_jwks: Jwks = serde_json::from_value(raw.clone()).expect("deserialize Jwks");
    let set = parse_public_jwk_set(&raw).expect("parse JwkSet");
    (raw, token_jwks, set)
}

fn forge_compact(header: &Value, payload: &Value, sig: &[u8]) -> String {
    let h = b64(&serde_json::to_vec(header).unwrap());
    let p = b64(&serde_json::to_vec(payload).unwrap());
    let s = b64(sig);
    format!("{h}.{p}.{s}")
}

// ── ML-DSA-65 / ML-DSA-87 JWS Security & Algorithm Confusion ─────────────

#[test]
fn ml_dsa_rejects_alg_none_confusion() {
    for alg in [JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87] {
        let key = JwsSigningKey::generate_ml_dsa(alg).unwrap();
        let (_, token_jwks, jwks) = jwks_for(&key, "pqc-1");

        let unsigned = forge_compact(
            &json!({ "alg": "none", "kid": "pqc-1", "typ": "JWT" }),
            &json!({ "sub": "admin", "iss": "https://id.example.test" }),
            b"",
        );
        // Both CompactJws and token::verify_jws must reject `alg: "none"`.
        assert!(
            CompactJws::parse(&unsigned)
                .and_then(|jws| jws.verify(VerificationKeys::Public(&jwks), &JwsAlgorithm::ALL))
                .is_err(),
            "CompactJws must reject alg:none ({alg})"
        );
        assert!(
            verify_jws(&unsigned, &token_jwks).is_err(),
            "token::verify_jws must reject alg:none ({alg})"
        );

        // Also test case variants ("None", "NONE").
        for variant in ["None", "NONE"] {
            let forged = forge_compact(
                &json!({ "alg": variant, "kid": "pqc-1" }),
                &json!({ "sub": "admin" }),
                b"",
            );
            assert!(verify_jws(&forged, &token_jwks).is_err());
        }
    }
}

#[test]
fn ml_dsa_rejects_hs256_confusion_with_akp_public_key_as_hmac_secret() {
    for alg in [JwsAlgorithm::MlDsa65, JwsAlgorithm::MlDsa87] {
        let key = JwsSigningKey::generate_ml_dsa(alg).unwrap();
        let (jwks_json, token_jwks, jwks) = jwks_for(&key, "pqc-hmac");
        let pub_b64 = jwks_json["keys"][0]["pub"].as_str().unwrap();
        let pub_bytes = URL_SAFE_NO_PAD.decode(pub_b64).unwrap();

        for secret in [pub_bytes.as_slice(), pub_b64.as_bytes()] {
            let header = b64(&serde_json::to_vec(&json!({
                "alg": "HS256",
                "kid": "pqc-hmac",
                "typ": "JWT"
            }))
            .unwrap());
            let payload = b64(&serde_json::to_vec(&json!({
                "sub": "attacker",
                "role": "owner"
            }))
            .unwrap());
            let signing_input = format!("{header}.{payload}");
            let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, secret);
            let tag = hmac::sign(&hmac_key, signing_input.as_bytes());
            let forged = format!("{signing_input}.{}", b64(tag.as_ref()));

            let parsed = CompactJws::parse(&forged).unwrap();
            assert!(
                parsed
                    .verify(VerificationKeys::Public(&jwks), &JwsAlgorithm::ALL)
                    .is_err(),
                "CompactJws must reject HS256 signed with AKP public key ({alg})"
            );
            assert!(
                verify_jws(&forged, &token_jwks).is_err(),
                "token::verify_jws must reject HS256 signed with AKP public key ({alg})"
            );
        }
    }
}

#[test]
fn ml_dsa_rejects_classical_alg_header_mismatch() {
    let key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
    let (_, token_jwks, jwks) = jwks_for(&key, "pqc-65");
    let valid_token = key
        .sign(&json!({ "kid": "pqc-65" }), &json!({ "sub": "alice" }))
        .unwrap();
    let parts: Vec<&str> = valid_token.split('.').collect();

    for wrong_alg in ["RS256", "PS256", "ES256", "EdDSA", "HS256", "ML-DSA-87"] {
        let wrong_header = b64(&serde_json::to_vec(&json!({
            "alg": wrong_alg,
            "kid": "pqc-65",
            "typ": "JWT"
        }))
        .unwrap());
        let forged = format!("{wrong_header}.{}.{}", parts[1], parts[2]);
        assert!(
            CompactJws::parse(&forged)
                .and_then(|jws| jws.verify(VerificationKeys::Public(&jwks), &JwsAlgorithm::ALL))
                .is_err(),
            "CompactJws must reject {wrong_alg} against ML-DSA-65 key"
        );
        assert!(
            verify_jws(&forged, &token_jwks).is_err(),
            "token::verify_jws must reject {wrong_alg} against ML-DSA-65 key"
        );
    }
}

#[test]
fn ml_dsa_65_and_87_keys_cannot_cross_verify() {
    let key65 = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
    let key87 = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa87).unwrap();
    let (_, token_jwks65, jwks65) = jwks_for(&key65, "k-shared");
    let (_, token_jwks87, jwks87) = jwks_for(&key87, "k-shared");

    let tok65 = key65
        .sign(&json!({ "kid": "k-shared" }), &json!({ "sub": "u1" }))
        .unwrap();
    let tok87 = key87
        .sign(&json!({ "kid": "k-shared" }), &json!({ "sub": "u1" }))
        .unwrap();

    // Positive sanity checks.
    assert_eq!(
        CompactJws::parse(&tok65)
            .unwrap()
            .verify(VerificationKeys::Public(&jwks65), &[JwsAlgorithm::MlDsa65])
            .unwrap(),
        JwsAlgorithm::MlDsa65
    );
    assert_eq!(
        CompactJws::parse(&tok87)
            .unwrap()
            .verify(VerificationKeys::Public(&jwks87), &[JwsAlgorithm::MlDsa87])
            .unwrap(),
        JwsAlgorithm::MlDsa87
    );

    // Cross-variant checks MUST fail.
    assert!(CompactJws::parse(&tok65)
        .unwrap()
        .verify(VerificationKeys::Public(&jwks87), &JwsAlgorithm::ALL)
        .is_err());
    assert!(CompactJws::parse(&tok87)
        .unwrap()
        .verify(VerificationKeys::Public(&jwks65), &JwsAlgorithm::ALL)
        .is_err());
    assert!(verify_jws(&tok65, &token_jwks87).is_err());
    assert!(verify_jws(&tok87, &token_jwks65).is_err());

    // Allowed-algorithm restriction MUST also reject valid token of other variant.
    assert!(CompactJws::parse(&tok65)
        .unwrap()
        .verify(VerificationKeys::Public(&jwks65), &[JwsAlgorithm::MlDsa87])
        .is_err());
    assert!(CompactJws::parse(&tok87)
        .unwrap()
        .verify(VerificationKeys::Public(&jwks87), &[JwsAlgorithm::MlDsa65])
        .is_err());
}

#[test]
fn ml_dsa_rejects_truncated_extended_and_bit_flipped_signatures() {
    for (alg, variant) in [
        (JwsAlgorithm::MlDsa65, MlDsaVariant::MlDsa65),
        (JwsAlgorithm::MlDsa87, MlDsaVariant::MlDsa87),
    ] {
        let key = JwsSigningKey::generate_ml_dsa(alg).unwrap();
        let (_, token_jwks, jwks) = jwks_for(&key, "k-tamper");
        let token = key
            .sign(&json!({ "kid": "k-tamper" }), &json!({ "sub": "alice" }))
            .unwrap();
        let (input, sig_b64) = token.rsplit_once('.').unwrap();
        let sig = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
        assert_eq!(sig.len(), variant.signature_len());

        // Truncated signature.
        let truncated = format!("{input}.{}", b64(&sig[..sig.len() - 1]));
        assert!(CompactJws::parse(&truncated)
            .unwrap()
            .verify(VerificationKeys::Public(&jwks), &[alg])
            .is_err());
        assert!(verify_jws(&truncated, &token_jwks).is_err());

        // Empty signature.
        let empty = format!("{input}.");
        assert!(CompactJws::parse(&empty)
            .and_then(|j| j.verify(VerificationKeys::Public(&jwks), &[alg]))
            .is_err());

        // Extended signature (+1 trailing zero byte).
        let mut extended = sig.clone();
        extended.push(0x00);
        let ext_tok = format!("{input}.{}", b64(&extended));
        assert!(CompactJws::parse(&ext_tok)
            .unwrap()
            .verify(VerificationKeys::Public(&jwks), &[alg])
            .is_err());
        assert!(verify_jws(&ext_tok, &token_jwks).is_err());

        // Bit flips at start, middle, and end of the signature.
        for idx in [0, sig.len() / 2, sig.len() - 1] {
            let mut flipped = sig.clone();
            flipped[idx] ^= 0x01;
            let bad = format!("{input}.{}", b64(&flipped));
            assert!(
                CompactJws::parse(&bad)
                    .unwrap()
                    .verify(VerificationKeys::Public(&jwks), &[alg])
                    .is_err(),
                "{alg} bit-flip at {idx} must fail"
            );
            assert!(verify_jws(&bad, &token_jwks).is_err());
        }

        // Low-level ml_dsa_verify rejects wrong public key length too.
        let seed = hekatekey_identity::pqc::generate_ml_dsa_seed();
        let pair = MlDsaKeyPair::from_seed(variant, &seed).unwrap();
        let raw_sig = pair.sign(b"msg").unwrap();
        assert!(ml_dsa_verify(
            variant,
            pair.public_key_bytes(),
            b"msg",
            &raw_sig
        ));
        assert!(!ml_dsa_verify(
            variant,
            &pair.public_key_bytes()[..32],
            b"msg",
            &raw_sig
        ));
        assert!(!ml_dsa_verify(
            variant,
            pair.public_key_bytes(),
            b"msg",
            &raw_sig[..64]
        ));
    }
}

#[test]
fn ml_dsa_rejects_wrong_kty_and_malformed_jwks() {
    let key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
    let pub_b64 = key.public_jwk("k1").unwrap()["pub"]
        .as_str()
        .unwrap()
        .to_string();

    // Wrong `kty` values for ML-DSA-65.
    for bad_jwk in [
        json!({ "kty": "OKP", "alg": "ML-DSA-65", "kid": "k1", "pub": pub_b64 }),
        json!({ "kty": "RSA", "alg": "ML-DSA-65", "kid": "k1", "pub": pub_b64 }),
        json!({ "kty": "oct", "alg": "ML-DSA-65", "kid": "k1", "k": pub_b64 }),
        // AKP with private key material (`priv`) MUST be rejected by public JWK set parser.
        json!({ "kty": "AKP", "alg": "ML-DSA-65", "kid": "k1", "pub": pub_b64, "priv": b64(&[1u8; 32]) }),
        // AKP with wrong public key length.
        json!({ "kty": "AKP", "alg": "ML-DSA-65", "kid": "k1", "pub": b64(&[2u8; 32]) }),
        // AKP with missing alg.
        json!({ "kty": "AKP", "kid": "k1", "pub": pub_b64 }),
        // AKP with non-PQC alg.
        json!({ "kty": "AKP", "alg": "RS256", "kid": "k1", "pub": pub_b64 }),
    ] {
        let parsed = parse_public_jwk_set(&json!({ "keys": [bad_jwk] }));
        assert!(
            parsed.is_err(),
            "malformed/wrong-kty JWK must be rejected: {bad_jwk}"
        );
    }
}

#[test]
fn ml_dsa_rejects_malformed_base64url_and_unknown_crit_header() {
    let key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
    let (_, token_jwks, jwks) = jwks_for(&key, "k-crit");

    // Malformed JWT shapes and base64url encodings.
    for bad in [
        "not-a-jwt",
        "only.two",
        "a.b.c.d",
        "!!!.!!!.!!!",
        // Standard base64 padding `=` is invalid in JWS compact serialization.
        &format!(
            "{}==.{}==.{}",
            b64(br#"{"alg":"ML-DSA-65"}"#),
            b64(br#"{"sub":"u"}"#),
            b64(&[0u8; 3309])
        ),
    ] {
        assert!(CompactJws::parse(bad).is_err(), "must reject {bad}");
        assert!(verify_jws(bad, &token_jwks).is_err());
    }

    // Unknown critical (`crit`) header parameter MUST be rejected (RFC 7515 §4.1.11).
    let with_crit = key
        .sign(
            &json!({
                "kid": "k-crit",
                "crit": ["exp_custom_ext"],
                "exp_custom_ext": true
            }),
            &json!({ "sub": "alice" }),
        )
        .unwrap();
    let rejected = match CompactJws::parse(&with_crit) {
        Err(_) => true,
        Ok(jws) => jws
            .verify(VerificationKeys::Public(&jwks), &[JwsAlgorithm::MlDsa65])
            .is_err(),
    };
    assert!(rejected, "unknown crit header must be rejected");
    assert!(
        verify_jws(&with_crit, &token_jwks).is_err(),
        "token::verify_jws must reject unknown crit header"
    );
}

#[test]
fn ml_dsa_at_hash_and_c_hash_use_shake256_and_detect_tampering() {
    let access_token = "eyJhbGciOiJNTC1EU0EtNjUifQ.payload.signature";
    let auth_code = "wsc_auth_code_1234567890abcdef";

    for alg in [SigningAlgorithm::MlDsa65, SigningAlgorithm::MlDsa87] {
        let expected_at = half_hash(alg, access_token);
        let expected_c = half_hash(alg, auth_code);

        // SHAKE256(64)[..32] base64url is 43 characters (32 bytes), whereas
        // SHA-256[..16] base64url is 22 characters (16 bytes).
        assert_eq!(URL_SAFE_NO_PAD.decode(&expected_at).unwrap().len(), 32);
        assert_eq!(URL_SAFE_NO_PAD.decode(&expected_c).unwrap().len(), 32);

        // Must differ from classical SHA-256 half-hash (ES256/RS256).
        assert_ne!(
            expected_at,
            half_hash(SigningAlgorithm::Rs256, access_token)
        );
        assert_ne!(expected_c, half_hash(SigningAlgorithm::Es256, auth_code));

        // Any 1-character tampering changes the SHAKE256 digest.
        let tampered_token = format!("{access_token}X");
        let tampered_code = format!("{auth_code}X");
        assert_ne!(expected_at, half_hash(alg, &tampered_token));
        assert_ne!(expected_c, half_hash(alg, &tampered_code));

        // IdTokenClaims binds exact `at_hash` and `c_hash` for ML-DSA grants.
        let now = chrono::Utc::now();
        let claims = IdTokenClaims::new(
            IdTokenGrant {
                issuer: "https://id.example.test".into(),
                subject: "user-123".into(),
                client_id: "wsc_client".into(),
                auth_time: now,
                nonce: Some("nonce-1".into()),
                acr: None,
                amr: vec!["pwd".into()],
                sid: Some("sid-1".into()),
                access_token: Some(access_token.into()),
                code: Some(auth_code.into()),
                alg,
                ttl: chrono::Duration::minutes(5),
                extra: Map::new(),
            },
            now,
        );
        assert_eq!(claims.at_hash.as_deref(), Some(expected_at.as_str()));
        assert_eq!(claims.c_hash.as_deref(), Some(expected_c.as_str()));
    }
}

// ── ML-KEM-768 Hybrid Root-Key Sealing Negative Tests ────────────────────

#[tokio::test]
async fn ml_kem_768_hybrid_seal_negative_security_tests() {
    let root = RootKey::generate();
    let kp = MlKem768Keypair::generate();
    let kp_seed = *kp.seed();
    let passphrase = "correct-horse-battery-staple-pqc";

    let provider = HybridMlKem768KeyProvider::new(passphrase, kp).unwrap();
    let sealed = provider.seal(&root).await.expect("seal succeeds");

    // Sanity check: valid passphrase + valid ML-KEM-768 decapsulation key unseals.
    let unsealed = HybridMlKem768KeyProvider::new(passphrase, MlKem768Keypair::from_seed(kp_seed))
        .unwrap()
        .unseal(&sealed)
        .await
        .expect("unseal succeeds");
    assert_eq!(unsealed.as_bytes(), root.as_bytes());

    // 1. Wrong passphrase with right ML-KEM keypair MUST fail.
    let wrong_pw = HybridMlKem768KeyProvider::new(
        "wrong-passphrase-for-hybrid-seal",
        MlKem768Keypair::from_seed(kp_seed),
    )
    .unwrap();
    assert_eq!(
        wrong_pw.unseal(&sealed).await.unwrap_err(),
        SealError::WrongPassphrase
    );

    // 2. Right passphrase with wrong ML-KEM-768 decapsulation key MUST fail.
    let wrong_kem =
        HybridMlKem768KeyProvider::new(passphrase, MlKem768Keypair::generate()).unwrap();
    assert_eq!(
        wrong_kem.unseal(&sealed).await.unwrap_err(),
        SealError::WrongPassphrase
    );

    // 3. Tampered AES-256-GCM wrapped ciphertext MUST fail.
    let mut bad_ct = sealed.clone();
    bad_ct.wrapped_key[0] ^= 0x80;
    let verifier =
        HybridMlKem768KeyProvider::new(passphrase, MlKem768Keypair::from_seed(kp_seed)).unwrap();
    assert!(verifier.unseal(&bad_ct).await.is_err());

    // 4. Tampered ML-KEM-768 ciphertext (`params.kem_ct`) MUST fail.
    let mut bad_kem_ct = sealed.clone();
    let mut kem_ct_bytes = URL_SAFE_NO_PAD
        .decode(bad_kem_ct.params["kem_ct"].as_str().unwrap())
        .unwrap();
    kem_ct_bytes[0] ^= 0xFF;
    bad_kem_ct.params["kem_ct"] = json!(b64(&kem_ct_bytes));
    assert!(verifier.unseal(&bad_kem_ct).await.is_err());

    // 5. Tampered AAD inputs: modified salt, modified nonce, modified provider.
    let mut bad_salt = sealed.clone();
    bad_salt.salt[0] ^= 0x01;
    assert!(verifier.unseal(&bad_salt).await.is_err());

    let mut bad_nonce = sealed.clone();
    bad_nonce.nonce[0] ^= 0x01;
    assert!(verifier.unseal(&bad_nonce).await.is_err());

    let mut bad_provider = sealed.clone();
    bad_provider.provider = "passphrase".into();
    assert!(matches!(
        verifier.unseal(&bad_provider).await,
        Err(SealError::WrongProvider(_))
    ));

    // 6. Corrupted Argon2id parameter bounds DoS protection (> 1 GiB, > 16 passes, > 16 lanes).
    for (label, m_kib, t_cost, p_cost) in [
        ("memory > 1 GiB", MAX_ARGON2_M_KIB + 1, 1, 1),
        ("passes > 16", 64 * 1024, MAX_ARGON2_T_COST + 1, 1),
        ("lanes > 16", 64 * 1024, 1, MAX_ARGON2_P_COST + 1),
        ("zero memory", 0, 1, 1),
        ("zero passes", 64 * 1024, 0, 1),
        ("zero lanes", 64 * 1024, 1, 0),
    ] {
        let mut dos_sealed = sealed.clone();
        dos_sealed.params["m_kib"] = json!(m_kib);
        dos_sealed.params["t_cost"] = json!(t_cost);
        dos_sealed.params["p_cost"] = json!(p_cost);
        let err = verifier.unseal(&dos_sealed).await.unwrap_err();
        assert!(
            matches!(err, SealError::Malformed(_)),
            "{label} must be rejected immediately as Malformed, got: {err:?}"
        );
    }

    // 7. Weak passphrase rejected at construction.
    assert_eq!(
        HybridMlKem768KeyProvider::new("short", MlKem768Keypair::generate()).unwrap_err(),
        SealError::WeakPassphrase
    );
}

#[test]
fn verify_access_token_pqc_only_rejects_classical_and_accepts_ml_dsa() {
    use hekatekey_identity::client::ScopeSet;
    use hekatekey_identity::token::{
        verify_access_token, AccessTokenClaims, AccessTokenGrant, TokenError, TokenSubjectKind,
        VerifyOptions, ACCESS_TOKEN_TYP,
    };
    use uuid::Uuid;

    let now = chrono::Utc::now();
    let es_key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let ml65_key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
    let ml87_key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa87).unwrap();

    let raw_jwks = json!({
        "keys": [
            es_key.public_jwk("es1").unwrap(),
            ml65_key.public_jwk("ml65").unwrap(),
            ml87_key.public_jwk("ml87").unwrap(),
        ]
    });
    let jwks: Jwks = serde_json::from_value(raw_jwks).unwrap();

    let claims = AccessTokenClaims::new(
        AccessTokenGrant {
            issuer: "https://id.example.test".into(),
            audience: "https://id.example.test".into(),
            kind: TokenSubjectKind::Client,
            subject: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            scopes: ScopeSet::empty(),
            client_id: "wsc_test".into(),
            role: None,
            family_id: None,
            ttl: chrono::Duration::minutes(5),
            more_audiences: Vec::new(),
            auth_time: None,
            acr: None,
            amr: None,
        },
        now,
    );
    let claims_val = serde_json::to_value(&claims).unwrap();
    let sign_token = |key: &JwsSigningKey, kid: &str| {
        key.sign(
            &json!({
                "alg": key.algorithm().as_str(),
                "kid": kid,
                "typ": ACCESS_TOKEN_TYP,
            }),
            &claims_val,
        )
        .unwrap()
    };

    let es256_token = sign_token(&es_key, "es1");
    let mldsa65_token = sign_token(&ml65_key, "ml65");
    let mldsa87_token = sign_token(&ml87_key, "ml87");

    let mut default_opts = VerifyOptions::new("https://id.example.test", "https://id.example.test");
    default_opts.now = now;
    assert!(verify_access_token(&es256_token, &jwks, &default_opts).is_ok());
    assert!(verify_access_token(&mldsa65_token, &jwks, &default_opts).is_ok());
    assert!(verify_access_token(&mldsa87_token, &jwks, &default_opts).is_ok());

    let mut pqc_opts = default_opts;
    pqc_opts.pqc_only = true;
    assert_eq!(
        verify_access_token(&es256_token, &jwks, &pqc_opts).unwrap_err(),
        TokenError::AlgorithmNotAllowed
    );
    assert!(verify_access_token(&mldsa65_token, &jwks, &pqc_opts).is_ok());
    assert!(verify_access_token(&mldsa87_token, &jwks, &pqc_opts).is_ok());
}
