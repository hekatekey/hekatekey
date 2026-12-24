//! NIST ACVP known-answer tests for the post-quantum primitives Hekatekey
//! uses, run against both implementations in the dependency tree:
//!
//! - aws-lc-rs (production ML-DSA backend, via `hekatekey_identity::pqc`)
//! - RustCrypto `ml-dsa` (dev-dependency) and `ml-kem` (production ML-KEM)
//!
//! plus cross-implementation checks: every PQC JWS algorithm signed by one
//! backend must verify under the other.
//!
//! Vectors: a trimmed subset of NIST's ACVP-Server `internalProjection.json`
//! files, see `tests/vectors/README.md` for source, commit and licence.

#![allow(deprecated)] // expanded-key encodings: the ACVP vectors carry them

use std::path::PathBuf;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_identity::jose::{
    parse_public_jwk_set, CompactJws, JwsAlgorithm, JwsSigningKey, VerificationKeys,
};
use hekatekey_identity::pqc::{ml_dsa_verify, MlDsaKeyPair, MlDsaVariant};
use serde_json::{json, Value};

fn vectors(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
    let s = value.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn variant(group: &Value) -> MlDsaVariant {
    match group["parameterSet"].as_str().unwrap() {
        "ML-DSA-65" => MlDsaVariant::MlDsa65,
        "ML-DSA-87" => MlDsaVariant::MlDsa87,
        other => panic!("unexpected parameter set {other}"),
    }
}

fn groups(file: &Value) -> impl Iterator<Item = (&Value, &Value)> {
    file["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["tests"].as_array().unwrap().iter().map(move |t| (g, t)))
}

/// FIPS 204 Algorithm 2 message prefix for the pure (non-pre-hash) external
/// interface: `M' = 0 || len(ctx) || ctx || M`.
fn external_prefix(ctx: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8, u8::try_from(ctx.len()).unwrap()];
    out.extend_from_slice(ctx);
    out
}

// ── RustCrypto ML-DSA helpers (generic over the parameter set) ───────────

mod rc {
    use ml_dsa::{
        ExpandedSigningKey, Keypair, MlDsaParams, Signature, SigningKey, VerifyingKey, B32,
    };

    pub fn pk_from_seed<P: MlDsaParams>(seed: &[u8]) -> Vec<u8> {
        let seed: [u8; 32] = seed.try_into().unwrap();
        SigningKey::<P>::from_seed(&seed.into())
            .verifying_key()
            .encode()
            .to_vec()
    }

    pub fn sign_internal<P: MlDsaParams>(sk: &[u8], parts: &[&[u8]], rnd: &[u8]) -> Vec<u8> {
        let sk = ExpandedSigningKey::<P>::from_expanded(sk.try_into().unwrap());
        let rnd: B32 = <[u8; 32]>::try_from(rnd).unwrap().into();
        sk.sign_internal(parts, &rnd).encode().to_vec()
    }

    pub fn sign_seed<P: MlDsaParams>(seed: &[u8; 32], msg: &[u8]) -> Vec<u8> {
        SigningKey::<P>::from_seed(&(*seed).into())
            .expanded_key()
            .sign_deterministic(msg, &[])
            .unwrap()
            .encode()
            .to_vec()
    }

    pub fn verify<P: MlDsaParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
        let Ok(pk) = pk.try_into() else {
            return false;
        };
        let Ok(sig) = Signature::<P>::try_from(sig) else {
            return false;
        };
        VerifyingKey::<P>::decode(&pk).verify_with_context(msg, ctx, &sig)
    }
}

fn rc_pk_from_seed(v: MlDsaVariant, seed: &[u8]) -> Vec<u8> {
    match v {
        MlDsaVariant::MlDsa65 => rc::pk_from_seed::<ml_dsa::MlDsa65>(seed),
        MlDsaVariant::MlDsa87 => rc::pk_from_seed::<ml_dsa::MlDsa87>(seed),
    }
}

fn rc_verify(v: MlDsaVariant, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match v {
        MlDsaVariant::MlDsa65 => rc::verify::<ml_dsa::MlDsa65>(pk, msg, ctx, sig),
        MlDsaVariant::MlDsa87 => rc::verify::<ml_dsa::MlDsa87>(pk, msg, ctx, sig),
    }
}

// ── ML-DSA ───────────────────────────────────────────────────────────────

#[test]
fn acvp_ml_dsa_keygen_both_backends() {
    let file = vectors("ml-dsa-keygen.json");
    let mut n = 0;
    for (g, t) in groups(&file) {
        let v = variant(g);
        let seed: [u8; 32] = hex(&t["seed"]).try_into().unwrap();
        let pk = hex(&t["pk"]);
        assert_eq!(
            MlDsaKeyPair::from_seed(v, &seed)
                .unwrap()
                .public_key_bytes(),
            pk.as_slice(),
            "aws-lc-rs keyGen tcId {}",
            t["tcId"]
        );
        assert_eq!(
            rc_pk_from_seed(v, &seed),
            pk,
            "RustCrypto keyGen tcId {}",
            t["tcId"]
        );
        n += 1;
    }
    assert_eq!(n, 6);
}

#[test]
fn acvp_ml_dsa_siggen_rustcrypto_exact_and_aws_lc_verifies() {
    let file = vectors("ml-dsa-siggen.json");
    let mut n = 0;
    for (g, t) in groups(&file) {
        let v = variant(g);
        let sk = hex(&t["sk"]);
        let pk = hex(&t["pk"]);
        let msg = hex(&t["message"]);
        let ctx = hex(&t["context"]);
        let expected = hex(&t["signature"]);
        let rnd = if g["deterministic"].as_bool().unwrap() {
            vec![0u8; 32]
        } else {
            hex(&t["rnd"])
        };
        let prefix = external_prefix(&ctx);
        let parts: [&[u8]; 2] = [&prefix, &msg];
        let sig = match v {
            MlDsaVariant::MlDsa65 => rc::sign_internal::<ml_dsa::MlDsa65>(&sk, &parts, &rnd),
            MlDsaVariant::MlDsa87 => rc::sign_internal::<ml_dsa::MlDsa87>(&sk, &parts, &rnd),
        };
        assert_eq!(sig, expected, "RustCrypto sigGen tcId {}", t["tcId"]);
        // aws-lc-rs cannot take caller randomness (it always hedges), so its
        // half of sigGen is: the expected signature verifies under aws-lc.
        assert!(
            aws_verify_ctx(v, &pk, &msg, &ctx, &expected),
            "aws-lc-rs verify of sigGen tcId {}",
            t["tcId"]
        );
        n += 1;
    }
    assert_eq!(n, 8);
}

#[test]
fn acvp_ml_dsa_sigver_both_backends() {
    let file = vectors("ml-dsa-sigver.json");
    let (mut pass, mut fail) = (0, 0);
    for (g, t) in groups(&file) {
        let v = variant(g);
        let pk = hex(&t["pk"]);
        let msg = hex(&t["message"]);
        let ctx = hex(&t["context"]);
        let sig = hex(&t["signature"]);
        let expected = t["testPassed"].as_bool().unwrap();
        assert_eq!(
            aws_verify_ctx(v, &pk, &msg, &ctx, &sig),
            expected,
            "aws-lc-rs sigVer tcId {} ({})",
            t["tcId"],
            t["reason"]
        );
        assert_eq!(
            rc_verify(v, &pk, &msg, &ctx, &sig),
            expected,
            "RustCrypto sigVer tcId {} ({})",
            t["tcId"],
            t["reason"]
        );
        if expected {
            pass += 1
        } else {
            fail += 1
        }
    }
    assert!(pass > 0 && fail > 0);
}

/// aws-lc-rs ML-DSA verification with a FIPS 204 context string.
fn aws_verify_ctx(v: MlDsaVariant, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.is_empty() {
        // The production path (JWS: empty context, stable aws-lc-rs API).
        return ml_dsa_verify(v, pk, msg, sig);
    }
    // Non-empty contexts need aws-lc-rs's `unstable` PqdsaVerifier (enabled
    // for tests only through the dev-dependency).
    use aws_lc_rs::signature::{ParsedPublicKey, PqdsaVerifier, ML_DSA_65, ML_DSA_87};
    let alg = match v {
        MlDsaVariant::MlDsa65 => &ML_DSA_65,
        MlDsaVariant::MlDsa87 => &ML_DSA_87,
    };
    let Ok(parsed) = ParsedPublicKey::new(alg, pk) else {
        return false;
    };
    let Ok(verifier) = PqdsaVerifier::new(&parsed) else {
        return false;
    };
    verifier.verify_with_context(msg, ctx, sig).is_ok()
}

// ── Cross-implementation JWS ─────────────────────────────────────────────

#[test]
fn ml_dsa_jws_signed_by_aws_lc_verifies_under_rustcrypto_and_back() {
    for (alg, v) in [
        (JwsAlgorithm::MlDsa65, MlDsaVariant::MlDsa65),
        (JwsAlgorithm::MlDsa87, MlDsaVariant::MlDsa87),
    ] {
        // aws-lc-rs signs (production path) -> RustCrypto verifies.
        let key = JwsSigningKey::generate_ml_dsa(alg).unwrap();
        let jwk = key.public_jwk("k1").unwrap();
        let pk = URL_SAFE_NO_PAD
            .decode(jwk["pub"].as_str().unwrap())
            .unwrap();
        let token = key
            .sign(
                &json!({ "kid": "k1" }),
                &json!({ "sub": "ada", "iss": "x" }),
            )
            .unwrap();
        let (input, sig_b64) = token.rsplit_once('.').unwrap();
        let sig = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
        assert!(rc_verify(v, &pk, input.as_bytes(), &[], &sig), "{alg}");
        assert!(!rc_verify(v, &pk, b"tampered", &[], &sig), "{alg}");

        // RustCrypto signs from the same kind of stored 32-byte seed ->
        // Hekatekey's JWKS verifier (aws-lc-rs) accepts it.
        let seed = hekatekey_identity::pqc::generate_ml_dsa_seed();
        let pair = MlDsaKeyPair::from_seed(v, &seed).unwrap();
        assert_eq!(rc_pk_from_seed(v, seed.as_ref()), pair.public_key_bytes());
        let pub_b64 = URL_SAFE_NO_PAD.encode(pair.public_key_bytes());
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({ "alg": alg.as_str(), "kid": "k2", "typ": "JWT" })).unwrap(),
        );
        let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"ada"}"#);
        let input = format!("{header}.{payload}");
        let sig = match v {
            MlDsaVariant::MlDsa65 => rc::sign_seed::<ml_dsa::MlDsa65>(&seed, input.as_bytes()),
            MlDsaVariant::MlDsa87 => rc::sign_seed::<ml_dsa::MlDsa87>(&seed, input.as_bytes()),
        };
        let compact = format!("{input}.{}", URL_SAFE_NO_PAD.encode(&sig));
        let jwks = parse_public_jwk_set(&json!({ "keys": [{
            "kty": "AKP", "alg": alg.as_str(), "kid": "k2", "pub": pub_b64, "use": "sig"
        }]}))
        .unwrap();
        let parsed = CompactJws::parse(&compact).unwrap();
        assert_eq!(
            parsed
                .verify(VerificationKeys::Public(&jwks), &[alg])
                .unwrap(),
            alg
        );
        // And the Hekatekey signer over the same seed verifies under RustCrypto.
        let ours = pair.sign(input.as_bytes()).unwrap();
        assert!(rc_verify(
            v,
            pair.public_key_bytes(),
            input.as_bytes(),
            &[],
            &ours
        ));
    }
}

// ── ML-KEM-768 ───────────────────────────────────────────────────────────

mod kem {
    use ml_kem::{
        Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem768,
    };

    pub fn keygen(d: &[u8], z: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(d);
        seed[32..].copy_from_slice(z);
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
        (
            dk.encapsulation_key().to_bytes().to_vec(),
            dk.to_expanded_bytes().to_vec(),
        )
    }

    pub fn encap(ek: &[u8], m: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let ek = EncapsulationKey::<MlKem768>::new(ek.try_into().unwrap()).unwrap();
        let (c, k) = ek.encapsulate_deterministic(m.try_into().unwrap());
        (c.to_vec(), k.to_vec())
    }

    pub fn decap(dk: &[u8], c: &[u8]) -> Vec<u8> {
        let dk = DecapsulationKey::<MlKem768>::from_expanded_bytes(dk.try_into().unwrap()).unwrap();
        dk.decapsulate(c.try_into().unwrap()).to_vec()
    }
}

fn aws_decap(dk: &[u8], c: &[u8]) -> Vec<u8> {
    use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
    let dk = DecapsulationKey::new(&ML_KEM_768, dk).unwrap();
    dk.decapsulate(Ciphertext::from(c))
        .unwrap()
        .as_ref()
        .to_vec()
}

#[test]
fn acvp_ml_kem_768_keygen() {
    let file = vectors("ml-kem-keygen.json");
    let mut n = 0;
    for (_, t) in groups(&file) {
        let (ek, dk) = kem::keygen(&hex(&t["d"]), &hex(&t["z"]));
        assert_eq!(ek, hex(&t["ek"]), "keyGen ek tcId {}", t["tcId"]);
        assert_eq!(dk, hex(&t["dk"]), "keyGen dk tcId {}", t["tcId"]);
        // The expanded key RustCrypto derives from Hekatekey's stored seed form
        // is accepted by aws-lc-rs as well.
        assert!(aws_lc_rs::kem::DecapsulationKey::new(&aws_lc_rs::kem::ML_KEM_768, &dk).is_ok());
        n += 1;
    }
    assert_eq!(n, 3);
}

#[test]
fn acvp_ml_kem_768_encap_decap_both_backends() {
    let file = vectors("ml-kem-encapdecap.json");
    let (mut enc, mut dec) = (0, 0);
    for (g, t) in groups(&file) {
        let dk = hex(&t["dk"]);
        let c = hex(&t["c"]);
        let k = hex(&t["k"]);
        match g["function"].as_str().unwrap() {
            "encapsulation" => {
                let (c2, k2) = kem::encap(&hex(&t["ek"]), &hex(&t["m"]));
                assert_eq!((c2, k2), (c.clone(), k.clone()), "encap tcId {}", t["tcId"]);
                enc += 1;
            }
            _ => dec += 1,
        }
        // Decapsulation (valid and implicitly rejected ciphertexts alike)
        // yields the vector's K under both backends.
        assert_eq!(
            kem::decap(&dk, &c),
            k,
            "RustCrypto decap tcId {}",
            t["tcId"]
        );
        assert_eq!(aws_decap(&dk, &c), k, "aws-lc-rs decap tcId {}", t["tcId"]);
    }
    assert_eq!((enc, dec), (3, 10));
}

#[test]
fn ml_kem_768_cross_backend_encapsulation() {
    use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};
    let kp = hekatekey_identity::pqc::MlKem768Keypair::generate();
    let (ek, dk) = {
        let seed = kp.seed();
        kem::keygen(&seed[..32], &seed[32..])
    };
    // aws-lc-rs encapsulates to Hekatekey's (RustCrypto) key; RustCrypto decapsulates.
    let (c, k) = EncapsulationKey::new(&ML_KEM_768, &ek)
        .unwrap()
        .encapsulate()
        .unwrap();
    assert_eq!(kem::decap(&dk, c.as_ref()), k.as_ref());
    // RustCrypto encapsulates; aws-lc-rs decapsulates.
    let (c2, k2) = kem::encap(&ek, &[7u8; 32]);
    assert_eq!(aws_decap(&dk, &c2), k2);
}
