//! JWS sign / verify throughput per algorithm, and token sizes.
//!
//! `cargo bench -p hekatekey-identity --bench jws`
//!
//! - "aws-lc-rs": Hekatekey's production path (`JwsSigningKey::sign`, then
//!   `CompactJws::parse` + `verify` against the published JWK), for ES256,
//!   RS256 (2048-bit), EdDSA (Ed25519), ML-DSA-65 and ML-DSA-87.
//! - "rustcrypto": the RustCrypto `ml-dsa` crate (dev-dependency) signing
//!   and verifying the same signing input, ML-DSA only: the workspace has
//!   no second classical implementation.
//!
//! Before the timings, the size of a compact access-token-shaped JWS per
//! algorithm is printed to stderr.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use hekatekey_identity::jose::{
    parse_public_jwk_set, test_rsa_pkcs8, CompactJws, JwsAlgorithm, JwsSigningKey, VerificationKeys,
};
use serde_json::{json, Value};

fn claims() -> Value {
    json!({
        "iss": "https://id.example.com",
        "sub": "6f1c2a4e-1d1b-4f7a-9a51-1f0c3c2b8e11",
        "aud": "https://api.example.com",
        "client_id": "6f1c2a4e-1d1b-4f7a-9a51-1f0c3c2b8e12",
        "scope": "openid profile email",
        "iat": 1_798_000_000u64,
        "exp": 1_798_000_600u64,
        "jti": "0b6f9c3e-6c55-4c8a-9a0f-5a1f8a3c2d10",
    })
}

fn keys() -> Vec<(JwsAlgorithm, JwsSigningKey)> {
    vec![
        (
            JwsAlgorithm::Es256,
            JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap(),
        ),
        (
            JwsAlgorithm::Rs256,
            JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap(),
        ),
        (
            JwsAlgorithm::EdDsa,
            JwsSigningKey::generate_ed25519().unwrap(),
        ),
        (
            JwsAlgorithm::MlDsa65,
            JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap(),
        ),
        (
            JwsAlgorithm::MlDsa87,
            JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa87).unwrap(),
        ),
    ]
}

fn bench(c: &mut Criterion) {
    let header = json!({ "kid": "k1", "typ": "at+jwt" });
    let claims = claims();
    eprintln!("compact JWS size (same header and claims):");
    let mut sign = c.benchmark_group("sign");
    let mut prepared = Vec::new();
    for (alg, key) in keys() {
        let token = key.sign(&header, &claims).unwrap();
        let jwk = key.public_jwk("k1").unwrap();
        let sig_len = URL_SAFE_NO_PAD
            .decode(token.rsplit_once('.').unwrap().1)
            .unwrap()
            .len();
        eprintln!(
            "  {alg:<10} token {:>6} bytes, signature {:>5} bytes, JWK {:>5} bytes",
            token.len(),
            sig_len,
            serde_json::to_string(&jwk).unwrap().len()
        );
        sign.bench_function(BenchmarkId::new("aws-lc-rs", alg), |b| {
            b.iter(|| key.sign(&header, &claims).unwrap())
        });
        prepared.push((alg, token, jwk));
    }
    sign.finish();

    let mut verify = c.benchmark_group("verify");
    for (alg, token, jwk) in &prepared {
        let set = parse_public_jwk_set(&json!({ "keys": [jwk] })).unwrap();
        verify.bench_function(BenchmarkId::new("aws-lc-rs", alg), |b| {
            b.iter(|| {
                CompactJws::parse(token)
                    .unwrap()
                    .verify(VerificationKeys::Public(&set), &[*alg])
                    .unwrap()
            })
        });
    }
    verify.finish();

    rustcrypto::bench(c, &prepared);
}

mod rustcrypto {
    use super::*;
    use ml_dsa::{Keypair, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey, VerifyingKey};

    fn one<P: MlDsaParams>(c: &mut Criterion, alg: JwsAlgorithm, token: &str) {
        let seed = [7u8; 32];
        let sk = SigningKey::<P>::from_seed(&seed.into());
        let input = token.rsplit_once('.').unwrap().0.as_bytes().to_vec();
        let expanded = sk.expanded_key();
        c.benchmark_group("sign")
            .bench_function(BenchmarkId::new("rustcrypto", alg), |b| {
                b.iter(|| expanded.sign_deterministic(&input, &[]).unwrap())
            });
        let sig: Signature<P> = expanded.sign_deterministic(&input, &[]).unwrap();
        let vk: VerifyingKey<P> = sk.verifying_key();
        c.benchmark_group("verify")
            .bench_function(BenchmarkId::new("rustcrypto", alg), |b| {
                b.iter(|| assert!(vk.verify_with_context(&input, &[], &sig)))
            });
    }

    pub fn bench(c: &mut Criterion, prepared: &[(JwsAlgorithm, String, Value)]) {
        for (alg, token, _) in prepared {
            match alg {
                JwsAlgorithm::MlDsa65 => one::<MlDsa65>(c, *alg, token),
                JwsAlgorithm::MlDsa87 => one::<MlDsa87>(c, *alg, token),
                _ => {}
            }
        }
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
