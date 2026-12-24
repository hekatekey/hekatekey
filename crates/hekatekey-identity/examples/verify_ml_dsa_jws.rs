//! Verify an ML-DSA compact JWS against an `AKP` JWK with the RustCrypto
//! `ml-dsa` crate, an implementation independent of the aws-lc-rs code that
//! Hekatekey signs with. Used by `scripts/smoke-e2e.py`, since Python's
//! `cryptography` package cannot verify ML-DSA yet.
//!
//! `cargo run -q -p hekatekey-identity --example verify_ml_dsa_jws -- <jwk.json> <token>`
//!
//! Exits 0 and prints the `alg` when the signature verifies, 1 otherwise.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ml_dsa::{MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey};
use serde_json::Value;

fn verify<P: MlDsaParams>(pk: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (pk.try_into(), Signature::<P>::try_from(sig)) else {
        return false;
    };
    VerifyingKey::<P>::decode(&pk).verify_with_context(input, &[], &sig)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, jwk_path, token] = args.as_slice() else {
        eprintln!("usage: verify_ml_dsa_jws <jwk.json> <token>");
        std::process::exit(2);
    };
    let jwk: Value = serde_json::from_str(&std::fs::read_to_string(jwk_path).unwrap()).unwrap();
    let (input, sig_b64) = token.rsplit_once('.').expect("compact JWS");
    let header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(input.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    let alg = header["alg"].as_str().unwrap_or_default();
    let pk = URL_SAFE_NO_PAD
        .decode(jwk["pub"].as_str().unwrap_or_default())
        .unwrap_or_default();
    let sig = URL_SAFE_NO_PAD.decode(sig_b64).unwrap_or_default();
    let ok = jwk["kty"] == "AKP"
        && jwk["alg"] == alg
        && match alg {
            "ML-DSA-65" => verify::<MlDsa65>(&pk, input.as_bytes(), &sig),
            "ML-DSA-87" => verify::<MlDsa87>(&pk, input.as_bytes(), &sig),
            _ => false,
        };
    if ok {
        println!("{alg}");
    } else {
        eprintln!("{alg}: signature does not verify");
        std::process::exit(1);
    }
}
