//! The key a Keycloak realm signs SAML with, read from its export: Service
//! Providers have its certificate, so a migrated realm keeps signing with it.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::keycloak::certificate;
use super::xmldsig::{cert_pem_to_base64_body, SamlSigningAlgorithm, SamlXmlSigner};

/// The component type of a realm's keys.
pub const KEY_PROVIDER: &str = "org.keycloak.keys.KeyProvider";

/// A realm's key as exported, not sealed yet.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportedKey {
    /// From the certificate, so a repeated import names the same key.
    pub kid: String,
    pub certificate_pem: String,
    pub private_pkcs8: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for ExportedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportedKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// A component's setting: Keycloak keeps lists of strings.
fn setting<'a>(provider: &'a Value, name: &str) -> Option<&'a str> {
    let value = provider.get("config")?.get(name)?;
    value
        .as_str()
        .or_else(|| value.get(0)?.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// Whether Keycloak may sign with this provider's key by RS256.
fn signs(provider: &Value) -> bool {
    let kind = provider.get("providerId").and_then(Value::as_str);
    matches!(kind, Some("rsa" | "rsa-generated" | "java-keystore"))
        && setting(provider, "enabled") != Some("false")
        && setting(provider, "active") != Some("false")
        && setting(provider, "keyUse").is_none_or(|u| u.eq_ignore_ascii_case("sig"))
        && setting(provider, "algorithm").is_none_or(|alg| alg == "RS256")
}

/// The key Keycloak signs SAML with (`KeyManager.getActiveRsaKey`): the
/// active RS256 one of the highest priority. `None`: the export lists none.
/// `Err`: why it cannot be kept.
pub fn active_key(providers: &[Value]) -> Option<Result<ExportedKey, String>> {
    let id = |p: &Value| p.get("id").and_then(Value::as_str).map(str::to_string);
    let priority = |p: &Value| {
        setting(p, "priority")
            .and_then(|p| p.parse::<i64>().ok())
            .unwrap_or(0)
    };
    providers
        .iter()
        .filter(|p| signs(p))
        .min_by_key(|p| (std::cmp::Reverse(priority(p)), id(p)))
        .map(read)
}

fn read(provider: &Value) -> Result<ExportedKey, String> {
    let member = |name: &str| {
        setting(provider, name)
            .filter(|v| !v.chars().all(|c| c == '*'))
            .ok_or(format!("the export does not have its {name}"))
    };
    let private_pkcs8 = pkcs8(member("privateKey")?)?;
    let certificate_pem = certificate(member("certificate")?)?;
    // An RSA key of 2048 bits or more, and the certificate's.
    SamlXmlSigner::from_pkcs8_and_cert(
        SamlSigningAlgorithm::RsaSha256,
        &private_pkcs8,
        &certificate_pem,
    )
    .map_err(|e| e.to_string())?;
    let der = cert_pem_to_base64_body(&certificate_pem).map_err(|e| e.to_string())?;
    Ok(ExportedKey {
        kid: URL_SAFE_NO_PAD.encode(Sha256::digest(der)),
        certificate_pem,
        private_pkcs8,
    })
}

/// Keycloak writes a generated key as the bare base64 of its PKCS#8, and an
/// uploaded one as it was given.
fn pkcs8(raw: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let body = Zeroizing::new(
        raw.lines()
            .filter(|line| !line.starts_with("-----"))
            .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
            .collect::<String>(),
    );
    if raw.contains("BEGIN RSA PRIVATE KEY") || raw.contains("ENCRYPTED") {
        return Err(
            "its private key is not a plain PKCS#8 key: convert it with `openssl pkcs8 \
                    -topk8 -nocrypt`"
                .to_string(),
        );
    }
    STANDARD
        .decode(body.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| "its private key is not base64 or PEM".to_string())
}

#[cfg(test)]
mod tests {
    use super::super::keys::{generate_saml_signing_key, GeneratedSamlKey};
    use super::*;
    use serde_json::json;

    fn generated() -> GeneratedSamlKey {
        generate_saml_signing_key(chrono::Utc::now()).unwrap()
    }

    fn provider(key: &GeneratedSamlKey, id: &str, config: Value) -> Value {
        let mut all = json!({
            "privateKey": [STANDARD.encode(key.private_pkcs8.as_slice())],
            "certificate": [cert_pem_to_base64_body(&key.certificate_pem).unwrap()],
            "priority": ["100"],
        });
        all.as_object_mut()
            .unwrap()
            .extend(config.as_object().unwrap().clone());
        json!({ "id": id, "providerId": "rsa-generated", "config": all })
    }

    #[test]
    fn the_active_key_of_the_highest_priority_is_kept() {
        let (old, new) = (generated(), generated());
        let providers = [
            provider(&old, "a", json!({})),
            provider(&new, "b", json!({ "priority": ["200"], "keyUse": ["SIG"] })),
            provider(
                &old,
                "c",
                json!({ "priority": ["300"], "active": ["false"] }),
            ),
            provider(
                &old,
                "d",
                json!({ "priority": ["300"], "enabled": ["false"] }),
            ),
            provider(&old, "e", json!({ "priority": ["300"], "keyUse": ["ENC"] })),
            provider(
                &old,
                "f",
                json!({ "priority": ["300"], "algorithm": ["RS512"] }),
            ),
        ];
        let kept = active_key(&providers).unwrap().unwrap();
        assert_eq!(kept.private_pkcs8, new.private_pkcs8);
        assert_eq!(
            cert_pem_to_base64_body(&kept.certificate_pem).unwrap(),
            cert_pem_to_base64_body(&new.certificate_pem).unwrap()
        );
        assert!(!format!("{kept:?}").contains("private"));
        assert!(active_key(&[]).is_none());
        // The same priority: the lowest id, as Keycloak sorts them.
        let tie = [
            provider(&new, "b", json!({})),
            provider(&old, "a", json!({})),
        ];
        let kept = active_key(&tie).unwrap().unwrap();
        assert_eq!(kept.private_pkcs8, old.private_pkcs8);
    }

    #[test]
    fn a_key_that_cannot_be_kept_says_why() {
        let (key, other) = (generated(), generated());
        let cert = cert_pem_to_base64_body(&other.certificate_pem).unwrap();
        for (config, why) in [
            (json!({ "privateKey": ["**********"] }), "privateKey"),
            (json!({ "certificate": [] }), "certificate"),
            (json!({ "certificate": [cert] }), "not of this signing key"),
            (json!({ "privateKey": ["not a key"] }), "base64"),
            (
                json!({ "privateKey": ["-----BEGIN RSA PRIVATE KEY-----\nAA==\n-----END RSA PRIVATE KEY-----"] }),
                "PKCS#8",
            ),
        ] {
            let error = active_key(&[provider(&key, "a", config)])
                .unwrap()
                .unwrap_err();
            assert!(error.contains(why), "{error}");
        }
    }
}
