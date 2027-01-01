//! The passkeys, security keys and recovery codes of a Keycloak user, read
//! from the `credentialData` and `secretData` of their credentials
//! (`WebAuthnCredentialModel`, `RecoveryAuthnCodesCredentialModel`), for the
//! import of a realm and for the Admin API.
//!
//! A passkey works here only when the server's RP id is the one it was made
//! for: authenticators answer to no other. Neither Keycloak's data nor this
//! module can tell which one that was.

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use hekatekey_core::Error;
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::keycloak_import::{CredentialExport, Finding, ImportSummary, Severity};
use crate::mfa::generate_totp_enrollment;
use crate::recovery_codes::{keycloak_hash, MAX_IMPORTED_CODES};
use crate::webauthn::{
    encode_cose_public_key, sanitize_transports, CoseAlgorithm, CosePublicKey,
    NewWebAuthnCredential, MAX_CREDENTIAL_ID_LEN, MAX_PASSKEY_LABEL_LEN,
};

/// Keycloak's type of a security key used as a second factor.
pub const WEBAUTHN: &str = "webauthn";
/// Keycloak's type of a passkey used without a password.
pub const WEBAUTHN_PASSWORDLESS: &str = "webauthn-passwordless";
/// Keycloak's type of a set of recovery codes.
pub const RECOVERY_CODES: &str = "recovery-authn-codes";

/// The most passkeys of one user an import takes.
pub const MAX_IMPORTED_PASSKEYS: usize = 50;

/// Longer than any COSE key [`CosePublicKey`] reads: RSA with 8192 bits.
const MAX_COSE_KEY_LEN: usize = 2048;

/// A passkey of another server, for an account that may not exist yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedPasskey {
    pub credential_id: Vec<u8>,
    pub public_key_cose: Vec<u8>,
    pub algorithm: CoseAlgorithm,
    pub sign_count: u32,
    pub transports: Vec<String>,
    pub label: String,
    /// Whether it was `webauthn-passwordless`: only such a one signs in
    /// without a password. Either is a second factor.
    pub passwordless: bool,
}

impl ImportedPasskey {
    /// As it is stored for `account_id`. Keycloak does not keep whether it is
    /// backed up: the first sign-in with it says.
    pub fn for_account(&self, account_id: Uuid) -> NewWebAuthnCredential {
        NewWebAuthnCredential {
            account_id,
            credential_id: self.credential_id.clone(),
            public_key_cose: self.public_key_cose.clone(),
            algorithm: self.algorithm,
            sign_count: self.sign_count,
            transports: self.transports.clone(),
            label: self.label.clone(),
            passwordless: self.passwordless,
            backup_eligible: false,
            backup_state: false,
        }
    }
}

/// What became of the passkeys an import had for one account. Only an account
/// the import creates gets them: one its user removed does not come back when
/// the same file is imported again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PasskeysImported {
    pub imported: usize,
    /// Not imported: another account has them.
    pub elsewhere: usize,
    /// Not imported: the account was there before, and has not these.
    pub left_out: usize,
}

impl PasskeysImported {
    /// Add it to the `summary` of the import, as of `subject`.
    pub fn tell(self, subject: &str, summary: &mut ImportSummary) {
        summary.passkeys_imported += self.imported;
        let mut skipped = |count: usize, why: &str| {
            if count > 0 {
                summary.findings.push(Finding {
                    severity: Severity::Skipped,
                    subject: subject.to_string(),
                    message: format!("{count} passkey(s) not imported: {why}"),
                });
            }
        };
        skipped(self.elsewhere, "another account has them");
        skipped(
            self.left_out,
            "only an account the import creates gets them",
        );
    }
}

/// Say in the `summary` of an import that `subject`, who was there before and
/// has no second factor of this kind, does not get the one of the export: they
/// may have removed it here.
pub fn tell_left_out(subject: &str, summary: &mut ImportSummary) {
    summary.findings.push(Finding {
        severity: Severity::Skipped,
        subject: subject.to_string(),
        message: "TOTP and recovery codes not imported: only an account the import creates gets \
                  them"
            .to_string(),
    });
}

/// What a store keeps of an imported second factor other than passkeys.
pub struct MfaToStore {
    pub secret_base32: Zeroizing<String>,
    /// Whether the user has the secret. If not it is random and nobody was
    /// ever shown it: recovery codes belong to an enrollment, and this one
    /// stays unconfirmed until the user enrolls an authenticator app.
    pub confirmed: bool,
}

/// The enrollment to store for a user who had the TOTP secret `totp` and, if
/// `has_recovery_codes`, recovery codes. `None` when they had neither.
pub fn mfa_to_store(
    totp: Option<&str>,
    has_recovery_codes: bool,
) -> Result<Option<MfaToStore>, Error> {
    // The account's name is only in the QR code, which nobody is shown.
    let unknown = || generate_totp_enrollment("import");
    Ok(match totp {
        Some(secret) => Some(MfaToStore {
            secret_base32: Zeroizing::new(secret.to_string()),
            confirmed: true,
        }),
        None if has_recovery_codes => Some(MfaToStore {
            secret_base32: Zeroizing::new(unknown()?.secret_base32.clone()),
            confirmed: false,
        }),
        None => None,
    })
}

/// Base64 in any of the forms Keycloak writes or reads: standard (ids and
/// hashes, with line breaks or not) or URL-safe (public keys), padded or not.
fn decode(text: &str, what: &str) -> Result<Vec<u8>, String> {
    let standard: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    STANDARD_NO_PAD
        .decode(standard)
        .map_err(|_| format!("{what} is not base64"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebAuthnData {
    credential_id: String,
    credential_public_key: String,
    #[serde(default)]
    aaguid: Option<String>,
    #[serde(default)]
    counter: i64,
    #[serde(default)]
    transports: Option<Vec<String>>,
}

/// A Keycloak `webauthn` or `webauthn-passwordless` credential. Errors never
/// quote it.
pub fn passkey_from_keycloak(credential: &CredentialExport) -> Result<ImportedPasskey, String> {
    let data: WebAuthnData =
        serde_json::from_str(credential.credential_data.as_deref().unwrap_or(""))
            .map_err(|_| "unreadable credentialData".to_string())?;
    let credential_id = decode(&data.credential_id, "credentialId")?;
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_LEN {
        return Err(format!(
            "credentialId is not 1 to {MAX_CREDENTIAL_ID_LEN} bytes"
        ));
    }
    // Not kept, but one that is not an id says the rest is damaged too.
    if let Some(aaguid) = data.aaguid.as_deref().filter(|id| !id.is_empty()) {
        Uuid::parse_str(aaguid).map_err(|_| "aaguid is not a UUID".to_string())?;
    }
    let cose = decode(&data.credential_public_key, "credentialPublicKey")?;
    if cose.len() > MAX_COSE_KEY_LEN {
        return Err("credentialPublicKey is too long".to_string());
    }
    let key = CosePublicKey::from_cbor(&cose).map_err(|e| format!("credentialPublicKey: {e}"))?;
    let sign_count =
        u32::try_from(data.counter).map_err(|_| "counter is out of range".to_string())?;
    let label: String = credential
        .user_label
        .as_deref()
        .map(str::trim)
        .filter(|label| !label.is_empty())
        .unwrap_or("Passkey")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_PASSKEY_LABEL_LEN)
        .collect();
    Ok(ImportedPasskey {
        credential_id,
        public_key_cose: encode_cose_public_key(&key),
        algorithm: key.algorithm(),
        sign_count,
        transports: sanitize_transports(&data.transports.unwrap_or_default()),
        label,
        passwordless: credential.kind == WEBAUTHN_PASSWORDLESS,
    })
}

#[derive(Deserialize)]
struct RecoverySecret {
    codes: Vec<RecoveryCode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryCode {
    encoded_hashed_value: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct RecoveryData {
    algorithm: Option<String>,
    hash_iterations: Option<i64>,
}

/// The unused codes of a Keycloak `recovery-authn-codes` credential, in the
/// form [`crate::mfa::verify_backup_code_hash`] checks. Keycloak takes a used
/// code out of the list, so an empty one is a set that was used up. Errors
/// never quote it.
pub fn recovery_codes_from_keycloak(credential: &CredentialExport) -> Result<Vec<String>, String> {
    let secret: RecoverySecret =
        serde_json::from_str(credential.secret_data.as_deref().unwrap_or(""))
            .map_err(|_| "unreadable secretData".to_string())?;
    let data: RecoveryData =
        serde_json::from_str(credential.credential_data.as_deref().unwrap_or("{}"))
            .map_err(|_| "unreadable credentialData".to_string())?;
    // `RS512` is what versions before 26.2 called the same SHA-512.
    if !matches!(
        data.algorithm.as_deref(),
        None | Some("SHA-512") | Some("RS512")
    ) {
        return Err("only codes hashed with SHA-512".to_string());
    }
    if data
        .hash_iterations
        .is_some_and(|times| !(0..=1).contains(&times))
    {
        return Err("only codes hashed once".to_string());
    }
    if secret.codes.len() > MAX_IMPORTED_CODES {
        return Err(format!("more than {MAX_IMPORTED_CODES} codes"));
    }
    let mut hashes: Vec<String> = Vec::with_capacity(secret.codes.len());
    for code in &secret.codes {
        let hash = keycloak_hash(&decode(&code.encoded_hashed_value, "a code's hash")?)?;
        // The same code twice would be a code that works twice.
        if !hashes.contains(&hash) {
            hashes.push(hash);
        }
    }
    Ok(hashes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mfa::verify_backup_code_hash;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha512};

    fn credential(kind: &str, secret: Value, data: Value) -> CredentialExport {
        CredentialExport {
            kind: kind.to_string(),
            secret_data: Some(secret.to_string()),
            credential_data: Some(data.to_string()),
            ..CredentialExport::default()
        }
    }

    fn key() -> CosePublicKey {
        CosePublicKey::Es256 {
            x: [0xfb; 32],
            y: [0xff; 32],
        }
    }

    fn webauthn(change: Value) -> CredentialExport {
        let mut data = json!({
            "aaguid": "adce0002-35bc-c60a-648b-0b25f1f05503",
            "credentialId": STANDARD.encode([0xfb, 0xff, 1, 2]),
            "counter": 7,
            "credentialPublicKey": URL_SAFE_NO_PAD.encode(encode_cose_public_key(&key())),
            "attestationStatementFormat": "none",
            "transports": ["internal", "hybrid", "carrier-pigeon"],
        });
        data.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        credential(WEBAUTHN, json!({}), data)
    }

    #[test]
    fn a_passkey_keeps_its_id_key_counter_and_label() {
        let mut own = webauthn(json!({}));
        own.user_label = Some("  Ada's\u{7} phone ".into());
        let passkey = passkey_from_keycloak(&own).unwrap();
        assert_eq!(passkey.credential_id, [0xfb, 0xff, 1, 2]);
        assert_eq!(
            CosePublicKey::from_cbor(&passkey.public_key_cose).unwrap(),
            key()
        );
        assert_eq!(passkey.algorithm, CoseAlgorithm::Es256);
        assert_eq!(passkey.sign_count, 7);
        assert_eq!(passkey.transports, ["internal", "hybrid"]);
        assert_eq!(passkey.label, "Ada's phone");
        let account = Uuid::now_v7();
        let stored = passkey.for_account(account);
        assert_eq!(
            (stored.account_id, stored.sign_count, stored.backup_state),
            (account, 7, false)
        );
    }

    #[test]
    fn what_a_passkey_need_not_say_has_a_default() {
        let bare = webauthn(json!({ "aaguid": null, "transports": null }));
        let passkey = passkey_from_keycloak(&bare).unwrap();
        assert_eq!(passkey.label, "Passkey");
        assert!(passkey.transports.is_empty());
        let mut long = webauthn(json!({}));
        long.user_label = Some("é".repeat(MAX_PASSKEY_LABEL_LEN + 5));
        let label = passkey_from_keycloak(&long).unwrap().label;
        assert_eq!(label.chars().count(), MAX_PASSKEY_LABEL_LEN);
    }

    #[test]
    fn a_damaged_passkey_is_refused_without_being_quoted() {
        let es384 = cose_with_algorithm(-35);
        for change in [
            json!({ "credentialId": "" }),
            json!({ "credentialId": "hidden!" }),
            json!({ "credentialId": STANDARD.encode(vec![1; MAX_CREDENTIAL_ID_LEN + 1]) }),
            json!({ "credentialPublicKey": "hidden" }),
            json!({ "credentialPublicKey": URL_SAFE_NO_PAD.encode(vec![0; 5000]) }),
            json!({ "credentialPublicKey": URL_SAFE_NO_PAD.encode(es384) }),
            json!({ "counter": -1 }),
            json!({ "counter": 4_294_967_296_i64 }),
            json!({ "aaguid": "hidden" }),
            json!({ "credentialId": 5 }),
        ] {
            let error = passkey_from_keycloak(&webauthn(change.clone())).unwrap_err();
            assert!(!error.contains("hidden"), "{change}: {error}");
        }
        assert!(passkey_from_keycloak(&CredentialExport::default()).is_err());
    }

    fn cose_with_algorithm(alg: i64) -> Vec<u8> {
        use crate::webauthn::cbor::{decode_exact, encode, CborValue};
        let CborValue::Map(mut map) = decode_exact(&encode_cose_public_key(&key())).unwrap() else {
            unreachable!("a COSE key is a map")
        };
        // Label 3 is the algorithm.
        for (label, own) in &mut map {
            if label.as_i64() == Some(3) {
                *own = CborValue::Integer(alg.into());
            }
        }
        encode(&CborValue::Map(map))
    }

    fn codes(codes: &[&str], data: Value) -> CredentialExport {
        let codes: Vec<Value> = codes
            .iter()
            .enumerate()
            .map(|(at, code)| {
                json!({
                    "number": at + 1,
                    "encodedHashedValue": STANDARD.encode(Sha512::digest(code.as_bytes())),
                })
            })
            .collect();
        credential(RECOVERY_CODES, json!({ "codes": codes }), data)
    }

    #[test]
    fn the_unused_recovery_codes_keep_working() {
        for algorithm in [json!("SHA-512"), json!("RS512"), Value::Null] {
            let own = codes(
                &["ABCDEFGH1234", "ZZZZYYYY9999", "ABCDEFGH1234"],
                json!({ "hashIterations": null, "algorithm": algorithm,
                        "remaining": 3, "total": 12 }),
            );
            let hashes = recovery_codes_from_keycloak(&own).unwrap();
            assert_eq!(hashes.len(), 2);
            assert!(verify_backup_code_hash("ABCD-EFGH-1234", &hashes[0]));
            assert!(verify_backup_code_hash("zzzzyyyy9999", &hashes[1]));
            assert!(!verify_backup_code_hash("ABCD-EFGH-1234", &hashes[1]));
            assert!(!hashes[0].contains("ABCDEFGH1234"));
        }
        let used_up = codes(&[], json!({ "algorithm": "SHA-512" }));
        assert!(recovery_codes_from_keycloak(&used_up).unwrap().is_empty());
    }

    #[test]
    fn recovery_codes_that_cannot_be_checked_are_refused() {
        let many = vec!["ABCDEFGH1234"; MAX_IMPORTED_CODES + 1];
        let short = json!({ "codes": [{ "number": 1, "encodedHashedValue": "aGlkZGVu" }] });
        for own in [
            codes(&["ABCDEFGH1234"], json!({ "algorithm": "SHA-256" })),
            codes(&["ABCDEFGH1234"], json!({ "hashIterations": 2 })),
            codes(&many, json!({})),
            credential(RECOVERY_CODES, short, json!({})),
            credential(RECOVERY_CODES, json!({}), json!({})),
            CredentialExport::default(),
        ] {
            let error = recovery_codes_from_keycloak(&own).unwrap_err();
            assert!(!error.contains("aGlkZGVu"), "{error}");
        }
    }

    #[test]
    fn recovery_codes_alone_make_an_enrollment_nobody_can_confirm() {
        assert!(mfa_to_store(None, false).unwrap().is_none());
        let own = mfa_to_store(Some("JBSWY3DPEHPK3PXP"), true)
            .unwrap()
            .unwrap();
        assert!(own.confirmed);
        assert_eq!(own.secret_base32.as_str(), "JBSWY3DPEHPK3PXP");
        let one = mfa_to_store(None, true).unwrap().unwrap();
        let two = mfa_to_store(None, true).unwrap().unwrap();
        assert!(!one.confirmed && !two.confirmed);
        assert_ne!(one.secret_base32, two.secret_base32);
    }

    #[test]
    fn codes_hashed_more_than_once_or_less_than_never_are_refused() {
        for (times, read) in [(-1, false), (0, true), (1, true), (2, false)] {
            let codes = recovery_codes_from_keycloak(&CredentialExport {
                secret_data: Some(r#"{"codes":[]}"#.to_string()),
                credential_data: Some(format!(r#"{{"hashIterations":{times}}}"#)),
                ..CredentialExport::default()
            });
            assert_eq!(codes.is_ok(), read, "{times}");
        }
    }

    #[test]
    fn a_user_handle_is_the_id_in_either_form() {
        use crate::webauthn::is_handle_of;
        let (id, other) = (Uuid::new_v4(), Uuid::new_v4());
        assert!(is_handle_of(id.as_bytes(), id));
        assert!(is_handle_of(id.to_string().as_bytes(), id));
        assert!(!is_handle_of(other.to_string().as_bytes(), id));
        assert!(!is_handle_of(b"", id));
    }
}
