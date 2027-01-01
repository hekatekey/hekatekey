//! Recovery codes: the single-use codes a person signs in with when the
//! second factor they normally use is not at hand.
//!
//! They have the shape of Keycloak's: twelve codes of twelve characters, from
//! an alphabet without `O` and `0`, shown as `XXXX-XXXX-XXXX`. That is about
//! 61 bits each. [`crate::mfa::MfaStore`] keeps them (it calls them backup
//! codes) only as hashes, uses each once, and replaces the whole set when a
//! new one is made.
//!
//! A set imported from Keycloak keeps the hashes it came with, since nobody
//! has the codes to hash them again: SHA-512 without a salt. That is weak for
//! a password, but these codes are random and as long as the ones made here,
//! so there is nothing to guess from. The first set made here replaces them.

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

/// How many codes a set has.
pub const RECOVERY_CODE_COUNT: u8 = 12;

/// Characters of a code, without its dashes.
const CODE_LENGTH: usize = 12;

/// Keycloak's `RecoveryAuthnCodesUtils.UPPERNUM`.
const ALPHABET: &[u8; 34] = b"ABCDEFGHIJKLMNPQRSTUVWXYZ123456789";

/// The most codes an imported set may have. Keycloak makes twelve.
pub const MAX_IMPORTED_CODES: usize = 100;

/// What the stored form of a hash made by Keycloak starts with. An Argon2id
/// hash starts with `$argon2`.
const KEYCLOAK_PREFIX: &str = "$keycloak-sha512$";
const SHA512_LEN: usize = 64;

/// A new code, `XXXX-XXXX-XXXX`, from the operating system's generator.
pub fn generate_recovery_code() -> String {
    // The largest multiple of the alphabet a byte holds: what is above it
    // would make the first characters likelier.
    const FAIR: u8 = (256 / ALPHABET.len() * ALPHABET.len()) as u8;
    let mut code = String::with_capacity(CODE_LENGTH);
    while code.len() < CODE_LENGTH {
        let mut byte = [0u8; 1];
        OsRng.fill_bytes(&mut byte);
        if byte[0] < FAIR {
            code.push(char::from(ALPHABET[usize::from(byte[0]) % ALPHABET.len()]));
        }
    }
    canonical(&code)
}

/// A typed code as it was shown: upper case, with its dashes where they
/// belong, whether or not the person typed them. Codes of an earlier version
/// were `XXXXX-XXXXX`. Anything else is left without spaces, and matches no
/// code.
pub fn canonical(typed: &str) -> String {
    let upper: String = typed
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let bare: String = upper.chars().filter(|c| *c != '-').collect();
    if !bare.is_ascii() {
        return upper;
    }
    match bare.len() {
        CODE_LENGTH => format!("{}-{}-{}", &bare[..4], &bare[4..8], &bare[8..]),
        10 => format!("{}-{}", &bare[..5], &bare[5..]),
        _ => upper,
    }
}

/// The stored form of a hash Keycloak made of a code.
pub(crate) fn keycloak_hash(sha512: &[u8]) -> Result<String, String> {
    if sha512.len() != SHA512_LEN {
        return Err("a code's hash is not SHA-512".to_string());
    }
    Ok(format!(
        "{KEYCLOAK_PREFIX}{}",
        STANDARD_NO_PAD.encode(sha512)
    ))
}

/// Whether `code` is the one `stored` is Keycloak's hash of, in constant
/// time. `None` when `stored` is not a hash Keycloak made. Keycloak hashes a
/// code without its dashes.
pub(crate) fn verify_keycloak_hash(code: &str, stored: &str) -> Option<bool> {
    let encoded = stored.strip_prefix(KEYCLOAK_PREFIX)?;
    let Ok(expected) = STANDARD_NO_PAD.decode(encoded) else {
        return Some(false);
    };
    let bare = canonical(code).replace('-', "");
    let actual = Sha512::digest(bare.as_bytes());
    Some(actual.as_slice().ct_eq(&expected).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mfa::{hash_backup_code, verify_backup_code_hash};

    #[test]
    fn a_code_has_keycloaks_shape_and_is_not_repeated() {
        let codes: std::collections::BTreeSet<String> =
            (0..200).map(|_| generate_recovery_code()).collect();
        assert_eq!(codes.len(), 200);
        for code in codes {
            assert_eq!(code.len(), 14, "{code}");
            for (at, c) in code.bytes().enumerate() {
                match at {
                    4 | 9 => assert_eq!(c, b'-', "{code}"),
                    _ => assert!(ALPHABET.contains(&c), "{code}"),
                }
            }
        }
    }

    #[test]
    fn a_code_is_read_however_it_is_typed() {
        for typed in [
            "ABCD-EFGH-1234",
            "abcdefgh1234",
            " abcd efgh 1234 ",
            "ABCDEF-GH1234",
        ] {
            assert_eq!(canonical(typed), "ABCD-EFGH-1234", "{typed}");
        }
        assert_eq!(canonical("abcde12345"), "ABCDE-12345");
        assert_eq!(canonical("x-1"), "X-1");
        assert_eq!(canonical("ééééééé"), "ééééééé");
        assert_eq!(canonical(""), "");
    }

    #[test]
    fn a_hash_keycloak_made_verifies_its_code_only() {
        let stored = keycloak_hash(&Sha512::digest(b"ABCDEFGH1234")).unwrap();
        assert!(verify_backup_code_hash("ABCD-EFGH-1234", &stored));
        assert!(verify_backup_code_hash("ABCDEFGH1234", &stored));
        assert!(!verify_backup_code_hash("ABCD-EFGH-1235", &stored));
        assert!(!verify_backup_code_hash("", &stored));
        assert!(!verify_backup_code_hash("ABCDEFGH1234", KEYCLOAK_PREFIX));
        assert!(!verify_backup_code_hash(
            "ABCDEFGH1234",
            "$keycloak-sha512$?"
        ));
        // The hash is not a code.
        assert!(!verify_backup_code_hash(&stored, &stored));
        assert!(keycloak_hash(b"short").is_err());
    }

    #[test]
    fn a_code_made_here_is_hashed_with_argon2() {
        let code = generate_recovery_code();
        let stored = hash_backup_code(&code).unwrap();
        assert!(stored.starts_with("$argon2id$"));
        assert_eq!(verify_keycloak_hash(&code, &stored), None);
        assert!(verify_backup_code_hash(&code, &stored));
    }
}
