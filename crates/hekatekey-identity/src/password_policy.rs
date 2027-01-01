//! NIST SP 800-63B-4 password policy and breached-password defense.
//!
//! Pure domain rules — zero I/O:
//!
//! - **Length bounds** (NIST SP 800-63B-4 §5.1.1.2): minimum 8 characters
//!   when combined with MFA, optional 15-character standalone minimum
//!   (`min_length_without_mfa`) for single-factor password accounts, and a
//!   maximum of at least 64 characters (default 128) with NO arbitrary
//!   composition rules (uppercase/digit/symbol mandates are prohibited by
//!   NIST SP 800-63B-4). All printable ASCII and Unicode characters,
//!   including spaces, are permitted.
//! - **Commonly breached password blocklist**: an embedded, sorted list of
//!   the most frequently breached passwords, checked case-insensitively
//!   after trimming surrounding whitespace.
//! - **HIBP k-anonymity helpers**: pure SHA-1 prefix/suffix splitting
//!   ([`hibp_k_anonymity_prefix_and_suffix`]) and range-response parsing
//!   ([`hibp_response_contains_suffix`]) for the Have I Been Pwned
//!   Pwned Passwords v3 range API (`GET /range/{prefix5}` with
//!   `Add-Padding: true`). Only the 5-character SHA-1 prefix ever leaves
//!   the server; the plaintext password and full hash never do. The HTTP
//!   call itself lives in `hekatekey-server` and is disabled by default
//!   (`hibp_check_enabled: false`) so offline or air-gapped deployments
//!   never make unexpected outbound requests.

use hekatekey_core::Error;
use serde::{Deserialize, Serialize};

/// Minimum password length allowed by NIST SP 800-63B-4 when paired with MFA.
pub const MIN_ALLOWED_MIN_LENGTH: usize = 8;

/// Maximum configurable `min_length` / `min_length_without_mfa`.
pub const MAX_ALLOWED_MIN_LENGTH: usize = 128;

/// NIST SP 800-63B-4 recommended minimum for standalone (single-factor) passwords.
pub const NIST_STANDALONE_MIN_LENGTH: usize = 15;

/// Smallest `max_length` permitted by NIST SP 800-63B-4 (verifiers MUST accept
/// at least 64 characters).
pub const MIN_ALLOWED_MAX_LENGTH: usize = 64;

/// Default maximum password length (characters).
pub const DEFAULT_MAX_LENGTH: usize = 128;

/// Upper bound on configurable `max_length` to bound Argon2id input size.
pub const MAX_ALLOWED_MAX_LENGTH: usize = 1024;

/// Deployment password policy (NIST SP 800-63B-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    /// Minimum password length in Unicode scalar values (default `8`,
    /// configurable `8..=128`).
    pub min_length: usize,
    /// Optional stricter minimum length enforced when the account does not
    /// have MFA enabled (e.g. `Some(15)` for NIST SP 800-63B-4 standalone
    /// single-factor passwords). `None` applies [`Self::min_length`] to all
    /// accounts.
    pub min_length_without_mfa: Option<usize>,
    /// Maximum password length in Unicode scalar values (default `128`;
    /// NIST SP 800-63B-4 requires at least `64`).
    pub max_length: usize,
    /// Reject passwords present in the built-in commonly breached password
    /// blocklist (default `true`).
    pub block_common_passwords: bool,
    /// Query the Have I Been Pwned k-anonymity range API (`/range/{prefix5}`)
    /// to reject known breached passwords (default `false` so offline /
    /// air-gapped deployments never make surprise outbound calls).
    pub hibp_check_enabled: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: MIN_ALLOWED_MIN_LENGTH,
            min_length_without_mfa: None,
            max_length: DEFAULT_MAX_LENGTH,
            block_common_passwords: true,
            hibp_check_enabled: false,
        }
    }
}

/// Why a candidate password was refused by [`PasswordPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordPolicyViolation {
    /// Shorter than the effective minimum length.
    #[error("the password must have at least {required} characters")]
    TooShort {
        required: usize,
        actual: usize,
        /// `true` when the stricter `min_length_without_mfa` threshold applied.
        without_mfa_policy: bool,
    },
    /// Longer than `max_length`.
    #[error("the password must have at most {max} characters")]
    TooLong { max: usize, actual: usize },
    /// Found in the built-in commonly breached password blocklist.
    #[error(
        "this password is too common and appears in known breaches; choose a stronger passphrase"
    )]
    CommonlyBreached,
    /// Found in the Have I Been Pwned breached-password corpus.
    #[error("this password has appeared in a known data breach; choose a different passphrase")]
    BreachedInHibp { count: u64 },
}

impl PasswordPolicyViolation {
    /// Keycloak's standard password policy message key.
    pub fn keycloak_message_key(&self) -> &'static str {
        match self {
            Self::TooShort { .. } => "invalidPasswordMinLengthMessage",
            Self::TooLong { .. } => "invalidPasswordMaxLengthMessage",
            Self::CommonlyBreached | Self::BreachedInHibp { .. } => {
                "invalidPasswordBlacklistedMessage"
            }
        }
    }

    /// Positional parameters matching Keycloak's `PolicyError.getParameters()`.
    pub fn keycloak_params(&self) -> Vec<String> {
        match self {
            Self::TooShort { required, .. } => vec![required.to_string()],
            Self::TooLong { max, .. } => vec![max.to_string()],
            Self::CommonlyBreached | Self::BreachedInHibp { .. } => Vec::new(),
        }
    }
}

impl From<PasswordPolicyViolation> for Error {
    fn from(v: PasswordPolicyViolation) -> Self {
        Error::invalid("password", v.to_string())
    }
}

impl PasswordPolicy {
    /// Effective minimum length for an account given whether it has MFA enabled.
    pub fn effective_min_length(&self, has_mfa: bool) -> usize {
        if has_mfa {
            self.min_length
        } else {
            self.min_length_without_mfa
                .map_or(self.min_length, |standalone| {
                    standalone.max(self.min_length)
                })
        }
    }

    /// Validate `password` against this policy's offline rules (length bounds
    /// and the built-in commonly breached password blocklist).
    ///
    /// Does not perform network I/O; when [`Self::hibp_check_enabled`] is
    /// `true`, the caller runs the k-anonymity check using
    /// [`hibp_k_anonymity_prefix_and_suffix`] and
    /// [`hibp_response_contains_suffix`].
    pub fn validate(&self, password: &str, has_mfa: bool) -> Result<(), PasswordPolicyViolation> {
        let actual = password.chars().count();
        let required = self.effective_min_length(has_mfa);
        if actual < required {
            let without_mfa_policy = !has_mfa
                && self
                    .min_length_without_mfa
                    .is_some_and(|standalone| standalone > self.min_length);
            return Err(PasswordPolicyViolation::TooShort {
                required,
                actual,
                without_mfa_policy,
            });
        }
        if actual > self.max_length {
            return Err(PasswordPolicyViolation::TooLong {
                max: self.max_length,
                actual,
            });
        }
        if self.block_common_passwords && is_common_breached_password(password) {
            return Err(PasswordPolicyViolation::CommonlyBreached);
        }
        Ok(())
    }
}

/// Whether `password` matches the embedded list of commonly breached passwords
/// (trimmed, ASCII/Unicode lowercased).
pub fn is_common_breached_password(password: &str) -> bool {
    let normalized = password.trim().to_lowercase();
    COMMON_BREACHED_PASSWORDS
        .binary_search(&normalized.as_str())
        .is_ok()
}

/// Split `password`'s uppercase hexadecimal SHA-1 digest into the 5-character
/// k-anonymity prefix (sent to `https://api.pwnedpasswords.com/range/{prefix}`)
/// and the remaining 35-character suffix (matched locally, never transmitted).
///
/// SHA-1 is used **strictly** for wire compatibility with the Have I Been Pwned
/// Pwned Passwords range API; Hekatekey never stores or hashes passwords with
/// SHA-1 (storage uses Argon2id via [`crate::credential::hash_password`]).
pub fn hibp_k_anonymity_prefix_and_suffix(password: &str) -> (String, String) {
    let digest = sha1_digest(password.as_bytes());
    let mut hex = String::with_capacity(40);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02X}");
    }
    let suffix = hex.split_off(5);
    (hex, suffix)
}

/// Search an HIBP `/range/{prefix}` response body for `suffix` (35 hex chars,
/// compared case-insensitively).
///
/// Returns `Some(count)` only when a matching line has `count > 0`; padded
/// decoy lines emitted by `Add-Padding: true` carry `:0` and are ignored.
pub fn hibp_response_contains_suffix(body: &str, suffix: &str) -> Option<u64> {
    let target = suffix.trim();
    if target.len() != 35 {
        return None;
    }
    for line in body.lines() {
        let line = line.trim();
        let Some((cand_suffix, count_str)) = line.split_once(':') else {
            continue;
        };
        if cand_suffix.trim().eq_ignore_ascii_case(target) {
            if let Ok(count) = count_str.trim().parse::<u64>() {
                if count > 0 {
                    return Some(count);
                }
            }
        }
    }
    None
}

/// Pure-Rust FIPS 180-4 SHA-1 used exclusively for HIBP k-anonymity range
/// lookups. Not used for password storage, signatures, or integrity checks.
fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((input.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    let (chunks, _) = padded.as_chunks::<64>();
    for chunk in chunks {
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let offset = i * 4;
            *word = u32::from_be_bytes([
                chunk[offset],
                chunk[offset + 1],
                chunk[offset + 2],
                chunk[offset + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Strictly lexicographically sorted, lowercase list of commonly breached
/// passwords (NIST SP 800-63B-4 §5.1.1.2 offline corpus). Kept sorted so
/// lookups run in O(log n) via [`slice::binary_search`].
const COMMON_BREACHED_PASSWORDS: &[&str] = &[
    "00000000",
    "000000000",
    "01234567",
    "0123456789",
    "0987654321",
    "11111111",
    "111111111",
    "11223344",
    "123123123",
    "12341234",
    "12344321",
    "12345678",
    "123456789",
    "1234567890",
    "123456789a",
    "12345678a",
    "12345qwert",
    "1234qwer",
    "1q2w3e4r",
    "1q2w3e4r5t",
    "1qaz2wsx",
    "1qaz2wsx3edc",
    "22222222",
    "33333333",
    "44444444",
    "55555555",
    "65432100",
    "66666666",
    "77777777",
    "87654321",
    "88888888",
    "987654321",
    "99999999",
    "a1b2c3d4",
    "aaaaaaaa",
    "abc12345",
    "abc123456",
    "abcd1234",
    "access14",
    "admin123",
    "admin123!",
    "admin1234",
    "alexander",
    "amazon123",
    "andrew12",
    "angel123",
    "apple123",
    "arsenal1",
    "asdf1234",
    "asdfghjkl",
    "ashley12",
    "autumn12",
    "bailey12",
    "barcelona",
    "baseball",
    "baseball1",
    "batman12",
    "batman123",
    "bbbbbbbb",
    "beautiful",
    "benjamin",
    "blink182",
    "buster12",
    "butterfly",
    "cccccccc",
    "changeme",
    "changeme1",
    "changeme123",
    "charlie1",
    "chelsea1",
    "chevrolet",
    "chocolate",
    "christina",
    "christopher",
    "computer",
    "consumer",
    "corvette",
    "courtney",
    "cowboys1",
    "danielle",
    "dddddddd",
    "december",
    "default1",
    "dolphins",
    "donald12",
    "dragon12",
    "dragon123",
    "eagles12",
    "eeeeeeee",
    "elizabeth",
    "facebook",
    "family12",
    "february",
    "ferrari1",
    "ffffffff",
    "flower12",
    "football",
    "football1",
    "fortnite",
    "freedom1",
    "friends1",
    "garfield",
    "ginger12",
    "google123",
    "greenday",
    "guest123",
    "happiness",
    "harley12",
    "hello123",
    "hello1234",
    "helo1234",
    "iloveyou",
    "iloveyou!",
    "iloveyou1",
    "instagram",
    "internet",
    "january1",
    "jennifer",
    "jessica1",
    "jonathan",
    "juventus",
    "kathleen",
    "kimberly",
    "lakers12",
    "letmein!",
    "letmein1",
    "letmein123",
    "linkedin",
    "linkinpark",
    "liverpool",
    "login123",
    "lovely12",
    "margaret",
    "master12",
    "master123",
    "mercedes",
    "metallica",
    "michael1",
    "michelle",
    "mickey12",
    "microsoft",
    "minecraft",
    "monkey12",
    "monkey123",
    "mustang1",
    "myfamily",
    "mypassword",
    "netflix123",
    "nicholas",
    "nintendo",
    "nirvana1",
    "nopassword",
    "november",
    "p@ssw0rd",
    "p@ssword",
    "pa$$w0rd",
    "pa$$word",
    "packers1",
    "panthers",
    "pass1234",
    "pass12345",
    "passw0rd",
    "password",
    "password!",
    "password0",
    "password01",
    "password1",
    "password1!",
    "password123",
    "password1234",
    "password2",
    "password2020",
    "password2021",
    "password2022",
    "password2023",
    "password2024",
    "password2025",
    "password2026",
    "password3",
    "password99",
    "patricia",
    "patriots",
    "peanut12",
    "pepper12",
    "playstation",
    "pokemon1",
    "pokemon123",
    "princess",
    "princess1",
    "qazwsxedc",
    "qwer1234",
    "qwerty12",
    "qwerty123",
    "qwerty123!",
    "qwerty1234",
    "qwerty12345",
    "qwerty2024",
    "qwerty2025",
    "qwertyui",
    "qwertyuiop",
    "raiders1",
    "remember",
    "root1234",
    "samantha",
    "scooby12",
    "secret12",
    "secret123",
    "secretword",
    "september",
    "shadow12",
    "shadow123",
    "simpsons",
    "slipknot",
    "snapchat",
    "snoopy12",
    "soccer12",
    "spotify1",
    "spring12",
    "starwars",
    "starwars1",
    "steelers",
    "stephanie",
    "summer12",
    "summer2024",
    "summer2025",
    "sunshine",
    "sunshine1",
    "superman",
    "superman1",
    "test1234",
    "testing1",
    "testing123",
    "tigger12",
    "trustno1",
    "trustno1!",
    "twitter1",
    "user1234",
    "valorant",
    "veronica",
    "victoria",
    "welcome1",
    "welcome1!",
    "welcome123",
    "welcome2024",
    "welcome2025",
    "welcome2026",
    "whatever",
    "whatsapp",
    "winter12",
    "winter2024",
    "winter2025",
    "xboxlive",
    "yankees1",
    "youtube1",
    "zaq12wsx",
    "zxcv1234",
    "zxcvbnm1",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_is_strictly_sorted_and_lowercase() {
        for pair in COMMON_BREACHED_PASSWORDS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "COMMON_BREACHED_PASSWORDS out of order or duplicate: {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }
        for &entry in COMMON_BREACHED_PASSWORDS {
            assert_eq!(entry, entry.to_lowercase(), "entry must be lowercase");
            assert_eq!(entry, entry.trim(), "entry must not have outer whitespace");
        }
    }

    #[test]
    fn default_policy_enforces_bounds_and_common_breached_passwords() {
        let policy = PasswordPolicy::default();
        assert_eq!(policy.min_length, 8);
        assert_eq!(policy.min_length_without_mfa, None);
        assert_eq!(policy.max_length, 128);
        assert!(policy.block_common_passwords);
        assert!(!policy.hibp_check_enabled);

        assert!(matches!(
            policy.validate("short", false),
            Err(PasswordPolicyViolation::TooShort {
                required: 8,
                actual: 5,
                without_mfa_policy: false
            })
        ));
        assert!(matches!(
            policy.validate(&"a".repeat(129), false),
            Err(PasswordPolicyViolation::TooLong {
                max: 128,
                actual: 129
            })
        ));
        for weak in [
            "password",
            "PASSWORD",
            "  Password  ",
            "12345678",
            "qwerty123",
            "letmein1",
            "Admin123!",
        ] {
            assert_eq!(
                policy.validate(weak, false),
                Err(PasswordPolicyViolation::CommonlyBreached),
                "expected {weak:?} to be rejected"
            );
        }
        // Passphrases, Unicode, and spaces are all accepted per NIST SP 800-63B-4.
        for strong in [
            "correct horse battery staple",
            "long enough",
            "café naïve résumé 🔐",
            "another password",
        ] {
            assert_eq!(policy.validate(strong, false), Ok(()), "{strong:?}");
        }
    }

    #[test]
    fn nist_standalone_15_char_policy_applies_only_without_mfa() {
        let policy = PasswordPolicy {
            min_length: 8,
            min_length_without_mfa: Some(NIST_STANDALONE_MIN_LENGTH),
            ..PasswordPolicy::default()
        };
        assert_eq!(policy.effective_min_length(false), 15);
        assert_eq!(policy.effective_min_length(true), 8);

        // 10-character non-breached passphrase: OK with MFA, rejected without MFA.
        assert_eq!(policy.validate("saffron-92", true), Ok(()));
        assert_eq!(
            policy.validate("saffron-92", false),
            Err(PasswordPolicyViolation::TooShort {
                required: 15,
                actual: 10,
                without_mfa_policy: true
            })
        );
        // 15-character passphrase: OK even without MFA.
        assert_eq!(policy.validate("saffron-92-mint", false), Ok(()));
    }

    #[test]
    fn blocklist_can_be_disabled() {
        let policy = PasswordPolicy {
            block_common_passwords: false,
            ..PasswordPolicy::default()
        };
        assert_eq!(policy.validate("password", false), Ok(()));
    }

    #[test]
    fn sha1_matches_rfc_3174_and_hibp_vectors() {
        // RFC 3174 / FIPS 180-4 vectors.
        let cases = [
            ("", "DA39A", "3EE5E6B4B0D3255BFEF95601890AFD80709"),
            ("abc", "A9993", "E364706816ABA3E25717850C26C9CD0D89D"),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983",
                "E441C3BD26EBAAE4AA1F95129E5E54670F1",
            ),
            // Official HIBP Pwned Passwords v3 example ("password").
            ("password", "5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            ("123456", "7C4A8", "D09CA3762AF61E59520943DC26494F8941B"),
        ];
        for (input, expected_prefix, expected_suffix) in cases {
            let (prefix, suffix) = hibp_k_anonymity_prefix_and_suffix(input);
            assert_eq!(prefix, expected_prefix, "prefix for {input:?}");
            assert_eq!(suffix, expected_suffix, "suffix for {input:?}");
        }
    }

    #[test]
    fn hibp_response_parser_handles_matches_padding_and_crlf() {
        let (_, suffix) = hibp_k_anonymity_prefix_and_suffix("password");
        let body = format!(
            "003D68EB55068C33ACE09247EE4C639306B:3\r\n\
             {suffix}:9545824\r\n\
             FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n"
        );
        assert_eq!(
            hibp_response_contains_suffix(&body, &suffix),
            Some(9_545_824)
        );
        // Case-insensitive match.
        assert_eq!(
            hibp_response_contains_suffix(&body, &suffix.to_lowercase()),
            Some(9_545_824)
        );
        // Add-Padding: true emits fake suffixes with count 0 — never treated as breached.
        assert_eq!(
            hibp_response_contains_suffix(&body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            None
        );
        // Unknown suffix returns None.
        assert_eq!(
            hibp_response_contains_suffix(&body, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            None
        );
        // Wrong suffix length returns None.
        assert_eq!(hibp_response_contains_suffix(&body, "SHORT"), None);
    }
}
