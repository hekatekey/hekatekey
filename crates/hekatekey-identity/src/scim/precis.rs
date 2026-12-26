//! Unicode preparation of strings before they are compared (RFC 7644 §5
//! and §7.8): `userName` and passwords follow the PRECIS profiles RFC 7613
//! names (UsernameCaseMapped, OpaqueString), and every other string is
//! normalized the same way before a filter compares it, so visually and
//! canonically identical strings compare equal.
//!
//! - **Width mapping**: fullwidth and halfwidth forms (U+FF00–U+FFEF, and
//!   the ideographic space) map to their ordinary equivalents, so
//!   `ｂｏｂ` and `bob` are the same user name.
//! - **Case mapping** (case-insensitive attributes only): Unicode lowercase.
//! - **Normalization**: NFC.
//! - **Spaces** (passwords): every non-ASCII space maps to U+0020.

use unicode_normalization::UnicodeNormalization;

fn width_map(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\u{3000}' => out.push(' '),
            '\u{FF00}'..='\u{FFEF}' => out.extend(c.to_string().nfkc()),
            c => out.push(c),
        }
    }
    out
}

/// The form a string is compared in: NFC, and for case-insensitive
/// attributes also width-mapped and lowercased.
pub fn fold(input: &str, case_exact: bool) -> String {
    // Most values compared are ASCII, which the rest leaves as it is.
    if input.is_ascii() {
        return if case_exact {
            input.to_string()
        } else {
            input.to_ascii_lowercase()
        };
    }
    if case_exact {
        input.nfc().collect()
    } else {
        width_map(input).to_lowercase().nfc().collect()
    }
}

/// The key a `userName` is unique under within an organization (PRECIS
/// UsernameCaseMapped, leading and trailing whitespace ignored). `None`
/// for a name that is empty or contains control characters.
pub fn user_name_key(user_name: &str) -> Option<String> {
    let trimmed = user_name.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(fold(trimmed, false))
}

/// A password prepared per the PRECIS OpaqueString profile before it is
/// hashed: non-ASCII spaces become U+0020, then NFC.
pub fn prepare_password(password: &str) -> String {
    password
        .chars()
        .map(|c| {
            if c != ' ' && c.is_whitespace() && !c.is_ascii() {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .nfc()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: rfc7644-5-a, rfc7644-7.8-a
    #[test]
    fn fullwidth_case_and_composition_variants_share_a_key() {
        let plain = user_name_key("Bjorn@example.com").unwrap();
        assert_eq!(
            user_name_key("ＢＪＯＲＮ＠ＥＸＡＭＰＬＥ．ＣＯＭ").unwrap(),
            plain
        );
        assert_eq!(user_name_key("  bjorn@example.com ").unwrap(), plain);
        // U+00F6 vs o + U+0308: canonically equivalent.
        assert_eq!(
            user_name_key("bj\u{00F6}rn").unwrap(),
            user_name_key("BJO\u{0308}RN").unwrap()
        );
        assert_ne!(
            user_name_key("bjorn").unwrap(),
            user_name_key("björn").unwrap()
        );
        assert_eq!(user_name_key("   "), None);
        assert_eq!(user_name_key("a\u{0007}b"), None);
        // Case-exact comparison keeps case but still normalizes.
        assert_eq!(fold("E\u{0301}", true), "\u{00C9}");
        assert_ne!(fold("A", true), fold("a", true));
    }

    // req: rfc7644-5-a
    #[test]
    fn passwords_are_prepared_as_opaque_strings() {
        assert_eq!(prepare_password("a\u{00A0}b\u{3000}c"), "a b c");
        assert_eq!(prepare_password("cafe\u{0301}"), "caf\u{00E9}");
        // Case is never touched.
        assert_eq!(prepare_password("PassWord"), "PassWord");
    }
}
