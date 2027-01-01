//! An organization's slug, which is the name of its Keycloak realm.

/// What [`is_valid_slug`] asks for, in words.
pub const SLUG_RULE: &str = "1 to 255 of A-Z, a-z, 0-9, `-`, `_`, `.` and internal spaces, \
                             starting with a letter, a digit or `_`; not a UUID, nor `master`";

/// Whether `slug` can name an organization. Spaces are percent-encoded in a
/// URL path; an id is looked up as such, and `master` is the platform's own
/// realm. Two slugs that differ in case only are one name taken twice.
pub fn is_valid_slug(slug: &str) -> bool {
    (1..=255).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b))
        && !slug.starts_with(['-', '.', ' '])
        && !slug.ends_with(' ')
        && !slug.eq_ignore_ascii_case("master")
        && uuid::Uuid::parse_str(slug).is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slug_is_a_url_segment_that_is_not_an_id() {
        for good in [
            "a",
            "acme",
            "Acme_Corp.v2",
            "_internal",
            "acme-",
            "2",
            "My Realm",
            "Two  Spaces",
        ] {
            assert!(is_valid_slug(good), "{good}");
        }
        let long = "a".repeat(256);
        for bad in [
            "",
            "-acme",
            ".",
            "..",
            ".acme",
            "acme/corp",
            " My Realm",
            "My Realm ",
            "My\tRealm",
            "My\nRealm",
            "acme%2e",
            "açaí",
            "master",
            "Master",
            "0190f1e2-7a2b-7c3d-8e4f-5a6b7c8d9e0f",
            "0190f1e27a2b7c3d8e4f5a6b7c8d9e0f",
            &long,
        ] {
            assert!(!is_valid_slug(bad), "{bad}");
        }
    }
}
