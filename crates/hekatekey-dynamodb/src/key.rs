//! Keys. Both parts are strings; [`Key::new`] takes them as spelled in the
//! design's table layout, for example `ORG#<org>` and `MEMBER#<user>`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

/// The sort key of an item that is alone, or first, in its partition.
pub const META: &str = "META";

/// An item's primary key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub pk: String,
    pub sk: String,
}

impl Key {
    pub fn new(pk: impl Into<String>, sk: impl Into<String>) -> Self {
        Key {
            pk: pk.into(),
            sk: sk.into(),
        }
    }

    /// The key of the item at [`META`].
    pub fn meta(pk: impl Into<String>) -> Self {
        Key::new(pk, META)
    }
}

/// Strings that come from outside, as a key component: base64url SHA-256.
/// They may be longer than a key, or contain `#`. Each part is hashed with
/// its length, so `["ab", "c"]` and `["a", "bc"]` differ.
pub fn hashed(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(hash.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashing_keeps_the_boundaries_between_parts() {
        assert_ne!(hashed(&["ab", "c"]), hashed(&["a", "bc"]));
        assert_ne!(hashed(&["a#b"]), hashed(&["a", "b"]));
        assert_eq!(hashed(&["a", "b"]), hashed(&["a", "b"]));
    }

    #[test]
    fn a_hashed_part_is_short_and_has_no_separator() {
        let hash = hashed(&["https://api.example.test/#".repeat(200).as_str()]);
        assert_eq!(hash.len(), 43);
        assert!(!hash.contains('#'));
    }
}
