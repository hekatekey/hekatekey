//! OpenID Connect Session Management 1.0: the session state an RP gets
//! with every successful authentication response, and what the OP iframe
//! (`check_session_iframe`) recomputes to tell it whether the End-User's
//! session at the OP changed.
//!
//! ```text
//! session_state = hex(SHA-256(client_id " " origin " " opbs " " salt)) "." salt
//! ```
//!
//! - `origin` is the RFC 6454 origin of the redirect URI the response went
//!   to (the iframe sees it as the `postMessage` source origin).
//! - `opbs`, the OP browser state, is [`op_browser_state`] of the browser's
//!   session: a one-way, domain-separated hash of the session id — so it
//!   changes whenever the session does (sign-in, sign-out, another user),
//!   and not otherwise (§3.2) — kept in a cookie the iframe's script can
//!   read. It is neither the session id (the bearer credential) nor its
//!   `sid`, and says nothing about who the user is. Without a session the
//!   cookie is absent and the state is the empty string.
//! - `salt` is random per response (16 bytes, hex), so two responses never
//!   carry the same value and the End-User cannot be followed across them
//!   (§3.2).
//!
//! The value is hex and a dot: it never contains a space (§2).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The cookie holding the OP browser state (readable by the OP iframe's
/// script, so not `HttpOnly`).
pub const OP_BROWSER_STATE_COOKIE: &str = "hekatekey_opbs";

const OPBS_DOMAIN: &[u8] = b"hekatekey-identity/op-browser-state/v1\0";

/// The OP browser state of a session (43 base64url characters).
pub fn op_browser_state(session_id: Uuid) -> String {
    let digest = Sha256::new()
        .chain_update(OPBS_DOMAIN)
        .chain_update(session_id.as_bytes())
        .finalize();
    URL_SAFE_NO_PAD.encode(digest)
}

/// A fresh salt: 16 random bytes, hex.
pub fn new_salt() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The session state for `client_id` at `origin` with `opbs` and `salt`.
pub fn session_state(client_id: &str, origin: &str, opbs: &str, salt: &str) -> String {
    let digest = Sha256::digest(format!("{client_id} {origin} {opbs} {salt}").as_bytes());
    format!("{}.{salt}", hex(&digest))
}

/// The RFC 6454 origin of `uri` (`scheme://host[:port]`), `None` for a URI
/// without a tuple origin (a private-use scheme of a native app), whose
/// responses carry no session state.
pub fn origin_of(uri: &str) -> Option<String> {
    let url = url::Url::parse(uri).ok()?;
    match url.origin() {
        origin @ url::Origin::Tuple(..) => Some(origin.ascii_serialization()),
        url::Origin::Opaque(_) => None,
    }
}

/// What the OP iframe answers for a `postMessage` of `data` from `origin`,
/// given the origins registered for the client it names and the current
/// browser state: `error` when the message is malformed or the origin is
/// not the client's, else `unchanged` or `changed` (§3.2). The iframe's
/// script implements exactly this; this function is its specification
/// and test oracle.
pub fn check_session(
    data: &str,
    origin: &str,
    client_origins: impl Fn(&str) -> Vec<String>,
    opbs: &str,
) -> &'static str {
    let Some((client_id, state)) = data.rsplit_once(' ') else {
        return "error";
    };
    let Some((_, salt)) = state.rsplit_once('.') else {
        return "error";
    };
    if client_id.is_empty() || salt.is_empty() {
        return "error";
    }
    if !client_origins(client_id).iter().any(|o| o == origin) {
        return "error";
    }
    if session_state(client_id, origin, opbs, salt) == state {
        "unchanged"
    } else {
        "changed"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: oidc-session-management-2-c
    #[test]
    fn session_states_are_salted_hex_without_spaces() {
        let opbs = op_browser_state(Uuid::now_v7());
        let a = session_state("wsc_a", "https://rp.example", &opbs, &new_salt());
        let b = session_state("wsc_a", "https://rp.example", &opbs, &new_salt());
        assert_ne!(a, b, "a fresh salt each time");
        for state in [&a, &b] {
            assert!(!state.contains(' '));
            let (hash, salt) = state.split_once('.').unwrap();
            assert_eq!(hash.len(), 64);
            assert_eq!(salt.len(), 32);
            assert!(state.chars().all(|c| c.is_ascii_hexdigit() || c == '.'));
        }
        // The documented formula (and the one the iframe's script uses).
        assert_eq!(
            session_state("c", "https://o", "s", "5a17"),
            format!("{}.5a17", hex(&Sha256::digest(b"c https://o s 5a17")))
        );
    }

    // req: oidc-session-management-3.2-g, oidc-session-management-3.2-h, oidc-session-management-3.2-k
    #[test]
    fn the_browser_state_follows_the_session_and_reveals_nothing() {
        let session = Uuid::now_v7();
        assert_eq!(op_browser_state(session), op_browser_state(session));
        assert_ne!(op_browser_state(session), op_browser_state(Uuid::now_v7()));
        let opbs = op_browser_state(session);
        assert!(!opbs.contains(&session.simple().to_string()));
        assert_ne!(opbs, crate::admin::session_ref(session).to_string());
    }

    // req: oidc-session-management-3.2-a, oidc-session-management-3.2-b, oidc-session-management-3.2-c
    // req: oidc-session-management-3.2-d, oidc-session-management-3.2-e, oidc-session-management-3.2-f
    // req: oidc-session-management-4-a, oidc-session-management-6-a
    #[test]
    fn the_iframe_answers_error_changed_or_unchanged() {
        let origins = |client: &str| match client {
            "wsc_a" => vec!["https://rp.example".to_string()],
            _ => Vec::new(),
        };
        let opbs = op_browser_state(Uuid::now_v7());
        let state = session_state("wsc_a", "https://rp.example", &opbs, "abcd");
        let message = format!("wsc_a {state}");
        assert_eq!(
            check_session(&message, "https://rp.example", origins, &opbs),
            "unchanged"
        );
        // The session changed (signed out: no state; another session).
        assert_eq!(
            check_session(&message, "https://rp.example", origins, ""),
            "changed"
        );
        assert_eq!(
            check_session(
                &message,
                "https://rp.example",
                origins,
                &op_browser_state(Uuid::now_v7())
            ),
            "changed"
        );
        // Another origin, even with a state computed for it: refused.
        let forged = session_state("wsc_a", "https://evil.example", &opbs, "abcd");
        assert_eq!(
            check_session(
                &format!("wsc_a {forged}"),
                "https://evil.example",
                origins,
                &opbs
            ),
            "error"
        );
        // Malformed messages.
        for data in ["", "wsc_a", "wsc_a nodot", " x.y", "wsc_a abc."] {
            assert_eq!(
                check_session(data, "https://rp.example", origins, &opbs),
                "error",
                "{data:?}"
            );
        }
        assert_eq!(
            check_session(
                &format!("wsc_unknown {state}"),
                "https://rp.example",
                origins,
                &opbs
            ),
            "error"
        );
    }

    #[test]
    fn origins_are_scheme_host_and_port() {
        assert_eq!(
            origin_of("https://rp.example:8443/cb?x=1").as_deref(),
            Some("https://rp.example:8443")
        );
        assert_eq!(
            origin_of("https://rp.example:443/cb").as_deref(),
            Some("https://rp.example")
        );
        assert_eq!(origin_of("com.example.app:/cb"), None);
    }
}
