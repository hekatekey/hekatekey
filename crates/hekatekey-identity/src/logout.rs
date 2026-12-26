//! OpenID Connect logout: the rules of RP-Initiated Logout 1.0,
//! Front-Channel Logout 1.0 and Back-Channel Logout 1.0 that need no I/O.
//!
//! - [`LogoutTokenClaims`] — the Logout Token (Back-Channel Logout §2.4):
//!   `iss`, `aud`, `iat`, `exp`, `jti`, `events` with the back-channel
//!   logout member (an empty object), `sub` and `sid`, never `nonce`.
//!   Signed by the caller with the same keys and algorithm as the client's
//!   ID tokens, typed `logout+jwt`.
//! - [`frontchannel_logout_url`] — the URL a front-channel logout iframe
//!   loads: the registered URI with `iss` and `sid` added (always both,
//!   §2), its own query kept.
//! - [`classify_backchannel_response`] — what an RP's answer to a logout
//!   request means: 200 and 204 are success (§2.8), 400 is the RP saying
//!   the logout failed (retrying the same token would fail the same way),
//!   and only transport errors, 5xx and 429 are worth retrying (§2.5).
//! - [`validate_frontchannel_logout_uri`] and
//!   [`validate_backchannel_logout_uri`] — registration rules for the two
//!   logout endpoints (absolute, no fragment; front-channel on the origin of
//!   a registered redirect URI).
//!
//! The OP session a logout ends is a Hekatekey session; its `sid` is the
//! session's public reference ([`crate::admin::session_ref`]: 128 bits of
//! a hash of a random session id — enough entropy that it can neither
//! collide nor be guessed, Front-Channel Logout §5), the same value ID
//! tokens carry.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

/// The `events` member that makes a JWT a Logout Token (§2.4).
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// The explicit JWT type of Logout Tokens (§2.4, RFC 8725 §3.11).
pub const LOGOUT_TOKEN_TYP: &str = "logout+jwt";

/// How long a Logout Token is valid: short, since it is sent at once
/// (§4: "preferably at most two minutes").
pub const DEFAULT_LOGOUT_TOKEN_TTL_SECONDS: i64 = 120;

/// A Logout Token's claims (Back-Channel Logout §2.4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogoutTokenClaims {
    /// `Logout` under a Keycloak realm (`LogoutToken.java:37`); absent
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    pub iss: String,
    /// The RP's client id (a single audience).
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    pub events: Map<String, Value>,
    /// The subject as this RP knows it (public or pairwise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// The OP session that ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

/// What one logout is about, for one RP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogoutSubject {
    pub issuer: String,
    pub client_id: String,
    /// `sub` as this client sees it.
    pub subject: String,
    /// The session's public reference (`sid` of its ID tokens).
    pub sid: String,
    /// Unique per logout per RP; kept across retransmissions, so the RP
    /// can recognise a retry of the same logout.
    pub jti: Uuid,
}

impl LogoutTokenClaims {
    /// The claims for `logout`, issued at `now`, valid for `ttl`. Both `sub`
    /// and `sid` are always included (§2.4 needs at least one; `sid` is what
    /// `backchannel_logout_session_required` asks for).
    pub fn new(logout: &LogoutSubject, now: DateTime<Utc>, ttl: Duration) -> Self {
        let mut events = Map::new();
        events.insert(BACKCHANNEL_LOGOUT_EVENT.to_string(), json!({}));
        LogoutTokenClaims {
            typ: None,
            iss: logout.issuer.clone(),
            aud: logout.client_id.clone(),
            iat: now.timestamp(),
            exp: (now + ttl).timestamp(),
            jti: logout.jti.to_string(),
            events,
            sub: Some(logout.subject.clone()),
            sid: Some(logout.sid.clone()),
        }
    }
}

/// Why a logout endpoint cannot be registered.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LogoutUriError {
    #[error("must be an absolute URI")]
    NotAbsolute,
    #[error("must not contain a fragment")]
    Fragment,
    #[error("must be https (http only on a loopback host)")]
    NotHttps,
    #[error("must have the scheme, host and port of a registered redirect URI")]
    NotOnARedirectOrigin,
}

fn is_loopback(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn parse_logout_uri(raw: &str) -> Result<url::Url, LogoutUriError> {
    let url = url::Url::parse(raw).map_err(|_| LogoutUriError::NotAbsolute)?;
    if url.cannot_be_a_base() || url.host().is_none() {
        return Err(LogoutUriError::NotAbsolute);
    }
    if url.fragment().is_some() || raw.contains('#') {
        return Err(LogoutUriError::Fragment);
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback(&url) => Ok(url),
        _ => Err(LogoutUriError::NotHttps),
    }
}

/// `backchannel_logout_uri` (Back-Channel Logout §2.2): absolute, no
/// fragment, `https` (plain `http` only on a loopback host, for
/// development). A query is allowed and kept.
pub fn validate_backchannel_logout_uri(raw: &str) -> Result<(), LogoutUriError> {
    parse_logout_uri(raw).map(|_| ())
}

/// `frontchannel_logout_uri` (Front-Channel Logout §2): absolute, no
/// fragment, `https` (or loopback `http`), and with the scheme, host and
/// port of one of `redirect_uris`.
pub fn validate_frontchannel_logout_uri(
    raw: &str,
    redirect_uris: &[String],
) -> Result<(), LogoutUriError> {
    let url = parse_logout_uri(raw)?;
    let origin = url.origin();
    let on_a_redirect_origin = redirect_uris.iter().any(|redirect| {
        url::Url::parse(redirect).is_ok_and(|redirect| redirect.origin() == origin)
    });
    if on_a_redirect_origin {
        Ok(())
    } else {
        Err(LogoutUriError::NotOnARedirectOrigin)
    }
}

/// The URL of the front-channel logout iframe for a registered `uri`:
/// `iss` and `sid` appended to its query (both or neither, §2; always
/// both here), the query it already has kept.
pub fn frontchannel_logout_url(uri: &str, issuer: &str, sid: &str) -> String {
    let encoded = form_urlencoded_pairs(&[("iss", issuer), ("sid", sid)]);
    let separator = match uri.find('?') {
        None => "?",
        Some(at) if at + 1 == uri.len() || uri.ends_with('&') => "",
        Some(_) => "&",
    };
    format!("{uri}{separator}{encoded}")
}

/// `application/x-www-form-urlencoded` pairs (url's serializer, without
/// pulling in another crate).
fn form_urlencoded_pairs(pairs: &[(&str, &str)]) -> String {
    let mut url = url::Url::parse("https://x.invalid/").expect("static URL");
    url.query_pairs_mut().extend_pairs(pairs);
    url.query().unwrap_or_default().to_string()
}

/// The `scheme://host[:port]` origin of `uri`, for the logout page's
/// `frame-src` (`None` for anything that does not parse).
pub fn origin_of(uri: &str) -> Option<String> {
    let url = url::Url::parse(uri).ok()?;
    match url.origin() {
        url::Origin::Tuple(..) => Some(url.origin().ascii_serialization()),
        url::Origin::Opaque(_) => None,
    }
}

/// What an RP's answer to a back-channel logout request means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackchannelOutcome {
    /// 200 or 204 (§2.8).
    Delivered,
    /// Worth sending again later: a transport error, a timeout, 5xx, 429.
    Retry { reason: String },
    /// The RP answered that the logout failed (400) or answered something
    /// that sending the same request again will not change (other 4xx,
    /// 3xx — redirects are never followed). Not retransmitted (§2.5).
    Rejected { reason: String },
}

/// Classify an HTTP status from a back-channel logout endpoint.
pub fn classify_backchannel_response(status: u16) -> BackchannelOutcome {
    match status {
        200 | 204 => BackchannelOutcome::Delivered,
        429 | 500..=599 => BackchannelOutcome::Retry {
            reason: format!("the RP answered {status}"),
        },
        400 => BackchannelOutcome::Rejected {
            reason: "the RP answered 400: its logout failed".to_string(),
        },
        other => BackchannelOutcome::Rejected {
            reason: format!("the RP answered {other}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logout() -> LogoutSubject {
        LogoutSubject {
            issuer: "https://id.example.com".into(),
            client_id: "wsc_rp".into(),
            subject: "user-1".into(),
            sid: "0b7d5a3e-1c2f-4a5b-8c9d-0e1f2a3b4c5d".into(),
            jti: Uuid::new_v4(),
        }
    }

    // req: oidc-backchannel-logout-2.4-a, oidc-backchannel-logout-2.4-b, oidc-backchannel-logout-2.4-c
    // req: oidc-backchannel-logout-2.4-d, oidc-backchannel-logout-2.4-e, oidc-backchannel-logout-2.4-f
    // req: oidc-backchannel-logout-2.4-g, oidc-backchannel-logout-2.4-h, oidc-backchannel-logout-2.4-i
    // req: oidc-backchannel-logout-2.4-j, oidc-backchannel-logout-4-a
    #[test]
    fn logout_tokens_carry_exactly_the_required_claims() {
        let now = Utc::now();
        let subject = logout();
        let claims = LogoutTokenClaims::new(&subject, now, Duration::seconds(120));
        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(json["iss"], "https://id.example.com");
        assert_eq!(json["aud"], "wsc_rp");
        assert_eq!(json["iat"], now.timestamp());
        assert_eq!(json["exp"], now.timestamp() + 120);
        assert!(json["exp"].as_i64().unwrap() - json["iat"].as_i64().unwrap() <= 120);
        assert_eq!(json["jti"], subject.jti.to_string());
        assert_eq!(json["events"], json!({ BACKCHANNEL_LOGOUT_EVENT: {} }));
        assert!(json["events"][BACKCHANNEL_LOGOUT_EVENT].is_object());
        assert_eq!(json["sub"], "user-1");
        assert_eq!(json["sid"], subject.sid);
        assert!(json.get("nonce").is_none());
        let mut keys: Vec<&String> = json.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            ["aud", "events", "exp", "iat", "iss", "jti", "sid", "sub"]
        );
        // Every logout has its own jti.
        assert_ne!(logout().jti, logout().jti);
    }

    // req: oidc-backchannel-logout-2.2-a, oidc-backchannel-logout-2.2-c, oidc-backchannel-logout-2.2-d
    #[test]
    fn backchannel_logout_uris_are_absolute_https_without_fragment() {
        assert!(validate_backchannel_logout_uri("https://rp.example/bc").is_ok());
        assert!(validate_backchannel_logout_uri("https://rp.example/bc?tenant=1").is_ok());
        assert!(validate_backchannel_logout_uri("http://127.0.0.1:8000/bc").is_ok());
        assert_eq!(
            validate_backchannel_logout_uri("/bc"),
            Err(LogoutUriError::NotAbsolute)
        );
        assert_eq!(
            validate_backchannel_logout_uri("urn:example:bc"),
            Err(LogoutUriError::NotAbsolute)
        );
        assert_eq!(
            validate_backchannel_logout_uri("https://rp.example/bc#x"),
            Err(LogoutUriError::Fragment)
        );
        assert_eq!(
            validate_backchannel_logout_uri("https://rp.example/bc#"),
            Err(LogoutUriError::Fragment)
        );
        assert_eq!(
            validate_backchannel_logout_uri("http://rp.example/bc"),
            Err(LogoutUriError::NotHttps)
        );
    }

    // req: oidc-frontchannel-logout-2-a, oidc-frontchannel-logout-2-b, oidc-frontchannel-logout-2-d
    // req: oidc-frontchannel-logout-2-g
    #[test]
    fn frontchannel_logout_uris_live_on_a_redirect_origin() {
        let redirects = vec![
            "https://rp.example/cb".to_string(),
            "http://127.0.0.1:9000/cb".to_string(),
        ];
        assert!(validate_frontchannel_logout_uri("https://rp.example/fc?x=1", &redirects).is_ok());
        assert!(validate_frontchannel_logout_uri("http://127.0.0.1:9000/fc", &redirects).is_ok());
        for (uri, error) in [
            (
                "https://other.example/fc",
                LogoutUriError::NotOnARedirectOrigin,
            ),
            (
                "https://rp.example:8443/fc",
                LogoutUriError::NotOnARedirectOrigin,
            ),
            (
                "http://127.0.0.1:9001/fc",
                LogoutUriError::NotOnARedirectOrigin,
            ),
            ("fc", LogoutUriError::NotAbsolute),
            ("https://rp.example/fc#frag", LogoutUriError::Fragment),
            ("http://rp.example/fc", LogoutUriError::NotHttps),
        ] {
            assert_eq!(
                validate_frontchannel_logout_uri(uri, &redirects),
                Err(error),
                "{uri}"
            );
        }
    }

    // req: oidc-frontchannel-logout-2-c, oidc-frontchannel-logout-2-e
    #[test]
    fn frontchannel_urls_add_iss_and_sid_and_keep_the_query() {
        assert_eq!(
            frontchannel_logout_url("https://rp.example/fc", "https://id.example.com", "s-1"),
            "https://rp.example/fc?iss=https%3A%2F%2Fid.example.com&sid=s-1"
        );
        assert_eq!(
            frontchannel_logout_url("https://rp.example/fc?tenant=a&b=c", "https://id", "s"),
            "https://rp.example/fc?tenant=a&b=c&iss=https%3A%2F%2Fid&sid=s"
        );
        assert_eq!(
            frontchannel_logout_url("https://rp.example/fc?", "https://id", "s"),
            "https://rp.example/fc?iss=https%3A%2F%2Fid&sid=s"
        );
        let url = url::Url::parse(&frontchannel_logout_url(
            "https://rp.example/fc",
            "https://id",
            "s",
        ))
        .unwrap();
        let names: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
        assert_eq!(names, ["iss", "sid"]);
        assert_eq!(
            origin_of("https://rp.example:8443/fc?x").as_deref(),
            Some("https://rp.example:8443")
        );
        assert_eq!(origin_of("not a url"), None);
    }

    // req: oidc-backchannel-logout-2.8-a, oidc-backchannel-logout-2.5-c
    #[test]
    fn only_recoverable_failures_are_retried() {
        assert_eq!(
            classify_backchannel_response(200),
            BackchannelOutcome::Delivered
        );
        assert_eq!(
            classify_backchannel_response(204),
            BackchannelOutcome::Delivered
        );
        for status in [500, 502, 503, 504, 429] {
            assert!(
                matches!(
                    classify_backchannel_response(status),
                    BackchannelOutcome::Retry { .. }
                ),
                "{status}"
            );
        }
        for status in [400, 401, 403, 404, 301, 302, 201] {
            assert!(
                matches!(
                    classify_backchannel_response(status),
                    BackchannelOutcome::Rejected { .. }
                ),
                "{status}"
            );
        }
    }

    // req: oidc-frontchannel-logout-5-a
    #[test]
    fn session_ids_are_unguessable_references() {
        let a = crate::admin::session_ref(Uuid::now_v7());
        let b = crate::admin::session_ref(Uuid::now_v7());
        assert_ne!(a, b);
        // 128 bits of a hash, not the (bearer) session id itself.
        let session = Uuid::now_v7();
        assert_ne!(crate::admin::session_ref(session), session);
    }
}
