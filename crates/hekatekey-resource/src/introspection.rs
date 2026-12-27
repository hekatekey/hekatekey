//! Token introspection (RFC 7662) from the resource's side: asking the
//! authorization server whether a token is active, with a cache.
//!
//! Introspection is what a resource uses when revocation must take effect
//! before a token's `exp`, or for tokens it cannot verify itself. Answers
//! are cached by the SHA-256 of the token (never the token itself) for at
//! most [`IntrospectionClient::with_cache_seconds`] — and an active answer
//! never past the token's own `exp` (RFC 7662 §4). An inactive answer is
//! cached too (a token never becomes active again), which keeps a flood of
//! garbage tokens from becoming a flood of introspection calls; the two are
//! kept apart, so that flood takes no room from the active ones. Requests
//! with the same token at the same time ask once.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::sync::{OnceCell, Semaphore};
use zeroize::Zeroizing;

use crate::discovery::{is_https, is_secure_url, read_document};
use crate::jose::sha256_b64;
use crate::token::{int_claim, AccessToken};

/// Maximum distinct in-flight introspection keys tracked simultaneously.
const MAX_IN_FLIGHT: usize = 1024;
/// Maximum concurrent outbound HTTP introspection calls.
const MAX_CONCURRENT_REQUESTS: usize = 64;

/// Why introspection could not answer.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntrospectionError {
    #[error("the introspection endpoint could not be reached")]
    Unreachable,
    #[error("the introspection endpoint refused this resource's credentials")]
    Unauthorized,
    #[error("the introspection response is not valid")]
    Invalid,
    #[error("the introspection endpoint is not an https URL (http only on a loopback host)")]
    Insecure,
}

#[derive(Clone)]
struct Entry {
    token: Option<AccessToken>,
    until: i64,
}

/// One token's introspection, for everyone who waits for it.
type Question = Arc<OnceCell<Result<Entry, IntrospectionError>>>;

/// Bounded O(log n)-eviction map ordered by expiry (`until`), so expired and
/// soonest-to-expire entries leave first without linear scans.
#[derive(Default)]
struct Bucket {
    entries: HashMap<String, (i64, u64, Entry)>,
    by_expiry: BTreeSet<(i64, u64, String)>,
    next_gen: u64,
}

impl Bucket {
    fn get(&self, key: &str) -> Option<&Entry> {
        self.entries.get(key).map(|(_, _, entry)| entry)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn remove(&mut self, key: &str) {
        if let Some((until, gen, _)) = self.entries.remove(key) {
            self.by_expiry.remove(&(until, gen, key.to_string()));
        }
    }

    fn insert(&mut self, key: String, entry: Entry, capacity: usize) {
        if capacity == 0 {
            return;
        }
        if let Some((old_until, old_gen, _)) = self.entries.remove(&key) {
            self.by_expiry.remove(&(old_until, old_gen, key.clone()));
        }
        while self.entries.len() >= capacity {
            let Some((_, _, oldest)) = self.by_expiry.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.next_gen = self.next_gen.wrapping_add(1);
        let gen = self.next_gen;
        let until = entry.until;
        self.entries.insert(key.clone(), (until, gen, entry));
        self.by_expiry.insert((until, gen, key));
    }
}

/// Answers by the hash of their token.
#[derive(Default)]
struct Cache {
    active: Bucket,
    inactive: Bucket,
    asking: HashMap<String, Question>,
}

impl Cache {
    fn get(&self, key: &str, now: i64) -> Option<&Entry> {
        let entry = self.active.get(key).or_else(|| self.inactive.get(key));
        entry.filter(|entry| entry.until > now)
    }

    /// Keep `entry`, evicting the earliest-expiring of its kind in O(log n) when full.
    fn insert(&mut self, key: String, entry: Entry, capacity: usize) {
        let (kind, other) = match entry.token {
            Some(_) => (&mut self.active, &mut self.inactive),
            None => (&mut self.inactive, &mut self.active),
        };
        other.remove(&key);
        kind.insert(key, entry, capacity);
    }
}

/// Somebody waiting for a [`Question`]. The last to go takes it along,
/// answered or not.
struct Asked<'a> {
    client: &'a IntrospectionClient,
    key: &'a str,
    question: Question,
}

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        if let Ok(mut cache) = self.client.cache.lock() {
            // An answered one is in the cache, or is an error to ask about again.
            if self.question.initialized() || Arc::strong_count(&self.question) == 2 {
                let asking = cache.asking.get(self.key);
                if asking.is_some_and(|asking| Arc::ptr_eq(asking, &self.question)) {
                    cache.asking.remove(self.key);
                }
            }
        }
    }
}

/// A client of one introspection endpoint.
pub struct IntrospectionClient {
    endpoint: String,
    require_https: bool,
    client_id: String,
    client_secret: Zeroizing<String>,
    http: reqwest::Client,
    cache_seconds: i64,
    leeway_seconds: i64,
    capacity: usize,
    cache: Mutex<Cache>,
    outbound: Arc<Semaphore>,
}

impl std::fmt::Debug for IntrospectionClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntrospectionClient")
            .field("endpoint", &self.endpoint)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// `application/x-www-form-urlencoded` encoding, as RFC 6749 §2.3.1 applies
/// to both halves of HTTP Basic client credentials.
fn form_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => {
                (b as char).to_string()
            }
            b' ' => "+".to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

impl IntrospectionClient {
    /// A client of `endpoint` authenticating with HTTP Basic.
    pub fn new(
        endpoint: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        http: reqwest::Client,
    ) -> Self {
        IntrospectionClient {
            endpoint: endpoint.into(),
            require_https: false,
            client_id: client_id.into(),
            client_secret: Zeroizing::new(client_secret.into()),
            http,
            cache_seconds: 30,
            leeway_seconds: 30,
            capacity: 10_000,
            cache: Mutex::new(Cache::default()),
            outbound: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
        }
    }

    /// Require `https` for the introspection endpoint (used when the issuer is `https`).
    pub(crate) fn with_require_https(mut self, require_https: bool) -> Self {
        self.require_https = require_https;
        self
    }

    /// Cache answers for at most this long (0 disables the cache).
    pub fn with_cache_seconds(mut self, seconds: i64) -> Self {
        self.cache_seconds = seconds.max(0);
        self
    }

    /// Clock skew tolerated on `nbf`. Default 30 seconds.
    pub fn with_leeway_seconds(mut self, seconds: i64) -> Self {
        self.leeway_seconds = seconds.max(0);
        self
    }

    /// The claims of `token` when it is active, `None` when not.
    pub async fn introspect(
        &self,
        token: &str,
        now: i64,
    ) -> Result<Option<AccessToken>, IntrospectionError> {
        if self.cache_seconds == 0 {
            let _permit = self
                .outbound
                .acquire()
                .await
                .map_err(|_| IntrospectionError::Unreachable)?;
            let entry = self.ask(token, now).await?;
            return Ok(entry.token.filter(|t| t.exp > now));
        }
        let key = sha256_b64(token.as_bytes());
        let question = {
            let mut cache = self.cache.lock().expect("introspection cache");
            if let Some(entry) = cache.get(&key, now) {
                return Ok(entry.token.clone());
            }
            if let Some(existing) = cache.asking.get(&key) {
                existing.clone()
            } else {
                if cache.asking.len() >= MAX_IN_FLIGHT {
                    return Err(IntrospectionError::Unreachable);
                }
                let q = Question::default();
                cache.asking.insert(key.clone(), q.clone());
                q
            }
        };
        let asked = Asked {
            client: self,
            key: &key,
            question,
        };
        let answer = asked
            .question
            .get_or_init(|| async {
                let _permit = self
                    .outbound
                    .acquire()
                    .await
                    .map_err(|_| IntrospectionError::Unreachable)?;
                let result = self.ask(token, now).await;
                if let Ok(entry) = &result {
                    let mut cache = self.cache.lock().expect("introspection cache");
                    cache.insert(key.clone(), entry.clone(), self.capacity);
                }
                result
            })
            .await;
        match answer {
            Ok(entry) if entry.until > now => Ok(entry.token.clone()),
            Ok(entry) if entry.token.as_ref().is_some_and(|t| t.exp <= now) => Ok(None),
            Ok(_) => {
                // Coalesced entry already past its cache horizon for this waiter's `now`.
                let _permit = self
                    .outbound
                    .acquire()
                    .await
                    .map_err(|_| IntrospectionError::Unreachable)?;
                let fresh = self.ask(token, now).await?;
                Ok(fresh.token.filter(|t| t.exp > now))
            }
            Err(e) => Err(e.clone()),
        }
    }

    async fn ask(&self, token: &str, now: i64) -> Result<Entry, IntrospectionError> {
        if !is_secure_url(&self.endpoint) || (self.require_https && !is_https(&self.endpoint)) {
            return Err(IntrospectionError::Insecure);
        }
        let encoded_secret = Zeroizing::new(form_encode(&self.client_secret));
        let response = self
            .http
            .post(&self.endpoint)
            .basic_auth(form_encode(&self.client_id), Some(encoded_secret.as_str()))
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&[("token", token), ("token_type_hint", "access_token")])
            .send()
            .await
            .map_err(|_| IntrospectionError::Unreachable)?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED
            || response.status() == reqwest::StatusCode::FORBIDDEN
        {
            return Err(IntrospectionError::Unauthorized);
        }
        if !response.status().is_success() {
            return Err(IntrospectionError::Unreachable);
        }
        let body = read_document(response)
            .await
            .map_err(|_| IntrospectionError::Unreachable)?
            .ok_or(IntrospectionError::Invalid)?;
        let body = serde_json::from_slice(&body).map_err(|_| IntrospectionError::Invalid)?;
        let (token, until) =
            interpret_with_leeway(body, now, self.cache_seconds, self.leeway_seconds)?;
        Ok(Entry { token, until })
    }
}

/// An introspection response as an [`AccessToken`] (when active), and how
/// long it may be cached: never past `exp` (RFC 7662 §4).
pub fn interpret(
    body: Value,
    now: i64,
    cache_seconds: i64,
) -> Result<(Option<AccessToken>, i64), IntrospectionError> {
    interpret_with_leeway(body, now, cache_seconds, 0)
}

/// Like [`interpret`], tolerating `leeway_seconds` of clock skew on `nbf`.
pub fn interpret_with_leeway(
    body: Value,
    now: i64,
    cache_seconds: i64,
    leeway_seconds: i64,
) -> Result<(Option<AccessToken>, i64), IntrospectionError> {
    let leeway = leeway_seconds.max(0);
    let Value::Object(claims) = body else {
        return Err(IntrospectionError::Invalid);
    };
    let active = claims
        .get("active")
        .and_then(Value::as_bool)
        .ok_or(IntrospectionError::Invalid)?;
    if !active {
        return Ok((None, now.saturating_add(cache_seconds)));
    }
    if let Some(token_type) = claims.get("token_type") {
        let Some(kind) = token_type.as_str() else {
            return Err(IntrospectionError::Invalid);
        };
        if !kind.eq_ignore_ascii_case("Bearer") && !kind.eq_ignore_ascii_case("DPoP") {
            return Ok((None, now.saturating_add(cache_seconds)));
        }
    }
    let nbf = if claims.contains_key("nbf") {
        Some(int_claim(&claims, "nbf").ok_or(IntrospectionError::Invalid)?)
    } else {
        None
    };
    let token = AccessToken::from_claims(claims).map_err(|_| IntrospectionError::Invalid)?;
    if token.exp <= now {
        return Ok((None, now.saturating_add(cache_seconds)));
    }
    if let Some(nbf) = nbf.filter(|&t| t > now.saturating_add(leeway)) {
        let until = now
            .saturating_add(cache_seconds)
            .min(nbf.saturating_sub(leeway));
        return Ok((None, until));
    }
    let until = now.saturating_add(cache_seconds).min(token.exp);
    Ok((Some(token), until))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Answers with `body` after a moment, whatever the token; also counts.
    async fn serving(body: Value) -> (IntrospectionClient, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/introspect", listener.local_addr().unwrap());
        let served = Arc::new(AtomicUsize::new(0));
        let count = served.clone();
        let body = body.to_string();
        let answer = format!(
            "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let answer = answer.clone();
                tokio::spawn(async move {
                    let _ = socket.read(&mut [0; 4096]).await;
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    let _ = socket.write_all(answer.as_bytes()).await;
                });
            }
        });
        let client = IntrospectionClient::new(endpoint, "id", "secret", reqwest::Client::new());
        (client, served)
    }

    #[tokio::test]
    async fn requests_with_the_same_token_ask_once() {
        let answer = json!({ "active": true, "iss": "i", "sub": "s", "exp": 5_000 });
        let (client, served) = serving(answer).await;
        let abandoned = std::time::Duration::from_millis(20);
        let abandoned = tokio::time::timeout(abandoned, client.introspect("t", 0));
        assert!(abandoned.await.is_err());
        assert!(client.cache.lock().unwrap().asking.is_empty());
        let (a, b, c) = tokio::join!(
            client.introspect("t", 0),
            client.introspect("t", 0),
            client.introspect("t", 0)
        );
        for token in [a, b, c, client.introspect("t", 0).await] {
            assert!(token.unwrap().is_some());
        }
        let served = served.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(served, 2, "the abandoned one, and one for all the others");
        assert!(client.cache.lock().unwrap().asking.is_empty());
    }

    #[tokio::test]
    async fn no_token_is_sent_over_http() {
        let http = reqwest::Client::new;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = IntrospectionClient::new("http://id.example.com/x", "id", "secret", http());
        let answer = client.introspect("t", 0).await;
        assert_eq!(answer, Err(IntrospectionError::Insecure));
        let loopback = IntrospectionClient::new("http://127.0.0.1:9/x", "id", "secret", http())
            .with_require_https(true);
        assert_eq!(
            loopback.introspect("t", 0).await,
            Err(IntrospectionError::Insecure)
        );
    }

    #[tokio::test]
    async fn coalesced_waiter_never_gets_expired_token() {
        let body = json!({ "active": true, "iss": "i", "sub": "s", "exp": 105 });
        let (client, _) = serving(body).await;
        let (early, late) = tokio::join!(client.introspect("t", 100), client.introspect("t", 106));
        assert!(early.unwrap().is_some());
        assert!(late.unwrap().is_none(), "expired for the late waiter");
    }

    #[test]
    fn inactive_answers_take_no_room_from_active_ones() {
        let entry = |active: bool, until| {
            let claims = json!({ "active": true, "iss": "i", "sub": "s", "exp": 5_000 });
            let token = interpret(claims, 0, 60).unwrap().0;
            Entry {
                token: token.filter(|_| active),
                until,
            }
        };
        let mut cache = Cache::default();
        cache.insert("good".into(), entry(true, 100), 3);
        for n in 0..10 {
            cache.insert(format!("bad{n}"), entry(false, 100), 3);
        }
        assert!(cache.get("good", 0).is_some());
        assert!(cache.get("bad9", 0).is_some(), "the newest is kept");
        assert_eq!(cache.inactive.len(), 3);
        // Those past their time go first.
        cache.insert("old".into(), entry(true, 5), 3);
        cache.insert("new".into(), entry(true, 100), 3);
        cache.insert("newer".into(), entry(true, 100), 3);
        for key in ["good", "new", "newer"] {
            assert!(cache.get(key, 10).is_some(), "{key}");
        }
        // One answer for each token.
        cache.insert("good".into(), entry(false, 100), 3);
        assert!(cache.get("good", 10).unwrap().token.is_none());
    }

    // req: rfc7662-4-m
    #[test]
    fn an_active_answer_is_never_cached_past_the_token_exp() {
        let now = 1_000;
        let (token, until) = interpret(
            json!({ "active": true, "iss": "i", "sub": "s", "exp": now + 10, "scope": "a b" }),
            now,
            60,
        )
        .unwrap();
        assert!(token.unwrap().has_scope("b"));
        assert_eq!(until, now + 10, "capped at exp, not now + 60");
        let (_, until) = interpret(
            json!({ "active": true, "iss": "i", "sub": "s", "exp": now + 600 }),
            now,
            60,
        )
        .unwrap();
        assert_eq!(until, now + 60);
    }

    #[test]
    fn inactive_expired_and_malformed_answers() {
        let (token, _) = interpret(json!({ "active": false }), 0, 30).unwrap();
        assert!(token.is_none());
        let (token, _) = interpret(
            json!({ "active": true, "iss": "i", "sub": "s", "exp": 5 }),
            10,
            30,
        )
        .unwrap();
        assert!(token.is_none(), "expired by our clock");
        let refresh = json!({
            "active": true, "iss": "i", "sub": "s", "exp": 50, "token_type": "refresh_token"
        });
        let (token, _) = interpret(refresh, 10, 30).unwrap();
        assert!(token.is_none(), "not an access token");
        assert!(interpret(json!({ "scope": "a" }), 0, 30).is_err());
        assert!(interpret(json!([]), 0, 30).is_err());
    }

    #[test]
    fn basic_credentials_are_form_encoded() {
        assert_eq!(form_encode("a b:c/é"), "a+b%3Ac%2F%C3%A9");
    }

    #[test]
    fn introspection_checks_not_before_and_token_type() {
        let now = 1_000;
        let leeway = 30;
        // Within clock leeway: accepted (including fractional NumericDate).
        let (token, _) = interpret_with_leeway(
            json!({ "active": true, "iss": "i", "sub": "s", "exp": now + 600, "nbf": now + 10 }),
            now,
            60,
            leeway,
        )
        .unwrap();
        assert!(token.is_some());

        let (token, _) = interpret_with_leeway(
            json!({
                "active": true,
                "iss": "i",
                "sub": "s",
                "exp": now + 600,
                "nbf": (now + 10) as f64 + 0.5
            }),
            now,
            60,
            leeway,
        )
        .unwrap();
        assert!(token.is_some());

        // Past clock leeway: refused, and cached only until nbf - leeway.
        let (token, until) = interpret_with_leeway(
            json!({
                "active": true,
                "iss": "i",
                "sub": "s",
                "exp": now + 600,
                "nbf": now + leeway + 1
            }),
            now,
            60,
            leeway,
        )
        .unwrap();
        assert!(token.is_none());
        assert_eq!(until, now + 1);

        let (token, until) = interpret_with_leeway(
            json!({
                "active": true,
                "iss": "i",
                "sub": "s",
                "exp": now + 600,
                "nbf": (now + leeway + 20) as f64 + 0.5
            }),
            now,
            60,
            leeway,
        )
        .unwrap();
        assert!(token.is_none());
        assert_eq!(until, now + 20);

        assert!(interpret_with_leeway(
            json!({ "active": true, "iss": "i", "sub": "s", "exp": now + 600, "nbf": "later" }),
            now,
            60,
            leeway,
        )
        .is_err());

        let (token, _) = interpret(
            json!({
                "active": true,
                "iss": "i",
                "sub": "s",
                "exp": now + 600,
                "token_type": "refresh_token"
            }),
            now,
            60,
        )
        .unwrap();
        assert!(token.is_none());

        assert!(interpret(
            json!({
                "active": true,
                "iss": "i",
                "sub": "s",
                "exp": now + 600,
                "token_type": 123
            }),
            now,
            60,
        )
        .is_err());

        for valid_type in ["Bearer", "bearer", "DPoP", "dpop"] {
            let (token, _) = interpret(
                json!({
                    "active": true,
                    "iss": "i",
                    "sub": "s",
                    "exp": now + 600,
                    "token_type": valid_type
                }),
                now,
                60,
            )
            .unwrap();
            assert!(token.is_some(), "expected {valid_type} to be accepted");
        }
    }
}
