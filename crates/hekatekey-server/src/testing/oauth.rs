//! Helpers for the token-binding, agent and token-exchange tests: HTTP
//! calls, accounts, API keys, agents, DPoP keys and proofs, client
//! assertions.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::delegation::DelegationChain;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::token::{AccessTokenGrant, TokenSubjectKind};
use reqwest::header::{HeaderMap, SET_COOKIE};
use serde_json::{json, Value};
use uuid::Uuid;

use super::App;

pub const PASSWORD: &str = "correct horse battery staple";

/// Sends `request`; returns status, headers and the JSON body (`Null` when
/// the body is not JSON).
pub async fn call(request: reqwest::RequestBuilder) -> (u16, HeaderMap, Value) {
    let response = request.send().await.expect("request sent");
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let text = response.text().await.expect("body");
    (
        status,
        headers,
        serde_json::from_str(&text).unwrap_or(Value::Null),
    )
}

pub fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap()
}

/// Signs up; returns the cookie-holding client and `/auth/me`.
pub async fn signup(app: &App, email: &str, organization: &str) -> (reqwest::Client, Value) {
    let client = browser();
    let (status, _, me) =
        call(client.post(app.url("/auth/signup")).json(
            &json!({ "email": email, "password": PASSWORD, "organizationName": organization }),
        ))
        .await;
    assert_eq!(status, 201, "signup: {me}");
    (client, me)
}

/// Invites `email` as `role` and accepts as a new account.
pub async fn add_member(
    app: &App,
    inviter: &reqwest::Client,
    email: &str,
    role: &str,
) -> (reqwest::Client, Value) {
    let (status, _, body) = call(
        inviter
            .post(app.url("/organizations/current/invitations"))
            .json(&json!({ "email": email, "role": role })),
    )
    .await;
    assert_eq!(status, 201, "invite: {body}");
    let token = body["token"].as_str().unwrap().to_string();
    let client = browser();
    let (status, _, me) = call(
        client
            .post(app.url(&format!("/invitations/{token}/accept")))
            .json(&json!({ "password": PASSWORD, "displayName": "Member" })),
    )
    .await;
    assert_eq!(status, 200, "accept: {me}");
    (client, me)
}

pub fn user_id(me: &Value) -> String {
    me["user"]["userId"].as_str().unwrap().to_string()
}

pub fn org_id(me: &Value) -> String {
    me["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string()
}

/// The session's first token pair, optionally DPoP-bound to `key`.
pub async fn session_tokens(
    app: &App,
    browser: &reqwest::Client,
    key: Option<&DpopKey>,
    issuer: &str,
) -> (u16, HeaderMap, Value) {
    let mut request = browser.post(app.url("/auth/token"));
    if let Some(key) = key {
        request = request.header(
            "DPoP",
            key.proof("POST", &format!("{issuer}/auth/token"), None, None),
        );
    }
    call(request).await
}

/// Creates an API key with `scopes`; returns `(client_id, full key)`.
pub async fn create_api_key(app: &App, owner: &reqwest::Client, scopes: Value) -> (String, String) {
    let (status, _, body) = call(
        owner
            .post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "svc", "scopes": scopes })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    (
        body["apiKey"]["keyId"].as_str().unwrap().to_string(),
        body["key"].as_str().unwrap().to_string(),
    )
}

/// The secret part of a `wsk_<org>_<client>_<secret>` key.
pub fn secret_of(key: &str) -> String {
    key.splitn(4, '_').nth(3).unwrap().to_string()
}

/// A POST to the token endpoint with `form`, HTTP Basic when `basic`, and
/// a DPoP proof when `dpop`.
pub async fn token_request(
    app: &App,
    form: &[(&str, &str)],
    basic: Option<(&str, &str)>,
    dpop: Option<String>,
) -> (u16, HeaderMap, Value) {
    let mut request = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .form(form);
    if let Some((id, secret)) = basic {
        request = request.basic_auth(id, Some(secret));
    }
    if let Some(proof) = dpop {
        request = request.header("DPoP", proof);
    }
    call(request).await
}

pub async fn introspect(app: &App, client_id: &str, secret: &str, token: &str) -> Value {
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/introspect"))
            .basic_auth(client_id, Some(secret))
            .form(&[("token", token)]),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body
}

/// A JWT's payload, unverified.
pub fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A P-256 key a client proves possession of (backed by `aws-lc-rs`).
pub struct DpopKey {
    pub signing: JwsSigningKey,
}

impl DpopKey {
    pub fn generate() -> Self {
        DpopKey {
            signing: JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap(),
        }
    }

    pub fn public_jwk(&self) -> Value {
        let mut jwk = self.signing.public_jwk("dpop").unwrap();
        if let Some(obj) = jwk.as_object_mut() {
            obj.remove("kid");
            obj.remove("alg");
        }
        jwk
    }

    pub fn thumbprint(&self) -> String {
        hekatekey_resource::jose::parse_public_jwk(&self.public_jwk())
            .unwrap()
            .thumbprint()
            .unwrap()
    }

    /// Sign `claims` under `header` as a compact JWS.
    pub fn sign(&self, header: &Value, claims: &Value) -> String {
        self.signing.sign_raw_header(header, claims).unwrap()
    }

    /// A DPoP proof for `method url`, with `ath` for `access_token` and
    /// `nonce` when given.
    pub fn proof(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
    ) -> String {
        let mut claims = json!({
            "jti": Uuid::new_v4().to_string(),
            "htm": method,
            "htu": url,
            "iat": now(),
        });
        if let Some(token) = access_token {
            claims["ath"] = json!(hekatekey_resource::dpop::access_token_hash(token));
        }
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        self.proof_with(&claims)
    }

    pub fn proof_with(&self, claims: &Value) -> String {
        self.sign(
            &json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": self.public_jwk() }),
            claims,
        )
    }

    /// A `private_key_jwt` client assertion for `client_id` at `audience`.
    pub fn assertion(&self, client_id: &str, audience: &str) -> String {
        self.sign(
            &json!({ "alg": "ES256", "typ": "JWT" }),
            &json!({
                "iss": client_id, "sub": client_id, "aud": audience,
                "iat": now(), "exp": now() + 120, "jti": Uuid::new_v4().to_string(),
            }),
        )
    }

    /// `{"keys": [this key]}`.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [self.public_jwk()] })
    }
}

/// Registers an agent in `owner`'s organization with `body` (merged over
/// defaults: this key, the given scopes); returns the agent view.
pub async fn create_agent(app: &App, owner: &reqwest::Client, key: &DpopKey, body: Value) -> Value {
    let mut request = json!({
        "name": "research assistant",
        "description": "reads reports for its sponsor",
        "scopes": ["reports:read"],
        "jwks": key.jwks(),
    });
    for (k, v) in body.as_object().unwrap() {
        request[k] = v.clone();
    }
    let (status, _, agent) = call(
        owner
            .post(app.url("/organizations/current/agents"))
            .json(&request),
    )
    .await;
    assert_eq!(status, 201, "create agent: {agent}");
    agent
}

pub const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const REFRESH_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:refresh_token";

/// An agent's own access token (client credentials, private_key_jwt as its
/// OAuth client `client_id`, DPoP with `key`).
pub async fn agent_token(
    app: &App,
    issuer: &str,
    client_id: &str,
    key: &DpopKey,
    extra: &[(&str, &str)],
) -> (u16, HeaderMap, Value) {
    let assertion = key.assertion(client_id, issuer);
    let mut form = vec![
        ("grant_type", "client_credentials"),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", assertion.as_str()),
    ];
    form.extend_from_slice(extra);
    token_request(
        app,
        &form,
        None,
        Some(key.proof("POST", &format!("{issuer}/oauth/token"), None, None)),
    )
    .await
}

/// The session token in a response's `Set-Cookie`.
pub fn session_from(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| c.strip_prefix("hekatekey_session="))
        .map(|rest| rest.split(';').next().unwrap().to_string())
}

/// Mints a signed access token for `subject` (of `kind`) with `actor_agent`
/// in its `act` chain.
pub async fn mint_token_with_agent_actor(
    app: &App,
    org_id: Uuid,
    kind: TokenSubjectKind,
    subject: Uuid,
    client_id: &str,
    scopes: &[&str],
    actor_agent: Uuid,
) -> String {
    let config = crate::auth::token_routes::token_config(&app.state, Some(org_id))
        .await
        .expect("token config")
        .expect("tokens configured");
    let stored: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    let grant = AccessTokenGrant {
        issuer: config.issuer.clone(),
        audience: config.audience(),
        kind,
        subject,
        org_id,
        scopes: ScopeSet::from_stored(&stored),
        client_id: client_id.to_string(),
        role: None,
        family_id: None,
        ttl: config.access_token_ttl(),
        more_audiences: Vec::new(),
        auth_time: None,
        acr: None,
        amr: None,
    };
    let chain = DelegationChain::extend(&actor_agent.to_string(), TokenSubjectKind::Agent, None);
    let extras = crate::auth::token_routes::ClaimExtras {
        act: Some(chain.act),
        agent_id: Some(actor_agent),
        ..Default::default()
    };
    let (token, _) = app
        .state
        .tokens
        .mint_with(config.access_token_alg(), grant, extras)
        .await
        .expect("mint access token");
    token
}

/// Mints a signed user access token carrying a `may_act` claim naming `agent`.
pub async fn mint_user_token_with_may_act(
    app: &App,
    org_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    scopes: &[&str],
    agent: Uuid,
) -> String {
    let config = crate::auth::token_routes::token_config(&app.state, Some(org_id))
        .await
        .expect("token config")
        .expect("tokens configured");
    let stored: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
    let scope_set = ScopeSet::from_stored(&stored);
    let expires = chrono::Utc::now() + chrono::Duration::hours(1);
    let family = app
        .state
        .tokens
        .refresh
        .create_family(
            hekatekey_identity::refresh::NewRefreshFamily {
                org_id,
                user_id,
                session_id,
                scopes: scope_set.clone(),
                absolute_expires_at: expires,
                client_id: hekatekey_identity::token::FIRST_PARTY_CLIENT_ID.to_string(),
                offline: false,
                context: None,
            },
            &hekatekey_identity::refresh::hash_refresh_token(
                &hekatekey_identity::refresh::generate_refresh_token(),
            ),
            expires,
        )
        .await
        .expect("create refresh family");
    let grant = AccessTokenGrant {
        issuer: config.issuer.clone(),
        audience: config.audience(),
        kind: TokenSubjectKind::User,
        subject: user_id,
        org_id,
        scopes: scope_set,
        client_id: hekatekey_identity::token::FIRST_PARTY_CLIENT_ID.to_string(),
        role: Some(hekatekey_identity::role::Role::Owner),
        family_id: Some(family.family_id),
        ttl: config.access_token_ttl(),
        more_audiences: Vec::new(),
        auth_time: Some(now()),
        acr: None,
        amr: None,
    };
    let extras = crate::auth::token_routes::ClaimExtras {
        may_act: Some(hekatekey_identity::token::MayAct {
            sub: agent.to_string(),
            kind: Some(TokenSubjectKind::Agent),
            aud: None,
        }),
        ..Default::default()
    };
    let (token, _) = app
        .state
        .tokens
        .mint_with(config.access_token_alg(), grant, extras)
        .await
        .expect("mint may_act access token");
    token
}
