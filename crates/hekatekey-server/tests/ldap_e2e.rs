//! LDAP directories over HTTP: signing in with the directory's password,
//! import, synchronization, passwords written back, the Admin API, and what
//! a directory can never do. The directory is a server in this process,
//! spoken to over TCP and TLS (`hekatekey_server::testing::ldap`).
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::sync::Arc;

use hekatekey_identity::ldap::store::{SyncOutcome, Work};
use hekatekey_identity::mailer::{EmailMessage, Mailer};
use hekatekey_identity::role::Role;
use hekatekey_identity::ssrf::PrivateHosts;
use hekatekey_server::outbound::{Outbound, OutboundConfig};
use hekatekey_server::testing::ldap::{
    Fault, Security, TestLdap, BIND_DN, BIND_PASSWORD, GROUPS, PEOPLE,
};
use hekatekey_server::testing::scim::{bearer, mint, send, Resp};
use hekatekey_server::testing::smtp::SmtpRelay;
use hekatekey_server::testing::{isolated_pool, oidc::*, serve, spawn_with_routes, App, TestDb};
use hekatekey_server::HekatekeyState;
use reqwest::Method;
use serde_json::{json, Value};

const REDIRECT: &str = "https://app.example.test/callback";
const PROVIDER: &str = "org.keycloak.storage.UserStorageProvider";
const MAPPER: &str = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";
const MASK: &str = "**********";
/// What people have in the directory.
const SECRET: &str = "directory password";

/// The realm `acme` with its owner, who also operates the platform, a
/// confidential client, and a directory to be connected.
struct World {
    app: App,
    pool: sqlx::PgPool,
    db: TestDb,
    owner: User,
    client: (String, String),
    ldap: TestLdap,
}

fn dn(uid: &str) -> String {
    format!("uid={uid},{PEOPLE}")
}

fn outbound(servers: &[&TestLdap], private: &[&str], plaintext: bool) -> Arc<Outbound> {
    let config = OutboundConfig {
        trusted_cas: servers
            .iter()
            .map(|ldap| ldap.ca_der.clone().into())
            .collect(),
        private_hosts: PrivateHosts::parse(private).unwrap(),
        allow_plaintext_ldap: plaintext,
        ..OutboundConfig::default()
    };
    Arc::new(Outbound::new(config).unwrap())
}

async fn world_with(label: &str, ldap: TestLdap, settings: Value) -> Option<World> {
    let outbound = outbound(&[&ldap], &["localhost"], false);
    world_from(label, ldap, settings, move |state| {
        state.with_outbound(outbound)
    })
    .await
}

/// With a second directory's server that is trusted.
async fn world_beside(label: &str, other: &TestLdap) -> Option<World> {
    let ldap = TestLdap::start(Security::Tls).await;
    let outbound = outbound(&[&ldap, other], &["localhost"], false);
    world_from(label, ldap, json!({}), move |state| {
        state.with_outbound(outbound)
    })
    .await
}

async fn world_from(
    label: &str,
    ldap: TestLdap,
    settings: Value,
    customize: impl FnOnce(HekatekeyState) -> HekatekeyState,
) -> Option<World> {
    let Some((pool, db)) = isolated_pool(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let mut limits = json!({ "rateLimit": { "maxRequests": 1000, "windowSeconds": 60 } });
    for (key, value) in settings.as_object().unwrap() {
        limits[key] = value.clone();
    }
    let app = spawn_with_routes(&pool, limits, customize, Default::default()).await;
    let owner = signup(&app, "owner@example.com", "Acme").await;
    let slug = json!({ "slug": "acme" });
    let slug = owner
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&slug);
    assert_eq!(send(slug).await.status, 200);
    make_operator(&app, &owner).await;
    let (id, secret) = register(&app, &owner, web_client(REDIRECT)).await;
    Some(World {
        app,
        pool,
        db,
        owner,
        client: (id, secret.unwrap()),
        ldap,
    })
}

async fn world(label: &str) -> Option<World> {
    world_with(label, TestLdap::start(Security::Tls).await, json!({})).await
}

/// How a sign-in at the realm's page ended.
#[derive(Debug, PartialEq, Eq)]
enum Signed {
    In,
    Refused(String),
    /// Signed in, and turned away at the client: not a member any more.
    NoAccess,
    /// The directory wants a new password.
    MustChange,
}

impl World {
    async fn api(&self) -> reqwest::Client {
        let token = send(self.owner.api.post(self.app.url("/auth/token"))).await;
        bearer(token.body["access_token"].as_str().unwrap())
    }

    async fn admin(&self, method: Method, path: &str, body: Value) -> Resp {
        let url = self.app.url(&format!("/admin/realms/acme{path}"));
        send(self.api().await.request(method, url).json(&body)).await
    }

    async fn get(&self, path: &str) -> Value {
        let found = self.admin(Method::GET, path, Value::Null).await;
        assert_eq!(found.status, 200, "{path}: {}", found.text);
        found.body
    }

    async fn post(&self, path: &str, body: Value) -> Resp {
        self.admin(Method::POST, path, body).await
    }

    async fn create(&self, path: &str, body: Value) -> String {
        let made = self.post(path, body).await;
        assert_eq!(made.status, 201, "{path}: {}", made.text);
        let location = made.header("location").unwrap();
        location.rsplit('/').next().unwrap().to_string()
    }

    fn settings(&self, extra: &[(&str, &str)]) -> Value {
        let mut config = json!({
            "connectionUrl": [self.ldap.url()],
            "bindDn": [BIND_DN],
            "bindCredential": [BIND_PASSWORD],
            "usersDn": [PEOPLE],
            "editMode": ["READ_ONLY"],
        });
        for (key, value) in extra {
            config[*key] = json!([value]);
        }
        json!({
            "name": "ldap", "providerId": "ldap", "providerType": PROVIDER, "config": config,
        })
    }

    /// Connect the directory; its id.
    async fn connect(&self, extra: &[(&str, &str)]) -> String {
        self.create("/components", self.settings(extra)).await
    }

    async fn mapper(&self, directory: &str, kind: &str, config: &[(&str, &str)]) -> String {
        let config: serde_json::Map<String, Value> = config
            .iter()
            .map(|(key, value)| (key.to_string(), json!([value])))
            .collect();
        let mapper = json!({
            "name": kind, "providerId": kind, "providerType": MAPPER,
            "parentId": directory, "config": config,
        });
        self.create("/components", mapper).await
    }

    async fn sync(&self, directory: &str, action: &str) -> Value {
        let path = format!("/user-storage/{directory}/sync?action={action}");
        let done = self.post(&path, Value::Null).await;
        assert_eq!(done.status, 200, "{}", done.text);
        done.body
    }

    async fn full_sync(&self, directory: &str) -> Value {
        self.sync(directory, "triggerFullSync").await
    }

    /// Change settings of the realm.
    async fn set(&self, settings: Value) {
        let set = self.admin(Method::PUT, "", settings).await;
        assert_eq!(set.status, 204, "{}", set.text);
    }

    /// The password grant (Keycloak's direct access grants).
    async fn grant(&self, name: &str, password: &str) -> Resp {
        self.token(&[
            ("grant_type", "password"),
            ("username", name),
            ("password", password),
            ("scope", "openid offline_access"),
        ])
        .await
    }

    async fn allow_the_password_grant(&self) {
        let found = self
            .get(&format!("/clients?clientId={}", self.client.0))
            .await;
        let path = format!("/clients/{}", found[0]["id"].as_str().unwrap());
        let on = json!({
            "directAccessGrantsEnabled": true, "consentRequired": false,
            "protocolMappers": [{
                "name": "amr", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper",
                "config": { "id.token.claim": "true" }
            }]
        });
        let set = self.admin(Method::PUT, &path, on).await;
        assert_eq!(set.status, 204, "{}", set.text);
    }

    /// Lifetimes of the realm: remembered or not, sessions differ.
    async fn lifetimes(&self) {
        let limits = json!({
            "rememberMe": true, "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 3600,
            "ssoSessionIdleTimeoutRememberMe": 7200, "ssoSessionMaxLifespanRememberMe": 86400,
        });
        self.set(limits).await;
    }

    /// Whether each session of a user is remembered, and its hours at most.
    async fn sessions_of(&self, name: &str) -> Vec<(bool, i64)> {
        let sql = "SELECT remember_me, \
                   round(extract(epoch FROM expires_at - created_at) / 3600)::bigint \
                   FROM hekatekey_sessions WHERE user_id = $1::uuid ORDER BY created_at";
        let id = self.id_of(name).await;
        let sessions = sqlx::query_as(sql).bind(id).fetch_all(&self.pool).await;
        sessions.unwrap()
    }

    /// Fill in the sign-in page and ask to be remembered.
    async fn remembered(&self, browser: &Browser, name: &str) -> Landing {
        let (login, _) = self.login_page(browser).await;
        let fields = [("email", name), ("password", SECRET), ("rememberMe", "on")];
        browser.submit(&login, &fields, None).await
    }

    async fn login_page(&self, browser: &Browser) -> (Page, Authorize) {
        let request = Authorize::new(&self.client.0, REDIRECT)
            .set("scope", "openid profile email offline_access");
        let url = request
            .url(&self.app.url("/realms/acme"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        (browser.open(&url).await.page(), request)
    }

    /// Sign in at the realm's page.
    async fn try_in(&self, name: &str, password: &str) -> Signed {
        let browser = Browser::new(&self.app);
        let (login, _) = self.login_page(&browser).await;
        match browser.login(&login, name, password).await {
            Landing::Page(page) => match page.text("#login-error") {
                Some(error) => Signed::Refused(error),
                None if page.has("input[name=password-new]") => Signed::MustChange,
                None => {
                    assert!(page.has("button#consent-approve"), "{}", page.body);
                    Signed::In
                }
            },
            landing if landing.param("code").is_some() => Signed::In,
            _ => Signed::NoAccess,
        }
    }

    async fn is_refused(&self, name: &str, password: &str) {
        let signed = self.try_in(name, password).await;
        assert!(matches!(signed, Signed::Refused(_)), "{name}: {signed:?}");
    }

    /// Sign in and get tokens; the browser stays signed in.
    async fn tokens(&self, name: &str, password: &str) -> (Browser, Value) {
        let browser = Browser::new(&self.app);
        let (login, request) = self.login_page(&browser).await;
        let landing = match browser.login(&login, name, password).await {
            Landing::Page(consent) => browser.approve(&consent).await,
            landing => landing,
        };
        let code = landing.param("code").expect("a code");
        let verifier = request.verifier.as_deref().unwrap();
        let tokens = self
            .token(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", verifier),
            ])
            .await;
        assert_eq!(tokens.status, 200, "{}", tokens.text);
        (browser, tokens.body)
    }

    async fn token(&self, form: &[(&str, &str)]) -> Resp {
        let request = reqwest::Client::new()
            .post(self.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(&self.client.0, Some(&self.client.1))
            .form(form);
        send(request).await
    }

    async fn refresh(&self, tokens: &Value) -> Resp {
        let token = tokens["refresh_token"].as_str().unwrap();
        self.token(&[("grant_type", "refresh_token"), ("refresh_token", token)])
            .await
    }

    /// The realm's user of that name.
    async fn user(&self, name: &str) -> Option<Value> {
        let found = self
            .get(&format!("/users?username={name}&exact=true"))
            .await;
        let id = found[0]["id"].as_str()?.to_string();
        Some(self.get(&format!("/users/{id}")).await)
    }

    async fn id_of(&self, name: &str) -> String {
        let user = self.user(name).await.unwrap_or_else(|| panic!("no {name}"));
        user["id"].as_str().unwrap().to_string()
    }

    /// Paths of the groups of a user.
    async fn groups_of(&self, name: &str) -> Vec<String> {
        let id = self.id_of(name).await;
        let groups = self.get(&format!("/users/{id}/groups")).await;
        let groups = groups.as_array().unwrap().iter();
        let mut groups: Vec<_> = groups
            .map(|group| group["path"].as_str().unwrap().to_string())
            .collect();
        groups.sort();
        groups
    }

    /// Let time pass for the synchronizations.
    async fn an_hour_later(&self) {
        for sql in [
            "UPDATE hekatekey_directory_sync SET created_at = created_at - interval '1 hour', \
             full_at = full_at - interval '1 hour', \
             full_failed_at = full_failed_at - interval '1 hour', \
             changed_at = changed_at - interval '1 hour', \
             changed_failed_at = changed_failed_at - interval '1 hour', \
             refresh_at = refresh_at - interval '1 hour', \
             refresh_failed_at = refresh_failed_at - interval '1 hour', \
             check_at = check_at - interval '1 hour', \
             check_failed_at = check_failed_at - interval '1 hour', \
             confirmed_at = confirmed_at - interval '1 hour'",
            "UPDATE hekatekey_directory_users SET checked_at = checked_at - interval '1 hour', \
             refreshed_at = refreshed_at - interval '1 hour', \
             gone_since = gone_since - interval '1 hour'",
        ] {
            sqlx::query(sql).execute(&self.pool).await.unwrap();
        }
    }

    async fn worker(&self) -> usize {
        self.app.state.run_directory_worker_once().await.unwrap()
    }

    async fn status(&self, directory: &str) -> Value {
        self.get(&format!("/user-storage/{directory}/status")).await
    }

    async fn is_enabled(&self, name: &str) -> bool {
        self.user(name).await.unwrap()["enabled"] == true
    }

    /// The reasons of the failed sign-ins, oldest first.
    async fn failures(&self) -> Vec<String> {
        self.audited("login_failed", "reason").await
    }

    async fn audited(&self, event: &str, key: &str) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT coalesce(metadata->>$2, '') FROM hekatekey_audit_events \
             WHERE event_type = $1 ORDER BY created_at, event_id",
        )
        .bind(event)
        .bind(key)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    /// Binds asked for since the last call, but for the server's own.
    fn binds(&self) -> Vec<(String, String)> {
        let binds = self.ldap.take_binds();
        binds.into_iter().filter(|(dn, _)| dn != BIND_DN).collect()
    }

    /// `password` was not sent since the last call.
    fn unsent(&self, password: &str) {
        let binds = self.binds();
        assert!(binds.iter().all(|(_, sent)| sent != password), "{binds:?}");
    }

    async fn local_user(&self, user: Value) -> String {
        let mut user = user;
        user["credentials"] = json!([{ "type": "password", "value": PASSWORD }]);
        self.create("/users", user).await
    }

    /// Change the signed-in member's password.
    async fn change(&self, browser: &Browser, old: &str, new: &str) -> Resp {
        let session = browser.post_form(&self.app.url("/auth/token"), &[]).await;
        let token = session.json()["access_token"].as_str().unwrap().to_string();
        let body = json!({ "currentPassword": old, "newPassword": new });
        let url = self.app.url("/auth/password");
        send(bearer(&token).post(url).json(&body)).await
    }

    async fn reset(&self, name: &str, password: &str) -> Resp {
        let id = self.id_of(name).await;
        let body = json!({ "type": "password", "value": password, "temporary": false });
        let path = format!("/users/{id}/reset-password");
        self.admin(Method::PUT, &path, body).await
    }

    async fn done(self) {
        self.pool.close().await;
        self.db.cleanup().await;
    }
}

macro_rules! world {
    ($label:expr) => {
        match world($label).await {
            Some(world) => world,
            None => return,
        }
    };
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directorys_user_signs_in_and_is_imported_once() {
    let world = world!("ldap_sign_in");
    let external = world.ldap.add_person("ana", SECRET);
    let directory = world.connect(&[]).await;
    assert!(world.user("ana").await.is_none());

    let (_, tokens) = world.tokens(" ANA ", SECRET).await;
    let ana = world.user("ana").await.expect("imported");
    assert_eq!(ana["email"], "ana@directory.example");
    assert_eq!(ana["lastName"], "Silva");
    assert_eq!(ana["emailVerified"], false);
    assert_eq!(ana["federationLink"], directory.as_str());
    assert_eq!(ana["attributes"]["LDAP_ID"], json!([external]));
    let (_, claims) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(claims["sub"], ana["id"]);
    assert_eq!(claims["preferred_username"], "ana");

    // Known now, by name and by email, and brought up to date.
    world.ldap.set(&dn("ana"), "sn", &["Souza"]);
    let (_, again) = world.tokens("ana@directory.example", SECRET).await;
    let (_, claims) = decode_jwt(again["id_token"].as_str().unwrap());
    assert_eq!(claims["sub"], ana["id"]);
    assert_eq!(world.user("ana").await.unwrap()["lastName"], "Souza");

    // Moved and renamed, the same person by their identifier.
    let moved = format!("uid=ana.souza,ou=lisbon,{PEOPLE}");
    world.ldap.rename(&dn("ana"), &moved);
    world.ldap.set(&moved, "uid", &["ana.souza"]);
    let (_, again) = world.tokens("ana.souza", SECRET).await;
    let (_, claims) = decode_jwt(again["id_token"].as_str().unwrap());
    assert_eq!(claims["sub"], ana["id"]);
    assert_eq!(claims["preferred_username"], "ana.souza");
    assert!(world.user("ana").await.is_none());
    world.is_refused("ana", SECRET).await;

    // The password is the directory's, now.
    world.ldap.set(&moved, "userPassword", &["another one"]);
    world.is_refused("ana.souza", SECRET).await;
    assert_eq!(world.try_in("ana.souza", "another one").await, Signed::In);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directorys_session_lasts_as_the_realm_says() {
    let Some(world) = world("ldap_lifetimes").await else {
        return;
    };
    world.lifetimes().await;
    world.ldap.add_person("ana", SECRET);
    world.connect(&[]).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    let browser = Browser::new(&world.app);
    world.remembered(&browser, "ana").await;
    assert_eq!(world.sessions_of("ana").await, [(false, 1), (true, 24)]);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_password_grant_asks_the_directory_too() {
    let world = world!("ldap_grant");
    world.ldap.add_person("ana", SECRET);
    world.connect(&[]).await;
    world.allow_the_password_grant().await;
    let refused = |answer: &Resp, status: u16, error: &str| {
        assert_eq!(answer.status, status, "{}", answer.text);
        assert_eq!(answer.body["error"], error, "{}", answer.text);
    };
    for name in ["ana", "nobody"] {
        let wrong = world.grant(name, "wrong password").await;
        refused(&wrong, 400, "invalid_grant");
        assert_eq!(wrong.body["error_description"], "Invalid user credentials");
        let empty = world.grant(name, "").await;
        refused(&empty, 400, "invalid_grant");
    }
    let tokens = world.grant("Ana", SECRET).await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let (_, id) = decode_jwt(tokens.body["id_token"].as_str().unwrap());
    // As from the sign-in page: it holds in this organization only.
    assert_eq!(id["amr"], json!(["pwd", "fed"]));
    assert_eq!(world.refresh(&tokens.body).await.status, 200);

    world.ldap.fault(Some(Fault::Down));
    let down = world.grant("ana", SECRET).await;
    refused(&down, 503, "temporarily_unavailable");
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_realms_lockout_counts_a_directorys_passwords() {
    let world = world!("ldap_lockout");
    for uid in ["ana", "bia"] {
        world.ldap.add_person(uid, SECRET);
    }
    world.connect(&[]).await;
    world
        .set(json!({
            "bruteForceProtected": true, "failureFactor": 3, "waitIncrementSeconds": 600,
            "quickLoginCheckMilliSeconds": 0,
        }))
        .await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    // At the same time: three of them are looked at, and no more.
    let tries = (0..6).map(|_| world.is_refused("ana", "wrong password"));
    futures_util::future::join_all(tries).await;
    let mut reasons = world.failures().await;
    reasons.sort();
    let three = |reason: &str| vec![reason.to_string(); 3];
    let expected = [three("invalid_password"), three("locked")].concat();
    assert_eq!(reasons, expected);
    world.is_refused("ana", SECRET).await;
    // Someone who is not a member yet is protected the same.
    for _ in 0..3 {
        world.is_refused("bia", "wrong password").await;
    }
    world.is_refused("bia", SECRET).await;

    // Off, for this realm.
    world.set(json!({ "bruteForceProtected": false })).await;
    assert_eq!(world.try_in("bia", SECRET).await, Signed::In);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_realms_password_rules_are_for_passwords_kept_here() {
    let world = world!("ldap_password_rules");
    world.ldap.add_person("ana", SECRET);
    let directory = world.connect(&[("editMode", "WRITABLE")]).await;
    let mode = |more: &[(&str, &str)]| {
        let settings = world.settings(&[&[("bindCredential", MASK)], more].concat());
        let path = format!("/components/{directory}");
        let world = &world;
        async move {
            let changed = world.admin(Method::PUT, &path, settings).await;
            assert_eq!(changed.status, 204, "{}", changed.text);
        }
    };
    world.allow_the_password_grant().await;
    world
        .set(json!({
            "passwordPolicy": "digits(1) and passwordHistory(3) and forceExpiredPasswordChange(1)"
        }))
        .await;
    const OTHER: &str = "a brand new password";
    let kept = || world.ldap.values(&dn("ana"), "userPassword");

    // The directory's: by its own rules, and back to an old one.
    let (browser, _) = world.tokens("ana", SECRET).await;
    for (old, new) in [(SECRET, OTHER), (OTHER, SECRET)] {
        let changed = world.change(&browser, old, new).await;
        assert!((200..300).contains(&changed.status), "{}", changed.text);
        assert_eq!(kept(), [new]);
    }
    // Unless it is to follow the realm's.
    mode(&[("editMode", "WRITABLE"), ("validatePasswordPolicy", "true")]).await;
    let refused = world.change(&browser, SECRET, OTHER).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    assert_eq!(kept(), [SECRET]);

    // One set here follows them, and expires.
    mode(&[("editMode", "UNSYNCED")]).await;
    let refused = world.change(&browser, SECRET, OTHER).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    let changed = world.change(&browser, SECRET, "password number 1").await;
    assert!((200..300).contains(&changed.status), "{}", changed.text);
    assert_eq!(world.try_in("ana", "password number 1").await, Signed::In);
    let ana = world.id_of("ana").await;
    let aged = sqlx::query(
        "UPDATE hekatekey_credentials SET updated_at = now() - interval '2 days' \
         WHERE user_id = $1::uuid",
    );
    let aged = aged.bind(&ana).execute(&world.pool).await.unwrap();
    assert_eq!(aged.rows_affected(), 1);
    let expired = world.try_in("ana", "password number 1").await;
    assert_eq!(expired, Signed::MustChange);
    let grant = world.grant("ana", "password number 1").await;
    assert_eq!(
        grant.body["error_description"],
        "Account is not fully set up"
    );
    // The directory's again: how old that one is, is not known here.
    mode(&[("editMode", "WRITABLE")]).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    assert_eq!(world.grant("ana", SECRET).await.status, 200);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_answer_tells_a_known_name_from_an_unknown_one() {
    let world = world!("ldap_answers");
    world.ldap.add_person("ana", SECRET);
    world.ldap.add_person("new", SECRET);
    world
        .local_user(json!({ "username": "local", "email": "local@example.com" }))
        .await;
    world.connect(&[]).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    world.ldap.take_searches();
    world.binds();

    // The same message, and the same questions to the directory, whoever it
    // is: known here, only there, only here, nowhere.
    let mut answers = Vec::new();
    for name in ["ana", "new", "local", "nobody"] {
        let answer = world.try_in(name, "wrong password").await;
        let searches = world.ldap.take_searches().len();
        let binds = world.binds();
        assert_eq!(binds.len(), 1, "{name}: {binds:?}");
        // What was typed for an account of ours is not sent.
        let sent = binds[0].1 == "wrong password";
        assert_eq!(sent, ["ana", "new"].contains(&name), "{name}");
        answers.push((answer, searches));
    }
    assert!(
        answers.iter().all(|answer| *answer == answers[0]),
        "{answers:?}"
    );

    // An empty password is a bind servers accept.
    for name in ["ana", "new", "nobody"] {
        assert_eq!(world.try_in(name, "").await, answers[0].0, "{name}");
        assert_eq!(world.binds(), [], "{name}");
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_is_a_value_and_never_a_filter() {
    let world = world!("ldap_filters");
    world.ldap.add_person("ana", SECRET);
    // A name full of what filters and distinguished names are made of.
    let odd = r"ana)(uid=*";
    world.ldap.add(
        &format!(r"uid=ana)(uid\=*,{PEOPLE}"),
        &[
            ("objectClass", "inetOrgPerson"),
            ("objectClass", "organizationalPerson"),
            ("entryUUID", "8a1e6f52-7c1d-4ed5-a0ac-0f3b6fd0d2c9"),
            ("uid", odd),
            ("cn", odd),
            ("sn", "Odd"),
            ("userPassword", "its own"),
        ],
    );
    world.connect(&[]).await;
    for name in [
        "*",
        "an*",
        "ana)(objectClass=*",
        r"ana\2a",
        "a*a",
        "*)(uid=ana",
    ] {
        world.is_refused(name, SECRET).await;
        world.unsent(SECRET);
    }
    world.is_refused(odd, SECRET).await;
    assert_eq!(world.try_in(odd, "its own").await, Signed::In);
    assert!(world.user("ana").await.is_none());
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_two_entries_have_signs_nobody_in() {
    let world = world!("ldap_ambiguous");
    world.ldap.add_person("ana", SECRET);
    world.ldap.add_person("other", SECRET);
    world.ldap.set(&dn("other"), "uid", &["ana"]);
    world.connect(&[]).await;
    world.is_refused("ana", SECRET).await;
    world.unsent(SECRET);

    // Nor does one a server refers elsewhere for.
    world.ldap.set(&dn("other"), "uid", &["other"]);
    world.ldap.fault(Some(Fault::Refers));
    world.is_refused("ana", SECRET).await;
    world.unsent(SECRET);
    world.ldap.fault(None);
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    world.done().await;
}

/// Whoever answers for the directory can write any name and email there.
#[tokio::test(flavor = "multi_thread")]
async fn a_directory_never_takes_over_an_account() {
    let world = world!("ldap_takeover");
    let local = world
        .local_user(json!({ "username": "bia", "email": "bia@example.com" }))
        .await;
    let stranger = signup(&world.app, "carla@example.com", "Other").await;
    // The names and emails of a member, the owner and platform operator, and
    // someone of another organization.
    for (uid, mail) in [
        ("bia", "bia@example.com"),
        ("owner", "owner@example.com"),
        ("carla", "carla@example.com"),
    ] {
        world.ldap.add_person(uid, SECRET);
        world.ldap.set(&dn(uid), "mail", &[mail]);
    }
    let directory = world.connect(&[]).await;
    for name in ["bia", "bia@example.com", "owner@example.com"] {
        world.is_refused(name, SECRET).await;
        world.unsent(SECRET);
    }
    let synced = world.full_sync(&directory).await;
    // `bia` is taken here. The others are new people without the email.
    assert_eq!(
        (&synced["added"], &synced["failed"]),
        (&json!(2), &json!(1))
    );
    let bia = world.user("bia").await.unwrap();
    assert_eq!(bia["id"], local.as_str());
    assert_eq!(bia.get("federationLink"), None);
    assert_eq!(world.try_in("bia", PASSWORD).await, Signed::In);
    for (name, account) in [("owner", &world.owner), ("carla", &stranger)] {
        let (_, tokens) = world.tokens(name, SECRET).await;
        let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
        assert_ne!(claims["sub"], account.user_id.as_str(), "{name}");
    }
    assert_eq!(
        world.try_in("owner@example.com", PASSWORD).await,
        Signed::In
    );

    // Someone new under the name of someone who left is someone else.
    world.ldap.add_person("dora", SECRET);
    assert_eq!(world.try_in("dora", SECRET).await, Signed::In);
    let first = world.id_of("dora").await;
    world.ldap.remove(&dn("dora"));
    world.ldap.add_person("dora", "of the second dora");
    world.is_refused("dora", SECRET).await;
    world.is_refused("dora", "of the second dora").await;
    assert_eq!(world.id_of("dora").await, first);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directorys_sign_in_holds_in_its_organization_and_operates_nothing() {
    let world = world!("ldap_scope");
    world.ldap.add_person("ana", SECRET);
    world.connect(&[]).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    let ana = world.id_of("ana").await;

    // Even as a platform operator, only with an own sign-in.
    let ana_id = uuid::Uuid::parse_str(&ana).unwrap();
    let admin = &world.app.state.storage().admin;
    admin.grant_platform_admin(ana_id).await.unwrap();
    let (browser, _) = world.tokens("ana", SECRET).await;
    let me = browser.get(&world.app.url("/auth/me")).await;
    assert_eq!(me.status, 200, "{}", me.body);
    let token = browser.post_form(&world.app.url("/auth/token"), &[]).await;
    let token = token.json()["access_token"].as_str().unwrap().to_string();
    for path in [
        "/admin/realms/acme/users",
        "/admin/resources",
        "/admin/settings",
    ] {
        let refused = send(bearer(&token).get(world.app.url(path))).await;
        assert_eq!(refused.status, 403, "{path}: {}", refused.text);
    }

    // Nor as the organization's owner what only an owner does.
    let org = uuid::Uuid::parse_str(&world.owner.org).unwrap();
    let owner = Role::Owner;
    let orgs = &world.app.state.storage().orgs;
    orgs.change_member_role(org, ana_id, owner).await.unwrap();
    let transfer = browser
        .http
        .post(world.app.url("/organizations/current/transfer-ownership"))
        .json(&json!({ "userId": world.owner.user_id }));
    let refused = send(transfer).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert!(
        refused.text.contains("identity provider"),
        "{}",
        refused.text
    );

    // The sign-in that belongs to no organization does not take it.
    let login = |name: &str, password: &str| {
        let body = json!({ "email": name, "password": password });
        let url = world.app.url("/auth/login");
        send(reqwest::Client::new().post(url).json(&body))
    };
    world.binds();
    let refused = login("ana@directory.example", SECRET).await;
    let unknown = login("nobody@directory.example", SECRET).await;
    assert_eq!(
        (refused.status, &refused.text),
        (unknown.status, &unknown.text)
    );
    assert_eq!(refused.status, 401);
    assert_eq!(world.binds(), []);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_that_is_down_is_an_error_and_no_old_password_works() {
    let world = world!("ldap_down");
    world.ldap.add_person("ana", SECRET);
    world.local_user(json!({ "username": "local" })).await;
    let directory = world.connect(&[]).await;
    let (_, tokens) = world.tokens("ana", SECRET).await;
    let Signed::Refused(wrong) = world.try_in("ana", "wrong password").await else {
        panic!()
    };
    // A password was stored here for her by whatever means.
    let ana = uuid::Uuid::parse_str(&world.id_of("ana").await).unwrap();
    let credentials = world.app.state.storage().credentials.clone();
    let hash = hekatekey_identity::credential::hash_password("an old one").unwrap();
    credentials
        .set_password_hash(ana, &hash, 0, None)
        .await
        .unwrap();

    for fault in [
        Fault::Down,
        Fault::Unavailable,
        Fault::Garbage,
        Fault::Endless,
    ] {
        world.ldap.fault(Some(fault));
        let mut errors = Vec::new();
        for (name, password) in [
            ("ana", SECRET),
            ("ana", "an old one"),
            ("local", "wrong password"),
            ("nobody", SECRET),
        ] {
            errors.push(world.try_in(name, password).await);
        }
        let Signed::Refused(error) = &errors[0] else {
            panic!("{errors:?}")
        };
        assert_ne!(*error, wrong);
        assert!(errors.iter().all(|e| *e == errors[0]), "{errors:?}");
        assert_eq!(world.try_in("local", PASSWORD).await, Signed::In);
    }
    // Nobody is taken for gone, and who is signed in stays.
    world.an_hour_later().await;
    assert_eq!(world.worker().await, 0);
    let path = format!("/user-storage/{directory}/sync?action=triggerFullSync");
    assert_eq!(world.post(&path, Value::Null).await.status, 502);
    assert_eq!(world.refresh(&tokens).await.status, 200);

    // Nor when the users' branch itself is not there: a mistake too.
    world.ldap.fault(None);
    world.ldap.remove(PEOPLE);
    world.an_hour_later().await;
    assert_eq!(world.worker().await, 0);
    assert_eq!(world.user("ana").await.unwrap()["enabled"], true);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn who_leaves_the_directory_is_signed_out() {
    let ldap = TestLdap::start(Security::Tls).await.as_active_directory();
    let Some(world) = world_with("ldap_leaving", ldap, json!({})).await else {
        return;
    };
    for uid in ["ana", "bia", "caio"] {
        world.ldap.add_person(uid, SECRET);
        world.ldap.set(&dn(uid), "userAccountControl", &["512"]);
    }
    let directory = world.connect(&[]).await;
    world
        .mapper(&directory, "msad-user-account-control-mapper", &[])
        .await;
    let mut signed = Vec::new();
    for uid in ["ana", "bia", "caio"] {
        signed.push(world.tokens(uid, SECRET).await);
    }
    world.ldap.remove(&dn("ana"));
    world.ldap.set(&dn("bia"), "userAccountControl", &["514"]);
    // Not at once, but without anyone asking for it.
    assert_eq!(world.worker().await, 0);
    world.an_hour_later().await;
    // Looked up, and brought up to date.
    assert_eq!(world.worker().await, 2);
    assert_eq!(world.worker().await, 0);
    for (n, uid) in ["ana", "bia", "caio"].into_iter().enumerate() {
        let (browser, tokens) = &signed[n];
        let stays = uid == "caio";
        assert_eq!(world.user(uid).await.unwrap()["enabled"], stays, "{uid}");
        let refreshed = world.refresh(tokens).await;
        assert_eq!(refreshed.status == 200, stays, "{uid}: {}", refreshed.text);
        let me = browser.get(&world.app.url("/auth/me")).await;
        assert_eq!(me.status == 200, stays, "{uid}");
        let signed = world.try_in(uid, SECRET).await;
        assert_eq!(signed == Signed::In, stays, "{uid}");
    }
    // An administrator lets her in again, but the directory does not.
    let path = format!("/users/{}", world.id_of("bia").await);
    let enable = |enabled: bool| world.admin(Method::PUT, &path, json!({ "enabled": enabled }));
    let enabled = enable(true).await;
    assert_eq!(enabled.status, 204, "{}", enabled.text);
    world.full_sync(&directory).await;
    assert_eq!(world.user("bia").await.unwrap()["enabled"], false);

    // Back in the directory, back here, with the same account.
    world.ldap.set(&dn("bia"), "userAccountControl", &["512"]);
    let (_, tokens) = world.tokens("bia", SECRET).await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], world.id_of("bia").await.as_str());

    // Whom an administrator suspended, the directory does not let in.
    assert_eq!(enable(false).await.status, 204);
    world.full_sync(&directory).await;
    assert_ne!(world.try_in("bia", SECRET).await, Signed::In);
    assert_eq!(world.user("bia").await.unwrap()["enabled"], false);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_passwords_lock_a_directorys_user_too() {
    let lockout = json!({ "lockout": {
        "maxFailures": 3, "lockSeconds": 3600, "windowSeconds": 3600
    }});
    let ldap = TestLdap::start(Security::Tls).await;
    let Some(world) = world_with("ldap_lockout", ldap, lockout).await else {
        return;
    };
    world.ldap.add_person("known", SECRET);
    world.ldap.add_person("new", SECRET);
    world.connect(&[]).await;
    assert_eq!(world.try_in("known", SECRET).await, Signed::In);
    let mut answers = Vec::new();
    for name in ["known", "new"] {
        world.binds();
        for _ in 0..3 {
            answers.push(world.try_in(name, "wrong password").await);
        }
        assert_eq!(world.binds().len(), 3);
        // The right one does not help, nor does the directory hear of it.
        answers.push(world.try_in(name, SECRET).await);
        let binds = world.binds();
        assert_eq!(binds.len(), 1);
        assert_ne!(binds[0].1, SECRET, "{name}");
    }
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    assert!(world.user("new").await.is_none());
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn synchronizing_reads_everyone_then_what_changed() {
    let world = world!("ldap_sync");
    for n in 0..25 {
        world.ldap.add_person(&format!("user{n:02}"), SECRET);
    }
    let directory = world
        .connect(&[
            ("pagination", "true"),
            ("batchSizeForSync", "10"),
            ("fullSyncPeriod", "86400"),
            ("changedSyncPeriod", "600"),
        ])
        .await;
    world.ldap.take_searches();
    let result = world.full_sync(&directory).await;
    assert_eq!(
        result,
        json!({ "ignored": false, "added": 25, "updated": 0, "removed": 0, "failed": 0,
                "status": "25 imported users, 0 updated users, 0 removed users" })
    );
    let pages = world.ldap.take_searches();
    assert_eq!(pages.len(), 3, "{pages:?}");
    assert!(pages.iter().all(|(_, size)| *size == Some(10)));
    assert_eq!(world.full_sync(&directory).await["updated"], 0);

    // By themselves, once due, and only what changed.
    world.ldap.add_person("late", SECRET);
    let now = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
    for uid in ["user03", "late"] {
        world.ldap.set(&dn(uid), "modifyTimestamp", &[&now]);
    }
    world.ldap.set(&dn("user03"), "sn", &["Changed"]);
    world.ldap.set(&dn("user04"), "sn", &["Unmarked"]);
    assert_eq!(world.worker().await, 0);
    sqlx::query("UPDATE hekatekey_directory_sync SET full_at = full_at - interval '1 hour'")
        .execute(&world.pool)
        .await
        .unwrap();
    // The known members first, who were all read lately.
    assert_eq!(world.worker().await, 1);
    assert_eq!(world.user("user03").await.unwrap()["lastName"], "Silva");
    assert_eq!(world.worker().await, 1);
    assert_eq!(world.user("user03").await.unwrap()["lastName"], "Changed");
    assert_eq!(world.user("user04").await.unwrap()["lastName"], "Silva");
    assert!(world.user("late").await.is_some());

    // What Keycloak answers to what it does not know.
    for (query, error) in [
        ("", "Missing action"),
        ("?action=triggerNothing", "Unknown action: triggerNothing"),
    ] {
        let path = format!("/user-storage/{directory}/sync{query}");
        let refused = world.post(&path, Value::Null).await;
        assert_eq!(refused.status, 400);
        assert_eq!(refused.body["errorMessage"], error);
    }
    world.done().await;
}

/// The lease is the storage's: servers do not know of each other.
#[tokio::test(flavor = "multi_thread")]
async fn one_server_at_a_time_synchronizes_a_directory() {
    let world = world!("ldap_lease");
    world.ldap.add_person("ana", SECRET);
    let directory = world.connect(&[]).await;
    let store = world.app.state.storage().directories.clone().unwrap();
    let org = uuid::Uuid::parse_str(&world.owner.org).unwrap();
    let other = uuid::Uuid::new_v4();
    let lease = chrono::Duration::minutes(5);
    let claimed = store.claim_sync(org, &directory, Work::Read, other, lease);
    assert!(claimed.await.unwrap());
    assert_eq!(world.full_sync(&directory).await["ignored"], true);
    world.an_hour_later().await;
    // Looking up the members is work of its own.
    assert_eq!(world.worker().await, 1);
    assert_eq!(world.worker().await, 0);
    assert!(world.user("ana").await.is_none());

    let released = store.release_sync(org, &directory, Work::Read, other, SyncOutcome::Nothing);
    released.await.unwrap();
    assert_eq!(world.worker().await, 1);
    assert_eq!(world.full_sync(&directory).await["added"], 1);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_and_roles_come_from_the_directory_but_no_administration() {
    let world = world!("ldap_groups");
    for uid in ["ana", "bia"] {
        world.ldap.add_person(uid, SECRET);
    }
    let (ana, bia) = (dn("ana"), dn("bia"));
    let group = |name: &str| format!("cn={name},{GROUPS}");
    world.ldap.add_group("sales", &[&ana, &group("brazil")]);
    world.ldap.add_group("brazil", &[&bia]);
    world.ldap.add_group("admins", &[&ana]);
    world.ldap.add_group("owner", &[&ana]);
    world.ldap.add_group("seller", &[&ana]);

    // A group here that administers the realm, and one given by hand.
    let admins = world.create("/groups", json!({ "name": "admins" })).await;
    let clients = world.get("/clients?clientId=realm-management").await;
    let management = clients[0]["id"].as_str().unwrap().to_string();
    let role = world
        .get(&format!("/clients/{management}/roles/realm-admin"))
        .await;
    let path = format!("/groups/{admins}/role-mappings/clients/{management}");
    assert_eq!(world.post(&path, json!([role])).await.status, 204);
    let by_hand = world.create("/groups", json!({ "name": "by hand" })).await;

    let directory = world.connect(&[]).await;
    let groups = world
        .mapper(
            &directory,
            "group-ldap-mapper",
            &[
                ("groups.dn", GROUPS),
                ("mode", "READ_ONLY"),
                ("preserve.group.inheritance", "true"),
            ],
        )
        .await;
    world
        .mapper(
            &directory,
            "role-ldap-mapper",
            &[
                ("roles.dn", GROUPS),
                ("mode", "READ_ONLY"),
                ("roles.ldap.filter", "(|(cn=seller)(cn=owner))"),
            ],
        )
        .await;
    // The built-in clients' roles are not a directory's.
    let clients = world.get("/clients?clientId=broker").await;
    let broker = clients[0]["id"].as_str().unwrap().to_string();
    world
        .mapper(
            &directory,
            "role-ldap-mapper",
            &[
                ("roles.dn", GROUPS),
                ("mode", "READ_ONLY"),
                ("roles.ldap.filter", "(cn=seller)"),
                ("use.realm.roles.mapping", "false"),
                ("client.id", "broker"),
            ],
        )
        .await;
    world
        .mapper(
            &directory,
            "hardcoded-ldap-role-mapper",
            &[("role", "realm-management.realm-admin")],
        )
        .await;
    world.full_sync(&directory).await;
    assert_eq!(
        world.groups_of("ana").await,
        ["/owner", "/sales", "/seller"]
    );
    assert_eq!(world.groups_of("bia").await, ["/sales/brazil"]);
    let ana_id = world.id_of("ana").await;
    let mappings = world.get(&format!("/users/{ana_id}/role-mappings")).await;
    let names: Vec<_> = mappings["realmMappings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"seller"), "{mappings}");
    assert!(!names.contains(&"owner"), "{mappings}");
    assert!(!mappings.to_string().contains("realm-admin"), "{mappings}");
    let of_broker = world.get(&format!("/clients/{broker}/roles")).await;
    assert_eq!(of_broker.as_array().unwrap().len(), 1, "{of_broker}");
    assert_eq!(of_broker[0]["name"], "read-token");

    // What the directory takes away goes; what was given here stays.
    let path = format!("/users/{ana_id}/groups/{by_hand}");
    world.admin(Method::PUT, &path, Value::Null).await;
    world
        .ldap
        .set(&group("sales"), "member", &[&group("brazil")]);
    world.ldap.set(&group("brazil"), "member", &[&bia, &ana]);
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    assert_eq!(
        world.groups_of("ana").await,
        ["/by hand", "/owner", "/sales/brazil", "/seller"]
    );

    // The mapper on its own.
    world.ldap.add_group("support", &[&bia]);
    let path = format!("/user-storage/{directory}/mappers/{groups}/sync?direction=");
    let synced = world
        .post(&format!("{path}fedToKeycloak"), Value::Null)
        .await;
    assert_eq!((synced.status, &synced.body["added"]), (200, &json!(1)));
    let written = world
        .post(&format!("{path}keycloakToFed"), Value::Null)
        .await;
    assert_eq!(written.status, 501);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_changes_where_it_is_kept() {
    let world = world!("ldap_passwords");
    world.ldap.add_person("ana", SECRET);
    let directory = world.connect(&[]).await;
    let kept = || world.ldap.values(&dn("ana"), "userPassword");
    let mode = |mode: &'static str| {
        let settings = world.settings(&[("editMode", mode), ("bindCredential", MASK)]);
        let path = format!("/components/{directory}");
        let world = &world;
        async move {
            let changed = world.admin(Method::PUT, &path, settings).await;
            assert_eq!(changed.status, 204, "{}", changed.text);
        }
    };
    const NEW: &str = "a brand new password";
    const NEWER: &str = "an even newer password";

    // READ_ONLY: nowhere.
    let (browser, _) = world.tokens("ana", SECRET).await;
    let refused = world.change(&browser, SECRET, NEW).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert_eq!(world.reset("ana", NEW).await.status, 400);
    assert_eq!(kept(), [SECRET]);
    world.is_refused("ana", NEW).await;

    // WRITABLE: in the directory, and only there.
    mode("WRITABLE").await;
    let (browser, _) = world.tokens("ana", SECRET).await;
    let wrong = world.change(&browser, "wrong password", NEW).await;
    assert!(matches!(wrong.status, 401 | 403), "{}", wrong.text);
    assert_eq!(kept(), [SECRET]);
    let changed = world.change(&browser, SECRET, NEW).await;
    assert!((200..300).contains(&changed.status), "{}", changed.text);
    assert_eq!(kept(), [NEW]);
    let short = world.reset("ana", "short").await;
    assert_eq!(short.status, 400, "{}", short.text);
    let reset = world.reset("ana", NEWER).await;
    assert_eq!(reset.status, 204, "{}", reset.text);
    assert_eq!(kept(), [NEWER]);
    let ana = uuid::Uuid::parse_str(&world.id_of("ana").await).unwrap();
    let credentials = world.app.state.storage().credentials.clone();
    assert!(credentials.get_password_hash(ana).await.is_err());
    assert_eq!(world.try_in("ana", NEWER).await, Signed::In);

    // UNSYNCED: here, and then the directory's no longer works.
    mode("UNSYNCED").await;
    let (browser, _) = world.tokens("ana", NEWER).await;
    let changed = world.change(&browser, NEWER, NEW).await;
    assert!((200..300).contains(&changed.status), "{}", changed.text);
    assert_eq!(kept(), [NEWER]);
    assert_eq!(world.try_in("ana", NEW).await, Signed::In);
    world.binds();
    world.is_refused("ana", NEWER).await;
    world.unsent(NEWER);
    // Nor when the directory is down.
    world.ldap.fault(Some(Fault::Down));
    assert_eq!(world.try_in("ana", NEW).await, Signed::In);

    // Names are the directory's, except where nothing is written to it.
    world.ldap.fault(None);
    let path = format!("/users/{}", world.id_of("ana").await);
    let rename = || world.admin(Method::PUT, &path, json!({ "lastName": "Souza" }));
    assert_eq!(rename().await.status, 204);
    mode("READ_ONLY").await;
    world.full_sync(&directory).await;
    let refused = rename().await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    assert_eq!(world.user("ana").await.unwrap()["lastName"], "Silva");
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn active_directory_makes_a_user_choose_a_new_password() {
    let ldap = TestLdap::start(Security::Tls).await.as_active_directory();
    let Some(world) = world_with("ldap_msad", ldap, json!({})).await else {
        return;
    };
    world.ldap.add_person("ana", SECRET);
    for (name, value) in [
        ("objectClass", "user"),
        ("sAMAccountName", "ana"),
        ("userAccountControl", "8389152"),
        ("pwdLastSet", "0"),
    ] {
        world.ldap.set(&dn("ana"), name, &[value]);
    }
    let guid: Vec<u8> = (1..=16).collect();
    world.ldap.set_bytes(&dn("ana"), "objectGUID", vec![guid]);
    let settings = |mode: &'static str| {
        [
            ("vendor", "ad"),
            ("editMode", mode),
            ("userObjectClasses", "user"),
            ("usernameLDAPAttribute", "sAMAccountName"),
            ("rdnLDAPAttribute", "cn"),
            ("uuidLDAPAttribute", "objectGUID"),
        ]
    };
    let directory = world.connect(&settings("READ_ONLY")).await;
    // There is nowhere to write the new one.
    world.is_refused("ana", SECRET).await;
    let path = format!("/components/{directory}");
    let writable = world.settings(&settings("WRITABLE"));
    let changed = world.admin(Method::PUT, &path, writable).await;
    assert_eq!(changed.status, 204, "{}", changed.text);

    world.is_refused("ana", "wrong password").await;
    world.lifetimes().await;
    world.allow_the_password_grant().await;
    let grant = world.grant("ana", SECRET).await;
    assert_eq!(
        grant.body["error_description"],
        "Account is not fully set up"
    );
    let browser = Browser::new(&world.app);
    let form = world.remembered(&browser, "ana").await.page();
    assert!(form.has("input[name=password-new]"), "{}", form.body);
    // No session before that.
    let me = browser.get(&world.app.url("/auth/me")).await;
    assert_eq!(me.status, 401);
    let submit = |page: Page, new: &'static str| {
        let browser = &browser;
        async move {
            let fields = [("password-new", new), ("password-confirm", new)];
            browser.submit(&page, &fields, None).await
        }
    };
    let again = submit(form, "short").await.page();
    assert!(again.has("input[name=password-new]"), "{}", again.body);
    let landing = submit(again, "a brand new password").await;
    assert!(landing.param("code").is_some());
    assert_eq!(landing.param("kc_action_status"), None);
    assert_eq!(world.sessions_of("ana").await, [(true, 24)]);

    let ana = dn("ana");
    let kept = |name: &str| world.ldap.values(&ana, name);
    assert_eq!(kept("userPassword"), ["a brand new password"]);
    assert_eq!(kept("pwdLastSet"), ["-1"]);
    // PASSWORD_EXPIRED and PASSWD_NOTREQD are gone.
    assert_eq!(kept("userAccountControl"), ["512"]);
    let imported = world.user("ana").await.unwrap();
    assert_eq!(
        imported["attributes"]["LDAP_ID"],
        json!(["04030201-0605-0807-090a-0b0c0d0e0f10"])
    );

    // The realm asks for one too: once does for both.
    let user = format!("/users/{}", imported["id"].as_str().unwrap());
    let demand = async |actions: Value| {
        let body = json!({ "requiredActions": actions });
        let done = world.admin(Method::PUT, &user, body).await;
        assert_eq!(done.status, 204, "{}", done.text);
    };
    world.ldap.set(&ana, "pwdLastSet", &["0"]);
    world.ldap.set(&ana, "userAccountControl", &["8389152"]);
    demand(json!(["UPDATE_PASSWORD"])).await;
    let browser = Browser::new(&world.app);
    let sign_in = async |password: &str| {
        let (login, _) = world.login_page(&browser).await;
        browser.login(&login, "ana", password).await
    };
    let form = sign_in("a brand new password").await.page();
    assert!(form.has("input[name=password-new]"), "{}", form.body);
    let fields = [
        ("password-new", "the third password"),
        ("password-confirm", "the third password"),
    ];
    let landing = browser.submit(&form, &fields, None).await;
    let landing = match landing {
        Landing::Page(consent) => browser.approve(&consent).await,
        landing => landing,
    };
    assert!(landing.param("code").is_some());
    let now = world.user("ana").await.unwrap();
    assert_eq!(now["requiredActions"], json!([]));

    // The realm alone, of someone signed in some time ago: only after the
    // password itself.
    demand(json!(["UPDATE_PASSWORD"])).await;
    let earlier = "UPDATE hekatekey_sessions SET auth_time = auth_time - interval '1 hour'";
    sqlx::query(earlier).execute(&world.pool).await.unwrap();
    let (page, _) = world.login_page(&browser).await;
    assert!(page.has("input[name=password]"), "{}", page.body);
    let form = browser.login(&page, "ana", "the third password").await;
    let form = form.page();
    assert!(form.has("input[name=password-new]"), "{}", form.body);
    let fields = [
        ("password-new", "the fourth password"),
        ("password-confirm", "the fourth password"),
    ];
    let landing = browser.submit(&form, &fields, None).await;
    assert!(landing.param("code").is_some());
    assert_eq!(kept("userPassword"), ["the fourth password"]);
    let now = world.user("ana").await.unwrap();
    assert_eq!(now["requiredActions"], json!([]));

    // Nobody is asked for what the directory would refuse.
    let path = format!("/components/{directory}");
    let read_only = world.settings(&settings("READ_ONLY"));
    let changed = world.admin(Method::PUT, &path, read_only).await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let body = json!({ "requiredActions": ["UPDATE_PASSWORD"] });
    let refused = world.admin(Method::PUT, &user, body).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directorys_user_is_not_asked_for_what_they_cannot_do() {
    let world = world!("ldap_impossible");
    world.ldap.add_person("ana", SECRET);
    world
        .ldap
        .set(&dn("ana"), "mail", &["Ana@Directory.example"]);
    world.connect(&[]).await;
    let actions = "/authentication/required-actions";
    for action in ["CONFIGURE_TOTP", "UPDATE_PASSWORD", "UPDATE_PROFILE"] {
        let path = format!("{actions}/{action}");
        let default = world.admin(Method::PUT, &path, json!({ "defaultAction": true }));
        let default = default.await;
        assert_eq!(default.status, 204, "{}", default.text);
    }
    // Everything the profile needs is there: the page has nothing to change.
    let browser = Browser::new(&world.app);
    let (login, _) = world.login_page(&browser).await;
    let page = browser.login(&login, "ana", SECRET).await.page();
    assert_eq!(
        page.attr("#kc-action", "data-action").as_deref(),
        Some("UPDATE_PROFILE"),
        "{}",
        page.body
    );
    let landing = browser
        .submit(
            &page,
            &[
                ("email", "ana@directory.example"),
                ("firstName", "ana"),
                ("lastName", "Silva"),
            ],
            None,
        )
        .await;
    match landing {
        Landing::Page(page) => assert!(page.has("button#consent-approve"), "{}", page.body),
        landing => assert!(landing.param("code").is_some()),
    }
    let not_asked = "SELECT count(*) FROM hekatekey_audit_events \
                     WHERE event_type = 'required_actions_not_asked'";
    let count: i64 = sqlx::query_scalar(not_asked)
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);

    // Also where the email is the user name: the directory names its own.
    let named = json!({ "registrationEmailAsUsername": true });
    let named = world.admin(Method::PUT, "", named).await;
    assert_eq!(named.status, 204, "{}", named.text);
    let id = world.id_of("ana").await;
    let body = json!({ "requiredActions": ["UPDATE_PROFILE"] });
    let path = format!("/users/{id}");
    let asked = world.admin(Method::PUT, &path, body).await;
    assert_eq!(asked.status, 204, "{}", asked.text);
    let browser = Browser::new(&world.app);
    let (login, _) = world.login_page(&browser).await;
    let page = browser.login(&login, "ana", SECRET).await.page();
    let profile = [
        ("email", "ana@directory.example"),
        ("firstName", "ana"),
        ("lastName", "Silva"),
    ];
    if let Landing::Page(page) = browser.submit(&page, &profile, None).await {
        assert!(page.has("button#consent-approve"), "{}", page.body);
    }
    let now = world.user("ana").await.unwrap();
    assert_eq!(now["requiredActions"], json!([]));

    // Something is missing, and the directory takes no change.
    let without = "UPDATE hekatekey_scim_users SET document = document #- '{name,familyName}'";
    sqlx::query(without).execute(&world.pool).await.unwrap();
    let lifted = json!({ "requiredActions": [] });
    let lifted = world.admin(Method::PUT, &path, lifted).await;
    assert_eq!(lifted.status, 204, "{}", lifted.text);
    for action in ["UPDATE_PROFILE", "CONFIGURE_TOTP", "UPDATE_PASSWORD"] {
        let body = json!({ "requiredActions": [action] });
        let refused = world.admin(Method::PUT, &path, body).await;
        assert_eq!(refused.status, 400, "{}", refused.text);
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_api_keeps_the_bind_password_and_asks_for_it_again() {
    let world = world!("ldap_admin");
    let directory = world.connect(&[]).await;
    let path = format!("/components/{directory}");
    let stored = world.get(&path).await;
    assert_eq!(stored["config"]["bindCredential"], json!([MASK]));
    assert_eq!(stored["parentId"], world.owner.org.as_str());
    let rows: Vec<String> = sqlx::query_scalar("SELECT c::text FROM hekatekey_components c")
        .fetch_all(&world.pool)
        .await
        .unwrap();
    assert!(rows.iter().all(|row| !row.contains(BIND_PASSWORD)));
    let found = world
        .get(&format!(
            "/components?parent={}&type={PROVIDER}",
            world.owner.org
        ))
        .await;
    assert_eq!(found.as_array().unwrap().len(), 1);
    // The mappers Keycloak gives a directory.
    let mappers = world.get(&format!("/components?parent={directory}")).await;
    let mut names: Vec<_> = mappers
        .as_array()
        .unwrap()
        .iter()
        .map(|mapper| mapper["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "creation date",
            "email",
            "first name",
            "last name",
            "modify date",
            "username"
        ]
    );

    // As it is read, it can be written.
    let mut same = stored.clone();
    same["config"]["priority"] = json!(["5"]);
    let put = |body: Value| world.admin(Method::PUT, &path, body);
    assert_eq!(put(same.clone()).await.status, 204);
    world.ldap.add_person("ana", SECRET);
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);

    // A test uses the stored one, at the stored address only.
    let elsewhere = TestLdap::start(Security::Tls).await;
    let test = |url: String, dn: &'static str, password: &'static str, action: &'static str| {
        let body = json!({ "action": action, "connectionUrl": url, "bindDn": dn,
                           "bindCredential": password, "componentId": directory });
        world.post("/testLDAPConnection", body)
    };
    let url = world.ldap.url();
    let tested = test(url.clone(), BIND_DN, MASK, "testAuthentication").await;
    assert_eq!(tested.status, 204, "{}", tested.text);
    let tested = test(url.clone(), "", "", "testConnection").await;
    assert_eq!(tested.status, 204, "{}", tested.text);
    let refused = test(url, BIND_DN, "not it", "testAuthentication").await;
    assert_eq!(refused.body["errorMessage"], "AuthenticationFailure");
    for (url, dn) in [
        (elsewhere.url(), BIND_DN),
        (world.ldap.url(), "cn=other,dc=example,dc=org"),
    ] {
        let refused = test(url.clone(), dn, MASK, "testAuthentication").await;
        assert_eq!(refused.status, 400);
        let mut moved = same.clone();
        moved["config"]["connectionUrl"] = json!([url]);
        moved["config"]["bindDn"] = json!([dn]);
        let refused = put(moved.clone()).await;
        assert_eq!(refused.status, 400, "{}", refused.text);
        // Leaving it out is the same as sending the mask.
        let config = moved["config"].as_object_mut().unwrap();
        config.remove("bindCredential");
        assert_eq!(put(moved.clone()).await.status, 400);
    }
    assert_eq!(elsewhere.connections(), 0);

    // Who the members are does not change under them.
    let mut other_ids = same.clone();
    other_ids["config"]["uuidLDAPAttribute"] = json!(["employeeNumber"]);
    let refused = put(other_ids).await;
    assert_eq!(refused.status, 400, "{}", refused.text);

    // What does not work here is refused, not kept quietly.
    for (key, value) in [
        ("syncRegistrations", "true"),
        ("allowKerberosAuthentication", "true"),
        ("importEnabled", "false"),
        ("referral", "follow"),
        ("customUserSearchFilter", "(uid=*"),
        ("usersDn", "nowhere"),
    ] {
        let refused = world
            .post("/components", world.settings(&[(key, value)]))
            .await;
        assert_eq!(refused.status, 400, "{key}: {}", refused.text);
    }

    // Disabled, its users are out; deleted, they are gone.
    let (_, tokens) = world.tokens("ana", SECRET).await;
    let mut disabled = same.clone();
    disabled["config"]["enabled"] = json!(["false"]);
    assert_eq!(put(disabled).await.status, 204);
    assert_ne!(world.refresh(&tokens).await.status, 200);
    world.is_refused("ana", SECRET).await;
    assert!(world.user("ana").await.is_some());
    let deleted = world.admin(Method::DELETE, &path, Value::Null).await;
    assert_eq!(deleted.status, 204, "{}", deleted.text);
    assert!(world.user("ana").await.is_none());
    assert_eq!(world.get("/components").await, json!([]));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn imported_users_are_removed_or_become_the_organizations_own() {
    let world = world!("ldap_unlink");
    world.ldap.add_person("ana", SECRET);
    let directory = world.connect(&[]).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    let storage = format!("/user-storage/{directory}");
    let name = world.get(&format!("{storage}/name")).await;
    assert_eq!(name, json!({ "id": directory, "name": "ldap" }));
    let removed = world
        .post(&format!("{storage}/remove-imported-users"), Value::Null)
        .await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    assert!(world.user("ana").await.is_none());

    let (_, tokens) = world.tokens("ana", SECRET).await;
    let unlinked = world
        .post(&format!("{storage}/unlink-users"), Value::Null)
        .await;
    assert_eq!(unlinked.status, 204, "{}", unlinked.text);
    let ana = world.user("ana").await.unwrap();
    assert_eq!(ana.get("federationLink"), None);
    assert_ne!(world.refresh(&tokens).await.status, 200);
    // Her own now: the directory is not asked about her again.
    world.binds();
    world.is_refused("ana", SECRET).await;
    world.unsent(SECRET);
    assert_eq!(world.reset("ana", PASSWORD).await.status, 204);
    assert_eq!(world.try_in("ana", PASSWORD).await, Signed::In);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_full_administrator_says_who_answers_for_the_users() {
    const ROBOT: &str = "robot-secret-0123456789abcdef0123456789ab";
    let world = world!("ldap_who");
    let clients = world.get("/clients?clientId=realm-management").await;
    let management = clients[0]["id"].as_str().unwrap().to_string();
    let directory = world.connect(&[]).await;
    let robot = world
        .create(
            "/clients",
            json!({ "clientId": "robot", "secret": ROBOT, "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true }),
        )
        .await;
    let account = world
        .get(&format!("/clients/{robot}/service-account-user"))
        .await;
    let mut roles = Vec::new();
    for role in ["manage-realm", "manage-users"] {
        let path = format!("/clients/{management}/roles/{role}");
        roles.push(world.get(&path).await);
    }
    let path = format!(
        "/users/{}/role-mappings/clients/{management}",
        account["id"].as_str().unwrap()
    );
    assert_eq!(world.post(&path, json!(roles)).await.status, 204);
    let token = reqwest::Client::new()
        .post(world.app.url("/realms/acme/protocol/openid-connect/token"))
        .basic_auth("robot", Some(ROBOT))
        .form(&[("grant_type", "client_credentials")]);
    let token = send(token).await;
    let robot = bearer(token.body["access_token"].as_str().expect(&token.text));
    let ask = |method: Method, path: &str, body: Value| {
        let url = world.app.url(&format!("/admin/realms/acme{path}"));
        send(robot.request(method, url).json(&body))
    };
    let component = format!("/components/{directory}");
    let stored = ask(Method::GET, &component, Value::Null).await;
    assert_eq!(stored.status, 200);
    let changed = |key: &str, value: &str| {
        let mut body = stored.body.clone();
        body["config"][key] = json!([value]);
        body
    };
    // How often it is read, but not whose users they are.
    for (key, value, status) in [
        ("fullSyncPeriod", "3600", 204),
        ("usersDn", GROUPS, 403),
        ("connectionUrl", "ldaps://elsewhere.example", 403),
        ("customUserSearchFilter", "(uid=ana)", 403),
        ("usernameLDAPAttribute", "cn", 403),
        ("bindCredential", BIND_PASSWORD, 403),
    ] {
        let answer = ask(Method::PUT, &component, changed(key, value)).await;
        assert_eq!(answer.status, status, "{key}: {}", answer.text);
    }
    let mapper = json!({
        "name": "role", "providerId": "hardcoded-ldap-role-mapper", "providerType": MAPPER,
        "parentId": directory, "config": { "role": ["seller"] },
    });
    let test = json!({ "action": "testConnection", "connectionUrl": world.ldap.url() });
    let storage = format!("/user-storage/{directory}");
    for (method, path, body) in [
        (Method::POST, "/components".to_string(), world.settings(&[])),
        (Method::POST, "/components".to_string(), mapper),
        (Method::DELETE, component.clone(), Value::Null),
        (Method::POST, "/testLDAPConnection".to_string(), test),
        (
            Method::POST,
            format!("{storage}/remove-imported-users"),
            Value::Null,
        ),
        (Method::POST, format!("{storage}/unlink-users"), Value::Null),
        (
            Method::POST,
            format!("{storage}/confirm-removals"),
            Value::Null,
        ),
        (
            Method::POST,
            format!("{storage}/members/{directory}/release-name"),
            Value::Null,
        ),
    ] {
        let refused = ask(method.clone(), &path, body).await;
        assert_eq!(refused.status, 403, "{method} {path}: {}", refused.text);
    }
    let sync = format!("{storage}/sync?action=triggerFullSync");
    assert_eq!(ask(Method::POST, &sync, Value::Null).await.status, 200);

    let status = format!("{storage}/status");
    assert_eq!(ask(Method::GET, &status, Value::Null).await.status, 200);

    // Not another organization's administrator, for whom there is none.
    let stranger = signup(&world.app, "carla@example.com", "Other").await;
    let token = send(stranger.api.post(world.app.url("/auth/token"))).await;
    let stranger = bearer(token.body["access_token"].as_str().unwrap());
    let url = world.app.url(&format!("/admin/realms/acme{component}"));
    assert_eq!(send(stranger.get(url)).await.status, 404);

    // Who, in an organization of their own, has everything but the word on
    // whose an email is: that is the whole deployment's.
    let other = send(stranger.get(world.app.url("/admin/realms"))).await;
    let other = other.body[0]["realm"].as_str().unwrap().to_string();
    let theirs = |method: Method, path: &str, body: Value| {
        let url = world.app.url(&format!("/admin/realms/{other}{path}"));
        send(stranger.request(method, url).json(&body))
    };
    let trusting = world.settings(&[("trustEmail", "true")]);
    let asleep = world.settings(&[("trustEmail", "true"), ("enabled", "false")]);
    for trusting in [&trusting, &asleep] {
        let refused = theirs(Method::POST, "/components", trusting.clone()).await;
        assert_eq!(refused.status, 403, "{}", refused.text);
    }
    let made = theirs(Method::POST, "/components", world.settings(&[])).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let id = made.header("location").unwrap();
    let path = format!("/components/{}", id.rsplit('/').next().unwrap());
    // A component's type is known without being said.
    let mut untyped = trusting.clone();
    untyped.as_object_mut().unwrap().remove("providerType");
    for trusting in [&trusting, &asleep, &untyped] {
        let refused = theirs(Method::PUT, &path, trusting.clone()).await;
        assert_eq!(refused.status, 403, "{}", refused.text);
    }

    // Nor on a directory an operator trusts, but for turning that off.
    let url = world.app.url(&format!("/admin/realms/{other}{path}"));
    let trusted = send(world.api().await.put(url).json(&trusting)).await;
    assert_eq!(trusted.status, 204, "{}", trusted.text);
    let mut moved = trusting.clone();
    moved["config"]["usersDn"] = json!([GROUPS]);
    let mapper = json!({
        "name": "mail", "providerId": "user-attribute-ldap-mapper", "providerType": MAPPER,
        "parentId": path.rsplit('/').next().unwrap(),
        "config": { "ldap.attribute": ["cn"], "user.model.attribute": ["email"] },
    });
    for (method, path, body) in [
        (Method::PUT, path.as_str(), moved),
        (Method::POST, "/components", mapper),
    ] {
        let refused = theirs(method, path, body).await;
        assert_eq!(refused.status, 403, "{path}: {}", refused.text);
    }
    // Turning it off changes nothing else, then or later.
    let mut asleep = asleep;
    asleep["config"]["bindCredential"] = json!([MASK]);
    let mut elsewhere = asleep.clone();
    elsewhere["config"]["connectionUrl"] = json!(["ldaps://other.example.com"]);
    let mut others = asleep.clone();
    others["config"]["usersDn"] = json!([GROUPS]);
    let mut bound = asleep.clone();
    bound["config"]["bindCredential"] = json!(["another password"]);
    let changed = [elsewhere, others, bound];
    for changed in &changed {
        let refused = theirs(Method::PUT, &path, changed.clone()).await;
        assert_eq!(refused.status, 403, "{}", refused.text);
    }
    let slept = theirs(Method::PUT, &path, asleep).await;
    assert_eq!(slept.status, 204, "{}", slept.text);
    for changed in changed {
        let refused = theirs(Method::PUT, &path, changed).await;
        assert_eq!(refused.status, 403, "{}", refused.text);
    }
    let all = theirs(Method::GET, "/components", Value::Null).await;
    let mapper = all.body.as_array().unwrap().iter();
    let mapper = mapper.filter(|one| one["providerType"] == MAPPER);
    let mapper = mapper.map(|one| one["id"].as_str().unwrap()).next();
    let mapper = format!("/components/{}", mapper.unwrap());
    let kept = theirs(Method::DELETE, &mapper, Value::Null).await;
    assert_eq!(kept.status, 403, "{}", kept.text);
    let woken = theirs(Method::PUT, &path, trusting).await;
    assert_eq!(woken.status, 403, "{}", woken.text);
    let off = theirs(Method::PUT, &path, world.settings(&[])).await;
    assert_eq!(off.status, 204, "{}", off.text);
    world.done().await;
}

/// The address is a tenant's choice; the operator decides where it may lead.
#[tokio::test(flavor = "multi_thread")]
async fn a_directorys_address_follows_the_operators_rules() {
    let world = world!("ldap_address");
    let start = |private: &'static [&'static str], plaintext| {
        let state = world.app.state.clone();
        let state = state.with_outbound(outbound(&[&world.ldap], private, plaintext));
        async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            serve(state, listener, base)
        }
    };
    let test = |app: &App, url: String, start_tls: bool| {
        let body = json!({ "action": "testAuthentication", "connectionUrl": url,
                           "bindDn": BIND_DN, "bindCredential": BIND_PASSWORD,
                           "startTls": start_tls.to_string() });
        let url = app.url("/admin/realms/acme/testLDAPConnection");
        let world = &world;
        async move { send(world.api().await.post(url).json(&body)).await }
    };
    let strict = start(&[], false).await;
    let refused = test(&strict, world.ldap.url(), false).await;
    assert_eq!(
        (refused.status, &refused.body["errorMessage"]),
        (400, &json!("ConnectionFailed"))
    );
    assert_eq!(world.ldap.connections(), 0);

    // Unencrypted only where the operator says so.
    let plain = TestLdap::start(Security::Plain).await;
    let refused = test(&world.app, plain.url(), false).await;
    assert_eq!(refused.status, 400);
    let refused = world
        .post(
            "/components",
            world.settings(&[("connectionUrl", &plain.url())]),
        )
        .await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    assert_eq!(plain.connections(), 0);
    // And StartTLS is not given up when it is refused.
    plain.fault(Some(Fault::NoStartTls));
    let refused = test(&world.app, plain.url(), true).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    assert_eq!(plain.take_binds(), []);
    let lax = start(&["localhost"], true).await;
    let allowed = test(&lax, plain.url(), false).await;
    assert_eq!(allowed.status, 204, "{}", allowed.text);

    // The certificate is from an authority that is trusted.
    let stranger = TestLdap::start(Security::Tls).await;
    let refused = test(&lax, stranger.url(), false).await;
    assert_eq!(refused.body["errorMessage"], "SSLHandshakeFailed");
    assert_eq!(stranger.take_binds(), []);
    assert_eq!(test(&lax, world.ldap.url(), false).await.status, 204);
    world.done().await;
}

/// SCIM writes the same members.
#[tokio::test(flavor = "multi_thread")]
async fn scim_does_not_change_what_the_directory_keeps() {
    let world = world!("ldap_scim");
    world.ldap.add_person("ana", SECRET);
    world.connect(&[]).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    let ana = world.id_of("ana").await;
    let org = &world.owner.org;
    let token = mint(&world.app, &world.owner.api, org, json!({ "name": "idp" })).await;
    let scim = bearer(token["token"].as_str().unwrap());
    let url = world.app.url(&format!("/scim/v2/{org}/Users/{ana}"));
    let patch = |path: &str, value: Value| {
        let body = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": path, "value": value }],
        });
        send(scim.patch(&url).json(&body))
    };
    for (path, value) in [
        ("userName", json!("bia")),
        ("name.familyName", json!("Souza")),
        ("password", json!("a brand new password")),
    ] {
        patch(path, value)
            .await
            .assert_error(400, Some("mutability"));
    }
    assert_eq!(patch("active", json!(false)).await.status, 200);
    assert_ne!(world.try_in("ana", SECRET).await, Signed::In);
    assert_eq!(world.user("ana").await.unwrap()["enabled"], false);
    world.done().await;
}

/// A realm's directory comes with it, and its users stay who they were.
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_realm_keeps_its_directorys_users() {
    use hekatekey_identity::keycloak_import::{
        parse_realm_export, plan_import, ImportRun, TotpSeeds,
    };

    const DIRECTORY: &str = "5f0c6d7e-52f5-4a3c-8a39-0f6bd6a7c0de";
    let world = world!("ldap_import");
    let external = world.ldap.add_person("ana", SECRET);
    world.ldap.add_person("owner", SECRET);
    let ana = dn("ana");
    world.ldap.add_group("sales", &[&ana]);
    let mut config = world.settings(&[("enabled", "true")])["config"].clone();
    config["syncRegistrations"] = json!(["true"]);
    let user = |id: &str, name: &str, external: &str| {
        json!({
            "id": id, "username": name, "email": format!("{name}@example.com"), "enabled": true,
            "federationLink": DIRECTORY, "groups": ["/sales", "/former"],
            "attributes": { "LDAP_ID": [external], "LDAP_ENTRY_DN": [dn(name)] },
        })
    };
    let id = "0b0f1a52-9a5e-4c5e-9f0e-6f0f3a1c2b3d";
    let export = json!({
        "realm": "acme",
        "groups": [{ "name": "sales", "path": "/sales" }, { "name": "former", "path": "/former" }],
        "users": [
            user(id, "ana", &external),
            // The email of an account that is here already.
            user("b0c8c1de-3c39-4c53-9b0a-2f9f0c7a5e11", "owner", "another-entry"),
        ],
        "components": { PROVIDER: [{
            "id": DIRECTORY, "name": "corp", "providerId": "ldap", "config": config,
            "subComponents": { MAPPER: [
                { "name": "groups", "providerId": "group-ldap-mapper", "config": {
                    "groups.dn": [GROUPS], "mode": ["LDAP_ONLY"] } },
                { "name": "username", "providerId": "user-attribute-ldap-mapper", "config": {
                    "ldap.attribute": ["uid"], "user.model.attribute": ["username"] } },
            ] },
        }] },
    });
    let export = parse_realm_export(export.to_string().as_bytes()).unwrap();
    let plan = plan_import(&export, &Default::default(), &mut String::new);
    let importer = world.app.state.storage().keycloak_importer.clone().unwrap();
    let (policy, run) = (Default::default(), ImportRun::new(TotpSeeds::AsTheyCame));
    let import = || importer.import(&plan, &policy, &run);
    let summary = import().await.unwrap();
    assert_eq!((summary.directories_created, summary.users_linked), (1, 1));

    // Not before an administrator gives it its password and enables it.
    world.is_refused("ana", SECRET).await;
    assert_eq!(world.ldap.connections(), 0);
    let path = format!("/components/{DIRECTORY}");
    let mut stored = world.get(&path).await;
    assert_eq!(stored["config"].get("bindCredential"), None);
    stored["config"]["enabled"] = json!(["true"]);
    let refused = world.admin(Method::PUT, &path, stored.clone()).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    stored["config"]["bindCredential"] = json!([BIND_PASSWORD]);
    let enabled = world.admin(Method::PUT, &path, stored).await;
    assert_eq!(enabled.status, 204, "{}", enabled.text);

    let (_, tokens) = world.tokens("ana", SECRET).await;
    let (_, claims) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(claims["sub"], id);
    assert_eq!(world.groups_of("ana").await, ["/sales"]);

    // The account that was here is not the directory's, and still the owner.
    let owner = world.user("owner").await.unwrap();
    let owners = "SELECT count(*) FROM hekatekey_memberships WHERE role = 'owner'";
    let owners = sqlx::query_scalar::<_, i64>(owners).fetch_one(&world.pool);
    assert_eq!(owners.await.unwrap(), 1);
    assert_eq!(owner["id"], world.owner.user_id.as_str());
    assert_eq!(owner.get("federationLink"), None);
    assert_eq!(
        world.try_in("owner@example.com", PASSWORD).await,
        Signed::In
    );

    // Again, what was set here stays.
    assert_eq!(import().await.unwrap().directories_created, 0);
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    world.done().await;
}

/// A mapper that fails says nothing about who is still there.
#[tokio::test(flavor = "multi_thread")]
async fn a_failing_mapper_does_not_keep_who_left_signed_in() {
    let world = world!("ldap_bad_mapper");
    for uid in ["ana", "bia"] {
        world.ldap.add_person(uid, SECRET);
    }
    let directory = world.connect(&[("fullSyncPeriod", "600")]).await;
    let (_, tokens) = world.tokens("ana", SECRET).await;
    assert_eq!(world.try_in("bia", SECRET).await, Signed::In);
    // Groups that are in each other.
    let group = |name: &str| format!("cn={name},{GROUPS}");
    world.ldap.add_group("a", &[&group("b"), &dn("bia")]);
    world.ldap.add_group("b", &[&group("a")]);
    world
        .mapper(
            &directory,
            "group-ldap-mapper",
            &[
                ("groups.dn", GROUPS),
                ("mode", "READ_ONLY"),
                ("preserve.group.inheritance", "true"),
            ],
        )
        .await;
    world.ldap.remove(&dn("ana"));
    world.ldap.add_person("caio", SECRET);
    world.an_hour_later().await;
    world.worker().await;
    assert!(!world.is_enabled("ana").await);
    assert_ne!(world.refresh(&tokens).await.status, 200);
    assert!(world.is_enabled("bia").await);
    // The mapper is reported, and everyone else read all the same.
    let synced = world.full_sync(&directory).await;
    assert_ne!(synced["failed"], 0, "{synced}");
    assert!(world.user("caio").await.is_some());
    let status = world.status(&directory).await;
    assert_ne!(status["check"]["lastSuccess"], Value::Null, "{status}");
    assert_eq!(status["check"]["lastFailure"], Value::Null, "{status}");
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn members_are_checked_while_everyone_is_read() {
    let world = world!("ldap_long_sync");
    world.ldap.add_person("ana", SECRET);
    world.ldap.add_person("bia", SECRET);
    let directory = world.connect(&[]).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    world.ldap.hold_everyone(true);
    let sync = world.full_sync(&directory);
    let meanwhile = async {
        world.ldap.everyone_is_held().await;
        world.ldap.remove(&dn("ana"));
        world.an_hour_later().await;
        assert_eq!(world.worker().await, 1);
        assert!(!world.is_enabled("ana").await);
        // Users are read once at a time.
        assert_eq!(world.full_sync(&directory).await["ignored"], true);
        world.ldap.hold_everyone(false);
    };
    let (synced, ()) = tokio::join!(sync, meanwhile);
    assert_eq!(synced["added"], 1, "{synced}");
    assert!(!world.is_enabled("ana").await);
    world.done().await;
}

/// One that never ends is its own organization's problem, and not for long.
#[tokio::test(flavor = "multi_thread")]
async fn an_endless_directory_holds_up_no_other() {
    let endless = TestLdap::start(Security::Tls).await;
    let Some(world) = world_beside("ldap_endless", &endless).await else {
        return;
    };
    let settings = [
        ("connectionUrl", endless.url()),
        ("fullSyncPeriod", "600".to_string()),
        ("maxUsers", "30".to_string()),
        ("batchSizeForSync", "20".to_string()),
    ];
    let other = world
        .connect(
            &settings
                .each_ref()
                .map(|(key, value)| (*key, value.as_str())),
        )
        .await;
    let healthy = world.connect(&[("fullSyncPeriod", "600")]).await;
    world.ldap.add_person("ana", SECRET);
    assert_eq!(world.full_sync(&healthy).await["added"], 1);
    world.ldap.remove(&dn("ana"));
    world.ldap.add_person("bia", SECRET);
    world.an_hour_later().await;

    // As long as it goes on.
    endless.hold_everyone(true);
    let state = world.app.state.clone();
    let worker = tokio::spawn(async move { state.run_directory_worker_once().await.unwrap() });
    endless.everyone_is_held().await;
    while world.user("bia").await.is_none() || world.is_enabled("ana").await {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(!worker.is_finished());

    // And when it returns new people for ever: no more than it may have.
    endless.fault(Some(Fault::EndlessPages));
    endless.hold_everyone(false);
    worker.await.unwrap();
    let status = world.status(&other).await;
    assert_eq!(status["members"], 30, "{status}");
    assert_ne!(status["fullSync"]["lastFailure"], Value::Null, "{status}");
    assert_eq!(status["fullSync"]["lastSuccess"], Value::Null, "{status}");
    let path = format!("/user-storage/{other}/sync?action=triggerFullSync");
    assert_eq!(world.post(&path, Value::Null).await.status, 502);
    assert_eq!(world.status(&other).await["members"], 30);
    world.done().await;
}

/// More likely than all of them leaving: a changed setting or permission.
#[tokio::test(flavor = "multi_thread")]
async fn many_members_gone_at_once_wait_for_an_administrator() {
    let world = world!("ldap_breaker");
    let directory = world
        .connect(&[("removalGuardMinimum", "2"), ("removalGuardPercent", "40")])
        .await;
    let mut entries = Vec::new();
    for n in 0..6 {
        let uid = format!("user{n}");
        entries.push(world.ldap.add_person(&uid, SECRET));
    }
    world.full_sync(&directory).await;
    let confirm = format!("/user-storage/{directory}/confirm-removals");
    assert_eq!(world.post(&confirm, Value::Null).await.status, 409);
    let enabled = || async {
        let mut enabled = Vec::new();
        for n in 0..6 {
            enabled.push(world.is_enabled(&format!("user{n}")).await);
        }
        enabled
    };

    // One at a time they go.
    world.ldap.remove(&dn("user0"));
    let synced = world.full_sync(&directory).await;
    assert_eq!(synced["removed"], 1, "{synced}");
    // As long as they are not too many within the hour: three of the six.
    for uid in ["user1", "user2"] {
        world.ldap.remove(&dn(uid));
    }
    let synced = world.full_sync(&directory).await;
    assert_eq!(synced["removed"], 0, "{synced}");
    assert_eq!(enabled().await, [false, true, true, true, true, true]);

    // Three of five, and one disabled: only that is certain.
    world.an_hour_later().await;
    world.ldap.remove(&dn("user3"));
    assert_eq!(world.worker().await, 1);
    assert_eq!(enabled().await, [false, true, true, true, true, true]);
    let status = world.status(&directory).await;
    assert_eq!(status["heldRemovals"], 3, "{status}");
    assert_ne!(status["check"]["lastFailure"], Value::Null, "{status}");
    let held = world.audited("directory_removals_held", "missing").await;
    assert_eq!(held, ["2"], "once");

    let confirmed = world.post(&confirm, Value::Null).await;
    assert_eq!(confirmed.status, 200, "{}", confirmed.text);
    assert_eq!(confirmed.body["removed"], 3, "{}", confirmed.text);
    assert_eq!(enabled().await, [false, false, false, false, true, true]);
    let status = world.status(&directory).await;
    assert_eq!(status["heldRemovals"], 0, "{status}");
    assert_eq!(status["goneMembers"], 4, "{status}");
    assert_eq!(world.post(&confirm, Value::Null).await.status, 409);
    world.done().await;
}

/// Two entries under one name are told apart by nobody: neither gone, nor
/// let in.
#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_read_of_a_member_is_not_their_leaving() {
    let ldap = TestLdap::start(Security::Tls).await.as_active_directory();
    let Some(world) = world_with("ldap_unclear", ldap, json!({})).await else {
        return;
    };
    let ana = world.ldap.add_person("ana", SECRET);
    for uid in ["bia", "caio"] {
        world.ldap.add_person(uid, SECRET);
    }
    let directory = world.connect(&active_directory("READ_ONLY")).await;
    let mapper = "msad-user-account-control-mapper";
    world.mapper(&directory, mapper, &[]).await;
    world.full_sync(&directory).await;
    world.ldap.add_person("twin", SECRET);
    world.ldap.set(&dn("twin"), "entryUUID", &[&ana]);
    // No name in the attribute the settings say.
    world.ldap.set(&dn("bia"), "uid", &[]);
    // In 2001.
    let past = "126227808000000000";
    world.ldap.set(&dn("caio"), "accountExpires", &[past]);
    world.an_hour_later().await;
    world.worker().await;
    let mut enabled = Vec::new();
    for uid in ["ana", "bia", "caio"] {
        enabled.push(world.is_enabled(uid).await);
    }
    assert_eq!(enabled, [true, true, false]);
    world.done().await;
}

/// A check and a refresh go on at the same time.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_does_not_keep_a_refresh_from_what_it_read() {
    let world = world!("ldap_check_and_refresh");
    world.ldap.add_person("ana", SECRET);
    let ana = dn("ana");
    world.ldap.add_group("sales", &[&ana]);
    let directory = world.connect(&[]).await;
    let config = [("groups.dn", GROUPS), ("mode", "READ_ONLY")];
    world.mapper(&directory, "group-ldap-mapper", &config).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);

    world.ldap.set(&format!("cn=sales,{GROUPS}"), "member", &[]);
    world.ldap.add_group("support", &[&ana]);
    world.an_hour_later().await;
    // As if a check had looked at them after the refresh read their entry.
    let checked = async |suspended: bool| {
        let sql = "UPDATE hekatekey_directory_users \
                   SET checked_at = now() + interval '1 hour', suspended = $1";
        let sql = sqlx::query(sql).bind(suspended);
        sql.execute(&world.pool).await.unwrap();
    };
    checked(false).await;
    assert_eq!(world.worker().await, 2);
    assert_eq!(world.groups_of("ana").await, ["/support"]);

    // Whether they may come in is what the later one found.
    world.an_hour_later().await;
    checked(true).await;
    world.ldap.set(&ana, "sn", &["Souza"]);
    assert_eq!(world.worker().await, 2);
    let user = world.user("ana").await.unwrap();
    assert_eq!(user["lastName"], "Souza");
    let link = "SELECT suspended AND checked_at > now() + interval '30 minutes' \
                FROM hekatekey_directory_users";
    let link = sqlx::query_scalar::<_, bool>(link);
    assert!(link.fetch_one(&world.pool).await.unwrap());
    // Nor by signing in, until the directory is asked again.
    world.is_refused("ana", SECRET).await;
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_follow_the_directory_without_a_sign_in() {
    let world = world!("ldap_group_check");
    world.ldap.add_person("ana", SECRET);
    let ana = dn("ana");
    world.ldap.add_group("sales", &[&ana]);
    let directory = world.connect(&[]).await;
    let config = [("groups.dn", GROUPS), ("mode", "READ_ONLY")];
    world.mapper(&directory, "group-ldap-mapper", &config).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    assert_eq!(world.groups_of("ana").await, ["/sales"]);
    // What applications get from a SAML client is not the directory's.
    let id = uuid::Uuid::parse_str(&world.id_of("ana").await).unwrap();
    let org = uuid::Uuid::parse_str(&world.owner.org).unwrap();
    let keycloak = world.app.state.storage().keycloak.clone().unwrap();
    let mut attributes = keycloak.user_attributes(org, &[id]).await.unwrap()[&id].clone();
    let name_id = "saml.persistent.name.id.for.https://sp.example";
    attributes[name_id] = json!(["G-1"]);
    let set = keycloak.set_user_attributes(org, id, &attributes).await;
    set.unwrap();

    world.ldap.set(&format!("cn=sales,{GROUPS}"), "member", &[]);
    world.ldap.add_group("support", &[&ana]);
    world.ldap.set(&ana, "sn", &["Souza"]);
    world.an_hour_later().await;
    assert_eq!(world.worker().await, 2);
    assert_eq!(world.groups_of("ana").await, ["/support"]);
    let user = world.user("ana").await.unwrap();
    assert_eq!(user["lastName"], "Souza");
    let attributes = keycloak.user_attributes(org, &[id]).await.unwrap();
    assert_eq!(attributes[&id][name_id], json!(["G-1"]));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_of_one_name_are_not_created_again() {
    for inheritance in ["false", "true"] {
        let world = world!("ldap_same_names");
        world.ldap.add_person("ana", SECRET);
        let ana = dn("ana");
        world.ldap.add_group("sales", &[&ana]);
        world.ldap.add_group("team", &[&ana]);
        // `sales` is here twice, each inside another group, and `team` twice
        // next to each other, which the storage allows.
        for top in ["north", "south"] {
            let parent = world.create("/groups", json!({ "name": top })).await;
            let path = format!("/groups/{parent}/children");
            let made = world.post(&path, json!({ "name": "sales" })).await;
            assert_eq!(made.status, 201, "{}", made.text);
        }
        let org = uuid::Uuid::parse_str(&world.owner.org).unwrap();
        for _ in 0..2 {
            let insert =
                "INSERT INTO hekatekey_groups (group_id, org_id, name) VALUES ($1, $2, 'team')";
            sqlx::query(insert)
                .bind(uuid::Uuid::now_v7())
                .bind(org)
                .execute(&world.pool)
                .await
                .unwrap();
        }
        let directory = world.connect(&[]).await;
        let config = [
            ("groups.dn", GROUPS),
            ("mode", "READ_ONLY"),
            ("preserve.group.inheritance", inheritance),
        ];
        let mapper = world.mapper(&directory, "group-ldap-mapper", &config).await;
        let count = || async {
            let count = "SELECT count(*) FROM hekatekey_groups";
            let count: i64 = sqlx::query_scalar(count)
                .fetch_one(&world.pool)
                .await
                .unwrap();
            count
        };
        world.full_sync(&directory).await;
        // Only the top one was missing.
        assert_eq!(count().await, 7, "inheritance {inheritance}");
        for _ in 0..2 {
            world.full_sync(&directory).await;
            assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
        }
        let path =
            format!("/user-storage/{directory}/mappers/{mapper}/sync?direction=fedToKeycloak");
        let synced = world.post(&path, Value::Null).await;
        assert_eq!(synced.body["added"], 0);
        assert_eq!(count().await, 7, "inheritance {inheritance}");
        world.done().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_groups_of_the_directory_are_dropped_with_it() {
    let world = world!("ldap_drop");
    world.ldap.add_person("ana", SECRET);
    let ana = dn("ana");
    for name in ["sales", "support", "admins"] {
        world.ldap.add_group(name, &[&ana]);
    }
    world.create("/groups", json!({ "name": "by hand" })).await;
    let directory = world.connect(&[]).await;
    let config = [
        ("groups.dn", GROUPS),
        ("mode", "READ_ONLY"),
        ("drop.non.existing.groups.during.sync", "true"),
    ];
    let mapper = world.mapper(&directory, "group-ldap-mapper", &config).await;
    world.full_sync(&directory).await;
    let groups = || async {
        let groups = world.get("/groups").await;
        let groups = groups.as_array().unwrap().iter();
        let mut names: Vec<_> = groups
            .map(|group| group["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        names
    };
    assert_eq!(groups().await, ["admins", "by hand", "sales", "support"]);
    // One of them administers the realm since.
    let clients = world.get("/clients?clientId=realm-management").await;
    let management = clients[0]["id"].as_str().unwrap().to_string();
    let role = world
        .get(&format!("/clients/{management}/roles/realm-admin"))
        .await;
    let found = world.get("/groups?search=admins").await;
    let admins = found[0]["id"].as_str().unwrap();
    let path = format!("/groups/{admins}/role-mappings/clients/{management}");
    assert_eq!(world.post(&path, json!([role])).await.status, 204);

    // Never by a sign-in, and she is in the group no longer.
    for name in ["support", "admins"] {
        world.ldap.remove(&format!("cn={name},{GROUPS}"));
    }
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    assert_eq!(world.groups_of("ana").await, ["/sales"]);
    assert_eq!(groups().await.len(), 4);
    let path = format!("/user-storage/{directory}/mappers/{mapper}/sync?direction=fedToKeycloak");
    let synced = world.post(&path, Value::Null).await;
    assert_eq!(synced.body["removed"], 1, "{}", synced.text);
    assert_eq!(groups().await, ["admins", "by hand", "sales"]);

    // No group at all is a mistake, not a decision.
    world.ldap.remove(&format!("cn=sales,{GROUPS}"));
    let refused = world.post(&path, Value::Null).await;
    assert_eq!(refused.status, 502, "{}", refused.text);
    let synced = world.full_sync(&directory).await;
    assert_ne!(synced["failed"], 0, "{synced}");
    assert_eq!(groups().await, ["admins", "by hand", "sales"]);
    world.done().await;
}

/// As NetIQ eDirectory has it, whose `guid` is written in the order of its
/// bytes (`LDAPUtil.decodeGuid`).
#[tokio::test(flavor = "multi_thread")]
async fn an_edirectory_user_is_told_by_the_identifier_keycloak_has() {
    let world = world!("ldap_edirectory");
    world.ldap.add_person("ana", SECRET);
    let id = "bcdf4a91-ccb1-ae49-a18f-bcdf4a91ccff";
    let bytes = uuid::Uuid::parse_str(id).unwrap().as_bytes().to_vec();
    world.ldap.set_bytes(&dn("ana"), "guid", vec![bytes]);
    let directory = world
        .connect(&[("vendor", "edirectory"), ("uuidLDAPAttribute", "guid")])
        .await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    let ana = world.user("ana").await.unwrap();
    assert_eq!(ana["attributes"]["LDAP_ID"], json!([id]));
    // Found again by it: by a run, and under another name.
    world.an_hour_later().await;
    assert_eq!(world.worker().await, 2);
    assert!(world.is_enabled("ana").await);
    world.ldap.set(&dn("ana"), "uid", &["ana.souza"]);
    assert_eq!(world.try_in("ana.souza", SECRET).await, Signed::In);
    assert_eq!(world.id_of("ana.souza").await, ana["id"].as_str().unwrap());
    let status = world.status(&directory).await;
    assert_eq!(status["members"], 1);
    world.done().await;
}

/// An Active Directory with the names of attributes the test server has.
fn active_directory(mode: &'static str) -> [(&'static str, &'static str); 5] {
    [
        ("vendor", "ad"),
        ("editMode", mode),
        ("userObjectClasses", "inetOrgPerson"),
        ("usernameLDAPAttribute", "uid"),
        ("uuidLDAPAttribute", "entryUUID"),
    ]
}

impl World {
    /// A reset link's token for a user, as if it had been sent.
    async fn reset_token(&self, name: &str) -> String {
        use hekatekey_identity::password_reset as reset;
        let user = uuid::Uuid::parse_str(&self.id_of(name).await).unwrap();
        let token = reset::generate_password_reset_token();
        let hash = reset::hash_password_reset_token(&token);
        let resets = &self.app.state.storage().password_resets;
        let ttl = chrono::Duration::minutes(30);
        let address = format!("{name}@directory.example");
        let made = resets
            .create_password_reset(user, &address, &hash, ttl, None)
            .await;
        made.unwrap();
        token
    }

    async fn use_reset(&self, token: &str, new: &str) -> Resp {
        let body = json!({ "token": token, "newPassword": new });
        let url = self.app.url("/auth/password/reset");
        send(reqwest::Client::new().post(url).json(&body)).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_always_ends_sessions_and_only_then_spends_the_link() {
    const NEW: &str = "a brand new password";
    const NEWER: &str = "an even newer password";
    let ldap = TestLdap::start(Security::Tls).await.as_active_directory();
    let Some(world) = world_with("ldap_half_written", ldap, json!({})).await else {
        return;
    };
    world.ldap.add_person("ana", SECRET);
    world.ldap.set(&dn("ana"), "userAccountControl", &["512"]);
    let directory = world.connect(&active_directory("WRITABLE")).await;
    let mapper = "msad-user-account-control-mapper";
    world.mapper(&directory, mapper, &[]).await;
    let kept = || world.ldap.values(&dn("ana"), "userPassword");

    // Refused: nothing changed, and the link is still good.
    let (_, tokens) = world.tokens("ana", SECRET).await;
    let token = world.reset_token("ana").await;
    world.ldap.fault(Some(Fault::RefusesPasswords));
    let refused = world.use_reset(&token, NEW).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    world.ldap.fault(None);
    assert_eq!(kept(), [SECRET]);
    assert_eq!(world.refresh(&tokens).await.status, 200);

    // Set, though the rest was not: that is a new password.
    world.ldap.fault(Some(Fault::KeepsControl));
    let (_, tokens) = world.tokens("ana", SECRET).await;
    let reset = world.use_reset(&token, NEW).await;
    assert_eq!(reset.status, 204, "{}", reset.text);
    assert_eq!(kept(), [NEW]);
    assert_ne!(world.refresh(&tokens).await.status, 200);
    let again = world.use_reset(&token, NEWER).await;
    assert_eq!(again.status, 400, "used once: {}", again.text);

    // Nobody knows: signed out, and the link is spent.
    world.ldap.fault(None);
    for by_admin in [false, true] {
        let (_, tokens) = world.tokens("ana", &kept()[0]).await;
        let token = world.reset_token("ana").await;
        world.ldap.fault(Some(Fault::LosesAnswers));
        let lost = if by_admin {
            world.reset("ana", NEW).await
        } else {
            world.use_reset(&token, NEWER).await
        };
        assert_eq!(lost.status, 502, "{}", lost.text);
        world.ldap.fault(None);
        assert_eq!(kept(), [if by_admin { NEW } else { NEWER }]);
        assert_ne!(world.refresh(&tokens).await.status, 200, "{by_admin}");
        if !by_admin {
            assert_eq!(world.use_reset(&token, NEW).await.status, 400);
        }
    }
    world.done().await;
}

/// The directory keeps the password, so nothing here says when it was set.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_in_the_directory_ends_the_sign_ins_in_progress() {
    const NEW: &str = "a brand new password";
    let world = world!("ldap_unfinished");
    world.ldap.add_person("ana", SECRET);
    let directory = world.connect(&[("editMode", "WRITABLE")]).await;
    let (own, _) = world.tokens("ana", SECRET).await;
    let session = own.post_form(&world.app.url("/auth/token"), &[]).await;
    let session = bearer(session.json()["access_token"].as_str().unwrap());
    let post = async |path: &str, body: Value| {
        let done = send(session.post(world.app.url(path)).json(&body)).await;
        assert!(done.status < 300, "{path}: {}", done.text);
        done.body
    };
    let secret = post("/auth/mfa/enroll", json!({ "password": SECRET })).await;
    let secret = secret["secret"].as_str().unwrap().to_string();
    let code = |ahead| {
        let at = chrono::Utc::now() + chrono::Duration::seconds(ahead);
        hekatekey_identity::mfa::generate_current_totp_code(&secret, at).unwrap()
    };
    post("/auth/mfa/confirm", json!({ "code": code(0) })).await;

    let browser = Browser::new(&world.app);
    let (login, _) = world.login_page(&browser).await;
    let page = browser.login(&login, "ana", SECRET).await.page();
    assert!(page.has("input[name=code]"), "{}", page.body);
    let link = world.reset_token("ana").await;
    let changed = world.change(&own, SECRET, NEW).await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let fields = [("code", code(30))];
    let fields = [(fields[0].0, fields[0].1.as_str())];
    let page = browser.submit(&page, &fields, None).await.page();
    assert!(page.has("input[name=password]"), "{}", page.body);
    assert_eq!(world.use_reset(&link, SECRET).await.status, 400);

    // Nor is a link good once the directory has another address.
    let link = world.reset_token("ana").await;
    for mail in ["ana@other.example", "ana@directory.example"] {
        world.ldap.set(&dn("ana"), "mail", &[mail]);
        world.full_sync(&directory).await;
    }
    assert_eq!(world.use_reset(&link, SECRET).await.status, 400);

    // Whoever the directory no longer has was signed out, and comes back as
    // somebody who signs in again.
    let page = browser.login(&page, "ana", NEW).await.page();
    assert!(page.has("input[name=code]"), "{}", page.body);
    world.ldap.remove(&dn("ana"));
    world.full_sync(&directory).await;
    world.ldap.add_person("ana", NEW);
    world.full_sync(&directory).await;
    match browser.submit(&page, &fields, None).await {
        Landing::Page(page) => assert!(!page.has("button#consent-approve"), "{}", page.body),
        landing => assert!(landing.param("code").is_none()),
    }
    world.done().await;
}

/// A right password is no guess, whatever comes of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_right_password_that_does_not_sign_in_is_recorded_and_locks_nobody() {
    let lockout = json!({ "lockout": {
        "maxFailures": 2, "lockSeconds": 3600, "windowSeconds": 3600
    }});
    let ldap = TestLdap::start(Security::Tls).await.as_active_directory();
    let Some(world) = world_with("ldap_right", ldap, lockout).await else {
        return;
    };
    world.ldap.add_person("ana", SECRET);
    world.connect(&[]).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    world.ldap.set(&dn("ana"), "pwdLastSet", &["0"]);
    for _ in 0..4 {
        world.is_refused("ana", SECRET).await;
    }
    world.ldap.set(&dn("ana"), "pwdLastSet", &["1"]);
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    // Someone here has the name.
    world.local_user(json!({ "username": "bia" })).await;
    world.ldap.add_person("ana2", SECRET);
    assert_eq!(world.try_in("ana2", SECRET).await, Signed::In);
    world.ldap.set(&dn("ana2"), "uid", &["bia"]);
    let email = "ana2@directory.example";
    world.is_refused(email, SECRET).await;
    let mut wanted = vec!["password_must_change"; 4];
    wanted.push("user_name_taken");
    assert_eq!(world.failures().await, wanted);
    let conflicts = world
        .audited("directory_name_conflict", "holderIsGone")
        .await;
    assert_eq!(conflicts, ["false"]);
    world.done().await;
}

/// Everybody costs every directory the same.
#[tokio::test(flavor = "multi_thread")]
async fn several_directories_hear_the_same_for_everyone() {
    let other = TestLdap::start(Security::Tls).await;
    let Some(world) = world_beside("ldap_two", &other).await else {
        return;
    };
    world.ldap.add_person("ana", SECRET);
    other.add_person("bia", SECRET);
    world.connect(&[("connectionUrl", &other.url())]).await;
    world.connect(&[]).await;
    for name in ["ana", "bia"] {
        assert_eq!(world.try_in(name, SECRET).await, Signed::In);
    }
    let own = |ldap: &TestLdap| {
        let binds = ldap.take_binds().into_iter();
        binds.filter(|(dn, _)| dn != BIND_DN).collect::<Vec<_>>()
    };
    for ldap in [&world.ldap, &other] {
        own(ldap);
        ldap.take_searches();
    }
    let mut heard = Vec::new();
    for name in ["ana", "bia", "nobody"] {
        world.is_refused(name, "wrong password").await;
        for (ldap, has) in [(&world.ldap, "ana"), (&other, "bia")] {
            let binds = own(ldap);
            assert_eq!(binds.len(), 1, "{name}");
            // The other directory does not hear what was typed.
            assert_eq!(binds[0].1 == "wrong password", name == has, "{name}");
            heard.push(ldap.take_searches().len());
        }
    }
    assert!(heard.iter().all(|n| *n == heard[0]), "{heard:?}");

    // While one is down, who is not in the other cannot be told apart.
    other.fault(Some(Fault::Down));
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    let failed = world.try_in("ana", "wrong password").await;
    assert_eq!(world.try_in("nobody", "wrong password").await, failed);
    assert_eq!(world.try_in("bia", SECRET).await, failed);
    world.done().await;
}

/// Someone new under the name of someone who left gets in once an
/// administrator says that the name is free.
#[tokio::test(flavor = "multi_thread")]
async fn the_name_of_someone_who_left_can_be_released() {
    let world = world!("ldap_release");
    world.ldap.add_person("ana", SECRET);
    let directory = world.connect(&[]).await;
    assert_eq!(world.try_in("ana", SECRET).await, Signed::In);
    let first = world.id_of("ana").await;
    let release = format!("/user-storage/{directory}/members/{first}/release-name");
    let refused = world.post(&release, Value::Null).await;
    assert_eq!(refused.status, 409, "{}", refused.text);

    world.ldap.remove(&dn("ana"));
    world.ldap.add_person("ana", "of the second ana");
    let synced = world.full_sync(&directory).await;
    assert_eq!(
        (&synced["removed"], &synced["failed"]),
        (&json!(1), &json!(1))
    );
    world.is_refused("ana", "of the second ana").await;
    let conflicts = world
        .audited("directory_name_conflict", "holderIsGone")
        .await;
    assert_eq!(conflicts, ["false", "true"]);

    let released = world.post(&release, Value::Null).await;
    assert_eq!(released.status, 204, "{}", released.text);
    let released = world.audited("directory_name_released", "username").await;
    assert_eq!(released, ["ana"]);
    let email = "ana@directory.example";
    for name in ["ana", email] {
        let signed = world.try_in(name, "of the second ana").await;
        assert_eq!(signed, Signed::In, "{name}");
        world.is_refused(name, SECRET).await;
    }
    assert_ne!(world.id_of("ana").await, first);
    let former = world.get(&format!("/users/{first}")).await;
    assert_eq!(former["username"], format!("former-{first}"));
    assert_eq!(former["enabled"], false);
    assert_eq!(former.get("email"), None);
    world.done().await;
}

/// An administrator's word lasts, whatever the directory says after it.
#[tokio::test(flavor = "multi_thread")]
async fn an_administrators_suspension_outlasts_the_directorys() {
    let ldap = TestLdap::start(Security::Tls).await.as_active_directory();
    let Some(world) = world_with("ldap_two_reasons", ldap, json!({})).await else {
        return;
    };
    let set = |uid: &str, control: &str| {
        let ldap = &world.ldap;
        ldap.set(&dn(uid), "userAccountControl", &[control]);
    };
    for uid in ["ana", "bia", "eva"] {
        world.ldap.add_person(uid, SECRET);
        set(uid, "512");
    }
    let directory = world.connect(&[]).await;
    let mapper = "msad-user-account-control-mapper";
    world.mapper(&directory, mapper, &[]).await;
    world.full_sync(&directory).await;
    let eva = world.id_of("eva").await;
    let (acme, owner) = (world.owner.org.parse().unwrap(), Role::Owner);
    let orgs = &world.app.state.storage().orgs;
    let promoted = orgs.change_member_role(acme, eva.parse().unwrap(), owner);
    promoted.await.unwrap();
    for uid in ["ana", "bia", "eva"] {
        set(uid, "514");
    }
    world.full_sync(&directory).await;
    // Suspended already: by the directory. Now by the organization as well.
    let org = &world.owner.org;
    let token = mint(&world.app, &world.owner.api, org, json!({ "name": "idp" })).await;
    let ana = world.id_of("ana").await;
    let body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{ "op": "replace", "path": "active", "value": false }],
    });
    let url = world.app.url(&format!("/scim/v2/{org}/Users/{ana}"));
    let scim = bearer(token["token"].as_str().unwrap());
    assert_eq!(send(scim.patch(url).json(&body)).await.status, 200);
    // Not an owner, suspended or not: nothing of it is kept.
    assert!(!world.is_enabled("eva").await);
    let url = world.app.url(&format!("/scim/v2/{org}/Users/{eva}"));
    let refused = send(scim.patch(url).json(&body)).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    for uid in ["ana", "bia", "eva"] {
        set(uid, "512");
    }
    world.full_sync(&directory).await;
    assert!(!world.is_enabled("ana").await);
    assert!(world.is_enabled("bia").await);
    assert!(world.is_enabled("eva").await);
    world.done().await;
}

#[derive(Default)]
struct Mail(std::sync::Mutex<Vec<EmailMessage>>);

#[async_trait::async_trait]
impl Mailer for Mail {
    async fn send(&self, message: &EmailMessage) -> Result<(), hekatekey_core::Error> {
        self.0.lock().unwrap().push(message.clone());
        Ok(())
    }
}

/// The organization's word is not the owner's: an account has an email in
/// every organization.
#[tokio::test(flavor = "multi_thread")]
async fn an_email_a_directory_states_is_the_organizations_only() {
    let mail = Arc::new(Mail::default());
    let settings = json!({ "publicUrl": "https://id.example.test" });
    let ldap = TestLdap::start(Security::Tls).await;
    let (outbound, mailer) = (outbound(&[&ldap], &["localhost"], false), mail.clone());
    let customize = |state: HekatekeyState| state.with_outbound(outbound).with_mailer(mailer);
    let Some(world) = world_from("ldap_emails", ldap, settings, customize).await else {
        return;
    };
    let email = "ana@directory.example";
    world.ldap.add_person("ana", SECRET);
    let writable = [("editMode", "WRITABLE")];
    let directory = world.connect(&writable).await;
    let orgs = world.app.state.storage().orgs.clone();
    let claims = |tokens: &Value| decode_jwt(tokens["id_token"].as_str().unwrap()).1;

    let (_, tokens) = world.tokens("ana", SECRET).await;
    let seen = claims(&tokens);
    assert_eq!(
        (&seen["email"], &seen["email_verified"]),
        (&json!(email), &json!(false)),
        "{seen}"
    );
    assert!(orgs.get_user_by_email(email).await.is_err());
    assert_eq!(world.user("ana").await.unwrap()["email"], email);
    // It is where a new password of the directory's is asked for.
    let id = world.id_of("ana").await;
    let path = format!("/users/{id}/execute-actions-email");
    let actions = json!(["UPDATE_PASSWORD"]);
    let sent = world.admin(Method::PUT, &path, actions).await;
    assert_eq!(sent.status, 204, "{}", sent.text);
    let to: Vec<String> = mail
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|m| m.to.clone())
        .collect();
    assert_eq!(to, [email]);
    // Its owner signs up with it, somewhere else.
    let owner = signup(&world.app, email, "Other").await;
    let seen = claims(&world.tokens("ana", SECRET).await.1);
    assert_ne!(seen["sub"], owner.user_id.as_str());

    // Trusted, by an operator, it is the account's, unless it is another's.
    world.ldap.add_person("bia", SECRET);
    let path = format!("/components/{directory}");
    let trusted = world.settings(&[("editMode", "WRITABLE"), ("trustEmail", "true")]);
    let changed = world.admin(Method::PUT, &path, trusted).await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let seen = claims(&world.tokens("bia", SECRET).await.1);
    assert_eq!(seen["email_verified"], true, "{seen}");
    let account = orgs.get_user_by_email("bia@directory.example").await;
    assert_eq!(account.unwrap().user_id.to_string(), seen["sub"]);
    world.full_sync(&directory).await;
    let account = orgs.get_user_by_email(email).await.unwrap();
    assert_eq!(account.user_id.to_string(), owner.user_id);
    world.done().await;
}

/// A realm that wants verified addresses wants the directory's too, unless it
/// trusts the directory with them.
#[tokio::test(flavor = "multi_thread")]
async fn an_email_a_directory_states_is_proved_where_the_realm_asks() {
    let mail = Arc::new(Mail::default());
    let ldap = TestLdap::start(Security::Tls).await;
    let (outbound, mailer) = (outbound(&[&ldap], &["localhost"], false), mail.clone());
    let customize = |state: HekatekeyState| state.with_outbound(outbound).with_mailer(mailer);
    let Some(world) = world_from("ldap_verify_email", ldap, json!({}), customize).await else {
        return;
    };
    world.ldap.add_person("ana", SECRET);
    world.connect(&[]).await;
    let on = world
        .admin(Method::PUT, "", json!({ "verifyEmail": true }))
        .await;
    assert_eq!(on.status, 204, "{}", on.text);
    let browser = Browser::new(&world.app);
    let (login, _) = world.login_page(&browser).await;
    let page = browser.login(&login, "ana", SECRET).await.page();
    let action = page.attr("#kc-action", "data-action");
    assert_eq!(action.as_deref(), Some("VERIFY_EMAIL"), "{}", page.body);
    let code = {
        let sent = mail.0.lock().unwrap();
        let message = sent.last().unwrap();
        assert_eq!(message.to, "ana@directory.example");
        let is_code = |word: &&str| word.len() == 8 && *word == word.to_uppercase();
        let code = message.text_body.split_whitespace().find(is_code);
        code.unwrap().to_string()
    };
    let landing = browser.submit(&page, &[("code", &code)], None).await;
    assert!(landing.page().has("button#consent-approve"));
    let (_, tokens) = world.tokens("ana", SECRET).await;
    let claims = decode_jwt(tokens["id_token"].as_str().unwrap()).1;
    assert_eq!(claims["email_verified"], true, "{claims}");
    world.done().await;
}

/// A new password for someone whose only email is the directory's: through
/// their realm's mail server, unless they operate the platform.
#[tokio::test(flavor = "multi_thread")]
async fn a_directorys_user_is_mailed_by_their_realms_server() {
    let deployment = Arc::new(Mail::default());
    let (ldap, relay) = (
        TestLdap::start(Security::Tls).await,
        SmtpRelay::start().await,
    );
    let config = OutboundConfig {
        trusted_cas: vec![ldap.ca_der.clone().into(), relay.ca_der.clone().into()],
        private_hosts: PrivateHosts::parse(&["localhost"]).unwrap(),
        ..OutboundConfig::default()
    };
    let (outbound, mailer) = (Arc::new(Outbound::new(config).unwrap()), deployment.clone());
    let customize = |state: HekatekeyState| state.with_outbound(outbound).with_mailer(mailer);
    let settings = json!({ "publicUrl": "https://id.example.test" });
    let Some(world) = world_from("ldap_mail_server", ldap, settings, customize).await else {
        return;
    };
    world.ldap.add_person("ana", SECRET);
    world.connect(&[("editMode", "WRITABLE")]).await;
    world.tokens("ana", SECRET).await;
    let smtp = json!({ "smtpServer": {
        "host": "localhost", "port": relay.port, "ssl": true, "from": "login@acme.test",
    } });
    let set = world.admin(Method::PUT, "", smtp).await;
    assert_eq!(set.status, 204, "{}", set.text);

    let id = world.id_of("ana").await;
    let path = format!("/users/{id}/execute-actions-email");
    let sent = async || {
        let sent = world
            .admin(Method::PUT, &path, json!(["UPDATE_PASSWORD"]))
            .await;
        assert_eq!(sent.status, 204, "{}", sent.text);
        let own = relay.messages();
        let to_ana = own.iter().filter(|m| m.contains("ana@directory.example"));
        let theirs = deployment.0.lock().unwrap();
        let by_deployment = theirs.iter().filter(|m| m.to == "ana@directory.example");
        (to_ana.count(), by_deployment.count())
    };
    assert_eq!(sent().await, (1, 0));
    let admins = &world.app.state.storage().admin;
    let ana = uuid::Uuid::parse_str(&id).unwrap();
    admins.grant_platform_admin(ana).await.unwrap();
    assert_eq!(sent().await, (1, 1));
    world.done().await;
}

/// The directory's password is the first factor; a second one is kept here.
#[tokio::test(flavor = "multi_thread")]
async fn a_directorys_user_can_have_a_second_factor_and_a_profile() {
    let world = world!("ldap_mfa");
    world.ldap.add_person("ana", SECRET);
    world.connect(&[]).await;
    let (browser, _) = world.tokens("ana", SECRET).await;
    let session = browser
        .post_form(&world.app.url("/auth/token"), &[])
        .await
        .json();
    let ana = bearer(session["access_token"].as_str().unwrap());
    let ask = |path: &str, body: Value| {
        let url = world.app.url(path);
        send(ana.post(url).json(&body))
    };
    // Not by whoever finds the browser open.
    let refused = ask("/auth/mfa/enroll", json!({ "password": "wrong password" })).await;
    assert_eq!(refused.status, 401, "{}", refused.text);
    let enrolled = ask("/auth/mfa/enroll", json!({ "password": SECRET })).await;
    assert_eq!(enrolled.status, 200, "{}", enrolled.text);
    let secret = enrolled.body["secret"].as_str().unwrap();
    let now = chrono::Utc::now();
    let code = hekatekey_identity::mfa::generate_current_totp_code(secret, now).unwrap();
    let confirmed = ask("/auth/mfa/confirm", json!({ "code": code })).await;
    assert_eq!(confirmed.status, 200, "{}", confirmed.text);
    let browser = Browser::new(&world.app);
    let (login, _) = world.login_page(&browser).await;
    let page = browser.login(&login, "ana", SECRET).await.page();
    assert!(!page.has("button#consent-approve"), "{}", page.body);
    assert!(
        page.has("input[autocomplete=one-time-code]"),
        "{}",
        page.body
    );

    // What the directory keeps is not changed here; the rest is hers.
    let url = world.app.url("/auth/profile");
    let profile = send(ana.get(&url)).await.body;
    let put = |changes: Value| {
        let mut body = profile.clone();
        for (key, value) in changes.as_object().unwrap() {
            body[key] = value.clone();
        }
        send(ana.put(&url).json(&body))
    };
    let refused = put(json!({ "familyName": "Souza" })).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    let saved = put(json!({ "nickname": "Aninha" })).await;
    assert_eq!(saved.status, 200, "{}", saved.text);
    let user = world.user("ana").await.unwrap();
    assert_eq!(user["lastName"], "Silva");
    world.done().await;
}

/// What the realm's mappers and the client's scope say of a directory's user,
/// for as long as the realm says; and nothing the server decides by.
#[tokio::test(flavor = "multi_thread")]
async fn mappers_and_scope_mappings_apply_to_a_directorys_user() {
    let world = world!("ldap_mappers");
    world.ldap.add_person("ana", SECRET);
    world.ldap.set(&dn("ana"), "departmentNumber", &["42"]);
    world.ldap.add_group("sales", &[&dn("ana")]);
    let directory = world.connect(&[]).await;
    let of_directory: [(&str, &[(&str, &str)]); 2] = [
        (
            "user-attribute-ldap-mapper",
            &[
                ("ldap.attribute", "departmentNumber"),
                ("user.model.attribute", "department"),
            ],
        ),
        (
            "group-ldap-mapper",
            &[("groups.dn", GROUPS), ("mode", "READ_ONLY")],
        ),
    ];
    for (kind, config) in of_directory {
        world.mapper(&directory, kind, config).await;
    }
    world.full_sync(&directory).await;
    let ana = world.id_of("ana").await;
    for role in ["seller", "auditor"] {
        world.create("/roles", json!({ "name": role })).await;
        let role = world.get(&format!("/roles/{role}")).await;
        let path = format!("/users/{ana}/role-mappings/realm");
        assert_eq!(world.post(&path, json!([role])).await.status, 204);
    }

    world.allow_the_password_grant().await;
    world.set(json!({ "accessTokenLifespan": 120 })).await;
    let found = world
        .get(&format!("/clients?clientId={}", world.client.0))
        .await;
    let client = format!("/clients/{}", found[0]["id"].as_str().unwrap());
    let mapper = |name: &str, kind: &str, config: Value| {
        let mut config = config;
        for token in ["access.token.claim", "userinfo.token.claim"] {
            config[token] = json!("true");
        }
        json!({ "name": name, "protocol": "openid-connect", "protocolMapper": kind,
                "config": config })
    };
    let mappers = json!([
        mapper(
            "department",
            "oidc-usermodel-attribute-mapper",
            json!({ "user.attribute": "department", "claim.name": "department",
                    "jsonType.label": "String" }),
        ),
        mapper(
            "teams",
            "oidc-group-membership-mapper",
            json!({ "claim.name": "teams", "full.path": "true" }),
        ),
        mapper(
            "administrator",
            "oidc-hardcoded-role-mapper",
            json!({ "role": "realm-management.realm-admin" }),
        ),
    ]);
    let narrow = json!({ "fullScopeAllowed": false, "protocolMappers": mappers });
    let set = world.admin(Method::PUT, &client, narrow).await;
    assert_eq!(set.status, 204, "{}", set.text);
    // A mapper does not lengthen a token.
    let longer = mapper(
        "longer",
        "oidc-hardcoded-claim-mapper",
        json!({ "claim.name": "exp", "claim.value": "4102444800", "jsonType.label": "long" }),
    );
    let models = format!("{client}/protocol-mappers/models");
    assert_eq!(world.post(&models, longer).await.status, 400);

    let seller = world.get("/roles/seller").await;
    let in_scope = format!("{client}/scope-mappings/realm");
    let realm_roles = |claims: &Value| {
        let mut roles: Vec<String> = claims["realm_access"]["roles"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|role| role.as_str().unwrap().to_string())
            .collect();
        roles.retain(|role| ["seller", "auditor"].contains(&role.as_str()));
        roles
    };
    let granted = world.grant("ana", SECRET).await;
    assert_eq!(granted.status, 200, "{}", granted.text);
    let claims = |tokens: &Value| decode_jwt(tokens["access_token"].as_str().unwrap()).1;
    let before = claims(&granted.body);
    assert_eq!(before["department"], "42");
    assert_eq!(before["teams"], json!(["/sales"]));
    assert_eq!(realm_roles(&before), [""; 0]);
    assert_eq!(
        before["exp"].as_i64().unwrap() - before["iat"].as_i64().unwrap(),
        120
    );
    // The same at a refresh, with the role that is in the scope by then.
    assert_eq!(world.post(&in_scope, json!([seller])).await.status, 204);
    let refreshed = world.refresh(&granted.body).await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);
    let after = claims(&refreshed.body);
    assert_eq!(realm_roles(&after), ["seller"]);
    assert_eq!(after["department"], "42");
    assert_eq!(
        after["exp"].as_i64().unwrap() - after["iat"].as_i64().unwrap(),
        120
    );
    let token = refreshed.body["access_token"].as_str().unwrap();
    let userinfo = "/realms/acme/protocol/openid-connect/userinfo";
    let shown = send(bearer(token).get(world.app.url(userinfo))).await;
    assert_eq!(shown.status, 200, "{}", shown.text);
    assert_eq!(shown.body["department"], "42");
    // An email only the directory states is not a verified one.
    assert_ne!(shown.body["email_verified"], true);

    // The claim says administrator; the server does not.
    assert_eq!(
        after["resource_access"]["realm-management"]["roles"],
        json!(["realm-admin"])
    );
    let users = world.app.url("/admin/realms/acme/users");
    let refused = send(bearer(token).get(users)).await;
    assert!([401, 403].contains(&refused.status), "{}", refused.text);
    world.done().await;
}
