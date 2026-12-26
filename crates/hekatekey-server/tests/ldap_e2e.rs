//! LDAP directories over HTTP: signing in with the directory's password,
//! import, synchronization, passwords written back, the Admin API, and what
//! a directory can never do. The directory is a server in this process,
//! spoken to over TCP and TLS (`hekatekey_server::testing::ldap`).
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::sync::Arc;

use hekatekey_identity::ssrf::PrivateHosts;
use hekatekey_server::outbound::{Outbound, OutboundConfig};
use hekatekey_server::testing::ldap::{
    Fault, Security, TestLdap, BIND_DN, BIND_PASSWORD, GROUPS, PEOPLE,
};
use hekatekey_server::testing::scim::{bearer, mint, send, Resp};
use hekatekey_server::testing::{isolated_pool, oidc::*, serve, spawn_with_outbound, App, TestDb};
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

fn outbound(ldap: &TestLdap, private: &[&str], plaintext: bool) -> Arc<Outbound> {
    let config = OutboundConfig {
        trusted_cas: vec![ldap.ca_der.clone().into()],
        private_hosts: PrivateHosts::parse(private).unwrap(),
        allow_plaintext_ldap: plaintext,
        ..OutboundConfig::default()
    };
    Arc::new(Outbound::new(config).unwrap())
}

async fn world_with(label: &str, ldap: TestLdap, settings: Value) -> Option<World> {
    let Some((pool, db)) = isolated_pool(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let outbound = outbound(&ldap, &["localhost"], false);
    let mut limits = json!({ "rateLimit": { "maxRequests": 1000, "windowSeconds": 60 } });
    for (key, value) in settings.as_object().unwrap() {
        limits[key] = value.clone();
    }
    let app = spawn_with_outbound(&pool, limits, outbound).await;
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
             full_at = full_at - interval '1 hour', changed_at = changed_at - interval '1 hour', \
             check_at = check_at - interval '1 hour', failed_at = failed_at - interval '1 hour'",
            "UPDATE hekatekey_directory_users SET checked_at = checked_at - interval '1 hour'",
        ] {
            sqlx::query(sql).execute(&self.pool).await.unwrap();
        }
    }

    async fn worker(&self) -> usize {
        self.app.state.run_directory_worker_once().await.unwrap()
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
    credentials.set_password_hash(ana, &hash).await.unwrap();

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
    assert_eq!(world.worker().await, 1);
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
    let claimed = store.claim_sync(org, &directory, other, lease).await;
    assert!(claimed.unwrap());
    assert_eq!(world.full_sync(&directory).await["ignored"], true);
    world.an_hour_later().await;
    assert_eq!(world.worker().await, 0);
    assert!(world.user("ana").await.is_none());

    let released = store.release_sync(org, &directory, other, None).await;
    released.unwrap();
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
    let browser = Browser::new(&world.app);
    let (login, _) = world.login_page(&browser).await;
    let form = browser.login(&login, "ana", SECRET).await.page();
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
    let consent = submit(again, "a brand new password").await.page();
    assert!(consent.has("button#consent-approve"), "{}", consent.body);
    let landing = browser.approve(&consent).await;
    assert!(landing.param("code").is_some());
    assert_eq!(landing.param("kc_action_status"), None);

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
    ] {
        let refused = ask(method.clone(), &path, body).await;
        assert_eq!(refused.status, 403, "{method} {path}: {}", refused.text);
    }
    let sync = format!("{storage}/sync?action=triggerFullSync");
    assert_eq!(ask(Method::POST, &sync, Value::Null).await.status, 200);

    // Not another organization's administrator, for whom there is none.
    let stranger = signup(&world.app, "carla@example.com", "Other").await;
    let token = send(stranger.api.post(world.app.url("/auth/token"))).await;
    let stranger = bearer(token.body["access_token"].as_str().unwrap());
    let url = world.app.url(&format!("/admin/realms/acme{component}"));
    assert_eq!(send(stranger.get(url)).await.status, 404);
    world.done().await;
}

/// The address is a tenant's choice; the operator decides where it may lead.
#[tokio::test(flavor = "multi_thread")]
async fn a_directorys_address_follows_the_operators_rules() {
    let world = world!("ldap_address");
    let start = |private: &'static [&'static str], plaintext| {
        let state = world.app.state.clone();
        let state = state.with_outbound(outbound(&world.ldap, private, plaintext));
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
    use hekatekey_identity::keycloak_import::{parse_realm_export, plan_import, ImportRun};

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
    let (policy, run) = (Default::default(), ImportRun::default());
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

    // The account that was here is not the directory's.
    let owner = world.user("owner").await.unwrap();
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
