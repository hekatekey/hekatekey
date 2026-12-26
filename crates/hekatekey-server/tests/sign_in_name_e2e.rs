//! Sign-in by user name or email (`auth::sign_in_name`), accounts without
//! an email, and the realm settings that decide between them, over HTTP: the
//! Keycloak realm pages, the headless API, the plain sign-in, the Admin REST
//! API, SCIM and tokens.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::scim::{bearer, mint, send, Resp};
use hekatekey_server::testing::{isolated_pool, oidc::*, spawn, App, TestDb};
use serde_json::{json, Value};

const REDIRECT: &str = "https://app.example.test/callback";
const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";

/// The realm `acme`: its owner, who also operates the platform, and a
/// confidential client.
struct World {
    app: App,
    pool: sqlx::PgPool,
    db: TestDb,
    owner: User,
    client: (String, String),
}

async fn slug(app: &App, user: &User, slug: &str) {
    let renamed = user
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": slug }));
    assert_eq!(send(renamed).await.status, 200);
}

async fn world(label: &str, settings: Value) -> Option<World> {
    let Some((pool, db)) = isolated_pool(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let app = spawn(&pool, settings).await;
    let owner = signup(&app, "owner@example.com", "Acme").await;
    slug(&app, &owner, "acme").await;
    make_operator(&app, &owner).await;
    let (id, secret) = register(&app, &owner, web_client(REDIRECT)).await;
    Some(World {
        app,
        pool,
        db,
        owner,
        client: (id, secret.unwrap()),
    })
}

/// A client with `user`'s bearer token.
async fn bearer_of(app: &App, user: &User) -> reqwest::Client {
    let token = send(user.api.post(app.url("/auth/token"))).await;
    bearer(token.body["access_token"].as_str().unwrap())
}

impl World {
    async fn admin(&self, method: reqwest::Method, path: &str, body: Value) -> Resp {
        let api = bearer_of(&self.app, &self.owner).await;
        let url = self.app.url(&format!("/admin/realms/acme{path}"));
        send(api.request(method, url).json(&body)).await
    }

    async fn get(&self, path: &str) -> Resp {
        self.admin(reqwest::Method::GET, path, Value::Null).await
    }

    async fn try_user(&self, user: Value) -> Resp {
        let mut user = user;
        user["credentials"] = json!([{ "type": "password", "value": PASSWORD }]);
        self.admin(reqwest::Method::POST, "/users", user).await
    }

    /// Create a user with [`PASSWORD`]; their id.
    async fn user(&self, user: Value) -> String {
        let created = self.try_user(user).await;
        assert_eq!(created.status, 201, "{}", created.text);
        let location = created.header("location").unwrap();
        location.rsplit('/').next().unwrap().to_string()
    }

    async fn update(&self, id: &str, body: Value) -> Resp {
        let path = format!("/users/{id}");
        self.admin(reqwest::Method::PUT, &path, body).await
    }

    async fn set(&self, settings: Value) {
        let done = self.admin(reqwest::Method::PUT, "", settings).await;
        assert_eq!(done.status, 204, "{}", done.text);
    }

    /// Open the sign-in page: the realm's, or (`realm` false) the plain one.
    async fn page(
        &self,
        browser: &Browser,
        realm: bool,
        extra: &[(&str, &str)],
    ) -> (Page, Authorize) {
        let mut request =
            Authorize::new(&self.client.0, REDIRECT).set("scope", "openid profile email");
        for (name, value) in extra {
            request = request.set(name, value);
        }
        let url = if realm {
            request
                .url(&self.app.url("/realms/acme"))
                .replace("/oauth/authorize?", "/protocol/openid-connect/auth?")
        } else {
            request.url(&self.app.base)
        };
        (browser.open(&url).await.page(), request)
    }

    /// Whether `name` with `password` passes the sign-in page.
    async fn passes(&self, realm: bool, name: &str, password: &str) -> bool {
        let browser = Browser::new(&self.app);
        let (login, _) = self.page(&browser, realm, &[]).await;
        match browser.login(&login, name, password).await {
            Landing::Page(page) => {
                let refused = page.has("#login-error");
                assert!(
                    refused || page.has("button#consent-approve"),
                    "{} {}",
                    page.url,
                    page.body
                );
                !refused
            }
            Landing::Client { .. } => true,
        }
    }

    /// Sign `name` in to the realm; the token response.
    async fn tokens(&self, name: &str) -> Value {
        self.tokens_for(name, &[]).await
    }

    /// [`Self::tokens`] of a request with the parameters `extra`.
    async fn tokens_for(&self, name: &str, extra: &[(&str, &str)]) -> Value {
        let browser = Browser::new(&self.app);
        let (login, request) = self.page(&browser, true, extra).await;
        // The consent is remembered from an earlier sign-in.
        let landing = match browser.login(&login, name, PASSWORD).await {
            Landing::Page(consent) => browser.approve(&consent).await,
            landing => landing,
        };
        let code = landing.param("code").expect("a code");
        let token = reqwest::Client::new()
            .post(self.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth(&self.client.0, Some(&self.client.1))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", request.verifier.as_deref().unwrap()),
            ]);
        let token = send(token).await;
        assert_eq!(token.status, 200, "{}", token.text);
        token.body
    }

    async fn login(&self, email: &str, password: &str) -> Resp {
        send(
            reqwest::Client::new()
                .post(self.app.url("/auth/login"))
                .json(&json!({ "email": email, "password": password })),
        )
        .await
    }

    /// Change one's own profile in the realm's Account API.
    async fn account(&self, tokens: &Value, email: &str) -> Resp {
        let account = bearer(tokens["access_token"].as_str().unwrap())
            .post(self.app.url("/realms/acme/account"))
            .json(&json!({ "email": email, "firstName": "A", "lastName": "B" }));
        send(account).await
    }

    /// A SCIM client of the organization, and its Users URL.
    async fn scim(&self) -> (reqwest::Client, String) {
        let org = &self.owner.org;
        let token = mint(&self.app, &self.owner.api, org, json!({ "name": "idp" })).await;
        let url = self.app.url(&format!("/scim/v2/{org}/Users"));
        (bearer(token["token"].as_str().unwrap()), url)
    }

    /// Invite `email`, and accept it as `user`.
    async fn invite(&self, user: &User, email: &str) -> Resp {
        let invited = self
            .owner
            .api
            .post(self.app.url("/organizations/current/invitations"))
            .json(&json!({ "email": email, "role": "member" }));
        let invited = send(invited).await;
        assert_eq!(invited.status, 201, "{}", invited.text);
        let path = invited.body["acceptPath"]
            .as_str()
            .or(invited.body["token"].as_str());
        let token = path.unwrap().rsplit(['/', '=']).next().unwrap();
        let accept = self.app.url(&format!("/invitations/{token}/accept"));
        send(user.api.post(accept)).await
    }

    async fn done(self) {
        self.pool.close().await;
        self.db.cleanup().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_without_an_email_signs_in_by_name_and_has_one_name_everywhere() {
    let Some(world) = world("name_everywhere", json!({})).await else {
        return;
    };
    let id = world
        .user(json!({ "username": "Ada", "firstName": "Ada", "lastName": "Byron" }))
        .await;

    // The Admin API: Keycloak lower-cases the name, and has no email field.
    let user = world.get(&format!("/users/{id}")).await.body;
    assert_eq!(user["username"], "ada");
    assert_eq!(user.get("email"), None, "{user}");
    assert_eq!(user["emailVerified"], false);

    // The hosted page asks for either, in both languages.
    let browser = Browser::new(&world.app);
    let (login, _) = world.page(&browser, true, &[("login_hint", "ada")]).await;
    assert_eq!(
        login.text("label[for=email]").as_deref(),
        Some("Username or email")
    );
    assert_eq!(
        login.attr("input[name=email]", "type").as_deref(),
        Some("text")
    );
    assert_eq!(
        login.attr("input[name=email]", "value").as_deref(),
        Some("ada")
    );
    let (login, _) = world.page(&browser, true, &[("ui_locales", "pt-BR")]).await;
    assert_eq!(
        login.text("label[for=email]").as_deref(),
        Some("Nome de usuário ou e-mail")
    );
    // The consent page says who is signed in.
    let consent = browser.login(&login, " ADA ", PASSWORD).await.page();
    assert!(consent.has("button#consent-approve"), "{}", consent.body);
    assert_eq!(consent.text(".ws-account strong").as_deref(), Some("ada"));

    // Tokens, UserInfo and introspection.
    let tokens = world.tokens("ada").await;
    for token in ["access_token", "id_token"] {
        let (_, claims) = decode_jwt(tokens[token].as_str().unwrap());
        assert_eq!(claims["preferred_username"], "ada", "{token}");
        assert_eq!(claims.get("email"), None, "{token}: {claims}");
        assert_eq!(claims["sub"], id.as_str());
    }
    let access = tokens["access_token"].as_str().unwrap();
    let info = world
        .app
        .url("/realms/acme/protocol/openid-connect/userinfo");
    let info = send(bearer(access).get(info)).await.body;
    assert_eq!(info["preferred_username"], "ada");
    assert_eq!(info.get("email"), None, "{info}");
    let account = world.app.url("/realms/acme/account");
    let account = bearer(access)
        .get(account)
        .header("accept", "application/json");
    let account = send(account).await.body;
    assert_eq!(account["username"], "ada", "{account}");
    assert_eq!(account["email"], Value::Null);

    // SCIM and the native member lists read the same name.
    let token = mint(
        &world.app,
        &world.owner.api,
        &world.owner.org,
        json!({ "name": "i" }),
    )
    .await;
    let scim = format!("/scim/v2/{}/Users/{id}", world.owner.org);
    let scim = send(bearer(token["token"].as_str().unwrap()).get(world.app.url(&scim))).await;
    assert_eq!(scim.status, 200, "{}", scim.text);
    assert_eq!(scim.body["userName"], "ada");
    assert_eq!(scim.body.get("emails"), None, "{}", scim.text);
    let members = world.app.url("/organizations/current/members");
    let members = send(world.owner.api.get(members)).await.body;
    let ada = members
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["userId"] == id.as_str());
    let ada = ada.expect("ada is a member");
    assert_eq!(
        (&ada["email"], &ada["userName"]),
        (&Value::Null, &json!("ada"))
    );

    // A new name replaces the old one, everywhere at once.
    assert_eq!(
        world
            .update(&id, json!({ "username": "Countess" }))
            .await
            .status,
        204
    );
    assert!(
        !world.passes(true, "ada", PASSWORD).await,
        "the old name is gone"
    );
    let tokens = world.tokens("countess").await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["preferred_username"], "countess");
    world.done().await;
}

/// A name chosen in the profile is not a user name: it would let one member
/// pass for another in applications.
#[tokio::test(flavor = "multi_thread")]
async fn the_profile_does_not_choose_the_user_name_tokens_carry() {
    let Some(world) = world("name_profile", json!({})).await else {
        return;
    };
    world
        .user(json!({ "username": "ada", "email": "ada@example.com" }))
        .await;
    let changed = world
        .owner
        .api
        .put(world.app.url("/auth/profile"))
        .json(&json!({ "preferredUsername": "ada" }));
    let changed = send(changed).await;
    assert_eq!(changed.status, 200, "{}", changed.text);
    // Asked for by scope, and by the `claims` parameter with and without it.
    let asked = json!({
        "id_token": { "preferred_username": { "essential": true } },
        "userinfo": { "preferred_username": null },
    });
    let asked = asked.to_string();
    for extra in [
        &[][..],
        &[("claims", asked.as_str())],
        &[("claims", asked.as_str()), ("scope", "openid")],
    ] {
        for (email, name) in [
            ("owner@example.com", "owner@example.com"),
            ("ada@example.com", "ada"),
        ] {
            let tokens = world.tokens_for(email, extra).await;
            let access = tokens["access_token"].as_str().unwrap();
            let (_, id_token) = decode_jwt(tokens["id_token"].as_str().unwrap());
            let (_, claims) = decode_jwt(access);
            let info = "/realms/acme/protocol/openid-connect/userinfo";
            let info = send(bearer(access).get(world.app.url(info))).await.body;
            assert_eq!(id_token["preferred_username"], name, "{extra:?}");
            assert_eq!(info["preferred_username"], name, "{extra:?}: {info}");
            let carried = claims.get("preferred_username");
            assert!(carried.is_none_or(|c| c == name), "{extra:?}: {claims}");
            assert!(carried.is_some() || extra.len() == 2, "{claims}");
        }
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_name_works_only_where_the_organization_is_known() {
    let Some(world) = world("name_where", json!({})).await else {
        return;
    };
    world
        .user(json!({ "username": "ada", "email": "ada@example.com" }))
        .await;

    // The realm's page, and the plain page of the organization's own client.
    for realm in [true, false] {
        assert!(world.passes(realm, "ada", PASSWORD).await, "realm: {realm}");
        assert!(world.passes(realm, "ada@example.com", PASSWORD).await);
    }

    // The sign-in of no organization: only the email, and the refusal is the
    // same as for a name nobody has.
    assert_eq!(world.login("ada@example.com", PASSWORD).await.status, 200);
    let known = world.login("ada", PASSWORD).await;
    let unknown = world.login("nobody", PASSWORD).await;
    assert_eq!((known.status, unknown.status), (401, 401));
    assert_eq!(known.text, unknown.text);

    // A client of every organization knows none before the sign-in.
    set_policy(
        &world.app,
        &world.owner,
        &world.client.0,
        json!({ "allOrganizations": true }),
    )
    .await;
    let browser = Browser::new(&world.app);
    let (login, _) = world.page(&browser, false, &[("login_hint", "ada")]).await;
    assert_eq!(login.text("label[for=email]").as_deref(), Some("Email"));
    assert_eq!(
        login.attr("input[name=email]", "type").as_deref(),
        Some("email")
    );
    assert_eq!(
        login.attr("input[name=email]", "value").as_deref(),
        Some("")
    );
    assert!(!world.passes(false, "ada", PASSWORD).await);
    assert!(world.passes(false, "ada@example.com", PASSWORD).await);
    // The realm still is one organization.
    assert!(world.passes(true, "ada", PASSWORD).await);

    // Another realm has its own names.
    let other = signup(&world.app, "bob@example.com", "Globex").await;
    slug(&world.app, &other, "globex").await;
    let (id, _) = register(&world.app, &other, web_client(REDIRECT)).await;
    let url = Authorize::new(&id, REDIRECT)
        .url(&world.app.url("/realms/globex"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let refused = browser.login(&login, "ada", PASSWORD).await.page();
    assert!(refused.has("#login-error"), "{}", refused.body);
    world.done().await;
}

/// A wrong password for a user name says and counts exactly what it does for
/// an email, and an unknown name answers the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_name_shares_the_answers_and_the_lockout_of_its_email() {
    let settings = json!({
        "lockout": { "maxFailures": 3, "windowSeconds": 600, "lockSeconds": 600 }
    });
    let Some(world) = world("name_lockout", settings).await else {
        return;
    };
    let id = world
        .user(json!({ "username": "ada", "email": "ada@example.com" }))
        .await;
    let mut answers = Vec::new();
    for name in ["ada", "nobody", "nobody@example.com"] {
        let browser = Browser::new(&world.app);
        let (login, _) = world.page(&browser, true, &[]).await;
        let page = browser.login(&login, name, "not the password").await.page();
        answers.push((page.status, page.text("#login-error")));
    }
    let wrong = Some("Wrong username or password.".to_string());
    assert_eq!(answers[0], (200, wrong));
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");

    // One failure so far. Two more, by either name, lock the one account.
    assert!(
        !world
            .passes(true, "ada@example.com", "not the password")
            .await
    );
    assert!(!world.passes(true, "ada", "not the password").await);
    assert!(!world.passes(true, "ada", PASSWORD).await, "locked by name");
    assert!(!world.passes(true, "ada@example.com", PASSWORD).await);
    assert_eq!(world.login("ada@example.com", PASSWORD).await.status, 401);

    // The audit log names the account for what was its name, and nobody for
    // what was not.
    let reasons: Vec<(Option<String>, String)> = sqlx::query_as(
        "SELECT target_user_id::text, metadata->>'reason' FROM hekatekey_audit_events \
         WHERE event_type = 'login_failed' ORDER BY created_at, event_id LIMIT 6",
    )
    .fetch_all(&world.pool)
    .await
    .unwrap();
    let ada = || Some(id.clone());
    let wanted = [
        (ada(), "invalid_password"),
        (None, "unknown_account"),
        (None, "unknown_account"),
        (ada(), "invalid_password"),
        (ada(), "invalid_password"),
        (ada(), "locked"),
    ];
    let wanted = wanted.map(|(user, reason)| (user, reason.to_string()));
    assert_eq!(reasons, wanted);
    world.done().await;
}

/// Nobody can hold another person's sign-in name.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_and_an_email_never_name_two_people() {
    let Some(world) = world("name_unique", json!({})).await else {
        return;
    };
    let ada = world
        .user(json!({ "username": "ada", "email": "ada@example.com" }))
        .await;
    let bob = world.user(json!({ "username": "bob@corp.test" })).await;

    // Created: the same name in any case, another's email as a name, another's
    // name as an email, and an email that is someone's.
    for user in [
        json!({ "username": "ADA" }),
        json!({ "username": "Ada@Example.com" }),
        json!({ "username": "owner@example.com" }),
        json!({ "username": "carol", "email": "Bob@corp.test" }),
        json!({ "username": "carol", "email": "ada@example.com" }),
    ] {
        let refused = world.try_user(user.clone()).await;
        assert_eq!(refused.status, 409, "{user}: {}", refused.text);
    }
    // Updated.
    for change in [
        json!({ "username": "ada@example.com" }),
        json!({ "username": "ada" }),
        json!({ "email": "ada@example.com" }),
    ] {
        let refused = world.update(&bob, change.clone()).await;
        assert_eq!(refused.status, 409, "{change}: {}", refused.text);
    }
    let taken = json!({ "email": "bob@corp.test" });
    assert_eq!(world.update(&ada, taken).await.status, 409);
    // Their own email as their own name is fine.
    let own = json!({ "username": "ada@example.com" });
    assert_eq!(world.update(&ada, own).await.status, 204);

    // An account of another organization whose email is a name here cannot
    // join, even invited.
    let outsider = signup(&world.app, "bob@corp.test", "Globex").await;
    let refused = world.invite(&outsider, "bob@corp.test").await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    // In the realm the name is still bob's, not the outsider's.
    let tokens = world.tokens("bob@corp.test").await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], bob.as_str());
    // The same name in another organization is another person's.
    slug(&world.app, &outsider, "globex").await;
    let api = bearer_of(&world.app, &outsider).await;
    let same = api
        .post(world.app.url("/admin/realms/globex/users"))
        .json(&json!({ "username": "ada" }));
    assert_eq!(send(same).await.status, 201);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_can_refuse_emails_at_sign_in() {
    let Some(world) = world("name_only", json!({})).await else {
        return;
    };
    world
        .user(json!({ "username": "ada", "email": "ada@example.com" }))
        .await;
    assert_eq!(world.get("").await.body["loginWithEmailAllowed"], true);
    world.set(json!({ "loginWithEmailAllowed": false })).await;
    assert_eq!(world.get("").await.body["loginWithEmailAllowed"], false);

    let browser = Browser::new(&world.app);
    let hint = [("login_hint", "ada@example.com")];
    let (login, _) = world.page(&browser, true, &hint).await;
    assert_eq!(login.text("label[for=email]").as_deref(), Some("Username"));
    for realm in [true, false] {
        assert!(!world.passes(realm, "ada@example.com", PASSWORD).await);
        assert!(world.passes(realm, "ada", PASSWORD).await);
    }
    // The owner has no user name but the email, so it still is one.
    assert!(world.passes(true, "owner@example.com", PASSWORD).await);
    // Someone who is no member is not found by email either.
    signup(&world.app, "eve@example.com", "Globex").await;
    assert!(!world.passes(true, "eve@example.com", PASSWORD).await);
    // The setting is this organization's, not the deployment's.
    assert_eq!(world.login("ada@example.com", PASSWORD).await.status, 200);

    // Signing in is the platform operator's to change, as other settings.
    let admin = &world.app.state.storage().admin;
    let owner = world.owner.user_id.parse().unwrap();
    admin.revoke_platform_admin(owner).await.unwrap();
    let on = json!({ "loginWithEmailAllowed": true });
    let refused = world.admin(reqwest::Method::PUT, "", on).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    // Sending back what is already so changes nothing.
    let same = json!({ "loginWithEmailAllowed": false, "duplicateEmailsAllowed": false });
    world.set(same).await;
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_emails_are_refused_out_loud() {
    let Some(world) = world("name_duplicates", json!({})).await else {
        return;
    };
    let realm = json!({ "duplicateEmailsAllowed": true, "loginWithEmailAllowed": false });
    let refused = world.admin(reqwest::Method::PUT, "", realm).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    assert!(refused.text.contains("duplicateEmailsAllowed"));
    let kept = world.get("").await.body;
    assert_eq!(kept["duplicateEmailsAllowed"], false);
    assert_eq!(kept["loginWithEmailAllowed"], true, "nothing was applied");
    let malformed = json!({ "loginWithEmailAllowed": "yes" });
    let refused = world.admin(reqwest::Method::PUT, "", malformed).await;
    assert_eq!(refused.status, 400, "{}", refused.text);

    let api = bearer_of(&world.app, &world.owner).await;
    let realms = world.app.url("/admin/realms");
    let new = json!({ "realm": "globex", "duplicateEmailsAllowed": true });
    let refused = send(api.post(&realms).json(&new)).await;
    assert_eq!(refused.status, 400, "{}", refused.text);
    let missing = send(api.get(format!("{realms}/globex"))).await;
    assert_eq!(missing.status, 404, "the realm was not created");

    // The switches are applied when a realm is created too.
    let new = json!({ "realm": "globex", "registrationEmailAsUsername": true });
    assert_eq!(send(api.post(&realms).json(&new)).await.status, 201);
    let globex = send(api.get(format!("{realms}/globex"))).await.body;
    assert_eq!(globex["registrationEmailAsUsername"], true);
    assert_eq!(globex["loginWithEmailAllowed"], true);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_can_make_the_email_the_user_name() {
    let Some(world) = world("name_is_email", json!({})).await else {
        return;
    };
    world
        .set(json!({ "registrationEmailAsUsername": true }))
        .await;
    let id = world
        .user(json!({ "username": "ada", "email": "Ada@Example.com" }))
        .await;
    let path = format!("/users/{id}");
    let user = world.get(&path).await.body;
    assert_eq!(
        user["username"], "ada@example.com",
        "the name sent is not used"
    );
    assert!(!world.passes(true, "ada", PASSWORD).await);

    // `UsersResource.java:154`: without an email there is no name.
    let nameless = world.try_user(json!({ "username": "bob" })).await;
    assert_eq!(nameless.status, 400, "{}", nameless.text);

    // The name follows the email, and not what is typed as one.
    let ignored = json!({ "username": "countess" });
    assert_eq!(world.update(&id, ignored).await.status, 204);
    assert_eq!(world.get(&path).await.body["username"], "ada@example.com");
    let moved = json!({ "email": "ada@new.test" });
    assert_eq!(world.update(&id, moved).await.status, 204);
    let user = world.get(&path).await.body;
    assert_eq!(user["username"], "ada@new.test");
    assert_eq!(user["email"], "ada@new.test");
    let tokens = world.tokens("ada@new.test").await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["preferred_username"], "ada@new.test");
    // Also when the user changes it themselves.
    let account = bearer(tokens["access_token"].as_str().unwrap())
        .post(world.app.url("/realms/acme/account"))
        .json(&json!({ "email": "ada@third.test", "firstName": "Ada", "lastName": "Byron" }));
    assert_eq!(send(account).await.status, 204);
    assert_eq!(world.get(&path).await.body["username"], "ada@third.test");
    let removed = world.update(&id, json!({ "email": "" })).await;
    assert_eq!(removed.status, 400, "{}", removed.text);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_email_can_be_added_and_removed() {
    let Some(world) = world("name_email", json!({})).await else {
        return;
    };
    let id = world.user(json!({ "username": "ada", "email": "" })).await;
    let path = format!("/users/{id}");
    assert_eq!(world.get(&path).await.body.get("email"), None);
    // An email-shaped name is a name, not an email.
    let named = world.user(json!({ "username": "dan@corp.test" })).await;
    let dan = world.get(&format!("/users/{named}")).await.body;
    assert_eq!(dan.get("email"), None, "{dan}");
    assert!(world.passes(true, "dan@corp.test", PASSWORD).await);
    assert_eq!(world.login("dan@corp.test", PASSWORD).await.status, 401);

    // Nothing can be mailed to it.
    let actions = format!("{path}/execute-actions-email");
    let actions = world
        .admin(reqwest::Method::PUT, &actions, json!(["UPDATE_PASSWORD"]))
        .await;
    assert_eq!(actions.status, 400, "{}", actions.text);
    assert!(actions.text.contains("email"), "{}", actions.text);

    let malformed = world.update(&id, json!({ "email": "not an email" })).await;
    assert_eq!(malformed.status, 400, "{}", malformed.text);
    let added = json!({ "email": "ada@example.com", "emailVerified": true });
    assert_eq!(world.update(&id, added).await.status, 204);
    assert_eq!(world.login("ada@example.com", PASSWORD).await.status, 200);
    // Leaving the email out leaves it alone.
    assert_eq!(
        world
            .update(&id, json!({ "firstName": "Ada" }))
            .await
            .status,
        204
    );
    let user = world.get(&path).await.body;
    assert_eq!(user["email"], "ada@example.com");
    assert_eq!(user["emailVerified"], true);
    // An empty one removes it, with its verification.
    assert_eq!(world.update(&id, json!({ "email": "" })).await.status, 204);
    let user = world.get(&path).await.body;
    assert_eq!(user.get("email"), None, "{user}");
    assert_eq!(user["emailVerified"], false);
    assert_eq!(world.login("ada@example.com", PASSWORD).await.status, 401);
    assert!(
        world.passes(true, "ada", PASSWORD).await,
        "by name as before"
    );

    // An account the realm did not create, or that another organization
    // shares, keeps the email it is found by.
    let eve = signup(&world.app, "eve@example.com", "Globex").await;
    assert_eq!(world.invite(&eve, "eve@example.com").await.status, 200);
    for user in [&eve.user_id, &world.owner.user_id] {
        let removed = world.update(user, json!({ "email": "" })).await;
        assert_eq!(removed.status, 400, "{}", removed.text);
    }
    assert_eq!(world.login("eve@example.com", PASSWORD).await.status, 200);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_admin_filters_find_users_by_name() {
    let Some(world) = world("name_filters", json!({})).await else {
        return;
    };
    for user in [
        json!({ "username": "ada" }),
        json!({ "username": "adam", "email": "x@example.com" }),
        json!({ "username": "eve", "email": "ada@example.com" }),
    ] {
        world.user(user).await;
    }
    for (query, wanted) in [
        ("username=ada", &["ada", "adam"][..]),
        ("username=ADA&exact=true", &["ada"]),
        ("username=ad&exact=true", &[]),
        ("email=ada@example.com&exact=true", &["eve"]),
        ("search=ada", &["ada", "adam", "eve"]),
        ("search=ada&exact=true", &["ada"]),
        ("search=%22ada%22", &["ada"]),
        ("search=*dam", &["adam"]),
    ] {
        let found = world.get(&format!("/users?{query}")).await;
        assert_eq!(found.status, 200, "{query}: {}", found.text);
        let found = found.body;
        let names: Vec<&str> = found
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["username"].as_str().unwrap())
            .collect();
        assert_eq!(names, wanted, "{query}");
    }
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_applications_own_sign_in_takes_a_user_name() {
    let Some(world) = world("name_headless", json!({})).await else {
        return;
    };
    world.user(json!({ "username": "ada" })).await;
    let policy = json!({
        "firstParty": true, "headlessLoginUri": "https://app.example.test/login"
    });
    set_policy(&world.app, &world.owner, &world.client.0, policy).await;
    let request = Authorize::new(&world.client.0, REDIRECT);
    let page = Browser::new(&world.app)
        .get(&request.url(&world.app.base))
        .await;
    let to = page.location().expect("to the application's sign-in");
    let id = to.split("interaction=").nth(1).unwrap().to_string();
    let url = world.app.url(&format!("/interaction/{id}"));
    let http = reqwest::Client::new();
    let state = send(http.get(&url)).await.body;
    assert_eq!(state["requiredInputs"], json!(["email", "password"]));
    assert_eq!(state["signInWith"], "username_or_email");
    let step = |password: &str| {
        http.post(format!("{url}/login"))
            .json(&json!({ "email": "ada", "password": password, "csrf": state["csrf"] }))
    };
    assert_eq!(send(step("not the password")).await.status, 400);
    let done = send(step(PASSWORD)).await;
    assert_eq!(done.status, 200, "{}", done.text);
    assert_eq!(done.body["step"], "complete");
    world.done().await;
}

/// An identity provider's email-shaped `userName` still is an email.
#[tokio::test(flavor = "multi_thread")]
async fn scim_creates_users_without_an_email_too() {
    let Some(world) = world("name_scim", json!({})).await else {
        return;
    };
    let org = &world.owner.org;
    let token = mint(&world.app, &world.owner.api, org, json!({ "name": "idp" })).await;
    let scim = bearer(token["token"].as_str().unwrap());
    let users = world.app.url(&format!("/scim/v2/{org}/Users"));
    let create = |body: Value| {
        let mut body = body;
        body["schemas"] = json!([USER_SCHEMA]);
        send(scim.post(&users).json(&body))
    };
    let made = create(json!({ "userName": "ada", "password": PASSWORD })).await;
    assert_eq!(made.status, 201, "{}", made.text);
    assert_eq!(made.body.get("emails"), None);
    assert!(world.passes(true, "ada", PASSWORD).await);
    let made = create(json!({ "userName": "bob@example.com", "password": PASSWORD })).await;
    assert_eq!(made.status, 201, "{}", made.text);
    assert_eq!(world.login("bob@example.com", PASSWORD).await.status, 200);
    // Another member's email is not a free name.
    let taken = create(
        json!({ "userName": "owner@example.com", "emails": [{ "value": "z@example.com" }] }),
    );
    let taken = taken.await;
    assert_eq!(taken.status, 409, "{}", taken.text);
    assert_eq!(taken.body["scimType"], "uniqueness");

    // Deleted here, an account without an email is gone.
    let id = send(scim.get(format!("{users}?filter=userName%20eq%20%22ada%22"))).await;
    let id = id.body["Resources"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(send(scim.delete(format!("{users}/{id}"))).await.status, 204);
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM hekatekey_users WHERE user_id::text = $1")
            .bind(&id)
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
    world.done().await;
}

/// With the email as the user name, the name is the account's own email: an
/// address that is not cannot be typed into it.
#[tokio::test(flavor = "multi_thread")]
async fn the_name_is_the_accounts_email_and_never_only_a_typed_one() {
    let Some(world) = world("name_typed", json!({})).await else {
        return;
    };
    world
        .set(json!({ "registrationEmailAsUsername": true }))
        .await;
    // Accounts of the deployment: one that has nothing to do with the realm,
    // and one that joined it and still has its own organization.
    signup(&world.app, "ceo@example.com", "Initech").await;
    let eve = signup(&world.app, "eve@example.com", "Globex").await;
    assert_eq!(world.invite(&eve, "eve@example.com").await.status, 200);
    let path = format!("/users/{}", eve.user_id);
    let tokens = world.tokens("eve@example.com").await;
    for typed in ["ceo@example.com", "CEO@example.com", "eve@new.test"] {
        let refused = world.account(&tokens, typed).await;
        assert_eq!(refused.status, 400, "{typed}: {}", refused.text);
        assert_eq!(refused.body["field"], "email");
        let refused = world.update(&eve.user_id, json!({ "email": typed })).await;
        assert_eq!(refused.status, 400, "{typed}: {}", refused.text);
        let user = world.get(&path).await.body;
        assert_eq!(user["username"], "eve@example.com", "{typed}");
        assert_eq!(user["email"], "eve@example.com", "{typed}");
    }
    // The other fields still change.
    let same = world.account(&tokens, "Eve@example.com").await;
    assert_eq!(same.status, 204, "{}", same.text);
    let user = world.get(&path).await.body;
    assert_eq!(
        (&user["username"], &user["firstName"]),
        (&json!("eve@example.com"), &json!("A"))
    );

    // The realm's own account moves to a free address only.
    let ada = world.user(json!({ "email": "ada@example.com" })).await;
    let tokens = world.tokens("ada@example.com").await;
    let taken = world.account(&tokens, "ceo@example.com").await;
    assert_eq!(taken.status, 409, "{}", taken.text);
    // Links to reset the password go there: only from a sign-in that nothing
    // ended. The rest of the profile changes as before.
    let sessions = &world.app.state.storage().sessions;
    let ended = sessions.end_sign_ins(ada.parse().unwrap(), None).await;
    ended.unwrap();
    let refused = world.account(&tokens, "ada@new.test").await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert_eq!(refused.body["code"], "sign_in_again");
    assert_eq!(world.account(&tokens, "ada@example.com").await.status, 204);
    let tokens = world.tokens("ada@example.com").await;
    assert_eq!(world.account(&tokens, "ada@new.test").await.status, 204);
    assert_eq!(world.login("ada@new.test", PASSWORD).await.status, 200);
    let user = world.get(&format!("/users/{ada}")).await.body;
    assert_eq!(user["username"], "ada@new.test");

    // Nor is another account's address a name where names are free.
    world
        .set(json!({ "registrationEmailAsUsername": false }))
        .await;
    let named = json!({ "username": "ceo@example.com" });
    assert_eq!(world.update(&ada, named.clone()).await.status, 409);
    assert_eq!(world.try_user(named).await.status, 409);
    world.done().await;
}

/// An address that no mail reaches is an error on every path, and what the
/// account had stays.
#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_email_is_refused_and_removes_nothing() {
    let Some(world) = world("name_unusable", json!({})).await else {
        return;
    };
    let id = world
        .user(json!({ "username": "ada", "email": "ada@example.com" }))
        .await;
    let tokens = world.tokens("ada").await;
    let (scim, users) = world.scim().await;
    let user = format!("{users}/{id}");
    for unusable in ["ada", "ada@localhost", "ada@.test", "ada@example."] {
        let emails = json!([{ "value": unusable, "primary": true }]);
        let operation = json!({ "op": "replace", "path": "emails", "value": emails });
        let patch = json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [operation],
        });
        let put = json!({ "schemas": [USER_SCHEMA], "userName": "ada", "emails": emails });
        let post = json!({ "schemas": [USER_SCHEMA], "userName": "new", "emails": emails });
        for request in [
            scim.patch(&user).json(&patch),
            scim.put(&user).json(&put),
            scim.post(&users).json(&post),
        ] {
            let refused = send(request).await;
            assert_eq!(refused.status, 400, "{unusable}: {}", refused.text);
            assert_eq!(refused.body["scimType"], "invalidValue", "{unusable}");
        }
        let refused = world.update(&id, json!({ "email": unusable })).await;
        assert_eq!(refused.status, 400, "{unusable}: {}", refused.text);
        let refused = world.account(&tokens, unusable).await;
        assert_eq!(refused.status, 400, "{unusable}: {}", refused.text);
        assert_eq!(refused.body["errorMessage"], "error-invalid-email");
        let user = world.get(&format!("/users/{id}")).await.body;
        assert_eq!(user["email"], "ada@example.com", "{unusable}");
    }
    assert_eq!(world.login("ada@example.com", PASSWORD).await.status, 200);
    world.done().await;
}

/// `email: ""` removes the address the account signs in with, also when the
/// realm's own record of the user has none.
#[tokio::test(flavor = "multi_thread")]
async fn removing_the_email_removes_the_accounts() {
    let Some(world) = world("name_remove", json!({})).await else {
        return;
    };
    let (scim, users) = world.scim().await;
    let user = json!({
        "schemas": [USER_SCHEMA], "userName": "bob@example.com", "password": PASSWORD
    });
    let made = send(scim.post(&users).json(&user)).await;
    assert_eq!(made.status, 201, "{}", made.text);
    assert_eq!(made.body.get("emails"), None, "only the account has it");
    let id = made.body["id"].as_str().unwrap().to_string();
    // A new name is no word about the email.
    let named = json!({ "schemas": [USER_SCHEMA], "userName": "bob" });
    let named = send(scim.put(format!("{users}/{id}")).json(&named)).await;
    assert_eq!(named.status, 200, "{}", named.text);
    assert_eq!(world.login("bob@example.com", PASSWORD).await.status, 200);

    let removed = world.update(&id, json!({ "email": "" })).await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    let user = world.get(&format!("/users/{id}")).await.body;
    assert_eq!(user.get("email"), None, "{user}");
    assert_eq!(world.login("bob@example.com", PASSWORD).await.status, 401);
    assert!(world.passes(true, "bob", PASSWORD).await);
    world.done().await;
}
