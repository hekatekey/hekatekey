//! A sign-in that stopped at a page is finished only while what it proved
//! still holds. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use chrono::{Duration, Utc};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::password_reset::{
    generate_password_reset_token, hash_password_reset_token,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::webauthn::{CoseAlgorithm, NewWebAuthnCredential};
use hekatekey_server::testing;
use reqwest::Method;
use serde_json::{json, Value};
use testing::oidc::*;
use testing::realm::{world, World, REDIRECT};
use testing::scim::{bearer, mint, send, Resp};

const NEW: &str = "copper lantern quiet harbor";
const EMAIL: &str = "ann@example.com";

/// A member of the realm, whose clients ask for consent.
struct Ann {
    world: World,
    api: reqwest::Client,
    id: String,
}

async fn ann(label: &str) -> Option<Ann> {
    let world = world(label).await?;
    let user = json!({
        "username": "ann", "email": EMAIL, "enabled": true,
        "credentials": [{ "type": "password", "value": PASSWORD }]
    });
    let created = world.admin(Method::POST, "/users", user).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let id = created.header("location").unwrap();
    let id = id.rsplit('/').next().unwrap().to_string();
    let api = signed_in(&world).await;
    let asks = world.set_client(json!({ "consentRequired": true })).await;
    assert_eq!(asks.status, 204, "{}", asks.text);
    Some(Ann { world, api, id })
}

/// The account's session in another browser.
async fn signed_in(world: &World) -> reqwest::Client {
    let http = reqwest::Client::builder().cookie_store(true);
    let http = http.build().unwrap();
    let login = json!({ "email": EMAIL, "password": PASSWORD });
    let login = http.post(world.app.url("/auth/login")).json(&login);
    assert_eq!(send(login).await.status, 200);
    http
}

impl Ann {
    async fn post(&self, path: &str, body: Value) -> Resp {
        send(self.api.post(self.world.app.url(path)).json(&body)).await
    }

    async fn admin(&self, method: Method, path: &str, body: Value) {
        let path = format!("/users/{}{path}", self.id);
        let done = self.world.admin(method, &path, body).await;
        assert!(done.status < 300, "{path}: {}", done.text);
    }

    /// Signed in with `password`, at the consent page.
    async fn at_consent(&self, password: &str) -> (Browser, Page) {
        let browser = Browser::new(&self.world.app);
        let (login, _) = self.world.authorize(&browser, "openid").await;
        let page = browser.login(&login.page(), EMAIL, password).await.page();
        assert!(page.has("button#consent-approve"), "{}", page.body);
        (browser, page)
    }

    /// The account got another password; back to the first one.
    async fn first_password_again(&self) {
        let user = self.id.parse().unwrap();
        let hash = hekatekey_identity::credential::hash_password(PASSWORD).unwrap();
        let credentials = &self.world.app.state.storage().credentials;
        credentials
            .set_password_hash(user, &hash, 0, None)
            .await
            .unwrap();
    }

    /// A password reset link; its token.
    async fn link(&self) -> String {
        let token = generate_password_reset_token();
        let hash = hash_password_reset_token(&token);
        let resets = &self.world.app.state.storage().password_resets;
        let user = self.id.parse().unwrap();
        let made = resets.create_password_reset(user, EMAIL, &hash, Duration::hours(1), None);
        made.await.unwrap();
        token
    }

    async fn reset(&self, token: &str, password: &str) -> u16 {
        let url = self.world.app.url("/auth/password/reset");
        let body = json!({ "token": token, "newPassword": password });
        let reset = reqwest::Client::new().post(url).json(&body);
        send(reset).await.status
    }

    /// Set up an authenticator; its secret.
    async fn enroll(&self) -> String {
        self.enroll_with_backup().await.0
    }

    /// Set up an authenticator; its secret and first backup code.
    async fn enroll_with_backup(&self) -> (String, String) {
        let body = json!({ "password": PASSWORD });
        let enrolled = self.post("/auth/mfa/enroll", body).await;
        let secret = enrolled.body["secret"].as_str().unwrap().to_string();
        let code = generate_current_totp_code(&secret, Utc::now()).unwrap();
        let done = self
            .post("/auth/mfa/confirm", json!({ "code": code }))
            .await;
        assert_eq!(done.status, 200, "{}", done.text);
        let backup = done.body["backupCodes"][0].as_str().unwrap().to_string();
        (secret, backup)
    }
}

fn next_code(secret: &str) -> String {
    generate_current_totp_code(secret, Utc::now() + Duration::seconds(30)).unwrap()
}

/// What ends a sign-in that has not chosen an organization yet, too.
const EVERYWHERE: [&str; 6] = [
    "changed by the user",
    "signed out elsewhere by the user",
    "reset by an administrator",
    "reset by link",
    "password removed by an administrator",
    "disabled and enabled again",
];

/// What the realm ends for itself.
const IN_THE_REALM: [&str; 5] = [
    "signed out by an administrator",
    "suspended and let in again",
    "suspended by provisioning and let in again",
    "removed and added again",
    "every session of the realm ended",
];

impl Ann {
    /// `event`; the user does theirs from `own`.
    async fn happens(&self, event: &str, own: &reqwest::Client) {
        let world = &self.world;
        let post = async |path: &str, body: Value| {
            let done = send(own.post(world.app.url(path)).json(&body)).await;
            assert!(done.status < 300, "{event}: {}", done.text);
        };
        match event {
            "changed by the user" => {
                let body = json!({ "currentPassword": PASSWORD, "newPassword": NEW });
                post("/auth/password", body).await;
            }
            "signed out elsewhere by the user" => {
                post("/auth/sessions/revoke-others", json!({})).await;
            }
            "reset by an administrator" => {
                let body = json!({ "type": "password", "value": NEW, "temporary": false });
                self.admin(Method::PUT, "/reset-password", body).await;
            }
            "reset by link" => assert_eq!(self.reset(&self.link().await, NEW).await, 204),
            "password removed by an administrator" => {
                let path = format!("/users/{}/credentials", self.id);
                let list = world.admin(Method::GET, &path, Value::Null).await.body;
                let list = list.as_array().unwrap();
                let password = list.iter().find(|c| c["type"] == "password").unwrap();
                let path = format!("/credentials/{}", password["id"].as_str().unwrap());
                self.admin(Method::DELETE, &path, Value::Null).await;
            }
            "disabled and enabled again" => {
                for state in ["disable", "enable"] {
                    let url = world.app.url(&format!("/admin/users/{}/{state}", self.id));
                    let done = send(world.owner.api.post(url)).await;
                    assert!(done.status < 300, "{}", done.text);
                }
            }
            "signed out by an administrator" => {
                self.admin(Method::POST, "/logout", json!({})).await;
            }
            "suspended and let in again" => {
                for enabled in [false, true] {
                    let body = json!({ "enabled": enabled });
                    self.admin(Method::PUT, "", body).await;
                }
            }
            "suspended by provisioning and let in again" => {
                let (org, owner) = (&world.owner.org, &world.owner.api);
                let token = mint(&world.app, owner, org, json!({ "name": "idp" })).await;
                let scim = bearer(token["token"].as_str().unwrap());
                let url = format!("/scim/v2/{org}/Users/{}", self.id);
                for active in [false, true] {
                    let body = json!({
                        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                        "Operations": [{ "op": "replace", "path": "active", "value": active }],
                    });
                    let patch = scim.patch(world.app.url(&url)).json(&body);
                    let done = send(patch).await;
                    assert_eq!(done.status, 200, "{}", done.text);
                }
            }
            "removed and added again" => {
                let orgs = &world.app.state.storage().orgs;
                let (org, user) = (world.owner.org.parse().unwrap(), self.id.parse().unwrap());
                orgs.remove_member(org, user).await.unwrap();
                orgs.add_member(org, user, Role::Member, MemberStatus::Active)
                    .await
                    .unwrap();
            }
            "every session of the realm ended" => {
                let done = world.admin(Method::POST, "/logout-all", json!({})).await;
                assert!(done.status < 300, "{}", done.text);
            }
            _ => unreachable!("{event}"),
        }
    }

    /// A client of every organization, and another one for Ann to choose.
    async fn chooses(&self) -> Authorize {
        let globex = json!({ "name": "Globex" });
        let made = self.post("/organizations", globex).await;
        assert_eq!(made.status, 201, "{}", made.text);
        let (app, owner) = (&self.world.app, &self.world.owner);
        let (client, _) = register(app, owner, web_client(REDIRECT)).await;
        let everywhere = json!({ "allOrganizations": true });
        set_policy(app, owner, &client, everywhere).await;
        Authorize::new(&client, REDIRECT)
    }

    /// How many sign-ins that had ended somebody tried to finish.
    async fn refused(&self) -> i64 {
        let sql = "SELECT count(*) FROM hekatekey_audit_events \
                   WHERE event_type = 'login_failed' AND metadata ->> 'reason' = 'sign_in_ended'";
        self.world.number(sql).await
    }
}

/// At the consent page, where there is a session as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_waiting_for_consent_ends_with_what_it_proved() {
    consent_after("unfinished_consent", &EVERYWHERE).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_waiting_for_consent_ends_with_what_the_realm_does() {
    consent_after("unfinished_realm", &IN_THE_REALM).await;
}

async fn consent_after(label: &str, events: &[&str]) {
    let Some(ann) = ann(label).await else {
        return;
    };
    for event in events {
        let (browser, consent) = ann.at_consent(PASSWORD).await;
        let other = signed_in(&ann.world).await;
        let refused = ann.refused().await;
        ann.happens(event, &other).await;
        let answer = browser.approve(&consent).await;
        assert!(answer.param("code").is_none(), "{event}: a code");
        let page = answer.page();
        assert!(page.has("input[name=password]"), "{event}: {}", page.body);
        assert_eq!(ann.refused().await, refused + 1, "{event}");
        ann.first_password_again().await;
        // It goes on with a new sign-in.
        let again = browser.login(&page, EMAIL, PASSWORD).await.page();
        assert!(
            again.has("button#consent-approve"),
            "{event}: {}",
            again.body
        );
    }

    // Nothing happened: nothing is asked again.
    let (browser, consent) = ann.at_consent(PASSWORD).await;
    assert!(browser.approve(&consent).await.param("code").is_some());
    ann.world.done().await;
}

/// At the page of the second factor, before there is any session.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_waiting_for_its_second_factor_ends_with_what_it_proved() {
    let Some(ann) = ann("unfinished_mfa").await else {
        return;
    };
    let secret = ann.enroll().await;
    let browser = Browser::new(&ann.world.app);
    let (login, _) = ann.world.authorize(&browser, "openid").await;
    let mut login = login.page();
    // Neither spends the code.
    let code = next_code(&secret);
    for event in EVERYWHERE {
        let page = browser.login(&login, EMAIL, PASSWORD).await.page();
        assert!(page.has("input[name=code]"), "{event}: {}", page.body);
        ann.happens(event, &ann.api).await;
        let answer = browser.submit(&page, &[("code", &code)], None).await;
        login = answer.page();
        assert!(login.has("input[name=password]"), "{event}: {}", login.body);
        ann.first_password_again().await;
    }
    let page = browser.login(&login, EMAIL, PASSWORD).await.page();
    let done = browser.submit(&page, &[("code", &code)], None).await.page();
    assert!(done.has("button#consent-approve"), "{}", done.body);
    ann.world.done().await;
}

/// At the choice of an organization, before there is any session either.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_waiting_for_an_organization_ends_with_what_it_proved() {
    let Some(ann) = ann("unfinished_choice").await else {
        return;
    };
    let request = ann.chooses().await;
    let browser = Browser::new(&ann.world.app);
    let url = request.url(&ann.world.app.base);
    let mut login = browser.open(&url).await.page();
    let choose = Some(("organization_id", ann.world.owner.org.as_str()));
    // The password of an account of two organizations is its user's alone.
    let by_acme = [
        "reset by an administrator",
        "password removed by an administrator",
    ];
    let events = EVERYWHERE.iter().chain(&IN_THE_REALM);
    for event in events.filter(|event| !by_acme.contains(event)) {
        let own = signed_in(&ann.world).await;
        let choice = browser.login(&login, EMAIL, PASSWORD).await.page();
        assert!(
            choice.has("#organization-first"),
            "{event}: {}",
            choice.body
        );
        ann.happens(event, &own).await;
        login = browser.submit(&choice, &[], choose).await.page();
        assert!(login.has("input[name=password]"), "{event}: {}", login.body);
        ann.first_password_again().await;
    }
    let choice = browser.login(&login, EMAIL, PASSWORD).await.page();
    let done = browser.submit(&choice, &[], choose).await.page();
    assert!(done.has("button#consent-approve"), "{}", done.body);
    ann.world.done().await;
}

/// A session that no longer proves who its user is starts no other one, and
/// nothing is done that would need one.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_proves_no_more_leads_to_no_other() {
    let Some(ann) = ann("unfinished_by_session").await else {
        return;
    };
    let storage = ann.world.app.state.storage();
    let user = ann.id.parse().unwrap();
    let globex = json!({ "name": "Globex" });
    let made = ann.post("/organizations", globex.clone()).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let ended = storage.sessions.end_sign_ins(user, None).await;
    ended.unwrap();

    let organizations = "SELECT count(*) FROM hekatekey_organizations";
    let before = ann.world.number(organizations).await;
    let refused = ann.post("/organizations", globex).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert_eq!(refused.body["code"], "sign_in_again");
    assert_eq!(ann.world.number(organizations).await, before);
    // An invitation for somebody else says so: signing in again as the same
    // person would not help.
    let invite = json!({ "email": "bob@example.com", "role": "member" });
    let url = ann.world.app.url("/organizations/current/invitations");
    let invited = send(ann.world.owner.api.post(url).json(&invite)).await;
    let token = invited.body["token"].as_str().unwrap();
    let accept = format!("/invitations/{token}/accept");
    let refused = ann.post(&accept, json!({})).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert!(refused.body["code"].is_null(), "{}", refused.text);
    let acme = json!({ "organizationId": ann.world.owner.org });
    let refused = ann.post("/auth/switch-organization", acme.clone()).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert_eq!(refused.body["code"], "sign_in_again");
    // The session itself goes on, and signing in again is enough.
    let me = ann.world.app.url("/auth/me");
    assert_eq!(send(ann.api.get(me)).await.status, 200);
    let again = signed_in(&ann.world).await;
    let url = ann.world.app.url("/auth/switch-organization");
    assert_eq!(send(again.post(url).json(&acme)).await.status, 200);
    ann.world.done().await;
}

/// The page of `action`, or whatever is shown instead.
async fn action(world: &World, browser: &Browser, action: &str) -> Page {
    let request = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("kc_action", action);
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    browser.open(&url).await.page()
}

/// Once something ended the account's sign-ins, a session changes nothing of
/// how the account signs in: not on a page already open, not on another, and
/// not by finishing what was begun before.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_proves_no_more_changes_no_credential() {
    let Some(ann) = ann("unfinished_actions").await else {
        return;
    };
    let world = &ann.world;
    let delete = "/authentication/required-actions/delete_account";
    let enabled = world.admin(Method::PUT, delete, json!({ "enabled": true }));
    assert_eq!(enabled.await.status, 204);
    let storage = world.app.state.storage();
    let user = ann.id.parse().unwrap();
    let actions = [
        "UPDATE_PASSWORD",
        "CONFIGURE_TOTP",
        "UPDATE_PROFILE",
        "delete_account",
    ];
    let (browser, consent) = ann.at_consent(PASSWORD).await;
    browser.approve(&consent).await;
    let passkey = storage.webauthn.create_credential(NewWebAuthnCredential {
        account_id: user,
        credential_id: b"one".to_vec(),
        public_key_cose: Vec::new(),
        algorithm: CoseAlgorithm::Es256,
        sign_count: 0,
        transports: Vec::new(),
        label: "one".into(),
        passwordless: true,
        backup_eligible: false,
        backup_state: false,
    });
    let passkey = passkey.await.unwrap().id;
    let mut open = Vec::new();
    for name in actions {
        let page = action(world, &browser, name).await;
        let shown = page.attr("#kc-action", "data-action");
        assert_eq!(shown.as_deref(), Some(name), "{}", page.body);
        open.push(page);
    }
    let secret = open[1].text("#totp-secret").unwrap();
    let password = storage.credentials.get_password_hash(user).await.unwrap();

    let removed = storage.webauthn.delete_credential(user, passkey).await;
    assert!(removed.unwrap());

    let code = generate_current_totp_code(secret.trim(), Utc::now()).unwrap();
    let fields: [&[(&str, &str)]; 4] = [
        &[("password-new", NEW), ("password-confirm", NEW)],
        &[("totp", &code)],
        &[
            ("email", "eve@example.com"),
            ("firstName", "Eve"),
            ("lastName", "E"),
        ],
        &[],
    ];
    for ((name, page), fields) in actions.iter().zip(&open).zip(fields) {
        let answer = browser.submit(page, fields, None).await.page();
        assert!(
            answer.has("input[name=password]"),
            "{name}: {}",
            answer.body
        );
        let answer = action(world, &browser, name).await;
        assert!(
            answer.has("input[name=password]"),
            "{name}: {}",
            answer.body
        );
    }
    let confirm = json!({ "code": code });
    let refused = ann.post("/auth/mfa/confirm", confirm).await;
    assert_eq!(refused.status, 404, "{}", refused.text);
    assert!(!storage.mfa.is_totp_enabled(user).await.unwrap());
    let now = storage.credentials.get_password_hash(user).await.unwrap();
    assert_eq!(now, password);
    let account = storage.orgs.get_user(user).await.unwrap();
    assert_eq!(account.email.as_deref(), Some(EMAIL));

    // Signing in again leads to the action.
    let login = action(world, &browser, "UPDATE_PASSWORD").await;
    let page = browser.login(&login, EMAIL, PASSWORD).await.page();
    let shown = page.attr("#kc-action", "data-action");
    assert_eq!(shown.as_deref(), Some("UPDATE_PASSWORD"), "{}", page.body);
    let fields = [("password-new", NEW), ("password-confirm", NEW)];
    let done = browser.submit(&page, &fields, None).await;
    let status = done.param("kc_action_status");
    assert_eq!(status.as_deref(), Some("success"));
    ann.world.done().await;
}

/// A sign-in that ends while its organization is being created leaves none
/// behind, so that doing it again makes one and not two.
#[tokio::test(flavor = "multi_thread")]
async fn an_organization_nobody_could_enter_is_not_kept() {
    let Some(ann) = ann("unfinished_new_org").await else {
        return;
    };
    let globex = json!({ "name": "Globex" });
    let mut event = ann.world.pool.begin().await.unwrap();
    sqlx::query("UPDATE hekatekey_users SET sign_ins_since = clock_timestamp() WHERE user_id = $1")
        .bind(ann.id.parse::<uuid::Uuid>().unwrap())
        .execute(&mut *event)
        .await
        .unwrap();
    let creating = ann.post("/organizations", globex.clone());
    let ending = async {
        let blocked = "SELECT count(*) FROM pg_stat_activity \
                       WHERE datname = current_database() AND wait_event_type = 'Lock'";
        while ann.world.number(blocked).await == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        event.commit().await.unwrap();
    };
    let (refused, ()) = tokio::join!(creating, ending);
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert_eq!(refused.body["code"], "sign_in_again");
    let named = "SELECT count(*) FROM hekatekey_organizations WHERE name = 'Globex'";
    assert_eq!(ann.world.number(named).await, 0);
    let again = signed_in(&ann.world).await;
    let url = ann.world.app.url("/organizations");
    assert_eq!(send(again.post(url).json(&globex)).await.status, 201);
    assert_eq!(ann.world.number(named).await, 1);
    ann.world.done().await;
}

/// Who was removed from the organization they were signing in to does not end
/// up in another one of theirs.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_factor_counts_only_where_it_was_asked() {
    let Some(ann) = ann("unfinished_other_org").await else {
        return;
    };
    let globex = json!({ "name": "Globex" });
    let made = ann.post("/organizations", globex).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let secret = ann.enroll().await;
    let (acme, user) = (
        ann.world.owner.org.parse().unwrap(),
        ann.id.parse().unwrap(),
    );
    let body = json!({ "email": EMAIL, "password": PASSWORD, "organizationId": acme });
    let started = ann.post("/auth/login", body).await;
    assert_eq!(started.status, 202, "{}", started.text);
    let orgs = &ann.world.app.state.storage().orgs;
    orgs.remove_member(acme, user).await.unwrap();
    let verify = json!({
        "challengeToken": started.body["challengeToken"], "code": next_code(&secret),
    });
    let refused = ann.post("/auth/mfa/verify", verify).await;
    assert_eq!(refused.status, 401, "{}", refused.text);
    assert!(refused.header("set-cookie").is_none());
    ann.world.done().await;
}

/// Its `notBefore` is in the future: signing in again would not help, and
/// the page says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_that_accepts_no_sign_in_yet_says_so() {
    let Some(ann) = ann("unfinished_not_yet").await else {
        return;
    };
    let later = (Utc::now() + Duration::days(1)).timestamp();
    ann.world.set(json!({ "notBefore": later })).await;
    let browser = Browser::new(&ann.world.app);
    let (login, _) = ann.world.authorize(&browser, "openid").await;
    let page = browser.login(&login.page(), EMAIL, PASSWORD).await.page();
    assert!(
        page.body.contains("does not accept sign-ins yet"),
        "{}",
        page.body
    );
    let login = json!({ "email": EMAIL, "password": PASSWORD });
    let url = ann.world.app.url("/auth/login");
    let refused = send(reqwest::Client::new().post(url).json(&login)).await;
    assert!(matches!(refused.status, 401 | 403), "{}", refused.text);
    ann.world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sign_in_that_changes_the_password_goes_on() {
    let Some(ann) = ann("unfinished_own_change").await else {
        return;
    };
    let policy = json!({ "passwordPolicy": "forceExpiredPasswordChange(30)" });
    ann.world.set(policy).await;
    let old = format!(
        "UPDATE hekatekey_credentials SET updated_at = now() - interval '31 days' \
         WHERE user_id = '{}'",
        ann.id
    );
    for (everywhere, from, to) in [(true, PASSWORD, NEW), (false, NEW, PASSWORD)] {
        ann.world.sql(&old).await;
        let browser = Browser::new(&ann.world.app);
        let (login, _) = ann.world.authorize(&browser, "openid").await;
        let page = browser.login(&login.page(), EMAIL, from).await.page();
        assert!(page.has("#password-expired"), "{}", page.body);
        let mut fields = vec![("password-new", to), ("password-confirm", to)];
        if everywhere {
            fields.push(("logout-sessions", "on"));
        }
        // Consent is asked the first time only.
        let mut answer = browser.submit(&page, &fields, None).await;
        if let Landing::Page(page) = &answer {
            assert!(page.has("button#consent-approve"), "{}", page.body);
            answer = browser.approve(page).await;
        }
        assert!(answer.param("code").is_some());
    }
    ann.world.done().await;
}

/// Setting up an authenticator on the page ends the sign-ins that proved a
/// password alone; the one it was done in goes on, with a session or as the
/// first thing after the password.
#[tokio::test(flavor = "multi_thread")]
async fn the_sign_in_that_adds_a_second_factor_goes_on() {
    let Some(ann) = ann("unfinished_own_factor").await else {
        return;
    };
    let app = &ann.world.app;
    let request = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("kc_action", "CONFIGURE_TOTP");
    let url = request.url(&app.url("/realms/acme"));
    let url = url.replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    for has_session in [true, false] {
        let user = ann.id.parse().unwrap();
        let mfa = &app.state.storage().mfa;
        mfa.disable_totp(user).await.unwrap();
        let (other, waiting) = ann.at_consent(PASSWORD).await;
        let browser = if has_session {
            ann.at_consent(PASSWORD).await.0
        } else {
            Browser::new(app)
        };
        let mut page = browser.open(&url).await.page();
        if !has_session {
            page = browser.login(&page, EMAIL, PASSWORD).await.page();
        }
        let secret = page.text("#totp-secret").expect("a secret");
        let code = generate_current_totp_code(secret.trim(), Utc::now()).unwrap();
        let mut answer = browser.submit(&page, &[("totp", &code)], None).await;

        let login = other.approve(&waiting).await.page();
        assert!(login.has("input[name=password]"), "{}", login.body);

        if let Landing::Page(page) = &answer {
            assert!(page.has("button#consent-approve"), "{}", page.body);
            answer = browser.approve(page).await;
        }
        let status = answer.param("kc_action_status");
        assert_eq!(status.as_deref(), Some("success"));
        assert!(answer.param("code").is_some());
        // Consent is asked again the next time round.
        let withdraw = "DELETE FROM hekatekey_consents";
        ann.world.sql(withdraw).await;
    }
    ann.world.done().await;
}

/// Who is invited chooses a password, adds a second factor and is in, with the
/// one sign-in that accepting was.
#[tokio::test(flavor = "multi_thread")]
async fn an_invited_person_sets_a_password_and_a_factor_and_is_in() {
    let Some(world) = world("unfinished_invited").await else {
        return;
    };
    let app = &world.app;
    let invite = json!({ "email": "eve@example.com", "role": "member" });
    let invited = world
        .owner
        .api
        .post(app.url("/organizations/current/invitations"));
    let invited = send(invited.json(&invite)).await;
    assert_eq!(invited.status, 201, "{}", invited.text);
    let token = invited.body["token"].as_str().unwrap();
    let eve = reqwest::Client::builder().cookie_store(true);
    let eve = eve.build().unwrap();
    let post = async |path: &str, body: Value| {
        let done = send(eve.post(app.url(path)).json(&body)).await;
        assert_eq!(done.status, 200, "{path}: {}", done.text);
        done.body
    };
    let accept = json!({ "password": PASSWORD, "displayName": "Eve" });
    post(&format!("/invitations/{token}/accept"), accept).await;
    let enrolled = post("/auth/mfa/enroll", json!({ "password": PASSWORD })).await;
    let secret = enrolled["secret"].as_str().unwrap();
    let code = generate_current_totp_code(secret, Utc::now()).unwrap();
    post("/auth/mfa/confirm", json!({ "code": code })).await;
    let me = send(eve.get(app.url("/auth/me"))).await;
    assert_eq!(me.status, 200, "{}", me.text);
    assert_eq!(me.body["organization"]["name"], "Acme");
    assert_eq!(me.body["organization"]["role"], "member");
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_waiting_for_its_second_factor_ends_too() {
    let Some(ann) = ann("unfinished_second_factor").await else {
        return;
    };
    let secret = ann.enroll().await;
    let browser = Browser::new(&ann.world.app);
    let (login, _) = ann.world.authorize(&browser, "openid").await;
    let page = browser.login(&login.page(), EMAIL, PASSWORD).await.page();
    assert!(page.has("input[name=code]"), "{}", page.body);
    let body = json!({ "email": EMAIL, "password": PASSWORD });
    let started = ann.post("/auth/login", body).await;
    assert_eq!(started.status, 202, "{}", started.text);

    let reset = json!({ "type": "password", "value": NEW, "temporary": false });
    ann.admin(Method::PUT, "/reset-password", reset).await;
    let code = next_code(&secret);
    let verify = json!({ "challengeToken": started.body["challengeToken"], "code": code });
    let verified = ann.post("/auth/mfa/verify", verify).await;
    assert_eq!(verified.status, 401, "{}", verified.text);
    let answer = browser.submit(&page, &[("code", &code)], None).await.page();
    assert!(answer.has("input[name=password]"), "{}", answer.body);

    // The right password and the same code: neither spent it.
    let answer = browser.login(&answer, EMAIL, NEW).await.page();
    let answer = browser
        .submit(&answer, &[("code", &code)], None)
        .await
        .page();
    assert!(answer.has("button#consent-approve"), "{}", answer.body);

    ann.world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reset_link_is_for_the_password_it_was_asked_for() {
    let Some(ann) = ann("unfinished_reset_link").await else {
        return;
    };
    let link = ann.link().await;
    let body = json!({ "currentPassword": PASSWORD, "newPassword": NEW });
    let changed = ann.post("/auth/password", body).await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let other = "velvet orchard distant tide";
    assert_eq!(ann.reset(&link, other).await, 400);
    assert_eq!(ann.reset(&ann.link().await, other).await, 204);

    // Nor does it outlast being signed out everywhere, or open an account
    // that is disabled.
    let storage = ann.world.app.state.storage();
    let user = ann.id.parse().unwrap();
    let link = ann.link().await;
    let signed_out = storage.sessions.revoke_all_sessions_for_user(user).await;
    signed_out.unwrap();
    assert_eq!(ann.reset(&link, NEW).await, 400);
    storage.admin.set_user_disabled(user, true).await.unwrap();
    assert_eq!(ann.reset(&ann.link().await, NEW).await, 400);
    ann.world.done().await;
}

/// Whoever changes it. Of an import and of a directory, their own tests say it.
#[tokio::test(flavor = "multi_thread")]
async fn a_reset_link_is_for_the_address_it_was_mailed_to() {
    let Some(ann) = ann("unfinished_reset_address").await else {
        return;
    };
    let world = &ann.world;
    let browser = Browser::new(&world.app);
    let (login, request) = world.authorize(&browser, "openid").await;
    let consent = browser.login(&login.page(), EMAIL, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    let tokens = world.redeem(&landing, &request).await;
    let own = bearer(tokens["access_token"].as_str().unwrap());
    let org = &world.owner.org;
    let idp = mint(&world.app, &world.owner.api, org, json!({ "name": "idp" })).await;
    let scim = bearer(idp["token"].as_str().unwrap());
    for by in ["the user", "an administrator", "provisioning"] {
        let link = ann.link().await;
        for email in ["ann@other.example", EMAIL] {
            let done = match by {
                "the user" => {
                    let profile = json!({ "email": email, "firstName": "A", "lastName": "B" });
                    let account = own.post(world.app.url("/realms/acme/account"));
                    send(account.json(&profile)).await
                }
                "an administrator" => {
                    let path = format!("/users/{}", ann.id);
                    let body = json!({ "email": email });
                    world.admin(Method::PUT, &path, body).await
                }
                _ => {
                    let url = world.app.url(&format!("/scim/v2/{org}/Users/{}", ann.id));
                    let body = json!({
                        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                        "Operations": [{
                            "op": "replace", "path": "emails",
                            "value": [{ "value": email, "primary": true }],
                        }],
                    });
                    send(scim.patch(url).json(&body)).await
                }
            };
            assert!(done.status < 300, "{by}: {}", done.text);
        }
        // Also when the address is the first one again.
        assert_eq!(ann.reset(&link, NEW).await, 400, "{by}");
    }
    assert_eq!(ann.reset(&ann.link().await, NEW).await, 204);
    ann.world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_older_than_the_realm_accepts_is_not_finished() {
    let Some(ann) = ann("unfinished_not_before").await else {
        return;
    };
    let (browser, consent) = ann.at_consent(PASSWORD).await;
    // The session is of now, the sign-in behind it of before.
    ann.world
        .sql(
            "UPDATE hekatekey_interactions SET state = jsonb_set(state, \
             '{authenticated,evidence,began_at}', '\"2026-01-01T00:00:00Z\"')",
        )
        .await;
    ann.world
        .sql("UPDATE hekatekey_organizations SET tokens_not_before = '2026-01-02'")
        .await;
    let answer = browser.approve(&consent).await;
    assert!(answer.param("code").is_none());
    ann.world.done().await;
}

/// What one organization does to a shared account stays there.
#[tokio::test(flavor = "multi_thread")]
async fn another_organization_does_not_end_it() {
    let Some(ann) = ann("unfinished_shared").await else {
        return;
    };
    let made = ann
        .post("/organizations", json!({ "name": "Globex" }))
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let globex: uuid::Uuid =
        sqlx::query_scalar("SELECT org_id FROM hekatekey_organizations WHERE name = 'Globex'")
            .fetch_one(&ann.world.pool)
            .await
            .unwrap();
    let (browser, consent) = ann.at_consent(PASSWORD).await;
    let admin = &ann.world.app.state.storage().admin;
    let user = ann.id.parse().unwrap();
    admin
        .revoke_sessions_for_user_in_org(globex, user)
        .await
        .unwrap();
    admin.revoke_all_sessions_for_org(globex).await.unwrap();
    assert!(browser.approve(&consent).await.param("code").is_some());
    ann.world.done().await;
}

/// At the choice of an organization, where no session exists yet.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_factor_removed_ends_the_sign_in_that_used_it() {
    let Some(ann) = ann("unfinished_factor_removed").await else {
        return;
    };
    let app = &ann.world.app;
    let made = ann
        .post("/organizations", json!({ "name": "Globex" }))
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let (client, _) = register(app, &ann.world.owner, web_client(REDIRECT)).await;
    let everywhere = json!({ "allOrganizations": true });
    set_policy(app, &ann.world.owner, &client, everywhere).await;
    let (secret, backup) = ann.enroll_with_backup().await;

    let browser = Browser::new(app);
    let request = Authorize::new(&client, REDIRECT);
    let login = browser.open(&request.url(&app.base)).await.page();
    let page = browser.login(&login, EMAIL, PASSWORD).await.page();
    let code = next_code(&secret);
    let choice = browser.submit(&page, &[("code", &code)], None).await.page();
    let org = choice.attr("#organization-first", "value").unwrap();

    let body = json!({ "code": backup });
    let removed = ann.post("/auth/mfa/disable", body).await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    let choose = Some(("organization_id", org.as_str()));
    let answer = browser.submit(&choice, &[], choose).await.page();
    assert!(answer.has("input[name=password]"), "{}", answer.body);
    let choice = browser.login(&answer, EMAIL, PASSWORD).await.page();
    let answer = browser.submit(&choice, &[], choose).await.page();
    assert!(answer.has("button#consent-approve"), "{}", answer.body);
    ann.world.done().await;
}

/// Through the Account API, a session whose sign-in ended cannot change the
/// account's email even when the realm keeps username and email separate,
/// while profile fields that leave the email unchanged still work.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_proves_no_more_changes_no_account_email() {
    let Some(ann) = ann("unfinished_account_email").await else {
        return;
    };
    let world = &ann.world;
    let storage = world.app.state.storage();
    let user: uuid::Uuid = ann.id.parse().unwrap();

    let token_for = async || {
        let browser = Browser::new(&world.app);
        let (login, request) = world.authorize(&browser, "openid").await;
        let mut landing = browser.login(&login.page(), EMAIL, PASSWORD).await;
        if let Landing::Page(page) = &landing {
            assert!(page.has("button#consent-approve"), "{}", page.body);
            landing = browser.approve(page).await;
        }
        let tokens = world.redeem(&landing, &request).await;
        bearer(tokens["access_token"].as_str().unwrap())
    };
    let own = token_for().await;
    storage.sessions.end_sign_ins(user, None).await.unwrap();

    let url = world.app.url("/realms/acme/account");
    let changed = json!({
        "email": "eve@example.com", "firstName": "Ann", "lastName": "Example",
    });
    let refused = send(own.post(&url).json(&changed)).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    assert_eq!(refused.body["code"], "sign_in_again");
    let account = storage.orgs.get_user(user).await.unwrap();
    assert_eq!(account.email.as_deref(), Some(EMAIL));

    // Keeping the email (regardless of case) still updates the name.
    let same = json!({
        "email": EMAIL.to_ascii_uppercase(), "firstName": "Ann", "lastName": "Example",
    });
    let updated = send(own.post(&url).json(&same)).await;
    assert_eq!(updated.status, 204, "{}", updated.text);
    let profile = send(own.get(&url).header("accept", "application/json")).await;
    assert_eq!(profile.status, 200, "{}", profile.text);
    assert_eq!(profile.body["firstName"], "Ann");
    assert_eq!(profile.body["lastName"], "Example");
    assert_eq!(profile.body["email"], EMAIL);

    // Signing in again allows changing the email.
    let fresh = token_for().await;
    let allowed = send(fresh.post(&url).json(&changed)).await;
    assert_eq!(allowed.status, 204, "{}", allowed.text);
    let account = storage.orgs.get_user(user).await.unwrap();
    assert_eq!(account.email.as_deref(), Some("eve@example.com"));
    ann.world.done().await;
}
