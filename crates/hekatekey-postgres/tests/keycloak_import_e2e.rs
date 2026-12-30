//! Importing a real Keycloak export into real Postgres.
//!
//! `fixtures/keycloak/acme-realm.json` was written by Keycloak 26.8.4's
//! `kc.sh export --realm acme --users realm_file` (only the realm's own
//! signing keys were replaced by placeholders). Its users' passwords were
//! hashed by Keycloak itself: alice and dave with Argon2 (the default),
//! bob with `pbkdf2-sha256` (27,500 iterations), carol with
//! `pbkdf2-sha512` (210,000). Dave has a TOTP credential; erin is
//! disabled; frank has no email. See docs/migrating-from-keycloak.md for
//! how the fixture is produced. Skipped when `HEKATEKEY_TEST_DATABASE_URL`
//! is not set.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use hekatekey_identity::credential::{
    hash_password, password_needs_rehash, Authenticator, CredentialStore, PasswordAuthenticator,
};
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, Finding, ImportOptions, ImportPlan, Severity,
};
use hekatekey_identity::keycloak_import::{ImportRun, TotpSeeds};
use hekatekey_identity::oauth_client::{RegistrationPolicy, GRANT_PASSWORD};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::password_reset::PasswordResetStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::store::{AccountEmail, UserWrite};
use hekatekey_identity::session::{SessionLimits, SessionStore};
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use hekatekey_postgres::keycloak_import::import;
use hekatekey_postgres::keycloak_store::{hekatekey_client_id, role_claims};
use hekatekey_postgres::{
    PgCredentialStore, PgOrganizationStore, PgPasswordResetStore, PgSessionStore,
};
use hekatekey_storage_contract::started;
use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

const FIXTURE: &[u8] = include_bytes!("fixtures/keycloak/acme-realm.json");

const PASSWORDS: [(&str, &str); 4] = [
    ("alice@acme.example.test", "Alice-Argon2-Passw0rd!"),
    ("bob@acme.example.test", "Bob-Pbkdf2-256-Passw0rd!"),
    ("carol@acme.example.test", "Carol-Pbkdf2-512-Passw0rd!"),
    ("dave@acme.example.test", "Dave-Totp-Passw0rd!"),
];

/// What an administrator may register, which the import runs under.
fn administrator_policy() -> RegistrationPolicy {
    let mut policy = RegistrationPolicy::default();
    policy.grant_types.push(GRANT_PASSWORD.to_string());
    // The server lists ML-DSA first. The crate default still lists RS256,
    // and a client with no algorithm is given that first name.
    policy.id_token_algs = vec!["ML-DSA-65".to_string(), "ML-DSA-87".to_string()];
    policy
}

struct TestDb {
    admin: PgConnectOptions,
    name: String,
}

impl TestDb {
    async fn cleanup(self) {
        if let Ok(mut conn) = self.admin.connect().await {
            let _ = sqlx::query(&format!(
                "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
                self.name
            ))
            .execute(&mut conn)
            .await;
        }
    }
}

async fn isolated_pool(label: &str) -> Option<(sqlx::PgPool, TestDb)> {
    let base = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
    let opts = PgConnectOptions::from_str(&base).expect("valid HEKATEKEY_TEST_DATABASE_URL");
    let admin = opts.clone().database("postgres");
    let name = format!("kc2_{label}_{}", Uuid::new_v4().simple());
    let mut conn = admin.clone().connect().await.expect("admin connection");
    sqlx::query(&format!("CREATE DATABASE \"{name}\""))
        .execute(&mut conn)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(5),
        opts.database(&name),
    )
    .await
    .expect("connect + migrate");
    Some((pool, TestDb { admin, name }))
}

fn plan(options: ImportOptions) -> ImportPlan {
    let export = parse_realm_export(FIXTURE).expect("the fixture parses");
    plan_import(&export, &options, &mut || "generated-secret".to_string())
}

fn options() -> ImportOptions {
    let mut role_map = BTreeMap::new();
    role_map.insert("app-admin".to_string(), Role::Admin);
    ImportOptions {
        drop_wildcard_redirects: true,
        role_map,
        slug: None,
    }
}

async fn stored_hash(pool: &sqlx::PgPool, email: &str) -> String {
    sqlx::query_scalar(
        "SELECT c.password_hash FROM hekatekey_credentials c JOIN hekatekey_users u USING (user_id) \
         WHERE lower(u.email) = lower($1)",
    )
    .bind(email)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn count(pool: &sqlx::PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[tokio::test]
async fn the_fixture_with_a_wildcard_redirect_is_refused_by_default() {
    let plan = plan(ImportOptions::default());
    assert!(plan.is_blocked());
    assert!(plan.findings.iter().any(|f| f.severity == Severity::Error
        && f.subject == "client:spa"
        && f.message.contains("http://localhost:3000/*")));
    let Some((pool, db)) = isolated_pool("blocked").await else {
        return;
    };
    let err = import(
        &pool,
        &plan,
        &administrator_policy(),
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await;
    assert!(err.is_err());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM hekatekey_organizations").await,
        0
    );
    db.cleanup().await;
}

#[tokio::test]
async fn keycloak_users_sign_in_with_their_original_passwords_and_are_rehashed() {
    let Some((pool, db)) = isolated_pool("signin").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let plan = plan(options());
    assert!(!plan.is_blocked(), "{:#?}", plan.findings);
    let summary = import(
        &pool,
        &plan,
        &administrator_policy(),
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .expect("import");
    assert!(summary.organization_created);
    assert_eq!(summary.clients_created, 2);
    assert_eq!(
        summary.users_created, 6,
        "alice, bob, carol, dave, erin, and frank without an email"
    );
    assert_eq!(summary.passwords_imported, 4);
    assert_eq!(summary.totp_imported, 1);
    assert_eq!(summary.service_accounts, 1, "webapp");
    let (id, username): (uuid::Uuid, String) =
        sqlx::query_as("SELECT user_id, username FROM hekatekey_keycloak_service_accounts")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(id.to_string(), "78838b69-e5d4-4735-9528-070f357715ad");
    assert_eq!(username, "service-account-webapp");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hekatekey_users WHERE user_id = \
             (SELECT user_id FROM hekatekey_keycloak_service_accounts)"
        )
        .await,
        0,
        "not an account that can sign in"
    );

    // The hashes are Keycloak's, as PHC strings.
    assert!(stored_hash(&pool, "alice@acme.example.test")
        .await
        .starts_with("$argon2id$v=19$m=7168,t=5,p=1$"));
    assert!(stored_hash(&pool, "bob@acme.example.test")
        .await
        .starts_with("$pbkdf2-sha256$i=27500$"));
    assert!(stored_hash(&pool, "carol@acme.example.test")
        .await
        .starts_with("$pbkdf2-sha512$i=210000$"));

    let orgs = Arc::new(PgOrganizationStore::new(pool.clone()));
    let credentials = Arc::new(PgCredentialStore::new(pool.clone()));
    let auth = PasswordAuthenticator::new(orgs.clone(), credentials.clone());
    for (email, password) in PASSWORDS {
        assert!(
            auth.authenticate(email, "not the password").await.is_err(),
            "{email}"
        );
        assert!(
            password_needs_rehash(&stored_hash(&pool, email).await),
            "{email}: still Keycloak's hash after a failed attempt"
        );
        let user = auth
            .authenticate(email, password)
            .await
            .unwrap_or_else(|_| panic!("{email} signs in with the password Keycloak hashed"));
        assert_eq!(user.email.as_deref(), Some(email));
        let rehashed = stored_hash(&pool, email).await;
        assert!(rehashed.starts_with("$argon2id$"), "{email}: {rehashed}");
        assert!(!password_needs_rehash(&rehashed), "{email}");
        // And again, against the new hash.
        assert!(auth.authenticate(email, password).await.is_ok(), "{email}");
    }
    // Unknown accounts still take the dummy-hash path and fail.
    assert!(auth
        .authenticate("nobody@acme.example.test", "x")
        .await
        .is_err());

    // Organization, membership, roles, groups, profile.
    let org_id = summary.org_id;
    let slug: String =
        sqlx::query_scalar("SELECT slug FROM hekatekey_organizations WHERE org_id = $1")
            .bind(org_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(slug, "acme");
    let alice = orgs
        .get_user_by_email("alice@acme.example.test")
        .await
        .unwrap();
    assert_eq!(alice.display_name.as_deref(), Some("Alice Anders"));
    let role: String = sqlx::query_scalar(
        "SELECT role FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2",
    )
    .bind(org_id)
    .bind(alice.user_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(role, "admin", "app-admin was mapped to admin");
    let bob_role: String = sqlx::query_scalar(
        "SELECT m.role FROM hekatekey_memberships m JOIN hekatekey_users u USING (user_id) \
         WHERE m.org_id = $1 AND u.email = 'bob@acme.example.test'",
    )
    .bind(org_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bob_role, "member");
    // Role mappings land in the Keycloak role model the Admin API uses.
    let claims = role_claims(&pool, org_id, alice.user_id).await.unwrap();
    assert!(claims.realm.contains(&"app-admin".to_string()));
    assert!(
        claims.realm.contains(&"app-user".to_string()),
        "app-user directly and through /engineering"
    );
    assert!(!claims.realm.iter().any(|r| r.starts_with("default-roles-")));
    assert_eq!(claims.clients["webapp"], ["editor"]);
    let bob = orgs
        .get_user_by_email("bob@acme.example.test")
        .await
        .unwrap();
    let bob_claims = role_claims(&pool, org_id, bob.user_id).await.unwrap();
    assert_eq!(bob_claims.realm, ["app-user"]);
    // Keycloak 26's user profile dropped the unmanaged user attributes the
    // fixture's setup sent; group attributes survive the export.
    let group_attributes: serde_json::Value = sqlx::query_scalar(
        "SELECT a.attributes FROM hekatekey_keycloak_group_attributes a \
         JOIN hekatekey_groups g USING (group_id) \
         WHERE g.org_id = $1 AND g.name = 'engineering' AND g.parent_group_id IS NULL",
    )
    .bind(org_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(group_attributes["cost-center"][0], "42");
    let backend_members = count(
        &pool,
        "SELECT count(*) FROM hekatekey_group_members gm JOIN hekatekey_groups g USING (group_id) \
         JOIN hekatekey_groups p ON p.group_id = g.parent_group_id \
         WHERE g.name = 'backend' AND p.name = 'engineering'",
    )
    .await;
    assert_eq!(backend_members, 1, "bob is in /engineering/backend");
    let erin_disabled = count(
        &pool,
        "SELECT count(*) FROM hekatekey_users u JOIN hekatekey_memberships m USING (user_id) \
         WHERE u.email = 'erin@acme.example.test' AND m.suspended_at IS NOT NULL",
    )
    .await;
    assert_eq!(erin_disabled, 1);
    let totp_confirmed = count(
        &pool,
        "SELECT count(*) FROM hekatekey_mfa m JOIN hekatekey_users u USING (user_id) \
         WHERE u.email = 'dave@acme.example.test' AND m.confirmed_at IS NOT NULL",
    )
    .await;
    assert_eq!(totp_confirmed, 1);

    // Clients: Keycloak ids resolve to Hekatekey ones; the secret is Keycloak's.
    let webapp = hekatekey_client_id(&pool, org_id, "webapp")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        webapp,
        hekatekey_identity::keycloak_import::hekatekey_client_id("acme", "webapp")
    );
    let secret_hash: String = sqlx::query_scalar(
        "SELECT secret_hash FROM hekatekey_oauth_client_secrets WHERE client_id = $1",
    )
    .bind(&webapp)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(hekatekey_identity::client::verify_client_secret_hash(
        "webapp-test-secret-not-real",
        &secret_hash
    ));
    let metadata: serde_json::Value =
        sqlx::query_scalar("SELECT metadata FROM hekatekey_oauth_clients WHERE client_id = $1")
            .bind(&webapp)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        metadata["redirect_uris"][0],
        "https://app.example.test/callback"
    );
    assert_eq!(
        metadata["backchannel_logout_uri"],
        "https://app.example.test/backchannel-logout"
    );
    assert_eq!(
        metadata["frontchannel_logout_uri"],
        "https://app.example.test/frontchannel-logout"
    );
    assert_eq!(
        metadata["post_logout_redirect_uris"][0],
        "https://app.example.test/bye"
    );
    assert_eq!(
        metadata["id_token_signed_response_alg"], "ML-DSA-65",
        "a classical defaultSignatureAlgorithm is not imported"
    );
    let grants: Vec<String> = serde_json::from_value(metadata["grant_types"].clone()).unwrap();
    assert!(grants.contains(&"client_credentials".to_string()));
    let spa = hekatekey_client_id(&pool, org_id, "spa")
        .await
        .unwrap()
        .unwrap();
    let spa_metadata: serde_json::Value =
        sqlx::query_scalar("SELECT metadata FROM hekatekey_oauth_clients WHERE client_id = $1")
            .bind(&spa)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        spa_metadata["redirect_uris"],
        serde_json::json!(["https://spa.example.test/callback"])
    );
    assert_eq!(spa_metadata["token_endpoint_auth_method"], "none");
    let settings: serde_json::Value =
        sqlx::query_scalar("SELECT document FROM hekatekey_settings WHERE org_id = $1")
            .bind(org_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(settings["accessTokenTtlSeconds"], 600);
    assert_eq!(settings["sessions"]["maxSeconds"], 36_000);
    assert!(settings["signingAlgorithm"].is_null());
    assert_eq!(settings["loginWithEmailAllowed"], true);
    assert_eq!(settings["registrationEmailAsUsername"], false);

    // Every user by the name Keycloak had for them, in the one place SCIM,
    // tokens and sign-in read it from.
    let scim = hekatekey_postgres::storage(pool.clone()).scim;
    let named = scim.member_named(org_id, "alice", true).await.unwrap();
    assert_eq!(named, Some(alice.user_id));
    assert_eq!(
        scim.user_name(org_id, alice.user_id).await.unwrap(),
        Some("alice".to_string())
    );
    let frank = scim.member_named(org_id, "frank", true).await.unwrap();
    let frank = orgs.get_user(frank.expect("frank")).await.unwrap();
    assert_eq!(frank.email, None, "frank has no email in Keycloak either");

    db.cleanup().await;
}

#[tokio::test]
async fn required_actions_come_with_the_realm_and_its_new_users() {
    let Some((pool, db)) = isolated_pool("required_actions").await else {
        return;
    };
    let mut export: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    for action in export["requiredActions"].as_array_mut().unwrap() {
        match action["alias"].as_str().unwrap() {
            "UPDATE_PROFILE" => action["defaultAction"] = true.into(),
            "VERIFY_EMAIL" => action["enabled"] = false.into(),
            _ => {}
        }
    }
    let asked = ["UPDATE_PASSWORD", "VERIFY_EMAIL", "of-a-plugin"];
    for user in export["users"].as_array_mut().unwrap() {
        if user["username"] == "alice" {
            user["requiredActions"] = serde_json::json!(asked);
        }
    }
    let export = parse_realm_export(export.to_string().as_bytes()).unwrap();
    let plan = plan_import(&export, &options(), &mut || "generated-secret".to_string());
    let told = told(&plan.findings, "user:alice");
    assert!(told.contains("of-a-plugin") && told.contains("VERIFY_EMAIL"));
    let run = ImportRun::new(TotpSeeds::AsTheyCame);
    import(&pool, &plan, &administrator_policy(), &run)
        .await
        .unwrap();
    let of_alice = async || -> Vec<String> {
        sqlx::query_scalar(
            "SELECT action FROM hekatekey_member_required_actions a \
             JOIN hekatekey_users u USING (user_id) \
             WHERE u.email ILIKE 'alice%' ORDER BY action",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    // Theirs, and no default action: the realm had them before.
    assert_eq!(of_alice().await, ["UPDATE_PASSWORD", "VERIFY_EMAIL"]);
    let realm = "SELECT count(*) FROM hekatekey_realm_required_actions \
                 WHERE (action = 'UPDATE_PROFILE' AND default_action) \
                    OR (action = 'VERIFY_EMAIL' AND NOT enabled)";
    assert_eq!(count(&pool, realm).await, 2);
    // What a member did since is not asked again.
    let done = "DELETE FROM hekatekey_member_required_actions";
    sqlx::query(done).execute(&pool).await.unwrap();
    import(&pool, &plan, &administrator_policy(), &run)
        .await
        .unwrap();
    assert_eq!(of_alice().await, Vec::<String>::new());
    db.cleanup().await;
}

#[tokio::test]
async fn re_import_is_idempotent_and_keeps_changed_passwords() {
    let Some((pool, db)) = isolated_pool("rerun").await else {
        return;
    };
    let plan = plan(options());
    let policy = administrator_policy();
    let first = import(
        &pool,
        &plan,
        &policy,
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .unwrap();

    // Bob signs in (rehash); carol changes her password in Hekatekey.
    let orgs = Arc::new(PgOrganizationStore::new(pool.clone()));
    let credentials = Arc::new(PgCredentialStore::new(pool.clone()));
    let auth = PasswordAuthenticator::new(orgs.clone(), credentials.clone());
    auth.authenticate("bob@acme.example.test", "Bob-Pbkdf2-256-Passw0rd!")
        .await
        .unwrap();
    let carol = orgs
        .get_user_by_email("carol@acme.example.test")
        .await
        .unwrap();
    credentials
        .set_password_hash(
            carol.user_id,
            &hash_password("carol's new password").unwrap(),
            0,
            None,
        )
        .await
        .unwrap();

    let tables = [
        "hekatekey_organizations",
        "hekatekey_users",
        "hekatekey_memberships",
        "hekatekey_groups",
        "hekatekey_group_members",
        "hekatekey_oauth_clients",
        "hekatekey_keycloak_roles",
        "hekatekey_mfa",
        "hekatekey_keycloak_service_accounts",
        "hekatekey_keycloak_service_account_roles",
    ];
    let mut before = Vec::new();
    for t in tables {
        before.push(count(&pool, &format!("SELECT count(*) FROM {t}")).await);
    }
    // An operator disables alice, whom the export has enabled.
    let disable = "UPDATE hekatekey_users SET disabled_at = now() \
                   WHERE email = 'alice@acme.example.test'";
    sqlx::query(disable).execute(&pool).await.unwrap();
    let second = import(
        &pool,
        &plan,
        &policy,
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .unwrap();
    let disabled = "SELECT count(*) FROM hekatekey_users WHERE disabled_at IS NOT NULL";
    assert_eq!(count(&pool, disabled).await, 1, "still disabled");
    let mut after = Vec::new();
    for t in tables {
        after.push(count(&pool, &format!("SELECT count(*) FROM {t}")).await);
    }
    assert_eq!(before, after, "nothing duplicated");
    assert_eq!(second.org_id, first.org_id);
    assert!(!second.organization_created);
    assert_eq!((second.clients_created, second.clients_updated), (0, 2));
    assert_eq!((second.users_created, second.users_updated), (0, 6));
    // alice and dave unchanged -> refreshed; bob (rehashed) and carol (changed) kept.
    assert_eq!((second.passwords_imported, second.passwords_kept), (2, 2));
    assert!(auth
        .authenticate("bob@acme.example.test", "Bob-Pbkdf2-256-Passw0rd!")
        .await
        .is_ok());
    assert!(auth
        .authenticate("carol@acme.example.test", "carol's new password")
        .await
        .is_ok());
    assert!(
        auth.authenticate("carol@acme.example.test", "Carol-Pbkdf2-512-Passw0rd!")
            .await
            .is_err(),
        "the re-import did not bring the old password back"
    );
    db.cleanup().await;
}

/// An import writes its organization first and its users one by one, and
/// commits at the end: meanwhile its members sign in.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_waits_for_an_import_to_sign_in() {
    let Some((pool, db)) = isolated_pool("held").await else {
        return;
    };
    let mut plan = plan(options());
    let policy = administrator_policy();
    let first = import(
        &pool,
        &plan,
        &policy,
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await;
    let org_id = first.unwrap().org_id;
    plan.display_name = "Renamed".into();

    // The import stops at its last user.
    let mut gate = pool.begin().await.unwrap();
    let last = plan.users.iter().rev().find_map(|user| user.email.clone());
    let last = last.unwrap();
    sqlx::query("SELECT 1 FROM hekatekey_users WHERE email = $1 FOR UPDATE")
        .bind(&last)
        .execute(&mut *gate)
        .await
        .unwrap();
    let importer = pool.clone();
    let importing = tokio::spawn(async move {
        let run = ImportRun {
            dry_run: true,
            ..ImportRun::new(TotpSeeds::AsTheyCame)
        };
        import(&importer, &plan, &policy, &run).await
    });
    let blocked = "SELECT count(*) FROM pg_stat_activity \
                   WHERE datname = current_database() AND wait_event_type = 'Lock'";
    while count(&pool, blocked).await == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let orgs = PgOrganizationStore::new(pool.clone());
    let alice = orgs.get_user_by_email("alice@acme.example.test").await;
    let limits = SessionLimits::lasting(chrono::Duration::hours(1));
    let sessions = PgSessionStore::new(pool.clone());
    let user_id = alice.unwrap().user_id;
    let new = started(Uuid::new_v4(), user_id, org_id, limits, None, None);
    let session = tokio::select! {
        session = sessions.create_session(new) => session.unwrap(),
        _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => panic!("it waits"),
    };
    assert!(session.is_some());
    assert!(!importing.is_finished());
    gate.rollback().await.unwrap();
    importing.await.unwrap().unwrap();
    db.cleanup().await;
}

/// Whom an import disables signs in again once enabled.
#[tokio::test]
async fn an_import_ends_the_sign_ins_of_whom_it_disables() {
    let Some((pool, db)) = isolated_pool("disables").await else {
        return;
    };
    let mut plan = plan(options());
    let policy = administrator_policy();
    let summary = import(
        &pool,
        &plan,
        &policy,
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await;
    let org_id = summary.unwrap().org_id;
    let orgs = PgOrganizationStore::new(pool.clone());
    let id = async |email: &str| orgs.get_user_by_email(email).await.unwrap().user_id;
    let alice = id("alice@acme.example.test").await;
    let bob = id("bob@acme.example.test").await;
    let admin = hekatekey_postgres::storage(pool.clone()).admin;

    for user in &mut plan.users {
        user.enabled &= user.username != "alice";
    }
    // A sign-in made while the import is still writing saw her enabled, so
    // the event is after it: when the import ends.
    let mut gate = pool.begin().await.unwrap();
    let last = plan.users.iter().rev().find_map(|user| user.email.clone());
    sqlx::query("SELECT 1 FROM hekatekey_users WHERE email = $1 FOR UPDATE")
        .bind(last.unwrap())
        .execute(&mut *gate)
        .await
        .unwrap();
    let importer = pool.clone();
    let importing = tokio::spawn(async move {
        let run = ImportRun::new(TotpSeeds::AsTheyCame);
        import(&importer, &plan, &policy, &run).await
    });
    let blocked = "SELECT count(*) FROM pg_stat_activity \
                   WHERE datname = current_database() AND wait_event_type = 'Lock'";
    while count(&pool, blocked).await == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let began = admin.access_state(Some(alice), org_id).await.unwrap();
    gate.rollback().await.unwrap();
    importing.await.unwrap().unwrap();
    admin.set_user_disabled(alice, false).await.unwrap();
    for (user, ended) in [(alice, true), (bob, false)] {
        let now = admin.access_state(Some(user), org_id).await.unwrap();
        let since = now.account_sign_ins_since;
        assert_eq!(since.is_some_and(|since| since >= began.read_at), ended);
    }
    db.cleanup().await;
}

/// An import sets the roles its map says, but not to the point of taking
/// the last owner away.
#[tokio::test]
async fn a_re_import_never_takes_the_last_owner() {
    let Some((pool, db)) = isolated_pool("rerun_owner").await else {
        return;
    };
    let policy = administrator_policy();
    let mut owned = options();
    owned.role_map.insert("app-admin".into(), Role::Owner);
    let run = ImportRun::new(TotpSeeds::AsTheyCame);
    let first = import(&pool, &plan(owned.clone()), &policy, &run).await;
    let org_id = first.unwrap().org_id;
    let owners = "SELECT count(*) FROM hekatekey_memberships WHERE role = 'owner'";
    let before = count(&pool, owners).await;
    assert!(before > 0);

    let kept = import(&pool, &plan(options()), &policy, &run).await;
    let said = |f: &Finding| f.message.contains("owners stay owners");
    assert!(kept.unwrap().findings.iter().any(said));
    assert_eq!(count(&pool, owners).await, before);

    // A realm that disables them all is refused, and writes nothing.
    let mut disabling: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    for user in disabling["users"].as_array_mut().unwrap() {
        user["enabled"] = false.into();
        user["firstName"] = "Renamed".into();
    }
    let disabling = serde_json::to_vec(&disabling).unwrap();
    let disabling = parse_realm_export(&disabling).unwrap();
    let everything = "SELECT concat( \
             (SELECT string_agg(u::text, '|' ORDER BY user_id) FROM hekatekey_users u), \
             (SELECT string_agg(m::text, '|' ORDER BY user_id) FROM hekatekey_memberships m), \
             (SELECT count(*) FROM hekatekey_audit_events))";
    let written = async || -> String {
        sqlx::query_scalar(everything)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let as_it_was = written().await;
    for map in [options(), owned.clone()] {
        let disabling = plan_import(&disabling, &map, &mut || "generated-secret".to_string());
        let refused = import(&pool, &disabling, &policy, &run).await.unwrap_err();
        assert_eq!(refused.status_code(), 400, "{refused}");
        assert_eq!(written().await, as_it_was);
    }

    // Owners who cannot act stay too: nobody else would be one.
    let memberships = "SELECT string_agg(concat(user_id, role), '|' ORDER BY user_id) \
                       FROM hekatekey_memberships";
    let roles = async || -> String {
        let all = sqlx::query_scalar(memberships).fetch_one(&pool).await;
        all.unwrap()
    };
    let as_they_were = roles().await;
    sqlx::query("UPDATE hekatekey_memberships SET suspended_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    let kept = import(&pool, &plan(options()), &policy, &run).await;
    let findings = kept.unwrap().findings;
    assert!(findings.iter().any(said));
    let none = |f: &Finding| f.message.contains("none of them can act");
    assert!(findings.iter().any(none));
    assert_eq!(roles().await, as_they_were);
    sqlx::query("UPDATE hekatekey_memberships SET suspended_at = NULL")
        .execute(&pool)
        .await
        .unwrap();

    // With another owner, the import does as its map says.
    let orgs = PgOrganizationStore::new(pool.clone());
    let another = orgs.upsert_user(Uuid::now_v7(), Some("another@example.com"), None);
    let another = another.await.unwrap().user_id;
    let active = MemberStatus::Active;
    let added = orgs.add_member(org_id, another, Role::Owner, active).await;
    added.unwrap();
    import(&pool, &plan(options()), &policy, &run)
        .await
        .unwrap();
    assert_eq!(count(&pool, owners).await, 1);
    db.cleanup().await;
}

#[tokio::test]
async fn imported_totp_seeds_are_sealed_with_the_key_of_the_run() {
    let Some((pool, db)) = isolated_pool("seeds").await else {
        return;
    };
    let plan = plan(options());
    let policy = administrator_policy();
    let stored = || async {
        sqlx::query_as::<_, (Uuid, String)>("SELECT user_id, secret_base32 FROM hekatekey_mfa")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let without = ImportRun::new(TotpSeeds::AsTheyCame);
    import(&pool, &plan, &policy, &without).await.unwrap();
    let (user, seed) = stored().await;
    assert!(!TotpSeedKeeper::is_sealed(&seed));

    // One an import left as it came is sealed by the next too, and none is
    // ever written as it came.
    let seeds = Arc::new(TotpSeedKeeper::default());
    seeds.install_key(&[7; 32]);
    let with = ImportRun::new(TotpSeeds::Sealed(seeds.clone()));
    import(&pool, &plan, &policy, &with).await.unwrap();
    let (_, sealed) = stored().await;
    assert!(TotpSeedKeeper::is_sealed(&sealed));
    assert_eq!(seeds.open(user, &sealed).unwrap().as_str(), seed);

    sqlx::raw_sql(
        "DELETE FROM hekatekey_mfa; \
         ALTER TABLE hekatekey_mfa ADD CHECK (starts_with(secret_base32, 'v1.'))",
    )
    .execute(&pool)
    .await
    .unwrap();
    let rehearsed = ImportRun {
        dry_run: true,
        ..with.clone()
    };
    for run in [&rehearsed, &with] {
        let summary = import(&pool, &plan, &policy, run).await.unwrap();
        assert_eq!(summary.totp_imported, 1);
    }
    let (user, sealed) = stored().await;
    assert_eq!(seeds.open(user, &sealed).unwrap().as_str(), seed);

    // A sealed one is left alone, so whoever signs in with it does not wait.
    let mut signing_in = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM hekatekey_mfa FOR UPDATE")
        .execute(&mut *signing_in)
        .await
        .unwrap();
    let again = import(&pool, &plan, &policy, &with);
    let again = tokio::time::timeout(std::time::Duration::from_secs(20), again).await;
    again.expect("nothing to wait for").unwrap();
    signing_in.rollback().await.unwrap();
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_organization_deleted_meanwhile_is_not_found() {
    let Some((pool, db)) = isolated_pool("gone").await else {
        return;
    };
    let policy = administrator_policy();
    let run = ImportRun::new(TotpSeeds::AsTheyCame);
    import(&pool, &plan(options()), &policy, &run)
        .await
        .unwrap();
    let mut deleting = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM hekatekey_organizations")
        .execute(&mut *deleting)
        .await
        .unwrap();
    let importing = tokio::spawn({
        let pool = pool.clone();
        async move { import(&pool, &plan(options()), &policy, &run).await }
    });
    let waits = "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'";
    while count(&pool, waits).await == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    deleting.commit().await.unwrap();
    assert!(importing.await.unwrap().unwrap_err().is_not_found());
    db.cleanup().await;
}

#[tokio::test]
async fn dry_run_reports_real_counts_and_writes_nothing() {
    let Some((pool, db)) = isolated_pool("dryrun").await else {
        return;
    };
    let plan = plan(options());
    let summary = import(
        &pool,
        &plan,
        &administrator_policy(),
        &ImportRun {
            dry_run: true,
            ..ImportRun::new(TotpSeeds::AsTheyCame)
        },
    )
    .await
    .unwrap();
    assert!(summary.dry_run);
    assert_eq!((summary.users_created, summary.clients_created), (6, 2));
    for t in [
        "hekatekey_organizations",
        "hekatekey_users",
        "hekatekey_oauth_clients",
        "hekatekey_credentials",
        "hekatekey_keycloak_service_accounts",
    ] {
        assert_eq!(
            count(&pool, &format!("SELECT count(*) FROM {t}")).await,
            0,
            "{t}"
        );
    }
    db.cleanup().await;
}

#[tokio::test]
async fn an_existing_account_joins_without_its_password_being_replaced() {
    let Some((pool, db)) = isolated_pool("existing").await else {
        return;
    };
    let orgs = Arc::new(PgOrganizationStore::new(pool.clone()));
    let credentials = Arc::new(PgCredentialStore::new(pool.clone()));
    let existing = orgs
        .upsert_user(
            Uuid::now_v7(),
            Some("alice@acme.example.test"),
            Some("Alice (Hekatekey)"),
        )
        .await
        .unwrap();
    credentials
        .set_password_hash(
            existing.user_id,
            &hash_password("hekatekey password").unwrap(),
            0,
            None,
        )
        .await
        .unwrap();
    let summary = import(
        &pool,
        &plan(options()),
        &administrator_policy(),
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .unwrap();
    assert_eq!(summary.users_linked, 1);
    assert!(summary
        .findings
        .iter()
        .any(|f| f.subject == "user:alice" && f.severity == Severity::Changed));
    let auth = PasswordAuthenticator::new(orgs.clone(), credentials.clone());
    assert!(auth
        .authenticate("alice@acme.example.test", "hekatekey password")
        .await
        .is_ok());
    assert!(auth
        .authenticate("alice@acme.example.test", "Alice-Argon2-Passw0rd!")
        .await
        .is_err());
    let alice = orgs
        .get_user_by_email("alice@acme.example.test")
        .await
        .unwrap();
    assert_eq!(alice.display_name.as_deref(), Some("Alice (Hekatekey)"));
    db.cleanup().await;
}

#[tokio::test]
async fn a_partial_export_with_masked_secrets_gets_a_fresh_secret_once() {
    let Some((pool, db)) = isolated_pool("partial").await else {
        return;
    };
    // What the admin console's "Partial export" writes: no users, masked
    // secrets.
    let mut export: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    export.as_object_mut().unwrap().remove("users");
    for client in export["clients"].as_array_mut().unwrap() {
        if client.get("secret").is_some() {
            client["secret"] = serde_json::json!("**********");
        }
    }
    let export = parse_realm_export(export.to_string().as_bytes()).unwrap();
    let plan = plan_import(&export, &options(), &mut || {
        "fresh-secret-value".to_string()
    });
    let summary = import(
        &pool,
        &plan,
        &administrator_policy(),
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .unwrap();
    assert_eq!(summary.users_created, 0);
    assert_eq!(summary.generated_secrets.len(), 1);
    assert_eq!(summary.generated_secrets[0].keycloak_client_id, "webapp");
    let again = import(
        &pool,
        &plan,
        &administrator_policy(),
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .unwrap();
    assert!(
        again.generated_secrets.is_empty(),
        "the secret is not rotated by a re-run"
    );
    db.cleanup().await;
}

/// What the Admin API shows of a role and of a client is there.
#[tokio::test]
async fn a_role_keeps_its_attributes_and_a_client_its_notes() {
    let Some((pool, db)) = isolated_pool("notes").await else {
        return;
    };
    let mut realm: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    let roles = realm["roles"]["realm"].as_array_mut().unwrap();
    let role = roles.iter_mut().find(|role| role["name"] == "app-admin");
    role.unwrap()["attributes"] = serde_json::json!({ "shift": ["night"] });
    let clients = realm["clients"].as_array_mut().unwrap();
    let webapp = clients.iter_mut().find(|c| c["clientId"] == "webapp");
    let webapp = webapp.unwrap();
    webapp["description"] = "The front".into();
    webapp["attributes"]["acme.owner"] = "ops".into();
    let export = parse_realm_export(realm.to_string().as_bytes()).unwrap();
    let plan = plan_import(&export, &options(), &mut || "generated".to_string());
    import(
        &pool,
        &plan,
        &administrator_policy(),
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .unwrap();
    let kept = "SELECT count(*) FROM hekatekey_keycloak_client_extras \
                WHERE extras ->> 'description' = 'The front' \
                AND extras -> 'attributes' ->> 'acme.owner' = 'ops'";
    assert_eq!(count(&pool, kept).await, 1);
    let kept = "SELECT count(*) FROM hekatekey_keycloak_roles \
                WHERE name = 'app-admin' AND attributes = '{\"shift\": [\"night\"]}'";
    assert_eq!(count(&pool, kept).await, 1);
    db.cleanup().await;
}

const PORTAL: &str = "https://portal.example.test/saml";

/// The fixture with SAML clients, their role, a persistent id and a key.
fn saml_plan(
    options: ImportOptions,
) -> (ImportPlan, hekatekey_identity::saml::keys::GeneratedSamlKey) {
    use base64::Engine as _;
    let key = hekatekey_identity::saml::keys::generate_saml_signing_key(chrono::Utc::now())
        .expect("a key");
    let mut realm: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    let base64 = &base64::engine::general_purpose::STANDARD;
    realm["components"]["org.keycloak.keys.KeyProvider"] = serde_json::json!([{
        "id": "rsa", "providerId": "rsa-generated",
        "config": {
            "priority": ["100"],
            "privateKey": [base64.encode(key.private_pkcs8.as_slice())],
            "certificate": [key.certificate_pem.lines().filter(|l| !l.starts_with("---")).collect::<String>()],
        },
    }]);
    let clients = realm["clients"].as_array_mut().unwrap();
    clients.push(serde_json::json!({
        "clientId": PORTAL, "protocol": "saml", "name": "Portal", "enabled": true,
        "adminUrl": "https://portal.example.test/admin",
        "frontchannelLogout": true,
        "redirectUris": ["https://portal.example.test/*"],
        "defaultClientScopes": ["role_list"],
        "attributes": {
            "saml.client.signature": "false",
            "saml.server.signature": "true",
            "saml.assertion.signature": "true",
            "saml.encrypt": "true",
            "saml.allow.ecp.flow": "false",
            "saml_name_id_format": "persistent",
            "saml_idp_initiated_sso_url_name": "portal",
            "saml_assertion_consumer_url_post": "https://portal.example.test/acs",
        },
        "protocolMappers": [{ "name": "department" }],
    }));
    clients.push(serde_json::json!({
        "clientId": "second", "protocol": "saml",
        "adminUrl": "https://second.example.test/saml",
        "attributes": {
            "saml.client.signature": "false",
            "saml_idp_initiated_sso_url_name": "portal",
            "saml_assertion_consumer_url_post": "ftp://second.example.test/acs",
        },
    }));
    clients.push(serde_json::json!({
        "clientId": "third", "protocol": "saml",
        "adminUrl": "https://third.example.test/saml",
        "attributes": {
            "saml.client.signature": "false",
            "saml_idp_initiated_sso_url_name": "portal",
        },
    }));
    realm["roles"]["client"][PORTAL] = serde_json::json!([{ "name": "editor" }]);
    let users = realm["users"].as_array_mut().unwrap();
    let alice = users.iter_mut().find(|u| u["username"] == "alice").unwrap();
    alice["clientRoles"] = serde_json::json!({ PORTAL: ["editor"] });
    let persistent = format!("saml.persistent.name.id.for.{PORTAL}");
    alice["attributes"][&persistent] = serde_json::json!(["G-alice"]);
    let export = parse_realm_export(realm.to_string().as_bytes()).unwrap();
    let plan = plan_import(&export, &options, &mut || "generated-secret".to_string());
    (plan, key)
}

fn told(findings: &[hekatekey_identity::keycloak_import::Finding], subject: &str) -> String {
    let of_subject = findings.iter().filter(|f| f.subject == subject);
    of_subject
        .map(|f| format!("{:?} {}\n", f.severity, f.message))
        .collect()
}

#[tokio::test]
async fn saml_clients_come_with_their_roles_ids_and_signing_key() {
    use hekatekey_identity::saml::keys::seal_label;
    use hekatekey_identity::saml::{
        SamlNameIdStore, SamlServiceProviderStore, SamlSigningKeyStore, NAMEID_FORMAT_PERSISTENT,
    };
    use hekatekey_identity::signing_key::{
        open_private_key, KeyEncryptionKey, KeyEncryptionKeyRing,
    };

    let refused = saml_plan(ImportOptions {
        drop_wildcard_redirects: false,
        ..options()
    });
    let subject = format!("client:{PORTAL}");
    assert!(refused.0.is_blocked());
    assert!(told(&refused.0.findings, &subject).contains("https://portal.example.test/*"));

    let Some((pool, db)) = isolated_pool("saml").await else {
        return;
    };
    let (plan, key) = saml_plan(options());
    let portal = told(&plan.findings, &subject);
    for reported in ["wildcard", "saml.encrypt", "\"department\""] {
        assert!(portal.contains(reported), "{reported}: {portal}");
    }
    assert!(!portal.contains("ecp"), "off is what this server does");
    let second = told(&plan.findings, "client:second");
    assert!(second.contains("Skipped"), "{second}");

    let policy = administrator_policy();
    let kek = Arc::new(KeyEncryptionKey::from_bytes(&[7; 32]).unwrap());
    let without = import(
        &pool,
        &plan,
        &policy,
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .unwrap();
    assert_eq!(without.clients_created, 4);
    assert!(told(&without.findings, "realm.keys").contains("--unseal-passphrase-file"));
    assert!(told(&without.findings, "client:third").contains("\"portal\""));
    let org = without.org_id;
    let store = hekatekey_postgres::PgSamlStore::new(pool.clone());
    assert!(store.realm_saml_key(org).await.unwrap().is_none());

    let run = ImportRun {
        kek: Some(kek),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let again = import(&pool, &plan, &policy, &run).await.unwrap();
    assert_eq!((again.clients_created, again.clients_updated), (0, 4));

    let sp = store
        .get_service_provider_by_entity_id(org, PORTAL)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sp.acs_url, "https://portal.example.test/acs");
    assert_eq!(sp.name_id_format, NAMEID_FORMAT_PERSISTENT);
    assert!(sp.sign_assertion && sp.sign_response);
    assert_eq!(
        sp.settings.idp_initiated_url_name.as_deref(),
        Some("portal")
    );
    let third = store
        .get_service_provider_by_entity_id(org, "third")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(third.acs_url, "https://third.example.test/saml");
    assert_eq!(third.settings.idp_initiated_url_name, None);

    let orgs = PgOrganizationStore::new(pool.clone());
    let alice = orgs.get_user_by_email("alice@acme.example.test").await;
    let alice = alice.unwrap().user_id;
    let claims = role_claims(&pool, org, alice).await.unwrap();
    assert_eq!(claims.clients[PORTAL], ["editor"]);
    assert_eq!(
        store
            .persistent_name_id(org, alice, PORTAL, "G-new")
            .await
            .unwrap(),
        "G-alice"
    );

    let (kept, sealed) = store.realm_saml_key(org).await.unwrap().unwrap();
    assert_eq!(
        hekatekey_identity::saml::cert_pem_to_base64_body(&kept.certificate_pem).unwrap(),
        hekatekey_identity::saml::cert_pem_to_base64_body(&key.certificate_pem).unwrap()
    );
    let ring = KeyEncryptionKeyRing {
        current: KeyEncryptionKey::from_bytes(&[7; 32]).unwrap(),
        previous: Vec::new(),
    };
    let opened = open_private_key(&ring, &seal_label(&kept.kid), &sealed).unwrap();
    assert_eq!(opened.as_slice(), key.private_pkcs8.as_slice());
    db.cleanup().await;
}

/// Names an import cannot give are reported, not taken from who has them.
#[tokio::test]
async fn an_import_never_takes_a_name_or_an_account_it_does_not_own() {
    let Some((pool, db)) = isolated_pool("names").await else {
        return;
    };
    let policy = administrator_policy();
    let mut export: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    let users = export["users"].as_array_mut().unwrap();
    for user in users.iter_mut() {
        if user["username"] == "frank" {
            // Another imported user's email.
            user["username"] = serde_json::json!("Bob@acme.example.test");
        }
    }
    let parsed = parse_realm_export(export.to_string().as_bytes()).unwrap();
    let plan = plan_import(&parsed, &options(), &mut || "s".to_string());
    let summary = import(
        &pool,
        &plan,
        &policy,
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .unwrap();
    assert_eq!(summary.users_created, 5);
    assert!(summary
        .findings
        .iter()
        .any(|f| f.subject == "user:bob@acme.example.test" && f.severity == Severity::Skipped));
    let scim = hekatekey_postgres::storage(pool.clone()).scim;
    let orgs = PgOrganizationStore::new(pool.clone());
    let bob = orgs
        .get_user_by_email("bob@acme.example.test")
        .await
        .unwrap();
    for by_email in [true, false] {
        let named = scim.member_named(summary.org_id, "bob@acme.example.test", by_email);
        let wanted = by_email.then_some(bob.user_id);
        assert_eq!(named.await.unwrap(), wanted, "by_email: {by_email}");
    }
    db.cleanup().await;
}

/// Someone who only shares a user name with an imported user is not that
/// user: nothing the export says is about them.
#[tokio::test]
async fn an_import_leaves_a_member_who_only_has_the_same_name() {
    let Some((pool, db)) = isolated_pool("same_name").await else {
        return;
    };
    let (policy, run) = (
        administrator_policy(),
        ImportRun::new(TotpSeeds::AsTheyCame),
    );
    let plan = plan(options());
    let mut empty = plan.clone();
    empty.users.clear();
    let first = import(&pool, &empty, &policy, &run);
    let org = first.await.unwrap().org_id;
    let scim = hekatekey_postgres::storage(pool.clone()).scim;
    let member = |name: &str, email: &str| UserWrite {
        user_name: name.into(),
        user_name_key: name.into(),
        document: serde_json::Map::new(),
        domain: "default".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(Some(email.into())),
        account_display_name: None,
        acting_as: Role::Admin,
        required_actions: Vec::new(),
    };
    let alice = member("alice", "someone@else.test");
    let alice = scim.create_user(org, &alice).await.unwrap().user_id;
    let before = scim.get_user(org, "default", alice).await.unwrap();

    let summary = import(&pool, &plan, &policy, &run);
    let summary = summary.await.unwrap();
    assert!(summary
        .findings
        .iter()
        .any(|f| f.subject == "user:alice" && f.severity == Severity::Skipped));
    let after = scim.get_user(org, "default", alice).await.unwrap();
    assert_eq!(after, before);
    for table in [
        "hekatekey_group_members",
        "hekatekey_keycloak_user_roles",
        "hekatekey_keycloak_user_attributes",
    ] {
        let sql = format!("SELECT count(*) FROM {table} WHERE user_id = '{alice}'");
        assert_eq!(count(&pool, &sql).await, 0, "{table}");
    }
    let orgs = PgOrganizationStore::new(pool.clone());
    let missing = orgs.get_user_by_email("alice@acme.example.test").await;
    assert!(missing.is_err(), "nor was another account made");
    // The rest of the realm is imported.
    assert_eq!(summary.users_created, 5);

    // With the same email it is the same person, now and in later imports.
    let sql = "UPDATE hekatekey_users SET email = 'alice@acme.example.test' WHERE user_id = $1";
    sqlx::query(sql).bind(alice).execute(&pool).await.unwrap();
    let again = import(&pool, &plan, &policy, &run);
    assert_eq!(again.await.unwrap().users_updated, 6);
    db.cleanup().await;
}

/// An address the export leaves out, or spells in a way no mail reaches, is
/// not a reason to take the account's away.
#[tokio::test]
async fn a_re_import_never_removes_an_email() {
    let Some((pool, db)) = isolated_pool("keeps_email").await else {
        return;
    };
    let (policy, run) = (
        administrator_policy(),
        ImportRun::new(TotpSeeds::AsTheyCame),
    );
    import(&pool, &plan(options()), &policy, &run)
        .await
        .unwrap();
    let mut export: serde_json::Value = serde_json::from_slice(FIXTURE).unwrap();
    for user in export["users"].as_array_mut().unwrap() {
        if user["username"] == "alice" {
            user["email"] = serde_json::json!("alice@localhost");
        }
    }
    let parsed = parse_realm_export(export.to_string().as_bytes()).unwrap();
    let plan = plan_import(&parsed, &options(), &mut || "s".to_string());
    let summary = import(&pool, &plan, &policy, &run);
    let findings = summary.await.unwrap().findings;
    assert!(findings
        .iter()
        .any(|f| f.subject == "user:alice" && f.message.contains("keeps the one it has")));
    let orgs = PgOrganizationStore::new(pool.clone());
    let kept = orgs.get_user_by_email("alice@acme.example.test").await;
    let alice = kept.unwrap().user_id;

    // Another one ends the reset links mailed to the first.
    let resets = PgPasswordResetStore::new(pool.clone());
    let hour = chrono::Duration::hours(1);
    let link = resets.create_password_reset(alice, "alice@acme.example.test", "hash", hour, None);
    let link = link.await.unwrap();
    let export = String::from_utf8(FIXTURE.to_vec()).unwrap();
    let export = export.replace("alice@acme.example.test", "alice@new.example.test");
    let parsed = parse_realm_export(export.as_bytes()).unwrap();
    let plan = plan_import(&parsed, &options(), &mut || "s".to_string());
    import(&pool, &plan, &policy, &run).await.unwrap();
    let moved = orgs.get_user(alice).await.unwrap().email;
    assert_eq!(moved.as_deref(), Some("alice@new.example.test"));
    assert!(!resets
        .mark_password_reset_used(link.reset_id)
        .await
        .unwrap());
    db.cleanup().await;
}

/// 0018 moves the names an earlier import kept in a table of their own.
#[tokio::test]
async fn the_user_names_of_an_earlier_import_move_to_the_members() {
    let Some((pool, db)) = isolated_pool("migrate").await else {
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let mut ids = Vec::new();
    for email in ["ada@acme.test", "bob@acme.test"] {
        let id = Uuid::now_v7();
        orgs.upsert_user(id, Some(email), None).await.unwrap();
        orgs.add_member(
            org,
            id,
            Role::Member,
            hekatekey_identity::role::MemberStatus::Active,
        )
        .await
        .unwrap();
        ids.push(id);
    }
    // As before 0018: the table of its own, and an account whose email is
    // the empty string.
    let old = hekatekey_postgres::schema::ALL_MIGRATIONS;
    let old = old.iter().find(|m| m.version == "0008_keycloak").unwrap();
    sqlx::raw_sql(old.sql).execute(&pool).await.unwrap();
    sqlx::raw_sql(
        "ALTER TABLE hekatekey_users DROP CONSTRAINT hekatekey_users_email_not_blank; \
         UPDATE hekatekey_users SET email = ' ' WHERE email = 'bob@acme.test'",
    )
    .execute(&pool)
    .await
    .unwrap();
    for (id, name) in ids.iter().zip(["ada", "bob"]) {
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_users \
             (org_id, user_id, username, first_name, owned, imported_hash_sha256) \
             VALUES ($1, $2, $3, 'First', true, 'digest')",
        )
        .bind(org)
        .bind(id)
        .bind(name)
        .execute(&pool)
        .await
        .unwrap();
    }
    for _ in 0..2 {
        let applied = "DELETE FROM hekatekey_schema_migrations WHERE version = '0018_user_names'";
        sqlx::raw_sql(applied).execute(&pool).await.unwrap();
        hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    }

    let scim = hekatekey_postgres::storage(pool.clone()).scim;
    for (id, name) in ids.iter().zip(["ada", "bob"]) {
        let named = scim.member_named(org, name, false).await.unwrap();
        assert_eq!(named, Some(*id), "{name}");
    }
    assert_eq!(orgs.get_user(ids[1]).await.unwrap().email, None);
    let ada = scim
        .get_user(org, "default", ids[0])
        .await
        .unwrap()
        .unwrap();
    let document = &ada.provisioned.unwrap().document;
    assert_eq!(document["name"]["givenName"], "First");
    assert_eq!(document["emails"][0]["value"], "ada@acme.test");
    let kept = count(
        &pool,
        "SELECT count(*) FROM hekatekey_scim_users \
         WHERE owns_account AND imported_hash_sha256 = 'digest' AND imported_at IS NOT NULL",
    );
    assert_eq!(kept.await, 2);
    let old_table = "SELECT count(*) FROM information_schema.tables \
                     WHERE table_name = 'hekatekey_keycloak_users'";
    assert_eq!(count(&pool, old_table).await, 0);
    db.cleanup().await;
}

/// A realm whose client `library` has these policies, besides a user, a
/// role, a group and a client they can name.
fn with_policies(policies: serde_json::Value) -> ImportPlan {
    let export = serde_json::json!({
        "realm": "books",
        "roles": { "realm": [{ "name": "librarian" }],
                   "client": { "desk": [{ "name": "clerk" }] } },
        "groups": [{ "name": "staff", "path": "/staff" }],
        "users": [{ "username": "ana", "email": "ana@books.example.test", "enabled": true }],
        "clients": [
            { "clientId": "desk", "secret": "desk-secret", "standardFlowEnabled": false,
              "serviceAccountsEnabled": true },
            { "clientId": "library", "secret": "library-secret", "standardFlowEnabled": false,
              "authorizationServicesEnabled": true,
              "authorizationSettings": {
                  "policyEnforcementMode": "ENFORCING", "decisionStrategy": "UNANIMOUS",
                  "scopes": [{ "name": "read" }],
                  "resources": [{ "name": "Book", "uris": ["/book/*"],
                                  "scopes": [{ "name": "read" }] }],
                  "policies": policies } }
        ]
    });
    let export = parse_realm_export(export.to_string().as_bytes()).expect("the export parses");
    plan_import(&export, &ImportOptions::default(), &mut || {
        "generated-secret".to_string()
    })
}

#[tokio::test]
async fn authorization_settings_are_imported_whole_or_not_at_all() {
    let Some((pool, db)) = isolated_pool("authz").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let config = |name: &str, kind: &str, config: serde_json::Value| serde_json::json!({ "name": name, "type": kind, "config": config });
    let good = serde_json::json!([
        config(
            "roles",
            "role",
            serde_json::json!({
            "roles": "[{\"id\":\"librarian\"},{\"id\":\"desk/clerk\"}]" })
        ),
        config(
            "staff",
            "group",
            serde_json::json!({ "groups": "[{\"path\":\"/staff\"}]" })
        ),
        config("ana", "user", serde_json::json!({ "users": "[\"ana\"]" })),
        config(
            "desk",
            "client",
            serde_json::json!({ "clients": "[\"desk\"]" })
        ),
        config(
            "reading",
            "scope",
            serde_json::json!({
            "resources": "[\"Book\"]", "scopes": "[\"read\"]",
            "applyPolicies": "[\"roles\",\"staff\",\"ana\",\"desk\"]" })
        ),
    ]);
    let kept = "SELECT (SELECT count(*) FROM hekatekey_authz_servers) * 100 \
                + (SELECT count(*) FROM hekatekey_authz_resources) * 10 \
                + (SELECT count(*) FROM hekatekey_authz_policies)";
    // A policy that cannot be decided, or names nothing here, and the rest
    // with it.
    for (bad, why) in [
        (
            config(
                "code",
                "js",
                serde_json::json!({ "code": "$evaluation.grant()" }),
            ),
            "js",
        ),
        (
            config("gone", "user", serde_json::json!({ "users": "[\"bob\"]" })),
            "bob",
        ),
        (
            config(
                "admins",
                "role",
                serde_json::json!({ "roles": "[{\"id\":\"admin\"}]" }),
            ),
            "admin",
        ),
    ] {
        let mut policies = good.clone();
        policies.as_array_mut().unwrap().push(bad);
        let run = ImportRun::new(TotpSeeds::AsTheyCame);
        let summary = import(
            &pool,
            &with_policies(policies),
            &administrator_policy(),
            &run,
        )
        .await
        .unwrap();
        let said = summary.findings.iter().find(|f| {
            f.subject == "client:library" && f.message.contains("none of its authorization")
        });
        let said = said.unwrap_or_else(|| panic!("{:?}", summary.findings));
        assert!(said.message.contains(why), "{}", said.message);
        assert_eq!(count(&pool, kept).await, 0, "{why}");
    }
    // The same again changes nothing.
    for _ in 0..2 {
        let plan = with_policies(good.clone());
        assert!(!plan
            .findings
            .iter()
            .any(|f| f.message.contains("authorizationSe")));
        let run = ImportRun::new(TotpSeeds::AsTheyCame);
        let summary = import(&pool, &plan, &administrator_policy(), &run)
            .await
            .unwrap();
        assert!(
            !(summary.findings.iter()).any(|f| f.message.contains("authorization")),
            "{:?}",
            summary.findings
        );
        assert_eq!(count(&pool, kept).await, 115);
    }
    // An export where it is public by now does not make it that.
    let mut plan = with_policies(good.clone());
    let library = (plan.clients.iter_mut())
        .find(|client| client.keycloak_client_id == "library")
        .unwrap();
    library.metadata.token_endpoint_auth_method = Some("none".into());
    library.metadata.grant_types = Some(vec!["authorization_code".into()]);
    library.metadata.response_types = Some(vec!["code".into()]);
    library.metadata.redirect_uris = vec!["https://books.example/cb".into()];
    library.authorization = None;
    let run = ImportRun::new(TotpSeeds::AsTheyCame);
    let summary = import(&pool, &plan, &administrator_policy(), &run).await;
    let findings = summary.unwrap().findings;
    let mut refused = findings.iter().filter(|f| f.subject == "client:library");
    assert!(
        refused.any(|f| f.message.contains("confidential")),
        "{findings:?}"
    );
    assert_eq!(count(&pool, kept).await, 115);

    let references = "SELECT count(*) FROM hekatekey_authz_policy_references \
                      WHERE num_nonnulls(role_id, group_id, user_id, client_id) = 1";
    assert_eq!(count(&pool, references).await, 5);
    // The resource server got the service account it needs.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hekatekey_keycloak_service_accounts \
             WHERE username = 'service-account-library'"
        )
        .await,
        1
    );
    db.cleanup().await;
}

#[tokio::test]
async fn an_upgraded_realm_gets_the_admin_roles_it_lacks() {
    let Some((pool, db)) = isolated_pool("roles").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let plan = with_policies(serde_json::json!([]));
    import(
        &pool,
        &plan,
        &administrator_policy(),
        &ImportRun::new(TotpSeeds::AsTheyCame),
    )
    .await
    .unwrap();
    let roles = "SELECT count(*) FROM hekatekey_keycloak_roles \
                 WHERE name IN ('view-authorization', 'manage-authorization')";
    let held = "SELECT count(*) FROM hekatekey_keycloak_role_composites c \
                JOIN hekatekey_keycloak_roles p ON p.role_id = c.parent_id \
                JOIN hekatekey_keycloak_roles r ON r.role_id = c.child_id \
                WHERE p.name = 'realm-admin' \
                  AND r.name IN ('view-authorization', 'manage-authorization')";
    // As a release before them left it.
    for sql in [
        "DELETE FROM hekatekey_keycloak_roles WHERE name IN ('view-authorization', 'manage-authorization')",
        "DELETE FROM hekatekey_schema_migrations WHERE version LIKE '%_authorization_services'",
    ] {
        assert!(sqlx::query(sql).execute(&pool).await.unwrap().rows_affected() > 0);
    }
    assert_eq!(
        (count(&pool, roles).await, count(&pool, held).await),
        (0, 0)
    );
    hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    assert_eq!(
        (count(&pool, roles).await, count(&pool, held).await),
        (2, 2)
    );
    db.cleanup().await;
}
