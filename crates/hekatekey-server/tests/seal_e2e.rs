//! End-to-end proof of initialization and the sealed start: `init` writes
//! everything once and refuses to run twice, `serve`'s pre-check refuses an
//! uninitialized database without touching it, a server starts sealed —
//! token minting answers 503 while metadata, JWKS and sign-in keep working —
//! a wrong passphrase is refused, the right one unseals, and a restarted
//! server unsealed with the same passphrase keeps verifying and signing
//! with the same keys. Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use hekatekey_identity::seal::{PassphraseKdfParams, PassphraseKeyProvider, SealError};
use hekatekey_server::setup::{self, InitRequest, InitResult, NotReady};
use hekatekey_server::{HekatekeyState, UnsealError};
use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use sqlx::Row;
use testing::{empty_database, serve, App};

const OPERATOR_PASSWORD: &str = "operator password 1";
const PASSPHRASE: &str = "correct horse battery staple";

fn request(settings: Value) -> InitRequest {
    InitRequest {
        operator_email: "Ops@Example.com".to_string(),
        operator_password: OPERATOR_PASSWORD.to_string(),
        operator_display_name: Some("Operator".to_string()),
        organization_name: "Example".to_string(),
        organization_id: None,
        settings,
        unseal_passphrase: PASSPHRASE.to_string(),
        kdf: PassphraseKdfParams::insecure_for_tests(),
        provisioning: Default::default(),
    }
}

async fn call(request: reqwest::RequestBuilder) -> (u16, HeaderMap, Value) {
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

async fn count(pool: &sqlx::PgPool, table: &str) -> i64 {
    sqlx::query(&format!("SELECT count(*) AS n FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
        .get("n")
}

async fn start(pool: &sqlx::PgPool) -> App {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    serve(
        HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone())),
        listener,
        base,
    )
}

async fn operator_session(app: &App) -> reqwest::Client {
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let (status, _, body) = call(client.post(app.url("/auth/login")).json(&json!({
        "email": "ops@example.com",
        "password": OPERATOR_PASSWORD
    })))
    .await;
    assert_eq!(status, 200, "{body}");
    client
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_refuses_an_uninitialized_database_without_touching_it() {
    let Some((opts, db)) = empty_database("uninit").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .unwrap();
    let refused = setup::ensure_initialized(&hekatekey_postgres::storage(pool.clone()))
        .await
        .unwrap_err();
    assert!(matches!(refused, NotReady::NotInitialized));
    assert!(refused.to_string().contains("hekatekey init"), "{refused}");
    let tables: i64 =
        sqlx::query("SELECT count(*) AS n FROM pg_tables WHERE tablename LIKE 'hekatekey_%'")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("n");
    assert_eq!(tables, 0, "nothing was created");

    // Migrated but never initialized is still uninitialized.
    hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    assert!(matches!(
        setup::ensure_initialized(&hekatekey_postgres::storage(pool.clone())).await,
        Err(NotReady::NotInitialized)
    ));
    pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn init_writes_everything_once_and_refuses_a_second_run() {
    let Some((opts, db)) = empty_database("init").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect_with(opts)
        .await
        .unwrap();

    // Invalid input writes nothing.
    for (bad, why) in [
        (request(json!({})), "no issuer"),
        (
            request(json!({ "issuer": "https://id.example.test", "signup": "sometimes" })),
            "invalid settings",
        ),
        (
            InitRequest {
                unseal_passphrase: "short".to_string(),
                ..request(json!({ "issuer": "https://id.example.test" }))
            },
            "weak passphrase",
        ),
        (
            InitRequest {
                operator_password: "short".to_string(),
                ..request(json!({ "issuer": "https://id.example.test" }))
            },
            "weak password",
        ),
        (
            InitRequest {
                operator_email: "not an email".to_string(),
                ..request(json!({ "issuer": "https://id.example.test" }))
            },
            "bad email",
        ),
    ] {
        let error = setup::initialize(&hekatekey_postgres::storage(pool.clone()), bad)
            .await
            .unwrap_err();
        assert_eq!(error.status_code(), 400, "{why}: {error}");
        assert_eq!(count(&pool, "hekatekey_users").await, 0, "{why}");
    }
    assert!(!hekatekey_postgres::install::is_initialized(&pool)
        .await
        .unwrap());

    let outcome = setup::initialize(
        &hekatekey_postgres::storage(pool.clone()),
        request(json!({ "issuer": "https://id.example.test/", "scopeCatalog": ["a:b"] })),
    )
    .await
    .unwrap();
    let InitResult::Initialized {
        operator_id,
        org_id,
        ..
    } = outcome
    else {
        panic!("expected Initialized, got {outcome:?}");
    };
    assert!(hekatekey_postgres::install::is_initialized(&pool)
        .await
        .unwrap());
    setup::ensure_initialized(&hekatekey_postgres::storage(pool.clone()))
        .await
        .unwrap();
    assert_eq!(count(&pool, "hekatekey_users").await, 1);
    assert_eq!(count(&pool, "hekatekey_platform_admins").await, 1);
    assert_eq!(count(&pool, "hekatekey_seal").await, 1);
    let membership =
        sqlx::query("SELECT role FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(operator_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(membership.get::<String, _>("role"), "owner");
    let settings: Value =
        sqlx::query("SELECT document FROM hekatekey_settings WHERE id = 'global'")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("document");
    assert_eq!(settings["issuer"], "https://id.example.test");
    assert_eq!(settings["scopeCatalog"], json!(["a:b"]));
    // The root key is stored only wrapped: no column holds 32 raw bytes
    // that could be it, and the verifier is not the key.
    let seal = sqlx::query("SELECT provider, wrapped_key, salt FROM hekatekey_seal")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(seal.get::<String, _>("provider"), "passphrase");
    assert_eq!(
        seal.get::<Vec<u8>, _>("wrapped_key").len(),
        32 + 16,
        "ciphertext + GCM tag"
    );
    assert_eq!(seal.get::<Vec<u8>, _>("salt").len(), 16);

    // A second run, even with other input, changes nothing.
    let again = setup::initialize(
        &hekatekey_postgres::storage(pool.clone()),
        InitRequest {
            operator_email: "someone-else@example.com".to_string(),
            ..request(json!({ "issuer": "https://other.example.test" }))
        },
    )
    .await
    .unwrap();
    assert_eq!(again, InitResult::AlreadyInitialized);
    assert_eq!(count(&pool, "hekatekey_users").await, 1);
    let settings: Value =
        sqlx::query("SELECT document FROM hekatekey_settings WHERE id = 'global'")
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("document");
    assert_eq!(settings["issuer"], "https://id.example.test");

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_database_with_accounts_but_no_installation_is_refused() {
    let Some((opts, db)) = empty_database("dirty").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(5),
        opts,
    )
    .await
    .unwrap();
    hekatekey_postgres::PgProvisioner::new(pool.clone())
        .create_account_with_organization(
            hekatekey_postgres::NewAccount {
                email: "existing@example.com",
                display_name: None,
                password_hash: "not-a-real-hash",
            },
            "Existing",
            None,
        )
        .await
        .unwrap();
    let error = setup::initialize(
        &hekatekey_postgres::storage(pool.clone()),
        request(json!({ "issuer": "https://id.example.test" })),
    )
    .await
    .unwrap_err();
    assert_eq!(error.status_code(), 400, "{error}");
    assert!(!hekatekey_postgres::install::is_initialized(&pool)
        .await
        .unwrap());
    assert_eq!(count(&pool, "hekatekey_seal").await, 0);
    pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_server_refuses_to_mint_until_unsealed_and_a_restart_needs_the_passphrase_again() {
    let Some((opts, db)) = empty_database("sealed").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(20)
        .connect_with(opts)
        .await
        .unwrap();
    setup::initialize(
        &hekatekey_postgres::storage(pool.clone()),
        request(json!({
            "issuer": "https://id.example.test",
            "scopeCatalog": ["reports:read"],
            "roleScopes": { "owner": ["reports:read"] }
        })),
    )
    .await
    .unwrap();

    let app = start(&pool).await;
    assert!(app.state.is_sealed());
    let anon = reqwest::Client::new();
    let ops = operator_session(&app).await;

    // Sealed: nothing that signs works; everything else does.
    let (status, _, body) = call(ops.post(app.url("/auth/token"))).await;
    assert_eq!(status, 503, "{body}");
    assert!(body["error"].as_str().unwrap().contains("sealed"));
    let (status, _, body) = call(
        anon.post(app.url("/oauth/token"))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(
        call(ops.post(app.url("/auth/signing-keys/rotate"))).await.0,
        503
    );
    assert_eq!(
        call(anon.get(app.url("/.well-known/oauth-authorization-server")))
            .await
            .0,
        200
    );
    let (status, _, jwks) = call(anon.get(app.url("/.well-known/jwks.json"))).await;
    assert_eq!(status, 200);
    assert_eq!(
        jwks["keys"],
        json!([]),
        "no key exists before the first unseal"
    );
    let (_, _, seal) = call(ops.get(app.url("/admin/seal"))).await;
    assert_eq!(seal, json!({ "sealed": true, "provider": "passphrase" }));

    // Unsealing: operators only, a wrong passphrase is refused.
    let unseal = |client: &reqwest::Client, passphrase: &str| {
        client
            .post(app.url("/admin/unseal"))
            .json(&json!({ "passphrase": passphrase }))
    };
    let (status, _, body) = call(unseal(&ops, "wrong passphrase, long enough")).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"], "wrong unseal passphrase");
    assert_eq!(call(unseal(&ops, "short")).await.0, 400);
    assert!(app.state.is_sealed());
    assert_eq!(call(unseal(&anon, PASSPHRASE)).await.0, 401);
    assert_eq!(call(unseal(&ops, PASSPHRASE)).await.0, 204);
    assert!(!app.state.is_sealed());
    assert_eq!(call(unseal(&ops, PASSPHRASE)).await.0, 204, "idempotent");

    // Unsealed: tokens work.
    let (status, _, pair) = call(ops.post(app.url("/auth/token"))).await;
    assert_eq!(status, 200, "{pair}");
    assert_eq!(pair["scope"], "reports:read");
    let before = pair["access_token"].as_str().unwrap().to_string();
    let bearer = |token: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .unwrap()
    };
    assert_eq!(call(bearer(&before).get(app.url("/whoami"))).await.0, 200);
    let (_, _, jwks) = call(anon.get(app.url("/.well-known/jwks.json"))).await;
    let kid = jwks["keys"][0]["kid"].clone();

    // A restart starts sealed again. Verification needs no private key, so
    // the earlier token still works; minting waits for the passphrase.
    let restarted = start(&pool).await;
    assert!(restarted.state.is_sealed());
    assert_eq!(
        call(bearer(&before).get(restarted.url("/whoami"))).await.0,
        200
    );
    let ops = operator_session(&restarted).await;
    assert_eq!(call(ops.post(restarted.url("/auth/token"))).await.0, 503);
    let wrong = PassphraseKeyProvider::new("not the passphrase at all").unwrap();
    assert!(matches!(
        restarted.state.unseal(&wrong).await,
        Err(UnsealError::Seal(SealError::WrongPassphrase))
    ));
    restarted
        .state
        .unseal(&PassphraseKeyProvider::new(PASSPHRASE).unwrap())
        .await
        .unwrap();
    let (status, _, pair) = call(ops.post(restarted.url("/auth/token"))).await;
    assert_eq!(status, 200, "{pair}");
    let (_, _, jwks) = call(anon.get(restarted.url("/.well-known/jwks.json"))).await;
    assert_eq!(
        jwks["keys"][0]["kid"], kid,
        "the same signing key, reopened"
    );

    // TOTP seeds are stored encrypted, so they need the root key too.
    let password = json!({ "password": OPERATOR_PASSWORD });
    let enroll = ops.post(restarted.url("/auth/mfa/enroll")).json(&password);
    let (status, _, enrolled) = call(enroll).await;
    assert_eq!(status, 200, "{enrolled}");
    let seed = enrolled["secret"].as_str().unwrap();
    let code = |at| hekatekey_identity::mfa::generate_current_totp_code(seed, at).unwrap();
    let confirm = json!({ "code": code(chrono::Utc::now()) });
    let confirm = ops.post(restarted.url("/auth/mfa/confirm")).json(&confirm);
    assert_eq!(call(confirm).await.0, 200);
    let stored = || async {
        sqlx::query_scalar::<_, String>("SELECT secret_base32 FROM hekatekey_mfa")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert!(!stored().await.contains(seed));

    // One stored before seeds were encrypted is encrypted by an unseal.
    let again = start(&pool).await;
    let login = json!({ "email": "ops@example.com", "password": OPERATOR_PASSWORD });
    let verify = |at| {
        let (login, code, again, anon) = (&login, code(at), &again, &anon);
        async move {
            let login = anon.post(again.url("/auth/login")).json(login);
            let (status, _, challenge) = call(login).await;
            assert_eq!(status, 202, "{challenge}");
            let body = json!({ "challengeToken": challenge["challengeToken"], "code": code });
            call(anon.post(again.url("/auth/mfa/verify")).json(&body))
                .await
                .0
        }
    };
    let next = || chrono::Utc::now() + chrono::Duration::seconds(30);
    assert_eq!(verify(next()).await, 503, "sealed");
    sqlx::query("UPDATE hekatekey_mfa SET secret_base32 = $1")
        .bind(seed)
        .execute(&pool)
        .await
        .unwrap();
    let provider = PassphraseKeyProvider::new(PASSPHRASE).unwrap();
    again.state.unseal(&provider).await.unwrap();
    assert!(!stored().await.contains(seed));
    assert_eq!(verify(next()).await, 200);

    pool.close().await;
    db.cleanup().await;
}

const CLIENT_ID: &str = "wsc_rpIntegrationClient000";

/// A way to spoil a seed.
type Breaks = Box<dyn Fn(&mut setup::Provisioning)>;
const CLIENT_SECRET: &str = "a-client-secret-of-at-least-32-characters";
const API: &str = "https://app.example.test/api";

fn provisioning() -> setup::Provisioning {
    setup::Provisioning {
        first_organization_members: vec![setup::SeedMember {
            email: "Victor@Example.com".to_string(),
            role: "viewer".to_string(),
        }],
        organizations: vec![setup::SeedOrganization {
            id: None,
            name: "Ops".to_string(),
            members: vec![
                setup::SeedMember {
                    email: "ops@example.com".to_string(),
                    role: "owner".to_string(),
                },
                setup::SeedMember {
                    email: "victor@example.com".to_string(),
                    role: "member".to_string(),
                },
            ],
        }],
        accounts: vec![setup::SeedAccount {
            email: "victor@example.com".to_string(),
            password: "victor password 1".to_string(),
            display_name: Some("Victor".to_string()),
        }],
        resources: vec![setup::SeedResource {
            resource: API.to_string(),
            name: "App API".to_string(),
            organization: None,
        }],
        clients: vec![setup::SeedClient {
            client_id: Some(CLIENT_ID.to_string()),
            organization: Some("Example".to_string()),
            metadata: json!({
                "client_name": "App",
                "redirect_uris": ["https://app.example.test/auth/callback"],
                "post_logout_redirect_uris": ["https://app.example.test/"],
                "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
                "scope": "openid profile email organizations offline_access read run",
            }),
            secret: Some(CLIENT_SECRET.to_string()),
            policy: json!({ "firstParty": true, "allOrganizations": true }),
        }],
    }
}

// req: rfc8707-2-e, rfc9068-2.2-e
#[tokio::test(flavor = "multi_thread")]
async fn a_seed_provisions_accounts_organizations_resources_and_working_clients() {
    let Some((opts, db)) = empty_database("seeded").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(20)
        .connect_with(opts)
        .await
        .unwrap();
    let settings = json!({ "issuer": "https://id.example.test", "scopeCatalog": ["read", "run"] });

    // Any mistake in what the seed provisions writes nothing at all.
    let broken: Vec<(&str, Breaks)> = vec![
        (
            "an organization without an owner",
            Box::new(|p| p.organizations[0].members.retain(|m| m.role != "owner")),
        ),
        (
            "a member who is nobody",
            Box::new(|p| p.first_organization_members[0].email = "nobody@example.com".to_string()),
        ),
        (
            "an unknown role",
            Box::new(|p| p.first_organization_members[0].role = "boss".to_string()),
        ),
        (
            "the operator joining the organization it owns",
            Box::new(|p| p.first_organization_members[0].email = "ops@example.com".to_string()),
        ),
        (
            "a client id of the wrong shape",
            Box::new(|p| p.clients[0].client_id = Some("not-a-client-id".to_string())),
        ),
        (
            "a short secret",
            Box::new(|p| p.clients[0].secret = Some("short".to_string())),
        ),
        (
            "a secret-based client without a secret",
            Box::new(|p| p.clients[0].secret = None),
        ),
        (
            "an organization that is not in the seed",
            Box::new(|p| p.clients[0].organization = Some("Elsewhere".to_string())),
        ),
        (
            "invalid metadata",
            Box::new(|p| p.clients[0].metadata["redirect_uris"] = json!(["not a uri"])),
        ),
        (
            "a scope outside the catalog",
            Box::new(|p| p.clients[0].metadata["scope"] = json!("openid author")),
        ),
        (
            "an unknown policy member",
            Box::new(|p| p.clients[0].policy = json!({ "trusted": true })),
        ),
        (
            "a resource with a fragment",
            Box::new(|p| p.resources[0].resource = "https://app.example.test/api#x".to_string()),
        ),
    ];
    for (why, breaks) in broken {
        let mut seeded = provisioning();
        breaks(&mut seeded);
        let error = setup::initialize(
            &hekatekey_postgres::storage(pool.clone()),
            InitRequest {
                provisioning: seeded,
                ..request(settings.clone())
            },
        )
        .await
        .expect_err(why);
        assert_eq!(error.status_code(), 400, "{why}: {error}");
        assert_eq!(count(&pool, "hekatekey_users").await, 0, "{why}");
        assert_eq!(count(&pool, "hekatekey_oauth_clients").await, 0, "{why}");
    }

    let outcome = setup::initialize(
        &hekatekey_postgres::storage(pool.clone()),
        InitRequest {
            provisioning: provisioning(),
            ..request(settings)
        },
    )
    .await
    .unwrap();
    let InitResult::Initialized {
        org_id, clients, ..
    } = outcome
    else {
        panic!("expected Initialized, got {outcome:?}");
    };
    assert_eq!(clients, vec![CLIENT_ID.to_string()]);
    assert_eq!(count(&pool, "hekatekey_users").await, 2);
    assert_eq!(count(&pool, "hekatekey_organizations").await, 2);
    assert_eq!(count(&pool, "hekatekey_memberships").await, 4);
    let secret_hash: String =
        sqlx::query("SELECT secret_hash FROM hekatekey_oauth_client_secrets WHERE client_id = $1")
            .bind(CLIENT_ID)
            .fetch_one(&pool)
            .await
            .unwrap()
            .get("secret_hash");
    assert!(
        !secret_hash.contains(CLIENT_SECRET),
        "only the hash is kept"
    );

    // The seeded client works: its secret authenticates it and the seeded
    // resource becomes the audience of its tokens.
    let app = start(&pool).await;
    app.state
        .unseal(&PassphraseKeyProvider::new(PASSPHRASE).unwrap())
        .await
        .unwrap();
    let http = reqwest::Client::new();
    let (status, _, token) = call(
        http.post(app.url("/oauth/token"))
            .basic_auth(CLIENT_ID, Some(CLIENT_SECRET))
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "read run"),
                ("resource", API),
            ]),
    )
    .await;
    assert_eq!(status, 200, "{token}");
    let payload = token["access_token"]
        .as_str()
        .unwrap()
        .split('.')
        .nth(1)
        .unwrap()
        .to_string();
    use base64::Engine as _;
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["aud"], API);
    assert_eq!(claims["org_id"], org_id.to_string());
    assert_eq!(claims["client_id"], CLIENT_ID);
    assert_eq!(claims["kind"], "client");
    assert_eq!(claims["scope"], "read run");
    let (status, _, _) = call(
        http.post(app.url("/oauth/token"))
            .basic_auth(CLIENT_ID, Some("a-wrong-secret-of-at-least-32-characters"))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 401);

    // The seeded policy is in force, and the seeded account can sign in.
    let (_, _, policy) = call(
        operator_session(&app)
            .await
            .get(app.url(&format!("/admin/oauth-clients/{CLIENT_ID}/policy"))),
    )
    .await;
    assert_eq!(policy["firstParty"], true);
    assert_eq!(policy["allOrganizations"], true);
    let (status, _, _) = call(
        http.post(app.url("/auth/login"))
            .json(&json!({ "email": "victor@example.com", "password": "victor password 1" })),
    )
    .await;
    assert_eq!(status, 200);

    pool.close().await;
    db.cleanup().await;
}
