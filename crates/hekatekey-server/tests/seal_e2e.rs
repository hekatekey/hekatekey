//! End-to-end proof of initialization and the sealed start: `init` writes
//! everything once and refuses to run twice, `serve`'s pre-check refuses an
//! uninitialized database without touching it, a server starts sealed —
//! token minting answers 503 while metadata, JWKS and sign-in keep working —
//! a wrong passphrase is refused, the right one unseals, and a restarted
//! server unsealed with the same passphrase keeps verifying and signing
//! with the same keys. Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use hekatekey_core::Error;
use hekatekey_identity::role::Role;
use hekatekey_identity::seal::{PassphraseKdfParams, PassphraseKeyProvider, SealError};
use hekatekey_identity::storage::{NewAccount, SettingsScope};
use hekatekey_server::setup::{self, InitRequest, InitResult, NotReady};
use hekatekey_server::{HekatekeyState, UnsealError};
use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use testing::{empty_database, serve, App, Stored as _, TestDb};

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

async fn start(db: &TestDb) -> App {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    serve(HekatekeyState::with_storage(db.storage()), listener, base)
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
    let Some(db) = empty_database("uninit").await else {
        return;
    };
    let refused = setup::ensure_initialized(&db.storage()).await.unwrap_err();
    assert!(matches!(refused, NotReady::NotInitialized));
    assert!(refused.to_string().contains("hekatekey init"), "{refused}");
    assert!(db.is_untouched().await, "nothing was created");

    // Migrated but never initialized is still uninitialized.
    db.storage().installer.migrate().await.unwrap();
    assert!(matches!(
        setup::ensure_initialized(&db.storage()).await,
        Err(NotReady::NotInitialized)
    ));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn init_writes_everything_once_and_refuses_a_second_run() {
    let Some(db) = empty_database("init").await else {
        return;
    };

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
        let error = setup::initialize(&db.storage(), bad).await.unwrap_err();
        assert_eq!(error.status_code(), 400, "{why}: {error}");
        assert!(db.is_untouched().await, "{why}");
    }
    assert!(!db.storage().installer.is_initialized().await.unwrap());

    let outcome = setup::initialize(
        &db.storage(),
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
    assert!(db.storage().installer.is_initialized().await.unwrap());
    setup::ensure_initialized(&db.storage()).await.unwrap();
    let storage = db.storage();
    let members = async || storage.orgs.list_members(org_id).await.unwrap();
    let of_organization = members().await;
    assert_eq!(of_organization.len(), 1);
    assert_eq!(of_organization[0].user_id, operator_id);
    assert_eq!(of_organization[0].role, Role::Owner);
    assert!(storage.admin.is_platform_admin(operator_id).await.unwrap());
    let settings = storage.settings.get(SettingsScope::Global).await;
    let settings = settings.unwrap().unwrap().document;
    assert_eq!(settings["issuer"], "https://id.example.test");
    assert_eq!(settings["scopeCatalog"], json!(["a:b"]));
    // The root key is stored only wrapped: no column holds 32 raw bytes
    // that could be it, and the verifier is not the key.
    let seal = storage.seal.get().await.unwrap().unwrap();
    assert_eq!(seal.provider, "passphrase");
    assert_eq!(seal.wrapped_key.len(), 32 + 16, "ciphertext + GCM tag");
    assert_eq!(seal.salt.len(), 16);

    // A second run, even with other input, changes nothing.
    let again = setup::initialize(
        &db.storage(),
        InitRequest {
            operator_email: "someone-else@example.com".to_string(),
            ..request(json!({ "issuer": "https://other.example.test" }))
        },
    )
    .await
    .unwrap();
    assert_eq!(again, InitResult::AlreadyInitialized);
    assert_eq!(members().await.len(), 1);
    let other = storage.orgs.get_user_by_email("someone-else@example.com");
    assert!(matches!(other.await, Err(Error::NotFound { .. })));
    let settings = storage.settings.get(SettingsScope::Global).await;
    let settings = settings.unwrap().unwrap().document;
    assert_eq!(settings["issuer"], "https://id.example.test");

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_database_with_accounts_but_no_installation_is_refused() {
    let Some(db) = empty_database("dirty").await else {
        return;
    };
    db.storage().installer.migrate().await.unwrap();
    db.storage()
        .provisioner
        .create_account_with_organization(
            NewAccount {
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
        &db.storage(),
        request(json!({ "issuer": "https://id.example.test" })),
    )
    .await
    .unwrap_err();
    assert_eq!(error.status_code(), 400, "{error}");
    assert!(!db.storage().installer.is_initialized().await.unwrap());
    assert!(db.storage().seal.get().await.unwrap().is_none());
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_server_refuses_to_mint_until_unsealed_and_a_restart_needs_the_passphrase_again() {
    let Some(db) = empty_database("sealed").await else {
        return;
    };
    setup::initialize(
        &db.storage(),
        request(json!({
            "issuer": "https://id.example.test",
            "scopeCatalog": ["reports:read"],
            "roleScopes": { "owner": ["reports:read"] }
        })),
    )
    .await
    .unwrap();

    let app = start(&db).await;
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
    // Nothing is left to open, so no passphrase is tried.
    for passphrase in [PASSPHRASE, "wrong passphrase, long enough"] {
        assert_eq!(call(unseal(&ops, passphrase)).await.0, 204);
    }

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
    let restarted = start(&db).await;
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
    assert!(!db.holds_text(seed).await);

    // One stored before seeds were encrypted is encrypted by an unseal.
    let again = start(&db).await;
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
    let ops_id = db.storage().orgs.get_user_by_email("ops@example.com").await;
    let ops_id = ops_id.unwrap().user_id;
    if db.store_plain_totp_seed(ops_id, seed).await {
        assert!(db.holds_text(seed).await);
    }
    let provider = PassphraseKeyProvider::new(PASSPHRASE).unwrap();
    again.state.unseal(&provider).await.unwrap();
    assert!(!db.holds_text(seed).await);
    assert_eq!(verify(next()).await, 200);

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
    let Some(db) = empty_database("seeded").await else {
        return;
    };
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
            &db.storage(),
            InitRequest {
                provisioning: seeded,
                ..request(settings.clone())
            },
        )
        .await
        .expect_err(why);
        assert_eq!(error.status_code(), 400, "{why}: {error}");
        assert!(db.is_untouched().await, "{why}");
    }

    let outcome = setup::initialize(
        &db.storage(),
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
    let storage = db.storage();
    let operator = storage.orgs.get_user_by_email("ops@example.com").await;
    let operator = operator.unwrap().user_id;
    let organizations = storage.orgs.list_organizations_for_user(operator).await;
    let organizations = organizations.unwrap();
    assert_eq!(organizations.len(), 2);
    for organization in organizations {
        let members = storage.orgs.list_members(organization.org_id).await;
        assert_eq!(members.unwrap().len(), 2, "{}", organization.name);
    }
    let secret_hash = storage.oauth_clients.secret_hash(CLIENT_ID).await;
    let secret_hash = secret_hash.unwrap().unwrap();
    assert!(
        !secret_hash.contains(CLIENT_SECRET),
        "only the hash is kept"
    );

    // The seeded client works: its secret authenticates it and the seeded
    // resource becomes the audience of its tokens.
    let app = start(&db).await;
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

    db.cleanup().await;
}
