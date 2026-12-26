//! The identity provider's SAML signing key: apart from the token keys, the
//! same on every instance, and rolled over one operator's step at a time
//! while Service Providers trust only the certificates they have.

use chrono::Utc;
use hekatekey_identity::saml::keys::{generate_saml_signing_key, seal_label, NewSamlSigningKey};
use hekatekey_identity::saml::{
    build_authn_request, der_to_pem, encode_redirect_binding, generate_saml_id, parse_idp_metadata,
    parse_x509_cert_der, validate_saml_response, AuthnRequestParams, SamlError,
    SamlResponseValidationParams, DEFAULT_SAML_CLOCK_SKEW_SECONDS, NAMEID_FORMAT_EMAIL,
};
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::signing_key::seal_private_key;
use hekatekey_server::testing::oauth::call;
use hekatekey_server::testing::oidc::{make_operator, signup, Browser, User};
use hekatekey_server::testing::{isolated_pool, spawn_with, App};
use serde_json::{json, Value};

const ISSUER: &str = "https://id.hekatekey.test";
const SP: &str = "https://sp.corp.test/metadata";
const ACS: &str = "https://sp.corp.test/acs";
const KEYS: &str = "/auth/saml-signing-keys";

/// The two identity providers of an organization: Hekatekey's own endpoints
/// and the Keycloak-compatible ones. Metadata path, sign-on path, entity id.
const ENDPOINTS: [(&str, &str, &str); 2] = [
    (
        "/saml/acme/idp/metadata",
        "/saml/acme/idp/sso",
        "https://id.hekatekey.test/saml/acme/idp",
    ),
    (
        "/realms/acme/protocol/saml/descriptor",
        "/realms/acme/protocol/saml",
        "https://id.hekatekey.test/realms/acme",
    ),
];

fn copy(root: &RootKey) -> RootKey {
    RootKey::from_bytes(root.as_bytes()).unwrap()
}

/// One more server of the deployment `root` unseals.
async fn instance(pool: &sqlx::PgPool, root: Option<&RootKey>, settings: Value) -> App {
    let mut patch = json!({ "issuer": ISSUER });
    for (name, value) in settings.as_object().unwrap() {
        patch[name] = value.clone();
    }
    spawn_with(pool, patch, None, root.map(copy)).await
}

struct Acme {
    app: App,
    /// Owner of the organization and platform operator.
    operator: User,
}

impl Acme {
    async fn new(pool: &sqlx::PgPool, root: &RootKey) -> Self {
        let app = instance(pool, Some(root), json!({})).await;
        let operator = signup(&app, "owner@acme.test", "Acme").await;
        make_operator(&app, &operator).await;
        let slug = operator
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "acme" }));
        assert_eq!(call(slug).await.0, 200);
        let sp = operator
            .api
            .post(app.url("/organizations/current/saml/clients"))
            .json(&json!({ "entityId": SP, "acsUrl": ACS }));
        assert_eq!(call(sp).await.0, 201);
        Acme { app, operator }
    }

    async fn step(&self, step: &str) -> (u16, Value) {
        let request = self
            .operator
            .api
            .post(self.app.url(&format!("{KEYS}/{step}")));
        let (status, _, body) = call(request).await;
        (status, body)
    }

    /// Take a step that must work: the key it answers with.
    async fn take(&self, step: &str) -> Value {
        let (status, key) = self.step(step).await;
        assert_eq!(status, 200, "{step}: {key}");
        key
    }

    async fn keys(&self) -> Vec<Value> {
        let (status, _, keys) = call(self.operator.api.get(self.app.url(KEYS))).await;
        assert_eq!(status, 200, "{keys}");
        keys.as_array().unwrap().clone()
    }

    /// Whether a Service Provider that trusts only `certificates` accepts a
    /// sign-in, the same at both identity providers.
    async fn accepted_by(&self, certificates: &[String]) -> bool {
        let mut accepted = Vec::new();
        for (_, sso, entity_id) in ENDPOINTS {
            let id = generate_saml_id();
            let xml = build_authn_request(&AuthnRequestParams {
                id: &id,
                issue_instant: Utc::now(),
                destination: &format!("{ISSUER}{sso}"),
                acs_url: ACS,
                sp_entity_id: SP,
                name_id_format: NAMEID_FORMAT_EMAIL,
                force_authn: false,
            });
            let url = encode_redirect_binding(&self.app.url(sso), &xml, None).unwrap();
            let browser = Browser {
                http: self.operator.api.clone(),
                ..Browser::new(&self.app)
            };
            let page = browser.open(&url).await.page();
            assert_eq!(page.status, 200, "{sso}: {}", page.body);
            let response = page.attr("input[name=SAMLResponse]", "value").unwrap();
            let checked = validate_saml_response(
                &response,
                &SamlResponseValidationParams {
                    idp_entity_id: entity_id,
                    idp_x509_certs_pem: certificates,
                    sp_entity_id: SP,
                    acs_url: ACS,
                    expected_in_response_to: Some(&id),
                    require_in_response_to: true,
                    want_assertions_signed: true,
                    now: Utc::now(),
                    clock_skew_seconds: DEFAULT_SAML_CLOCK_SKEW_SECONDS,
                },
            );
            accepted.push(match checked {
                Ok(assertion) => {
                    assert_eq!(assertion.name_id, self.operator.email);
                    true
                }
                Err(SamlError::InvalidSignature(_)) => false,
                Err(other) => panic!("{sso}: {other}"),
            });
        }
        assert_eq!(accepted[0], accepted[1], "both endpoints use one key");
        accepted[0]
    }

    async fn audited(&self) -> Vec<(String, Value)> {
        let events = self.app.url("/organizations/current/audit-events");
        let (_, _, body) = call(self.operator.api.get(events)).await;
        let mut events: Vec<(String, Value)> = body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| {
                let name = event["eventType"].as_str().unwrap().to_string();
                (name, event["metadata"]["kid"].clone())
            })
            .filter(|(name, _)| name.starts_with("saml_signing_key"))
            .collect();
        events.reverse();
        events
    }
}

async fn metadata(app: &App, path: &str) -> String {
    let response = reqwest::get(app.url(path)).await.unwrap();
    assert_eq!(response.status().as_u16(), 200, "{path}");
    response.text().await.unwrap()
}

/// The certificates both metadata documents of `app` publish, in order.
async fn published(app: &App) -> Vec<String> {
    let mut found = Vec::new();
    for (path, _, entity_id) in ENDPOINTS {
        let xml = metadata(app, path).await;
        let idp = parse_idp_metadata(&xml).unwrap();
        assert_eq!(idp.entity_id, entity_id);
        assert_eq!(
            xml.matches("<md:KeyDescriptor use=\"signing\">").count(),
            idp.x509_certs_pem.len()
        );
        found.push(idp.x509_certs_pem);
    }
    assert_eq!(found[0], found[1], "both documents publish the same keys");
    found.remove(0)
}

fn certificate(key: &Value) -> String {
    let pem = key["certificatePem"].as_str().unwrap();
    let der = parse_x509_cert_der(pem).unwrap();
    der_to_pem(&der)
}

fn kid(key: &Value) -> &str {
    key["kid"].as_str().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_key_rotation_leaves_the_saml_certificate_alone() {
    let Some((pool, db)) = isolated_pool("saml_key_apart").await else {
        return;
    };
    let root = RootKey::generate();
    let acme = Acme::new(&pool, &root).await;
    let documents = |app| async move {
        let mut documents = Vec::new();
        for (path, _, _) in ENDPOINTS {
            documents.push(metadata(app, path).await);
        }
        documents
    };
    let before = documents(&acme.app).await;
    let trusted = published(&acme.app).await;
    assert_eq!(trusted.len(), 1);
    assert!(acme.accepted_by(&trusted).await);

    // Twice: the first makes the RS256 key, the second replaces it.
    for _ in 0..2 {
        let rotate = acme.app.url("/auth/signing-keys/rotate?immediate=true");
        assert_eq!(call(acme.operator.api.post(rotate)).await.0, 200);
        assert_eq!(documents(&acme.app).await, before);
        assert!(acme.accepted_by(&trusted).await);
    }

    // It is not a token key either.
    let (_, _, jwks) = call(
        acme.operator
            .api
            .get(acme.app.url("/.well-known/jwks.json")),
    )
    .await;
    let saml = acme.keys().await;
    assert_eq!(saml.len(), 1);
    assert!(!jwks["keys"].as_array().unwrap().is_empty());
    assert!(!jwks.to_string().contains(kid(&saml[0])));

    // Byte for byte the same after a restart.
    let restarted = instance(&pool, Some(&root), json!({})).await;
    assert_eq!(documents(&restarted).await, before);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_rolls_the_key_over_step_by_step() {
    let Some((pool, db)) = isolated_pool("saml_key_rollover").await else {
        return;
    };
    let root = RootKey::generate();
    let acme = Acme::new(&pool, &root).await;
    // Another instance signs with what this one decides.
    let other = Acme {
        app: instance(&pool, Some(&root), json!({})).await,
        operator: User {
            api: acme.operator.api.clone(),
            email: acme.operator.email.clone(),
            user_id: acme.operator.user_id.clone(),
            org: acme.operator.org.clone(),
        },
    };
    let old = published(&acme.app).await;
    assert!(other.accepted_by(&old).await);
    let old_key = acme.keys().await.remove(0);
    assert_eq!(certificate(&old_key), old[0]);

    // Published, not signing: a Service Provider with the old certificate
    // alone still works, one with the new alone does not.
    let next = acme.take("prepare").await;
    assert_eq!(next["state"], "next");
    let new = [certificate(&next)];
    assert_ne!(old[0], new[0]);
    let both = [old[0].clone(), new[0].clone()];
    assert_eq!(published(&acme.app).await, both);
    assert_eq!(published(&other.app).await, both);
    for instance in [&acme, &other] {
        assert!(instance.accepted_by(&old).await);
        assert!(!instance.accepted_by(&new).await);
    }
    // Asked again, the same key.
    assert_eq!(acme.take("prepare").await, next);

    // The new one signs, everywhere, and comes first; the old one is still
    // published for the Service Providers that read the metadata late.
    let activate = format!("{}/activate", kid(&next));
    let active = acme.take(&activate).await;
    assert_eq!(active["state"], "active");
    let both = [new[0].clone(), old[0].clone()];
    for instance in [&acme, &other] {
        assert_eq!(published(&instance.app).await, both);
        assert!(!instance.accepted_by(&old).await);
        assert!(instance.accepted_by(&new).await);
        assert!(instance.accepted_by(&both).await);
    }
    assert_eq!(acme.take(&activate).await, active);

    let retire = format!("{}/retire", kid(&old_key));
    let retired = acme.take(&retire).await;
    assert_eq!(retired["state"], "retired");
    assert_eq!(acme.take(&retire).await, retired);
    for instance in [&acme, &other] {
        assert_eq!(published(&instance.app).await, new);
        assert!(instance.accepted_by(&new).await);
    }

    // One event per change, none for the repeated requests.
    assert_eq!(
        acme.audited().await,
        [
            ("saml_signing_key_prepared".into(), next["kid"].clone()),
            ("saml_signing_key_activated".into(), next["kid"].clone()),
            ("saml_signing_key_retired".into(), old_key["kid"].clone()),
        ]
    );
    // Only the key that signs keeps a private half.
    let private: Vec<String> = sqlx::query_scalar(
        "SELECT kid FROM hekatekey_saml_signing_keys \
         WHERE coalesce(private_ciphertext, wrapped_dek) IS NOT NULL",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(private, [kid(&next)]);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn steps_out_of_order_are_refused() {
    let Some((pool, db)) = isolated_pool("saml_key_refusals").await else {
        return;
    };
    let acme = Acme::new(&pool, &RootKey::generate()).await;
    assert!(acme.keys().await.is_empty());
    let first = published(&acme.app).await;
    let key = acme.keys().await.remove(0);
    let activate = |key: &Value| format!("{}/activate", kid(key));
    let retire = |key: &Value| format!("{}/retire", kid(key));

    // Nothing is prepared, and the key that signs has to stay.
    assert_eq!(acme.step("unknown/activate").await.0, 404);
    assert_eq!(acme.step("unknown/retire").await.0, 404);
    assert_eq!(acme.step(&retire(&key)).await.0, 409);
    assert_eq!(published(&acme.app).await, first);

    // A prepared key can be withdrawn, and then never signs.
    let unwanted = acme.take("prepare").await;
    acme.take(&retire(&unwanted)).await;
    assert_eq!(acme.step(&activate(&unwanted)).await.0, 409);
    assert_eq!(published(&acme.app).await, first);
    assert!(acme.accepted_by(&first).await);

    // No key signs again once another took its place.
    let next = acme.take("prepare").await;
    assert_ne!(next["kid"], unwanted["kid"]);
    acme.take(&activate(&next)).await;
    assert_eq!(acme.step(&activate(&key)).await.0, 409);
    assert!(acme.accepted_by(&[certificate(&next)]).await);

    let events: Vec<String> = acme.audited().await.into_iter().map(|(e, _)| e).collect();
    assert_eq!(
        events,
        [
            "saml_signing_key_prepared",
            "saml_signing_key_retired",
            "saml_signing_key_prepared",
            "saml_signing_key_activated",
        ]
    );
    pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_signing_key_administrators_manage_it() {
    let Some((pool, db)) = isolated_pool("saml_key_admins").await else {
        return;
    };
    let root = RootKey::generate();
    let acme = Acme::new(&pool, &root).await;
    let current = published(&acme.app).await;
    let owner = signup(&acme.app, "owner@elsewhere.test", "Elsewhere").await;
    let next = acme.take("prepare").await;
    let steps = [
        "prepare".to_string(),
        format!("{}/activate", kid(&next)),
        format!("{}/retire", kid(&next)),
    ];
    let anonymous = reqwest::Client::new();
    for (client, status) in [(&owner.api, 403), (&anonymous, 401)] {
        assert_eq!(call(client.get(acme.app.url(KEYS))).await.0, status);
        for step in &steps {
            let request = client.post(acme.app.url(&format!("{KEYS}/{step}")));
            assert_eq!(call(request).await.0, status, "{step}");
        }
    }
    assert_eq!(
        published(&acme.app).await,
        [current[0].clone(), certificate(&next)]
    );

    // Owners of the organization the token keys are delegated to.
    let delegated = json!({ "tokens": { "keyAdminOrg": owner.org } });
    let app = instance(&pool, Some(&root), delegated).await;
    let request = owner.api.post(app.url(&format!("{KEYS}/{}", steps[1])));
    assert_eq!(call(request).await.0, 200);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn instances_starting_together_make_one_key() {
    let Some((pool, db)) = isolated_pool("saml_key_first_use").await else {
        return;
    };
    let root = RootKey::generate();
    let acme = Acme::new(&pool, &root).await;
    let other = instance(&pool, Some(&root), json!({})).await;
    let path = ENDPOINTS[0].0;
    let documents: [String; 6] = tokio::join!(
        metadata(&acme.app, path),
        metadata(&other, path),
        metadata(&acme.app, path),
        metadata(&other, path),
        metadata(&acme.app, path),
        metadata(&other, path),
    )
    .into();
    assert!(documents.iter().all(|document| *document == documents[0]));
    assert_eq!(acme.keys().await.len(), 1);

    // Two operators preparing at once get one next key as well.
    let (one, two, three) = tokio::join!(
        acme.take("prepare"),
        acme.take("prepare"),
        acme.take("prepare")
    );
    assert_eq!((&one, &one), (&two, &three));
    assert_eq!(acme.keys().await.len(), 2);
    assert_eq!(acme.audited().await.len(), 1);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sealed_server_neither_signs_nor_prepares() {
    let Some((pool, db)) = isolated_pool("saml_key_sealed").await else {
        return;
    };
    let root = RootKey::generate();
    let acme = Acme::new(&pool, &root).await;
    let current = published(&acme.app).await;

    let sealed = Acme {
        app: instance(&pool, None, json!({})).await,
        ..acme
    };
    assert_eq!(sealed.step("prepare").await.0, 503);
    for (path, _, _) in ENDPOINTS {
        let response = reqwest::get(sealed.app.url(path)).await.unwrap();
        assert_eq!(response.status().as_u16(), 503, "{path}");
    }
    sealed.app.state.install_root_key(&root);
    assert_eq!(published(&sealed.app).await, current);
    assert!(sealed.accepted_by(&current).await);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_organization_signs_with_the_key_it_brought_until_it_gives_it_up() {
    let Some((pool, db)) = isolated_pool("saml_key_own").await else {
        return;
    };
    let root = RootKey::generate();
    let acme = Acme::new(&pool, &root).await;
    let shared = published(&acme.app).await;
    let own = acme.app.url("/organizations/current/saml/signing-key");
    assert_eq!(call(acme.operator.api.get(&own)).await.0, 404);
    assert!(acme.accepted_by(&shared).await);

    let brought = generate_saml_signing_key(Utc::now()).unwrap();
    let label = seal_label(&brought.kid);
    let kek = root.key_encryption_key();
    let key = NewSamlSigningKey {
        sealed_private: seal_private_key(&kek, &label, &brought.private_pkcs8).unwrap(),
        kid: brought.kid,
        certificate_pem: brought.certificate_pem,
        created_at: brought.created_at,
    };
    let saml = acme.app.state.storage().saml.clone();
    let org = acme.operator.org.parse().unwrap();
    saml.set_realm_saml_key(org, &key).await.unwrap();

    // It signs, and the deployment's is there to be learnt.
    let mine = [der_to_pem(
        &parse_x509_cert_der(&key.certificate_pem).unwrap(),
    )];
    let both = [mine[0].clone(), shared[0].clone()];
    assert_eq!(published(&acme.app).await, both);
    assert!(acme.accepted_by(&mine).await);
    assert!(!acme.accepted_by(&shared).await);
    let (status, _, shown) = call(acme.operator.api.get(&own)).await;
    assert_eq!(status, 200);
    assert_eq!(certificate(&shown), mine[0]);
    assert!(!shown.to_string().to_lowercase().contains("private"));

    // Of no other organization, and no other can take it away.
    let other = signup(&acme.app, "owner@other.test", "Other").await;
    assert_eq!(call(other.api.get(&own)).await.0, 404);
    assert_eq!(call(other.api.delete(&own)).await.0, 404);
    assert!(acme.accepted_by(&mine).await);

    assert_eq!(call(acme.operator.api.delete(&own)).await.0, 204);
    assert_eq!(published(&acme.app).await, shared);
    assert!(acme.accepted_by(&shared).await);
    assert!(!acme.accepted_by(&mine).await);
    assert!(acme.audited().await.contains(&(
        "saml_signing_key_retired".to_string(),
        key.kid.as_str().into()
    )));

    pool.close().await;
    db.cleanup().await;
}
