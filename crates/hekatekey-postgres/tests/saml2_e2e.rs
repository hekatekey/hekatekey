//! Real-PostgreSQL end-to-end tests for SAML 2.0 Web SSO storage, SP flow
//! (metadata, AuthnRequest, signed ACS validation, JIT user + session issuance,
//! single-use InResponseTo & assertion ID replay rejection), and IdP flow
//! (metadata generation/parsing + signed SAML 2.0 Response generation & verification).
//!
//! Each test creates an isolated scratch database; skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::broker::FederatedIdentityStore as _;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::{
    build_authn_request, build_self_signed_cert, build_signed_saml_response,
    encode_redirect_binding, generate_idp_metadata, generate_saml_id, generate_sp_metadata,
    parse_authn_request_redirect, parse_idp_metadata, validate_saml_response, AuthnRequestParams,
    NewSamlIdentityProvider, NewSamlServiceProvider, SamlAuthRequestRecord, SamlProviderStore,
    SamlRequestStore, SamlResponseBuildParams, SamlResponseValidationParams,
    SamlServiceProviderStore, SamlSigningAlgorithm, SamlXmlSigner, UpdateSamlIdentityProvider,
    UpdateSamlServiceProvider, DEFAULT_SAML_CLOCK_SKEW_SECONDS, NAMEID_FORMAT_EMAIL,
};
use hekatekey_identity::session::{SessionLimits, SessionStore};
use hekatekey_identity::signing_key::{
    generate_signing_key_for, open_private_key, KeyEncryptionKey, KeyEncryptionKeyRing,
    SigningAlgorithm,
};
use hekatekey_postgres::broker_store::duplicated_aliases;
use hekatekey_postgres::saml_store::ambiguous_links;
use hekatekey_postgres::{
    PgBrokerFederatedIdentityStore, PgFederatedIdentityStore, PgOrganizationStore, PgSamlStore,
    PgSessionStore, PgSettingsStore, SettingsScope,
};
use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

struct TestDb {
    admin_opts: PgConnectOptions,
    db_name: String,
}

impl TestDb {
    async fn cleanup(self) {
        let Ok(mut admin_conn) = self.admin_opts.connect().await else {
            return;
        };
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
            self.db_name
        ))
        .execute(&mut admin_conn)
        .await;
    }
}

async fn isolated_pool(label: &str) -> Option<(sqlx::PgPool, TestDb)> {
    let base_url = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
    let opts = PgConnectOptions::from_str(&base_url).expect("valid HEKATEKEY_TEST_DATABASE_URL");
    let admin_opts = opts.clone().database("postgres");
    let db_name = format!("hekatekey_saml2_{label}_{}", Uuid::new_v4().simple());

    let mut admin_conn = admin_opts
        .clone()
        .connect()
        .await
        .expect("connect to admin database");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");

    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(10),
        opts.database(&db_name),
    )
    .await
    .expect("connect and migrate scratch database");

    Some((
        pool,
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

fn make_signer(alg: SigningAlgorithm, cn: &str) -> SamlXmlSigner {
    let kek = KeyEncryptionKey::from_bytes(&[0x5A; 32]).unwrap();
    let generated = generate_signing_key_for(alg, &kek).unwrap();
    let ring = KeyEncryptionKeyRing::new(kek);
    let pkcs8 = open_private_key(&ring, &generated.kid, &generated.sealed_private).unwrap();
    let cert_pem = build_self_signed_cert(&pkcs8, alg, cn, Utc::now(), &generated.kid).unwrap();
    let saml_alg = match alg {
        SigningAlgorithm::Rs256 => SamlSigningAlgorithm::RsaSha256,
        SigningAlgorithm::Es256 => SamlSigningAlgorithm::EcdsaSha256,
        _ => unreachable!(),
    };
    SamlXmlSigner::from_pkcs8_and_cert(saml_alg, &pkcs8, &cert_pem).unwrap()
}

#[tokio::test]
async fn saml2_provider_and_sp_client_crud_with_org_isolation() {
    let Some((pool, db)) = isolated_pool("crud").await else {
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let saml = PgSamlStore::new(pool.clone());

    let org_a = orgs.create_organization("Acme Corp").await.unwrap();
    let org_b = orgs.create_organization("Beta Corp").await.unwrap();
    let signer = make_signer(SigningAlgorithm::Rs256, "https://idp.okta.example");

    // Create IdP in org A
    let idp = saml
        .create_provider(&NewSamlIdentityProvider {
            org_id: org_a.org_id,
            alias: "okta".into(),
            display_name: "Okta Workforce".into(),
            entity_id: "https://idp.okta.example/app/1".into(),
            sso_url: "https://idp.okta.example/sso/saml".into(),
            x509_certs_pem: vec![signer.cert_pem().to_string()],
            name_id_format: NAMEID_FORMAT_EMAIL.into(),
            want_assertions_signed: true,
            enabled: true,
            jit_provisioning: true,
            settings: Default::default(),
            metadata_valid_until: None,
            metadata_refresh_at: None,
            metadata_signed: false,
        })
        .await
        .unwrap();

    // Org B cannot read, update, or delete Org A's provider.
    assert!(saml
        .get_provider(org_b.org_id, idp.id)
        .await
        .unwrap()
        .is_none());
    assert!(saml
        .get_provider_by_alias(org_b.org_id, "okta")
        .await
        .unwrap()
        .is_none());
    assert!(!saml.delete_provider(org_b.org_id, idp.id).await.unwrap());

    // Org A can update and list its provider.
    let updated = saml
        .update_provider(
            &idp,
            &UpdateSamlIdentityProvider {
                display_name: "Okta Updated".into(),
                entity_id: idp.entity_id.clone(),
                sso_url: idp.sso_url.clone(),
                x509_certs_pem: idp.x509_certs_pem.clone(),
                name_id_format: idp.name_id_format.clone(),
                want_assertions_signed: true,
                enabled: true,
                jit_provisioning: false,
                settings: Default::default(),
                metadata_valid_until: None,
                metadata_refresh_at: None,
                metadata_signed: false,
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.display_name, "Okta Updated");
    assert!(!updated.jit_provisioning);
    assert_eq!(saml.list_providers(org_a.org_id).await.unwrap().len(), 1);

    // Create SP client in Org A
    let sp = saml
        .create_service_provider(&NewSamlServiceProvider {
            org_id: org_a.org_id,
            entity_id: "https://salesforce.example.com".into(),
            acs_url: "https://salesforce.example.com/saml/acs".into(),
            slo_url: Some("https://salesforce.example.com/saml/slo".into()),
            sp_x509_cert_pem: None,
            sign_response: true,
            sign_assertion: true,
            name_id_format: NAMEID_FORMAT_EMAIL.into(),
            enabled: true,
            settings: Default::default(),
        })
        .await
        .unwrap();
    assert!(saml
        .get_service_provider_by_entity_id(org_b.org_id, "https://salesforce.example.com")
        .await
        .unwrap()
        .is_none());
    let sp_updated = saml
        .update_service_provider(
            org_a.org_id,
            sp.id,
            &UpdateSamlServiceProvider {
                entity_id: sp.entity_id.clone(),
                acs_url: "https://salesforce.example.com/v2/acs".into(),
                slo_url: sp.slo_url.clone(),
                sp_x509_cert_pem: None,
                sign_response: false,
                sign_assertion: true,
                name_id_format: NAMEID_FORMAT_EMAIL.into(),
                enabled: true,
                settings: Default::default(),
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sp_updated.acs_url, "https://salesforce.example.com/v2/acs");
    assert!(saml
        .delete_service_provider(org_a.org_id, sp.id)
        .await
        .unwrap());
    assert!(saml.delete_provider(org_a.org_id, idp.id).await.unwrap());

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn saml2_sp_initiated_login_acs_session_and_replay_rejection() {
    let Some((pool, db)) = isolated_pool("sp_flow").await else {
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let sessions = PgSessionStore::new(pool.clone());
    let fed = PgFederatedIdentityStore::new(pool.clone());
    let saml = PgSamlStore::new(pool.clone());

    let org = orgs.create_organization("Enterprise SP Org").await.unwrap();
    let idp_signer = make_signer(SigningAlgorithm::Rs256, "https://idp.enterprise.test");

    // 1. Publish SP metadata and import upstream IdP metadata.
    let sp_entity_id = format!("https://id.hekatekey.test/saml/{}/metadata", org.org_id);
    let acs_url = format!("https://id.hekatekey.test/saml/{}/okta/acs", org.org_id);
    let sp_meta = generate_sp_metadata(&sp_entity_id, &acs_url, NAMEID_FORMAT_EMAIL, None);
    assert!(sp_meta.contains(&sp_entity_id));
    assert!(sp_meta.contains(&acs_url));

    let idp_meta_xml = generate_idp_metadata(
        "https://idp.enterprise.test",
        "https://idp.enterprise.test/sso",
        None,
        false,
        &[idp_signer.cert_pem()],
    )
    .unwrap();
    let parsed_meta = parse_idp_metadata(&idp_meta_xml).unwrap();

    let provider = saml
        .create_provider(&NewSamlIdentityProvider {
            org_id: org.org_id,
            alias: "okta".into(),
            display_name: "Enterprise Okta".into(),
            entity_id: parsed_meta.entity_id.clone(),
            sso_url: parsed_meta.preferred_sso_url().unwrap().to_string(),
            x509_certs_pem: parsed_meta.x509_certs_pem.clone(),
            name_id_format: parsed_meta.preferred_name_id_format().to_string(),
            want_assertions_signed: true,
            enabled: true,
            jit_provisioning: true,
            settings: Default::default(),
            metadata_valid_until: None,
            metadata_refresh_at: None,
            metadata_signed: false,
        })
        .await
        .unwrap();

    // 2. SP-initiated AuthnRequest stored in Postgres for single-use InResponseTo.
    let now = Utc::now();
    let req_id = generate_saml_id();
    saml.store_auth_request(&SamlAuthRequestRecord {
        request_id: req_id.clone(),
        org_id: org.org_id,
        provider_id: provider.id,
        relay_state: Some("/app/home".into()),
        interaction_id: None,
        authenticated_since: None,
        created_at: now,
        expires_at: now + Duration::minutes(10),
        consumed_at: None,
    })
    .await
    .unwrap();

    let authn_xml = build_authn_request(&AuthnRequestParams {
        id: &req_id,
        issue_instant: now,
        destination: &provider.sso_url,
        acs_url: &acs_url,
        sp_entity_id: &sp_entity_id,
        name_id_format: &provider.name_id_format,
        force_authn: false,
    });
    let redirect =
        encode_redirect_binding(&provider.sso_url, &authn_xml, Some("/app/home")).unwrap();
    let parsed_url = url::Url::parse(&redirect).unwrap();
    let saml_req_b64 = parsed_url
        .query_pairs()
        .find(|(k, _)| k == "SAMLRequest")
        .unwrap()
        .1
        .into_owned();
    let parsed_req = parse_authn_request_redirect(&saml_req_b64).unwrap();
    assert_eq!(parsed_req.id, req_id);

    // 3. Upstream IdP signs SAML 2.0 Response.
    let built = build_signed_saml_response(
        &SamlResponseBuildParams {
            idp_entity_id: &provider.entity_id,
            sp_entity_id: &sp_entity_id,
            acs_url: &acs_url,
            in_response_to: Some(&req_id),
            name_id: "ada@enterprise.test",
            name_id_format: NAMEID_FORMAT_EMAIL,
            session_index: "_idp_sess_1",
            email: Some("ada@enterprise.test"),
            given_name: Some("Ada"),
            surname: Some("Lovelace"),
            display_name: Some("Ada Lovelace"),
            groups: &["admins".to_string()],
            sign_response: true,
            sign_assertion: true,
            now,
            authn_instant: now,
            authn_context: hekatekey_identity::saml::AUTHN_CONTEXT_PASSWORD_PROTECTED,
            assertion_ttl: Duration::minutes(5),
            ..SamlResponseBuildParams::default()
        },
        &idp_signer,
    )
    .unwrap();

    // 4. ACS validates signed Response, consumes InResponseTo once, records assertion ID,
    //    JIT-provisions user + membership + federated link, and creates session.
    let validated = validate_saml_response(
        &built.base64,
        &SamlResponseValidationParams {
            idp_entity_id: &provider.entity_id,
            idp_x509_certs_pem: &provider.x509_certs_pem,
            sp_entity_id: &sp_entity_id,
            acs_url: &acs_url,
            expected_in_response_to: None,
            require_in_response_to: true,
            want_assertions_signed: true,
            now,
            clock_skew_seconds: DEFAULT_SAML_CLOCK_SKEW_SECONDS,
        },
    )
    .unwrap();
    assert_eq!(validated.email.as_deref(), Some("ada@enterprise.test"));

    let consumed = saml
        .consume_auth_request(
            org.org_id,
            provider.id,
            validated.in_response_to.as_deref().unwrap(),
            now,
        )
        .await
        .unwrap();
    assert!(consumed.is_some());

    // Replay of the same InResponseTo MUST be rejected!
    let replayed = saml
        .consume_auth_request(
            org.org_id,
            provider.id,
            validated.in_response_to.as_deref().unwrap(),
            now,
        )
        .await
        .unwrap();
    assert!(replayed.is_none(), "replayed InResponseTo must be rejected");

    // Assertion ID replay guard: first insert true, second insert false!
    assert!(saml
        .record_assertion_id(
            org.org_id,
            provider.id,
            &validated.assertion_id,
            validated.not_on_or_after,
        )
        .await
        .unwrap());
    assert!(!saml
        .record_assertion_id(
            org.org_id,
            provider.id,
            &validated.assertion_id,
            validated.not_on_or_after,
        )
        .await
        .unwrap());

    // JIT provision user + membership + federated link + session.
    let user = orgs
        .upsert_user(
            Uuid::now_v7(),
            Some(validated.email.as_deref().unwrap()),
            validated.display_name.as_deref(),
        )
        .await
        .unwrap();
    orgs.add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let linked = fed
        .link(
            org.org_id,
            &provider.entity_id,
            &validated.name_id,
            user.user_id,
        )
        .await
        .unwrap();
    assert_eq!(linked, user.user_id);

    let session = sessions
        .create_session(hekatekey_storage_contract::started(
            Uuid::new_v4(),
            user.user_id,
            org.org_id,
            SessionLimits::lasting(Duration::hours(1)),
            None,
            None,
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(session.org_id, org.org_id);
    assert_eq!(session.user_id, user.user_id);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn saml2_idp_metadata_and_signed_response_verification() {
    let Some((pool, db)) = isolated_pool("idp_flow").await else {
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let saml = PgSamlStore::new(pool.clone());
    let org = orgs.create_organization("IdP Org").await.unwrap();

    // Register downstream SP client.
    let sp = saml
        .create_service_provider(&NewSamlServiceProvider {
            org_id: org.org_id,
            entity_id: "https://app.legacy-sp.test/saml/metadata".into(),
            acs_url: "https://app.legacy-sp.test/saml/acs".into(),
            slo_url: None,
            sp_x509_cert_pem: None,
            sign_response: true,
            sign_assertion: true,
            name_id_format: NAMEID_FORMAT_EMAIL.into(),
            enabled: true,
            settings: Default::default(),
        })
        .await
        .unwrap();

    // Generate IdP signing key + IdP metadata.
    let idp_entity_id = format!("https://id.hekatekey.test/saml/{}/idp", org.org_id);
    let idp_sso_url = format!("https://id.hekatekey.test/saml/{}/idp/sso", org.org_id);
    let idp_signer = make_signer(SigningAlgorithm::Es256, &idp_entity_id);
    let idp_meta = generate_idp_metadata(
        &idp_entity_id,
        &idp_sso_url,
        None,
        false,
        &[idp_signer.cert_pem()],
    )
    .unwrap();
    let parsed_idp = parse_idp_metadata(&idp_meta).unwrap();
    assert_eq!(parsed_idp.entity_id, idp_entity_id);

    // SP sends AuthnRequest -> IdP looks up registered SP -> IdP issues signed SAML Response.
    let now = Utc::now();
    let req_id = generate_saml_id();
    let looked_up_sp = saml
        .get_service_provider_by_entity_id(org.org_id, &sp.entity_id)
        .await
        .unwrap()
        .expect("registered SP found");

    let built = build_signed_saml_response(
        &SamlResponseBuildParams {
            idp_entity_id: &idp_entity_id,
            sp_entity_id: &looked_up_sp.entity_id,
            acs_url: &looked_up_sp.acs_url,
            in_response_to: Some(&req_id),
            name_id: "grace@idp-org.test",
            name_id_format: &looked_up_sp.name_id_format,
            session_index: "_hk_sess_42",
            email: Some("grace@idp-org.test"),
            given_name: Some("Grace"),
            surname: Some("Hopper"),
            display_name: Some("Grace Hopper"),
            groups: &["platform".to_string()],
            sign_response: looked_up_sp.sign_response,
            sign_assertion: looked_up_sp.sign_assertion,
            now,
            authn_instant: now,
            authn_context: hekatekey_identity::saml::AUTHN_CONTEXT_PASSWORD_PROTECTED,
            assertion_ttl: Duration::minutes(5),
            ..SamlResponseBuildParams::default()
        },
        &idp_signer,
    )
    .unwrap();

    // Downstream SP validates signed Response using the X.509 cert published in IdP metadata.
    let verified = validate_saml_response(
        &built.base64,
        &SamlResponseValidationParams {
            idp_entity_id: &parsed_idp.entity_id,
            idp_x509_certs_pem: &parsed_idp.x509_certs_pem,
            sp_entity_id: &sp.entity_id,
            acs_url: &sp.acs_url,
            expected_in_response_to: Some(&req_id),
            require_in_response_to: true,
            want_assertions_signed: true,
            now,
            clock_skew_seconds: DEFAULT_SAML_CLOCK_SKEW_SECONDS,
        },
    )
    .unwrap();
    assert_eq!(verified.name_id, "grace@idp-org.test");
    assert_eq!(verified.groups, vec!["platform"]);

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn a_provider_keeps_its_certificate_through_the_migration_to_several() {
    let Some((pool, db)) = isolated_pool("certs").await else {
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("Acme Corp")
        .await
        .unwrap();
    // The table as `0012_saml` left it.
    for statement in [
        "DELETE FROM hekatekey_schema_migrations WHERE version LIKE '%\\_saml\\_signing\\_keys'",
        "DROP TABLE hekatekey_saml_signing_keys",
        "ALTER TABLE hekatekey_saml_identity_providers DROP COLUMN x509_certs_pem",
        "ALTER TABLE hekatekey_saml_identity_providers ADD COLUMN x509_cert_pem TEXT NOT NULL",
    ] {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO hekatekey_saml_identity_providers \
            (id, org_id, alias, display_name, entity_id, sso_url, x509_cert_pem) \
         VALUES ($1, $2, 'corp', 'Corp', 'https://idp.test', 'https://idp.test/sso', 'the one')",
    )
    .bind(Uuid::now_v7())
    .bind(org.org_id)
    .execute(&pool)
    .await
    .unwrap();

    let saml = PgSamlStore::new(pool.clone());
    // The second time as if the bundle had changed: it runs again.
    for _ in 0..2 {
        hekatekey_postgres::schema::migrate(&pool).await.unwrap();
        let provider = saml
            .get_provider_by_alias(org.org_id, "corp")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(provider.x509_certs_pem, ["the one"]);
        sqlx::query("UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'stale'")
            .execute(&pool)
            .await
            .unwrap();
    }

    pool.close().await;
    db.cleanup().await;
}

/// A provider from before it had settings keeps working, with all of them off.
#[tokio::test]
async fn a_provider_without_settings_trusts_nothing_more() {
    let Some((pool, db)) = isolated_pool("settings").await else {
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("Acme Corp")
        .await
        .unwrap()
        .org_id;
    sqlx::raw_sql(
        "DELETE FROM hekatekey_schema_migrations WHERE version LIKE '%\\_saml\\_providers'; \
         ALTER TABLE hekatekey_saml_identity_providers DROP COLUMN settings, \
             DROP COLUMN metadata_valid_until, DROP COLUMN metadata_refresh_at, \
             DROP COLUMN metadata_signed; \
         DROP TABLE hekatekey_saml_federated_identities; \
         ALTER TABLE hekatekey_saml_auth_requests DROP COLUMN interaction_id, \
             DROP COLUMN authenticated_since",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_saml_identity_providers \
            (id, org_id, alias, display_name, entity_id, sso_url, x509_certs_pem) \
         VALUES ($1, $2, 'corp', 'Corp', 'https://idp.test', 'https://idp.test/sso', '{one}')",
    )
    .bind(Uuid::now_v7())
    .bind(org)
    .execute(&pool)
    .await
    .unwrap();
    // Its links were among those of the JWT grant issuers, and nothing kept
    // its alias from an OpenID Connect provider.
    let (ada, root) = (Uuid::now_v7(), Uuid::now_v7());
    for (user, email) in [(ada, "ada@acme.test"), (root, "root@acme.test")] {
        let orgs = PgOrganizationStore::new(pool.clone());
        orgs.upsert_user(user, Some(email), None).await.unwrap();
        orgs.add_member(org, user, Role::Member, MemberStatus::Active)
            .await
            .unwrap();
        for issuer in ["https://idp.test", "https://jwt.test"] {
            sqlx::query(
                "INSERT INTO hekatekey_federated_identities (org_id, issuer, subject, user_id) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(org)
            .bind(issuer)
            .bind(email)
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        }
    }
    sqlx::query("INSERT INTO hekatekey_platform_admins (user_id) VALUES ($1)")
        .bind(root)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_identity_providers \
            (id, org_id, alias, display_name, provider_preset, issuer_url, \
             authorization_endpoint, token_endpoint, client_id) \
         VALUES ($1, $2, 'corp', 'Corp', 'generic_oidc', 'https://op.test', \
             'https://op.test/authorize', 'https://op.test/token', 'hekatekey')",
    )
    .bind(Uuid::now_v7())
    .bind(org)
    .execute(&pool)
    .await
    .unwrap();

    // Only a trusted issuer of the provider's name makes them ambiguous.
    let mut conn = pool.acquire().await.unwrap();
    let settings = PgSettingsStore::new(pool.clone());
    let scope = SettingsScope::Organization(org);
    let mut trusted = vec![json!({"issuer": "https://jwt.test"})];
    for expected in [vec![], vec![(org, "https://idp.test".to_string())]] {
        let document = json!({ "jwtBearerIssuers": trusted });
        settings.put(scope, &document, None).await.unwrap();
        assert_eq!(ambiguous_links(&mut conn).await.unwrap(), expected);
        trusted.push(json!({"issuer": "https://idp.test", "linkByEmail": false}));
    }

    let saml = PgSamlStore::new(pool.clone());
    let links = PgBrokerFederatedIdentityStore::saml(pool.clone());
    // The second time as if the bundle had changed: it runs again.
    for kept in [0, 1] {
        hekatekey_postgres::schema::migrate(&pool).await.unwrap();
        let provider = saml.get_provider_by_alias(org, "corp").await.unwrap();
        let provider = provider.unwrap();
        assert_eq!(provider.settings, Default::default());
        assert!(!provider.settings.link_by_email && !provider.settings.allow_idp_initiated);
        assert_eq!(provider.metadata_valid_until, None);
        let of = |subject| links.find_by_subject(provider.id, subject);
        let linked = of("ada@acme.test").await.unwrap().unwrap();
        assert_eq!((linked.account_id, linked.org_id), (ada, org));
        // A platform operator's is not kept.
        assert!(of("root@acme.test").await.unwrap().is_none());
        // Moved once: a later one is a JWT grant issuer's.
        let of_grants: Vec<(String, i64)> = sqlx::query_as(
            "SELECT issuer, count(*) FROM hekatekey_federated_identities \
             GROUP BY issuer ORDER BY issuer DESC",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(of_grants[0], ("https://jwt.test".to_string(), 2));
        assert_eq!(of_grants.get(1).map_or(0, |(_, count)| *count), kept);
        sqlx::query(
            "INSERT INTO hekatekey_federated_identities (org_id, issuer, subject, user_id) \
             VALUES ($1, 'https://idp.test', 'later', $2) ON CONFLICT DO NOTHING",
        )
        .bind(org)
        .bind(ada)
        .execute(&pool)
        .await
        .unwrap();
        let twice = duplicated_aliases(&mut conn).await.unwrap();
        assert_eq!(twice, [(org, "corp".to_string())]);
        sqlx::query("UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'stale'")
            .execute(&pool)
            .await
            .unwrap();
    }

    pool.close().await;
    db.cleanup().await;
}

/// Roles of OAuth clients that were there before SAML clients could have any
/// stay theirs, and a role goes with its client of either kind.
#[tokio::test]
async fn a_client_role_belongs_to_a_client_of_either_kind() {
    let Some((pool, db)) = isolated_pool("roles").await else {
        return;
    };
    let org = PgOrganizationStore::new(pool.clone())
        .create_organization("Acme Corp")
        .await
        .unwrap()
        .org_id;
    // As before the migration.
    sqlx::raw_sql(
        "DELETE FROM hekatekey_schema_migrations WHERE version LIKE '%\\_saml\\_clients'; \
         ALTER TABLE hekatekey_keycloak_roles DROP COLUMN oauth_client_id, DROP COLUMN saml_client_id; \
         ALTER TABLE hekatekey_keycloak_roles ADD CONSTRAINT hekatekey_keycloak_roles_client_id_fkey \
             FOREIGN KEY (client_id) REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hekatekey_oauth_clients (client_id, org_id, source, metadata) \
         VALUES ('web', $1, 'admin', '{}')",
    )
    .bind(org)
    .execute(&pool)
    .await
    .unwrap();
    let role = async |client: Option<&str>, name: &str| {
        sqlx::query(
            "INSERT INTO hekatekey_keycloak_roles (role_id, org_id, client_id, name) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(org)
        .bind(client)
        .bind(name)
        .execute(&pool)
        .await
    };
    role(None, "realm").await.unwrap();
    role(Some("web"), "editor").await.unwrap();

    // The second time as if the bundle had changed: it runs again.
    for _ in 0..2 {
        hekatekey_postgres::schema::migrate(&pool).await.unwrap();
        sqlx::query("UPDATE hekatekey_schema_migrations SET checksum_sha256 = 'stale'")
            .execute(&pool)
            .await
            .unwrap();
    }
    let sp: Uuid = sqlx::query_scalar(
        "INSERT INTO hekatekey_saml_service_providers (id, org_id, entity_id, acs_url) \
         VALUES ($1, $2, 'https://sp.test', 'https://sp.test/acs') RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(org)
    .fetch_one(&pool)
    .await
    .unwrap();
    role(Some(&format!("saml:{sp}")), "editor").await.unwrap();
    // Of a client that exists.
    assert!(role(Some("nobody"), "x").await.is_err());
    let nobody = format!("saml:{}", Uuid::now_v7());
    assert!(role(Some(&nobody), "x").await.is_err());
    assert!(role(Some("saml:not-an-id"), "x").await.is_err());

    let left = async || -> Vec<(Option<String>, String)> {
        let all = "SELECT client_id, name FROM hekatekey_keycloak_roles ORDER BY client_id";
        sqlx::query_as(all).fetch_all(&pool).await.unwrap()
    };
    assert_eq!(left().await.len(), 3);
    sqlx::query("DELETE FROM hekatekey_saml_service_providers WHERE id = $1")
        .bind(sp)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        left().await,
        [
            (Some("web".to_string()), "editor".to_string()),
            (None, "realm".to_string())
        ]
    );
    sqlx::query("DELETE FROM hekatekey_oauth_clients WHERE client_id = 'web'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(left().await, [(None, "realm".to_string())]);

    pool.close().await;
    db.cleanup().await;
}
