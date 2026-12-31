//! A realm file applies `dpop.bound.access.tokens` and
//! `tls.client.certificate.bound.access.tokens` with Keycloak
//! `Boolean.parseBoolean` (`OIDCAdvancedConfigWrapper.isUseDPoP` and
//! `isUseMtlsHokToken`): only the word true, in any letter case. `attribute`
//! does not trim, so a padded word stays off. `yes` stays off. Skipped
//! without `HEKATEKEY_TEST_DATABASE_URL`.

use std::sync::Arc;

use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::mtls::certificate_thumbprint;
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::signing_key::KeyEncryptionKey;
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oauth::DpopKey;
use hekatekey_server::testing::oidc::{decode_jwt, signup, Authorize, Browser, PASSWORD};
use hekatekey_server::testing::realm::REDIRECT;
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::{database, spawn_with, App, Stored, TestDb};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use serde_json::{json, Map, Value};

const DPOP_CLIENT: &str = "dpop-file";
const DPOP_SECRET: &str = "dpop-secret-0123456789abcdef0123456789ab";
const MTLS_CLIENT: &str = "mtls-file";
const MTLS_SECRET: &str = "mtls-secret-0123456789abcdef0123456789ab";

struct FileRealm {
    db: TestDb,
    app: App,
    kek: Arc<KeyEncryptionKey>,
}

struct IssuedCert {
    header: String,
    thumbprint: String,
}

fn issued_cert(ca_name: &str) -> (String, IssuedCert) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, ca_name);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, "bound");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
    let header = cert
        .pem()
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect();
    (
        ca.pem(),
        IssuedCert {
            header,
            thumbprint: certificate_thumbprint(cert.der()),
        },
    )
}

async fn file_realm(label: &str, settings: Value) -> Option<FileRealm> {
    let Some(db) = database(label).await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return None;
    };
    let root = RootKey::generate();
    let kek = Arc::new(root.key_encryption_key());
    let app = spawn_with(&db, settings, None, Some(root)).await;
    let owner = signup(&app, "owner@example.com", "Acme").await;
    let slug = send(
        owner
            .api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "acme" })),
    )
    .await;
    assert_eq!(slug.status, 200, "slug");
    Some(FileRealm { db, app, kek })
}

/// Realm-file import. Re-import replaces the client metadata.
async fn import_client(
    realm: &FileRealm,
    client_id: &str,
    secret: &str,
    attributes: Map<String, Value>,
) {
    let export = json!({
        "realm": "acme",
        "clients": [{
            "clientId": client_id,
            "enabled": true,
            "publicClient": false,
            "protocol": "openid-connect",
            "secret": secret,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": true,
            "implicitFlowEnabled": false,
            "directAccessGrantsEnabled": false,
            "serviceAccountsEnabled": false,
            "consentRequired": false,
            "frontchannelLogout": false,
            "redirectUris": [REDIRECT],
            "attributes": attributes,
        }],
    });
    let parsed = parse_realm_export(export.to_string().as_bytes()).expect("realm file");
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(
        plan.clients
            .iter()
            .any(|client| client.keycloak_client_id == client_id),
        "the realm file keeps the client"
    );
    let snapshot = SettingsCache::with_storage(&realm.db.storage())
        .snapshot()
        .await
        .expect("settings");
    let policy = administrator_policy(&snapshot.global());
    let run = ImportRun {
        kek: Some(Arc::clone(&realm.kek)),
        ..ImportRun::new(TotpSeeds::AsTheyCame)
    };
    let importer = realm
        .db
        .storage()
        .keycloak_importer
        .clone()
        .expect("importer");
    let summary = importer.import(&plan, &policy, &run).await.expect("import");
    assert!(
        summary.clients_created + summary.clients_updated >= 1,
        "the client was not imported"
    );
}

async fn authorization_code(realm: &FileRealm, client_id: &str) -> (String, String) {
    let browser = Browser::new(&realm.app);
    let request = Authorize::new(client_id, REDIRECT);
    let verifier = request.verifier.clone().expect("pkce");
    let url = request
        .url(&realm.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let opened = browser.open(&url).await;
    assert!(
        opened.param("error").is_none(),
        "{}",
        opened.param("error").unwrap_or_default()
    );
    let after = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    let landing = if after.param("code").is_some() {
        after
    } else {
        let approved = browser.approve(&after.page()).await;
        assert!(
            approved.param("error").is_none(),
            "{}",
            approved.param("error").unwrap_or_default()
        );
        approved
    };
    let code = landing.param("code").expect("a code");
    (code, verifier)
}

async fn token(
    realm: &FileRealm,
    client_id: &str,
    secret: &str,
    code: &str,
    verifier: &str,
    dpop: Option<&str>,
    certificate: Option<&str>,
) -> Resp {
    let mut request = reqwest::Client::new()
        .post(realm.app.url("/realms/acme/protocol/openid-connect/token"))
        .basic_auth(client_id, Some(secret))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier),
        ]);
    if let Some(proof) = dpop {
        request = request.header("DPoP", proof);
    }
    if let Some(certificate) = certificate {
        request = request.header("X-Client-Cert", certificate);
    }
    send(request).await
}

fn word(name: &str, value: &str) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert(name.to_string(), json!(value));
    attributes
}

// req: oidc-binding-import
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_file_true_requires_a_dpop_proof() {
    let Some(realm) = file_realm("kc_imp_dpop", json!({})).await else {
        return;
    };
    let token_url = realm.app.url("/realms/acme/protocol/openid-connect/token");

    import_client(
        &realm,
        DPOP_CLIENT,
        DPOP_SECRET,
        word("dpop.bound.access.tokens", "TRUE"),
    )
    .await;
    let (code, verifier) = authorization_code(&realm, DPOP_CLIENT).await;
    let bare = token(
        &realm,
        DPOP_CLIENT,
        DPOP_SECRET,
        &code,
        &verifier,
        None,
        None,
    )
    .await;
    assert_eq!(
        bare.status, 400,
        "realm file TRUE does not require a DPoP proof: {}",
        bare.text
    );
    assert_eq!(bare.body["error"], "invalid_dpop_proof");

    let (code, verifier) = authorization_code(&realm, DPOP_CLIENT).await;
    let key = DpopKey::generate();
    let proof = key.proof("POST", &token_url, None, None);
    let bound = token(
        &realm,
        DPOP_CLIENT,
        DPOP_SECRET,
        &code,
        &verifier,
        Some(&proof),
        None,
    )
    .await;
    assert_eq!(bound.status, 200, "{}", bound.text);
    assert_eq!(bound.body["token_type"], "DPoP");
    let (_, claims) = decode_jwt(bound.body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["jkt"], key.thumbprint());

    import_client(
        &realm,
        DPOP_CLIENT,
        DPOP_SECRET,
        word("dpop.bound.access.tokens", "true"),
    )
    .await;
    let (code, verifier) = authorization_code(&realm, DPOP_CLIENT).await;
    let lower = token(
        &realm,
        DPOP_CLIENT,
        DPOP_SECRET,
        &code,
        &verifier,
        None,
        None,
    )
    .await;
    assert_eq!(
        lower.status, 400,
        "realm file true stays off: {}",
        lower.text
    );
    assert_eq!(lower.body["error"], "invalid_dpop_proof");

    for (label, value) in [("yes", "yes"), ("padded", " true "), ("false", "FALSE")] {
        import_client(
            &realm,
            DPOP_CLIENT,
            DPOP_SECRET,
            word("dpop.bound.access.tokens", value),
        )
        .await;
        let (code, verifier) = authorization_code(&realm, DPOP_CLIENT).await;
        let open = token(
            &realm,
            DPOP_CLIENT,
            DPOP_SECRET,
            &code,
            &verifier,
            None,
            None,
        )
        .await;
        assert_eq!(
            open.status, 200,
            "realm file {label} ({value:?}) requires a DPoP proof: {}",
            open.text
        );
    }

    realm.db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_file_true_requires_a_client_certificate() {
    let (ca_pem, certificate) = issued_cert("Acme Import CA");
    let Some(realm) = file_realm(
        "kc_imp_mtls",
        json!({
            "trustedProxies": ["127.0.0.1"],
            "mtls": {
                "enabled": true,
                "clientCertificateHeader": "X-Client-Cert",
                "trustedCaCertificates": [ca_pem]
            }
        }),
    )
    .await
    else {
        return;
    };

    import_client(
        &realm,
        MTLS_CLIENT,
        MTLS_SECRET,
        word("tls.client.certificate.bound.access.tokens", "TRUE"),
    )
    .await;
    let (code, verifier) = authorization_code(&realm, MTLS_CLIENT).await;
    let bare = token(
        &realm,
        MTLS_CLIENT,
        MTLS_SECRET,
        &code,
        &verifier,
        None,
        None,
    )
    .await;
    assert_eq!(
        bare.status, 400,
        "realm file TRUE does not require a client certificate: {}",
        bare.text
    );
    assert_eq!(bare.body["error"], "invalid_request");
    assert!(
        bare.text
            .contains("tls_client_certificate_bound_access_tokens"),
        "{}",
        bare.text
    );

    let (code, verifier) = authorization_code(&realm, MTLS_CLIENT).await;
    let bound = token(
        &realm,
        MTLS_CLIENT,
        MTLS_SECRET,
        &code,
        &verifier,
        None,
        Some(&certificate.header),
    )
    .await;
    assert_eq!(bound.status, 200, "{}", bound.text);
    assert_eq!(bound.body["token_type"], "Bearer");
    let (_, claims) = decode_jwt(bound.body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["x5t#S256"], certificate.thumbprint);

    import_client(
        &realm,
        MTLS_CLIENT,
        MTLS_SECRET,
        word("tls.client.certificate.bound.access.tokens", "true"),
    )
    .await;
    let (code, verifier) = authorization_code(&realm, MTLS_CLIENT).await;
    let lower = token(
        &realm,
        MTLS_CLIENT,
        MTLS_SECRET,
        &code,
        &verifier,
        None,
        None,
    )
    .await;
    assert_eq!(
        lower.status, 400,
        "realm file true stays off: {}",
        lower.text
    );
    assert!(
        lower
            .text
            .contains("tls_client_certificate_bound_access_tokens"),
        "{}",
        lower.text
    );

    for (label, value) in [("yes", "yes"), ("padded", " true "), ("false", "FALSE")] {
        import_client(
            &realm,
            MTLS_CLIENT,
            MTLS_SECRET,
            word("tls.client.certificate.bound.access.tokens", value),
        )
        .await;
        let (code, verifier) = authorization_code(&realm, MTLS_CLIENT).await;
        let open = token(
            &realm,
            MTLS_CLIENT,
            MTLS_SECRET,
            &code,
            &verifier,
            None,
            None,
        )
        .await;
        assert_eq!(
            open.status, 200,
            "realm file {label} ({value:?}) requires a client certificate: {}",
            open.text
        );
    }

    realm.db.cleanup().await;
}
