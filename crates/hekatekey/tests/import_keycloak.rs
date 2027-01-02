//! `hekatekey import-keycloak` end to end with a real Keycloak export (see
//! `crates/hekatekey-postgres/tests/fixtures/keycloak/`): a wildcard
//! redirect blocks the import (exit 3, nothing written), a dry run reports
//! and writes nothing, the import and a re-run succeed, and then
//! `hekatekey serve` signs the Keycloak users in with the passwords
//! Keycloak hashed (Argon2, PBKDF2-SHA256, PBKDF2-SHA512), with the
//! imported TOTP as second factor, rehashing to Argon2id on the way.
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

use support::Server;

const BIN: &str = env!("CARGO_BIN_EXE_hekatekey");

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../hekatekey-postgres/tests/fixtures/keycloak/acme-realm.json")
}

/// `from` with a SAML client and a key to sign with, written to `to`.
/// Returns the key's certificate, as the export has it.
fn with_saml(from: &Path, to: &Path) -> String {
    use base64::Engine as _;
    let key = hekatekey_identity::saml::keys::generate_saml_signing_key(chrono_now()).unwrap();
    let body = key.certificate_pem.lines();
    let certificate: String = body.filter(|line| !line.starts_with("---")).collect();
    let private = base64::engine::general_purpose::STANDARD.encode(key.private_pkcs8.as_slice());
    let mut realm: serde_json::Value =
        serde_json::from_slice(&std::fs::read(from).unwrap()).unwrap();
    realm["components"]["org.keycloak.keys.KeyProvider"] = serde_json::json!([{
        "id": "rsa", "providerId": "rsa-generated",
        "config": { "privateKey": [private], "certificate": [certificate], "priority": ["100"] },
    }]);
    realm["clients"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "clientId": "https://portal.example.test/saml", "protocol": "saml",
            "adminUrl": "https://portal.example.test/acs",
            "attributes": { "saml.client.signature": "false" },
        }));
    std::fs::write(to, realm.to_string()).unwrap();
    certificate
}

struct Scratch {
    admin: PgConnectOptions,
    name: String,
    url: String,
}

impl Scratch {
    async fn create() -> Option<Scratch> {
        let base = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
        let opts = PgConnectOptions::from_str(&base).expect("valid URL");
        let admin = opts.clone().database("postgres");
        let name = format!("kc2_cli_{}", Uuid::new_v4().simple());
        let mut conn = admin.connect().await.expect("admin connection");
        sqlx::query(&format!("CREATE DATABASE \"{name}\""))
            .execute(&mut conn)
            .await
            .expect("create database");
        let (prefix, _) = base.rsplit_once('/').expect("a database in the URL");
        let url = format!("{prefix}/{name}");
        Some(Scratch { admin, name, url })
    }

    async fn drop(self) {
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

fn run(args: &[&str], dir: &Path) -> (i32, String) {
    run_with(args, dir, &[])
}

fn run_with(args: &[&str], dir: &Path, environment: &[(&str, &str)]) -> (i32, String) {
    let output = Command::new(BIN)
        .args(["--log-level", "warn"])
        .args(args)
        .current_dir(dir)
        .env_clear()
        .envs(environment.iter().copied())
        .output()
        .expect("run hekatekey");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code().unwrap_or(-1), text)
}

fn json_of(text: &str) -> serde_json::Value {
    let line = text
        .lines()
        .find(|l| l.starts_with('{'))
        .unwrap_or_else(|| panic!("no JSON report in {text}"));
    serde_json::from_str(line).unwrap()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn count(pool: &sqlx::PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// A folder with the configuration of a database that is initialized, for a
/// server at `port`.
fn initialized(db: &Scratch, port: u16) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hekatekey-kc-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("passphrase"), "correct horse battery staple\n").unwrap();
    std::fs::write(dir.join("password"), "operator password 1\n").unwrap();
    std::fs::write(
        dir.join("seed.toml"),
        format!(
            r#"
unseal_passphrase_file = "passphrase"

[operator]
email = "ops@example.com"
password_file = "password"

[organization]
name = "Example"

[settings]
issuer = "http://127.0.0.1:{port}"
"#
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("hekatekey.toml"),
        format!("database_url = \"{}\"\n", db.url),
    )
    .unwrap();
    let (code, text) = run(&["init", "--seed", "seed.toml"], &dir);
    assert_eq!(code, 0, "{text}");
    dir
}

#[tokio::test(flavor = "multi_thread")]
async fn import_a_keycloak_realm_then_sign_in_with_the_original_passwords() {
    let Some(db) = Scratch::create().await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let port = free_port();
    let dir = initialized(&db, port);
    let pool = sqlx::PgPool::connect(&db.url).await.unwrap();
    let certificate = with_saml(&fixture(), &dir.join("realm.json"));
    let realm = "realm.json";

    // The spa client's http://localhost:3000/* blocks the import.
    let (code, text) = run(&["import-keycloak", "--realm-file", realm], &dir);
    assert_eq!(code, 3, "{text}");
    assert!(text.contains("http://localhost:3000/*"), "{text}");
    assert!(text.contains("nothing was written"), "{text}");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hekatekey_organizations WHERE slug = 'acme'"
        )
        .await,
        0
    );

    let import = [
        "import-keycloak",
        "--realm-file",
        realm,
        "--drop-wildcard-redirects",
        "--map-role",
        "app-admin=admin",
        "--format",
        "json",
    ];

    // Dry run: the real counts, nothing written.
    let mut dry = import.to_vec();
    dry.push("--dry-run");
    let (code, text) = run(&dry, &dir);
    assert_eq!(code, 0, "{text}");
    let report = json_of(&text);
    assert_eq!(report["summary"]["dry_run"], true);
    assert_eq!(report["summary"]["users_created"], 6);
    assert_eq!(report["summary"]["clients_created"], 3);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hekatekey_organizations WHERE slug = 'acme'"
        )
        .await,
        0
    );

    let findings = report["findings"].to_string();
    assert!(findings.contains("--unseal-passphrase-file"), "{findings}");

    // The import, with the realm's deployment-wide settings.
    let mut real = import.to_vec();
    real.extend(["--unseal-passphrase-file", "passphrase"]);
    real.push("--apply-global-settings");
    let (code, text) = run(&real, &dir);
    assert_eq!(code, 0, "{text}");
    let report = json_of(&text);
    assert_eq!(report["summary"]["users_created"], 6);
    assert_eq!(report["summary"]["passwords_imported"], 4);
    assert_eq!(report["summary"]["totp_imported"], 1);
    assert_eq!(report["summary"]["service_accounts"], 1);
    let findings = report["findings"].as_array().unwrap();
    assert!(
        !findings.iter().any(|f| f["subject"] == "user:frank"),
        "a user without an email is imported as any other"
    );
    assert!(findings.iter().any(
        |f| f["subject"] == "client:spa" && f["message"].as_str().unwrap().contains("implicit")
    ));

    // Re-run: same organization, nothing created.
    let (code, text) = run(&real, &dir);
    assert_eq!(code, 0, "{text}");
    let again = json_of(&text);
    assert_eq!(again["summary"]["org_id"], report["summary"]["org_id"]);
    assert_eq!(again["summary"]["users_created"], 0);
    assert_eq!(again["summary"]["users_updated"], 6);
    assert_eq!(again["summary"]["clients_created"], 0);

    let unsealed = "SELECT count(*) FROM hekatekey_mfa \
                    WHERE otp #>> '{devices,0,secret}' NOT LIKE 'v1.%'";
    assert_eq!(
        count(&pool, unsealed).await,
        0,
        "sealed with the passphrase"
    );

    // Serve and sign in.
    let server = Server::start(
        Command::new(BIN)
            .args([
                "serve",
                "--bind",
                &format!("127.0.0.1:{port}"),
                "--unseal-passphrase-file",
                "passphrase",
            ])
            .current_dir(&dir)
            .env_clear()
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    );
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = format!("http://127.0.0.1:{port}");
    let http = reqwest::Client::new();
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(response) = http.get(format!("{base}/healthz")).send().await {
            if response.status() == 200 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "the server answered /healthz");

    // Service providers find the certificate they already trust.
    let descriptor = format!("{base}/realms/acme/protocol/saml/descriptor");
    let metadata = http.get(descriptor).send().await.unwrap();
    assert_eq!(metadata.status(), 200);
    let metadata = metadata.text().await.unwrap();
    // The first one signs; the deployment's own follows.
    let first = metadata.split("<ds:X509Certificate>").nth(1).unwrap();
    assert!(first.starts_with(&certificate), "{metadata}");

    let login = |email: &'static str, password: &'static str| {
        let http = http.clone();
        let base = base.clone();
        async move {
            http.post(format!("{base}/auth/login"))
                .json(&serde_json::json!({ "email": email, "password": password }))
                .send()
                .await
                .unwrap()
        }
    };
    let hash_of = |email: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT c.password_hash FROM hekatekey_credentials c JOIN hekatekey_users u \
                 USING (user_id) WHERE u.email = $1",
            )
            .bind(email)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    for (email, password, keycloak_prefix) in [
        (
            "alice@acme.example.test",
            "Alice-Argon2-Passw0rd!",
            "$argon2id$v=19$m=7168,",
        ),
        (
            "bob@acme.example.test",
            "Bob-Pbkdf2-256-Passw0rd!",
            "$pbkdf2-sha256$i=27500$",
        ),
        (
            "carol@acme.example.test",
            "Carol-Pbkdf2-512-Passw0rd!",
            "$pbkdf2-sha512$i=210000$",
        ),
    ] {
        assert!(hash_of(email).await.starts_with(keycloak_prefix), "{email}");
        let wrong = login(email, "Wrong-Passw0rd!").await;
        assert!(
            wrong.status().is_client_error(),
            "{email}: {}",
            wrong.status()
        );
        let ok = login(email, password).await;
        assert_eq!(
            ok.status(),
            200,
            "{email} signs in with the password Keycloak hashed"
        );
        let rehashed = hash_of(email).await;
        assert!(
            rehashed.starts_with("$argon2id$v=19$m=19456,"),
            "{email} rehashed to Hekatekey's Argon2id: {rehashed}"
        );
        assert_eq!(login(email, password).await.status(), 200, "{email} again");
    }

    // Dave: password, then the TOTP his authenticator app already has.
    let challenge = login("dave@acme.example.test", "Dave-Totp-Passw0rd!").await;
    assert_eq!(
        challenge.status(),
        202,
        "password accepted, second factor needed"
    );
    let challenge: serde_json::Value = challenge.json().await.unwrap();
    assert_eq!(challenge["mfaRequired"], true, "{challenge}");
    let stored: String = sqlx::query_scalar(
        "SELECT m.otp::text FROM hekatekey_mfa m JOIN hekatekey_users u USING (user_id) \
         WHERE u.email = 'dave@acme.example.test'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    // Keycloak's secret string, which is what the user's app was given.
    let app_secret = hekatekey_identity_base32(b"JBSWY3DPEHPK3PXPJBSW");
    assert!(!stored.contains(&app_secret), "sealed by the import");
    let code =
        hekatekey_identity::mfa::generate_current_totp_code(&app_secret, chrono_now()).unwrap();
    let verified = http
        .post(format!("{base}/auth/mfa/verify"))
        .json(&serde_json::json!({
            "challengeToken": challenge["challengeToken"],
            "code": code,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(verified.status(), 200, "{}", verified.text().await.unwrap());

    // Erin is disabled in Keycloak and stays so.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM hekatekey_users u JOIN hekatekey_memberships m USING (user_id) \
             WHERE u.email = 'erin@acme.example.test' AND m.suspended_at IS NOT NULL"
        )
        .await,
        1
    );

    // The imported confidential client authenticates under its original
    // Keycloak clientId at the Keycloak-compatible realm token endpoint,
    // with the secret in the body or in HTTP Basic, as Keycloak accepts.
    let token_url = format!("{base}/realms/acme/protocol/openid-connect/token");
    let in_body = reqwest::Client::new()
        .post(&token_url)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", "webapp"),
            ("client_secret", "webapp-test-secret-not-real"),
        ])
        .send()
        .await
        .unwrap();
    let status = in_body.status();
    let body: serde_json::Value = in_body.json().await.unwrap();
    assert_eq!(status, 200, "{body}");
    let claims = json_of(
        &String::from_utf8(
            base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                body["access_token"]
                    .as_str()
                    .unwrap()
                    .split('.')
                    .nth(1)
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(claims["iss"], format!("{base}/realms/acme"), "{claims}");
    assert_eq!(claims["client_id"], "webapp", "{claims}");
    let basic = reqwest::Client::new()
        .post(&token_url)
        .basic_auth("webapp", Some("webapp-test-secret-not-real"))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap();
    assert_eq!(basic.status(), 200, "{}", basic.text().await.unwrap());
    let wrong = reqwest::Client::new()
        .post(&token_url)
        .basic_auth("webapp", Some("not the secret"))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401, "a wrong secret is still refused");

    drop(server);
    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
    db.drop().await;
}

/// What `kc.sh export --dir` writes: each realm in its file, its users in
/// others, with variables the environment has.
#[tokio::test(flavor = "multi_thread")]
async fn import_a_directory_of_realms() {
    let Some(db) = Scratch::create().await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let dir = initialized(&db, free_port());
    let pool = sqlx::PgPool::connect(&db.url).await.unwrap();
    let export = dir.join("export");
    std::fs::create_dir(&export).unwrap();
    let write = |name: &str, body: serde_json::Value| {
        std::fs::write(export.join(name), body.to_string()).unwrap();
    };
    let mut realm: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture()).unwrap()).unwrap();
    let mut users = realm["users"].take();
    let last = users.as_array_mut().unwrap().split_off(2);
    write("acme-realm.json", realm);
    let file = |users: serde_json::Value| serde_json::json!({ "realm": "acme", "users": users });
    write("acme-users-0.json", file(users));
    write("acme-users-1.json", file(last.into()));
    write(
        "acme-federated-users-0.json",
        serde_json::json!({ "realm": "acme", "federatedUsers": [{ "id": "f:x:ana" }] }),
    );
    let shop = serde_json::json!({ "realm": "shop", "clients": [{ "clientId": "web",
        "secret": "${WEB_SECRET}", "name": "${client_web}",
        "redirectUris": ["https://${WEB_HOST:shop.example.test}/cb"] }] });
    write("shop-realm.json", shop.clone());
    let organizations =
        "SELECT count(*) FROM hekatekey_organizations WHERE slug IN ('acme', 'shop')";

    // `acme` is blocked by its wildcard, so `shop` is not written either.
    let import = ["import-keycloak", "--dir", "export", "--format", "json"];
    let (code, text) = run(&import, &dir);
    assert_eq!(code, 3, "{text}");
    assert_eq!(count(&pool, organizations).await, 0);

    let mut import = import.to_vec();
    import.push("--drop-wildcard-redirects");
    let mut dry = import.clone();
    dry.push("--dry-run");
    let (code, text) = run(&dry, &dir);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("WEB_HOST, WEB_SECRET"), "{text}");
    assert!(!text.contains("client_web, "), "{text}");

    import.push("--replace-placeholders");
    let (code, text) = run_with(&import, &dir, &[("WEB_SECRET", "a-secret-for-the-shop")]);
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("a-secret-for-the-shop"), "{text}");
    let reports = text.lines().filter(|line| line.starts_with('{'));
    let reports: Vec<serde_json::Value> = reports.map(json_of).collect();
    assert_eq!(reports.len(), 2, "{text}");
    assert_eq!(reports[0]["realm"], "acme");
    assert_eq!(reports[0]["summary"]["users_created"], 6);
    let told = |report: &serde_json::Value, subject: &str| {
        let findings = report["findings"].as_array().unwrap();
        findings.iter().any(|f| f["subject"] == subject)
    };
    assert!(told(&reports[0], "realm.federatedUsers"), "{text}");
    assert_eq!(reports[1]["generatedSecrets"], serde_json::json!([]));
    assert_eq!(count(&pool, organizations).await, 2);
    let uri = "SELECT count(*) FROM hekatekey_oauth_clients c \
               WHERE strpos(c::text, 'https://shop.example.test/cb') > 0";
    assert_eq!(count(&pool, uri).await, 1);

    // One file with several realms, and what is refused before anything.
    std::fs::write(
        dir.join("two.json"),
        serde_json::json!([shop, { "realm": "bakery" }]).to_string(),
    )
    .unwrap();
    let file = ["import-keycloak", "--realm-file", "two.json"];
    let (code, text) = run(&[&file[..], &["--slug", "x"]].concat(), &dir);
    assert_eq!(code, 1, "{text}");
    let (code, text) = run(&file, &dir);
    assert_eq!(code, 0, "{text}");
    let bakery = "SELECT count(*) FROM hekatekey_organizations WHERE slug = 'bakery'";
    assert_eq!(count(&pool, bakery).await, 1);
    write(
        "other-users-0.json",
        serde_json::json!({ "realm": "other", "users": [] }),
    );
    let (code, text) = run(&import, &dir);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("there is no other-realm.json"), "{text}");
    write(
        "other-realm.json",
        serde_json::json!({ "realm": "another" }),
    );
    let (code, text) = run(&import, &dir);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("of the realm another, not other"), "{text}");

    pool.close().await;
    let _ = std::fs::remove_dir_all(&dir);
    db.drop().await;
}

fn hekatekey_identity_base32(bytes: &[u8]) -> String {
    // RFC 4648 base32 without padding, as authenticator apps use.
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn chrono_now() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}
