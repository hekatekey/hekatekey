//! The `hekatekey` binary end to end: `serve` refuses an uninitialized
//! database, `init --seed` initializes it once and exits 2 the second time,
//! and `serve --unseal-passphrase-file` starts unsealed and answers; the
//! `[outbound]` section reaches the database and the outbound requests.
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set (only this test
//! reads it; the binary is given the URL with `--database-url`).

mod support;

use std::path::Path;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::Duration;

use hekatekey_server::testing::tls::{acceptor, TestProxy};
use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

use support::Server;

const BIN: &str = env!("CARGO_BIN_EXE_hekatekey");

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
        let name = format!("hekatekey_test_cli_{}", Uuid::new_v4().simple());
        let mut conn = admin.connect().await.expect("admin connection");
        sqlx::query(&format!("CREATE DATABASE \"{name}\""))
            .execute(&mut conn)
            .await
            .expect("create database");
        // Same server and credentials, other database.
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
    let output = Command::new(BIN)
        .args(args)
        .current_dir(dir)
        .env_clear()
        .output()
        .expect("run hekatekey");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code().unwrap_or(-1), text)
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Either test may be the first to need the TLS provider.
fn client() -> reqwest::ClientBuilder {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    reqwest::Client::builder()
}

#[tokio::test(flavor = "multi_thread")]
async fn init_once_then_serve() {
    let Some(db) = Scratch::create().await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let dir = std::env::temp_dir().join(format!("hekatekey-cli-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = free_port();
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
    // Only `database_url` is allowed in the configuration file.
    std::fs::write(
        dir.join("hekatekey.toml"),
        format!("database_url = \"{}\"\n", db.url),
    )
    .unwrap();

    // Uninitialized: serve refuses, pointing at init.
    let (code, text) = run(&["serve", "--bind", &format!("127.0.0.1:{port}")], &dir);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("hekatekey init"), "{text}");

    // A configuration file with anything else is refused.
    std::fs::write(
        dir.join("bad.toml"),
        format!("database_url = \"{}\"\nissuer = \"x\"\n", db.url),
    )
    .unwrap();
    let (code, text) = run(&["serve", "--config", "bad.toml"], &dir);
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("every other setting lives in the database"),
        "{text}"
    );

    // Init once (the URL from hekatekey.toml), then refuse with exit 2.
    let (code, text) = run(&["init", "--seed", "seed.toml"], &dir);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("Initialized"), "{text}");
    let (code, text) = run(
        &["init", "--seed", "seed.toml", "--database-url", &db.url],
        &dir,
    );
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("already initialized"), "{text}");

    // Serve, unsealed from the passphrase file.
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
    let base = format!("http://127.0.0.1:{port}");
    let client = client().cookie_store(true).build().unwrap();
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(response) = client.get(format!("{base}/healthz")).send().await {
            if response.status() == 200 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "the server answered /healthz");
    assert_eq!(
        client
            .get(format!("{base}/readyz"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let metadata: serde_json::Value = client
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["issuer"], base);
    let login = client
        .post(format!("{base}/auth/login"))
        .json(&serde_json::json!({ "email": "ops@example.com", "password": "operator password 1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let token = client
        .post(format!("{base}/auth/token"))
        .send()
        .await
        .unwrap();
    assert_eq!(token.status(), 200, "unsealed at start");

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
    db.drop().await;
}

/// The database at `url` behind TLS with a certificate for `localhost`
/// from a private CA (DER, returned with the new URL, `verify-full`).
async fn behind_private_tls(url: &str) -> (Vec<u8>, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (ca_der, acceptor) = acceptor(&["localhost"], false);
    let mut url = url::Url::parse(url).unwrap();
    let database = (
        url.host_str().unwrap_or("127.0.0.1").to_string(),
        url.port().unwrap_or(5432),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    url.set_host(Some("localhost")).unwrap();
    url.set_port(Some(listener.local_addr().unwrap().port()))
        .unwrap();
    url.set_query(Some("sslmode=verify-full"));
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let (acceptor, database) = (acceptor.clone(), database.clone());
            tokio::spawn(async move {
                // SSLRequest, answered with "yes".
                let mut request = [0u8; 8];
                client.read_exact(&mut request).await.unwrap();
                client.write_all(b"S").await.unwrap();
                let Ok(mut client) = acceptor.accept(client).await else {
                    return;
                };
                let mut server = tokio::net::TcpStream::connect(database).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    (ca_der, url.into())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_outbound_section_reaches_the_database_and_the_proxy_the_environment_does_not() {
    let Some(db) = Scratch::create().await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let dir = std::env::temp_dir().join(format!("hekatekey-out-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(dir.join("ca.d")).unwrap();
    let (ca_der, url) = behind_private_tls(&db.url).await;
    let (configured, environment) = (TestProxy::start(None).await, TestProxy::start(None).await);
    let port = free_port();
    std::fs::write(
        dir.join("ca.d/corporate.crt"),
        hekatekey_server::outbound::to_pem(&[ca_der.into()]),
    )
    .unwrap();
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
signup = "open"

[settings.passwordPolicy]
hibpCheckEnabled = true
"#
        ),
    )
    .unwrap();

    // The database's certificate comes from a CA nobody told us about.
    let config = dir.join("hekatekey.toml");
    std::fs::write(&config, format!("database_url = \"{url}\"\n")).unwrap();
    let (code, text) = run(&["init", "--seed", "seed.toml"], &dir);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("connecting to the database"), "{text}");

    std::fs::write(
        &config,
        format!(
            "database_url = \"{url}\"\n\n[outbound]\ntrusted_ca_paths = [\"ca.d\"]\n\
             proxy_mappings = ['api\\.pwnedpasswords\\.com;http://127.0.0.1:{}']\n",
            configured.port
        ),
    )
    .unwrap();
    let (code, text) = run(&["init", "--seed", "seed.toml"], &dir);
    assert_eq!(code, 0, "{text}");

    let elsewhere = format!("http://127.0.0.1:{}", environment.port);
    let bind = format!("127.0.0.1:{port}");
    let server = Server::start(
        Command::new(BIN)
            .args(["serve", "--bind", &bind])
            .args(["--unseal-passphrase-file", "passphrase"])
            .current_dir(&dir)
            .env_clear()
            .envs(
                ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "https_proxy"].map(|k| (k, &elsewhere)),
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    );
    let client = client().no_proxy().build().unwrap();
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(response) = client.get(format!("http://{bind}/readyz")).send().await {
            if response.status() == 200 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "the server answered /readyz");

    // Choosing a password asks the breached-password service, which the
    // proxy refuses here: the check fails open.
    let signup = client
        .post(format!("http://{bind}/auth/signup"))
        .json(&serde_json::json!({ "email": "ada@example.com",
            "password": "an unusual passphrase 7", "organizationName": "Acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(signup.status(), 201);
    let heads = configured.heads();
    assert_eq!(heads.len(), 1);
    assert!(
        heads[0].starts_with("CONNECT api.pwnedpasswords.com:443 "),
        "{}",
        heads[0]
    );
    assert!(environment.heads().is_empty(), "the environment is ignored");

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
    db.drop().await;
}
