//! The `hekatekey` binary end to end: `serve` refuses an uninitialized
//! database, `init --seed` initializes it once and exits 2 the second time,
//! and `serve --unseal-passphrase-file` starts unsealed and answers.
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set (only this test
//! reads it; the binary is given the URL with `--database-url`).

use std::path::Path;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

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
    let mut server = Command::new(BIN)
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
        .stderr(Stdio::null())
        .spawn()
        .expect("start serve");
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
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

    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
    db.drop().await;
}
