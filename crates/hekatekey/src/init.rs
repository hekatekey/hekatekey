//! `hekatekey init`: migrate an empty database, create the first platform
//! operator and organization, store the initial settings, provision what a
//! seed file lists, and seal the root key.

use std::io::{BufRead, IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hekatekey_identity::seal::{
    HybridMlKem768KeyProvider, KeyProvider, MlKem768Keypair, PassphraseKdfParams,
    PassphraseKeyProvider,
};
use hekatekey_server::setup::{self, InitRequest, InitResult};
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::backend;
use crate::cli::{InitArgs, RootKeyProviderArg};
use crate::config::{
    database_url, parse_json, parse_toml, read_secret_file, read_secret_file_zeroizing,
};

/// Exit status of `hekatekey init` when the database was already
/// initialized (nothing was changed).
pub const EXIT_ALREADY_INITIALIZED: u8 = 2;

/// The `--seed` file.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Seed {
    operator: SeedOperator,
    organization: SeedOrganization,
    /// The initial global settings document (see docs/configuration.md).
    #[serde(default)]
    settings: Option<serde_json::Value>,
    /// Relative to the seed file.
    #[serde(default)]
    unseal_passphrase_file: Option<PathBuf>,
    /// Optional 64-byte ML-KEM-768 private seed file (relative to the seed
    /// file) for post-quantum hybrid root-key sealing.
    #[serde(default)]
    unseal_ml_kem_seed_file: Option<PathBuf>,
    /// More organizations.
    #[serde(default)]
    organizations: Vec<SeedOrganization>,
    /// More accounts; they join organizations through `members`.
    #[serde(default)]
    users: Vec<SeedOperator>,
    /// APIs tokens may be issued for (RFC 8707).
    #[serde(default)]
    resources: Vec<SeedResource>,
    /// OAuth clients.
    #[serde(default)]
    clients: Vec<SeedClient>,
}

/// An account: the operator, or one of `users`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedOperator {
    email: String,
    /// Inline password; prefer `password_file`.
    #[serde(default)]
    password: Option<String>,
    /// Relative to the seed file.
    #[serde(default)]
    password_file: Option<PathBuf>,
    #[serde(default)]
    display_name: Option<String>,
}

impl std::fmt::Debug for SeedOperator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedOperator")
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}

impl SeedOperator {
    fn password(&self, seed_path: &Path, what: &str) -> Result<String, String> {
        match (&self.password, &self.password_file) {
            (Some(password), None) => Ok(password.clone()),
            (None, Some(file)) => read_secret_file(&relative_to(seed_path, file), "password"),
            _ => Err(format!(
                "the seed's {what} needs exactly one of `password` or `password_file`"
            )),
        }
    }
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct SeedOrganization {
    name: String,
    #[serde(default)]
    id: Option<Uuid>,
    /// Members: the operator's or a `users` entry's email, and a role
    /// (`owner`, `admin`, `member`, `viewer`). The operator owns the first
    /// organization already; every other organization needs an owner.
    #[serde(default)]
    members: Vec<SeedMember>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct SeedMember {
    email: String,
    role: String,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct SeedResource {
    /// The resource indicator, e.g. `https://api.example.com`.
    resource: String,
    name: String,
    /// The id or name of a seeded organization. Default: every
    /// organization.
    #[serde(default)]
    organization: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedClient {
    /// `wsc_` and 22 base64url characters. Default: a fresh one (printed).
    #[serde(default)]
    client_id: Option<String>,
    /// The id or name of a seeded organization. Default: the first one.
    #[serde(default)]
    organization: Option<String>,
    /// RFC 7591 client metadata (`redirect_uris`, `grant_types`, ...).
    metadata: serde_json::Value,
    /// The client secret (at least 32 characters) for the secret-based
    /// authentication methods. Relative to the seed file.
    #[serde(default)]
    client_secret_file: Option<PathBuf>,
    /// The provider's policy (`firstParty`, `allOrganizations`, ...).
    #[serde(default)]
    policy: Option<serde_json::Value>,
}

impl std::fmt::Debug for SeedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedClient")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

fn members(members: Vec<SeedMember>) -> Vec<setup::SeedMember> {
    members
        .into_iter()
        .map(|member| setup::SeedMember {
            email: member.email,
            role: member.role,
        })
        .collect()
}

/// The seed's `organizations`, `users`, `resources` and `clients`, with
/// every file it names read.
fn provisioning(
    path: &Path,
    first_organization_members: Vec<SeedMember>,
    organizations: Vec<SeedOrganization>,
    users: Vec<SeedOperator>,
    resources: Vec<SeedResource>,
    clients: Vec<SeedClient>,
) -> Result<setup::Provisioning, String> {
    let mut accounts = Vec::new();
    for (index, user) in users.into_iter().enumerate() {
        let password = user.password(path, &format!("users[{index}]"))?;
        accounts.push(setup::SeedAccount {
            email: user.email,
            password,
            display_name: user.display_name,
        });
    }
    let mut seeded_clients = Vec::new();
    for client in clients {
        let secret = client
            .client_secret_file
            .as_deref()
            .map(|file| read_secret_file(&relative_to(path, file), "client secret"))
            .transpose()?;
        seeded_clients.push(setup::SeedClient {
            client_id: client.client_id,
            organization: client.organization,
            metadata: client.metadata,
            secret,
            policy: client.policy.unwrap_or(serde_json::Value::Null),
        });
    }
    Ok(setup::Provisioning {
        first_organization_members: members(first_organization_members),
        organizations: organizations
            .into_iter()
            .map(|organization| setup::SeedOrganization {
                id: organization.id,
                name: organization.name,
                members: members(organization.members),
            })
            .collect(),
        accounts,
        resources: resources
            .into_iter()
            .map(|resource| setup::SeedResource {
                resource: resource.resource,
                name: resource.name,
                organization: resource.organization,
            })
            .collect(),
        clients: seeded_clients,
    })
}

fn parse_seed(path: &Path, raw: &str) -> Result<Seed, String> {
    let is_json = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    if is_json {
        parse_json(raw).map_err(|e| format!("{}: {e}", path.display()))
    } else {
        parse_toml(raw).map_err(|e| format!("{}: {e}", path.display()))
    }
}

fn relative_to(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.parent().unwrap_or(Path::new(".")).join(path)
    }
}

fn prompt_line(label: &str) -> Result<String, String> {
    print!("{label}: ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim().to_string())
}

fn prompt_secret_twice(label: &str) -> Result<String, String> {
    loop {
        let first = rpassword::prompt_password(format!("{label}: ")).map_err(|e| e.to_string())?;
        let second =
            rpassword::prompt_password(format!("{label} (again): ")).map_err(|e| e.to_string())?;
        if first == second {
            return Ok(first);
        }
        eprintln!("they do not match; try again");
    }
}

fn request_from_seed(
    path: &Path,
    seed: Seed,
    passphrase_flag: Option<&Path>,
    ml_kem_seed_flag: Option<&Path>,
) -> Result<(InitRequest, Option<Zeroizing<String>>), String> {
    let password = seed.operator.password(path, "[operator]")?;
    let passphrase = match (passphrase_flag, &seed.unseal_passphrase_file) {
        (Some(file), _) => read_secret_file_zeroizing(file, "unseal passphrase")?,
        (None, Some(file)) => {
            read_secret_file_zeroizing(&relative_to(path, file), "unseal passphrase")?
        }
        (None, None) => {
            if !std::io::stdin().is_terminal() {
                return Err(
                    "no unseal passphrase: pass --unseal-passphrase-file or set \
                     `unseal_passphrase_file` in the seed"
                        .to_string(),
                );
            }
            Zeroizing::new(prompt_secret_twice("Unseal passphrase")?)
        }
    };
    let ml_kem_seed = match (ml_kem_seed_flag, &seed.unseal_ml_kem_seed_file) {
        (Some(file), _) => Some(read_secret_file_zeroizing(file, "ML-KEM-768 seed")?),
        (None, Some(file)) => Some(read_secret_file_zeroizing(
            &relative_to(path, file),
            "ML-KEM-768 seed",
        )?),
        (None, None) => None,
    };
    let provisioning = provisioning(
        path,
        seed.organization.members,
        seed.organizations,
        seed.users,
        seed.resources,
        seed.clients,
    )?;
    Ok((
        InitRequest {
            operator_email: seed.operator.email,
            operator_password: password,
            operator_display_name: seed.operator.display_name,
            organization_name: seed.organization.name,
            organization_id: seed.organization.id,
            settings: seed.settings.unwrap_or_else(|| serde_json::json!({})),
            unseal_passphrase: passphrase.to_string(),
            kdf: PassphraseKdfParams::default(),
            provisioning,
        },
        ml_kem_seed,
    ))
}

fn build_init_provider(
    kind: Option<RootKeyProviderArg>,
    passphrase: &str,
    ml_kem_seed: Option<&Zeroizing<String>>,
) -> Result<Box<dyn KeyProvider>, String> {
    let resolved = match (kind, ml_kem_seed.is_some()) {
        (Some(explicit), _) => explicit,
        (None, true) => RootKeyProviderArg::HybridMlKem768,
        (None, false) => RootKeyProviderArg::Passphrase,
    };
    match resolved {
        RootKeyProviderArg::Passphrase => {
            if ml_kem_seed.is_some() {
                return Err(
                    "`--root-key-provider passphrase` cannot be combined with an ML-KEM-768 seed file; \
                     use `--root-key-provider hybrid-ml-kem-768`"
                        .to_string(),
                );
            }
            let provider = PassphraseKeyProvider::new(passphrase).map_err(|e| e.to_string())?;
            Ok(Box::new(provider))
        }
        RootKeyProviderArg::HybridMlKem768 => {
            let Some(seed_raw) = ml_kem_seed else {
                return Err(
                    "`--root-key-provider hybrid-ml-kem-768` requires `--unseal-ml-kem-seed-file` \
                     (or `unseal_ml_kem_seed_file` in the seed)"
                        .to_string(),
                );
            };
            let keypair = MlKem768Keypair::from_seed_str(seed_raw).map_err(|e| e.to_string())?;
            let provider =
                HybridMlKem768KeyProvider::new(passphrase, keypair).map_err(|e| e.to_string())?;
            Ok(Box::new(provider))
        }
    }
}

fn request_interactively(passphrase_flag: Option<&Path>) -> Result<InitRequest, String> {
    if !std::io::stdin().is_terminal() {
        return Err(
            "stdin is not a terminal: pass --seed <file> for unattended initialization".to_string(),
        );
    }
    println!("Initializing Hekatekey. This creates the first platform operator and organization.");
    let email = prompt_line("Operator email")?;
    let display_name = prompt_line("Operator name (optional)")?;
    let password = prompt_secret_twice("Operator password")?;
    let organization = prompt_line("First organization name")?;
    let issuer =
        prompt_line("URL this server is reached at (token issuer), e.g. https://id.example.com")?;
    let public_url = prompt_line("URL of the web application for email links (optional)")?;
    let passphrase = match passphrase_flag {
        Some(file) => read_secret_file(file, "unseal passphrase")?,
        None => {
            println!(
                "Choose the unseal passphrase. Every server start needs it, and it cannot be \
                 recovered: without it no token can be issued."
            );
            prompt_secret_twice("Unseal passphrase")?
        }
    };
    let mut settings = serde_json::json!({ "issuer": issuer });
    if !public_url.is_empty() {
        settings["publicUrl"] = serde_json::Value::String(public_url);
    }
    Ok(InitRequest {
        operator_email: email,
        operator_password: password,
        operator_display_name: Some(display_name).filter(|name| !name.is_empty()),
        organization_name: organization,
        organization_id: None,
        settings,
        unseal_passphrase: passphrase,
        kdf: PassphraseKdfParams::default(),
        provisioning: setup::Provisioning::default(),
    })
}

pub async fn init(args: InitArgs) -> Result<ExitCode, String> {
    let (config_path, config) = crate::config::load(args.database.config.as_deref())?;
    let url = database_url(args.database.database_url.as_deref(), &config)?;
    let outbound = config.outbound.build(config_path.as_deref())?;
    if args.create_table
        && url
            .split_once("://")
            .is_some_and(|(s, _)| s.eq_ignore_ascii_case("dynamodb"))
    {
        backend::ensure_dynamodb_table(&url).await?;
    }
    let storage = backend::open(&url, 2, &outbound).await?;
    // Checked before asking anything, so a second run does not prompt.
    if storage
        .installer
        .is_initialized()
        .await
        .map_err(|e| e.to_string())?
    {
        eprintln!(
            "hekatekey: this database is already initialized; nothing was changed. \
             Start the server with `hekatekey serve`."
        );
        return Ok(ExitCode::from(EXIT_ALREADY_INITIALIZED));
    }
    let (request, ml_kem_seed) = match &args.seed {
        Some(path) => {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("reading {}: {e}", path.display()))?;
            let seed = parse_seed(path, &raw)?;
            request_from_seed(
                path,
                seed,
                args.unseal_passphrase_file.as_deref(),
                args.unseal_ml_kem_seed_file.as_deref(),
            )?
        }
        None => {
            let req = request_interactively(args.unseal_passphrase_file.as_deref())?;
            let seed = args
                .unseal_ml_kem_seed_file
                .as_deref()
                .map(|p| read_secret_file_zeroizing(p, "ML-KEM-768 seed"))
                .transpose()?;
            (req, seed)
        }
    };
    let provider = build_init_provider(
        args.root_key_provider,
        &request.unseal_passphrase,
        ml_kem_seed.as_ref(),
    )?;
    match setup::initialize_with_provider(&storage, request, provider.as_ref()).await {
        Ok(InitResult::Initialized {
            operator_id,
            org_id,
            clients,
        }) => {
            println!("Initialized.");
            println!("  operator:     {operator_id}");
            println!("  organization: {org_id}");
            for client_id in clients {
                println!("  client:       {client_id}");
            }
            println!("Start the server with `hekatekey serve`; it starts sealed unless given --unseal-passphrase-file.");
            Ok(ExitCode::SUCCESS)
        }
        Ok(InitResult::AlreadyInitialized) => {
            eprintln!("hekatekey: this database is already initialized; nothing was changed.");
            Ok(ExitCode::from(EXIT_ALREADY_INITIALIZED))
        }
        Err(e) => Err(format!("initialization failed, nothing was written: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_parse_as_toml_or_json() {
        let toml_seed = r#"
            unseal_passphrase_file = "passphrase.txt"

            [operator]
            email = "ops@example.com"
            password_file = "password.txt"

            [organization]
            name = "Example"

            [settings]
            issuer = "https://id.example.com"
            scopeCatalog = ["reports:read"]

            [settings.lockout]
            maxFailures = 3
        "#;
        let seed = parse_seed(Path::new("/etc/hekatekey/seed.toml"), toml_seed).unwrap();
        assert_eq!(seed.operator.email, "ops@example.com");
        let settings = seed.settings.unwrap();
        assert_eq!(settings["lockout"]["maxFailures"], 3);
        assert_eq!(settings["scopeCatalog"][0], "reports:read");
        assert_eq!(
            relative_to(
                Path::new("/etc/hekatekey/seed.toml"),
                seed.unseal_passphrase_file.as_deref().unwrap()
            ),
            PathBuf::from("/etc/hekatekey/passphrase.txt")
        );

        let json_seed = r#"{
            "operator": { "email": "ops@example.com", "password": "correct horse" },
            "organization": { "name": "Example", "id": "0192f000-0000-7000-8000-000000000001" }
        }"#;
        let seed = parse_seed(Path::new("seed.json"), json_seed).unwrap();
        assert!(seed.organization.id.is_some());
        assert!(seed.settings.is_none());

        assert!(parse_seed(
            Path::new("seed.toml"),
            "[operator]\nemail = \"a@b.co\"\nrole = \"x\""
        )
        .is_err());
    }

    #[test]
    fn a_seed_provisions_organizations_users_resources_and_clients() {
        let dir = std::env::temp_dir().join(format!("hekatekey-seed-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("victor.txt"), "victor-password\n").unwrap();
        std::fs::write(dir.join("client-secret.txt"), "s".repeat(40) + "\n").unwrap();
        let path = dir.join("seed.toml");
        let seed = parse_seed(
            &path,
            r#"
            [operator]
            email = "ops@example.com"
            password = "operator-password"

            [organization]
            name = "Acme"
            members = [{ email = "victor@example.com", role = "viewer" }]

            [[organizations]]
            name = "Ops"
            members = [{ email = "ops@example.com", role = "owner" }]

            [[users]]
            email = "victor@example.com"
            password_file = "victor.txt"

            [[resources]]
            resource = "https://app.example.com/api"
            name = "App API"

            [[clients]]
            client_id = "wsc_AAAAAAAAAAAAAAAAAAAAAA"
            client_secret_file = "client-secret.txt"
            policy = { firstParty = true, allOrganizations = true }
            [clients.metadata]
            client_name = "App"
            redirect_uris = ["https://app.example.com/callback"]
            "#,
        )
        .unwrap();
        let (request, ml_kem_seed) =
            request_from_seed(&path, seed, Some(&dir.join("victor.txt")), None).unwrap();
        assert!(ml_kem_seed.is_none());
        let provisioning = &request.provisioning;
        assert_eq!(provisioning.first_organization_members.len(), 1);
        assert_eq!(provisioning.organizations[0].members[0].role, "owner");
        assert_eq!(provisioning.accounts[0].password, "victor-password");
        assert_eq!(provisioning.resources[0].name, "App API");
        let client = &provisioning.clients[0];
        assert_eq!(client.secret.as_deref(), Some("s".repeat(40).as_str()));
        assert_eq!(client.policy["allOrganizations"], true);
        assert_eq!(client.metadata["client_name"], "App");

        let unknown = parse_seed(
            &path,
            "[operator]\nemail = \"a@b.co\"\npassword = \"x\"\n[organization]\nname = \"X\"\n\
             [[clients]]\nmetadata = {}\nclient_secret = \"inline\"\n",
        );
        assert!(
            unknown.is_err(),
            "a client secret only ever comes from a file"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_seed_needs_exactly_one_password_source() {
        let seed = parse_seed(
            Path::new("seed.json"),
            r#"{ "operator": { "email": "a@b.co" }, "organization": { "name": "X" } }"#,
        )
        .unwrap();
        let error = request_from_seed(Path::new("seed.json"), seed, None, None)
            .err()
            .unwrap();
        assert!(error.contains("exactly one"), "{error}");
    }

    #[test]
    fn a_seed_operator_never_prints_its_password() {
        let seed = parse_seed(
            Path::new("seed.json"),
            r#"{ "operator": { "email": "a@b.co", "password": "hunter2hunter2" }, "organization": { "name": "X" } }"#,
        )
        .unwrap();
        assert!(!format!("{seed:?}").contains("hunter2"));
    }

    #[test]
    fn hybrid_ml_kem_768_init_provider_builds_and_validates() {
        let kp = MlKem768Keypair::generate();
        let hex_seed = kp.seed_hex();
        let provider = build_init_provider(
            Some(RootKeyProviderArg::HybridMlKem768),
            "correct horse battery staple",
            Some(&hex_seed),
        )
        .unwrap();
        assert_eq!(
            provider.kind(),
            hekatekey_identity::seal::HYBRID_ML_KEM_768_PROVIDER
        );

        // Implicit hybrid selection when seed is provided without explicit flag.
        let implicit =
            build_init_provider(None, "correct horse battery staple", Some(&hex_seed)).unwrap();
        assert_eq!(
            implicit.kind(),
            hekatekey_identity::seal::HYBRID_ML_KEM_768_PROVIDER
        );

        // Missing seed with explicit hybrid flag is refused.
        assert!(build_init_provider(
            Some(RootKeyProviderArg::HybridMlKem768),
            "correct horse battery staple",
            None
        )
        .is_err());

        // Explicit passphrase combined with seed is refused.
        assert!(build_init_provider(
            Some(RootKeyProviderArg::Passphrase),
            "correct horse battery staple",
            Some(&hex_seed)
        )
        .is_err());
    }
}
