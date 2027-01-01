//! `hekatekey import-keycloak`: migrate Keycloak realms (what `kc.sh export`
//! writes, or the admin console's partial export) into organizations of an
//! initialized database. See docs/migrating-from-keycloak.md.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use hekatekey_identity::keycloak_import::{
    generate_secret, plan_import, Finding, ImportOptions, ImportPlan, ImportRun, ImportSummary,
    Severity, TotpSeeds,
};
use hekatekey_identity::role::Role;
use hekatekey_identity::seal::RootKey;
use hekatekey_identity::storage::Storage;
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use hekatekey_server::setup::{self, NotReady};

use crate::backend;
use crate::cli::{ImportKeycloakArgs, ReportFormat};
use crate::config::{database_url, unseal_provider_from_files};
use crate::realm_files::{Reader, Realm};

/// Exit status when the report has errors (nothing was written).
pub const EXIT_BLOCKED: u8 = 3;

fn parse_role_map(raw: &[String]) -> Result<BTreeMap<String, Role>, String> {
    let mut map = BTreeMap::new();
    for entry in raw {
        let (keycloak, hekatekey) = entry.split_once('=').ok_or_else(|| {
            format!("--map-role {entry:?}: expected <keycloak-role>=<hekatekey-role>")
        })?;
        let role = match hekatekey.trim() {
            "owner" => Role::Owner,
            "admin" => Role::Admin,
            "member" => Role::Member,
            "viewer" => Role::Viewer,
            other => {
                return Err(format!(
                    "--map-role {entry:?}: {other:?} is not owner, admin, member or viewer"
                ))
            }
        };
        map.insert(keycloak.trim().to_string(), role);
    }
    Ok(map)
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "ERROR",
        Severity::Skipped => "skipped",
        Severity::Unmapped => "unmapped",
        Severity::Changed => "changed",
        Severity::Info => "info",
    }
}

fn print_findings(findings: &[Finding]) {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by_key(|f| f.severity);
    for f in sorted {
        println!(
            "  [{}] {}: {}",
            severity_label(f.severity),
            f.subject,
            f.message
        );
    }
}

fn print_plan(plan: &ImportPlan) {
    println!(
        "Keycloak realm {:?} -> organization {:?} (slug {:?})",
        plan.realm, plan.display_name, plan.slug
    );
    println!(
        "  {} client(s), {} client scope(s), {} user(s), {} group(s), {} role(s)",
        plan.clients.len() + plan.saml_clients.len(),
        plan.client_scopes.len(),
        plan.users.len(),
        plan.groups.len(),
        plan.roles.len()
    );
    for client in &plan.clients {
        println!(
            "  client {} -> {}",
            client.keycloak_client_id, client.client_id
        );
    }
    for client in &plan.saml_clients {
        println!("  SAML client {}", client.keycloak_client_id);
    }
}

fn print_summary(summary: &ImportSummary) {
    let verb = if summary.dry_run {
        "Would import"
    } else {
        "Imported"
    };
    println!(
        "{verb} into organization {}{}:",
        summary.org_id,
        if summary.organization_created {
            " (new)"
        } else {
            ""
        }
    );
    println!(
        "  clients: {} created, {} updated",
        summary.clients_created, summary.clients_updated
    );
    println!(
        "  users: {} created, {} updated, {} existing accounts linked",
        summary.users_created, summary.users_updated, summary.users_linked
    );
    println!(
        "  passwords: {} imported (rehashed to Argon2id at first sign-in), {} kept (changed since the last import)",
        summary.passwords_imported, summary.passwords_kept
    );
    println!(
        "  second factors: {} TOTP devices, {} passkeys, recovery codes of {} users",
        summary.totp_imported, summary.passkeys_imported, summary.recovery_codes_imported
    );
    println!("  service accounts: {}", summary.service_accounts);
    println!("  client scopes: {}", summary.client_scopes);
    println!("  directories: {} created", summary.directories_created);
    println!("  groups: {}, roles: {}", summary.groups, summary.roles);
    if summary.dry_run {
        println!("Dry run: nothing was written.");
    }
    for secret in &summary.generated_secrets {
        println!(
            "  new secret for {} ({}): {}   <- shown once",
            secret.keycloak_client_id, secret.client_id, secret.secret
        );
    }
}

async fn root_key(
    storage: &Storage,
    passphrase_file: &Path,
    ml_kem_seed_file: Option<&Path>,
) -> Result<RootKey, String> {
    let provider = unseal_provider_from_files(passphrase_file, ml_kem_seed_file)?;
    let sealed = storage
        .seal
        .get()
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| NotReady::NotInitialized.to_string())?;
    provider
        .unseal(&sealed)
        .await
        .map_err(|e| format!("unsealing: {e}"))
}

/// The realms of the files.
fn read_realms(args: &ImportKeycloakArgs) -> Result<Vec<Realm>, String> {
    let environment = |name: &str| std::env::var(name).ok();
    let mut reader = Reader::default();
    if args.replace_placeholders {
        reader.lookup = Some(&environment);
    }
    match (&args.realm_file, &args.dir) {
        (_, Some(dir)) => reader.directory(dir),
        (Some(file), None) => reader.file(file),
        (None, None) => Err("--realm-file or --dir is needed".to_string()),
    }
}

/// What to say of the variables a realm still has.
fn kept_variables(realm: &Realm, replaced: bool) -> Option<Finding> {
    let names: Vec<&str> = realm.variables.iter().map(String::as_str).collect();
    let why = if replaced {
        "not set, and kept as they are"
    } else {
        "kept as they are: --replace-placeholders replaces them"
    };
    (!names.is_empty()).then(|| Finding {
        severity: Severity::Changed,
        subject: "variables".to_string(),
        message: format!("{}: {why}", names.join(", ")),
    })
}

pub async fn import_keycloak(args: ImportKeycloakArgs) -> Result<ExitCode, String> {
    let realms = read_realms(&args)?;
    if realms.len() > 1 && (args.slug.is_some() || args.apply_global_settings) {
        return Err("--slug and --apply-global-settings are for one realm".to_string());
    }
    let options = ImportOptions {
        drop_wildcard_redirects: args.drop_wildcard_redirects,
        role_map: parse_role_map(&args.map_role)?,
        slug: args.slug.clone(),
    };
    let mut plans = Vec::new();
    for realm in &realms {
        let mut plan = plan_import(&realm.export, &options, &mut generate_secret);
        let kept = kept_variables(realm, args.replace_placeholders);
        plan.findings.extend(kept);
        plans.push(plan);
    }

    let (config_path, config) = crate::config::load(args.database.config.as_deref())?;
    let url = database_url(args.database.database_url.as_deref(), &config)?;
    let outbound = config.outbound.build(config_path.as_deref())?;
    let storage = backend::open(&url, 2, &outbound).await?;
    let Some(importer) = storage.keycloak_importer.clone() else {
        return Err("this storage backend cannot import a Keycloak realm".to_string());
    };
    match setup::ensure_initialized(&storage).await {
        Ok(()) => {}
        Err(NotReady::NotInitialized) => return Err(NotReady::NotInitialized.to_string()),
        Err(e) => return Err(e.to_string()),
    }

    // Of several realms, none is written if one cannot be.
    let blocked: Vec<&ImportPlan> = plans.iter().filter(|plan| plan.is_blocked()).collect();
    if !blocked.is_empty() {
        for plan in blocked {
            match args.format {
                ReportFormat::Json => println!(
                    "{}",
                    serde_json::json!({
                        "blocked": true, "realm": plan.realm, "findings": plan.findings,
                    })
                ),
                ReportFormat::Text => {
                    print_plan(plan);
                    println!("Refused: nothing was written.");
                    print_findings(&plan.findings);
                }
            }
        }
        return Ok(ExitCode::from(EXIT_BLOCKED));
    }

    let settings = hekatekey_server::settings::SettingsCache::with_storage(&storage)
        .snapshot()
        .await
        .map_err(|e| format!("reading the settings: {e}"))?
        .global();
    let policy = hekatekey_server::clients::administrator_policy(&settings);
    let root = match &args.unseal_passphrase_file {
        Some(path) => {
            Some(root_key(&storage, path, args.unseal_ml_kem_seed_file.as_deref()).await?)
        }
        None => None,
    };
    let totp_seeds = match &root {
        Some(root) => {
            let seeds = TotpSeedKeeper::default();
            seeds.install_key(&root.totp_seed_key());
            TotpSeeds::Sealed(Arc::new(seeds))
        }
        None => TotpSeeds::AsTheyCame,
    };
    let run = ImportRun {
        dry_run: args.dry_run,
        apply_global_settings: args.apply_global_settings,
        kek: root.map(|root| Arc::new(root.key_encryption_key())),
        ..ImportRun::new(totp_seeds)
    };
    // Each is told as soon as it is written: a new secret is shown once.
    for plan in &plans {
        let summary = importer.import(plan, &policy, &run).await;
        let summary = summary.map_err(|e| format!("importing the realm {}: {e}", plan.realm))?;
        report(plan, &summary, args.format);
    }
    Ok(ExitCode::SUCCESS)
}

fn report(plan: &ImportPlan, summary: &ImportSummary, format: ReportFormat) {
    let mut findings = plan.findings.clone();
    findings.extend(summary.findings.iter().cloned());
    match format {
        ReportFormat::Json => {
            let secrets: Vec<serde_json::Value> = summary
                .generated_secrets
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "keycloakClientId": s.keycloak_client_id,
                        "clientId": s.client_id,
                        "secret": s.secret,
                    })
                })
                .collect();
            let clients: Vec<serde_json::Value> = plan
                .clients
                .iter()
                .map(|c| serde_json::json!({ "keycloakClientId": c.keycloak_client_id, "clientId": c.client_id }))
                .collect();
            println!(
                "{}",
                serde_json::json!({
                    "blocked": false,
                    "realm": plan.realm,
                    "slug": plan.slug,
                    "summary": summary,
                    "clients": clients,
                    "generatedSecrets": secrets,
                    "findings": findings,
                })
            );
        }
        ReportFormat::Text => {
            print_plan(plan);
            print_summary(summary);
            println!("Report:");
            print_findings(&findings);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_map_parses_and_refuses_super_admin() {
        let map = parse_role_map(&["app-admin=admin".to_string()]).unwrap();
        assert_eq!(map.get("app-admin"), Some(&Role::Admin));
        assert!(parse_role_map(&["x=super_admin".to_string()]).is_err());
        assert!(parse_role_map(&["x".to_string()]).is_err());
    }
}
