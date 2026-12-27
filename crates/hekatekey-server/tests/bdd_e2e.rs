//! Executable Gherkin BDD integration test suite for Hekatekey.
//!
//! Parses the canonical `bdd/features/*.feature` catalog and executes every
//! `@bdd-live` scenario end-to-end against a real Hekatekey HTTP server and
//! scratch PostgreSQL database (`testing::database`). Skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` is unset (catalog parsing always runs).

mod bdd;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use bdd::gherkin;
use bdd::steps;
use bdd::world::BddWorld;

fn features_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bdd/features")
}

async fn run_live_feature(file_name: &str, db_prefix: &str) {
    let path = features_dir().join(file_name);
    let feature = gherkin::parse_file(&path)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
    let live: Vec<_> = feature
        .scenarios
        .into_iter()
        .filter(|s| s.has_tag("bdd-live"))
        .collect();
    assert!(
        !live.is_empty(),
        "expected at least one @bdd-live scenario in {file_name}"
    );

    let registry = steps::register_all();
    for (idx, scenario) in live.iter().enumerate() {
        let label = format!("{db_prefix}_{idx}");
        let Some(mut world) = BddWorld::new(&label).await else {
            return;
        };
        let outcome = registry.run_scenario(scenario, &mut world).await;
        world.cleanup().await;
        if let Err(err) = outcome {
            panic!("{err}");
        }
    }
}

#[test]
fn bdd_catalog_parses_cleanly_and_has_unique_scenarios() {
    let dir = features_dir();
    let features = gherkin::parse_directory(&dir)
        .unwrap_or_else(|e| panic!("Gherkin syntax error in {}: {e}", dir.display()));

    assert!(
        features.len() >= 33,
        "expected at least 33 .feature files in {}, found {}",
        dir.display(),
        features.len()
    );

    let mut total_expanded = 0usize;
    let mut total_live = 0usize;
    let mut seen_names = HashSet::new();

    for feature in &features {
        assert!(
            !feature.scenarios.is_empty(),
            "feature {} has zero scenarios",
            feature.path.display()
        );
        for sc in &feature.scenarios {
            assert!(
                !sc.steps.is_empty(),
                "scenario `{}` in {} has zero steps",
                sc.name,
                feature.path.display()
            );
            for step in &sc.steps {
                assert!(
                    !step.text.trim().is_empty(),
                    "empty step in {}:{}: {}",
                    sc.file.display(),
                    step.line,
                    step.text
                );
            }
            let unique_key = format!("{}::{}", feature.name, sc.name);
            assert!(
                seen_names.insert(unique_key.clone()),
                "duplicate scenario name `{unique_key}` in {}",
                feature.path.display()
            );
            if sc.has_tag("bdd-live") {
                total_live += 1;
            }
            total_expanded += 1;
        }
    }

    assert!(
        total_expanded >= 400,
        "expected at least 400 expanded scenarios across catalog, found {total_expanded}"
    );
    assert!(
        total_live >= 40,
        "expected at least 40 expanded @bdd-live scenarios in PR 1, found {total_live}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_01_auth_and_accounts() {
    run_live_feature("01-authentication-and-accounts.feature", "bdd01").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_02_orgs_invitations_rbac() {
    run_live_feature("02-organizations-invitations-and-rbac.feature", "bdd02").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_06_oauth_pkce_code_replay() {
    run_live_feature("06-oauth-authorization-code-pkce-and-par.feature", "bdd06").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_07_tokens_refresh_introspect_revoke() {
    run_live_feature(
        "07-oauth-tokens-refresh-client-credentials-introspection-revocation.feature",
        "bdd07",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_09_oidc_discovery_jwks() {
    run_live_feature(
        "09-oidc-discovery-jwks-userinfo-and-logout.feature",
        "bdd09",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_10_resources_and_dcr() {
    run_live_feature(
        "10-oauth-sender-constraints-rar-resources-dcr-and-cimd.feature",
        "bdd10",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_11_ai_agents_and_kill_switch() {
    run_live_feature(
        "11-ai-agents-lifecycle-delegation-and-kill-switch.feature",
        "bdd11",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_20_seal_unseal_and_mlkem() {
    run_live_feature(
        "20-operations-lifecycle-seal-keys-and-health.feature",
        "bdd20",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_21_metrics_and_request_id() {
    run_live_feature(
        "21-telemetry-metrics-audit-cors-headers-and-ui.feature",
        "bdd21",
    )
    .await;
}
