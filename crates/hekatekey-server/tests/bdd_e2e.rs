//! Executable Gherkin BDD integration test suite for Hekatekey.
//!
//! Parses the canonical `bdd/features/*.feature` catalog and executes every
//! `@bdd-live` scenario end-to-end against a real Hekatekey HTTP server and
//! scratch PostgreSQL database (`testing::database`). Skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` is unset (catalog parsing and offline step
//! resolution always run).

mod bdd;

use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::path::{Path, PathBuf};

use bdd::gherkin;
use bdd::steps;
use bdd::world::BddWorld;

const LIVE_FEATURE_FILES: &[&str] = &[
    "01-authentication-and-accounts.feature",
    "02-organizations-invitations-and-rbac.feature",
    "06-oauth-authorization-code-pkce-and-par.feature",
    "07-oauth-tokens-refresh-client-credentials-introspection-revocation.feature",
    "09-oidc-discovery-jwks-userinfo-and-logout.feature",
    "10-oauth-sender-constraints-rar-resources-dcr-and-cimd.feature",
    "11-ai-agents-lifecycle-delegation-and-kill-switch.feature",
    "20-operations-lifecycle-seal-keys-and-health.feature",
    "21-telemetry-metrics-audit-cors-headers-and-ui.feature",
];

fn features_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bdd/features")
}

async fn run_live_slice(file_name: &str, db_prefix: &str, range: Option<Range<usize>>) {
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

    let slice_range = match range {
        Some(r) => {
            assert!(
                r.end <= live.len(),
                "{file_name}: slice {r:?} out of bounds for {} @bdd-live scenarios",
                live.len()
            );
            r
        }
        None => 0..live.len(),
    };

    let registry = steps::register_all();
    for (idx, scenario) in live
        .iter()
        .enumerate()
        .skip(slice_range.start)
        .take(slice_range.len())
    {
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

    let registry = steps::register_all();
    let mut total_expanded = 0usize;
    let mut total_live = 0usize;
    let mut seen_names = HashSet::new();
    let mut live_by_file: BTreeMap<String, usize> = BTreeMap::new();

    for feature in &features {
        assert!(
            !feature.scenarios.is_empty(),
            "feature {} has zero scenarios",
            feature.path.display()
        );
        let file_name = feature
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("feature filename")
            .to_string();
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
                registry
                    .validate_scenario(sc)
                    .unwrap_or_else(|e| panic!("@bdd-live step validation failed: {e}"));
                *live_by_file.entry(file_name.clone()).or_insert(0) += 1;
                total_live += 1;
            }
            total_expanded += 1;
        }
    }

    let wired: HashSet<&str> = LIVE_FEATURE_FILES.iter().copied().collect();
    let actual: HashSet<&str> = live_by_file.keys().map(String::as_str).collect();
    assert_eq!(
        actual, wired,
        "files tagged @bdd-live must match LIVE_FEATURE_FILES 1-to-1"
    );

    // Ensure sliced feature runners cover every @bdd-live scenario in 01 and 06.
    assert_eq!(
        live_by_file["01-authentication-and-accounts.feature"], 12,
        "update 01 slice bounds when adding @bdd-live scenarios"
    );
    assert_eq!(
        live_by_file["06-oauth-authorization-code-pkce-and-par.feature"], 8,
        "update 06 slice bounds when adding @bdd-live scenarios"
    );

    assert!(
        total_expanded >= 400,
        "expected at least 400 expanded scenarios across catalog, found {total_expanded}"
    );
    assert!(
        total_live >= 40,
        "expected at least 40 expanded @bdd-live scenarios, found {total_live}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_01_auth_and_accounts_part1() {
    run_live_slice(
        "01-authentication-and-accounts.feature",
        "bdd01a",
        Some(0..4),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_01_auth_and_accounts_part2() {
    run_live_slice(
        "01-authentication-and-accounts.feature",
        "bdd01b",
        Some(4..8),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_01_auth_and_accounts_part3() {
    run_live_slice(
        "01-authentication-and-accounts.feature",
        "bdd01c",
        Some(8..12),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_02_orgs_invitations_rbac() {
    run_live_slice(
        "02-organizations-invitations-and-rbac.feature",
        "bdd02",
        None,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_06_oauth_pkce_part1() {
    run_live_slice(
        "06-oauth-authorization-code-pkce-and-par.feature",
        "bdd06a",
        Some(0..4),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_06_oauth_pkce_part2() {
    run_live_slice(
        "06-oauth-authorization-code-pkce-and-par.feature",
        "bdd06b",
        Some(4..8),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_07_tokens_refresh_introspect_revoke() {
    run_live_slice(
        "07-oauth-tokens-refresh-client-credentials-introspection-revocation.feature",
        "bdd07",
        None,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_09_oidc_discovery_jwks() {
    run_live_slice(
        "09-oidc-discovery-jwks-userinfo-and-logout.feature",
        "bdd09",
        None,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_10_resources_and_dcr() {
    run_live_slice(
        "10-oauth-sender-constraints-rar-resources-dcr-and-cimd.feature",
        "bdd10",
        None,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_11_ai_agents_and_kill_switch() {
    run_live_slice(
        "11-ai-agents-lifecycle-delegation-and-kill-switch.feature",
        "bdd11",
        None,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_20_seal_unseal_and_mlkem() {
    run_live_slice(
        "20-operations-lifecycle-seal-keys-and-health.feature",
        "bdd20",
        None,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bdd_live_21_metrics_and_request_id() {
    run_live_slice(
        "21-telemetry-metrics-audit-cors-headers-and-ui.feature",
        "bdd21",
        None,
    )
    .await;
}
