//! End-to-end tests for:
//! 1. Complete Keycloak 26.8.4 Admin API for `/authentication/flows`,
//!    `/authentication/executions`, and `/authentication/config` (including
//!    strict Jackson DTO field contracts, built-in & bound-flow protection,
//!    deep copy, subflows, priority reordering, config CRUD, and cross-realm
//!    isolation).
//! 2. All 41 Keycloak 26.8.4 login locales with BCP-47/underscore/quality-weight
//!    negotiation and `dir="rtl"` support for Arabic (`ar`) and Persian (`fa`).

use std::collections::HashSet;

use hekatekey_server::testing::oidc::{Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send};
use hekatekey_server::ui::i18n::{self, Locale};
use reqwest::Method;
use serde_json::{json, Value};

fn last_segment(location: impl AsRef<str>) -> String {
    location
        .as_ref()
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string()
}

fn assert_allowed_keys(obj: &Value, allowed: &[&str], context: &str) {
    let map = obj
        .as_object()
        .unwrap_or_else(|| panic!("{context}: expected JSON object, got {obj}"));
    let allowed_set: HashSet<&str> = allowed.iter().copied().collect();
    for key in map.keys() {
        assert!(
            allowed_set.contains(key.as_str()),
            "{context}: unexpected field `{key}` in {obj}"
        );
    }
}

async fn authorize_with(
    world: &World,
    browser: &Browser,
    extra: &[(&str, &str)],
) -> hekatekey_server::testing::oidc::Page {
    let mut request = Authorize::new("web", REDIRECT).set("scope", "openid");
    for (k, v) in extra {
        request = request.set(k, v);
    }
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    browser.open(&url).await.page()
}

#[tokio::test(flavor = "multi_thread")]
async fn authentication_flows_copy_subflows_executions_priority_config_and_strict_dtos() {
    let Some(world) = world("kc_p0_auth_flows_full").await else {
        return;
    };

    // 1. Strict Jackson DTO contracts on GET /authentication/flows and /executions.
    const FLOW_FIELDS: &[&str] = &[
        "id",
        "alias",
        "description",
        "providerId",
        "topLevel",
        "builtIn",
        "authenticationExecutions",
    ];
    const EXPORT_EXEC_FIELDS: &[&str] = &[
        "authenticator",
        "authenticatorFlow",
        "flowAlias",
        "requirement",
        "priority",
        "authenticatorConfig",
        "userSetupAllowed",
    ];
    const EXEC_INFO_FIELDS: &[&str] = &[
        "id",
        "requirement",
        "displayName",
        "alias",
        "description",
        "requirementChoices",
        "configurable",
        "authenticationFlow",
        "providerId",
        "authenticationConfig",
        "flowId",
        "level",
        "index",
        "priority",
    ];
    const EXEC_REP_FIELDS: &[&str] = &[
        "id",
        "authenticator",
        "authenticatorFlow",
        "authenticatorConfig",
        "requirement",
        "priority",
        "parentFlow",
        "flowId",
    ];

    let list = world
        .admin(Method::GET, "/authentication/flows", Value::Null)
        .await;
    assert_eq!(list.status, 200, "{}", list.text);
    let flows = list.body.as_array().unwrap();
    assert!(flows.len() >= 5);
    for f in flows {
        assert_allowed_keys(f, FLOW_FIELDS, "GET /authentication/flows");
        for exec in f["authenticationExecutions"].as_array().unwrap() {
            assert_allowed_keys(
                exec,
                EXPORT_EXEC_FIELDS,
                "GET /authentication/flows[].authenticationExecutions[]",
            );
            assert!(exec.get("id").is_none());
            assert!(exec.get("providerId").is_none());
            assert!(exec.get("authenticationFlow").is_none());
        }
    }

    let browser_id = flows.iter().find(|f| f["alias"] == "browser").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let browser_execs = world
        .admin(
            Method::GET,
            "/authentication/flows/browser/executions",
            Value::Null,
        )
        .await;
    assert_eq!(browser_execs.status, 200, "{}", browser_execs.text);
    let browser_exec_arr = browser_execs.body.as_array().unwrap();
    assert!(!browser_exec_arr.is_empty());
    for info in browser_exec_arr {
        assert_allowed_keys(
            info,
            EXEC_INFO_FIELDS,
            "GET /authentication/flows/browser/executions",
        );
        assert!(info.get("authenticator").is_none());
        assert!(info.get("authenticatorFlow").is_none());
        assert!(info.get("parentFlow").is_none());
        assert_eq!(info["authenticationFlow"], false);
        assert!(info["providerId"].as_str().is_some());
    }
    let builtin_exec_id = browser_exec_arr[0]["id"].as_str().unwrap().to_string();

    // Built-in flow structural mutations are refused (400).
    assert_eq!(
        world
            .admin(
                Method::POST,
                "/authentication/flows/browser/executions/execution",
                json!({ "provider": "auth-cookie" }),
            )
            .await
            .status,
        400
    );
    assert_eq!(
        world
            .admin(
                Method::POST,
                "/authentication/flows/browser/executions/flow",
                json!({ "alias": "builtin-sub", "type": "basic-flow" }),
            )
            .await
            .status,
        400
    );
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/authentication/executions/{builtin_exec_id}/raise-priority"),
                Value::Null,
            )
            .await
            .status,
        400
    );
    assert_eq!(
        world
            .admin(
                Method::DELETE,
                &format!("/authentication/executions/{builtin_exec_id}"),
                Value::Null,
            )
            .await
            .status,
        400
    );
    assert_eq!(
        world
            .admin(
                Method::DELETE,
                &format!("/authentication/flows/{browser_id}"),
                Value::Null,
            )
            .await
            .status,
        400
    );

    // 2. Copy built-in `browser` flow into a mutable custom flow.
    let copied = world
        .admin(
            Method::POST,
            "/authentication/flows/browser/copy",
            json!({ "newName": "custom-browser" }),
        )
        .await;
    assert_eq!(copied.status, 201, "{}", copied.text);
    let custom_flow_id = last_segment(copied.header("location").unwrap());

    // Duplicate copy name -> 409; missing source -> 404.
    assert_eq!(
        world
            .admin(
                Method::POST,
                "/authentication/flows/browser/copy",
                json!({ "newName": "custom-browser" }),
            )
            .await
            .status,
        409
    );
    assert_eq!(
        world
            .admin(
                Method::POST,
                "/authentication/flows/does-not-exist/copy",
                json!({ "newName": "nope" }),
            )
            .await
            .status,
        404
    );

    let custom_flow = world
        .admin(
            Method::GET,
            &format!("/authentication/flows/{custom_flow_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(custom_flow.status, 200, "{}", custom_flow.text);
    assert_eq!(custom_flow.body["builtIn"], false);
    assert_eq!(custom_flow.body["alias"], "custom-browser");
    assert_allowed_keys(&custom_flow.body, FLOW_FIELDS, "GET /flows/{id}");

    // 3. Add a subflow (`executions/flow`) and add executions via both
    //    `flows/{alias}/executions/execution` and direct `POST /executions`.
    let subflow_res = world
        .admin(
            Method::POST,
            "/authentication/flows/custom-browser/executions/flow",
            json!({
                "alias": "custom-mfa-forms",
                "type": "basic-flow",
                "description": "Custom MFA subflow",
            }),
        )
        .await;
    assert_eq!(subflow_res.status, 201, "{}", subflow_res.text);
    let subflow_id = last_segment(subflow_res.header("location").unwrap());

    let sub_exec_res = world
        .admin(
            Method::POST,
            "/authentication/flows/custom-mfa-forms/executions/execution",
            json!({ "provider": "auth-otp-form" }),
        )
        .await;
    assert_eq!(sub_exec_res.status, 201, "{}", sub_exec_res.text);
    let sub_exec_id = last_segment(sub_exec_res.header("location").unwrap());

    let direct_exec_res = world
        .admin(
            Method::POST,
            "/authentication/executions",
            json!({
                "parentFlow": subflow_id,
                "authenticator": "webauthn-authenticator",
                "requirement": "ALTERNATIVE",
            }),
        )
        .await;
    assert_eq!(direct_exec_res.status, 201, "{}", direct_exec_res.text);
    let direct_exec_id = last_segment(direct_exec_res.header("location").unwrap());

    // Strict DTO contract on GET /authentication/executions/{id}.
    let read_exec = world
        .admin(
            Method::GET,
            &format!("/authentication/executions/{direct_exec_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(read_exec.status, 200, "{}", read_exec.text);
    assert_allowed_keys(&read_exec.body, EXEC_REP_FIELDS, "GET /executions/{id}");
    assert_eq!(read_exec.body["authenticator"], "webauthn-authenticator");
    assert_eq!(read_exec.body["authenticatorFlow"], false);
    assert_eq!(read_exec.body["requirement"], "ALTERNATIVE");
    assert_eq!(read_exec.body["parentFlow"], subflow_id);

    // 4. Priority ordering (`raise-priority` and `lower-priority`).
    let before = world
        .admin(
            Method::GET,
            "/authentication/flows/custom-mfa-forms/executions",
            Value::Null,
        )
        .await;
    assert_eq!(before.status, 200, "{}", before.text);
    let ids_before: Vec<&str> = before
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids_before,
        vec![sub_exec_id.as_str(), direct_exec_id.as_str()]
    );

    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/authentication/executions/{direct_exec_id}/raise-priority"),
                Value::Null,
            )
            .await
            .status,
        204
    );
    let after_raise = world
        .admin(
            Method::GET,
            "/authentication/flows/custom-mfa-forms/executions",
            Value::Null,
        )
        .await;
    let ids_after_raise: Vec<&str> = after_raise
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids_after_raise,
        vec![direct_exec_id.as_str(), sub_exec_id.as_str()]
    );

    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/authentication/executions/{direct_exec_id}/lower-priority"),
                Value::Null,
            )
            .await
            .status,
        204
    );
    let after_lower = world
        .admin(
            Method::GET,
            "/authentication/flows/custom-mfa-forms/executions",
            Value::Null,
        )
        .await;
    let ids_after_lower: Vec<&str> = after_lower
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids_after_lower,
        vec![sub_exec_id.as_str(), direct_exec_id.as_str()]
    );

    // 5. Authenticator Config CRUD (`executions/{id}/config` & `config/{id}`).
    assert_eq!(
        world
            .admin(
                Method::GET,
                &format!("/authentication/executions/{sub_exec_id}/config"),
                Value::Null,
            )
            .await
            .status,
        404
    );
    let cfg_res = world
        .admin(
            Method::POST,
            &format!("/authentication/executions/{sub_exec_id}/config"),
            json!({
                "alias": "otp-cfg",
                "config": { "defaultOtpOutcome": "force", "maxRetries": "3" },
            }),
        )
        .await;
    assert_eq!(cfg_res.status, 201, "{}", cfg_res.text);
    let cfg_id = last_segment(cfg_res.header("location").unwrap());

    let exec_cfg = world
        .admin(
            Method::GET,
            &format!("/authentication/executions/{sub_exec_id}/config"),
            Value::Null,
        )
        .await;
    assert_eq!(exec_cfg.status, 200, "{}", exec_cfg.text);
    assert_eq!(exec_cfg.body["id"], cfg_id);
    assert_eq!(exec_cfg.body["alias"], "otp-cfg");
    assert_eq!(exec_cfg.body["config"]["defaultOtpOutcome"], "force");

    let by_id_cfg = world
        .admin(
            Method::GET,
            &format!("/authentication/config/{cfg_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(by_id_cfg.status, 200, "{}", by_id_cfg.text);
    assert_eq!(by_id_cfg.body["alias"], "otp-cfg");

    assert_eq!(
        world
            .admin(
                Method::PUT,
                &format!("/authentication/config/{cfg_id}"),
                json!({
                    "alias": "otp-cfg-updated",
                    "config": { "defaultOtpOutcome": "skip" },
                }),
            )
            .await
            .status,
        204
    );
    let updated_cfg = world
        .admin(
            Method::GET,
            &format!("/authentication/config/{cfg_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(updated_cfg.status, 200);
    assert_eq!(updated_cfg.body["alias"], "otp-cfg-updated");
    assert_eq!(updated_cfg.body["config"]["defaultOtpOutcome"], "skip");

    // Verify nested subflow execution info reflects level=1, flowId, and authenticationConfig.
    let nested_execs = world
        .admin(
            Method::GET,
            "/authentication/flows/custom-browser/executions",
            Value::Null,
        )
        .await;
    assert_eq!(nested_execs.status, 200, "{}", nested_execs.text);
    let nested_arr = nested_execs.body.as_array().unwrap();
    for info in nested_arr {
        assert_allowed_keys(info, EXEC_INFO_FIELDS, "nested /executions");
    }
    let subflow_row = nested_arr
        .iter()
        .find(|e| e["flowId"] == subflow_id)
        .expect("subflow row in execution list");
    assert_eq!(subflow_row["authenticationFlow"], true);
    assert_eq!(subflow_row["level"], 0);
    let subflow_exec_id = subflow_row["id"].as_str().unwrap().to_string();

    let child_row = nested_arr
        .iter()
        .find(|e| e["id"] == sub_exec_id)
        .expect("child execution in nested list");
    assert_eq!(child_row["level"], 1);
    assert_eq!(child_row["authenticationConfig"], cfg_id);
    assert_eq!(child_row["alias"], "otp-cfg-updated");

    // 6. Deep copy of custom flow with subflow + config produces independent IDs.
    let deep_copy = world
        .admin(
            Method::POST,
            "/authentication/flows/custom-browser/copy",
            json!({ "newName": "custom-browser-v2" }),
        )
        .await;
    assert_eq!(deep_copy.status, 201, "{}", deep_copy.text);
    let deep_copy_execs = world
        .admin(
            Method::GET,
            "/authentication/flows/custom-browser-v2/executions",
            Value::Null,
        )
        .await;
    assert_eq!(deep_copy_execs.status, 200);
    let deep_child = deep_copy_execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["level"] == 1 && e["providerId"] == "auth-otp-form")
        .expect("deep-copied child execution");
    assert_ne!(deep_child["id"], sub_exec_id);
    let copied_cfg_id = deep_child["authenticationConfig"]
        .as_str()
        .expect("deep-copied config id");
    assert_ne!(copied_cfg_id, cfg_id);
    assert_eq!(
        world
            .admin(
                Method::GET,
                &format!("/authentication/config/{copied_cfg_id}"),
                Value::Null,
            )
            .await
            .status,
        200
    );

    // 7. Cross-realm isolation: create realm `beta` and ensure `acme` execution/config IDs 404 there.
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    let ops = bearer(token.body["access_token"].as_str().unwrap());
    let beta = send(
        ops.post(world.app.url("/admin/realms"))
            .json(&json!({ "realm": "beta", "enabled": true })),
    )
    .await;
    assert_eq!(beta.status, 201, "{}", beta.text);
    assert_eq!(
        send(ops.get(world.app.url(&format!(
            "/admin/realms/beta/authentication/executions/{sub_exec_id}"
        ))))
        .await
        .status,
        404
    );
    assert_eq!(
        send(ops.get(world.app.url(&format!(
            "/admin/realms/beta/authentication/config/{cfg_id}"
        ))))
        .await
        .status,
        404
    );
    assert_eq!(
        send(ops.delete(world.app.url(&format!(
            "/admin/realms/beta/authentication/executions/{sub_exec_id}"
        ))))
        .await
        .status,
        404
    );

    // 8. Bound-flow deletion protection: binding `custom-browser` as browserFlow blocks DELETE.
    assert_eq!(
        world
            .set(json!({ "browserFlow": "custom-browser" }))
            .await
            .status,
        204
    );
    assert_eq!(
        world
            .admin(
                Method::DELETE,
                &format!("/authentication/flows/{custom_flow_id}"),
                Value::Null,
            )
            .await
            .status,
        400
    );
    // Unbind back to built-in `browser`.
    assert_eq!(
        world.set(json!({ "browserFlow": "browser" })).await.status,
        204
    );

    // 9. Delete config explicitly, then delete subflow execution and verify cleanup.
    assert_eq!(
        world
            .admin(
                Method::DELETE,
                &format!("/authentication/config/{cfg_id}"),
                Value::Null,
            )
            .await
            .status,
        204
    );
    assert_eq!(
        world
            .admin(
                Method::GET,
                &format!("/authentication/config/{cfg_id}"),
                Value::Null,
            )
            .await
            .status,
        404
    );
    assert_eq!(
        world
            .admin(
                Method::DELETE,
                &format!("/authentication/executions/{subflow_exec_id}"),
                Value::Null,
            )
            .await
            .status,
        204
    );
    assert_eq!(
        world
            .admin(
                Method::GET,
                &format!("/authentication/executions/{sub_exec_id}"),
                Value::Null,
            )
            .await
            .status,
        404
    );
    assert_eq!(
        world
            .admin(
                Method::DELETE,
                &format!("/authentication/flows/{custom_flow_id}"),
                Value::Null,
            )
            .await
            .status,
        204
    );

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn all_41_locales_negotiate_render_and_set_rtl_direction() {
    let Some(world) = world("kc_p0_41_locales").await else {
        return;
    };

    // 1. OIDC discovery advertises all 41 locales by default.
    let metadata = send(
        reqwest::Client::new().get(
            world
                .app
                .url("/realms/acme/.well-known/openid-configuration"),
        ),
    )
    .await;
    assert_eq!(metadata.status, 200, "{}", metadata.text);
    let advertised: Vec<&str> = metadata.body["ui_locales_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(advertised.len(), 41);

    // 2. Every one of the 41 locales renders with exact lang, dir (rtl for ar/fa),
    //    and genuinely translated login button text.
    let en_submit = i18n::strings(Locale::En, &[])["login.submit"].clone();
    let browser = Browser::new(&world.app);
    for locale in Locale::ALL {
        let page = authorize_with(&world, &browser, &[("ui_locales", locale.tag())]).await;
        assert_eq!(
            page.attr("html", "lang").as_deref(),
            Some(locale.tag()),
            "wrong <html lang> for {}",
            locale.tag()
        );
        let expected_dir = if matches!(locale, Locale::Ar | Locale::Fa) {
            "rtl"
        } else {
            "ltr"
        };
        assert_eq!(
            page.attr("html", "dir").as_deref(),
            Some(expected_dir),
            "wrong <html dir> for {}",
            locale.tag()
        );
        let expected_submit = i18n::strings(locale, &[])["login.submit"].clone();
        assert!(
            page.body.contains(&expected_submit),
            "locale {} page missing translated submit `{expected_submit}`",
            locale.tag()
        );
        if locale != Locale::En {
            assert_ne!(
                expected_submit,
                en_submit,
                "locale {} fell back to English submit text",
                locale.tag()
            );
        }
    }

    // 3. BCP-47 / underscore aliases and Accept-Language quality weights.
    for (requested, expected_tag, expected_dir) in [
        ("pt_BR", "pt-BR", "ltr"),
        ("zh_CN", "zh-Hans", "ltr"),
        ("zh-TW", "zh-Hant", "ltr"),
        ("nb", "no", "ltr"),
        ("ar-EG", "ar", "rtl"),
        ("fa-IR", "fa", "rtl"),
    ] {
        let page = authorize_with(&world, &browser, &[("ui_locales", requested)]).await;
        assert_eq!(
            page.attr("html", "lang").as_deref(),
            Some(expected_tag),
            "alias {requested}"
        );
        assert_eq!(
            page.attr("html", "dir").as_deref(),
            Some(expected_dir),
            "dir for alias {requested}"
        );
    }

    let mut weighted = Browser::new(&world.app);
    weighted.accept_language = Some("de;q=0.4, ja;q=0.9, en;q=0.2".to_string());
    let ja_page = authorize_with(&world, &weighted, &[]).await;
    assert_eq!(ja_page.attr("html", "lang").as_deref(), Some("ja"));
    assert_eq!(ja_page.attr("html", "dir").as_deref(), Some("ltr"));

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn subflow_requirement_governs_runtime_mfa_and_put_flow_enforces_guards() {
    let Some(world) = world("kc_p0_subflow_runtime_and_put").await else {
        return;
    };

    // Create a member with password only (no TOTP enrolled).
    let created_user = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "ada",
                "email": "ada@example.com",
                "firstName": "Ada",
                "lastName": "Lovelace",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": PASSWORD }],
            }),
        )
        .await;
    assert_eq!(created_user.status, 201, "{}", created_user.text);

    // 1. PUT /authentication/flows/{builtin_id} is refused (400).
    let list = world
        .admin(Method::GET, "/authentication/flows", Value::Null)
        .await;
    let browser_id = list
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["alias"] == "browser")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        world
            .admin(
                Method::PUT,
                &format!("/authentication/flows/{browser_id}"),
                json!({
                    "alias": "browser",
                    "description": "tampered",
                    "authenticationExecutions": [],
                }),
            )
            .await
            .status,
        400
    );

    // 2. Create custom flow with password execution + subflow holding REQUIRED auth-otp-form.
    let flow_res = world
        .admin(
            Method::POST,
            "/authentication/flows",
            json!({
                "alias": "subflow-browser",
                "description": "Subflow MFA test",
                "authenticationExecutions": [{
                    "authenticator": "auth-username-password-form",
                    "requirement": "REQUIRED",
                    "priority": 10,
                }],
            }),
        )
        .await;
    assert_eq!(flow_res.status, 201, "{}", flow_res.text);
    let flow_id = last_segment(flow_res.header("location").unwrap());

    let sub_res = world
        .admin(
            Method::POST,
            "/authentication/flows/subflow-browser/executions/flow",
            json!({ "alias": "mfa-subflow", "type": "basic-flow" }),
        )
        .await;
    assert_eq!(sub_res.status, 201, "{}", sub_res.text);
    let subflow_id = last_segment(sub_res.header("location").unwrap());

    let otp_res = world
        .admin(
            Method::POST,
            "/authentication/executions",
            json!({
                "parentFlow": subflow_id,
                "authenticator": "auth-otp-form",
                "requirement": "REQUIRED",
            }),
        )
        .await;
    assert_eq!(otp_res.status, 201, "{}", otp_res.text);

    // Bind custom flow as browserFlow.
    assert_eq!(
        world
            .set(json!({ "browserFlow": "subflow-browser" }))
            .await
            .status,
        204
    );

    // Renaming a bound flow via PUT /flows/{id} is refused (400).
    assert_eq!(
        world
            .admin(
                Method::PUT,
                &format!("/authentication/flows/{flow_id}"),
                json!({ "alias": "renamed-bound-flow", "description": "nope" }),
            )
            .await
            .status,
        400
    );
    // Updating description while keeping alias intact succeeds (204).
    assert_eq!(
        world
            .admin(
                Method::PUT,
                &format!("/authentication/flows/{flow_id}"),
                json!({ "alias": "subflow-browser", "description": "Updated description" }),
            )
            .await
            .status,
        204
    );

    // Locate the subflow execution ID on `subflow-browser`.
    let execs = world
        .admin(
            Method::GET,
            "/authentication/flows/subflow-browser/executions",
            Value::Null,
        )
        .await;
    let subflow_exec_id = execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["flowId"] == subflow_id)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Case A: Subflow is DISABLED (default) -> REQUIRED child OTP must NOT trigger MFA!
    let b_disabled = Browser::new(&world.app);
    let (landing, _) = world.authorize(&b_disabled, "openid").await;
    let after_disabled = b_disabled
        .login(&landing.page(), "ada@example.com", PASSWORD)
        .await;
    assert!(
        matches!(after_disabled, Landing::Client { .. }),
        "DISABLED subflow must not enforce MFA, got page: {}",
        after_disabled.page().url
    );

    // Case B: Subflow is ALTERNATIVE -> REQUIRED child OTP must still NOT force mandatory MFA!
    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/authentication/flows/subflow-browser/executions",
                json!({ "id": subflow_exec_id, "requirement": "ALTERNATIVE" }),
            )
            .await
            .status,
        204
    );
    let b_alt = Browser::new(&world.app);
    let (landing, _) = world.authorize(&b_alt, "openid").await;
    let after_alt = b_alt
        .login(&landing.page(), "ada@example.com", PASSWORD)
        .await;
    assert!(
        matches!(after_alt, Landing::Client { .. }),
        "ALTERNATIVE subflow must not enforce mandatory MFA, got page: {}",
        after_alt.page().url
    );

    // 3. PUT /flows/{id} replacing authenticationExecutions prunes orphaned configs.
    let disposable = world
        .admin(
            Method::POST,
            "/authentication/flows",
            json!({ "alias": "cfg-prune-flow" }),
        )
        .await;
    assert_eq!(disposable.status, 201);
    let disposable_id = last_segment(disposable.header("location").unwrap());
    let exec_res = world
        .admin(
            Method::POST,
            "/authentication/flows/cfg-prune-flow/executions/execution",
            json!({ "provider": "auth-otp-form" }),
        )
        .await;
    assert_eq!(exec_res.status, 201);
    let exec_id = last_segment(exec_res.header("location").unwrap());
    let cfg_res = world
        .admin(
            Method::POST,
            &format!("/authentication/executions/{exec_id}/config"),
            json!({ "alias": "ephemeral-cfg", "config": { "k": "v" } }),
        )
        .await;
    assert_eq!(cfg_res.status, 201);
    let cfg_id = last_segment(cfg_res.header("location").unwrap());
    assert_eq!(
        world
            .admin(
                Method::GET,
                &format!("/authentication/config/{cfg_id}"),
                Value::Null,
            )
            .await
            .status,
        200
    );
    assert_eq!(
        world
            .admin(
                Method::PUT,
                &format!("/authentication/flows/{disposable_id}"),
                json!({
                    "alias": "cfg-prune-flow",
                    "description": "cleared",
                    "authenticationExecutions": [],
                }),
            )
            .await
            .status,
        204
    );
    assert_eq!(
        world
            .admin(
                Method::GET,
                &format!("/authentication/config/{cfg_id}"),
                Value::Null,
            )
            .await
            .status,
        404
    );

    // Case C: Subflow is REQUIRED -> REQUIRED child OTP DOES enforce mandatory MFA (CONFIGURE_TOTP)!
    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/authentication/flows/subflow-browser/executions",
                json!({ "id": subflow_exec_id, "requirement": "REQUIRED" }),
            )
            .await
            .status,
        204
    );
    let b_req = Browser::new(&world.app);
    let (landing, _) = world.authorize(&b_req, "openid").await;
    let after_req = b_req
        .login(&landing.page(), "ada@example.com", PASSWORD)
        .await;
    let totp_page = after_req.page();
    assert!(
        totp_page.has("#kc-action[data-action=CONFIGURE_TOTP]"),
        "REQUIRED subflow with REQUIRED auth-otp-form must show CONFIGURE_TOTP, got {}",
        totp_page.url
    );

    world.done().await;
}
