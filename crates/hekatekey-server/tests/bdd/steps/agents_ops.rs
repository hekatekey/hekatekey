//! Step definitions for AI agents, seal/unseal + ML-KEM-768, dedicated
//! metrics listener, and request correlation / W3C tracing (`11`, `20`, `21`).

use std::sync::Once;

use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::seal::{HybridMlKem768KeyProvider, KeyProvider, MlKem768Keypair, RootKey};
use hekatekey_identity::token::TokenSubjectKind;
use hekatekey_server::testing::{oauth, tls};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::SdkTracerProvider;
use reqwest::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE};
use serde_json::json;
use tracing_subscriber::layer::SubscriberExt;
use uuid::Uuid;

static INIT_OTEL_TRACING: Once = Once::new();

fn ensure_otel_tracing_installed() {
    INIT_OTEL_TRACING.call_once(|| {
        opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
        let provider = SdkTracerProvider::builder().build();
        let tracer = provider.tracer("hekatekey-bdd");
        let subscriber =
            tracing_subscriber::registry().with(tracing_opentelemetry::layer().with_tracer(tracer));
        let _ = tracing::subscriber::set_global_default(subscriber);
        // Keep provider alive for the test binary lifetime so spans remain valid.
        std::mem::forget(provider);
    });
}

use super::super::runner::StepRegistry;
use super::super::world::{BddWorld, DEFAULT_PASS, UNSEAL_PASSPHRASE};

fn parse_json_str_list(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw)
        .unwrap_or_else(|e| panic!("invalid JSON string list `{raw}`: {e}"))
}

pub fn register(reg: &mut StepRegistry<BddWorld>) {
    // ── Feature 11: AI Agents Lifecycle, Isolation & Kill Switch ────────

    reg.given(
        r#"^organization "([^"]+)" with registered resource "([^"]+)" and scopes (\[[^\]]+\])$"#,
        |w, args| {
            Box::pin(async move {
                let org_name = args[0].clone();
                let resource = args[1].clone();
                let scopes = parse_json_str_list(&args[2]);
                let owner_email = format!("owner@{}.test", org_name.to_lowercase());
                w.ensure_user(&owner_email, &org_name, DEFAULT_PASS).await;

                // Configure scope catalog + role scopes so Member can sponsor agents with these scopes.
                let member_scopes: Vec<&str> = scopes
                    .iter()
                    .filter(|s| !s.contains("admin"))
                    .map(String::as_str)
                    .collect();
                w.update_global_settings(json!({
                    "scopeCatalog": scopes,
                    "roleScopes": {
                        "member": member_scopes,
                        "viewer": [scopes.first().map(String::as_str).unwrap_or("tickets:read")]
                    }
                }))
                .await;

                let owner = w.users[&owner_email].client.clone();
                let (st, _, body) = oauth::call(
                    owner
                        .post(w.app().url("/organizations/current/resources"))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "resource": resource, "name": "MCP Server" })),
                )
                .await;
                if st != 201 {
                    return Err(format!("register resource {resource}: {st} {body}"));
                }
                w.strings.insert("registered_resource".into(), resource);
                Ok(())
            })
        },
    );

    reg.given(
        r#"^organization "([^"]+)" has an "Owner" "([^"]+)", an "Admin" "([^"]+)", a "Member" "([^"]+)", and a "Viewer" "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let org = args[0].clone();
                let owner = args[1].clone();
                let admin = args[2].clone();
                let member = args[3].clone();
                let viewer = args[4].clone();
                w.ensure_user(&owner, &org, DEFAULT_PASS).await;
                w.invite_member(&owner, &admin, "admin", &org).await;
                w.invite_member(&owner, &member, "member", &org).await;
                w.invite_member(&owner, &viewer, "viewer", &org).await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls POST "/organizations/current/agents" with name "([^"]+)", description "([^"]+)", public ES256 JWKS, scopes (\[[^\]]+\]), resources (\[[^\]]+\]), and mayActFor "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let caller = w.users[&args[0]].client.clone();
                let name = args[1].clone();
                let description = args[2].clone();
                let scopes = parse_json_str_list(&args[3]);
                let resources = parse_json_str_list(&args[4]);
                let may_act_for = args[5].clone();
                let key = oauth::DpopKey::generate();
                let jwks = key.jwks();
                w.dpop_keys.insert(name.clone(), key);
                let url = w.app().url("/organizations/current/agents");
                w.send(
                    caller
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({
                            "name": name,
                            "description": description,
                            "jwks": jwks,
                            "scopes": scopes,
                            "resources": resources,
                            "mayActFor": may_act_for,
                        })),
                )
                .await;
                if let Some(id) = w.last_body["agentId"].as_str() {
                    w.strings.insert("last_agent_id".into(), id.to_string());
                    w.strings.insert(format!("agent_id:{name}"), id.to_string());
                }
                if let Some(cid) = w.last_body["clientId"].as_str() {
                    w.strings
                        .insert(format!("agent_client_id:{name}"), cid.to_string());
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should include "agentId", "clientId" starting with "([^"]+)", "sponsorUserId" equal to "([^"]+)", "dpopBoundAccessTokens": true, "mayActFor": "([^"]+)", and "status": "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let prefix = &args[0];
                let expected_sponsor = &w.users[&args[1]].user_id;
                let expected_may_act = &args[2];
                let expected_status = &args[3];

                let agent_id = w.last_body["agentId"].as_str().unwrap_or("");
                let client_id = w.last_body["clientId"].as_str().unwrap_or("");
                let sponsor = w.last_body["sponsorUserId"].as_str().unwrap_or("");
                let dpop = w.last_body["dpopBoundAccessTokens"].as_bool();
                let may_act = w.last_body["mayActFor"].as_str().unwrap_or("");
                let status = w.last_body["status"].as_str().unwrap_or("");

                if Uuid::parse_str(agent_id).is_err()
                    || !client_id.starts_with(prefix)
                    || sponsor != expected_sponsor
                    || dpop != Some(true)
                    || may_act != expected_may_act
                    || status != expected_status
                {
                    return Err(format!("unexpected agent view: {}", w.last_body));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the default "expiresAt" should be 90 days ahead$"#,
        |w, _| {
            Box::pin(async move {
                let raw = w.last_body["expiresAt"]
                    .as_str()
                    .ok_or("missing expiresAt")?;
                let expires_at: DateTime<Utc> = DateTime::parse_from_rfc3339(raw)
                    .map_err(|e| format!("invalid RFC3339 expiresAt `{raw}`: {e}"))?
                    .with_timezone(&Utc);
                let delta = expires_at - Utc::now();
                if delta < Duration::days(89) || delta > Duration::days(91) {
                    return Err(format!(
                        "expected expiresAt ~90 days ahead, got delta {} days ({raw})",
                        delta.num_days()
                    ));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls GET "/organizations/current/agents" and GET "/organizations/current/agents/\{agentId\}"$"#,
        |w, args| {
            Box::pin(async move {
                let caller = w.users[&args[0]].client.clone();
                let agent_id = w.strings["last_agent_id"].clone();
                let (st_list, _, list_body) =
                    oauth::call(caller.get(w.app().url("/organizations/current/agents"))).await;
                let (st_get, _, get_body) = oauth::call(
                    caller.get(
                        w.app()
                            .url(&format!("/organizations/current/agents/{agent_id}")),
                    ),
                )
                .await;
                w.tokens.insert(
                    "agent_list_and_get".into(),
                    json!({
                        "listStatus": st_list,
                        "listBody": list_body,
                        "getStatus": st_get,
                        "getBody": get_body,
                    }),
                );
                Ok(())
            })
        },
    );

    reg.then(
        r#"^both responses should succeed with status 200 and omit any private key material$"#,
        |w, _| {
            Box::pin(async move {
                let res = &w.tokens["agent_list_and_get"];
                if res["listStatus"].as_u64() != Some(200) || res["getStatus"].as_u64() != Some(200)
                {
                    return Err(format!("expected both 200, got {res}"));
                }
                for key_field in ["listBody", "getBody"] {
                    let serialized = res[key_field].to_string();
                    if serialized.contains(r#""d":"#)
                        || serialized.contains(r#""p":"#)
                        || serialized.contains(r#""q":"#)
                        || serialized.contains("PRIVATE KEY")
                    {
                        return Err(format!(
                            "private key material leaked in {key_field}: {serialized}"
                        ));
                    }
                }
                Ok(())
            })
        },
    );

    reg.given(
        r#"^organization "([^"]+)" has an active owner "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                w.ensure_user(&args[1], &args[0], DEFAULT_PASS).await;
                Ok(())
            })
        },
    );

    reg.given(r#"^"([^"]+)" has an active agent "([^"]+)"$"#, |w, args| {
        Box::pin(async move {
            let org = &args[0];
            let name = args[1].clone();
            let owner_email = format!("owner@{}.test", org.to_lowercase());
            let owner = w.users[&owner_email].client.clone();
            let key = oauth::DpopKey::generate();
            let agent = oauth::create_agent(
                w.app(),
                &owner,
                &key,
                json!({
                    "name": name,
                    "scopes": ["tickets:read"],
                    "resources": [w.strings["registered_resource"]],
                }),
            )
            .await;
            let id = agent["agentId"].as_str().unwrap().to_string();
            let cid = agent["clientId"].as_str().unwrap().to_string();
            w.strings.insert(format!("agent_id:{name}"), id.clone());
            w.strings.insert(format!("agent_client_id:{name}"), cid);
            w.strings.insert("last_agent_id".into(), id);
            w.dpop_keys.insert(name, key);
            Ok(())
        })
    });

    reg.when(
        r#"^"([^"]+)" calls GET "/organizations/current/agents/\{([^}]+)_id\}"$"#,
        |w, args| {
            Box::pin(async move {
                let caller = w.users[&args[0]].client.clone();
                let agent_name = args[1].replace('_', " ");
                let agent_id = w.strings[&format!("agent_id:{agent_name}")].clone();
                let url = w
                    .app()
                    .url(&format!("/organizations/current/agents/{agent_id}"));
                w.send(caller.get(url)).await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls POST "/organizations/current/agents/\{([^}]+)_id\}/disable"$"#,
        |w, args| {
            Box::pin(async move {
                let caller = w.users[&args[0]].client.clone();
                let agent_name = args[1].replace('_', " ");
                let agent_id = w.strings[&format!("agent_id:{agent_name}")].clone();
                let url = w
                    .app()
                    .url(&format!("/organizations/current/agents/{agent_id}/disable"));
                w.send(
                    caller
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "reason": "cross-tenant probe" })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.given(
        r#"^"([^"]+)" sponsors active agent "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let sponsor = w.users[&args[0]].client.clone();
                let name = args[1].clone();
                let key = oauth::DpopKey::generate();
                let agent = oauth::create_agent(
                    w.app(),
                    &sponsor,
                    &key,
                    json!({
                        "name": name,
                        "scopes": ["tickets:read"],
                        "resources": [w.strings["registered_resource"]],
                        "mayActFor": "sponsor",
                    }),
                )
                .await;
                let id = agent["agentId"].as_str().unwrap().to_string();
                let cid = agent["clientId"].as_str().unwrap().to_string();
                w.strings.insert(format!("agent_id:{name}"), id.clone());
                w.strings
                    .insert(format!("agent_client_id:{name}"), cid.clone());
                w.strings.insert("last_agent_id".into(), id);
                w.strings.insert("last_agent_name".into(), name.clone());
                w.strings
                    .insert(format!("agent_sponsor:{name}"), args[0].clone());
                w.dpop_keys.insert(name, key);
                Ok(())
            })
        },
    );

    reg.given(
        r#"^"([^"]+)" holds its own access token AT_OWN and a delegated user access token AT_DELEGATED$"#,
        |w, args| {
            Box::pin(async move {
                let name = &args[0];
                let agent_id = Uuid::parse_str(&w.strings[&format!("agent_id:{name}")])
                    .expect("agent uuid");
                let client_id = w.strings[&format!("agent_client_id:{name}")].clone();
                let sponsor_email = w.strings[&format!("agent_sponsor:{name}")].clone();
                let sponsor_uid = Uuid::parse_str(&w.users[&sponsor_email].user_id).expect("uid");
                let org_id = Uuid::parse_str(&w.users[&sponsor_email].org_id).expect("oid");
                let resource = w.strings["registered_resource"].clone();
                let key = &w.dpop_keys[name];

                // 1. Mint real own token via client_credentials + private_key_jwt + DPoP.
                let issuer = w.app().base.clone();
                let (st, _, body) = oauth::agent_token(
                    w.app(),
                    &issuer,
                    &client_id,
                    key,
                    &[("scope", "tickets:read"), ("resource", &resource)],
                )
                .await;
                if st != 200 {
                    return Err(format!("mint AT_OWN failed: {st} {body}"));
                }
                let at_own = body["access_token"]
                    .as_str()
                    .ok_or("missing access_token in AT_OWN")?
                    .to_string();
                w.strings.insert("AT_OWN".into(), at_own);

                // 2. Mint real delegated user token with `act.sub` = agent_id and `agent_id`.
                let at_delegated = oauth::mint_token_with_agent_actor(
                    w.app(),
                    org_id,
                    TokenSubjectKind::User,
                    sponsor_uid,
                    &client_id,
                    &["tickets:read"],
                    agent_id,
                )
                .await;
                w.strings.insert("AT_DELEGATED".into(), at_delegated);

                // Create an introspection API key in Acme for checking active status.
                let owner = w.users["owner@acme.test"].client.clone();
                let (cid, api_key) =
                    oauth::create_api_key(w.app(), &owner, json!(["tickets:read"])).await;
                w.api_keys.insert(
                    "acme_introspector".into(),
                    (cid, oauth::secret_of(&api_key)),
                );
                Ok(())
            })
        },
    );

    reg.when(
        r#"^"([^"]+)" calls POST "/organizations/current/agents/\{id\}/disable" with reason "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let caller = w.users[&args[0]].client.clone();
                let reason = args[1].clone();
                let agent_id = w.strings["last_agent_id"].clone();
                w.strings.insert("disable_caller".into(), args[0].clone());
                let url = w
                    .app()
                    .url(&format!("/organizations/current/agents/{agent_id}/disable"));
                w.send(
                    caller
                        .post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "reason": reason })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the agent view should show "status": "disabled", non-null "disabledAt", and "disabledReason": "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let status = w.last_body["status"].as_str().unwrap_or("");
                let disabled_at = w.last_body["disabledAt"].as_str();
                let reason = w.last_body["disabledReason"].as_str().unwrap_or("");
                if status != "disabled" || disabled_at.is_none() || reason != args[0] {
                    return Err(format!("unexpected disabled agent view: {}", w.last_body));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^authenticating as "([^"]+)" at POST "/oauth/token" should fail immediately with 401 "invalid_client"$"#,
        |w, args| {
            Box::pin(async move {
                let name = &args[0];
                let client_id = w.strings[&format!("agent_client_id:{name}")].clone();
                let resource = w.strings["registered_resource"].clone();
                let key = &w.dpop_keys[name];
                let issuer = w.app().base.clone();
                let (st, _, body) = oauth::agent_token(
                    w.app(),
                    &issuer,
                    &client_id,
                    key,
                    &[("scope", "tickets:read"), ("resource", &resource)],
                )
                .await;
                if st != 401 || body["error"].as_str() != Some("invalid_client") {
                    return Err(format!(
                        "expected 401 invalid_client for disabled agent, got {st} {body}"
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^calling POST "/organizations/current/agents/\{id\}/disable" a second time should be idempotent with status 200$"#,
        |w, _| {
            Box::pin(async move {
                let caller_email = w.strings["disable_caller"].clone();
                let caller = w.users[&caller_email].client.clone();
                let agent_id = w.strings["last_agent_id"].clone();
                let (st, _, body) = oauth::call(
                    caller
                        .post(
                            w.app()
                                .url(&format!("/organizations/current/agents/{agent_id}/disable")),
                        )
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "reason": "second call" })),
                )
                .await;
                if st != 200 || body["status"].as_str() != Some("disabled") {
                    return Err(format!("expected idempotent 200 disabled, got {st} {body}"));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^no endpoint should exist to re-enable a disabled agent$"#,
        |w, _| {
            Box::pin(async move {
                let owner = w.users["owner@acme.test"].client.clone();
                let agent_id = w.strings["last_agent_id"].clone();
                for suffix in ["enable", "reenable", "activate", "restore"] {
                    let (st, _, _) = oauth::call(
                        owner
                            .post(w.app().url(&format!(
                                "/organizations/current/agents/{agent_id}/{suffix}"
                            )))
                            .header("sec-fetch-site", "same-origin"),
                    )
                    .await;
                    if st != 404 && st != 405 {
                        return Err(format!(
                            "unexpected re-enable route /{suffix} returned {st}"
                        ));
                    }
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the "([^"]+)" metric and an "([^"]+)" audit event should be recorded$"#,
        |w, args| {
            Box::pin(async move {
                let metric = &args[0];
                let audit_event = &args[1];
                w.start_metrics_listener().await;
                let metrics_url = format!("{}/metrics", w.metrics_base.as_ref().unwrap());
                let metrics_text = reqwest::Client::new()
                    .get(metrics_url)
                    .send()
                    .await
                    .expect("scrape metrics")
                    .text()
                    .await
                    .expect("metrics text");
                if !metrics_text.contains(&format!("{metric}_total 1")) {
                    return Err(format!(
                        "expected `{metric}_total 1` in metrics output:\n{metrics_text}"
                    ));
                }
                let owner = w.users["owner@acme.test"].client.clone();
                let (st, _, body) = oauth::call(
                    owner.get(w.app().url("/organizations/current/audit-events?limit=50")),
                )
                .await;
                if st != 200 {
                    return Err(format!("list audit events: {st} {body}"));
                }
                let serialized = body.to_string();
                if !serialized.contains(audit_event) {
                    return Err(format!(
                        "expected `{audit_event}` audit event in: {serialized}"
                    ));
                }
                Ok(())
            })
        },
    );

    // ── Feature 20: Operations Lifecycle, Seal/Unseal & ML-KEM-768 ──────

    reg.given(
        r#"^an initialized Hekatekey server started without an unseal passphrase file$"#,
        |w, _| {
            Box::pin(async move {
                w.start_sealed().await;
                Ok(())
            })
        },
    );

    reg.when(
        r#"^(?:a|the) platform operator calls GET "/admin/seal"$"#,
        |w, _| {
            Box::pin(async move {
                let op = w.users["operator"].client.clone();
                let url = w.app().url("/admin/seal");
                w.send(op.get(url)).await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be 200 with "sealed": true and "provider": "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                if w.last_status != 200
                    || w.last_body["sealed"].as_bool() != Some(true)
                    || w.last_body["provider"].as_str() != Some(args[0].as_str())
                {
                    return Err(format!(
                        "expected 200 sealed=true provider={}, got {} {}",
                        args[0], w.last_status, w.last_text
                    ));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^the platform operator calls POST "/admin/unseal" with the valid passphrase$"#,
        |w, _| {
            Box::pin(async move {
                let op = w.users["operator"].client.clone();
                let url = w.app().url("/admin/unseal");
                w.send(
                    op.post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "passphrase": UNSEAL_PASSPHRASE })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be 204 and an "([^"]+)" audit event should be recorded$"#,
        |w, args| {
            Box::pin(async move {
                if w.last_status != 204 {
                    return Err(format!(
                        "expected 204 from unseal, got {} {}",
                        w.last_status, w.last_text
                    ));
                }
                // Verify the server_unsealed audit event directly via storage.
                let event_type = hekatekey_identity::audit::AuditEventType::parse(&args[0])
                    .ok_or_else(|| format!("unknown audit event type `{}`", args[0]))?;
                let query = hekatekey_identity::audit::AuditQuery {
                    event_type: Some(event_type),
                    limit: Some(10),
                    ..Default::default()
                };
                let page = w
                    .app()
                    .state
                    .storage()
                    .audit
                    .list(&query)
                    .await
                    .map_err(|e| format!("list audit events: {e}"))?;
                if page.events.is_empty() {
                    return Err(format!(
                        "expected audit event `{}` to be recorded after unseal",
                        args[0]
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be 200 with "sealed": false$"#,
        |w, _| {
            Box::pin(async move {
                if w.last_status != 200 || w.last_body["sealed"].as_bool() != Some(false) {
                    return Err(format!(
                        "expected 200 sealed=false, got {} {}",
                        w.last_status, w.last_text
                    ));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^the platform operator calls POST "/admin/unseal" again while already unsealed$"#,
        |w, _| {
            Box::pin(async move {
                let op = w.users["operator"].client.clone();
                let url = w.app().url("/admin/unseal");
                w.send(
                    op.post(url)
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "passphrase": UNSEAL_PASSPHRASE })),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be 204 idempotently$"#,
        |w, _| {
            Box::pin(async move {
                if w.last_status != 204 {
                    return Err(format!(
                        "expected 204 idempotent re-unseal, got {} {}",
                        w.last_status, w.last_text
                    ));
                }
                Ok(())
            })
        },
    );

    reg.given(
        r#"^a random 32-byte root key and a valid passphrase$"#,
        |w, _| {
            Box::pin(async move {
                w.root_key = RootKey::generate();
                w.strings
                    .insert("hybrid_passphrase".into(), UNSEAL_PASSPHRASE.to_string());
                Ok(())
            })
        },
    );

    reg.when(
        r#"^the root key is sealed using the hybrid ML-KEM-768 passphrase provider$"#,
        |w, _| {
            Box::pin(async move {
                let kp = MlKem768Keypair::generate();
                let seed = *kp.seed();
                let provider =
                    HybridMlKem768KeyProvider::new(w.strings["hybrid_passphrase"].clone(), kp)
                        .map_err(|e| format!("construct hybrid provider: {e}"))?;
                let sealed = provider
                    .seal(&w.root_key)
                    .await
                    .map_err(|e| format!("hybrid seal failed: {e}"))?;
                w.ml_kem_seed = Some(seed);
                w.sealed_root_key = Some(sealed);
                Ok(())
            })
        },
    );

    reg.then(
        r#"^unsealing with the correct passphrase and ML-KEM-768 decapsulation key should recover the exact root key$"#,
        |w, _| {
            Box::pin(async move {
                let seed = w.ml_kem_seed.ok_or("missing ML-KEM-768 seed")?;
                let sealed = w.sealed_root_key.as_ref().ok_or("missing sealed key")?;
                let kp = MlKem768Keypair::from_seed(seed);
                let provider =
                    HybridMlKem768KeyProvider::new(w.strings["hybrid_passphrase"].clone(), kp)
                        .map_err(|e| format!("reconstruct hybrid provider: {e}"))?;
                let recovered = provider
                    .unseal(sealed)
                    .await
                    .map_err(|e| format!("hybrid unseal failed: {e}"))?;
                if recovered.as_bytes() != w.root_key.as_bytes() {
                    return Err("recovered root key did not match original 32 bytes".into());
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^tampering with the ciphertext, salt, or passphrase should fail authentication$"#,
        |w, _| {
            Box::pin(async move {
                let seed = w.ml_kem_seed.ok_or("missing ML-KEM-768 seed")?;
                let sealed = w.sealed_root_key.as_ref().ok_or("missing sealed key")?;

                // 1. Tamper with wrapped_key ciphertext.
                let mut tampered_ct = sealed.clone();
                tampered_ct.wrapped_key[0] ^= 0xFF;
                let p1 = HybridMlKem768KeyProvider::new(
                    w.strings["hybrid_passphrase"].clone(),
                    MlKem768Keypair::from_seed(seed),
                )
                .unwrap();
                if p1.unseal(&tampered_ct).await.is_ok() {
                    return Err("unsealing tampered ciphertext must fail".into());
                }

                // 2. Tamper with salt.
                let mut tampered_salt = sealed.clone();
                tampered_salt.salt[0] ^= 0x5A;
                let p2 = HybridMlKem768KeyProvider::new(
                    w.strings["hybrid_passphrase"].clone(),
                    MlKem768Keypair::from_seed(seed),
                )
                .unwrap();
                if p2.unseal(&tampered_salt).await.is_ok() {
                    return Err("unsealing tampered salt must fail".into());
                }

                // 3. Wrong passphrase.
                let p3 = HybridMlKem768KeyProvider::new(
                    "definitely-wrong-passphrase-2026",
                    MlKem768Keypair::from_seed(seed),
                )
                .unwrap();
                if p3.unseal(sealed).await.is_ok() {
                    return Err("unsealing with wrong passphrase must fail".into());
                }

                // 4. Wrong ML-KEM-768 decapsulation key.
                let p4 = HybridMlKem768KeyProvider::new(
                    w.strings["hybrid_passphrase"].clone(),
                    MlKem768Keypair::generate(),
                )
                .unwrap();
                if p4.unseal(sealed).await.is_ok() {
                    return Err("unsealing with wrong ML-KEM-768 keypair must fail".into());
                }

                Ok(())
            })
        },
    );

    // ── Feature 21: Dedicated Metrics Listener & X-Request-Id / Trace ───

    reg.given(
        r#"^the server runs with public listener on port P and no "--metrics-bind" configured$"#,
        |w, _| {
            Box::pin(async move {
                if w.metrics_base.is_some() {
                    return Err(
                        "metrics listener should not be active before --metrics-bind".into(),
                    );
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a caller requests GET "/metrics" on the public listener(?: port P)?$"#,
        |w, _| {
            Box::pin(async move {
                let url = w.app().url("/metrics");
                w.send(reqwest::Client::new().get(url)).await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response status should be 404 with header "X-Content-Type-Options: nosniff"$"#,
        |w, _| {
            Box::pin(async move {
                let nosniff = w
                    .last_headers
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if w.last_status != 404 || nosniff != "nosniff" {
                    return Err(format!(
                        "expected 404 with X-Content-Type-Options: nosniff, got {} (header='{nosniff}')",
                        w.last_status
                    ));
                }
                Ok(())
            })
        },
    );

    reg.given(
        r#"^the server runs with public listener on port P and dedicated "--metrics-bind" on loopback port M$"#,
        |w, _| {
            Box::pin(async move {
                w.start_metrics_listener().await;
                // Generate genuine traffic across static and parameterized routes so every
                // metric family emits live samples and we can assert zero PII/secret/UUID leaks.
                w.ensure_user("metrics-probe@acme.test", "MetricsOrg", DEFAULT_PASS)
                    .await;
                let probe = w.users["metrics-probe@acme.test"].client.clone();
                let user_id = w.users["metrics-probe@acme.test"].user_id.clone();
                let org_id = w.users["metrics-probe@acme.test"].org_id.clone();

                let (tok_st, _, tok_body) = oauth::call(
                    probe
                        .post(w.app().url("/auth/token"))
                        .header("sec-fetch-site", "same-origin"),
                )
                .await;
                if tok_st != 200 {
                    return Err(format!("metrics probe /auth/token failed: {tok_st} {tok_body}"));
                }
                let access_token = tok_body["access_token"].as_str().unwrap_or("").to_string();
                let refresh_token = tok_body["refresh_token"].as_str().unwrap_or("").to_string();

                let _ = oauth::call(
                    reqwest::Client::new()
                        .post(w.app().url("/auth/login"))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({
                            "email": "metrics-probe@acme.test",
                            "password": "WrongPassword#123!"
                        })),
                )
                .await;

                // Exercise a parameterized route and increment the agent kill switch metric.
                let key = oauth::DpopKey::generate();
                let agent = oauth::create_agent(w.app(), &probe, &key, json!({})).await;
                let agent_id = agent["agentId"].as_str().unwrap_or("").to_string();
                let (dis_st, _, dis_body) = oauth::call(
                    probe
                        .post(
                            w.app()
                                .url(&format!("/organizations/current/agents/{agent_id}/disable")),
                        )
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({ "reason": "metrics probe" })),
                )
                .await;
                if dis_st != 200 {
                    return Err(format!("metrics probe disable agent failed: {dis_st} {dis_body}"));
                }

                w.tokens.insert(
                    "metrics_sensitive".into(),
                    json!({
                        "email": "metrics-probe@acme.test",
                        "orgId": org_id,
                        "userId": user_id,
                        "agentId": agent_id,
                        "accessToken": access_token,
                        "refreshToken": refresh_token,
                    }),
                );
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a (?:scraper|caller) requests GET "([^"]+)" on the dedicated metrics listener port M$"#,
        |w, args| {
            Box::pin(async move {
                let base = w
                    .metrics_base
                    .as_ref()
                    .ok_or("metrics listener not started")?;
                let url = format!("{base}{}", args[0]);
                w.send(reqwest::Client::new().get(url)).await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should carry Content-Type "([^"]+)", "Cache-Control: no-store", and "X-Content-Type-Options: nosniff"$"#,
        |w, args| {
            Box::pin(async move {
                let ct = w
                    .last_headers
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let cc = w
                    .last_headers
                    .get(CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let nosniff = w
                    .last_headers
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if ct != args[0] || cc != "no-store" || nosniff != "nosniff" {
                    return Err(format!(
                        "unexpected metrics headers: content-type='{ct}', cache-control='{cc}', x-content-type-options='{nosniff}'"
                    ));
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the metrics output should include "([^"]+)", "([^"]+)", "([^"]+)", "([^"]+)", and "([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                for metric in &args {
                    if !w.last_text.contains(metric.as_str()) {
                        return Err(format!(
                            "missing metric `{metric}` in OpenMetrics output:\n{}",
                            w.last_text
                        ));
                    }
                }
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the metrics output should use normalized route templates and contain zero secrets, tokens, emails, or tenant UUIDs$"#,
        |w, _| {
            Box::pin(async move {
                let text = &w.last_text;
                for expected_template in [
                    r#"route="/auth/token""#,
                    r#"route="/organizations/current/agents/{agent_id}/disable""#,
                ] {
                    if !text.contains(expected_template) {
                        return Err(format!(
                            "expected normalized route template `{expected_template}` in OpenMetrics output:\n{text}"
                        ));
                    }
                }
                let sensitive = w
                    .tokens
                    .get("metrics_sensitive")
                    .ok_or("missing metrics_sensitive probe data")?;
                let forbidden: Vec<(&str, &str)> = vec![
                    ("email", sensitive["email"].as_str().unwrap_or("")),
                    ("orgId", sensitive["orgId"].as_str().unwrap_or("")),
                    ("userId", sensitive["userId"].as_str().unwrap_or("")),
                    ("agentId", sensitive["agentId"].as_str().unwrap_or("")),
                    ("accessToken", sensitive["accessToken"].as_str().unwrap_or("")),
                    ("refreshToken", sensitive["refreshToken"].as_str().unwrap_or("")),
                    ("refresh_prefix", "wsr_"),
                    ("jwt_prefix", "eyJ"),
                    ("at_sign", "@"),
                    ("organization_label", "organization="),
                    ("password_word", "password"),
                    ("secret_word", "secret"),
                ];
                for (label, needle) in forbidden {
                    if !needle.is_empty() && text.contains(needle) {
                        return Err(format!(
                            "metrics output leaked forbidden `{label}` (`{needle}`):\n{text}"
                        ));
                    }
                }
                if !text.ends_with("# EOF\n") {
                    return Err(format!(
                        "metrics output missing OpenMetrics `# EOF` terminator:\n{text}"
                    ));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a client sends GET "([^"]+)" with header "X-Request-Id: ([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let url = w.app().url(&args[0]);
                w.send(
                    reqwest::Client::new()
                        .get(url)
                        .header("X-Request-Id", &args[1]),
                )
                .await;
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should echo "X-Request-Id: ([^"]+)"$"#,
        |w, args| {
            Box::pin(async move {
                let actual = w
                    .last_headers
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if actual != args[0] {
                    return Err(format!(
                        "expected X-Request-Id `{}`, got `{actual}`",
                        args[0]
                    ));
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a client sends GET "([^"]+)" with no "X-Request-Id" or an invalid control-character/129-byte "X-Request-Id"$"#,
        |w, args| {
            Box::pin(async move {
                let url = w.app().url(&args[0]);
                let client = reqwest::Client::new();
                let r1 = client.get(&url).send().await.expect("get without req id");
                let id1 = r1
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();

                let too_long = "a".repeat(129);
                let r2 = client
                    .get(&url)
                    .header("X-Request-Id", &too_long)
                    .send()
                    .await
                    .expect("get with 129-byte req id");
                let id2 = r2
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();

                let r3 = client
                    .get(&url)
                    .header("X-Request-Id", "bad value with space")
                    .send()
                    .await
                    .expect("get with invalid space req id");
                let id3 = r3
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();

                let r4 = client
                    .get(&url)
                    .header(
                        "X-Request-Id",
                        HeaderValue::from_bytes(b"bad\tcontrol").unwrap(),
                    )
                    .send()
                    .await
                    .expect("get with control-char req id");
                let id4 = r4
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();

                w.tokens.insert(
                    "generated_request_ids".into(),
                    json!({
                        "absent": id1,
                        "tooLong": id2,
                        "invalidSpace": id3,
                        "invalidControl": id4,
                    }),
                );
                Ok(())
            })
        },
    );

    reg.then(
        r#"^the response should include a freshly generated UUIDv7 "X-Request-Id"$"#,
        |w, _| {
            Box::pin(async move {
                let ids = &w.tokens["generated_request_ids"];
                let mut seen = std::collections::HashSet::new();
                for field in ["absent", "tooLong", "invalidSpace", "invalidControl"] {
                    let raw = ids[field].as_str().unwrap_or("");
                    let parsed = Uuid::parse_str(raw)
                        .map_err(|e| format!("{field} X-Request-Id `{raw}` is not a UUID: {e}"))?;
                    if parsed.get_version_num() != 7 {
                        return Err(format!(
                            "{field} X-Request-Id `{raw}` expected UUIDv7, got v{}",
                            parsed.get_version_num()
                        ));
                    }
                    if !seen.insert(raw.to_string()) {
                        return Err(format!(
                            "expected distinct freshly generated UUIDv7s: {ids}"
                        ));
                    }
                }
                Ok(())
            })
        },
    );

    reg.when(
        r#"^a client sends a valid W3C "traceparent" header$"#,
        |w, _| {
            Box::pin(async move {
                ensure_otel_tracing_installed();

                // Spin up a real local HTTPS capture server serving a client's jwks_uri so
                // POST /oauth/token triggers a genuine server outbound HTTPS request.
                let capture = tls::TestHttps::start().await;
                let client_key = oauth::DpopKey::generate();
                let mut pub_jwk = client_key.public_jwk();
                pub_jwk["kid"] = json!("trace-k1");
                capture.set("/jwks", tls::Route::json(&json!({ "keys": [pub_jwk] })));
                let jwks_url = capture.url("/jwks");
                let outbound = capture.outbound();
                w.start_unsealed_with_outbound(outbound).await;

                w.ensure_user("trace-owner@acme.test", "TraceOrg", DEFAULT_PASS)
                    .await;
                let owner = w.users["trace-owner@acme.test"].client.clone();
                let oid = w.orgs["TraceOrg"].clone();
                let (st, _, created) = oauth::call(
                    owner
                        .post(w.app().url(&format!("/admin/organizations/{oid}/clients")))
                        .header("sec-fetch-site", "same-origin")
                        .json(&json!({
                            "grant_types": ["client_credentials"],
                            "response_types": [],
                            "scope": "reports:read",
                            "token_endpoint_auth_method": "private_key_jwt",
                            "jwks_uri": jwks_url,
                        })),
                )
                .await;
                if st != 201 {
                    return Err(format!("register trace client failed: {st} {created}"));
                }
                let client_id = created["clientId"]
                    .as_str()
                    .ok_or("missing clientId")?
                    .to_string();
                let issuer = w.app().base.clone();
                let assertion = client_key.sign(
                    &json!({ "alg": "ES256", "kid": "trace-k1", "typ": "JWT" }),
                    &json!({
                        "iss": client_id,
                        "sub": client_id,
                        "aud": issuer,
                        "iat": Utc::now().timestamp(),
                        "exp": Utc::now().timestamp() + 120,
                        "jti": Uuid::new_v4().to_string(),
                    }),
                );

                let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
                let parent_span_id = "00f067aa0ba902b7";
                let traceparent = format!("00-{trace_id}-{parent_span_id}-01");
                let token_url = w.app().url("/oauth/token");
                w.send(
                    reqwest::Client::new()
                        .post(token_url)
                        .header("traceparent", &traceparent)
                        .header("tracestate", "vendor=hekatekey")
                        .form(&[
                            ("grant_type", "client_credentials"),
                            ("scope", "reports:read"),
                            ("client_assertion_type", oauth::JWT_BEARER),
                            ("client_assertion", assertion.as_str()),
                        ]),
                )
                .await;
                w.strings.insert("trace_id".into(), trace_id.to_string());
                w.strings
                    .insert("parent_span_id".into(), parent_span_id.to_string());
                w.capture_https = Some(capture);
                Ok(())
            })
        },
    );

    reg.then(
        r#"^outbound server requests triggered by the flow should propagate W3C "traceparent"$"#,
        |w, _| {
            Box::pin(async move {
                if w.last_status != 200 {
                    return Err(format!(
                        "expected 200 from traced POST /oauth/token, got {} {}",
                        w.last_status, w.last_text
                    ));
                }
                let capture = w
                    .capture_https
                    .as_ref()
                    .ok_or("missing local HTTPS capture server")?;
                let reqs = capture.requests("/jwks");
                if reqs.is_empty() {
                    return Err("expected server to perform an outbound GET /jwks request".into());
                }
                let trace_id = &w.strings["trace_id"];
                let parent_span_id = &w.strings["parent_span_id"];
                let raw_headers = &reqs[0].0;
                let mut found_tp: Option<String> = None;
                let mut found_ts: Option<String> = None;
                for line in raw_headers.lines() {
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("traceparent") {
                            found_tp = Some(value.trim().to_string());
                        } else if name.eq_ignore_ascii_case("tracestate") {
                            found_ts = Some(value.trim().to_string());
                        }
                    }
                }
                let tp = found_tp.ok_or_else(|| {
                    format!("outbound GET /jwks request omitted traceparent:\n{raw_headers}")
                })?;
                let expected_prefix = format!("00-{trace_id}-");
                if !tp.starts_with(&expected_prefix) {
                    return Err(format!(
                        "expected outbound traceparent starting with `{expected_prefix}`, got `{tp}`"
                    ));
                }
                if tp == format!("00-{trace_id}-{parent_span_id}-01") {
                    return Err(format!(
                        "expected server to create a child span rather than echoing parent span `{tp}`"
                    ));
                }
                if found_ts.as_deref() != Some("vendor=hekatekey") {
                    return Err(format!(
                        "expected outbound tracestate `vendor=hekatekey`, got `{found_ts:?}`"
                    ));
                }
                Ok(())
            })
        },
    );
}
