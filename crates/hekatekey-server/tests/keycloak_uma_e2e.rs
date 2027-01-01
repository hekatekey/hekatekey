//! UMA 2.0 on a realm: discovery, the Protection API, and the
//! `urn:ietf:params:oauth:grant-type:uma-ticket` grant.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_server::testing::oauth::claims_of;
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::scim::{bearer, send, Resp, PASSWORD};
use reqwest::Method;
use serde_json::{json, Value};

const GRANT: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
const PHOTOS: (&str, &str) = ("photos", "photos-secret");

struct Stage {
    photos: String,
    server: String,
    pat: String,
    ada: String,
    subject: String,
    album: String,
    loose: String,
    permission: String,
    account: String,
    protection: Value,
    alg: String,
}

#[tokio::test]
async fn uma_protection_and_ticket_grant() {
    let Some(world) = world("kc_uma").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let stage = prepare(&world).await;
    discovery(&world, &stage.alg).await;
    protection_token(&world, &stage).await;
    resources(&world, &stage).await;
    remote_and_policy_route(&world, &stage).await;
    tickets(&world, &stage).await;
    policies(&world, &stage).await;
    strategies(&world, &stage).await;
    enforcement(&world, &stage).await;
    rejected(&world, &stage).await;
    other_realm(&world, &stage).await;
    world.done().await;
}

async fn prepare(world: &World) -> Stage {
    let (photos, server, pat) = photos_client(world).await;
    let (ada, subject) = ada_with_reader(world).await;
    let (account, protection) = service_account(world, &photos).await;
    let (album, loose, permission) = album_permission(world, &pat, &server).await;
    Stage {
        photos,
        server,
        pat,
        ada,
        subject,
        album,
        loose,
        permission,
        account,
        protection,
        alg: signing_alg(world).await,
    }
}

async fn photos_client(world: &World) -> (String, String, String) {
    let opened = world
        .admin(
            Method::PUT,
            &format!("/clients/{}", world.client),
            json!({ "directAccessGrantsEnabled": true }),
        )
        .await;
    assert_eq!(opened.status, 204, "{}", opened.text);
    let photos = created(
        &world
            .admin(
                Method::POST,
                "/clients",
                json!({
                    "clientId": "photos",
                    "secret": "photos-secret",
                    "redirectUris": ["https://photos.example/cb"],
                    "authorizationServicesEnabled": true,
                    "authorizationSettings": { "scopes": [{ "name": "view" }] }
                }),
            )
            .await,
    );
    let pat = token_of(
        &world
            .token_as(Some(PHOTOS), &[("grant_type", "client_credentials")])
            .await,
    );
    (
        photos.clone(),
        format!("/clients/{photos}/authz/resource-server"),
        pat,
    )
}

async fn ada_with_reader(world: &World) -> (String, String) {
    let ada = created(
        &world
            .admin(
                Method::POST,
                "/users",
                json!({
                    "username": "ada",
                    "email": "ada@example.com",
                    "enabled": true,
                    "emailVerified": true,
                    "credentials": [{ "type": "password", "value": PASSWORD }]
                }),
            )
            .await,
    );
    let reader = world
        .admin(Method::POST, "/roles", json!({ "name": "reader" }))
        .await;
    assert_eq!(reader.status, 201, "{}", reader.text);
    let reader = world.admin(Method::GET, "/roles/reader", Value::Null).await;
    assert_eq!(reader.status, 200, "{}", reader.text);
    let mapped = world
        .admin(
            Method::POST,
            &format!("/users/{ada}/role-mappings/realm"),
            json!([reader.body]),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
    let subject = token_of(
        &world
            .token(&[
                ("grant_type", "password"),
                ("username", "ada"),
                ("password", PASSWORD),
            ])
            .await,
    );
    (ada, subject)
}

async fn service_account(world: &World, photos: &str) -> (String, Value) {
    let account = world
        .admin(
            Method::GET,
            &format!("/clients/{photos}/service-account-user"),
            Value::Null,
        )
        .await;
    assert_eq!(account.status, 200, "{}", account.text);
    let protection = world
        .admin(
            Method::GET,
            &format!("/clients/{photos}/roles/uma_protection"),
            Value::Null,
        )
        .await;
    assert_eq!(protection.status, 200, "{}", protection.text);
    (
        account.body["id"].as_str().unwrap().to_string(),
        protection.body,
    )
}

async fn album_permission(world: &World, pat: &str, server: &str) -> (String, String, String) {
    let album = resource(
        world,
        pat,
        json!({
            "name": "Album",
            "type": "photo",
            "uris": ["/albums/1"],
            "scopes": [{ "name": "view" }]
        }),
    )
    .await;
    // `view` exists so a ticket can name it; no permission governs Loose.
    let loose = resource(
        world,
        pat,
        json!({
            "name": "Loose",
            "type": "note",
            "uris": ["/notes/1"],
            "scopes": [{ "name": "view" }]
        }),
    )
    .await;
    let role_policy = world
        .admin(
            Method::POST,
            &format!("{server}/policy/role"),
            json!({ "name": "readers", "logic": "POSITIVE", "roles": [{ "id": "reader" }] }),
        )
        .await;
    assert_eq!(role_policy.status, 201, "{}", role_policy.text);
    let permission = created_body(
        &world
            .admin(
                Method::POST,
                &format!("{server}/permission/resource"),
                json!({
                    "name": "album-access",
                    "resources": ["Album"],
                    "policies": ["readers"],
                    "decisionStrategy": "UNANIMOUS"
                }),
            )
            .await,
    );
    (album, loose, permission)
}

async fn signing_alg(world: &World) -> String {
    let oidc = send(
        reqwest::Client::new().get(
            world
                .app
                .url("/realms/acme/.well-known/openid-configuration"),
        ),
    )
    .await;
    assert_eq!(oidc.status, 200, "{}", oidc.text);
    oidc.body["access_token_signing_alg_values_supported"][0]
        .as_str()
        .unwrap()
        .to_string()
}

async fn discovery(world: &World, alg: &str) {
    let url = world.app.url("/realms/acme/.well-known/uma2-configuration");
    let doc = send(reqwest::Client::new().get(&url)).await;
    assert_eq!(doc.status, 200, "{}", doc.text);
    let issuer = doc.body["issuer"].as_str().unwrap();
    assert!(issuer.ends_with("/realms/acme"), "{issuer}");
    assert_eq!(
        doc.body["token_endpoint"],
        format!("{issuer}/protocol/openid-connect/token")
    );
    assert_eq!(
        doc.body["jwks_uri"],
        format!("{issuer}/protocol/openid-connect/certs")
    );
    assert_eq!(
        doc.body["resource_registration_endpoint"],
        format!("{issuer}/authz/protection/resource_set")
    );
    assert_eq!(
        doc.body["permission_endpoint"],
        format!("{issuer}/authz/protection/permission")
    );
    assert_eq!(
        doc.body["policy_endpoint"],
        format!("{issuer}/authz/protection/uma-policy")
    );
    assert_eq!(doc.body["grant_types_supported"], json!([GRANT]));
    assert_eq!(
        doc.body["response_modes_supported"],
        json!(["decision", "permissions", "jwt"])
    );
    let methods = strings(&doc.body["token_endpoint_auth_methods_supported"]);
    for method in [
        "client_secret_basic",
        "client_secret_post",
        "client_secret_jwt",
        "private_key_jwt",
        "none",
    ] {
        assert!(methods.iter().any(|item| item == method), "{methods:?}");
    }
    assert!(
        !methods.iter().any(|item| item == "tls_client_auth"),
        "{methods:?}"
    );
    let head = send(reqwest::Client::new().head(&url)).await;
    assert_eq!(head.status, 200, "{}", head.text);
    let posted = send(reqwest::Client::new().post(&url)).await;
    assert_eq!(posted.status, 405, "{}", posted.text);

    let oidc = send(
        reqwest::Client::new().get(
            world
                .app
                .url("/realms/acme/.well-known/openid-configuration"),
        ),
    )
    .await;
    assert_eq!(oidc.status, 200, "{}", oidc.text);
    let grants = strings(&oidc.body["grant_types_supported"]);
    assert!(!grants.iter().any(|item| item == GRANT), "{grants:?}");
    assert_eq!(
        oidc.body["access_token_signing_alg_values_supported"][0],
        alg
    );
}

async fn protection_token(world: &World, stage: &Stage) {
    let url = world.app.url("/realms/acme/authz/protection/resource_set");
    let missing = send(reqwest::Client::new().get(&url)).await;
    assert_eq!(missing.status, 401, "{}", missing.text);
    assert_eq!(missing.header("www-authenticate").as_deref(), Some("UMA"));
    let listed = protect(world, &stage.pat, Method::GET, "/resource_set", None).await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    let path = format!(
        "/users/{}/role-mappings/clients/{}",
        stage.account, stage.photos
    );
    let removed = world
        .admin(Method::DELETE, &path, json!([stage.protection]))
        .await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    let denied = protect(world, &stage.pat, Method::GET, "/resource_set", None).await;
    assert_eq!(denied.status, 403, "{}", denied.text);
    assert!(
        denied.header("www-authenticate").is_none(),
        "{}",
        denied.text
    );
    let restored = world
        .admin(Method::POST, &path, json!([stage.protection]))
        .await;
    assert_eq!(restored.status, 204, "{}", restored.text);
    let again = protect(world, &stage.pat, Method::GET, "/resource_set", None).await;
    assert_eq!(again.status, 200, "{}", again.text);

    // A client_credentials token minted for another API (`resource`) includes
    // `azp` in `aud`; that self-reference must not act as a Protection API token.
    let reg_api = send(
        world
            .owner
            .api
            .post(world.app.url("/organizations/current/resources"))
            .json(&json!({ "resource": "https://api.acme.test", "name": "Acme API" })),
    )
    .await;
    assert_eq!(reg_api.status, 201, "{}", reg_api.text);
    let other_api = token_of(
        &world
            .token_as(
                Some(PHOTOS),
                &[
                    ("grant_type", "client_credentials"),
                    ("resource", "https://api.acme.test"),
                ],
            )
            .await,
    );
    let get_other = protect(world, &other_api, Method::GET, "/resource_set", None).await;
    assert_eq!(get_other.status, 401, "{}", get_other.text);
    let post_other = protect(
        world,
        &other_api,
        Method::POST,
        "/resource_set",
        Some(json!({ "name": "ForAnotherApi", "type": "photo" })),
    )
    .await;
    assert_eq!(post_other.status, 401, "{}", post_other.text);

    // Same rule for a user token issued to the resource server itself with `resource`:
    // rejected on both bearer and subject_token UMA ticket grant paths.
    let direct_on = world
        .admin(
            Method::PUT,
            &format!("/clients/{}", stage.photos),
            json!({ "directAccessGrantsEnabled": true }),
        )
        .await;
    assert_eq!(direct_on.status, 204, "{}", direct_on.text);
    let user_other_api = token_of(
        &world
            .token_as(
                Some(PHOTOS),
                &[
                    ("grant_type", "password"),
                    ("username", "ada"),
                    ("password", PASSWORD),
                    ("resource", "https://api.acme.test"),
                ],
            )
            .await,
    );
    let bearer_denied = send(
        bearer(&user_other_api)
            .post(world.app.url("/realms/acme/protocol/openid-connect/token"))
            .form(&[
                ("grant_type", GRANT),
                ("audience", "photos"),
                ("response_mode", "decision"),
            ]),
    )
    .await;
    denied_grant(&bearer_denied, 401, "invalid_token");
    let subject_denied = grant_fields(
        world,
        &[
            ("grant_type", GRANT),
            ("audience", "photos"),
            ("subject_token", &user_other_api),
            ("response_mode", "decision"),
        ],
    )
    .await;
    denied_grant(&subject_denied, 400, "invalid_grant");
    let direct_off = world
        .admin(
            Method::PUT,
            &format!("/clients/{}", stage.photos),
            json!({ "directAccessGrantsEnabled": false }),
        )
        .await;
    assert_eq!(direct_off.status, 204, "{}", direct_off.text);
}

async fn resources(world: &World, stage: &Stage) {
    let ids = id_list(&protect(world, &stage.pat, Method::GET, "/resource_set", None).await);
    assert!(ids.contains(&stage.album), "{ids:?}");
    assert!(ids.contains(&stage.loose), "{ids:?}");
    let exact = query(world, &stage.pat, "name=Album&exactName=true").await;
    assert_eq!(id_list(&exact), vec![stage.album.clone()]);
    let typed = query(world, &stage.pat, "type=photo").await;
    assert_eq!(id_list(&typed), vec![stage.album.clone()]);
    let missing_scope = query(world, &stage.pat, "scope=missing").await;
    assert_eq!(missing_scope.body, json!([]));
    let by_scope = query(world, &stage.pat, "scope=view").await;
    let scoped = id_list(&by_scope);
    assert!(
        scoped.contains(&stage.album) && scoped.contains(&stage.loose),
        "{scoped:?}"
    );
    let by_id = query(world, &stage.pat, &format!("_id={}", stage.album)).await;
    assert_eq!(id_list(&by_id), vec![stage.album.clone()]);
    let sentinel = query(world, &stage.pat, "first=-1&max=-1").await;
    assert_eq!(sentinel.status, 200, "{}", sentinel.text);
    let negative = query(world, &stage.pat, "first=-2").await;
    assert_eq!(negative.status, 400, "{}", negative.text);
    let matched = query(world, &stage.pat, "matchingUri=/ALBUMS/1").await;
    assert_eq!(id_list(&matched), vec![stage.album.clone()]);
    let owned = query(world, &stage.pat, "owner=photos").await;
    assert_eq!(id_list(&owned).len(), 2, "{}", owned.text);
    let deep = query(world, &stage.pat, "deep=true&exactName=true&name=Album").await;
    assert_eq!(deep.body[0]["name"], "Album");
    assert_eq!(deep.body[0]["_id"], stage.album);
    let one = protect(
        world,
        &stage.pat,
        Method::GET,
        &format!("/resource_set/{}", stage.album),
        None,
    )
    .await;
    assert_eq!(one.status, 200, "{}", one.text);
    assert!(one.body.get("scopes").is_some(), "{}", one.text);
    let renamed = protect(
        world,
        &stage.pat,
        Method::PUT,
        &format!("/resource_set/{}", stage.album),
        Some(json!({
            "name": "Album",
            "type": "photo",
            "uris": ["/albums/1"],
            "displayName": "Holiday",
            "scopes": [{ "name": "view" }]
        })),
    )
    .await;
    assert_eq!(renamed.status, 204, "{}", renamed.text);
    let read = protect(
        world,
        &stage.pat,
        Method::GET,
        &format!("/resource_set/{}", stage.album),
        None,
    )
    .await;
    assert_eq!(read.body["displayName"], "Holiday");
    let slash = protect(world, &stage.pat, Method::GET, "/resource_set/", None).await;
    assert_eq!(slash.status, 200, "{}", slash.text);
}

async fn remote_and_policy_route(world: &World, stage: &Stage) {
    let off = world
        .admin(
            Method::PUT,
            &stage.server,
            json!({ "allowRemoteResourceManagement": false }),
        )
        .await;
    assert_eq!(off.status, 204, "{}", off.text);
    let refused = protect(
        world,
        &stage.pat,
        Method::POST,
        "/resource_set",
        Some(json!({ "name": "Blocked", "scopes": [{ "name": "view" }] })),
    )
    .await;
    assert_eq!(refused.status, 403, "{}", refused.text);
    let still = protect(
        world,
        &stage.pat,
        Method::GET,
        &format!("/resource_set/{}", stage.album),
        None,
    )
    .await;
    assert_eq!(still.status, 200, "{}", still.text);
    let on = world
        .admin(
            Method::PUT,
            &stage.server,
            json!({ "allowRemoteResourceManagement": true }),
        )
        .await;
    assert_eq!(on.status, 204, "{}", on.text);
    for path in ["/uma-policy", "/uma-policy/1"] {
        let answer = protect(world, &stage.pat, Method::GET, path, None).await;
        assert_eq!(answer.status, 404, "{path}: {}", answer.text);
        let posted = protect(world, &stage.pat, Method::POST, path, Some(json!({}))).await;
        assert_eq!(posted.status, 404, "{path}: {}", posted.text);
    }
}

async fn tickets(world: &World, stage: &Stage) {
    let issued = protect(
        world,
        &stage.pat,
        Method::POST,
        "/permission",
        Some(json!({ "resource_id": stage.album, "resource_scopes": ["view"] })),
    )
    .await;
    assert_eq!(issued.status, 201, "{}", issued.text);
    let ticket = issued.body["ticket"].as_str().unwrap();
    let claims = claims_of(ticket);
    assert_eq!(header(ticket)["alg"], stage.alg);
    assert_eq!(header(ticket)["typ"], "uma-ticket");
    assert_eq!(claims["aud"], "photos");
    assert_eq!(claims["permissions"][0]["resource_id"], stage.album);
    assert_eq!(claims["permissions"][0]["resource_scopes"], json!(["view"]));
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        300
    );
    permitted(&grant(world, stage, "decision", &[], Some(ticket)).await);
    denied_grant(
        &grant(world, stage, "decision", &[], Some(ticket)).await,
        400,
        "invalid_grant",
    );

    let again = issue(world, &stage.pat, &stage.album).await;
    let mut forged_claims = claims_of(&again);
    let later = forged_claims["exp"].as_i64().unwrap() + 3_600;
    forged_claims["exp"] = json!(later);
    let forged = world.sign(Some("uma-ticket"), &forged_claims).await;
    denied_grant(
        &grant(world, stage, "decision", &[], Some(&forged)).await,
        400,
        "invalid_grant",
    );
    permitted(&grant(world, stage, "decision", &[], Some(&again)).await);

    let preferred = issue(world, &stage.pat, &stage.album).await;
    permitted(
        &grant(
            world,
            stage,
            "decision",
            &["Nope#view".to_string()],
            Some(&preferred),
        )
        .await,
    );
}

async fn policies(world: &World, stage: &Stage) {
    permitted(&grant(world, stage, "decision", &["Album#view".into()], None).await);
    let removed = world
        .admin(
            Method::DELETE,
            &format!("/users/{}/role-mappings/realm", stage.ada),
            json!([world
                .admin(Method::GET, "/roles/reader", Value::Null)
                .await
                .body]),
        )
        .await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    denied_grant(
        &grant(world, stage, "decision", &["Album#view".into()], None).await,
        403,
        "access_denied",
    );
    let user_policy = world
        .admin(
            Method::POST,
            &format!("{}/policy/user", stage.server),
            json!({ "name": "ada-user", "users": ["ada"] }),
        )
        .await;
    assert_eq!(user_policy.status, 201, "{}", user_policy.text);
    set_policies(world, stage, &["ada-user"], "UNANIMOUS").await;
    permitted(&grant(world, stage, "decision", &["Album#view".into()], None).await);

    let group = created(
        &world
            .admin(Method::POST, "/groups", json!({ "name": "readers" }))
            .await,
    );
    let joined = world
        .admin(
            Method::PUT,
            &format!("/users/{}/groups/{group}", stage.ada),
            json!({}),
        )
        .await;
    assert_eq!(joined.status, 204, "{}", joined.text);
    let group = world
        .admin(Method::GET, &format!("/groups/{group}"), Value::Null)
        .await;
    let path = group.body["path"].as_str().unwrap();
    let group_policy = world
        .admin(
            Method::POST,
            &format!("{}/policy/group", stage.server),
            json!({ "name": "in-readers", "groups": [{ "path": path }] }),
        )
        .await;
    assert_eq!(group_policy.status, 201, "{}", group_policy.text);
    set_policies(world, stage, &["in-readers"], "UNANIMOUS").await;
    permitted(&grant(world, stage, "decision", &["Album".into()], None).await);
    let reader = world.admin(Method::GET, "/roles/reader", Value::Null).await;
    let restored = world
        .admin(
            Method::POST,
            &format!("/users/{}/role-mappings/realm", stage.ada),
            json!([reader.body]),
        )
        .await;
    assert_eq!(restored.status, 204, "{}", restored.text);
}

async fn strategies(world: &World, stage: &Stage) {
    let negative = world
        .admin(
            Method::POST,
            &format!("{}/policy/user", stage.server),
            json!({ "name": "not-ada", "logic": "NEGATIVE", "users": ["ada"] }),
        )
        .await;
    assert_eq!(negative.status, 201, "{}", negative.text);
    set_policies(world, stage, &["readers", "not-ada"], "UNANIMOUS").await;
    denied_grant(
        &grant(world, stage, "decision", &["Album#view".into()], None).await,
        403,
        "access_denied",
    );
    set_policies(world, stage, &["readers", "not-ada"], "AFFIRMATIVE").await;
    permitted(&grant(world, stage, "decision", &["Album#view".into()], None).await);
    set_policies(world, stage, &["readers", "not-ada"], "CONSENSUS").await;
    denied_grant(
        &grant(world, stage, "decision", &["Album#view".into()], None).await,
        403,
        "access_denied",
    );
    set_policies(world, stage, &["readers"], "CONSENSUS").await;
    let both = ["Album#view".to_string(), format!("{}#view", stage.loose)];
    denied_grant(
        &grant(world, stage, "decision", &both, None).await,
        403,
        "access_denied",
    );
    let listed = grant(world, stage, "permissions", &both, None).await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    assert_eq!(listed.body.as_array().unwrap().len(), 1, "{}", listed.text);
    assert_eq!(listed.body[0]["rsname"], "Album");
    assert_eq!(listed.body[0]["rsid"], stage.album);
    let rpt = grant(world, stage, "", &["Album#view".into()], None).await;
    assert_eq!(rpt.status, 200, "{}", rpt.text);
    let access = rpt.body["access_token"].as_str().unwrap();
    assert_eq!(header(access)["alg"], stage.alg);
    let claims = claims_of(access);
    assert_eq!(claims["authorization"]["permissions"][0]["rsname"], "Album");
    assert_eq!(
        claims["authorization"]["permissions"][0]["rsid"],
        stage.album
    );
    assert_eq!(
        claims["authorization"]["permissions"][0]["scopes"],
        json!(["view"])
    );
    denied_grant(
        &grant(world, stage, "", &both, None).await,
        403,
        "access_denied",
    );
}

async fn enforcement(world: &World, stage: &Stage) {
    let loose = format!("{}#view", stage.loose);
    set_mode(world, stage, "ENFORCING").await;
    denied_grant(
        &grant(world, stage, "decision", std::slice::from_ref(&loose), None).await,
        403,
        "access_denied",
    );
    set_mode(world, stage, "PERMISSIVE").await;
    permitted(&grant(world, stage, "decision", std::slice::from_ref(&loose), None).await);
    set_policies(world, stage, &["not-ada"], "UNANIMOUS").await;
    set_mode(world, stage, "DISABLED").await;
    permitted(&grant(world, stage, "decision", &["Album#view".into()], None).await);
    set_policies(world, stage, &["readers"], "UNANIMOUS").await;
    set_mode(world, stage, "ENFORCING").await;
}

async fn rejected(world: &World, stage: &Stage) {
    denied_grant(
        &grant(world, stage, "decision", &["Nope#view".into()], None).await,
        400,
        "invalid_resource",
    );
    denied_grant(
        &grant(world, stage, "decision", &["Album#nope".into()], None).await,
        400,
        "invalid_scope",
    );
    for (name, value, expected_error) in [
        ("claim_token", "x", "invalid_request"),
        (
            "claim_token_format",
            "urn:ietf:params:oauth:token-type:jwt",
            "invalid_request",
        ),
        ("submit_request", "not-a-bool", "invalid_request"),
        ("pct", "x", "invalid_grant"),
        ("rpt", "x", "invalid_grant"),
        ("permission_resource_format", "bogus", "invalid_request"),
        (
            "permission_resource_matching_uri",
            "true",
            "invalid_request",
        ),
        ("response_include_resource_name", "maybe", "invalid_request"),
        ("response_permissions_limit", "0", "invalid_request"),
    ] {
        let answer = grant_fields(
            world,
            &[
                ("grant_type", GRANT),
                ("audience", "photos"),
                ("response_mode", "decision"),
                ("permission", "Album#view"),
                ("subject_token", stage.subject.as_str()),
                (name, value),
            ],
        )
        .await;
        denied_grant(&answer, 400, expected_error);
    }
    let allowed = grant_fields(
        world,
        &[
            ("grant_type", GRANT),
            ("audience", "photos"),
            ("response_mode", "decision"),
            ("permission", "Album#view"),
            ("subject_token", stage.subject.as_str()),
            ("submit_request", "false"),
        ],
    )
    .await;
    permitted(&allowed);
    denied_grant(
        &grant_fields(
            world,
            &[
                ("grant_type", GRANT),
                ("permission", "Album#view"),
                ("subject_token", stage.subject.as_str()),
            ],
        )
        .await,
        400,
        "invalid_request",
    );
    denied_grant(
        &grant_fields(
            world,
            &[
                ("grant_type", GRANT),
                ("audience", "photos"),
                ("audience", "other"),
                ("permission", "Album#view"),
                ("subject_token", stage.subject.as_str()),
            ],
        )
        .await,
        400,
        "invalid_request",
    );
    denied_grant(
        &grant_fields(
            world,
            &[
                ("grant_type", GRANT),
                ("audience", "nope"),
                ("permission", "Album#view"),
                ("subject_token", stage.subject.as_str()),
            ],
        )
        .await,
        400,
        "unauthorized_client",
    );
}

async fn other_realm(world: &World, stage: &Stage) {
    let owner = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(owner.status, 200, "{}", owner.text);
    let api = bearer(owner.body["access_token"].as_str().unwrap());
    let made = send(
        api.post(world.app.url("/admin/realms"))
            .json(&json!({ "realm": "north" })),
    )
    .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let client = send(
        api.post(world.app.url("/admin/realms/north/clients"))
            .json(&json!({
                "clientId": "photos2",
                "secret": "photos2-secret",
                "redirectUris": ["https://photos.example/cb"],
                "authorizationServicesEnabled": true,
                "authorizationSettings": { "scopes": [{ "name": "view" }] }
            })),
    )
    .await;
    assert_eq!(client.status, 201, "{}", client.text);
    let foreign = world.app.url("/realms/north/protocol/openid-connect/token");
    let unknown = send(
        reqwest::Client::new()
            .post(&foreign)
            .basic_auth(PHOTOS.0, Some(PHOTOS.1))
            .form(&[("grant_type", GRANT), ("audience", "photos")]),
    )
    .await;
    denied_grant(&unknown, 401, "invalid_client");
    let ticket = issue(world, &stage.pat, &stage.album).await;
    let isolated = send(
        reqwest::Client::new()
            .post(&foreign)
            .basic_auth("photos2", Some("photos2-secret"))
            .form(&[
                ("grant_type", GRANT),
                ("audience", "photos2"),
                ("ticket", ticket.as_str()),
                ("response_mode", "decision"),
            ]),
    )
    .await;
    denied_grant(&isolated, 400, "invalid_grant");
}

async fn set_policies(world: &World, stage: &Stage, policies: &[&str], strategy: &str) {
    let done = world
        .admin(
            Method::PUT,
            &format!("{}/permission/resource/{}", stage.server, stage.permission),
            json!({
                "name": "album-access",
                "resources": ["Album"],
                "policies": policies,
                "decisionStrategy": strategy
            }),
        )
        .await;
    assert_eq!(done.status, 201, "{}", done.text);
}

async fn set_mode(world: &World, stage: &Stage, mode: &str) {
    let done = world
        .admin(
            Method::PUT,
            &stage.server,
            json!({
                "policyEnforcementMode": mode,
                "decisionStrategy": "UNANIMOUS",
                "allowRemoteResourceManagement": true
            }),
        )
        .await;
    assert_eq!(done.status, 204, "{}", done.text);
}

async fn grant(
    world: &World,
    stage: &Stage,
    mode: &str,
    permissions: &[String],
    ticket: Option<&str>,
) -> Resp {
    let mut fields = vec![
        ("grant_type".to_string(), GRANT.to_string()),
        ("audience".to_string(), "photos".to_string()),
        ("subject_token".to_string(), stage.subject.clone()),
    ];
    if !mode.is_empty() {
        fields.push(("response_mode".to_string(), mode.to_string()));
    }
    if let Some(ticket) = ticket {
        fields.push(("ticket".to_string(), ticket.to_string()));
    }
    for permission in permissions {
        fields.push(("permission".to_string(), permission.clone()));
    }
    let pairs: Vec<(&str, &str)> = fields
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    world.token_as(Some(PHOTOS), &pairs).await
}

async fn grant_fields(world: &World, fields: &[(&str, &str)]) -> Resp {
    world.token_as(Some(PHOTOS), fields).await
}

async fn issue(world: &World, pat: &str, album: &str) -> String {
    let issued = protect(
        world,
        pat,
        Method::POST,
        "/permission",
        Some(json!({ "resource_id": album, "resource_scopes": ["view"] })),
    )
    .await;
    assert_eq!(issued.status, 201, "{}", issued.text);
    issued.body["ticket"].as_str().unwrap().to_string()
}

async fn resource(world: &World, pat: &str, body: Value) -> String {
    let made = protect(world, pat, Method::POST, "/resource_set", Some(body)).await;
    assert_eq!(made.status, 201, "{}", made.text);
    made.body["_id"].as_str().unwrap().to_string()
}

async fn protect(
    world: &World,
    pat: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Resp {
    let url = world
        .app
        .url(&format!("/realms/acme/authz/protection{path}"));
    let request = bearer(pat).request(method, url);
    let request = match body {
        Some(body) => request.json(&body),
        None => request,
    };
    send(request).await
}

async fn query(world: &World, pat: &str, query: &str) -> Resp {
    protect(
        world,
        pat,
        Method::GET,
        &format!("/resource_set?{query}"),
        None,
    )
    .await
}

fn created(resp: &Resp) -> String {
    assert_eq!(resp.status, 201, "{}", resp.text);
    resp.header("location")
        .expect("location")
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

fn created_body(resp: &Resp) -> String {
    assert_eq!(resp.status, 201, "{}", resp.text);
    resp.body["id"].as_str().unwrap().to_string()
}

fn token_of(resp: &Resp) -> String {
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body["access_token"].as_str().unwrap().to_string()
}

fn id_list(resp: &Resp) -> Vec<String> {
    assert_eq!(resp.status, 200, "{}", resp.text);
    let mut ids = strings(&resp.body);
    ids.sort();
    ids
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_string())
        .collect()
}

fn header(token: &str) -> Value {
    let bytes = URL_SAFE_NO_PAD
        .decode(token.split('.').next().unwrap())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn permitted(resp: &Resp) {
    assert_eq!(resp.status, 200, "{}", resp.text);
    assert_eq!(resp.body["result"], json!(true), "{}", resp.text);
}

fn denied_grant(resp: &Resp, status: u16, code: &str) {
    assert_eq!(resp.status, status, "{}", resp.text);
    assert_eq!(resp.body["error"], code, "{}", resp.text);
    assert!(resp.body.get("result").is_none(), "{}", resp.text);
}
